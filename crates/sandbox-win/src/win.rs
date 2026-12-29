//! The Win32 part: an AppContainer profile, a job object and a process started into both
//! (Microsoft Learn: CreateAppContainerProfile, UpdateProcThreadAttribute, CreateProcessW,
//! job objects). The one module of this crate that may use `unsafe` (owner decision); every
//! block says why it is sound, and no pointer leaves the module.
//!
//! Order of the start, so the helper never runs a single instruction unconfined: the process
//! is created suspended with its AppContainer, handle list, child process policy and
//! mitigation policies as attributes; it is put into the job; only then its thread runs. If
//! any step fails the process is terminated (and the job, closing, ends it too).
#![allow(unsafe_code)]

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::{null, null_mut, NonNull};

use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SUCCESS,
    GENERIC_ALL, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, FreeSid, GetAce, GetTokenInformation, TokenIsAppContainer,
    WinBuiltinAnyPackageSid, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
    INHERIT_ONLY_ACE, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SECURITY_MAX_SID_SIZE, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, SetInformationJobObject, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, JOB_OBJECT_UILIMIT_ALL};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, OpenProcessToken, ResumeThread, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    DETACHED_PROCESS, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use crate::{command_line, environment_block, Refused};

/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`: the process may not create child processes
/// (Microsoft Learn, UpdateProcThreadAttribute, `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`).
const CHILD_PROCESS_RESTRICTED: u32 = 0x01;

/// The mitigation policies, `PROCESS_CREATION_MITIGATION_POLICY_…_ALWAYS_ON` as Microsoft Learn
/// gives them for `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` (documented). Left out on purpose:
/// forced relocation (DLLs built without relocations would not load), Control Flow Guard
/// (only for images built with it), preferring System32 (the bundled codec libraries stand
/// beside the program), blocking non-Microsoft binaries (they are ours), and the Win32k
/// lockdown (open: whether the decoder's libraries load without user32 and gdi32).
const MITIGATIONS: u64 = HEAP_TERMINATE
    | BOTTOM_UP_ASLR
    | HIGH_ENTROPY_ASLR
    | STRICT_HANDLE_CHECKS
    | EXTENSION_POINT_DISABLE
    | PROHIBIT_DYNAMIC_CODE
    | FONT_DISABLE
    | IMAGE_LOAD_NO_REMOTE
    | IMAGE_LOAD_NO_LOW_LABEL;
const HEAP_TERMINATE: u64 = 1 << 12;
const BOTTOM_UP_ASLR: u64 = 1 << 16;
const HIGH_ENTROPY_ASLR: u64 = 1 << 20;
const STRICT_HANDLE_CHECKS: u64 = 1 << 24;
const EXTENSION_POINT_DISABLE: u64 = 1 << 32;
const PROHIBIT_DYNAMIC_CODE: u64 = 1 << 36;
const FONT_DISABLE: u64 = 1 << 48;
const IMAGE_LOAD_NO_REMOTE: u64 = 1 << 52;
const IMAGE_LOAD_NO_LOW_LABEL: u64 = 1 << 56;

/// The attributes the start sets (keep in step with the `list.set` calls in [`spawn`]).
const ATTRIBUTES: u32 = 4;

/// The system's variables a helper gets from the client unless given: folders only, no
/// `PATH`. The profile folders carry the Windows user name, which the helper thus learns
/// (nothing else of the user's). Without them
/// CreateProcessW fails for an AppContainer with ERROR_ENVVAR_NOT_FOUND (measured on
/// `windows-latest`; which of them it reads is not documented).
const SYSTEM_VARIABLES: [&str; 8] = [
    "SystemRoot",
    "windir",
    "SystemDrive",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
];

/// Starts one at a time (see [`spawn`]).
static START: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`: the profile was made by an earlier start.
const PROFILE_EXISTS: i32 = (0x8007_0000 | ERROR_ALREADY_EXISTS) as i32;

/// The longest AppContainer name (Microsoft Learn, CreateAppContainerProfile: up to 64
/// characters).
const MAX_PROFILE: usize = 64;

/// A confined helper: its standard streams (as files of the client) and its process. Dropping
/// it closes the job, which ends the helper (kill on close).
#[derive(Debug)]
pub struct Confined {
    process: OwnedHandle,
    _job: OwnedHandle,
    /// The helper's standard input.
    pub stdin: Option<File>,
    /// The helper's standard output.
    pub stdout: Option<File>,
    /// The helper's standard error.
    pub stderr: Option<File>,
}

impl Confined {
    /// The exit code once the helper has ended.
    pub fn try_wait(&mut self) -> io::Result<Option<u32>> {
        self.wait_for(0)
    }

    /// Waits until the helper ends; its exit code.
    pub fn wait(&mut self) -> io::Result<u32> {
        self.wait_for(INFINITE)?
            .ok_or_else(|| io::Error::other("the helper did not end"))
    }

    fn wait_for(&mut self, ms: u32) -> io::Result<Option<u32>> {
        let h = self.process.as_raw_handle() as HANDLE;
        // SAFETY: `h` is our open process handle, owned by `self` for the whole call.
        match unsafe { WaitForSingleObject(h, ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: as above; `code` is a valid u32 to write.
                if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                    return Err(os("GetExitCodeProcess"));
                }
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(os("WaitForSingleObject")),
        }
    }

    /// Ends the helper (exit code 1). An already ended helper is no error.
    pub fn kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_some() {
            return Ok(());
        }
        // SAFETY: our open process handle, owned by `self`.
        if unsafe { TerminateProcess(self.process.as_raw_handle() as HANDLE, 1) } == 0 {
            let e = io::Error::last_os_error();
            // It ended in between: access is denied to a process that has ended.
            if e.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) && self.try_wait()?.is_some() {
                return Ok(());
            }
            return Err(e);
        }
        Ok(())
    }
}

/// Whether this process runs in an AppContainer (the helper's own check before it reads
/// anything: `TokenIsAppContainer` of its token).
pub fn in_app_container() -> io::Result<bool> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle of this process needs no closing; `token` receives a handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(os("OpenProcessToken"));
    }
    // SAFETY: `token` is a handle just opened for us and closed only by this owner.
    let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
    let mut value = 0u32;
    let mut len = 0u32;
    // SAFETY: `value` has room for the u32 asked for, its size passed; `len` is writable.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle() as HANDLE,
            TokenIsAppContainer,
            (&raw mut value).cast::<c_void>(),
            4,
            &mut len,
        )
    };
    if ok == 0 {
        return Err(os("GetTokenInformation"));
    }
    Ok(value != 0)
}

/// Starts `program` with `args` confined: in the AppContainer `profile` (made on first use,
/// without any capability), in a job with at most `memory` bytes, the mitigation policies,
/// and only the environment given (plus [`SYSTEM_VARIABLES`], which the system needs). Its
/// working directory is the system folder; the program and `libraries` (DLLs beside it that
/// it loads) are made readable and executable for the AppContainer ([`grant_files`]). Arguments and environment
/// are checked before anything is changed.
pub fn spawn(
    profile: &str,
    program: &Path,
    libraries: &[&Path],
    args: &[&OsStr],
    env: &[(&str, &OsStr)],
    memory: usize,
) -> io::Result<Confined> {
    let wide = |s: &OsStr| s.encode_wide().collect::<Vec<u16>>();
    let args: Vec<Vec<u16>> = args.iter().map(|a| wide(a)).collect();
    let mut application = wide(program.as_os_str());
    let mut line = command_line(&application, &args).map_err(refused)?;
    application.push(0);
    let root = std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("no SystemRoot"))?;
    let mut vars: Vec<(Vec<u16>, Vec<u16>)> = env
        .iter()
        .map(|(k, v)| (wide(OsStr::new(k)), wide(v)))
        .collect();
    // The system's own variables (folders, no secrets): taken from the client unless given.
    for name in SYSTEM_VARIABLES {
        if env.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)) {
            continue;
        }
        if let Some(value) = std::env::var_os(name) {
            vars.push((wide(OsStr::new(name)), wide(&value)));
        }
    }
    let block = environment_block(&vars).map_err(refused)?;
    // The system folder, which every AppContainer may read: the program's folder need not be
    // listable for it.
    let system = Path::new(&root).join("System32");
    let mut cwd = wide(system.as_os_str());
    cwd.push(0);

    // One start at a time: our own starts never see each other's inheritable ends, and a grant
    // is complete before the next start checks it.
    let _one = START
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sid = profile_sid(profile)?;
    grant_files(sid.0, program, libraries)?;

    let job = job(memory)?;
    // The client's ends stay here. The helper's ends are inheritable from here until they are
    // closed right after the start; the handle list gives them to the helper alone. A process
    // that other code starts in another thread within that moment (std's own lock is not
    // reachable) could inherit them too and keep a pipe open: the client never relies on the
    // end of a pipe alone, it watches the helper's process.
    let (child_in, parent_in) = pipe()?;
    let (parent_out, child_out) = pipe()?;
    let (parent_err, child_err) = pipe()?;
    let handles: [HANDLE; 3] = [
        child_in.as_raw_handle() as HANDLE,
        child_out.as_raw_handle() as HANDLE,
        child_err.as_raw_handle() as HANDLE,
    ];
    for h in handles {
        // SAFETY: `h` is one of our open pipe handles, owned above until after the start.
        if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(os("SetHandleInformation"));
        }
    }

    let mut caps = SECURITY_CAPABILITIES {
        AppContainerSid: sid.0,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    };
    let child_policy = CHILD_PROCESS_RESTRICTED;
    let mitigations = MITIGATIONS;
    let list = AttributeList::new()?;
    list.set(
        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
        (&raw mut caps).cast::<c_void>(),
        std::mem::size_of::<SECURITY_CAPABILITIES>(),
    )?;
    list.set(
        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
        handles.as_ptr().cast_mut().cast::<c_void>(),
        std::mem::size_of_val(&handles),
    )?;
    list.set(
        PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
        (&raw const child_policy).cast_mut().cast::<c_void>(),
        std::mem::size_of::<u32>(),
    )?;
    list.set(
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
        (&raw const mitigations).cast_mut().cast::<c_void>(),
        std::mem::size_of::<u64>(),
    )?;

    // No console (DETACHED_PROCESS): a hidden one would need conhost in the job, which the
    // one-process limit refuses (the helper then failed with STATUS_DLL_INIT_FAILED,
    // measured on windows-latest); the standard streams are the pipes.
    // SAFETY: STARTUPINFOEXW is plain data (integers and pointers); all zero is its documented
    // empty state, the fields used are set below.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = handles[0];
    startup.StartupInfo.hStdOutput = handles[1];
    startup.StartupInfo.hStdError = handles[2];
    startup.lpAttributeList = list.list;
    // SAFETY: as above, plain data the call fills in.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: every string is NUL-terminated and lives to the end of the call (the command line
    // is writable as CreateProcessW requires); the environment block is a valid Unicode block
    // (`CREATE_UNICODE_ENVIRONMENT`); the attribute list and every value it points to
    // (`caps` with `sid`, `handles`, `child_policy`, `mitigations`) live until after the call.
    let created = unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_SUSPENDED
                | CREATE_UNICODE_ENVIRONMENT
                | DETACHED_PROCESS,
            block.as_ptr().cast::<c_void>(),
            cwd.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    };
    if created == 0 {
        return Err(os("CreateProcessW"));
    }
    // SAFETY: both handles were just returned to us by CreateProcessW and are owned here alone.
    let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess as RawHandle) };
    // SAFETY: as above.
    let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread as RawHandle) };
    drop((child_in, child_out, child_err));

    let fail = |e: io::Error| {
        // SAFETY: our open process handle; the helper has not run yet (suspended).
        unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) };
        e
    };
    // SAFETY: both handles are ours and open.
    if unsafe {
        AssignProcessToJobObject(
            job.as_raw_handle() as HANDLE,
            process.as_raw_handle() as HANDLE,
        )
    } == 0
    {
        return Err(fail(os("AssignProcessToJobObject")));
    }
    // SAFETY: our open thread handle of the suspended process.
    if unsafe { ResumeThread(thread.as_raw_handle() as HANDLE) } == u32::MAX {
        return Err(fail(os("ResumeThread")));
    }
    Ok(Confined {
        process,
        _job: job,
        stdin: Some(File::from(parent_in)),
        stdout: Some(File::from(parent_out)),
        stderr: Some(File::from(parent_err)),
    })
}

/// The last error of the call `step`, named (a failing start says which step failed).
fn os(step: &str) -> io::Error {
    let e = io::Error::last_os_error();
    io::Error::new(e.kind(), format!("{step}: {e}"))
}

fn refused(e: Refused) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e)
}

/// A pipe: its read and its write end, neither inheritable yet.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = null_mut();
    let mut write: HANDLE = null_mut();
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: both out pointers are writable; the attributes live for the call.
    if unsafe { CreatePipe(&mut read, &mut write, &attributes, 0) } == 0 {
        return Err(os("CreatePipe"));
    }
    // SAFETY: two handles just created for us, each owned here alone.
    Ok(unsafe {
        (
            OwnedHandle::from_raw_handle(read as RawHandle),
            OwnedHandle::from_raw_handle(write as RawHandle),
        )
    })
}

/// A job for one helper: it ends with its last handle (the client's), one process only, the
/// memory bound, no error dialog on a crash, and no access to the desktop, the clipboard,
/// global atoms, display settings or other windows (all UI restrictions).
fn job(memory: usize) -> io::Result<OwnedHandle> {
    // SAFETY: no attributes, no name: an unnamed job of our own.
    let h = unsafe { CreateJobObjectW(null(), null()) };
    if h.is_null() {
        return Err(os("CreateJobObjectW"));
    }
    // SAFETY: a handle just returned to us, owned here alone.
    let job = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
    // SAFETY: plain data; all zero means no limits, the ones used are set below.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = memory;
    // SAFETY: the structure the class names, with its size; the job handle is ours.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast::<c_void>(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(os("SetInformationJobObject"));
    }
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_ALL,
    };
    // SAFETY: as above.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle() as HANDLE,
            JobObjectBasicUIRestrictions,
            (&raw const ui).cast::<c_void>(),
            std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        return Err(os("SetInformationJobObject"));
    }
    Ok(job)
}

/// The attribute list of one start, in our own memory (aligned for its pointers), which it
/// holds for as long as the list lives.
struct AttributeList {
    list: LPPROC_THREAD_ATTRIBUTE_LIST,
    _memory: Vec<u64>,
}

impl AttributeList {
    fn new() -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a null list asks only for the size (the call fails by design and sets it).
        unsafe { InitializeProcThreadAttributeList(null_mut(), ATTRIBUTES, 0, &mut size) };
        if size == 0 {
            return Err(os("InitializeProcThreadAttributeList"));
        }
        let mut memory = vec![0u64; size.div_ceil(8)];
        let list = memory.as_mut_ptr().cast::<c_void>();
        // SAFETY: `memory` has at least `size` bytes and stays with the list (the Vec's heap
        // buffer does not move when the Vec does).
        if unsafe { InitializeProcThreadAttributeList(list, ATTRIBUTES, 0, &mut size) } == 0 {
            return Err(os("InitializeProcThreadAttributeList"));
        }
        Ok(AttributeList {
            list,
            _memory: memory,
        })
    }

    /// Sets one attribute; `value` must live until the process is created.
    fn set(&self, attribute: u32, value: *mut c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list was initialised for `ATTRIBUTES` entries; the caller keeps `value`
        // (of `size` bytes) alive until CreateProcessW has returned.
        if unsafe {
            UpdateProcThreadAttribute(
                self.list,
                0,
                attribute as usize,
                value,
                size,
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(os("UpdateProcThreadAttribute"));
        }
        Ok(())
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: an initialised list in `self._memory`, deleted once.
        unsafe { DeleteProcThreadAttributeList(self.list) };
    }
}

/// An AppContainer SID from the system (freed with FreeSid).
struct Sid(PSID);

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: a SID the system allocated for us, freed once.
        unsafe { FreeSid(self.0) };
    }
}

/// The SID of the AppContainer `name`, made on first use without any capability.
fn profile_sid(name: &str) -> io::Result<Sid> {
    if name.is_empty()
        || name.len() > MAX_PROFILE
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an AppContainer name",
        ));
    }
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    wide.push(0);
    let mut sid: PSID = null_mut();
    // SAFETY: NUL-terminated strings living for the call, no capabilities; `sid` receives a SID
    // that `Sid` frees.
    let hr = unsafe {
        CreateAppContainerProfile(
            wide.as_ptr(),
            wide.as_ptr(),
            wide.as_ptr(),
            null(),
            0,
            &mut sid,
        )
    };
    if hr >= 0 {
        return Ok(Sid(sid));
    }
    if hr != PROFILE_EXISTS {
        return Err(io::Error::other(format!(
            "CreateAppContainerProfile: {hr:#010x}"
        )));
    }
    // SAFETY: as above.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide.as_ptr(), &mut sid) };
    if hr < 0 {
        return Err(io::Error::other(format!(
            "DeriveAppContainerSidFromAppContainerName: {hr:#010x}"
        )));
    }
    Ok(Sid(sid))
}

/// Memory the system allocated with LocalAlloc, freed once.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: memory the system allocated for us, freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

/// What the helper needs of its program folder.
const READ_EXECUTE: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// Lets the AppContainer read and execute the program and the libraries it names (the
/// portable ZIP lies in a user folder, which AppContainers may not read): an allowing entry
/// for its SID on each of these files, not inherited by anything, added only to a file that
/// neither it nor ALL APPLICATION PACKAGES may already read and execute (Program Files allows
/// that already). Nothing else is touched – no other file of the folder, not the folder – so a
/// program left in Downloads opens nothing else there to the helper. A library must lie beside
/// the program. A file the user may not change is left as it is; the helper then fails to
/// start, closed.
fn grant_files(sid: PSID, program: &Path, libraries: &[&Path]) -> io::Result<()> {
    let folder = program
        .parent()
        .ok_or_else(|| io::Error::other("the helper has no folder"))?;
    let mut files = vec![program];
    for library in libraries {
        let beside = library.parent() == Some(folder)
            && library
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("dll"));
        if !beside {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a library of the helper must be a DLL beside it",
            ));
        }
        files.push(library);
    }
    // ALL APPLICATION PACKAGES.
    let mut any = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let mut len = SECURITY_MAX_SID_SIZE;
    // SAFETY: `any` has room for the largest SID, its size passed.
    if unsafe {
        CreateWellKnownSid(
            WinBuiltinAnyPackageSid,
            null_mut(),
            any.as_mut_ptr().cast(),
            &mut len,
        )
    } == 0
    {
        return Err(os("CreateWellKnownSid"));
    }
    for file in files {
        grant_file(sid, any.as_mut_ptr().cast(), file)?;
    }
    Ok(())
}

/// One file of [`grant_files`], through a handle of its own: opened without following a link,
/// refused if it is a link or has further names (hard links), so the entry cannot land on
/// another file; read and changed through that handle, so the name cannot be swapped between.
fn grant_file(sid: PSID, any: PSID, file: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    let open = |access: u32| {
        std::fs::OpenOptions::new()
            .access_mode(access)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(file)
    };
    // Changing needs WRITE_DAC, which a file under Program Files does not give the user: it is
    // then only read (and ALL APPLICATION PACKAGES may read it there already).
    let (handle, writable) = match open(READ_CONTROL | WRITE_DAC) {
        Ok(f) => (f, true),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => (open(READ_CONTROL)?, false),
        Err(e) => return Err(e),
    };
    let h = handle.as_raw_handle() as HANDLE;
    // SAFETY: plain data the call fills in.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: our open file handle; `info` is writable.
    if unsafe { GetFileInformationByHandle(h, &mut info) } == 0 {
        return Err(os("GetFileInformationByHandle"));
    }
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.nNumberOfLinks != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a file of the helper is a link or has further names",
        ));
    }
    let mut dacl: *mut ACL = null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: our open file handle; `dacl` points into `descriptor`, freed by `Local`.
    let rc = unsafe {
        GetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _descriptor = Local(descriptor);
    // A null DACL allows everyone everything.
    if dacl.is_null() {
        return Ok(());
    }
    if allows(dacl, sid)? || allows(dacl, any)? || !writable {
        return Ok(());
    }
    let access = EXPLICIT_ACCESS_W {
        grfAccessPermissions: READ_EXECUTE,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        },
    };
    let mut new: *mut ACL = null_mut();
    // SAFETY: one entry naming a live SID; the old list is valid; the new one is freed by `Local`.
    let rc = unsafe { SetEntriesInAclW(1, &access, dacl, &mut new) };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    let _new = Local(new.cast());
    // SAFETY: our file handle opened with WRITE_DAC and a valid list; the call copies it.
    let rc = unsafe {
        SetSecurityInfo(
            h,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new,
            null(),
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    Ok(())
}

/// Whether the list has an allowing entry for `sid` that applies to the file itself and
/// grants reading and executing.
fn allows(dacl: *mut ACL, sid: PSID) -> io::Result<bool> {
    if dacl.is_null() || sid.is_null() {
        return Ok(false);
    }
    // SAFETY: `dacl` is a valid list from GetSecurityInfo (its header is readable).
    let count = unsafe { (*dacl).AceCount };
    for i in 0..u32::from(count) {
        let mut raw: *mut c_void = null_mut();
        // SAFETY: `i` is below the list's entry count; `raw` receives a pointer into the list.
        if unsafe { GetAce(dacl, i, &mut raw) } == 0 {
            return Err(os("GetAce"));
        }
        let Some(ace) = NonNull::new(raw) else {
            return Err(io::Error::other("GetAce: no entry"));
        };
        // SAFETY: a non-null entry of the live list; every entry starts with its header.
        let header = unsafe { ace.cast::<ACE_HEADER>().read() };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
        {
            continue;
        }
        // An allowing entry holds its mask and at least the start of its SID.
        if usize::from(header.AceSize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
            continue;
        }
        let allowed = ace.cast::<ACCESS_ALLOWED_ACE>().as_ptr();
        // SAFETY: an allowing entry of at least this size has this layout: its mask follows the
        // header, its SID starts at `SidStart` within the entry (GetAce keeps entries within
        // the list).
        let (mask, entry_sid) = unsafe {
            (
                (*allowed).Mask,
                std::ptr::addr_of_mut!((*allowed).SidStart).cast::<c_void>(),
            )
        };
        if mask & READ_EXECUTE != READ_EXECUTE && mask & GENERIC_ALL == 0 {
            continue;
        }
        // SAFETY: both are valid SIDs (the entry's within the list, `sid` the caller's).
        if unsafe { EqualSid(entry_sid, sid) } != 0 {
            return Ok(true);
        }
    }
    Ok(false)
}
