//! Windows: the owner and the access list of the private files (SR-88), through the Win32
//! security API (`windows-sys`). The one module of this crate that may use `unsafe` (owner
//! decision); every block says why it is sound, no pointer leaves the module.
//!
//! - A file or directory is private when its owner is this user, the system or the
//!   administrators, and its access list (DACL) allows nobody else: allowing entries only for
//!   these and the owner (`OWNER RIGHTS`), denying entries of any kind, entries that only pass
//!   inheritance on ignored, anything else (a null DACL, object or callback entries) refused
//!   (Microsoft Learn, "Access Control Lists", "ACE Inheritance Rules", GetSecurityInfo).
//! - What this crate creates gets a protected access list of its own – full access for this
//!   user, the system and the administrators, for a directory inherited by its contents – so
//!   it never depends on what the folder above allows (SetSecurityInfo with
//!   `PROTECTED_DACL_SECURITY_INFORMATION`). This is the counterpart of 0700 and 0600 on Unix;
//!   the system and the administrators keep access, as root does there.
//! - A file of the administrators (the authentication policy, SR-90) and its directory are
//!   owned by the system, the administrators or TrustedInstaller, and their access lists let
//!   nobody else change them: other entries may allow reading, never writing, adding,
//!   deleting or changing the owner or the list; entries that only pass inheritance on do not
//!   count for the object itself ([`admin_control`]). Its fixed place is under the Program
//!   Files known folder ([`program_files`], SHGetKnownFolderPath – not an environment
//!   variable, which the user sets), where only administrators may create anything.
#![allow(unsafe_code)]

use std::ffi::{c_void, OsString};
use std::fs::File;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr::{null, null_mut, NonNull};
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, HANDLE, S_OK,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AddAccessAllowedAceEx, CreateWellKnownSid, EqualSid, GetAce, GetLengthSid,
    GetSecurityDescriptorControl, GetTokenInformation, InitializeAcl, IsValidSid, TokenOwner,
    TokenUser, WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_REVISION, CONTAINER_INHERIT_ACE,
    DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_MAX_SID_SIZE,
    SE_DACL_PROTECTED, TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER,
    WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_DELETE_CHILD, FILE_WRITE_DATA, FILE_WRITE_EA,
    WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath, KF_FLAG_DEFAULT};

/// The words of the largest SID (`SECURITY_MAX_SID_SIZE` octets).
const SID_WORDS: usize = SECURITY_MAX_SID_SIZE as usize / 4;

/// A SID in our own memory, aligned for its 32-bit fields.
struct Sid([u32; SID_WORDS]);

impl Sid {
    /// For calls that only read the SID.
    fn ptr(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }

    /// For calls that write it.
    fn ptr_mut(&mut self) -> PSID {
        self.0.as_mut_ptr().cast()
    }

    fn well_known(kind: WELL_KNOWN_SID_TYPE) -> Option<Sid> {
        let mut sid = Sid([0; SID_WORDS]);
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: the buffer holds `size` octets (the largest SID); these kinds take no domain.
        let ok = unsafe { CreateWellKnownSid(kind, null_mut(), sid.ptr_mut(), &mut size) };
        (ok != 0).then_some(sid)
    }

    /// A copy of a SID the system handed out; `None` if it is not a valid one.
    fn copy_of(p: PSID) -> Option<Sid> {
        if !valid(p) {
            return None;
        }
        // SAFETY: `p` is a valid SID (checked above).
        let len = usize::try_from(unsafe { GetLengthSid(p) }).ok()?;
        if len > SECURITY_MAX_SID_SIZE as usize {
            return None;
        }
        let mut sid = Sid([0; SID_WORDS]);
        // SAFETY: `p` is valid for `len` octets, our buffer for at least that many, and they do
        // not overlap.
        unsafe { std::ptr::copy_nonoverlapping(p.cast::<u8>(), sid.0.as_mut_ptr().cast(), len) };
        Some(sid)
    }

    /// A SID given as text (`S-1-…`); `None` if it is not one.
    fn from_text(text: &str) -> Option<Sid> {
        let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
        let mut p: PSID = null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `p` receives a SID the call allocates with
        // LocalAlloc, copied and freed below.
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut p) } == 0 {
            return None;
        }
        let sid = Sid::copy_of(p);
        // SAFETY: allocated by ConvertStringSidToSidW for this call, freed once.
        unsafe { LocalFree(p) };
        sid
    }

    fn is(&self, p: PSID) -> bool {
        // SAFETY: both are valid SIDs (ours always, `p` checked first).
        valid(p) && unsafe { EqualSid(self.ptr(), p) } != 0
    }
}

fn valid(p: PSID) -> bool {
    // SAFETY: IsValidSid only reads the SID's header and refuses what is not one; null is
    // refused before.
    !p.is_null() && unsafe { IsValidSid(p) } != 0
}

/// Whom a private file may admit.
struct Trusted {
    user: Sid,
    system: Sid,
    admins: Sid,
    owner_rights: Sid,
    /// `NT SERVICE\TrustedInstaller`, which owns what Windows installs (Program Files).
    installer: Sid,
    /// Whether what this process creates belongs to the administrators: the default owner of
    /// an elevated administrator's token is `BUILTIN\Administrators`, not the user (Microsoft
    /// Learn, "TOKEN_OWNER", "Default security descriptor"), so a directory it has just made
    /// is owned by them.
    creates_as_admins: bool,
}

/// The SID of the TrustedInstaller service (fixed: derived from its service name).
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

fn trusted() -> Option<&'static Trusted> {
    static TRUSTED: OnceLock<Option<Trusted>> = OnceLock::new();
    TRUSTED
        .get_or_init(|| {
            let admins = Sid::well_known(WinBuiltinAdministratorsSid)?;
            let creator = token_sid(TokenOwner)?;
            Some(Trusted {
                user: token_sid(TokenUser)?,
                system: Sid::well_known(WinLocalSystemSid)?,
                creates_as_admins: admins.is(creator.ptr()),
                admins,
                owner_rights: Sid::well_known(WinCreatorOwnerRightsSid)?,
                installer: Sid::from_text(TRUSTED_INSTALLER)?,
            })
        })
        .as_ref()
}

/// A SID of this process's token: with `TokenUser` the user it runs as, with `TokenOwner` the
/// default owner of what it creates.
fn token_sid(class: TOKEN_INFORMATION_CLASS) -> Option<Sid> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the pseudo handle of this process needs no closing; `token` receives a handle,
    // closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    // TOKEN_USER or TOKEN_OWNER and the SID it points to, 8-byte aligned for its pointer.
    let mut buf = [0u64; 16];
    let size = u32::try_from(std::mem::size_of_val(&buf)).ok()?;
    let mut len = 0u32;
    // SAFETY: `buf` is writable for `size` octets and aligned for both structures.
    let ok = unsafe { GetTokenInformation(token, class, buf.as_mut_ptr().cast(), size, &mut len) };
    // SAFETY: `token` was opened above and is closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return None;
    }
    // SAFETY: on success the buffer starts with the structure of `class` (only these two are
    // asked for); its SID points into the buffer, which lives until the copy is made.
    let sid = unsafe {
        if class == TokenOwner {
            (*buf.as_ptr().cast::<TOKEN_OWNER>()).Owner
        } else {
            (*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid
        }
    };
    Sid::copy_of(sid)
}

/// A security descriptor GetSecurityInfo allocated, freed once.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by GetSecurityInfo with LocalAlloc, freed only here.
            unsafe { LocalFree(self.0) };
        }
    }
}

impl Trusted {
    /// Who may own a private file.
    fn owner(&self, sid: PSID) -> bool {
        self.user.is(sid) || self.admins.is(sid) || self.system.is(sid)
    }

    /// Who may own and change a file of the administrators.
    fn admin(&self, sid: PSID) -> bool {
        self.admins.is(sid) || self.system.is(sid) || self.installer.is(sid)
    }

    /// Whom its access list may allow: the owners and `OWNER RIGHTS`.
    fn admits(&self, sid: PSID) -> bool {
        self.owner(sid) || self.owner_rights.is(sid)
    }
}

/// The owner (and with `DACL_SECURITY_INFORMATION` the access list) of an opened file,
/// pointing into the descriptor they come with.
struct Security {
    _descriptor: Descriptor,
    owner: PSID,
    dacl: *mut ACL,
}

/// Reads `info` of the opened file (opened with `READ_CONTROL`, as every read is).
fn query(file: &File, info: u32) -> Option<Security> {
    let mut owner: PSID = null_mut();
    let mut dacl: *mut ACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let wants_dacl = info & DACL_SECURITY_INFORMATION != 0;
    // SAFETY: the handle is an open file of ours; the out pointers are valid (the DACL one
    // only when asked for); the descriptor is freed by `Descriptor`, which `Security` keeps
    // alive as long as `owner` and `dacl`, pointing into it, are used.
    let r = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            info,
            &mut owner,
            null_mut(),
            if wants_dacl { &mut dacl } else { null_mut() },
            null_mut(),
            &mut sd,
        )
    };
    let descriptor = Descriptor(sd);
    (r == ERROR_SUCCESS).then_some(Security {
        _descriptor: descriptor,
        owner,
        dacl,
    })
}

/// Whether the opened file is private, see the module documentation; anything that cannot be
/// read counts as not private.
pub fn is_private(file: &File) -> bool {
    check(file, false)
}

/// Whether the opened directory is private and stays so for what is made inside: its list is
/// protected (not inherited from the folder above) and no entry, also none passed on to its
/// contents, admits anyone else.
pub fn is_private_dir(file: &File) -> bool {
    check(file, true)
}

fn check(file: &File, dir: bool) -> bool {
    let Some(t) = trusted() else {
        return false;
    };
    let Some(sec) = query(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) else {
        return false;
    };
    // A null DACL admits everyone (`entries` refuses it).
    if !t.owner(sec.owner) || (dir && !protected(&sec)) {
        return false;
    }
    // A private directory: also no entry passed on to its contents admits anyone else.
    entries(&sec, !dir, |entry| match entry {
        Entry::Denied => true,
        Entry::Allowed { sid, .. } => t.admits(sid),
        // Object and callback entries: not what this crate writes, refused.
        Entry::Other => false,
    })
}

/// One entry of an access list, as the checks see it.
enum Entry {
    /// An allowing entry: whom, and which rights.
    Allowed { sid: PSID, mask: u32 },
    /// A denying entry (takes rights away, so never a reason to refuse).
    Denied,
    /// An object or callback entry.
    Other,
}

/// Whether `ok` holds for every entry of the live access list of `sec` (not null), leaving
/// out with `skip_inherit_only` the entries that only pass inheritance on (they do not apply
/// to the object itself); `false` when an entry cannot be read.
fn entries(sec: &Security, skip_inherit_only: bool, mut ok: impl FnMut(Entry) -> bool) -> bool {
    let dacl = sec.dacl;
    if dacl.is_null() {
        return false;
    }
    // SAFETY: `dacl` is the valid ACL inside the live descriptor of `sec`.
    let count = unsafe { (*dacl).AceCount };
    (0..u32::from(count)).all(|i| {
        let mut raw: *mut c_void = null_mut();
        // SAFETY: `i` is below the ACL's entry count; `raw` receives a pointer into the ACL.
        if unsafe { GetAce(dacl, i, &mut raw) } == 0 {
            return false;
        }
        let Some(ace) = NonNull::new(raw) else {
            return false;
        };
        // SAFETY: a non-null entry of the live ACL; every entry starts with an ACE_HEADER.
        let header = unsafe { ace.cast::<ACE_HEADER>().read() };
        if skip_inherit_only && u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 {
            return true;
        }
        ok(match u32::from(header.AceType) {
            ACCESS_DENIED_ACE_TYPE => Entry::Denied,
            ACCESS_ALLOWED_ACE_TYPE => {
                let allowed = ace.cast::<ACCESS_ALLOWED_ACE>().as_ptr();
                // SAFETY: an ACCESS_ALLOWED_ACE: its mask is its first field after the header,
                // its SID begins at `SidStart`, inside the entry (IsValidSid checks it before
                // it is compared).
                let (mask, sid) = unsafe {
                    (
                        (*allowed).Mask,
                        std::ptr::addr_of_mut!((*allowed).SidStart).cast::<c_void>(),
                    )
                };
                Entry::Allowed { sid, mask }
            }
            _ => Entry::Other,
        })
    })
}

/// How far the administrators alone control an opened file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminControl {
    /// Owned by the system, the administrators or TrustedInstaller, and nobody else may
    /// change it.
    Only,
    /// Owned by someone else.
    NotTheirs,
    /// Theirs, but others may change it, or it cannot be read.
    Shared,
}

/// Whether the administrators alone control the opened file or directory (opened with
/// `READ_CONTROL`). Others may read; a right to write or add, to delete, to change the owner
/// or the access list – for a directory to delete what is inside – makes it shared. Entries
/// that only pass inheritance on (`CREATOR OWNER` of a folder) do not apply to it.
pub fn admin_control(file: &File, dir: bool) -> AdminControl {
    let Some(t) = trusted() else {
        return AdminControl::Shared;
    };
    let Some(sec) = query(file, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION) else {
        return AdminControl::Shared;
    };
    if !t.admin(sec.owner) {
        return AdminControl::NotTheirs;
    }
    // For a directory FILE_WRITE_DATA and FILE_APPEND_DATA are adding a file and a folder.
    let changes = DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | if dir { FILE_DELETE_CHILD } else { 0 };
    // A null DACL lets everyone change it (`entries` refuses it).
    let only = entries(&sec, true, |entry| match entry {
        Entry::Denied => true,
        Entry::Allowed { sid, mask } => t.admin(sid) || mask & changes == 0,
        Entry::Other => false,
    });
    if only {
        AdminControl::Only
    } else {
        AdminControl::Shared
    }
}

/// The Program Files known folder of the system (`C:\Program Files` as installed), from the
/// shell, not from an environment variable; `None` if it is unknown or not an absolute path,
/// and always in a 32-bit build, which would get the folder of 32-bit programs instead
/// (`Program Files (x86)`) and miss the administrators' file. Assumed: the folder keeps the
/// access list Windows gives it (only administrators and TrustedInstaller may create in it).
pub fn program_files() -> Option<PathBuf> {
    if cfg!(not(target_pointer_width = "64")) {
        return None;
    }
    let mut path: *mut u16 = null_mut();
    // SAFETY: the folder ID is a static GUID of the bindings; no token (this user); `path`
    // receives a string the shell allocates, freed below.
    let hr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_ProgramFiles,
            KF_FLAG_DEFAULT.cast_unsigned(),
            null_mut(),
            &mut path,
        )
    };
    let mut found = None;
    if hr == S_OK && !path.is_null() {
        // The longest path Windows knows, in UTF-16 units; a longer string is refused.
        const MAX: usize = 32_768;
        // SAFETY: on success `path` is a NUL-terminated UTF-16 string; it is read up to its
        // NUL, at most MAX units, while it lives.
        let len = (0..MAX)
            .take_while(|&i| unsafe { *path.add(i) } != 0)
            .count();
        if len < MAX {
            // SAFETY: the `len` units before the NUL, read above.
            let wide = unsafe { std::slice::from_raw_parts(path, len) };
            found = Some(PathBuf::from(OsString::from_wide(wide)));
        }
    }
    // SAFETY: the string the shell allocated for this call (null is allowed), freed once.
    unsafe { CoTaskMemFree(path.cast_const().cast()) };
    found.filter(|p| p.is_absolute())
}

/// Whether the descriptor's DACL is protected from inheritance (`SE_DACL_PROTECTED`).
fn protected(sec: &Security) -> bool {
    let mut control: u16 = 0;
    let mut revision = 0u32;
    // SAFETY: the descriptor is the live one of `sec`; the out pointers are valid.
    let ok =
        unsafe { GetSecurityDescriptorControl(sec._descriptor.0, &mut control, &mut revision) };
    ok != 0 && control & SE_DACL_PROTECTED != 0
}

/// Whether the opened file or directory belongs to this user (only then may its access list
/// be replaced, as only the owner's mode is narrowed on Unix). For an elevated administrator
/// this includes what the administrators own, as Windows gives them what it creates.
pub fn is_mine(file: &File) -> bool {
    trusted()
        .zip(query(file, OWNER_SECURITY_INFORMATION))
        .is_some_and(|(t, sec)| {
            t.user.is(sec.owner) || (t.creates_as_admins && t.admins.is(sec.owner))
        })
}

/// Whether what this process creates belongs to the administrators (an elevated
/// administrator's token); for the tests.
#[cfg(test)]
pub(crate) fn creates_as_admins() -> bool {
    trusted().is_some_and(|t| t.creates_as_admins)
}

/// Gives the opened file or directory (opened with `WRITE_DAC`) the protected access list of
/// the module documentation; `dir`: inherited by what is created inside.
pub fn protect(file: &File, dir: bool) -> std::io::Result<()> {
    let t = trusted().ok_or_else(|| std::io::Error::other("the user's SID is unknown"))?;
    // The header and three entries of at most the largest SID each; 4-byte aligned.
    let mut acl = [0u32; 64];
    let size = u32::try_from(std::mem::size_of_val(&acl)).map_err(std::io::Error::other)?;
    let acl_ptr = acl.as_mut_ptr().cast::<ACL>();
    // SAFETY: `acl` is writable for `size` octets and aligned for an ACL.
    if unsafe { InitializeAcl(acl_ptr, size, ACL_REVISION) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let flags = if dir {
        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
    } else {
        0
    };
    for sid in [&t.user, &t.system, &t.admins] {
        // SAFETY: an initialized ACL of `size` octets (the call fails rather than writing past
        // it) and a valid SID of ours.
        if unsafe {
            AddAccessAllowedAceEx(acl_ptr, ACL_REVISION, flags, FILE_ALL_ACCESS, sid.ptr())
        } == 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    // SAFETY: the handle is an open file of ours; the ACL lives until the call returns.
    let r = unsafe {
        SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl_ptr,
            null(),
        )
    };
    if r == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(
            i32::try_from(r).unwrap_or(i32::MAX),
        ))
    }
}
