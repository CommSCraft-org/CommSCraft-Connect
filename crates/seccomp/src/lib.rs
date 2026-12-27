//! The system call filters of CommSCraft's helper processes (seccomp-BPF, issue #315): an allow
//! list per kind of helper, measured on the helpers (see [`ALLOWED_COMMON`]). A call outside the
//! list fails with ENOSYS; no list has `socket`, `socketpair`, `connect`, `execve` or `execveat`.
//! The learning mode ([`LEARN`]) logs other calls in the kernel log instead of refusing them, for
//! finding what a GPU driver needs, and still refuses sockets and starting programs. It exists
//! only in debug builds (issue #361): a release build ignores the variable.

#![warn(missing_docs)]

pub use seccompiler::BpfProgram;

/// System calls every helper may make (an allow list, issue #315): memory, threads and their
/// synchronisation, time, signals within the process, reading and writing descriptors it holds,
/// waiting on them, ending. Measured with `strace` on the helpers in a real call (AMD with
/// RADV/VA-API) and in the learning mode ([`LEARN`]) with NVIDIA and Intel; the calls a library
/// may use instead of a newer one (for example `clone` for `clone3`) are listed too.
const ALLOWED_COMMON: &[libc::c_long] = &[
    // Memory.
    libc::SYS_brk,
    libc::SYS_mmap,
    libc::SYS_munmap,
    libc::SYS_mremap,
    libc::SYS_mprotect,
    libc::SYS_madvise,
    libc::SYS_membarrier,
    // Threads and their synchronisation.
    libc::SYS_clone,
    libc::SYS_clone3,
    libc::SYS_set_robust_list,
    libc::SYS_set_tid_address,
    libc::SYS_rseq,
    libc::SYS_futex,
    libc::SYS_sched_yield,
    libc::SYS_sched_getaffinity,
    libc::SYS_sched_setaffinity,
    libc::SYS_gettid,
    libc::SYS_getpid,
    libc::SYS_prctl,
    // Signals within the process (Landlock keeps them in it); an abort signals itself.
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sigaltstack,
    libc::SYS_tgkill,
    // Time.
    libc::SYS_clock_gettime,
    libc::SYS_clock_getres,
    libc::SYS_clock_nanosleep,
    libc::SYS_nanosleep,
    libc::SYS_gettimeofday,
    // Descriptors it holds: reading, writing, waiting, closing.
    libc::SYS_read,
    libc::SYS_write,
    libc::SYS_readv,
    libc::SYS_writev,
    libc::SYS_pread64,
    libc::SYS_pwrite64,
    libc::SYS_recvmsg,
    libc::SYS_sendmsg,
    libc::SYS_recvfrom,
    libc::SYS_sendto,
    libc::SYS_shutdown,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_epoll_create1,
    libc::SYS_epoll_ctl,
    libc::SYS_epoll_wait,
    libc::SYS_epoll_pwait,
    libc::SYS_eventfd2,
    libc::SYS_fcntl,
    libc::SYS_dup,
    libc::SYS_dup3,
    libc::SYS_close,
    libc::SYS_close_range,
    libc::SYS_fstat,
    libc::SYS_lseek,
    libc::SYS_getrandom,
    // Who it is (libraries ask).
    libc::SYS_getuid,
    libc::SYS_geteuid,
    libc::SYS_getgid,
    libc::SYS_getegid,
    libc::SYS_uname,
    libc::SYS_prlimit64,
    libc::SYS_getrusage,
    // Ending.
    libc::SYS_exit,
    libc::SYS_exit_group,
];

/// Opening and examining files: Landlock decides which (the system's libraries, `/sys`, the
/// models, the GPU's device files); not in the window's profile, which opens none.
const ALLOWED_FILES: &[libc::c_long] = &[
    libc::SYS_openat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_getdents64,
    libc::SYS_getcwd,
];

/// The GPU (VA-API decoding, Vulkan computing): its device files' control calls, what the
/// drivers measured need besides (AMD RADV and VA-API, NVIDIA 595, Intel ANV), and the scheduling
/// priorities they set for their threads. Not listed although the NVIDIA driver tries them once:
/// `unlink` and `symlink` (Landlock refuses changing files anyway; the driver works without).
const ALLOWED_GPU: &[libc::c_long] = &[
    libc::SYS_ioctl,
    // The NVIDIA driver examines files with the older call (measured).
    libc::SYS_stat,
    libc::SYS_lstat,
    // Intel's Vulkan driver (ANV) keeps buffers in shared memory (measured).
    libc::SYS_memfd_create,
    libc::SYS_ftruncate,
    libc::SYS_sched_get_priority_max,
    libc::SYS_sched_get_priority_min,
    libc::SYS_sched_setscheduler,
    libc::SYS_sched_getscheduler,
    libc::SYS_sched_setparam,
    libc::SYS_sched_getparam,
    libc::SYS_setpriority,
    libc::SYS_getpriority,
];

/// The window: shared memory for the pictures it hands the compositor.
const ALLOWED_WINDOW: &[libc::c_long] = &[
    libc::SYS_memfd_create,
    libc::SYS_ftruncate,
    libc::SYS_fallocate,
];

/// What a helper does, which decides the calls it may make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Calls {
    /// Reads the system's files (Landlock decides which) and computes on the CPU: the embedded
    /// video helper.
    Files,
    /// Also uses the GPU: the video decoder, the local models.
    Gpu,
    /// Shows pictures through the compositor connection it holds; opens no file: the window.
    Window,
}

/// The calls allowed for `calls`; everything else fails (issue #315).
pub fn allowed(calls: Calls) -> Vec<libc::c_long> {
    let mut list = ALLOWED_COMMON.to_vec();
    match calls {
        Calls::Files => list.extend_from_slice(ALLOWED_FILES),
        Calls::Gpu => {
            list.extend_from_slice(ALLOWED_FILES);
            list.extend_from_slice(ALLOWED_GPU);
        }
        Calls::Window => list.extend_from_slice(ALLOWED_WINDOW),
    }
    list
}

/// The variable for the learning mode: calls outside the allow list are made and logged by the
/// kernel (seccomp's log action, in the kernel log) instead of failing – for finding what a GPU
/// driver needs; Landlock and the refusals of sockets stay.
pub const LEARN: &str = "COMMSCRAFT_SECCOMP_LEARN";

/// The system call filter of the helper (seccomp-BPF), an allow list per profile (issue #315):
/// a call outside it fails with ENOSYS, as if the kernel did not have it (libraries then take an
/// older call if there is one); `socket`, `socketpair` and `connect` are in no list, so no
/// socket is opened or connected (the window's connection to the compositor and the channels
/// exist before the filter), and starting programs is in none either.
///
/// In the learning mode ([`LEARN`]) two programs are installed: the allow list logs other calls
/// instead of refusing them, and a second program still refuses sockets and starting programs
/// (the kernel takes the strictest answer of the programs installed).
// `c_long` is `i64` on the 64-bit targets seccompiler knows; the conversion keeps other widths
// compiling.
#[allow(clippy::useless_conversion)]
pub fn programs(calls: Calls, learn: bool) -> Result<Vec<seccompiler::BpfProgram>, String> {
    use seccompiler::{SeccompAction, SeccompFilter, TargetArch};
    let arch = TargetArch::try_from(std::env::consts::ARCH).map_err(|e| e.to_string())?;
    let program = |calls: &[libc::c_long],
                   other: SeccompAction,
                   listed: SeccompAction|
     -> Result<seccompiler::BpfProgram, String> {
        let rules = calls.iter().map(|&n| (i64::from(n), Vec::new())).collect();
        SeccompFilter::new(rules, other, listed, arch)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|e: seccompiler::BackendError| e.to_string())
    };
    let other = if learn {
        SeccompAction::Log
    } else {
        SeccompAction::Errno(libc::ENOSYS as u32)
    };
    let mut programs = vec![program(&allowed(calls), other, SeccompAction::Allow)?];
    if learn {
        programs.push(program(
            &[
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_connect,
                libc::SYS_execve,
                libc::SYS_execveat,
            ],
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
        )?);
    }
    Ok(programs)
}

/// Whether the learning mode is on: [`LEARN`]=1 in the environment, and only in a debug build
/// (issue #361: a release build keeps the full filter whatever its environment says, and says
/// that it ignored the variable).
pub fn learning() -> bool {
    let asked = std::env::var(LEARN).is_ok_and(|v| v.trim() == "1");
    if asked && !cfg!(debug_assertions) {
        eprintln!("system call filter: {LEARN} is ignored in release builds");
        return false;
    }
    if asked {
        eprintln!(
            "system call filter: learning mode ({LEARN}), other calls are logged by the kernel"
        );
    }
    asked
}

/// Applies the filter for `calls` to every thread of this process, for good; the learning mode
/// only as [`learning`] decides.
pub fn apply(calls: Calls) -> Result<(), String> {
    let learn = learning();
    for program in programs(calls, learn)? {
        seccompiler::apply_filter_all_threads(&program).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Applies one program to every thread of this process, for good.
pub fn apply_program(program: &BpfProgram) -> Result<(), String> {
    seccompiler::apply_filter_all_threads(program).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No list has a call that opens a socket or starts a program; the window opens no file and
    /// has no GPU; the lists have no duplicates.
    #[test]
    fn the_lists_keep_out_what_no_helper_needs() {
        for calls in [Calls::Files, Calls::Gpu, Calls::Window] {
            let list = allowed(calls);
            for refused in [
                libc::SYS_socket,
                libc::SYS_socketpair,
                libc::SYS_connect,
                libc::SYS_execve,
                libc::SYS_execveat,
                libc::SYS_ptrace,
                libc::SYS_bpf,
                libc::SYS_io_uring_setup,
                libc::SYS_mount,
            ] {
                assert!(!list.contains(&refused), "{calls:?} allows {refused}");
            }
            let mut sorted = list.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), list.len(), "{calls:?} lists a call twice");
        }
        let window = allowed(Calls::Window);
        assert!(!window.contains(&libc::SYS_openat) && !window.contains(&libc::SYS_ioctl));
        assert!(allowed(Calls::Gpu).contains(&libc::SYS_ioctl));
        assert!(!allowed(Calls::Files).contains(&libc::SYS_ioctl));
        assert_eq!(programs(Calls::Gpu, false).unwrap().len(), 1);
        assert_eq!(programs(Calls::Gpu, true).unwrap().len(), 2);
    }
}
