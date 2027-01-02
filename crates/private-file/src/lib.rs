//! Private files of the user: configuration, caches (address book, photos, distribution lists)
//! and their directories, opened and replaced one safe way (issue #485, SR-88; earlier work
//! issues #320, #355, #387, #388).
//!
//! - Directories: created 0700; an existing one must be a real directory (not a symbolic link)
//!   owned by this user, and its mode is narrowed to 0700.
//! - Reads: `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, then checked on the opened file (so the
//!   checked object is the one read): a regular file, owned by this user, writable by nobody
//!   else, at most the caller's budget – and never more than that is read, even if the file
//!   grows meanwhile.
//! - Writes: a new 0600 file next to the target (`create_new`, never through a link), synced,
//!   then renamed over the target: readers see the old or the new content, never a part, and a
//!   symbolic link at the target is replaced, not written through.
//!
//! Anything unexpected is no file: the caller treats it as a cache miss.
//!
//! Windows: the same rules with the owner and the access list instead of the modes (module
//! `win`): directories and new files get a protected access list for this user, the system and
//! the administrators; a read checks the opened file's owner and access list; links are never
//! followed (`FILE_FLAG_OPEN_REPARSE_POINT`, Microsoft Learn, CreateFileW: the reparse point
//! itself is opened, so a link is no regular file and refused).

#![warn(missing_docs)]

use std::io::{Read, Write};
use std::path::Path;

/// The operating system's part: file modes, owners and the no-follow flag.
#[cfg(unix)]
pub mod sys {
    use std::fs::{DirBuilder, File, Metadata, OpenOptions};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::Path;

    /// This process's effective user (the owner of every file it creates).
    pub fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// New directories 0700.
    pub fn private_dirs(b: &mut DirBuilder) {
        b.mode(0o700);
    }

    /// A directory: owned by this user, narrowed to 0700 (`created`: made just now, which
    /// changes nothing here).
    pub(crate) fn own_dir(dir: &Path, meta: &Metadata, _created: bool) -> Result<(), String> {
        if meta.uid() != me() {
            return Err(format!("{} belongs to another user", dir.display()));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Reading: never through a link, never blocking on a FIFO.
    pub fn no_follow_read(o: &mut OpenOptions) -> &mut OpenOptions {
        o.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
    }

    /// A new file: 0600, never through a link.
    pub(crate) fn private_new(o: &mut OpenOptions) -> &mut OpenOptions {
        o.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
    }

    /// A new file is private by its mode already.
    pub(crate) fn seal(_: &File) -> std::io::Result<()> {
        Ok(())
    }

    /// An opened file: owned by this user, writable by nobody else.
    pub(crate) fn private(_: &File, meta: &Metadata) -> bool {
        meta.uid() == me() && meta.permissions().mode() & 0o022 == 0
    }

    /// A file for secrets: readable by nobody else either.
    pub(crate) fn secret(_: &File, meta: &Metadata) -> bool {
        meta.permissions().mode() & 0o077 == 0
    }
}

#[cfg(windows)]
mod win;

/// The operating system's part on Windows (see the module documentation).
#[cfg(windows)]
pub mod sys {
    use std::fs::{DirBuilder, File, Metadata, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        READ_CONTROL, WRITE_DAC,
    };

    use super::win;

    /// A new directory gets its access list in [`own_dir`].
    pub fn private_dirs(_: &mut DirBuilder) {}

    /// A directory (no link: opened as itself): private already, or owned by this user and
    /// then given the protected access list, inherited by its contents. `created`: this call
    /// made it, so it may also belong to whom Windows gives what this process creates (the
    /// administrators for an elevated administrator).
    pub(crate) fn own_dir(dir: &Path, _: &Metadata, created: bool) -> Result<(), String> {
        let handle = open_dir(dir, WRITE_DAC).map_err(|e| format!("{}: {e}", dir.display()))?;
        if !handle.metadata().is_ok_and(|m| m.is_dir()) {
            return Err(format!("{} is not a directory", dir.display()));
        }
        // Already private: left as it is (setting the list again would pass it on to every
        // file inside).
        if win::is_private_dir(&handle) {
            return Ok(());
        }
        if !win::is_mine(&handle, created) {
            return Err(format!("{} belongs to another user", dir.display()));
        }
        win::protect(&handle, true).map_err(|e| format!("{}: {e}", dir.display()))
    }

    /// Reading: never through a link (the read access includes `READ_CONTROL` for the check).
    pub fn no_follow_read(o: &mut OpenOptions) -> &mut OpenOptions {
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
    }

    /// A directory opened as itself (a link or junction is not followed), with the right to
    /// read its access list and `extra` rights.
    pub(crate) fn open_dir(dir: &Path, extra: u32) -> std::io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | extra)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
    }

    pub use super::win::{program_files, AdminControl};

    /// A file of the administrators (SR-90), at most `max` bytes, never through a link. Its
    /// directory is checked first: `Ok(None)` when the directory or the file is not there;
    /// an error (fail closed) when the directory is no real directory or others may add,
    /// delete or change entries in it, or when the file is not theirs, others may change it,
    /// it is no regular file or too large. Meant for a place only administrators can create
    /// anything in ([`program_files`]), so a user can neither put a file there nor take the
    /// administrators' away.
    pub fn read_administrators_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
        let fail = |what: &str| format!("{}: {what}", path.display());
        let dir = path.parent().ok_or_else(|| fail("no directory"))?;
        let dir_handle = match open_dir(dir, 0) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(fail(&e.to_string())),
        };
        // A link or junction in place of the directory is not the administrators' directory.
        if !dir_handle.metadata().is_ok_and(|m| m.is_dir())
            || win::admin_control(&dir_handle, true) != AdminControl::Only
        {
            return Err(fail(
                "its directory is not the administrators' alone (others may change it)",
            ));
        }
        let file = match no_follow_read(OpenOptions::new().read(true)).open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(fail(&e.to_string())),
        };
        match win::admin_control(&file, false) {
            AdminControl::Only => {}
            AdminControl::NotTheirs => {
                return Err(fail(
                    "not owned by the administrators or the system (icacls FILE /setowner *S-1-5-32-544)",
                ))
            }
            AdminControl::Shared => return Err(fail("others may change it")),
        }
        let meta = file.metadata().map_err(|e| fail(&e.to_string()))?;
        if !meta.is_file() {
            return Err(fail("not a regular file"));
        }
        if meta.len() > max {
            return Err(fail("too large"));
        }
        super::read_open(file, meta, max)
            .map(|(data, _)| Some(data))
            .ok_or_else(|| fail("too large or unreadable"))
    }

    /// A new file, never through a link, with the right to set its access list ([`seal`]).
    /// Not shared: nobody else may open it before [`seal`] (rights granted to an open handle
    /// are not taken back).
    pub(crate) fn private_new(o: &mut OpenOptions) -> &mut OpenOptions {
        o.access_mode(GENERIC_WRITE | READ_CONTROL | WRITE_DAC)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
    }

    /// A new file (from [`private_new`]): the protected access list, before anything is
    /// written.
    pub(crate) fn seal(file: &File) -> std::io::Result<()> {
        win::protect(file, false)
    }

    /// An opened file: owned by this user (or the system, the administrators), its access list
    /// admitting nobody else.
    pub(crate) fn private(file: &File, _: &Metadata) -> bool {
        win::is_private(file)
    }

    /// A file for secrets: checked by [`private`] already, whose access list rules out
    /// readers as well as writers.
    pub(crate) fn secret(_: &File, _: &Metadata) -> bool {
        true
    }
}

/// Creates `dir` (and its parents, 0700) or checks the existing one.
pub fn ensure_dir(dir: &Path) -> Result<(), String> {
    // The directory itself on its own, to know whether this call made it; its parents only
    // when they are missing.
    let mut b = std::fs::DirBuilder::new();
    sys::private_dirs(&mut b);
    let mut made = b.create(dir);
    if let (Err(e), Some(parent)) = (&made, dir.parent()) {
        if e.kind() == std::io::ErrorKind::NotFound {
            make_dirs(parent).map_err(|e| e.to_string())?;
            made = b.create(dir);
        }
    }
    let created = match made {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.to_string()),
    };
    // Not followed: a symbolic link in place of the directory is refused (issue #320).
    let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    sys::own_dir(dir, &meta, created)
}

/// Opens `path` for reading as described above; `None` for anything else.
fn open_checked(path: &Path, max: u64) -> Option<(std::fs::File, std::fs::Metadata)> {
    let file = sys::no_follow_read(std::fs::OpenOptions::new().read(true))
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    let ok = meta.is_file() && sys::private(&file, &meta) && meta.len() <= max;
    ok.then_some((file, meta))
}

/// The content of a private file of at most `max` octets, with its metadata (for its age).
pub fn read_with_meta(path: &Path, max: u64) -> Option<(Vec<u8>, std::fs::Metadata)> {
    let (file, meta) = open_checked(path, max)?;
    read_open(file, meta, max)
}

/// Reads an opened, checked file whole, never past `max` even if it grows.
fn read_open(
    file: std::fs::File,
    meta: std::fs::Metadata,
    max: u64,
) -> Option<(Vec<u8>, std::fs::Metadata)> {
    let mut data = Vec::with_capacity(usize::try_from(meta.len()).ok()?);
    file.take(max.saturating_add(1))
        .read_to_end(&mut data)
        .ok()?;
    (data.len() as u64 <= max).then_some((data, meta))
}

/// The content of a private file of at most `max` octets.
pub fn read(path: &Path, max: u64) -> Option<Vec<u8>> {
    read_with_meta(path, max).map(|(d, _)| d)
}

/// The content of a file for secrets (keys): a private file of at most `max` octets that
/// nobody else can read either (checked before a byte is read).
pub fn read_secret(path: &Path, max: u64) -> Option<Vec<u8>> {
    let (file, meta) = open_checked(path, max)?;
    if !sys::secret(&file, &meta) {
        return None;
    }
    read_open(file, meta, max).map(|(d, _)| d)
}

/// The text of a private file of at most `max` octets (UTF-8).
pub fn read_text(path: &Path, max: u64) -> Option<String> {
    String::from_utf8(read(path, max)?).ok()
}

/// Whether `path` is a private file this module would read (no content is read).
pub fn exists(path: &Path, max: u64) -> bool {
    open_checked(path, max).is_some()
}

/// Creates `dir` and its parents where missing, new ones private (0700; on Windows they
/// inherit), without narrowing an existing folder the user may have picked.
pub fn make_dirs(dir: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    sys::private_dirs(&mut b);
    b.create(dir)
}

/// Creates the new private file `path` (0600, or the protected access list on Windows,
/// before anything is written), never through a link; an existing file or link is an error.
pub fn create_new(path: &Path) -> std::io::Result<std::fs::File> {
    let file =
        sys::private_new(std::fs::OpenOptions::new().write(true).create_new(true)).open(path)?;
    sys::seal(&file)?;
    Ok(file)
}

/// Replaces `path` with `data` atomically (see the module documentation); the directory is
/// created or checked first.
pub fn replace(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("no directory"))?;
    ensure_dir(dir).map_err(std::io::Error::other)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| std::io::Error::other("no file name"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp = dir.join(format!(".{name}.{}.{nanos}.tmp", std::process::id()));
    let written = create_new(&tmp)
        .and_then(|mut f| {
            f.write_all(data)?;
            f.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

/// A fresh temporary directory for a test.
#[cfg(test)]
fn temp(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("cc-private-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

// The fixtures make Unix modes, links and FIFOs.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// SR-88: directories are made 0700 (an existing wider one is narrowed); a symbolic link
    /// or a file in place of the directory is refused.
    #[test]
    fn directories_are_private_and_real() {
        let base = temp("dir");
        let d = base.join("a/b");
        ensure_dir(&d).unwrap();
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_dir(&d).unwrap();
        assert_eq!(
            std::fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let link = base.join("link");
        std::os::unix::fs::symlink(&d, &link).unwrap();
        assert!(ensure_dir(&link).is_err());
        let file = base.join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(ensure_dir(&file).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SR-88: a replaced file is 0600 with the new content; a symbolic link at the target is
    /// replaced, the file it pointed to stays untouched.
    #[test]
    fn replacing_never_writes_through_a_link() {
        let base = temp("replace");
        let target = base.join("c/cache.bin");
        replace(&target, b"one").unwrap();
        replace(&target, b"two").unwrap();
        assert_eq!(read(&target, 16).unwrap(), b"two");
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let victim = base.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        let linked = base.join("c/linked.bin");
        std::os::unix::fs::symlink(&victim, &linked).unwrap();
        replace(&linked, b"new").unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(!std::fs::symlink_metadata(&linked)
            .unwrap()
            .file_type()
            .is_symlink());
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(base.join("c"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(left.is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// SR-88: reads refuse links, directories, FIFOs, files writable by others and files over
    /// the budget; a file at the budget is read whole.
    #[test]
    fn reads_take_only_bounded_private_regular_files() {
        let base = temp("read");
        ensure_dir(&base).unwrap();
        let f = base.join("f");
        replace(&f, &[7u8; 64]).unwrap();
        assert_eq!(read(&f, 64).unwrap().len(), 64);
        assert!(read(&f, 63).is_none());
        assert!(exists(&f, 64) && !exists(&f, 63));
        let link = base.join("l");
        std::os::unix::fs::symlink(&f, &link).unwrap();
        assert!(read(&link, 64).is_none());
        assert!(read(&base, 64).is_none());
        let open = base.join("open");
        std::fs::write(&open, b"x").unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(read(&open, 64).is_none());
        let fifo = base.join("fifo");
        // mkfifo(1): rustix has no mknodat on macOS.
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        // O_NONBLOCK: opening a FIFO without a writer does not hang; it is no regular file.
        assert!(read(&fifo, 64).is_none());
        assert!(read(&base.join("missing"), 64).is_none());
        assert_eq!(read_text(&f, 64).as_deref(), Some(&"\u{7}".repeat(64)[..]));
        let _ = std::fs::remove_dir_all(&base);
    }
}

// Windows: the access lists this crate sets and checks (`icacls` changes one from outside).
#[cfg(test)]
#[cfg(windows)]
mod windows_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn grant_everyone(path: &Path, right: &str) {
        // S-1-1-0: Everyone.
        let ok = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", &format!("*S-1-1-0:{right}")])
            .output()
            .unwrap()
            .status
            .success();
        assert!(ok, "icacls");
    }

    /// SR-90 on Windows: the Program Files known folder is an absolute directory that the
    /// administrators alone may change (TrustedInstaller owns it; the passed-on `CREATOR
    /// OWNER` entry does not count for it).
    #[test]
    fn program_files_is_the_administrators() {
        let dir = sys::program_files().unwrap();
        assert!(dir.is_absolute() && dir.is_dir(), "{}", dir.display());
        let handle = sys::open_dir(&dir, 0).unwrap();
        assert_eq!(win::admin_control(&handle, true), sys::AdminControl::Only);
    }

    /// SR-88 on Windows: what this crate writes is private and read back; a file another
    /// account may read or write is no private file; a directory that admits others is given
    /// the protected list again.
    #[test]
    fn access_lists_admit_only_the_user() {
        let base = temp("acl");
        let f = base.join("d").join("f");
        replace(&f, b"one").unwrap();
        assert_eq!(read(&f, 64).as_deref(), Some(&b"one"[..]));
        assert_eq!(read_secret(&f, 64).as_deref(), Some(&b"one"[..]));
        grant_everyone(&f, "R");
        assert!(read(&f, 64).is_none(), "readable by everyone");
        assert!(read_secret(&f, 64).is_none());
        // A refresh replaces the file with a private one.
        replace(&f, b"two").unwrap();
        assert_eq!(read(&f, 64).as_deref(), Some(&b"two"[..]));
        // A directory opened up from outside is narrowed again, and its new files inherit.
        let dir = base.join("d");
        // Environment: an elevated administrator whose new files belong to the
        // administrators (Windows' default for such a process; not so on the CI runners,
        // whose account owns what it creates) may not take such a directory over later: it
        // is refused (fail closed), and the rest of this test does not apply.
        let ours = sys::open_dir(&dir, 0).is_ok_and(|h| win::is_mine(&h, false));
        grant_everyone(&dir, "(OI)(CI)F");
        if !ours {
            assert!(
                std::env::var_os("CI").is_none(),
                "the runner owns what it creates"
            );
            let refused = ensure_dir(&dir).unwrap_err();
            assert!(refused.contains("belongs to another user"), "{refused}");
            eprintln!("left out: new files belong to the administrators here (refused: {refused})");
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        ensure_dir(&dir).unwrap();
        let g = dir.join("g");
        std::fs::write(&g, b"x").unwrap();
        assert_eq!(read(&g, 64).as_deref(), Some(&b"x"[..]));
        // A grant only passed on to new contents is cleared too.
        grant_everyone(&dir, "(OI)(CI)(IO)F");
        ensure_dir(&dir).unwrap();
        let h = dir.join("h");
        std::fs::write(&h, b"y").unwrap();
        assert_eq!(read(&h, 64).as_deref(), Some(&b"y"[..]));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Makes `sid` the owner of `path`; `false` when the account may not (not elevated).
    fn set_owner(path: &Path, sid: &str) -> bool {
        std::process::Command::new("icacls")
            .arg(path)
            .args(["/setowner", sid])
            .output()
            .unwrap()
            .status
            .success()
    }

    /// SR-88 on Windows: a directory this call makes is taken, also when Windows gives it to
    /// the administrators (an elevated administrator's process creates as them); one that
    /// already belonged to the administrators or to the system is not. Changing the owners
    /// needs an elevated account: without one only the first part is checked.
    #[test]
    fn only_a_directory_made_now_may_belong_to_the_administrators() {
        let base = temp("owner");
        let made = base.join("made");
        ensure_dir(&made).unwrap();
        assert!(
            sys::open_dir(&made, 0).is_ok_and(|h| win::is_private_dir(&h)),
            "made now"
        );
        for (name, sid) in [("admins", "*S-1-5-32-544"), ("system", "*S-1-5-18")] {
            let dir = base.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            grant_everyone(&dir, "(OI)(CI)F");
            if !set_owner(&dir, sid) {
                eprintln!("not elevated: the owner of an existing directory is not changed");
                break;
            }
            assert!(ensure_dir(&dir).is_err(), "an existing directory of {name}");
        }
        // Back to the inherited lists, so the directories can be removed.
        let _ = std::process::Command::new("icacls")
            .arg(&base)
            .args(["/reset", "/T"])
            .output();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Links are never followed on Windows either (where the account may make them).
    #[test]
    fn links_are_refused() {
        let base = temp("link");
        let f = base.join("f");
        replace(&f, b"x").unwrap();
        let link = base.join("l");
        if std::os::windows::fs::symlink_file(&f, &link).is_err() {
            return;
        }
        assert!(read(&link, 64).is_none());
        let _ = std::fs::remove_dir_all(&base);
    }
}
