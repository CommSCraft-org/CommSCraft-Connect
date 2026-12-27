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
//! Windows has no file modes or owner IDs in the standard library: there the files live in the
//! user's profile (`%APPDATA%`, `%LOCALAPPDATA%`), whose access list admits only the user, the
//! system and administrators and is inherited by what is created in it (Microsoft Learn,
//! "Access control lists", inheritance of ACEs); links are never followed
//! (`FILE_FLAG_OPEN_REPARSE_POINT`, Microsoft Learn, CreateFileW: the reparse point itself is
//! opened, so a link is no regular file and refused). Owner checks need the Win32 security API
//! and are left out there (no `unsafe` of our own); what stays is in docs/security.md (SR-88).

use std::io::{Read, Write};
use std::path::Path;

/// The operating system's part: file modes, owners and the no-follow flag.
#[cfg(unix)]
pub mod sys {
    use std::fs::{DirBuilder, Metadata, OpenOptions};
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

    /// An existing directory: owned by this user, narrowed to 0700.
    pub fn own_dir(dir: &Path, meta: &Metadata) -> Result<(), String> {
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
    pub fn private_new(o: &mut OpenOptions) -> &mut OpenOptions {
        o.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
    }

    /// An opened file: owned by this user, writable by nobody else.
    pub fn private(meta: &Metadata) -> bool {
        meta.uid() == me() && meta.permissions().mode() & 0o022 == 0
    }

    /// A file for secrets: readable by nobody else either.
    pub fn secret(meta: &Metadata) -> bool {
        meta.permissions().mode() & 0o077 == 0
    }
}

/// The operating system's part on Windows (see the module documentation).
#[cfg(windows)]
pub mod sys {
    use std::fs::{DirBuilder, Metadata, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    /// CreateFileW: open the reparse point (link, junction) itself, not what it points to.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    /// The profile's inherited access list makes new directories private.
    pub fn private_dirs(_: &mut DirBuilder) {}

    pub fn own_dir(_: &Path, _: &Metadata) -> Result<(), String> {
        Ok(())
    }

    pub fn no_follow_read(o: &mut OpenOptions) -> &mut OpenOptions {
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
    }

    pub fn private_new(o: &mut OpenOptions) -> &mut OpenOptions {
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
    }

    /// A link opened as itself is no regular file (`is_file` refuses it already).
    pub fn private(meta: &Metadata) -> bool {
        !meta.file_type().is_symlink()
    }

    pub fn secret(meta: &Metadata) -> bool {
        private(meta)
    }
}

/// Creates `dir` (and its parents, 0700) or checks the existing one.
pub fn ensure_dir(dir: &Path) -> Result<(), String> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    sys::private_dirs(&mut b);
    b.create(dir).map_err(|e| e.to_string())?;
    // Not followed: a symbolic link in place of the directory is refused (issue #320).
    let meta = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if !meta.is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    sys::own_dir(dir, &meta)
}

/// Opens `path` for reading as described above; `None` for anything else.
fn open_checked(path: &Path, max: u64) -> Option<(std::fs::File, std::fs::Metadata)> {
    let file = sys::no_follow_read(std::fs::OpenOptions::new().read(true))
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    let ok = meta.is_file() && sys::private(&meta) && meta.len() <= max;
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
    if !sys::secret(&meta) {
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
    let written = sys::private_new(std::fs::OpenOptions::new().write(true).create_new(true))
        .open(&tmp)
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

// The fixtures make Unix modes, links and FIFOs.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("cc-private-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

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
