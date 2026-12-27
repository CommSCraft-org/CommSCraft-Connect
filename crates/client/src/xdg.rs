//! Where CommSCraft keeps its files: the XDG Base Directory Specification 0.8 (`$XDG_CONFIG_HOME`,
//! `$XDG_CACHE_HOME`, `$XDG_DATA_HOME` with their default `~/.config`, `~/.cache`,
//! `~/.local/share`), and in each a folder `CommSCraft-Connect`, so the files are easy to find
//! (owner's rule). Earlier versions used `CommSCraft` and before that `commscraft`; such a
//! folder is renamed once when `CommSCraft-Connect` does not exist yet. The same holds for the
//! subfolders in the user's download, videos and documents folders ([`subfolder`]).
//!
//! Windows: the profile's folders instead – `%APPDATA%` for the configuration, `%LOCALAPPDATA%`
//! for the cache and the data (keys stay on this computer) – whose inherited access list admits
//! only the user, the system and administrators (SR-88); `HOME` and `$XDG_*` are not used there,
//! since they may point anywhere.

use std::path::{Path, PathBuf};

/// The folder name inside every XDG directory.
pub const FOLDER: &str = "CommSCraft-Connect";
/// The folder names of earlier versions, the newest first.
const OLD_FOLDERS: [&str; 2] = ["CommSCraft", "commscraft"];

/// The kind of directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Configuration.
    Config,
    /// Cache.
    Cache,
    /// Data.
    Data,
}

#[cfg(not(windows))]
impl Kind {
    fn var(self) -> &'static str {
        match self {
            Kind::Config => "XDG_CONFIG_HOME",
            Kind::Cache => "XDG_CACHE_HOME",
            Kind::Data => "XDG_DATA_HOME",
        }
    }

    fn default_under_home(self) -> &'static str {
        match self {
            Kind::Config => ".config",
            Kind::Cache => ".cache",
            Kind::Data => ".local/share",
        }
    }
}

/// The base directory of a kind; a relative `$XDG_*` is ignored (the specification: "invalid").
#[cfg(not(windows))]
fn base(kind: Kind) -> Option<PathBuf> {
    std::env::var_os(kind.var())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| home().map(|h| h.join(kind.default_under_home())))
}

/// The profile folder of a kind (an absolute path only).
#[cfg(windows)]
fn base(kind: Kind) -> Option<PathBuf> {
    let var = match kind {
        Kind::Config => "APPDATA",
        Kind::Cache | Kind::Data => "LOCALAPPDATA",
    };
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// The user's home folder: `HOME`, on Windows the profile (`USERPROFILE`); an absolute path
/// only.
pub fn home() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// `<parent>/CommSCraft-Connect` in a user folder (downloads, videos, documents), after moving
/// a folder of earlier versions there.
pub fn subfolder(parent: &Path) -> PathBuf {
    migrate(parent);
    parent.join(FOLDER)
}

/// `<base>/CommSCraft-Connect`, after moving a folder of earlier versions there.
pub fn dir(kind: Kind) -> Option<PathBuf> {
    let base = base(kind)?;
    migrate(&base);
    Some(base.join(FOLDER))
}

/// Renames the newest folder of earlier versions to `<base>/CommSCraft-Connect` once (a real
/// folder only, no link; an existing new folder is never replaced).
fn migrate(base: &Path) {
    let new = base.join(FOLDER);
    if std::fs::symlink_metadata(&new).is_ok() {
        return;
    }
    let is_dir = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if let Some(old) = OLD_FOLDERS.iter().map(|o| base.join(o)).find(|o| is_dir(o)) {
        let _ = std::fs::rename(&old, &new);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_folder_is_moved_once() {
        let base = std::env::temp_dir().join(format!("cs-xdg-{}", std::process::id()));
        for old in OLD_FOLDERS {
            let _ = std::fs::remove_dir_all(&base);
            std::fs::create_dir_all(base.join(old)).unwrap();
            std::fs::write(base.join(old).join("desktop.conf"), "x").unwrap();
            migrate(&base);
            assert!(base.join(FOLDER).join("desktop.conf").exists(), "{old}");
            assert!(!base.join(old).exists(), "{old}");
            // An existing new folder is never replaced.
            std::fs::create_dir_all(base.join(old)).unwrap();
            migrate(&base);
            assert!(base.join(old).exists());
            assert!(base.join(FOLDER).join("desktop.conf").exists());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The newest earlier folder wins; a link is never moved; a user folder's subfolder moves
    /// the same way.
    #[cfg(unix)]
    #[test]
    fn the_newest_old_folder_moves_and_links_stay() {
        let base = std::env::temp_dir().join(format!("cs-xdg-new-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for old in OLD_FOLDERS {
            std::fs::create_dir_all(base.join(old)).unwrap();
            std::fs::write(base.join(old).join(old), "x").unwrap();
        }
        // A file system that folds case (macOS by default) holds one folder for both names.
        let folds = base.join("COMMSCRAFT").exists();
        assert_eq!(subfolder(&base), base.join(FOLDER));
        assert!(base.join(FOLDER).join("CommSCraft").exists());
        assert!(
            folds || base.join("commscraft").exists(),
            "the older one stays"
        );
        let links = std::env::temp_dir().join(format!("cs-xdg-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&links);
        std::fs::create_dir_all(&links).unwrap();
        std::os::unix::fs::symlink(&base, links.join("CommSCraft")).unwrap();
        migrate(&links);
        assert!(!links.join(FOLDER).exists(), "a link is not moved");
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&links);
    }
}
