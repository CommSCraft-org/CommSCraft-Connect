//! The member state of end-to-end encrypted meetings on disk (SR-102): one file per account,
//! `$XDG_DATA_HOME/CommSCraft-Connect/e2ee/<SHA-384 of the SIP URI>.member`, written 0600
//! through [`crate::private_file`]. It holds the member's private key, so it is read only if
//! nobody but this user may read it; anything unexpected is no file, and the client makes a
//! new key (members then see a changed key and are warned).

use std::path::{Path, PathBuf};

use commscraft_e2ee::store::{Member, MAX_FILE};
use sha2::{Digest, Sha384};

/// The file of the account `sip_uri` below `dir`.
pub fn path_in(dir: &Path, sip_uri: &str) -> PathBuf {
    let digest = Sha384::digest(sip_uri.to_ascii_lowercase().as_bytes());
    let name: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    dir.join(format!("{name}.member"))
}

/// The directory in the user's data directory.
pub fn dir() -> Option<PathBuf> {
    crate::xdg::dir(crate::xdg::Kind::Data).map(|d| d.join("e2ee"))
}

/// The stored member, if its file is private and well formed.
pub fn load(path: &Path) -> Option<Member> {
    let (data, meta) = crate::private_file::read_with_meta(path, MAX_FILE as u64)?;
    let data = zeroize::Zeroizing::new(data);
    if !crate::private_file::sys::secret(&meta) {
        return None;
    }
    Member::decode(&data).ok()
}

/// The stored member, or a new one (written at once, so the key stays the same).
pub fn load_or_create(path: &Path) -> Result<Member, String> {
    if let Some(m) = load(path) {
        return Ok(m);
    }
    let m = Member::generate().map_err(|e| e.to_string())?;
    save(path, &m)?;
    Ok(m)
}

pub fn save(path: &Path, member: &Member) -> Result<(), String> {
    crate::private_file::replace(path, &member.encode()).map_err(|e| e.to_string())
}

// The fixtures set Unix modes.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_member_file_is_private_and_kept() {
        let dir = std::env::temp_dir().join(format!("cc-e2ee-member-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = path_in(&dir, "sip:Alice@example.com");
        assert_eq!(p, path_in(&dir, "sip:alice@example.com"));
        assert_ne!(p, path_in(&dir, "sip:bob@example.com"));
        let a = load_or_create(&p).unwrap();
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(load_or_create(&p).unwrap().public, a.public);
        // Readable by the group: not used, a new key is made.
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load(&p).is_none());
        assert_ne!(load_or_create(&p).unwrap().public, a.public);
        std::fs::write(&p, b"junk").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load(&p).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
