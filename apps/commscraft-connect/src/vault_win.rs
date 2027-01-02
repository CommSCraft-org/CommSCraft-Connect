//! The password in the Windows Credential Manager, only when the user asks for it ("remember
//! the password"): a generic credential per sign-in address, through `keyring-core` and
//! `windows-native-keyring-store` (`CredWriteW`, `CredReadW`, `CredDeleteW`; the same functions
//! as `vault` on Linux).
//!
//! Security by design, as on Linux: nothing is stored without the user's choice and only after a
//! successful sign-in; one credential per address (`CommSCraft Connect/password/<address>`, the
//! identity provider sign-in under `CommSCraft Connect/oidc/<address>`, so it is never taken for
//! a password); persistence `Local` – kept on this computer for this user, not roaming with the
//! profile to other computers (the store's default `Enterprise` would); Windows encrypts it with
//! the user's logon secret (DPAPI). The secret is kept as UTF-8 bytes, in parts of 2560 bytes
//! when it is longer (`…#1` …); what is read is held in zeroized memory; a refusing store
//! only means the password is asked for. The password never goes to a file of our own.

use std::collections::HashMap;
use std::sync::Arc;

use keyring_core::api::CredentialStoreApi;
use zeroize::Zeroizing;

const PREFIX: &str = "CommSCraft Connect";
/// The most the Credential Manager keeps in one credential (`CRED_MAX_CREDENTIAL_BLOB_SIZE`).
const PART: usize = 2560;
/// Parts of one secret at most (20 KiB: a refresh token with the device key fits many times).
const PARTS: usize = 8;

/// The credential of part `part` of a secret: the first under the plain target, the others
/// under `…#1` to `…#7`.
fn entry(kind: &'static str, account: &str, part: usize) -> Result<keyring_core::Entry, String> {
    let target = match part {
        0 => format!("{PREFIX}/{kind}/{account}"),
        n => format!("{PREFIX}/{kind}/{account}#{n}"),
    };
    let store: Arc<windows_native_keyring_store::Store> =
        windows_native_keyring_store::Store::new().map_err(|e| e.to_string())?;
    let mods = HashMap::from([("target", target.as_str()), ("persistence", "Local")]);
    // The target names the credential; service and user are not used when a target is given.
    store
        .build(PREFIX, account, Some(&mods))
        .map_err(|e| e.to_string())
}

fn delete(kind: &'static str, account: &str, part: usize) -> Result<(), String> {
    match entry(kind, account, part)?.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

/// The secret as UTF-8 bytes in as many parts as it needs (a refresh token can be longer than
/// one credential holds); parts left from a longer earlier secret are removed.
fn put(kind: &'static str, account: &str, secret: &str) -> Result<(), String> {
    let parts: Vec<&[u8]> = secret.as_bytes().chunks(PART).collect();
    if parts.is_empty() {
        return Err("an empty secret is not stored".into());
    }
    if parts.len() > PARTS {
        return Err(format!("the secret is longer than {} bytes", PART * PARTS));
    }
    for (i, part) in parts.iter().enumerate() {
        entry(kind, account, i)?
            .set_secret(part)
            .map_err(|e| e.to_string())?;
    }
    for i in parts.len()..PARTS {
        delete(kind, account, i)?;
    }
    Ok(())
}

/// The parts read back in order, each wiped once copied; the text is checked as UTF-8 in
/// place, so no unwiped copy of the secret is left.
fn get(kind: &'static str, account: &str) -> Option<Zeroizing<String>> {
    let mut all = Zeroizing::new(Vec::new());
    for i in 0..PARTS {
        match entry(kind, account, i).ok()?.get_secret() {
            Ok(part) => all.extend_from_slice(&Zeroizing::new(part)),
            Err(keyring_core::Error::NoEntry) if i > 0 => break,
            Err(_) => return None,
        }
    }
    let text = std::str::from_utf8(&all).ok()?;
    Some(Zeroizing::new(text.to_string()))
}

fn exists(kind: &'static str, account: &str) -> bool {
    entry(kind, account, 0).is_ok_and(|e| e.get_attributes().is_ok())
}

fn remove(kind: &'static str, account: &str) -> Result<(), String> {
    (0..PARTS).try_for_each(|i| delete(kind, account, i))
}

/// Stores the password of a sign-in address (replacing an earlier one).
pub fn store(account: &str, password: &str) -> Result<(), String> {
    put("password", account, password)
}

/// The stored password of a sign-in address, if there is one.
pub fn load(account: &str) -> Option<Zeroizing<String>> {
    get("password", account)
}

/// Whether a password is stored for a sign-in address (no secret is returned).
pub fn has(account: &str) -> bool {
    exists("password", account)
}

/// Removes the stored password of a sign-in address.
pub fn forget(account: &str) -> Result<(), String> {
    remove("password", account)
}

/// Stores (or replaces) the identity provider sign-in of an address (SR-84).
pub fn store_oidc(account: &str, secret: &str) -> Result<(), String> {
    put("oidc", account, secret)
}

/// The stored identity provider sign-in of an address, if there is one.
pub fn load_oidc(account: &str) -> Option<Zeroizing<String>> {
    get("oidc", account)
}

/// Whether an identity provider sign-in is stored for an address (no secret is returned).
pub fn has_oidc(account: &str) -> bool {
    exists("oidc", account)
}

/// Removes the stored identity provider sign-in of an address.
pub fn forget_oidc(account: &str) -> Result<(), String> {
    remove("oidc", account)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Credential Manager of the account running the tests: stored, read, kept apart from
    /// the identity provider sign-in, stored locally (not roaming), removed (twice is fine).
    ///
    /// Environment: the Credential Manager needs a logon session with the user's logon secret
    /// (DPAPI). A session signed in by key, as over SSH, has none: Windows answers
    /// `ERROR_NO_SUCH_LOGON_SESSION`. There the test says so and leaves the rest out; on the CI
    /// runners (`CI` set) it must run.
    #[test]
    fn a_password_is_kept_locally_and_removed() {
        let probe = format!("sip:vault-probe-{}@example.test", std::process::id());
        if let Err(e) = store(&probe, "probe") {
            assert!(
                e.contains("ERROR_NO_SUCH_LOGON_SESSION") && std::env::var_os("CI").is_none(),
                "{e}"
            );
            eprintln!("left out: no logon session with a logon secret ({e})");
            return;
        }
        assert_eq!(forget(&probe), Ok(()));
        let account = format!("sip:vault-test-{}@example.test", std::process::id());
        // Test secrets made at run time (none is written into the source): a non-ASCII one
        // and its replacement.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let first: String = nanos
            .to_string()
            .chars()
            .chain(char::from_u32(0xE4))
            .collect();
        let second = nanos.wrapping_add(1).to_string();
        assert!(!has(&account));
        store(&account, &first).unwrap();
        assert!(has(&account));
        assert!(
            !has_oidc(&account),
            "the password is not an identity provider sign-in"
        );
        assert_eq!(load(&account).unwrap().as_str(), first);
        let attrs = entry("password", &account, 0)
            .unwrap()
            .get_attributes()
            .unwrap();
        assert_eq!(attrs.get("persistence").map(String::as_str), Some("Local"));
        store(&account, &second).unwrap();
        assert_eq!(load(&account).unwrap().as_str(), second);
        forget(&account).unwrap();
        assert!(!has(&account));
        assert!(load(&account).is_none());
        forget(&account).unwrap();

        // An identity provider sign-in longer than one credential holds: in three parts, then
        // replaced by a short one (the parts left over go).
        let long: String = "a refresh token ".repeat(400);
        store_oidc(&account, &long).unwrap();
        assert_eq!(load_oidc(&account).unwrap().as_str(), long);
        assert!(
            exists("oidc", &account)
                && entry("oidc", &account, 2).unwrap().get_attributes().is_ok()
        );
        store_oidc(&account, "{\"refresh\":\"r\"}").unwrap();
        assert_eq!(load_oidc(&account).unwrap().as_str(), "{\"refresh\":\"r\"}");
        assert!(entry("oidc", &account, 1)
            .unwrap()
            .get_attributes()
            .is_err());
        assert!(has_oidc(&account) && !has(&account));
        forget_oidc(&account).unwrap();
        assert!(!has_oidc(&account));

        assert!(
            store_oidc(&account, &"x".repeat(PART * PARTS + 1)).is_err(),
            "too long"
        );
        assert!(!has_oidc(&account));
    }
}
