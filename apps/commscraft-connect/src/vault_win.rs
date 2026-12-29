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
//! the user's logon secret (DPAPI). The secret read is held in zeroized memory; a refusing store
//! only means the password is asked for. The password never goes to a file of our own.

use std::collections::HashMap;
use std::sync::Arc;

use keyring_core::api::CredentialStoreApi;
use zeroize::Zeroizing;

const PREFIX: &str = "CommSCraft Connect";

fn entry(kind: &'static str, account: &str) -> Result<keyring_core::Entry, String> {
    let target = format!("{PREFIX}/{kind}/{account}");
    let store: Arc<windows_native_keyring_store::Store> =
        windows_native_keyring_store::Store::new().map_err(|e| e.to_string())?;
    let mods = HashMap::from([("target", target.as_str()), ("persistence", "Local")]);
    // The target names the credential; service and user are not used when a target is given.
    store
        .build(PREFIX, account, Some(&mods))
        .map_err(|e| e.to_string())
}

fn put(kind: &'static str, account: &str, secret: &str) -> Result<(), String> {
    entry(kind, account)?
        .set_password(secret)
        .map_err(|e| e.to_string())
}

fn get(kind: &'static str, account: &str) -> Option<Zeroizing<String>> {
    entry(kind, account)
        .ok()?
        .get_password()
        .ok()
        .map(Zeroizing::new)
}

fn exists(kind: &'static str, account: &str) -> bool {
    entry(kind, account).is_ok_and(|e| e.get_attributes().is_ok())
}

fn remove(kind: &'static str, account: &str) -> Result<(), String> {
    match entry(kind, account)?.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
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
    #[test]
    fn a_password_is_kept_locally_and_removed() {
        let account = format!("sip:vault-test-{}@example.test", std::process::id());
        assert!(!has(&account));
        store(&account, "s3cret pässword").unwrap();
        assert!(has(&account));
        assert!(
            !has_oidc(&account),
            "the password is not an identity provider sign-in"
        );
        assert_eq!(load(&account).unwrap().as_str(), "s3cret pässword");
        let attrs = entry("password", &account)
            .unwrap()
            .get_attributes()
            .unwrap();
        assert_eq!(attrs.get("persistence").map(String::as_str), Some("Local"));
        store(&account, "replaced").unwrap();
        assert_eq!(load(&account).unwrap().as_str(), "replaced");
        forget(&account).unwrap();
        assert!(!has(&account));
        assert!(load(&account).is_none());
        forget(&account).unwrap();

        store_oidc(&account, "{\"refresh\":\"r\"}").unwrap();
        assert!(has_oidc(&account) && !has(&account));
        forget_oidc(&account).unwrap();
        assert!(!has_oidc(&account));
    }
}
