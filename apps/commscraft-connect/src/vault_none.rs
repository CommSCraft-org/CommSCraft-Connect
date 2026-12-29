//! No keyring on this platform yet (Windows: the Credential Manager is to come): nothing is
//! stored, so the password is asked for at every sign-in; the same functions as `vault`.

use zeroize::Zeroizing;

const NONE: &str = "no keyring on this platform yet: the password is asked for at sign-in";

pub fn store(_: &str, _: &str) -> Result<(), String> {
    Err(NONE.into())
}

pub fn load(_: &str) -> Option<Zeroizing<String>> {
    None
}

pub fn has(_: &str) -> bool {
    false
}

pub fn forget(_: &str) -> Result<(), String> {
    Ok(())
}

pub fn store_oidc(_: &str, _: &str) -> Result<(), String> {
    Err(NONE.into())
}

pub fn load_oidc(_: &str) -> Option<Zeroizing<String>> {
    None
}

pub fn has_oidc(_: &str) -> bool {
    false
}

pub fn forget_oidc(_: &str) -> Result<(), String> {
    Ok(())
}
