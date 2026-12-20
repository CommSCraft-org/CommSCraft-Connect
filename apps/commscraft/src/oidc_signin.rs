//! Sign-in in the system browser at the identity provider a CommsCraft server names (SR-84):
//! tokens for the WebSocket handshake, kept across reconnections, renewed before they expire.
//!
//! - In memory only, unless the user chose "remember": then the refresh token and the device key
//!   go to the keyring (`vault::store_oidc`), rotated refresh tokens replace the stored one.
//! - Order: tokens still good → refresh token (memory, then keyring) → the browser.
//! - The connection is renewed before the token ends (`commscraft_oidc::renew_at`): the server
//!   closes a connection whose token expired.

use crate::vault;
use commscraft_client::signin::{now, Provider};
use commscraft_discovery::wellknown::IdentityProvider;
use commscraft_net::TlsClient;
use commscraft_oidc::{dpop::DeviceKey, stored::Stored, token::Tokens};
use zeroize::Zeroizing;

/// Tokens younger than this are taken as they are for a new connection.
const STILL_GOOD: u64 = 90;

/// The sign-in of this run of the program.
pub struct OidcState {
    pub provider: Provider,
    pub tokens: Tokens,
    /// When the tokens were issued (Unix seconds).
    pub issued: u64,
}

impl std::fmt::Debug for OidcState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcState")
            .field("provider", &self.provider)
            .field("tokens", &self.tokens)
            .finish()
    }
}

impl OidcState {
    /// When to open the next connection (Unix seconds).
    pub fn renew_at(&self) -> u64 {
        commscraft_oidc::renew_at(self.issued, self.tokens.expires_at, now())
    }

    /// The handshake headers for `url` (a fresh proof each time).
    pub fn headers(&self, url: &str) -> Result<Vec<(&'static str, Zeroizing<String>)>, String> {
        commscraft_oidc::handshake_headers(&self.provider.key, &self.tokens.access, url, now())
            .map(Vec::from)
            .map_err(|e| e.to_string())
    }

    /// The server's address book services take the current token (SR-84).
    pub fn publish(&self, account: &str) {
        commscraft_client::web_token::set(&self.tokens.access, &self.provider.key, account);
    }

    /// The server refused the token: the next attempt gets new ones.
    pub fn refused(&mut self) {
        self.tokens.expires_at = 0;
    }
}

/// Where the sign-in came from (for the user's notice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Memory,
    Refreshed,
    Browser,
}

/// Makes sure `state` holds tokens of `idp` good for a new connection.
/// `open` shows the provider's page in the browser; `cancelled` ends the wait.
pub fn ensure(
    tls: &TlsClient,
    account: &str,
    idp: &IdentityProvider,
    remember: bool,
    state: &mut Option<OidcState>,
    open: &mut dyn FnMut(&str) -> Result<(), String>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Source, String> {
    // Another provider than last time (the server's document changed): start over.
    if state.as_ref().is_some_and(|s| s.provider.idp != *idp) {
        *state = None;
    }
    if let Some(s) = state.as_mut() {
        if s.tokens.expires_at > now().saturating_add(STILL_GOOD) {
            return Ok(Source::Memory);
        }
        if let Some(r) = s.tokens.refresh.clone() {
            match s.provider.refresh(tls, &r) {
                Ok(t) => {
                    s.tokens = t;
                    s.issued = now();
                    keep(account, remember, s);
                    return Ok(Source::Refreshed);
                }
                Err(e) => {
                    if crate::session::verbose() {
                        eprintln!("refresh failed ({e}); signing in anew");
                    }
                }
            }
        }
    }
    // The keyring's sign-in, when one is kept and belongs to this provider.
    if state.is_none() && remember {
        if let Some(st) = vault::load_oidc(account).and_then(|s| Stored::from_secret(&s).ok()) {
            if st.issuer == idp.issuer {
                let provider = Provider::discover(tls, idp.clone(), st.key)?;
                match provider.refresh(tls, &st.refresh) {
                    Ok(t) => {
                        let s = OidcState {
                            provider,
                            tokens: t,
                            issued: now(),
                        };
                        keep(account, remember, &s);
                        *state = Some(s);
                        return Ok(Source::Refreshed);
                    }
                    Err(e) => {
                        if crate::session::verbose() {
                            eprintln!("the stored sign-in no longer works ({e})");
                        }
                    }
                }
            }
        }
    }
    // The browser. A new device key for every new sign-in.
    let key = DeviceKey::generate().map_err(|e| e.to_string())?;
    let provider = Provider::discover(tls, idp.clone(), key)?;
    let tokens = provider.browser(tls, open, cancelled)?;
    let s = OidcState {
        provider,
        tokens,
        issued: now(),
    };
    keep(account, remember, &s);
    *state = Some(s);
    Ok(Source::Browser)
}

/// Keeps the refresh token and the key in the keyring when the user asked for it.
fn keep(account: &str, remember: bool, s: &OidcState) {
    let Some(refresh) = s.tokens.refresh.clone() else {
        return;
    };
    if !remember {
        return;
    }
    let Ok(key) = DeviceKey::from_pkcs8(s.provider.key.pkcs8()) else {
        return;
    };
    let st = Stored {
        issuer: s.provider.idp.issuer.clone(),
        refresh,
        key,
    };
    if let Err(e) = vault::store_oidc(account, &st.to_secret()) {
        eprintln!("the sign-in could not be kept in the keyring ({e})");
    }
}

/// Fresh tokens from the refresh token only – never the browser (for the move to a new
/// connection while the user works).
pub fn refresh_only(
    tls: &TlsClient,
    account: &str,
    remember: bool,
    state: &mut Option<OidcState>,
) -> Result<(), String> {
    let s = state.as_mut().ok_or("no sign-in")?;
    let r = s
        .tokens
        .refresh
        .clone()
        .ok_or("the identity provider gave no refresh token")?;
    s.tokens = s.provider.refresh(tls, &r)?;
    s.issued = now();
    keep(account, remember, s);
    Ok(())
}
