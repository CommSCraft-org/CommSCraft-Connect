//! Sign-in in the system browser at the identity provider a CommsCraft server names (SR-84):
//! tokens for the WebSocket handshake, kept across reconnections, renewed before they expire.
//!
//! - In memory only, unless the user chose "remember": then the refresh token and the device key
//!   go to the keyring (`vault::store_oidc`), rotated refresh tokens replace the stored one.
//! - The choice is one [`Retention`] shared by the window and the session worker: "forget"
//!   (Options → Personal) deletes the stored sign-in and turns the choice off under the same lock
//!   that every later refresh and reconnection takes before it stores, so nothing written after
//!   the deletion brings it back. Forgetting is local: the provider is not asked to revoke the
//!   refresh token (it lives in memory until sign-out and ends at the provider's expiry).
//! - Order: tokens still good → refresh token (memory, then keyring) → the browser.
//! - The connection is renewed before the token ends (`commscraft_oidc::renew_at`): the server
//!   closes a connection whose token expired.

use crate::vault;
use commscraft_client::signin::{now, Provider};
use commscraft_discovery::wellknown::IdentityProvider;
use commscraft_net::TlsClient;
use commscraft_oidc::{dpop::DeviceKey, stored::Stored, token::Tokens};
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::Zeroizing;

/// Where a remembered sign-in is kept: the keyring, or a synthetic store in the tests.
pub trait Credentials: Send + Sync {
    fn store(&self, account: &str, secret: &str) -> Result<(), String>;
    fn load(&self, account: &str) -> Option<Zeroizing<String>>;
    fn forget(&self, account: &str) -> Result<(), String>;
}

/// The system keyring (`vault`).
pub struct Keyring;

impl Credentials for Keyring {
    fn store(&self, account: &str, secret: &str) -> Result<(), String> {
        vault::store_oidc(account, secret)
    }
    fn load(&self, account: &str) -> Option<Zeroizing<String>> {
        vault::load_oidc(account)
    }
    fn forget(&self, account: &str) -> Result<(), String> {
        if vault::has_oidc(account) {
            vault::forget_oidc(account)
        } else {
            Ok(())
        }
    }
}

/// The user's choice to remember the sign-in, authoritative for the window and the worker
/// (SR-84): every store and the deletion happen under its lock, so the order is the user's.
#[derive(Clone)]
pub struct Retention {
    remember: Arc<Mutex<bool>>,
    store: Arc<dyn Credentials>,
}

impl std::fmt::Debug for Retention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Retention")
            .field("remember", &self.remembers())
            .finish()
    }
}

impl Retention {
    pub fn new(remember: bool, store: Arc<dyn Credentials>) -> Self {
        Self {
            remember: Arc::new(Mutex::new(remember)),
            store,
        }
    }

    /// The keyring, with the choice of the sign-in form.
    pub fn keyring(remember: bool) -> Self {
        Self::new(remember, Arc::new(Keyring))
    }

    pub fn remembers(&self) -> bool {
        *self.remember.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps the sign-in when (and while) the user wants it; `Ok(false)` when nothing is kept.
    pub fn keep(&self, account: &str, st: &Stored) -> Result<bool, String> {
        let on = self.remember.lock().unwrap_or_else(PoisonError::into_inner);
        if !*on {
            return Ok(false);
        }
        self.store.store(account, &st.to_secret()).map(|()| true)
    }

    /// The stored sign-in, only while the user wants it remembered.
    pub fn load(&self, account: &str) -> Option<Stored> {
        let on = self.remember.lock().unwrap_or_else(PoisonError::into_inner);
        if !*on {
            return None;
        }
        self.store
            .load(account)
            .and_then(|s| Stored::from_secret(&s).ok())
    }

    /// "Forget": no later refresh or reconnection stores again, and the stored sign-in is
    /// deleted. The choice is off even when the deletion failed (the caller reports that).
    pub fn forget(&self, account: &str) -> Result<(), String> {
        let mut on = self.remember.lock().unwrap_or_else(PoisonError::into_inner);
        *on = false;
        self.store.forget(account)
    }
}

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
    retention: &Retention,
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
                    keep(account, retention, s);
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
    if state.is_none() {
        if let Some(st) = retention.load(account) {
            if st.issuer == idp.issuer {
                let provider = Provider::discover(tls, idp.clone(), st.key)?;
                match provider.refresh(tls, &st.refresh) {
                    Ok(t) => {
                        let s = OidcState {
                            provider,
                            tokens: t,
                            issued: now(),
                        };
                        keep(account, retention, &s);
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
    keep(account, retention, &s);
    *state = Some(s);
    Ok(Source::Browser)
}

/// Keeps the refresh token and the key in the keyring when the user asked for it.
fn keep(account: &str, retention: &Retention, s: &OidcState) {
    if !retention.remembers() {
        return;
    }
    let Some(refresh) = s.tokens.refresh.clone() else {
        return;
    };
    let Ok(key) = DeviceKey::from_pkcs8(s.provider.key.pkcs8()) else {
        return;
    };
    let st = Stored {
        issuer: s.provider.idp.issuer.clone(),
        refresh,
        key,
    };
    if let Err(e) = retention.keep(account, &st) {
        eprintln!("the sign-in could not be kept in the keyring ({e})");
    }
}

/// Fresh tokens from the refresh token only – never the browser (for the move to a new
/// connection while the user works).
pub fn refresh_only(
    tls: &TlsClient,
    account: &str,
    retention: &Retention,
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
    keep(account, retention, s);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::HashMap;

    /// A synthetic keyring: what it holds, and how often it was written.
    #[derive(Default)]
    struct Fake {
        items: Mutex<HashMap<String, Zeroizing<String>>>,
        writes: Mutex<u32>,
    }

    impl Credentials for Fake {
        fn store(&self, account: &str, secret: &str) -> Result<(), String> {
            *self.writes.lock().unwrap() += 1;
            self.items
                .lock()
                .unwrap()
                .insert(account.into(), Zeroizing::new(secret.into()));
            Ok(())
        }
        fn load(&self, account: &str) -> Option<Zeroizing<String>> {
            self.items.lock().unwrap().get(account).cloned()
        }
        fn forget(&self, account: &str) -> Result<(), String> {
            self.items.lock().unwrap().remove(account);
            Ok(())
        }
    }

    const ACCOUNT: &str = "sip:alice@contoso.test";
    const ISSUER: &str = "https://idp.contoso.test/realms/a";

    fn sign_in(refresh: &str) -> Stored {
        Stored {
            issuer: ISSUER.into(),
            refresh: Zeroizing::new(refresh.into()),
            key: DeviceKey::generate().unwrap(),
        }
    }

    /// SR-84: the first browser sign-in and each refresh keep the latest refresh token while
    /// the user wants it; "forget" deletes it, and neither a later refresh nor a reconnection
    /// (the worker's clone of the same choice) writes it back; a restart finds nothing.
    #[test]
    fn forgetting_holds_for_later_refreshes_and_restarts() {
        let fake = Arc::new(Fake::default());
        let window = Retention::new(true, fake.clone());
        let worker = window.clone();
        assert!(worker.keep(ACCOUNT, &sign_in("first")).unwrap());
        assert!(worker.keep(ACCOUNT, &sign_in("rotated")).unwrap());
        assert_eq!(&*worker.load(ACCOUNT).unwrap().refresh, "rotated");
        window.forget(ACCOUNT).unwrap();
        assert!(fake.load(ACCOUNT).is_none());
        assert!(!worker.remembers());
        assert!(!worker.keep(ACCOUNT, &sign_in("after")).unwrap());
        assert!(worker.load(ACCOUNT).is_none());
        assert!(fake.load(ACCOUNT).is_none());
        assert_eq!(*fake.writes.lock().unwrap(), 2);
        // A restart: the form's choice comes from what the keyring holds – nothing.
        let restarted = Retention::new(fake.load(ACCOUNT).is_some(), fake.clone());
        assert!(!restarted.remembers() && restarted.load(ACCOUNT).is_none());
    }

    /// SR-84: without "remember" nothing is written and an old stored sign-in is not used.
    #[test]
    fn without_remember_the_keyring_is_neither_written_nor_read() {
        let fake = Arc::new(Fake::default());
        fake.store(ACCOUNT, &sign_in("old").to_secret()).unwrap();
        let r = Retention::new(false, fake.clone());
        assert!(!r.keep(ACCOUNT, &sign_in("new")).unwrap());
        assert!(r.load(ACCOUNT).is_none());
        assert_eq!(*fake.writes.lock().unwrap(), 1);
        // A restart with "remember" finds the stored sign-in again.
        let r = Retention::new(true, fake.clone());
        assert_eq!(&*r.load(ACCOUNT).unwrap().refresh, "old");
    }

    /// SR-84: a forget racing a refresh in the worker never leaves a stored sign-in behind.
    #[test]
    fn a_forget_racing_a_refresh_leaves_nothing_stored() {
        for _ in 0..50 {
            let fake = Arc::new(Fake::default());
            let window = Retention::new(true, fake.clone());
            let worker = window.clone();
            let st = sign_in("racing");
            let t = std::thread::spawn(move || {
                for _ in 0..20 {
                    let _ = worker.keep(ACCOUNT, &st);
                }
            });
            window.forget(ACCOUNT).unwrap();
            t.join().unwrap();
            assert!(fake.load(ACCOUNT).is_none());
        }
    }
}
