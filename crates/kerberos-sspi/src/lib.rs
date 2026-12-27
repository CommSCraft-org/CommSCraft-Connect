//! The Windows Kerberos security package for the MS-SIPAE Kerberos sign-in (function 5): a
//! [`KerberosProvider`] for the registrar over SSPI, the Windows counterpart of the GSSAPI
//! adapter `commscraft-gssapi`. The SSPI calls are in the one module `win`, the only place of
//! this crate with `unsafe` code (owner's exception, reviewed); on other platforms the provider
//! only reports that it is not available, so the registrar uses NTLM.
//!
//! Evidence: `docs/protocol/evidence/03-sipae-authentication.md` (AE-25, AE-30, AE-35). Sources:
//! [MS-SIPAE] 20250520 §3.2.5.1 step 5 (p. 25, the context with Integrity for the challenge's
//! `targetname`), §3.2.4.1 step 3 and §3.2.5.2 step 3 (GSS_GetMIC, GSS_VerifyMIC); Microsoft
//! Learn, "SSPI/Kerberos Interoperability with GSSAPI" (updated 2025-03-12: "If a GSSAPI-based
//! protocol is specified to use the gss_get_mic and gss_verify_mic functions, the correct SSPI
//! functions would be MakeSignature and VerifySignature"), "InitializeSecurityContext
//! (Kerberos)" (updated 2025-05-05: `ISC_REQ_INTEGRITY` – "Sign messages and verify signatures
//! by using the EncryptMessage and MakeSignature functions"; `SEC_E_OK` – "There is no need for
//! another InitializeSecurityContext (Kerberos) call"), "AcquireCredentialsHandle (Kerberos)"
//! (updated 2026-07-08: a NULL `pAuthData` "indicates that the default credentials for that
//! security package must be used"; explicit ones in a `SEC_WINNT_AUTH_IDENTITY`). Inference: the
//! signature `MakeSignature` returns is the GSS-API MIC token the server checks (the page names
//! the functions, not the token bytes; checked in the lab against the server).
//!
//! Credentials: the signed-in Windows user's own (single sign-on, no password needed), or –
//! when a password is given – that principal and its password. The KDC is the one Windows
//! itself finds for the domain.
//!
//! Security by design: the service principal is `sip/` or `HTTP/` plus a DNS host name only
//! (`commscraft_register::principal`); the context asks for integrity, and a context without it
//! is refused (no delegation, no mutual authentication token is expected, §4.2); the password is
//! wiped after the credential is acquired; tokens and keys are never printed; every SSPI
//! failure is an error the registrar turns into NTLM.

#![warn(missing_docs)]

pub use commscraft_register::principal::Credentials;
use commscraft_register::{KerberosContext, KerberosProvider};

#[cfg(windows)]
mod win;

/// The registrar's Kerberos provider.
pub struct Kerberos {
    credentials: Credentials,
    #[cfg(windows)]
    cred: Option<std::sync::Arc<win::Credential>>,
}

impl std::fmt::Debug for Kerberos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kerberos")
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

impl Kerberos {
    /// A provider that acquires its credential on first use, not here.
    pub fn new(credentials: Credentials) -> Self {
        Kerberos {
            credentials,
            #[cfg(windows)]
            cred: None,
        }
    }
}

#[cfg(windows)]
impl Kerberos {
    /// The credential: acquired once, then shared by every context.
    fn credential(&mut self) -> Result<std::sync::Arc<win::Credential>, String> {
        if let Some(c) = &self.cred {
            return Ok(c.clone());
        }
        let cred = match &mut self.credentials {
            Credentials::SignedInUser => win::Credential::acquire(None)?,
            Credentials::Password {
                principal,
                password,
            } => {
                let cred = win::Credential::acquire(Some((principal, password)))?;
                // Not needed again: later contexts use the credential. Overwritten, not only
                // emptied.
                zeroize::Zeroize::zeroize(&mut **password);
                cred
            }
        };
        let cred = std::sync::Arc::new(cred);
        self.cred = Some(cred.clone());
        Ok(cred)
    }

    /// A context for `spn` with the shared credential, and its first token.
    fn initialize(
        &mut self,
        spn: &str,
        integrity: bool,
        channel_binding: Option<&[u8]>,
    ) -> Result<(win::Context, Vec<u8>), String> {
        let cred = self.credential()?;
        win::Context::initialize(cred, spn, integrity, channel_binding)
            .map_err(|e| format!("no Kerberos ticket for {spn} ({e})"))
    }
}

#[cfg(windows)]
impl KerberosProvider for Kerberos {
    /// The Kerberos token in the Negotiate header, as from the GSSAPI adapter (one leg; TLS
    /// protects the exchange, the server's mutual-authentication token is not needed).
    fn http_token(
        &mut self,
        host: &str,
        channel_binding: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let spn = commscraft_register::principal::http_service_principal(host)
            .ok_or("unusable web service host name")?;
        let (_ctx, token) = self.initialize(&spn, false, channel_binding)?;
        Ok(token)
    }

    fn context(&mut self, target: &str) -> Result<KerberosContext, String> {
        let spn = commscraft_register::principal::service_principal(target)
            .ok_or("unusable Kerberos target name")?;
        let (ctx, token) = self.initialize(spn, true, None)?;
        // The registrar renews the security association before the ticket ends.
        let lifetime = ctx.seconds_left();
        Ok(KerberosContext {
            token,
            mic: Box::new(KerberosMic(ctx)),
            lifetime,
        })
    }
}

#[cfg(not(windows))]
impl KerberosProvider for Kerberos {
    fn context(&mut self, _target: &str) -> Result<KerberosContext, String> {
        Err("the Windows Kerberos package is only available on Windows".into())
    }
}

/// The whole seconds from the earliest of `now` to `expiry`, both in 100 ns ticks since 1601
/// (FILETIME); `None` for no time or the "never" value (the largest tick count), 0 when past.
#[cfg_attr(not(windows), allow(dead_code))]
fn seconds_left(expiry: i64, now: &[i64]) -> Option<u64> {
    if expiry <= 0 || expiry == i64::MAX {
        return None;
    }
    let left = now.iter().map(|n| expiry.saturating_sub(*n).max(0)).min()?;
    u64::try_from(left / 10_000_000).ok()
}

/// MakeSignature / VerifySignature of an established Kerberos context, the SSPI functions for
/// GSS_GetMIC / GSS_VerifyMIC (AE-30).
#[cfg(windows)]
pub struct KerberosMic(win::Context);

#[cfg(windows)]
impl std::fmt::Debug for KerberosMic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KerberosMic { context: <redacted> }")
    }
}

#[cfg(windows)]
impl commscraft_sipae::Mic for KerberosMic {
    fn get_mic(&mut self, buffer: &[u8]) -> Result<Vec<u8>, commscraft_sipae::Error> {
        self.0
            .make_signature(buffer)
            .map_err(|_| commscraft_sipae::Error::WrongState)
    }

    fn verify_mic(&mut self, buffer: &[u8], token: &[u8]) -> bool {
        self.0.verify_signature(buffer, token)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The remaining time takes the earlier clock, and "never", no time or a past end are not
    /// taken for a long lifetime.
    #[test]
    fn the_shorter_remainder_counts() {
        let hour = 3_600 * 10_000_000i64;
        let end = 100 * hour;
        assert_eq!(
            seconds_left(end, &[end - 2 * hour, end - hour]),
            Some(3_600)
        );
        assert_eq!(seconds_left(end, &[end + hour]), Some(0));
        assert_eq!(seconds_left(i64::MAX, &[end]), None);
        assert_eq!(seconds_left(0, &[end]), None);
        assert_eq!(seconds_left(end, &[]), None);
    }

    /// The password never shows in debug output.
    #[test]
    fn the_password_is_not_printed() {
        let k = Kerberos::new(Credentials::Password {
            principal: "alice@CONTOSO.TEST".into(),
            password: zeroize::Zeroizing::new("secret-password".into()),
        });
        let shown = format!("{k:?}");
        assert!(shown.contains("alice@CONTOSO.TEST"));
        assert!(!shown.contains("secret-password"));
    }

    /// A target that is not `sip/` plus a DNS host name is refused before any SSPI call, and a
    /// web service host name likewise.
    #[test]
    fn unusable_names_are_refused() {
        let mut k = Kerberos::new(Credentials::SignedInUser);
        for bad in [
            "pool.contoso.test",
            "sip/localhost",
            "sip/a..b",
            "HTTP/pool.contoso.test",
        ] {
            assert!(k.context(bad).is_err(), "{bad}");
        }
        for bad in ["localhost", "pool.contoso.test@EVIL", ""] {
            assert!(k.http_token(bad, None).is_err(), "{bad}");
        }
    }

    /// With a password for a realm no KDC serves, the provider fails with a reason (the
    /// registrar then uses NTLM) instead of hanging or panicking; elsewhere than on Windows it
    /// is not available at all.
    #[test]
    fn no_kdc_is_an_error() {
        let mut k = Kerberos::new(Credentials::Password {
            principal: "alice@INVALID.TEST".into(),
            password: zeroize::Zeroizing::new("wrong".into()),
        });
        assert!(k.context("sip/pool.invalid.test").is_err());
        assert!(k
            .http_token("pool.invalid.test", Some(b"tls-server-end-point:x"))
            .is_err());
    }
}
