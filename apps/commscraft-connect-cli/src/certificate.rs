//! The client certificate of TLS-DSK: where it is kept, provisioning it and renewing it in time.

use super::*;

/// The interactive mode on top of the session engine. Lines from the terminal arrive through a
/// thread and a channel; network input and the clock are handled in this loop. Everything shown
/// comes from the engine's checked events (control characters already removed).
/// Where the TLS-DSK identity of an account is kept (see `commscraft_client::tlsdsk`).
pub(crate) fn tls_dsk_dir(aor: &str) -> Option<PathBuf> {
    commscraft_client::tlsdsk::identity_dir(aor)
}

/// The NTLM AUTHENTICATE for an HTTP challenge: (NEGOTIATE, CHALLENGE, server certificate).
pub(crate) type NtlmAnswer<'a> =
    dyn FnMut(&[u8], &[u8], Option<&[u8]>) -> Result<Vec<u8>, String> + 'a;

/// Function 6: the user certificate from the certificate provisioning service (see
/// `commscraft_client::tlsdsk::provision_certificate`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn provision_certificate(
    tls: &TlsClient,
    trust: &Trust,
    sts_uri: &str,
    aor: &str,
    epid: &str,
    dir: &std::path::Path,
    ntlm: &mut NtlmAnswer<'_>,
    kerberos: Option<&mut commscraft_client::directory::HttpKerberos<'_>>,
    verbose: bool,
) -> Result<(), String> {
    let mut log = |l: &str| {
        if verbose || !l.starts_with(' ') {
            println!(
                "{}",
                if l.starts_with(' ') {
                    l.to_string()
                } else {
                    format!("* {l}")
                }
            );
        }
    };
    let days = commscraft_client::tlsdsk::provision_certificate(
        tls,
        trust,
        sts_uri,
        aor,
        epid,
        dir,
        &user_agent(),
        ntlm,
        kerberos,
        &mut log,
    )?;
    println!("* user certificate received (valid for {days} more days)");
    Ok(())
}

/// What the interactive session needs to move to a new connection before its token ends
/// (make-before-break, SR-84).
pub(crate) struct Renewal {
    pub(crate) provider: commscraft_client::signin::Provider,
    pub(crate) tokens: commscraft_oidc::token::Tokens,
    /// When to move next (Unix seconds).
    pub(crate) next: u64,
    pub(crate) url: String,
    pub(crate) path: String,
    pub(crate) target: (String, u16),
    pub(crate) template: Config,
    /// The signed-in address (its domain gets the token for the web services).
    pub(crate) aor: String,
}

impl Renewal {
    pub(crate) fn due(&self, t: u64) -> bool {
        t >= self.next
    }

    /// Fresh tokens (refresh token), a new connection with them, the endpoint registered there.
    pub(crate) fn move_on(
        &mut self,
        tls: &TlsClient,
        verbose: bool,
    ) -> Result<commscraft_client::signin::Moved, String> {
        let refresh = self
            .tokens
            .refresh
            .clone()
            .ok_or("the identity provider gave no refresh token")?;
        let tokens = self.provider.refresh(tls, &refresh)?;
        let (p, url) = (&self.provider, &self.url);
        let make = || {
            commscraft_oidc::handshake_headers(
                &p.key,
                &tokens.access,
                url,
                commscraft_client::signin::now(),
            )
            .map(Vec::from)
            .map_err(|e| e.to_string())
        };
        let moved = commscraft_client::signin::new_connection(
            tls,
            (&self.target.0, self.target.1),
            &self.path,
            &make,
            &self.template,
            &mut |dir, m| {
                if verbose {
                    show(dir, m);
                }
            },
        )?;
        let issued = now();
        self.next = commscraft_oidc::renew_at(issued, tokens.expires_at, issued);
        commscraft_client::web_token::set(&tokens.access, &self.provider.key, &self.aor);
        self.tokens = tokens;
        Ok(moved)
    }
}
