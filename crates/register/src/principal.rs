//! Kerberos principal names for a sign-in, shared by the Kerberos adapters of every platform
//! (system GSSAPI on Linux, SSPI on Windows): the user's principal and the service principals
//! the client asks tickets for. Pure functions, no platform code.

/// Where a Kerberos adapter takes its credentials from (shared by the adapters of every
/// platform, so the sign-in code chooses them once).
pub enum Credentials {
    /// The signed-in user's own, with no password: on Windows the logon session (single
    /// sign-on), elsewhere the default ticket cache.
    SignedInUser,
    /// A principal, `user@REALM`, and its password (the GSSAPI adapter first tries a ticket
    /// for it in the cache).
    Password {
        /// The Kerberos principal, `user@REALM`.
        principal: String,
        /// Its password, wiped when dropped and once the credential is acquired.
        password: zeroize::Zeroizing<String>,
    },
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::SignedInUser => f.write_str("SignedInUser"),
            Credentials::Password { principal, .. } => {
                write!(
                    f,
                    "Password {{ principal: {principal:?}, password: <redacted> }}"
                )
            }
        }
    }
}

/// The user's Kerberos principal for a sign-in (inference: Active Directory names its realm after
/// the DNS name of the domain, in capitals; MS-SIPAE leaves the client principal to the system).
///
/// A user name in the down-level form `DOMAIN\user` counts as its name only. Then, in this
/// order: a user name in UPN form (`name@domain`) gives its own realm; else a domain given
/// as DNS name (it contains a dot – a NetBIOS name like `CONTOSO` is no realm) is the realm; else
/// the SIP domain. So a SIP domain that differs from the account's domain still works when the
/// domain field holds the account's DNS domain.
pub fn user_principal(user: &str, domain: &str, sip_domain: &str) -> String {
    // The down-level form `DOMAIN\user`: its NetBIOS domain is no realm, only the name counts.
    let user = user.trim();
    let user = user.rsplit_once('\\').map_or(user, |(_, name)| name);
    if let Some((name, realm)) = user.rsplit_once('@') {
        if !name.is_empty() && !realm.is_empty() {
            return format!("{name}@{}", realm.to_ascii_uppercase());
        }
    }
    let domain = domain.trim().trim_end_matches('.');
    let realm = if domain.contains('.') {
        domain
    } else {
        sip_domain
    };
    format!("{user}@{}", realm.to_ascii_uppercase())
}

/// `sip/` plus a DNS host name (AE-10, §2.2.1: "sip/" followed by the server's FQDN).
pub fn service_principal(target: &str) -> Option<&str> {
    let host = target.strip_prefix("sip/")?;
    let ok = !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        });
    ok.then_some(target)
}

/// `HTTP/` plus a DNS host name, the service principal of a web service ([RFC 4559] §4.1).
pub fn http_service_principal(host: &str) -> Option<String> {
    service_principal(&format!("sip/{host}")).map(|_| format!("HTTP/{host}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UPN first, then a DNS domain name, then the SIP domain.
    #[test]
    fn user_principal_realm() {
        assert_eq!(
            user_principal("alice@corp.contoso.com", "", "contoso.com"),
            "alice@CORP.CONTOSO.COM"
        );
        assert_eq!(
            user_principal("alice", "corp.contoso.com", "contoso.com"),
            "alice@CORP.CONTOSO.COM"
        );
        assert_eq!(
            user_principal("alice", "CONTOSO", "contoso.com"),
            "alice@CONTOSO.COM"
        );
        assert_eq!(
            user_principal("alice", "", "contoso.com"),
            "alice@CONTOSO.COM"
        );
        assert_eq!(
            user_principal(" alice ", "corp.contoso.com.", "contoso.com"),
            "alice@CORP.CONTOSO.COM"
        );
        // The down-level form: the NetBIOS domain is dropped, the realm comes as above.
        assert_eq!(
            user_principal("CORP\\alice", "corp.contoso.com", "contoso.com"),
            "alice@CORP.CONTOSO.COM"
        );
        assert_eq!(
            user_principal("CORP\\alice", "CORP", "contoso.com"),
            "alice@CONTOSO.COM"
        );
    }

    /// Only `sip/` plus a DNS host name is used as service principal.
    #[test]
    fn service_principal_names() {
        assert_eq!(
            service_principal("sip/pool.contoso.com"),
            Some("sip/pool.contoso.com")
        );
        for bad in [
            "pool.contoso.com",
            "sip/",
            "sip/localhost",
            "sip/a..b",
            "sip/pool.contoso.com@EVIL",
            "sip/pool contoso.com",
            "HTTP/pool.contoso.com",
        ] {
            assert_eq!(service_principal(bad), None, "{bad}");
        }
        assert_eq!(
            http_service_principal("pool.contoso.com").as_deref(),
            Some("HTTP/pool.contoso.com")
        );
        for bad in ["localhost", "pool.contoso.com@EVIL", "a/b.contoso.com", ""] {
            assert_eq!(http_service_principal(bad), None, "{bad}");
        }
    }
}
