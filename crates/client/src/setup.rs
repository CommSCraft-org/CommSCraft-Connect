//! What every client does before it signs in: the configuration directory, the persistent
//! endpoint ID, the trusted server domains and the discovery of the SIP access points.
//!
//! Security by design: discovery uses HTTPS only and verified TLS; DNS SRV targets outside the
//! user's SIP domain are dropped (CON-16); an Autodiscover target outside the domain is used only
//! when the domain is trusted or the caller's `confirm` says yes (the password goes there).

use commscraft_discovery as d;
use commscraft_net::{OsRandom, TlsClient};
use commscraft_register::Random;
use std::path::PathBuf;
use std::time::Duration;

/// `$XDG_CONFIG_HOME/CommSCraft-Connect` or `~/.config/CommSCraft-Connect` (`xdg`).
pub fn config_dir() -> Option<PathBuf> {
    crate::xdg::dir(crate::xdg::Kind::Config)
}

pub(crate) fn private_dir(dir: &std::path::Path) -> Result<(), String> {
    crate::private_file::ensure_dir(dir)
}

/// The largest configuration file read (design: endpoint ID and trusted servers take a few
/// hundred octets).
const MAX_CONFIG_FILE: u64 = 256 * 1024;

/// The text of a regular file, never through a symbolic link (issue #320) and at most
/// `MAX_CONFIG_FILE` octets (issue #355): opened with `O_NOFOLLOW` and checked on the opened
/// file, so the checked object is the one read.
pub fn read_regular(path: &std::path::Path) -> Option<String> {
    use std::io::Read;
    let file = crate::private_file::sys::no_follow_read(std::fs::OpenOptions::new().read(true))
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_CONFIG_FILE {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_CONFIG_FILE + 1)
        .read_to_string(&mut text)
        .ok()?;
    (text.len() as u64 <= MAX_CONFIG_FILE).then_some(text)
}

/// Writes `data` to a new 0600 file next to `path` and renames it over `path`: an existing
/// symbolic link there is replaced, never written through (issue #320).
pub fn replace_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    crate::private_file::replace(path, data)
}

/// Persistent EPID (RE-02): 64 random bits, stored with mode 0600 under the user's config dir.
pub fn load_or_create_epid(rng: &mut OsRandom) -> Result<String, String> {
    let dir = config_dir().ok_or("no HOME")?;
    private_dir(&dir)?;
    let path = dir.join("epid");
    if let Some(s) = read_regular(&path) {
        let s = s.trim().to_string();
        if !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(s);
        }
    }
    let mut b = [0u8; 8];
    rng.fill(&mut b);
    let epid: String = b.iter().map(|x| format!("{x:02x}")).collect();
    replace_private(&path, epid.as_bytes()).map_err(|e| e.to_string())?;
    Ok(epid)
}

/// Servers the user trusts for one SIP account (like `TrustModelData` of the Windows client,
/// Microsoft KB 2531068, but per server): the exact hosts the user agreed to, remembered for
/// this account in `~/.config/CommSCraft-Connect/trusted-domains.d/ACCOUNT` (issue #208: a yes given
/// for one account never applies to another; issue #349: a yes covers that one server, never
/// its parent domain or a sibling), and the domains given on the command line
/// (`--trust-domain`, the operator's own setting), which cover their subdomains.
#[derive(Clone)]
pub struct Trust {
    hosts: Vec<String>,
    domains: Vec<String>,
    file: Option<PathBuf>,
}

impl Trust {
    /// The trust of `account` (a SIP address, with or without `sip:`).
    pub fn load(account: &str, extra: &[String]) -> Self {
        Self::load_in(config_dir().as_deref(), account, extra)
    }

    fn load_in(config: Option<&std::path::Path>, account: &str, extra: &[String]) -> Self {
        let file = Self::file_of(config, account);
        let hosts: Vec<String> = file
            .as_ref()
            .and_then(|f| read_regular(f))
            .map(|s| s.lines().filter_map(commscraft_url::dns_host).collect())
            .unwrap_or_default();
        let domains = extra
            .iter()
            .filter_map(|d| commscraft_url::dns_host(d))
            .collect();
        Self {
            hosts,
            domains,
            file,
        }
    }

    /// The account's file: its address in lower case, encoded one-to-one as a file name.
    fn file_of(config: Option<&std::path::Path>, account: &str) -> Option<PathBuf> {
        let account = account
            .trim()
            .trim_start_matches("sip:")
            .to_ascii_lowercase();
        if !account.contains('@') {
            return None;
        }
        let name = crate::photos::cache_name(&account)?;
        Some(config?.join("trusted-domains.d").join(name))
    }

    /// Whether the user trusts `host` for this account.
    pub fn trusts(&self, host: &str) -> bool {
        let Some(host) = commscraft_url::dns_host(host) else {
            return false;
        };
        self.hosts.contains(&host)
            || self
                .domains
                .iter()
                .any(|d| commscraft_url::in_domain(&host, d))
    }

    /// Trusts a server for this run only (another holder of the account's trust already
    /// remembered it).
    pub fn allow(&mut self, host: &str) {
        if let Some(h) = commscraft_url::dns_host(host) {
            if !self.hosts.contains(&h) {
                self.hosts.push(h);
            }
        }
    }

    /// Trusts a server from now on and remembers it in the file (mode 0600, written anew and
    /// renamed into place, never through a symbolic link). Returns the file it was written to.
    pub fn remember(&mut self, host: &str) -> Option<PathBuf> {
        let domain = commscraft_url::dns_host(host)?;
        if !self.hosts.contains(&domain) {
            self.hosts.push(domain.clone());
        }
        let f = self.file.clone()?;
        if let Some(dir) = f.parent() {
            private_dir(dir).ok()?;
        }
        let mut lines: Vec<String> = read_regular(&f)
            .map(|s| s.lines().filter_map(commscraft_url::dns_host).collect())
            .unwrap_or_default();
        if !lines.contains(&domain) {
            lines.push(domain);
        }
        let mut text = lines.join("\n");
        text.push('\n');
        replace_private(&f, text.as_bytes()).ok()?;
        Some(f)
    }
}

/// Token services the user agreed to send the account's password to (UCWA password grant,
/// issue #350), remembered for this account in `~/.config/CommSCraft-Connect/password-grant.d/ACCOUNT`
/// (one host per line, mode 0600, never through a symbolic link).
pub struct GrantConsent {
    hosts: Vec<String>,
    file: Option<PathBuf>,
}

impl GrantConsent {
    /// The consents stored for `account`.
    pub fn load(account: &str) -> Self {
        Self::load_in(config_dir().as_deref(), account)
    }

    fn load_in(config: Option<&std::path::Path>, account: &str) -> Self {
        let file = Trust::file_of(config, account)
            .and_then(|f| Some(config?.join("password-grant.d").join(f.file_name()?)));
        let hosts = file
            .as_ref()
            .and_then(|f| read_regular(f))
            .map(|s| s.lines().filter_map(commscraft_url::dns_host).collect())
            .unwrap_or_default();
        Self { hosts, file }
    }

    /// Whether the user agreed for this token service.
    pub fn allows(&self, host: &str) -> bool {
        commscraft_url::dns_host(host).is_some_and(|h| self.hosts.contains(&h))
    }

    /// Remembers the user's yes for this token service.
    pub fn remember(&mut self, host: &str) -> Option<PathBuf> {
        let host = commscraft_url::dns_host(host)?;
        if !self.hosts.contains(&host) {
            self.hosts.push(host);
        }
        let f = self.file.clone()?;
        if let Some(dir) = f.parent() {
            private_dir(dir).ok()?;
        }
        let mut text = self.hosts.join("\n");
        text.push('\n');
        replace_private(&f, text.as_bytes()).ok()?;
        Some(f)
    }
}

/// How discovery reports and asks.
pub struct Discovery<'a> {
    /// A progress line (already free of secrets).
    pub log: &'a mut dyn FnMut(&str),
    /// Prints the Autodiscover answer bodies too.
    pub verbose: bool,
    /// Asked for an Autodiscover target outside the SIP domain that is not trusted yet: host,
    /// user domain, who named it. `true` uses it (and the caller may remember the domain).
    pub confirm: &'a mut dyn FnMut(&str, &str, &str, &mut Trust) -> bool,
}

/// The Autodiscover answer for `aor` (HTTPS only): SIP access points and web links, or `None`
/// when neither lyncdiscoverinternal nor lyncdiscover answered usefully.
pub fn autodiscover(
    tls: &TlsClient,
    aor: &str,
    log: &mut dyn FnMut(&str),
    verbose: bool,
) -> Option<d::Outcome> {
    let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
    let timeout = Duration::from_secs(10);
    let mut ad = d::Autodiscover::new(&d::Config {
        aor: aor.to_string(),
        allow_plain_http: false,
    })
    .ok()?;
    let mut step = ad.start();
    let mut outcome = None;
    loop {
        match step {
            d::Step::Fetch(url) => {
                log(&format!("autodiscover: GET {url}"));
                let response = match commscraft_url::parse_https(&url) {
                    None => d::Response::Failed,
                    Some(u) => match commscraft_net::http::get(tls, &u, d::ACCEPT, &ua, timeout) {
                        Err(e) => {
                            log(&format!("  {e}"));
                            d::Response::Failed
                        }
                        Ok(r) => {
                            let header = |n: &str| r.header(n).ok().flatten().map(str::to_string);
                            // A relative Location is resolved against the requested URL.
                            let location = header("location").map(|l| {
                                if l.starts_with('/') {
                                    let port = if u.port == 443 {
                                        String::new()
                                    } else {
                                        format!(":{}", u.port)
                                    };
                                    format!("https://{}{port}{l}", u.host)
                                } else {
                                    l
                                }
                            });
                            log(&format!("  HTTP {}", r.status));
                            match String::from_utf8(r.body.clone()) {
                                Ok(body) => {
                                    if verbose && r.status == 200 {
                                        log(&body);
                                    }
                                    d::Response::Http {
                                        status: r.status,
                                        location,
                                        content_type: header("content-type"),
                                        body,
                                    }
                                }
                                Err(_) => d::Response::Failed,
                            }
                        }
                    },
                };
                step = ad.on_response(response);
            }
            d::Step::Done(o) => {
                log(&format!(
                    "autodiscover: access location {:?}",
                    o.access_location
                ));
                outcome = Some(o);
                break;
            }
            d::Step::Failed(e) => {
                log(&format!("autodiscover: {e:?}"));
                break;
            }
        }
    }
    outcome
}

/// A CommSCraft Core named by the SIP domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommSCraftCore {
    /// Where to connect.
    pub target: d::wellknown::WebSocketTarget,
    /// The identity provider whose DPoP-bound tokens the server takes (SR-84), if any.
    pub idp: Option<d::wellknown::IdentityProvider>,
    /// The server announces DTLS-SRTP between its clients (SR-85).
    pub dtls_srtp: bool,
    /// The server's relay speaks TURN after RFC 8656 (SR-86).
    pub turn_rfc8656: bool,
    /// The server announces AEAD_AES_256_GCM over SDES (SR-96).
    pub srtp_gcm: bool,
    /// The server's conferences forward each participant's audio (a forwarding unit).
    pub sfu: bool,
    /// End-to-end meetings (SR-102): the fingerprints of the Core keys that sign member
    /// credentials; empty: none at this server.
    pub e2ee: Vec<[u8; 48]>,
}

impl CommSCraftCore {
    /// The WebSocket URL, for DPoP proofs.
    pub fn url(&self) -> String {
        let t = &self.target;
        if t.port == 443 {
            format!("wss://{}{}", t.host, t.path)
        } else {
            format!("wss://{}:{}{}", t.host, t.port, t.path)
        }
    }
}

/// A CommSCraft Core for the SIP domain: its SIP-over-WebSocket endpoint from
/// `https://<domain>/.well-known/commscraft` (`discovery::wellknown`). `None` for anything else,
/// above all a Skype for Business deployment, which then goes the Autodiscover way unchanged.
pub fn discover_websocket(
    tls: &TlsClient,
    user_domain: &str,
    log: &mut dyn FnMut(&str),
) -> Option<CommSCraftCore> {
    let url = commscraft_url::parse_https(&d::wellknown::url(user_domain)?)?;
    let resp = match commscraft_net::http::get(
        tls,
        &url,
        d::wellknown::ACCEPT,
        &format!("CommSCraft/{}", env!("CARGO_PKG_VERSION")),
        Duration::from_secs(3),
    ) {
        Ok(r) => r,
        Err(e) => {
            log(&format!("well-known: {}: {e}", url.url));
            return None;
        }
    };
    if resp.status != 200 {
        log(&format!("well-known: {}: HTTP {}", url.url, resp.status));
        return None;
    }
    match d::wellknown::parse(&resp.body, user_domain) {
        Ok(t) => {
            log(&format!(
                "well-known: CommSCraft Core, SIP over WebSocket wss://{}:{}{}",
                t.host, t.port, t.path
            ));
            let idp = d::wellknown::parse_auth(&resp.body);
            if let Some(i) = &idp {
                log(&format!(
                    "well-known: sign-in with the identity provider {}",
                    i.issuer
                ));
            }
            let dtls_srtp = d::wellknown::parse_dtls_srtp(&resp.body);
            if dtls_srtp {
                log("well-known: calls between clients keyed with DTLS-SRTP");
            }
            let srtp_gcm = d::wellknown::parse_srtp_gcm(&resp.body);
            if srtp_gcm {
                log("well-known: SRTP with AES-256-GCM, keyed over post-quantum TLS");
            }
            let turn_rfc8656 = d::wellknown::parse_turn_rfc8656(&resp.body);
            if turn_rfc8656 {
                log("well-known: media relay with TURN after RFC 8656");
            }
            let sfu = d::wellknown::parse_sfu(&resp.body);
            if sfu {
                log("well-known: conferences with a selective forwarding unit");
            }
            // SR-86: the relay to try first follows where the client signs in, as Autodiscover
            // tells it at Skype for Business (`discover`).
            let external =
                d::wellknown::parse_access(&resp.body) == Some(d::AccessLocation::External);
            if external {
                log("well-known: signed in through the edge, media relay towards the internet");
            }
            crate::calls::OUTSIDE.store(external, std::sync::atomic::Ordering::Relaxed);
            let e2ee = d::wellknown::parse_e2ee(&resp.body).unwrap_or_default();
            if !e2ee.is_empty() {
                log("well-known: end-to-end encrypted meetings");
            }
            Some(CommSCraftCore {
                target: t,
                idp,
                dtls_srtp,
                srtp_gcm,
                turn_rfc8656,
                sfu,
                e2ee,
            })
        }
        Err(e) => {
            log(&format!("well-known: unusable document: {e:?}"));
            None
        }
    }
}

/// The SIP access points in order: Autodiscover (HTTPS only), then DNS SRV (CON-11, TLS only).
pub fn discover(
    tls: &TlsClient,
    aor: &str,
    user_domain: &str,
    trust: &mut Trust,
    io: &mut Discovery<'_>,
) -> Result<Vec<(String, u16)>, String> {
    // An address Autodiscover cannot work with is an error, as before.
    d::Autodiscover::new(&d::Config {
        aor: aor.to_string(),
        allow_plain_http: false,
    })
    .map_err(|e| format!("discovery: {e:?}"))?;
    let outcome = autodiscover(tls, aor, io.log, io.verbose);
    // The media relay to try first follows where the client signed in (calls::relay_from). Only
    // the sign-in decides: the lookups for photos and UCWA may go the external way inside the
    // company network too, and must not move calls to the internet relay (whose name resolves
    // to an internal host without a relay there, observed in the lab).
    crate::calls::OUTSIDE.store(
        outcome
            .as_ref()
            .is_some_and(|o| o.access_location == Some(d::AccessLocation::External)),
        std::sync::atomic::Ordering::Relaxed,
    );
    if let Some(o) = &outcome {
        for t in &o.targets {
            let note = if t.in_user_domain {
                ""
            } else if trust.trusts(&t.host) {
                " (outside your domain, trusted)"
            } else {
                " (outside your domain)"
            };
            (io.log)(&format!("  SIP access point {}:{}{note}", t.host, t.port));
        }
        if o.targets.is_empty() {
            (io.log)("  no SIP access point in the Autodiscover answer (interop test IT-16)");
        }
    }
    let servers = std::fs::read_to_string("/etc/resolv.conf")
        .map(|c| commscraft_net::dns::nameservers(&c))
        .unwrap_or_default();
    let mut rng = OsRandom::new().map_err(|e| e.to_string())?;
    let mut lookup = |name: &str| -> Vec<d::SrvRecord> {
        let mut id = [0u8; 2];
        rng.fill(&mut id);
        match commscraft_net::dns::lookup_srv(
            &servers,
            name,
            u16::from_be_bytes(id),
            Duration::from_secs(5),
        ) {
            Ok(r) => {
                (io.log)(&format!("dns: {name}: {} record(s)", r.len()));
                for s in &r {
                    (io.log)(&format!(
                        "  priority {} weight {} -> {}:{}",
                        s.priority, s.weight, s.target, s.port
                    ));
                }
                r.into_iter()
                    .map(|s| d::SrvRecord {
                        priority: s.priority,
                        weight: s.weight,
                        port: s.port,
                        target: s.target,
                    })
                    .collect()
            }
            Err(e) => {
                (io.log)(&format!("dns: {name}: {e}"));
                Vec::new()
            }
        }
    };
    let [internal_name, external_name] = d::srv_names(user_domain);
    let internal = lookup(&internal_name);
    let external = lookup(&external_name);
    let all = d::candidates(
        outcome.as_ref(),
        d::srv_targets(user_domain, &internal, &external),
    );
    let mut out = Vec::new();
    // The host whose answer named the targets (after redirects), else the service asked.
    let named_by = outcome
        .as_ref()
        .and_then(|o| o.answered_by.clone())
        .unwrap_or_else(|| format!("lyncdiscover[internal].{user_domain}"));
    for t in all {
        // Only Autodiscover targets can be trusted across domains: they were named by a host of
        // the user's domain over verified TLS. Foreign DNS SRV targets are already dropped (CON-16).
        if t.in_user_domain
            || trust.trusts(&t.host)
            || (t.source == d::Source::Autodiscover
                && (io.confirm)(&t.host, user_domain, &named_by, trust))
        {
            out.push((t.host, t.port));
        } else {
            (io.log)(&format!(
                "skipping {}:{} (outside your SIP domain, not trusted)",
                t.host, t.port
            ));
        }
    }
    Ok(out)
}

/// The focus URI of a meeting link from the join manager (CB-40/CB-41, [MS-CONFBAS] §2.2.6):
/// a GET over verified TLS with the client Accept header, no credentials, no redirects followed.
/// Inference: our own User-Agent is sent, not the product string of §2.2.6.1.
pub fn meeting_focus(
    tls: &commscraft_net::TlsClient,
    link: &str,
    user_agent: &str,
) -> Result<String, String> {
    let url = commscraft_url::parse_https(link).ok_or("not a usable https address")?;
    let mut r = commscraft_net::http::get(
        tls,
        &url,
        commscraft_conf::MEETING_ACCEPT,
        user_agent,
        std::time::Duration::from_secs(15),
    )
    .map_err(|e| e.to_string())?;
    if r.status != 200 {
        return Err(format!("HTTP {}", r.status));
    }
    let body = String::from_utf8(r.take_body()).map_err(|_| "answer is not UTF-8")?;
    commscraft_conf::parse_meeting(&body).map_err(|e| format!("{e:?}"))
}

#[cfg(test)]
mod trust_tests {
    use super::Trust;

    /// Issue #208: a domain trusted while signed in as one account is not trusted for another.
    #[test]
    fn trust_is_kept_per_account() {
        let dir = std::env::temp_dir().join(format!("commscraft-trust-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = Trust::load_in(Some(&dir), "sip:Alice@contoso.test", &[]);
        assert!(!a.trusts("sip.hoster.example"));
        assert!(a.remember("sip.hoster.example").is_some());
        assert!(a.trusts("sip.hoster.example") && a.trusts("SIP.Hoster.Example"));
        // Issue #349: the yes covers that server only, not its domain or a sibling.
        assert!(!a.trusts("hoster.example") && !a.trusts("evil.hoster.example"));
        assert!(!a.trusts("x.sip.hoster.example"));
        // The same account later (other spelling): still trusted.
        let again = Trust::load_in(Some(&dir), "alice@contoso.test", &[]);
        assert!(again.trusts("sip.hoster.example"));
        // Another account of the same Unix user: not trusted.
        let b = Trust::load_in(Some(&dir), "sip:bob@fabrikam.test", &[]);
        assert!(!b.trusts("sip.hoster.example"));
        // Given on the command line: trusted for this run only.
        let c = Trust::load_in(
            Some(&dir),
            "sip:bob@fabrikam.test",
            &["hoster.example".into()],
        );
        assert!(c.trusts("sip.hoster.example"));
        // The earlier user-wide file is not read.
        std::fs::write(dir.join("trusted-domains"), "evil.example\n").unwrap();
        assert!(!Trust::load_in(Some(&dir), "sip:bob@fabrikam.test", &[]).trusts("evil.example"));
        // No account address: nothing is remembered.
        assert!(Trust::load_in(Some(&dir), "nobody", &[])
            .remember("x.example")
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #320: the trust file is never written or read through a symbolic link.
    #[cfg(unix)]
    #[test]
    fn the_trust_file_does_not_follow_symbolic_links() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("commscraft-trust-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = Trust::load_in(Some(&dir), "sip:alice@contoso.test", &[]);
        let file = a.remember("one.example").unwrap();
        let victim = dir.join("victim");
        std::fs::write(&victim, "evil.example\n").unwrap();
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&victim, &file).unwrap();
        // A link in place of the file is not read …
        assert!(!Trust::load_in(Some(&dir), "sip:alice@contoso.test", &[]).trusts("evil.example"));
        // … and not written through: the link is replaced by a file of our own.
        assert!(a.remember("two.example").is_some());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "evil.example\n");
        let meta = std::fs::symlink_metadata(&file).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let again = Trust::load_in(Some(&dir), "sip:alice@contoso.test", &[]);
        assert!(again.trusts("two.example") && !again.trusts("evil.example"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::Trust;

    /// Issue #350: the consent to the password grant is per account and per token service.
    #[test]
    fn password_grant_consent_is_per_account_and_host() {
        use super::GrantConsent;
        let dir = std::env::temp_dir().join(format!("commscraft-grant-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut a = GrantConsent::load_in(Some(&dir), "sip:alice@contoso.test");
        assert!(!a.allows("token.contoso.test"));
        assert!(a.remember("token.contoso.test").is_some());
        let again = GrantConsent::load_in(Some(&dir), "alice@contoso.test");
        assert!(again.allows("TOKEN.contoso.test") && !again.allows("other.contoso.test"));
        assert!(!GrantConsent::load_in(Some(&dir), "bob@contoso.test").allows("token.contoso.test"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #355: an oversized configuration file is not read.
    #[test]
    fn oversized_configuration_files_are_not_read() {
        let dir = std::env::temp_dir().join(format!("commscraft-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("big");
        std::fs::write(&f, "a\n".repeat(200_000)).unwrap();
        assert!(super::read_regular(&f).is_none());
        std::fs::write(&f, "one.example\n").unwrap();
        assert_eq!(super::read_regular(&f).as_deref(), Some("one.example\n"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = Trust::load_in(None, "a@b.c", &[]);
    }
}
