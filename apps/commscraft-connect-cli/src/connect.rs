//! Signing in: the password prompt, the identity provider, discovery with the user's trust
//! decisions, and the connection with its registrar (`Session`).

use super::*;

/// Switches terminal echo back on when dropped – on every return path and on a panic (issue
/// #42). A signal such as Ctrl+C ends the process without it; `stty echo` or `reset` repairs the
/// terminal then (documented residual risk: handling signals would need `unsafe` or another
/// dependency).
pub(crate) struct EchoOff;

impl Drop for EchoOff {
    fn drop(&mut self) {
        let _ = std::process::Command::new("stty").arg("echo").status();
    }
}

pub(crate) type Signed = (
    commscraft_client::signin::Provider,
    commscraft_oidc::token::Tokens,
);

/// The device grant (RFC 8628), or with `browser` the authorization code flow with a loopback
/// redirect (RFC 8252), with a new device key kept in memory only.
pub(crate) fn oidc_sign_in(
    tls: &TlsClient,
    idp: commscraft_discovery::wellknown::IdentityProvider,
    browser: bool,
) -> Result<Signed, String> {
    let key = commscraft_oidc::dpop::DeviceKey::generate().map_err(|e| e.to_string())?;
    let provider = commscraft_client::signin::Provider::discover(tls, idp, key)?;
    let tokens = if browser {
        provider.browser(
            tls,
            &mut |url| {
                eprintln!("open this address in a browser on this computer and sign in:");
                eprintln!("  {url}");
                Ok(())
            },
            &|| false,
        )?
    } else {
        provider.device(
            tls,
            &mut |d| {
                eprintln!("sign in at {}", d.verification_uri);
                eprintln!("  and enter the code {}", d.user_code);
                if let Some(u) = &d.verification_uri_complete {
                    eprintln!("  (or open {u})");
                }
            },
            &|| false,
        )?
    };
    eprintln!(
        "signed in at the identity provider, token valid for {} s ({} bytes)",
        tokens
            .expires_at
            .saturating_sub(commscraft_client::signin::now()),
        tokens.access.len()
    );
    Ok((provider, tokens))
}

/// Reads the password without echo (via `stty`, on Windows the console mode), or the first
/// line of a non-terminal stdin.
pub(crate) fn read_password() -> Result<Password, String> {
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    // Windows has no `stty`: the console's echo is switched off there by `rpassword`.
    #[cfg(windows)]
    if tty {
        // `Password` wipes it when dropped.
        let pw =
            Password::new(rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?);
        if pw.reveal().is_empty() {
            return Err("empty password".into());
        }
        return Ok(pw);
    }
    let mut echo_off = None;
    if tty {
        eprint!("Password: ");
        let _ = std::io::stderr().flush();
        let ok = std::process::Command::new("stty")
            .arg("-echo")
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        // Restore even if `stty -echo` reported a failure after partly applying it.
        echo_off = Some(EchoOff);
        if !ok {
            return Err(
                "cannot switch off terminal echo; pipe the password on standard input instead"
                    .into(),
            );
        }
    }
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if echo_off.take().is_some() {
        eprintln!();
    }
    read.map_err(|e| e.to_string())?;
    let pw = line.trim_end_matches(['\r', '\n']).to_string();
    zeroize::Zeroize::zeroize(&mut line);
    if pw.is_empty() {
        return Err("empty password".into());
    }
    Ok(Password::new(pw))
}

/// Keeps the non-secret parameters of an authentication header (realm, targetname, version,
/// opaque, qop, cnum, snum, …) and replaces the tokens and signatures.
pub(crate) fn redact_auth(value: &str) -> String {
    const SECRET_PARAMS: [&str; 4] = ["gssapi-data", "response", "rspauth", "nonce"];
    match commscraft_sipae::parse_auth_params(value) {
        Ok((scheme, params)) => {
            let shown: Vec<String> = params
                .iter()
                .map(|(k, v)| {
                    if SECRET_PARAMS.contains(&k.as_str()) {
                        format!("{k}=<{} chars redacted>", v.len())
                    } else {
                        format!("{k}=\"{v}\"")
                    }
                })
                .collect();
            format!("{scheme} {}", shown.join(", "))
        }
        Err(_) => format!(
            "{} <redacted>",
            value.split_whitespace().next().unwrap_or("")
        ),
    }
}

fn print_ntlm_info(i: &commscraft_register::NtlmInfo) {
    use commscraft_register::NtlmInfo;
    eprintln!("ntlm: MS-SIPAE version {:?}", i.sipae_version);
    eprintln!(
        "ntlm: server offers {}",
        NtlmInfo::flag_names(i.offered_flags).join(" ")
    );
    if let Some(c) = i.chosen_flags {
        eprintln!("ntlm: client chose  {}", NtlmInfo::flag_names(c).join(" "));
    }
    for (k, v) in &i.names {
        eprintln!("ntlm: {k}: {v}");
    }
    eprintln!(
        "ntlm: timestamp in challenge: {}; MIC sent: {}; channel bindings: none (SIP; MS-SIPAE defines none)",
        i.has_timestamp,
        i.modern && i.has_timestamp
    );
}

pub(crate) fn print_provisioning(p: &prov::Provisioning, user_domain: &str) {
    println!("provisioning: {} groups", p.groups.len());
    if let Some(g) = p.group("ServerConfiguration") {
        let mut c = prov::ServerConfiguration::from_group(g, user_domain);
        if let Some(e) = p.group("endpointConfiguration") {
            c.apply_endpoint_configuration(e);
        }
        let url = |name: &str, u: &Option<prov::ServiceUrl>| {
            if let Some(u) = u {
                let note = if u.in_user_domain {
                    ""
                } else {
                    "  (outside your domain)"
                };
                println!("  {name}: {}{note}", u.url);
            }
        };
        url("address book (internal)", &c.abs_internal);
        url("address book (external)", &c.abs_external);
        url("group expansion (internal)", &c.dlx_internal);
        url("group expansion (external)", &c.dlx_external);
        for (name, v) in [
            ("MRAS", &c.mras_uri),
            ("QoE", &c.qos_uri),
            ("focus factory", &c.focus_factory_uri),
        ] {
            if let Some(v) = v {
                println!("  {name}: {v}");
            }
        }
        if let Some(e) = c.av_encryption {
            println!("  A/V encryption: {e:?}");
        }
        if let Some(u) = c.abs_usage {
            println!("  address book policy: {u:?}");
        }
        if let Some(u) = c.photo_usage {
            println!("  photo policy: {u:?}");
        }
        if !c.rejected.is_empty() {
            println!("  rejected (invalid) values: {}", c.rejected.join(", "));
        }
    }
}

/// Server discovery (OB-06): Autodiscover over HTTPS first, then DNS SRV and the fallback
/// host names. Targets outside the user's SIP domain are not used automatically.
/// Asks on the terminal whether to trust a server outside the SIP domain (never when stdin is
/// not a terminal) and remembers a yes.
fn ask_trust(trust: &mut Trust, host: &str, user_domain: &str, named_by: &str) -> bool {
    let domain = host.to_string();
    if !std::io::stdin().is_terminal() {
        eprintln!("  {host} is outside your SIP domain {user_domain}; to trust it, add --trust-domain {domain}");
        return false;
    }
    eprint!(
        "The server {host} is not in your SIP domain {user_domain}.\n\
         It was named by {named_by} over a verified HTTPS connection.\n\
         Trust this server for signing in (your password goes there)? [y/N] "
    );
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line).is_err()
        || !line.trim().eq_ignore_ascii_case("y")
    {
        return false;
    }
    if let Some(f) = trust.remember(&domain) {
        eprintln!("  remembered in {}", f.display());
    }
    true
}

pub(crate) fn discover(
    tls: &TlsClient,
    aor: &str,
    user_domain: &str,
    verbose: bool,
    trust: &mut Trust,
) -> Result<Vec<(String, u16)>, String> {
    let mut log = |line: &str| {
        if line.starts_with('<') || line.starts_with('{') {
            eprintln!("{}", term::quoted(line));
        } else {
            eprintln!("{line}");
        }
    };
    let mut confirm = |host: &str, domain: &str, named_by: &str, trust: &mut Trust| {
        ask_trust(trust, host, domain, named_by)
    };
    commscraft_client::setup::discover(
        tls,
        aor,
        user_domain,
        trust,
        &mut commscraft_client::setup::Discovery {
            log: &mut log,
            verbose,
            confirm: &mut confirm,
        },
    )
}

pub(crate) struct Session {
    pub(crate) conn: SipConnection,
    pub(crate) keepalive: Option<KeepAlive>,
    pub(crate) verbose: bool,
    pub(crate) aor: String,
    pub(crate) epid: String,
    pub(crate) gruu: String,
    pub(crate) via_host: String,
    pub(crate) rng: OsRandom,
}

pub(crate) enum Pumped {
    Nothing,
    Registered,
    Done,
    /// TLS-DSK needs a user certificate from this provisioning service.
    CertificateNeeded(String),
    /// A message that is not for the registrar (a response to one of our own requests).
    Message(Message),
}

impl Session {
    pub(crate) fn send(&mut self, m: &Message) -> Result<(), String> {
        if self.verbose {
            show(">>>", m);
        }
        self.conn.send(m).map_err(|e| e.to_string())?;
        if let Some(k) = &mut self.keepalive {
            k.on_data_sent(now());
        }
        Ok(())
    }

    pub(crate) fn hex(&mut self, n: usize) -> String {
        hex(&mut self.rng, n)
    }

    pub(crate) fn via(&mut self) -> String {
        let branch = self.hex(8);
        format!("SIP/2.0/TLS {};branch=z9hG4bK{branch}", self.via_host)
    }

    /// A new out-of-dialog request from this endpoint (RE-03: epid in From; GRUU as Contact).
    pub(crate) fn request(&mut self, method: &str, uri: &str) -> Message {
        let mut m = Message::request(method, uri);
        let via = self.via();
        m.push_header("Via", &via);
        m.push_header("Max-Forwards", "70");
        let tag = self.hex(5);
        m.push_header(
            "From",
            &format!("<{}>;tag={tag};epid={}", self.aor, self.epid),
        );
        m.push_header("To", &format!("<{uri}>"));
        let call_id = self.hex(16);
        m.push_header("Call-ID", &call_id);
        m.push_header("CSeq", &format!("1 {method}"));
        m.push_header("Contact", &format!("<{}>", self.gruu));
        m.push_header("User-Agent", &user_agent());
        m
    }

    /// Receives one message (or a timeout) and lets the registrar handle what is its business.
    pub(crate) fn pump(
        &mut self,
        reg: &mut Registrar<OsRandom>,
        verbose: bool,
    ) -> Result<Pumped, String> {
        let msg = self.conn.recv().map_err(|e| e.to_string())?;
        let events = match &msg {
            Some(m) => {
                if verbose {
                    show("<<<", m);
                }
                reg.on_message(m, now())
            }
            None => reg.on_tick(now()),
        };
        if let Some(k) = &mut self.keepalive {
            if let Some(bytes) = k.on_tick(now()) {
                self.conn.send_raw(bytes).map_err(|e| e.to_string())?;
            }
        }
        let mut result = Pumped::Nothing;
        let handled = !events.is_empty();
        for e in events {
            match e {
                Event::Send(m) => {
                    let is_authenticate = m
                        .header_values("Authorization")
                        .any(|v| v.contains("gssapi-data") && !v.contains("gssapi-data=\"\""));
                    if verbose && is_authenticate {
                        if let Some(i) = reg.ntlm_info() {
                            print_ntlm_info(i);
                        }
                    }
                    self.send(&m)?
                }
                Event::Registered(r) => {
                    println!(
                        "registered: expires {} s, GRUU {}",
                        r.expires,
                        r.gruu.as_deref().unwrap_or("-")
                    );
                    if let Some(g) = &r.gruu {
                        self.gruu = g.clone();
                    }
                    if self.keepalive.is_none() {
                        match r.keepalive_timeout {
                            Some(t) => {
                                println!("keep-alive: every {} s", t * 2 / 3);
                                self.keepalive = Some(KeepAlive::new(t, now()));
                            }
                            None => println!("keep-alive: not negotiated"),
                        }
                    }
                    result = Pumped::Registered;
                }
                Event::Redirected(t) => {
                    println!(
                        "redirected to home pool {}:{}; run again with --server {}:{}",
                        t.host, t.port, t.host, t.port
                    );
                    result = Pumped::Done;
                }
                Event::Unregistered => {
                    println!("signed out");
                    result = Pumped::Done;
                }
                Event::Deregistered(d) => {
                    println!("deregistered by the server: {d:?}");
                    result = Pumped::Done;
                }
                Event::SurvivableMode => println!("server reports survivable mode"),
                Event::CertificateNeeded { sts_uri } => {
                    result = Pumped::CertificateNeeded(sts_uri);
                }
                Event::Authentication { scheme, fallback } => match fallback {
                    Some(why) => {
                        println!("authentication: {} – {}", term::clean(&why), scheme.name())
                    }
                    None => println!("authentication: {}", scheme.name()),
                },
                Event::Failed(f) => return Err(format!("sign-in failed: {f:?}")),
            }
        }
        if !handled {
            if let Some(m) = msg {
                return Ok(Pumped::Message(m));
            }
        }
        Ok(result)
    }

    /// Waits up to `secs` seconds for a request of the peer in `dialog` (e.g. NOTIFY). It must
    /// carry a valid signature (AE-32), otherwise it is dropped; it is answered with a signed
    /// 200 OK.
    pub(crate) fn wait_peer_request(
        &mut self,
        reg: &mut Registrar<OsRandom>,
        dialog: &Dialog,
        secs: u64,
    ) -> Result<Option<Message>, String> {
        let Some(m) = self.next_peer_request(reg, dialog, secs)? else {
            return Ok(None);
        };
        let ok = commscraft_sip_msg::dialog::response_to(&m, 200, "OK");
        self.send_signed(reg, ok)?;
        Ok(Some(m))
    }

    /// The next request of the peer in `dialog` within `secs` seconds, with a valid signature
    /// (AE-32); unsigned ones are dropped. Not answered yet.
    pub(crate) fn next_peer_request(
        &mut self,
        reg: &mut Registrar<OsRandom>,
        dialog: &Dialog,
        secs: u64,
    ) -> Result<Option<Message>, String> {
        let started = now();
        while now().saturating_sub(started) < secs {
            if let Pumped::Message(m) = self.pump(reg, self.verbose)? {
                if !dialog.is_peer_request(&m) {
                    continue;
                }
                if !reg.verify_message(&m) {
                    eprintln!(
                        "dropped a {} without a valid signature",
                        m.method().unwrap_or("request")
                    );
                    continue;
                }
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    pub(crate) fn send_signed(
        &mut self,
        reg: &mut Registrar<OsRandom>,
        mut m: Message,
    ) -> Result<(), String> {
        reg.sign_request(&mut m).map_err(|e| format!("{e:?}"))?;
        self.send(&m)
    }

    /// Adds Via (new branch), Max-Forwards, Contact (GRUU) and User-Agent to an in-dialog request.
    pub(crate) fn complete(&mut self, m: &mut Message) {
        let via = self.via();
        m.headers.insert(
            0,
            commscraft_sip_msg::Header {
                name: "Via".into(),
                value: via,
            },
        );
        m.push_header("Max-Forwards", "70");
        let contact = format!("<{}>", self.gruu);
        m.push_header("Contact", &contact);
        m.push_header("User-Agent", &user_agent());
    }

    /// Sends a signed request and waits for its final answer, which must carry a valid signature
    /// (AE-32); provisional answers are skipped, other traffic goes to the registrar.
    pub(crate) fn transact(
        &mut self,
        reg: &mut Registrar<OsRandom>,
        req: &Message,
    ) -> Result<Message, String> {
        self.transact_within(reg, req, 32)
    }

    /// Like `transact`, with an own timeout (an INVITE may ring longer than a transaction).
    pub(crate) fn transact_within(
        &mut self,
        reg: &mut Registrar<OsRandom>,
        req: &Message,
        secs: u64,
    ) -> Result<Message, String> {
        self.send(req)?;
        let call_id = req.call_id().ok().flatten().unwrap_or("").to_string();
        let cseq = req
            .cseq()
            .ok()
            .flatten()
            .map(|c| (c.number, c.method.to_string()));
        let started = now();
        loop {
            if now().saturating_sub(started) > secs {
                return Err(format!(
                    "no answer to {}",
                    req.method().unwrap_or("request")
                ));
            }
            match self.pump(reg, self.verbose)? {
                Pumped::Message(m) => {
                    let ours = m.is_response()
                        && m.call_id().ok().flatten() == Some(call_id.as_str())
                        && m.cseq()
                            .ok()
                            .flatten()
                            .map(|c| (c.number, c.method.to_string()))
                            == cseq;
                    if !ours || m.status_code().is_some_and(|c| c < 200) {
                        continue;
                    }
                    if !reg.verify_message(&m) {
                        return Err(format!(
                            "answer {} without a valid signature - not trusted",
                            m.status_code().unwrap_or(0)
                        ));
                    }
                    return Ok(m);
                }
                Pumped::Done => return Err("the registration ended".into()),
                Pumped::Nothing | Pumped::Registered | Pumped::CertificateNeeded(_) => {}
            }
        }
    }
}
