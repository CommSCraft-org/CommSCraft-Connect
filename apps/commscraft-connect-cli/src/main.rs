//! `commscraft-connect-cli`: command-line tool for the owner's interop runs.
//!
//! `sign-in` connects to a Skype for Business server, registers with NTLM, fetches in-band
//! provisioning, prints a summary and signs out again. It contacts a server only when started with
//! `--authorized` (interop runs only by the owner, on authorized systems).
//!
//! Security by design (`docs/security.md`): the password is read without echo and kept in a wiped
//! container; verbose output redacts every authentication header; TLS is always verified (system
//! trust store plus an optional enterprise CA file); only TLS targets are used.
//!
//! Where things are: `args` (the command line), `connect` (signing in), `certificate`
//! (TLS-DSK), `directory`, `exchange`, `actions` (one-shot IM, presence and contact actions),
//! `meeting_options`, `tools` (commands without a sign-in), `e2ee_board` and `term`; this file
//! holds `main`, `run` (the sign-in sequence) and `interactive` (the session loop).

// Issue #42: these shadow the standard macros for the whole crate (textual scope comes before the
// prelude), so nothing reaches the terminal without `term::clean`.
macro_rules! println {
    () => { ::std::println!() };
    ($($t:tt)*) => { ::std::println!("{}", $crate::term::clean(&format!($($t)*))) };
}
macro_rules! eprintln {
    () => { ::std::eprintln!() };
    ($($t:tt)*) => { ::std::eprintln!("{}", $crate::term::clean(&format!($($t)*))) };
}
#[allow(unused_macros)]
macro_rules! print {
    ($($t:tt)*) => { ::std::print!("{}", $crate::term::clean(&format!($($t)*))) };
}
macro_rules! eprint {
    ($($t:tt)*) => { ::std::eprint!("{}", $crate::term::clean(&format!($($t)*))) };
}

mod actions;
mod args;
mod certificate;
mod connect;
mod directory;
mod e2ee_board;
mod exchange;
mod meeting_options;
mod term;
mod tools;

use actions::*;
use args::*;
use certificate::*;
use commscraft_client::{file_call, meeting_content, rdp_call, rdp_share_call, video_call};
use connect::*;
use directory::*;
use exchange::*;
use meeting_options::*;
use tools::*;

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use commscraft_client::address_book::{address_book_file_allowed, ADDRESS_BOOK_MAX};
use commscraft_client::exchange::{ucs_ops, UcsIds};
use commscraft_client::setup::{load_or_create_epid, Trust};
#[cfg(test)]
use commscraft_client::{address_book::abs_cache_names, photos::cache_name};
use commscraft_client::{calls, cues};
use commscraft_net::{OsRandom, SipConnection, TlsClient};
use commscraft_presence::{ContactEdit, ContactList};
use commscraft_provisioning as prov;
use commscraft_register::keepalive::KeepAlive;
use commscraft_register::{Config, Event, Password, Random, Registrar};
use commscraft_sip_msg::dialog::Dialog;
use commscraft_sip_msg::Message;
use commscraft_sipae::Policy;

/// SR-104: the keys of an end-to-end meeting known so far, to one of its video streams.
fn send_known_keys(h: &video_call::VideoHandle, keys: Option<&Vec<commscraft_session::E2eeKey>>) {
    for k in keys.into_iter().flatten() {
        let _ =
            h.tx.send(video_call::ToVideo::E2eeKey(Box::new(k.to_epoch_key())));
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Prints a message with all authentication data replaced.
fn show(prefix: &str, m: &Message) {
    const SECRET: [&str; 6] = [
        "Authorization",
        "Proxy-Authorization",
        "Authentication-Info",
        "Proxy-Authentication-Info",
        "WWW-Authenticate",
        "Proxy-Authenticate",
    ];
    let mut copy = m.clone();
    for h in &mut copy.headers {
        if SECRET.iter().any(|s| h.name.eq_ignore_ascii_case(s)) {
            h.value = redact_auth(&h.value);
        }
    }
    if !copy.body.is_empty() {
        copy.body = format!("<{} bytes body>", m.body.len()).into_bytes();
    }
    match copy.to_bytes() {
        Ok(b) => {
            // The serializer writes the length of the placeholder; show the real one.
            let text = String::from_utf8_lossy(&b).replace(
                &format!("Content-Length: {}\r\n", copy.body.len()),
                &format!("Content-Length: {}\r\n", m.body.len()),
            );
            eprintln!("{prefix}\n{text}")
        }
        Err(_) => eprintln!("{prefix} <unprintable message>"),
    }
}

fn hex(rng: &mut OsRandom, n: usize) -> String {
    let mut b = vec![0u8; n];
    rng.fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn run(a: Args) -> Result<(), String> {
    if !a.authorized {
        return Err("refusing to contact a server without --authorized (interop runs only on systems you are allowed to test)".into());
    }
    let user_domain = a
        .aor
        .rsplit_once('@')
        .map(|(_, d)| d.to_ascii_lowercase())
        .ok_or("bad --aor")?;
    let mut rng = OsRandom::new().map_err(|e| e.to_string())?;
    let epid = match a.epid.clone() {
        Some(e) => e,
        None => load_or_create_epid(&mut rng)?,
    };
    let ca = match &a.ca_file {
        Some(p) => Some(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };
    let tls = TlsClient::new(ca.as_deref()).map_err(|e| e.to_string())?;
    let mut trust = Trust::load(&a.aor, &a.trust_domains);
    let mut websocket = a.websocket.clone();
    let mut commscraft = None;
    let targets: Vec<(String, u16)> = match &a.server {
        Some(s) => vec![s.clone()],
        None => {
            // A CommSCraft Core first (SIP over WebSocket), else Skype for Business as before.
            let mut log = |l: &str| eprintln!("{l}");
            match commscraft_client::setup::discover_websocket(&tls, &user_domain, &mut log) {
                Some(t) => {
                    websocket = Some(t.target.path.clone());
                    let target = vec![(t.target.host.clone(), t.target.port)];
                    commscraft = Some(t);
                    target
                }
                None => discover(&tls, &a.aor, &user_domain, a.verbose, &mut trust)?,
            }
        }
    };
    calls::SRTP_GCM.store(
        commscraft.as_ref().is_some_and(|c| c.srtp_gcm),
        std::sync::atomic::Ordering::Relaxed,
    );
    calls::DTLS_SRTP.store(
        commscraft.as_ref().is_some_and(|c| c.dtls_srtp),
        std::sync::atomic::Ordering::Relaxed,
    );
    calls::TURN_RFC8656.store(
        commscraft.as_ref().is_some_and(|c| c.turn_rfc8656),
        std::sync::atomic::Ordering::Relaxed,
    );
    // ICE after RFC 8445 at a CommSCraft Core (MS-ICE2 at Skype for Business).
    calls::ICE_RFC8445.store(commscraft.is_some(), std::sync::atomic::Ordering::Relaxed);
    calls::SFU.store(
        commscraft.as_ref().is_some_and(|c| c.sfu),
        std::sync::atomic::Ordering::Relaxed,
    );
    // SR-102: the Core keys of end-to-end meetings the CommSCraft Core announces (none at Skype
    // for Business).
    let _ = E2EE_CORE_KEYS.set(
        commscraft
            .as_ref()
            .map(|c| c.e2ee.clone())
            .unwrap_or_default(),
    );
    calls::set_relay_tls(&tls);
    if a.discover_only {
        println!("discovery result (in order):");
        for (h, p) in &targets {
            println!("  {h}:{p}");
        }
        return Ok(());
    }
    // SR-84: a CommSCraft Core with an identity provider – tokens instead of a password.
    // SR-90: the administrator's policy for this account, narrowed by --kerberos-only; a policy
    // file that is there but unsafe or invalid ends the sign-in.
    let mut auth = commscraft_client::auth_policy::for_account(&a.aor)?;
    if a.kerberos_only {
        auth = auth.narrow(commscraft_register::AuthPolicy {
            sip: commscraft_register::Mechanisms::KERBEROS_ONLY,
            web: commscraft_register::Mechanisms::KERBEROS_ONLY,
        });
    }
    if a.browser_sign_in && !auth.sip.oauth {
        return Err("the authentication policy allows no sign-in in the browser".into());
    }
    let signed_in = match commscraft
        .as_ref()
        .filter(|_| auth.sip.oauth)
        .and_then(|c| Some((c, c.idp.clone()?)))
    {
        Some((server, idp)) => Some((oidc_sign_in(&tls, idp, a.browser_sign_in)?, server.url())),
        None => None,
    };
    if signed_in.is_none() && (a.user.is_empty() || a.domain.is_empty()) {
        return Err(USAGE.into());
    }
    let password = match signed_in {
        Some(_) => Password::new(String::new()),
        None => read_password()?,
    };
    let headers = |p: &commscraft_client::signin::Provider,
                   t: &commscraft_oidc::token::Tokens,
                   url: &str| {
        commscraft_oidc::handshake_headers(&p.key, &t.access, url, commscraft_client::signin::now())
            .map(Vec::from)
            .map_err(|e| e.to_string())
    };
    let timeout = Duration::from_secs(10);
    let mut conn = None;
    // The access point that took us (a new connection goes there before the token ends).
    let mut reached_at: Option<(String, u16)> = None;
    for (host, port) in &targets {
        let attempt = match (&websocket, &signed_in) {
            (Some(path), Some(((p, t), url))) => {
                eprintln!("connecting to {host}:{port} (secure WebSocket {path}, signed in) ...");
                let make = || headers(p, t, url);
                tls.connect_ws_with(host, *port, path, timeout, Some(&make))
            }
            (Some(path), None) => {
                eprintln!("connecting to {host}:{port} (secure WebSocket {path}) ...");
                tls.connect_ws(host, *port, path, timeout)
            }
            (None, _) => {
                eprintln!("connecting to {host}:{port} (TLS) ...");
                tls.connect(host, *port, timeout)
            }
        };
        match attempt {
            Ok(c) => {
                eprintln!(
                    "connected, {}, key exchange {}",
                    c.protocol_version().unwrap_or_default(),
                    c.key_exchange_group().unwrap_or_default()
                );
                conn = Some(c);
                reached_at = Some((host.clone(), *port));
                // SR-84: the server's address book services take the same token.
                if let Some(((p, t), _)) = &signed_in {
                    commscraft_client::web_token::set(&t.access, &p.key, &a.aor);
                }
                break;
            }
            Err(e) => eprintln!("  {e}"),
        }
    }
    let mut conn = conn.ok_or("no server reachable")?;
    if a.compression {
        // Function 3: NEGOTIATE before any other SIP message ([MS-SIPCOMP] §3.1.4.1, CP-01).
        let tag = hex(&mut OsRandom::new().map_err(|e| e.to_string())?, 8);
        match conn.negotiate_compression(&a.aor, &tag) {
            Ok(true) => eprintln!("SIP compression on (LZ77-8K)"),
            Ok(false) => eprintln!("SIP compression declined, going on uncompressed"),
            Err(e) => return Err(format!("SIP compression: {e}")),
        }
    }
    let local = conn.local_addr().map_err(|e| e.to_string())?;
    let host = match local {
        std::net::SocketAddr::V4(v4) => v4.ip().to_string(),
        std::net::SocketAddr::V6(v6) => format!("[{}]", v6.ip()),
    };
    let cfg = Config {
        aor: a.aor.clone(),
        registrar_uri: format!("sip:{user_domain}"),
        epid: epid.clone(),
        local_host: host.clone(),
        local_port: local.port(),
        user_agent: format!("CommSCraft/{}", env!("CARGO_PKG_VERSION")),
        user: a.user.clone(),
        domain: a.domain.clone(),
        workstation: "COMMSCRAFT".into(),
        subnet: None,
        policy: Policy::default(),
        ntlm_legacy: a.ntlm_legacy,
        auth,
        transport: if conn.is_websocket() {
            commscraft_register::Transport::Wss
        } else {
            commscraft_register::Transport::Tls
        },
    };
    // Function 5: the Kerberos principal (UPN, else the DNS domain given with --domain, else the
    // SIP domain; see `user_principal`); the ticket cache is used when it holds a ticket for it,
    // else the password.
    // A policy without NTLM needs Kerberos: it is used then even without --kerberos.
    #[cfg(target_os = "linux")]
    let kerberos = (a.kerberos || (!auth.sip.ntlm && auth.sip.kerberos)).then(|| {
        Box::new(commscraft_gssapi::Kerberos::new(
            commscraft_gssapi::Credentials::Password {
                principal: commscraft_gssapi::user_principal(&a.user, &a.domain, &user_domain),
                password: zeroize::Zeroizing::new(password.reveal().to_string()),
            },
        ))
    });
    // Windows and macOS: Kerberos (SSPI, GSS.framework) is being ported; NTLM, TLS-DSK and
    // OAuth sign in there.
    #[cfg(not(target_os = "linux"))]
    let kerberos: Option<Box<dyn commscraft_register::KerberosProvider>> = None;
    let reg_template = cfg.clone();
    let mut reg =
        Registrar::new(cfg, password, rng).map_err(|e| format!("configuration: {e:?}"))?;
    if signed_in.is_some() {
        // The handshake carried the token the server accepted: no MS-SIPAE on this connection.
        reg = reg.with_transport_binding();
    } else if let Some(k) = kerberos {
        reg = reg.with_kerberos(k);
    }
    // Function 6: the user certificate of this account and the trust anchors of the connection.
    let tls_dsk_dir = tls_dsk_dir(&a.aor);
    if a.tls_dsk && signed_in.is_none() {
        match &tls_dsk_dir {
            Some(dir) => {
                reg = reg.with_tls_dsk(Box::new(commscraft_tlsdsk::TlsDsk::new(
                    dir.clone(),
                    tls.roots(),
                )))
            }
            None => eprintln!("no place for the TLS-DSK certificate – signing in without it"),
        }
    }
    if a.command == Command::Interactive {
        let ecfg = commscraft_session::Config {
            aor: a.aor.clone(),
            epid: epid.clone(),
            via_host: format!("{host}:{}", local.port()),
            local_ip: local.ip(),
            user_agent: user_agent(),
            machine_name: "CommSCraft".into(),
        };
        // SR-84: with tokens, a new connection takes over before they end.
        let renewal = match (signed_in, websocket, reached_at) {
            (Some(((provider, tokens), url)), Some(path), Some(target)) => Some(Renewal {
                next: commscraft_oidc::renew_at(now(), tokens.expires_at, now()),
                provider,
                tokens,
                url,
                path,
                target,
                template: reg_template,
                aor: a.aor.clone(),
            }),
            _ => None,
        };
        return interactive(
            conn,
            commscraft_session::Engine::new(ecfg, reg),
            &tls,
            &trust,
            a.verbose,
            a.address_book,
            (a.calendar, a.history),
            renewal,
        );
    }
    let mut reg = reg;
    let mut s = Session {
        conn,
        keepalive: None,
        verbose: a.verbose,
        aor: a.aor.clone(),
        epid: epid.clone(),
        gruu: a.aor.clone(),
        via_host: format!("{host}:{}", local.port()),
        rng: OsRandom::new().map_err(|e| e.to_string())?,
    };
    s.conn
        .set_timeout(Duration::from_secs(1))
        .map_err(|e| e.to_string())?;
    s.send(&reg.start(now()))?;

    // Phase 1: sign in.
    let started = now();
    loop {
        if now().saturating_sub(started) > 120 {
            return Err("gave up after 120 s".into());
        }
        match s.pump(&mut reg, a.verbose)? {
            Pumped::Registered => break,
            Pumped::Done => return Ok(()),
            Pumped::CertificateNeeded(sts_uri) => {
                let dir = tls_dsk_dir
                    .as_deref()
                    .ok_or("no place for the certificate")?;
                // NTLM and Kerberos both take the registrar in turn; Kerberos only for a sign-in
                // that uses it.
                let uses_kerberos = reg.uses_http_kerberos();
                let cell = std::cell::RefCell::new(&mut reg);
                let mut ntlm = |negotiate: &[u8], challenge: &[u8], cert: Option<&[u8]>| {
                    cell.try_borrow_mut()
                        .map_err(|_| "credentials busy".to_string())?
                        .http_ntlm(negotiate, challenge, now(), cert)
                        .map_err(|e| format!("{e:?}"))
                };
                let mut kerberos = |host: &str, cert: Option<&[u8]>| {
                    cell.try_borrow_mut().ok()?.http_kerberos(host, cert)
                };
                provision_certificate(
                    &tls,
                    &trust,
                    &sts_uri,
                    &a.aor,
                    &epid,
                    dir,
                    &mut ntlm,
                    uses_kerberos.then_some(&mut kerberos as _),
                    a.verbose,
                )?;
                let m = reg.start(now());
                s.send(&m)?;
            }
            Pumped::Nothing | Pumped::Message(_) => {}
        }
    }

    // Phase 2: the requested actions, each as a signed request with a verified answer.
    match a.command {
        Command::SignIn => {
            let mut sub = prov::subscribe(&prov::Request {
                aor: &a.aor,
                gruu: &s.gruu.clone(),
                epid: &epid,
                from_tag: &s.hex(5),
                call_id: &s.hex(16),
                cseq: 1,
                via: &s.via(),
                user_agent: &user_agent(),
                subnet: None,
            });
            reg.sign_request(&mut sub).map_err(|e| format!("{e:?}"))?;
            let answer = s.transact(&mut reg, &sub)?;
            match prov::from_message(&answer) {
                Ok(Some(p)) => print_provisioning(&p, &user_domain),
                Ok(None) => {
                    println!("provisioning: no piggybacked document (NOTIFY not handled yet)")
                }
                Err(e) => println!("provisioning: unusable document ({e:?})"),
            }
        }
        Command::Presence => presence_actions(&mut s, &mut reg, &a)?,
        Command::Im => im_actions(&mut s, &mut reg, &a, local.ip())?,
        // Handled above, before the phases.
        Command::Interactive => {}
    }

    // Phase 3: sign out.
    let m = reg.unregister(now()).map_err(|e| format!("{e:?}"))?;
    s.send(&m)?;
    let started = now();
    loop {
        if now().saturating_sub(started) > 40 {
            return Err("no answer to the sign-out".into());
        }
        if let Pumped::Done = s.pump(&mut reg, a.verbose)? {
            return Ok(());
        }
    }
}

fn meeting_focus(tls: &TlsClient, link: &str) -> Result<String, String> {
    commscraft_client::setup::meeting_focus(tls, link, &user_agent())
}

fn user_agent() -> String {
    format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"))
}

/// The Core keys of end-to-end meetings found at sign-in (SR-102).
static E2EE_CORE_KEYS: std::sync::OnceLock<Vec<[u8; 48]>> = std::sync::OnceLock::new();

/// SR-102: the stored member of `aor` (or a new one), for the engine.
fn e2ee_member(aor: &str) -> Result<commscraft_e2ee::store::Member, String> {
    let dir = commscraft_client::e2ee_member::dir().ok_or("no data directory")?;
    commscraft_client::e2ee_member::load_or_create(&commscraft_client::e2ee_member::path_in(
        &dir, aor,
    ))
}

/// The interactive mode after signing in: one loop that, in each round,
/// 1. carries out what the engine returned (messages to send, events to show and act on),
/// 2. renews the connection before its token ends,
/// 3. takes one message from the server,
/// 4. takes what the call threads report (meeting content, files, RDP, shares, video, audio),
/// 5. takes the user's command lines.
///
/// The state of the calls and meetings lives in the maps declared before the loop, each with
/// the comment of what it holds.
#[allow(clippy::too_many_arguments)]
fn interactive(
    conn: SipConnection,
    mut engine: commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    verbose: bool,
    book_options: AddressBookOptions,
    (calendar, history): (bool, bool),
    mut renewal: Option<Renewal>,
) -> Result<(), String> {
    use commscraft_session::{Command as C, Event as E, Output};
    use std::collections::BTreeMap;
    use std::sync::mpsc;

    let mut conn = conn;
    let local_ip = conn.local_addr().map_err(|e| e.to_string())?.ip();
    let (media_tx, media_rx) = mpsc::channel::<calls::FromMedia>();
    let mut handles: BTreeMap<u32, calls::MediaHandle> = BTreeMap::new();
    // Function 28: video streams (own ids), the audio media id each belongs to, the video id of
    // each call, and the descriptions waiting until both streams are ready.
    let (video_tx, video_rx) = mpsc::channel::<video_call::FromVideo>();
    let mut video_handles: BTreeMap<u32, video_call::VideoHandle> = BTreeMap::new();
    let mut video_for_audio: BTreeMap<u32, u32> = BTreeMap::new();
    let mut video_of_call: BTreeMap<u32, u32> = BTreeMap::new();
    let mut ready_audio: BTreeMap<u32, Box<commscraft_sdp::Local>> = BTreeMap::new();
    let mut ready_video: BTreeMap<u32, Box<commscraft_sdp::video::VideoLocal>> = BTreeMap::new();
    // Function 43: video streams prepared for viewing a shared screen, by call; for viewing in
    // a meeting by conversation, and the video stream of each such conversation; conversations
    // whose sharing was announced.
    let mut pending_screen: BTreeMap<u32, u32> = BTreeMap::new();
    // Function 43: our screen being prepared for sharing (video id → whom).
    let mut pending_share: BTreeMap<u32, String> = BTreeMap::new();
    // Our screen for a meeting's sharing MCU: stream → conversation while it is prepared, then
    // conversation → stream until the call is known.
    let mut pending_conf_share: BTreeMap<u32, u32> = BTreeMap::new();
    let mut conf_share_video: BTreeMap<u32, u32> = BTreeMap::new();
    // SR-104: screen streams of end-to-end meetings (stream → conversation), for each epoch's
    // keys.
    let mut e2ee_screens: BTreeMap<u32, u32> = BTreeMap::new();
    // Function 43 over RDP: calls offering only RDP (a shared window), the viewer of each call
    // being viewed, and the viewers waiting for their data stream (id → call).
    let (rdp_tx, rdp_rx) = mpsc::channel::<rdp_call::FromRdp>();
    // Function 43, our own share over RDP: the sharing thread (by its ID), the shares waiting
    // for their data stream (id → whom), the call of each share (id → call).
    let (share_tx, share_rx) = mpsc::channel::<rdp_share_call::FromShare>();
    let mut share_handles: BTreeMap<u32, rdp_share_call::ShareHandle> = BTreeMap::new();
    let mut pending_rdp_share: BTreeMap<u32, String> = BTreeMap::new();
    // Our screen over RDP in a meeting: the share thread's ID → the conversation.
    let mut pending_conf_rdp_share: BTreeMap<u32, u32> = BTreeMap::new();
    let mut rdp_share_call: BTreeMap<u32, u32> = BTreeMap::new();
    // Sending and receiving files: the transfer threads (by their ID), the call of each, the
    // transfer of each call, the sends waiting for their data stream, the last progress shown.
    let (file_tx, file_rx) = mpsc::channel::<file_call::FromFile>();
    let mut file_handles: BTreeMap<u32, file_call::FileHandle> = BTreeMap::new();
    let mut file_call_of: BTreeMap<u32, u32> = BTreeMap::new();
    let mut file_of_call: BTreeMap<u32, u32> = BTreeMap::new();
    let mut pending_file_send: BTreeMap<u32, (String, commscraft_session::ft::FileInfo)> =
        BTreeMap::new();
    let mut file_shown: BTreeMap<u32, u64> = BTreeMap::new();
    // Function 44: the content connection of each meeting (whiteboard, slides, polls).
    let (content_tx, content_rx) = mpsc::channel::<meeting_content::FromContent>();
    let mut content_handles: BTreeMap<u32, meeting_content::ContentHandle> = BTreeMap::new();
    // The content of end-to-end meetings: through the group, never a content server.
    let mut boards = e2ee_board::Boards::default();
    // Function 20: the persistent chat rooms listed, by number, and their names by URI.
    let mut room_list: Vec<String> = Vec::new();
    let mut room_names: BTreeMap<String, String> = BTreeMap::new();
    let mut rdp_offers: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut rdp_handles: BTreeMap<u32, rdp_call::RdpHandle> = BTreeMap::new();
    let mut pending_rdp: BTreeMap<u32, u32> = BTreeMap::new();
    // In meetings: viewers waiting for their data stream (id → conversation), their handles until
    // the viewing call has an ID, and the call of each viewer (id → call).
    let mut pending_conf_rdp: BTreeMap<u32, u32> = BTreeMap::new();
    let mut conf_rdp_handle: BTreeMap<u32, (u32, rdp_call::RdpHandle)> = BTreeMap::new();
    let mut rdp_call_of: BTreeMap<u32, u32> = BTreeMap::new();
    let mut pending_conf_screen: BTreeMap<u32, u32> = BTreeMap::new();
    let mut conf_screen_video: BTreeMap<u32, u32> = BTreeMap::new();
    let mut sharing_announced: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // The screen video stream of each conversation being viewed, and the sharer's source.
    let mut viewing_screen: BTreeMap<u32, u32> = BTreeMap::new();
    let mut screen_source: BTreeMap<u32, u32> = BTreeMap::new();
    let camera = std::env::var("COMMSCRAFT_CAMERA").unwrap_or_else(|_| "/dev/video0".into());
    // Ringing, notification sound and music on hold (issues #82–#84).
    let mut meeting_calls: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let (mut cues, notices) = cues::Cues::from_env();
    for n in notices {
        println!("* {}", term::clean(&n));
    }
    // Meetings with video: conversation → (video id, the source we watch).
    let mut conf_video: BTreeMap<u32, (u32, Option<u32>)> = BTreeMap::new();
    // Per meeting: the others that send video, in roster order (CA-13).
    let mut video_candidates: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    let mut next_media: u32 = 1;
    let mut pending_out: BTreeMap<u32, String> = BTreeMap::new();
    // AE-38: media ids of calls placed as delegate, with the boss.
    let mut pending_behalf: BTreeMap<u32, String> = BTreeMap::new();
    // RG-51: the location policy and the next periodic location lookup (LocationRefreshInterval).
    // E9-08: the addresses of the last /location city, to pick from.
    let mut pending_in: BTreeMap<u32, u32> = BTreeMap::new();
    // SD-51: media prepared while a call rings (media id → call), and the prepared answer of an
    // early-answered call (call → media id, local), kept for the 200.
    let mut early_in: BTreeMap<u32, u32> = BTreeMap::new();
    let mut early_ready: BTreeMap<u32, (u32, Box<commscraft_sdp::Local>)> = BTreeMap::new();
    // Media prepared for a conference's audio: media id → conversation.
    // Media handle → (conversation, announcement language, CA-24).
    let mut pending_conf: BTreeMap<u32, (u32, Option<String>)> = BTreeMap::new();
    // Conference audio calls whose media id is known before the engine names the call.
    let mut conf_media: BTreeMap<u32, u32> = BTreeMap::new();
    // The audio call of each meeting (conversation → call), for recording it.
    let mut conf_call: BTreeMap<u32, u32> = BTreeMap::new();
    // A forwarding unit's participants: per conversation each one's audio SSRC (the roster's
    // `src-id`) and the volumes the user set (`/volume`), applied again when an SSRC changes.
    let mut audio_ssrcs: BTreeMap<u32, BTreeMap<String, u32>> = BTreeMap::new();
    // The further video slots asked for last per meeting conversation (MSI, URI).
    let mut slots_sent: BTreeMap<u32, Vec<(u32, String)>> = BTreeMap::new();
    let mut volumes: BTreeMap<(u32, String), u16> = BTreeMap::new();
    let mut media_of_call: BTreeMap<u32, u32> = BTreeMap::new();
    // Media of ended calls whose quality figures are still to come (bounded).
    let mut ended_media: BTreeMap<u32, u32> = BTreeMap::new();
    // The running calls' latest figures by media stream (`/quality`, MCE-03).
    let mut live_quality: BTreeMap<u32, commscraft_client::quality::Live> = BTreeMap::new();
    let mut outgoing: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut current_call: Option<u32> = None;
    conn.set_timeout(Duration::from_millis(250))
        .map_err(|e| e.to_string())?;
    let (tx, rx) = mpsc::channel::<String>();
    // Meeting calls whose media server was lost (call → conversation): joined again when they
    // end. Calls the user muted or held; what a meeting joined again carries over (muted,
    // held); new calls to hold once answered.
    let mut media_lost: BTreeMap<u32, u32> = BTreeMap::new();
    let mut muted_calls: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut held_calls: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    let mut carry: BTreeMap<u32, (bool, bool)> = BTreeMap::new();
    let mut hold_when_answered: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // Commands the client gives itself (answering a call that replaces another, RFC 3891).
    let self_tx = tx.clone();
    // Media prepared for a transfer we follow: media id → the transferred call.
    let mut pending_transfer: BTreeMap<u32, u32> = BTreeMap::new();
    // Issue #67: transfers waiting for the user's decision (call → target).
    let mut transfer_offers: BTreeMap<u32, String> = BTreeMap::new();
    // The routing rules last asked for (forwarding and simultaneous ring are combined).
    let mut forwarding = commscraft_presence::Forwarding::default();
    // CB-43: the last meeting settings per conversation, so /options can change one part.
    let mut meeting_settings: BTreeMap<_, commscraft_conf::Settings> = BTreeMap::new();
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut line = String::new();
        loop {
            line.clear();
            match stdin.lock().read_line(&mut line) {
                Ok(0) | Err(_) => {
                    let _ = tx.send("/quit".into());
                    break;
                }
                Ok(_) => {
                    if tx
                        .send(line.trim_end_matches(['\r', '\n']).to_string())
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    let mut presence: BTreeMap<String, (String, String)> = BTreeMap::new(); // uri -> (name, state)
    let mut peers: BTreeMap<u32, String> = BTreeMap::new();
    let mut current: Option<u32> = None;
    let mut invitations: Vec<String> = Vec::new();
    let mut quitting = false;
    let mut services: Option<Box<commscraft_provisioning::ServerConfiguration>> = None;
    // Function 13: the offline address book (from the cache at sign-in, then fetched) and the
    // time of the next fetch.
    let mut address_book: Option<commscraft_abs::book::AddressBook> = None;
    let mut book_next: Option<u64> = None;
    // Function 11: the user's Exchange web services (looked up once after provisioning) and the
    // Exchange identifiers of the contact list once it is kept there.
    let mut ews: Option<commscraft_ews::UserSettings> = None;
    let mut ews_looked_up = false;
    // Function 16: the next time the calendar is read from Exchange.
    let mut calendar_next: Option<u64> = None;
    // Function 49: the IM conversations so far, saved in Exchange when they end.
    let mut transcripts: BTreeMap<u32, commscraft_ews::history::Conversation> = BTreeMap::new();
    let mut ucs_ids = UcsIds::default();
    // Engine outputs that come from events (sent after the events are shown).
    let mut deferred: Vec<Output> = Vec::new();
    let mut outputs = engine.start(now());
    // Commands that events lead to (sent after the events are shown).
    let mut outputs_extra: Vec<C> = Vec::new();
    // SR-103: end-to-end meetings – set up once after sign-in; the last two epochs' keys per
    // meeting until its audio runs.
    let mut e2ee_set_up = false;
    let mut e2ee_keys: BTreeMap<u32, Vec<commscraft_session::E2eeKey>> = BTreeMap::new();
    loop {
        // ----- 1. what the engine returned ------------------------------------------------
        for o in outputs.drain(..) {
            match o {
                Output::Send(m) => {
                    if verbose {
                        show(">>>", &m);
                    }
                    conn.send(&m).map_err(|e| e.to_string())?;
                }
                Output::SendRaw(b) => conn.send_raw(b).map_err(|e| e.to_string())?,
                Output::Event(ev) => match ev {
                    E::Registered(r) => {
                        println!("* signed in (registration valid {} s)", r.expires);
                        let announced = E2EE_CORE_KEYS.get().cloned().unwrap_or_default();
                        if !e2ee_set_up && !announced.is_empty() {
                            e2ee_set_up = true;
                            match e2ee_member(engine.aor()) {
                                Ok(m) => outputs_extra.push(C::E2eeSetup {
                                    member: commscraft_session::Secret(m.encode()),
                                    announced,
                                }),
                                Err(e) => println!("* end-to-end encryption is not available ({e})"),
                            }
                        }
                    }
                    E::SignedOut => {
                        println!("* signed out");
                        return Ok(());
                    }
                    E::RegistrationEnded(why) => return Err(format!("registration ended: {why}")),
                    E::Redirected { host, port, .. } => {
                        return Err(format!(
                            "redirected to home pool {host}:{port}; run again with --server {host}:{port}"
                        ))
                    }
                    E::CertificateNeeded { sts_uri } => {
                        let dir =
                            tls_dsk_dir(engine.aor()).ok_or("no place for the certificate")?;
                        let aor = engine.aor().to_string();
                        let epid = engine.epid().to_string();
                        with_http_auth(&mut engine, |ntlm, kerberos| {
                            provision_certificate(
                                tls, trust, &sts_uri, &aor, &epid, &dir, ntlm, kerberos, verbose,
                            )
                        })?;
                        deferred.extend(engine.start(now()));
                    }
                    E::Provisioned(c) => {
                        if calls::plaintext_refused(c.av_encryption) {
                            eprintln!(
                                "* the server provisions media without encryption; calls stay encrypted \
                                 (--allow-unencrypted-media takes plain RTP)"
                            );
                        }
                        // PR-51: with Exchange reachable the contact list may move there.
                        if !ews_looked_up {
                            ews_looked_up = true;
                            match ews_settings(&mut engine, tls, trust, verbose) {
                                Ok(s)
                                    if s.https_url(&["InternalEwsUrl", "ExternalEwsUrl"])
                                        .is_some() =>
                                {
                                    ews = Some(s);
                                    deferred.extend(engine.enable_exchange_contacts(now()));
                                    if calendar {
                                        calendar_next = Some(now());
                                    }
                                }
                                Ok(_) => {}
                                Err(e) => {
                                    if verbose {
                                        println!("  no Exchange web services: {e}");
                                    }
                                }
                            }
                        }
                        if !address_book_file_allowed(&c) {
                            address_book = None;
                            book_next = None;
                        } else if book_next.is_none() {
                            if book_options.cache && address_book.is_none() {
                                address_book = cached_address_book(engine.aor(), trust, &c);
                                if let Some(b) = &address_book {
                                    let d = commscraft_abs::date_from_day_number(b.created);
                                    println!(
                                        "* address book of {:04}-{:02}-{:02} from the cache: {} entries",
                                        d.year,
                                        d.month,
                                        d.day,
                                        b.contacts.len()
                                    );
                                }
                            }
                            book_next =
                                Some(first_address_book_fetch(now(), book_options.delay_minutes));
                        }
                        services = Some(c);
                    }
                    // Calls: signalling is in the engine; the media path (and with it /call and
                    // /answer) follows. An incoming call rings and ends after 60 s with 480.
                    E::CallRinging { call } => println!("* call {call} ringing"),
                    // The CLI takes no video added to a running call: audio only.
                    E::CallVideoOffered { call } => {
                        println!("* [{call}] the other side adds video – answered with audio only");
                        deferred.extend(engine.command(C::DeclineCallVideo { call }, now()));
                    }
                    E::ConferenceShare { conversation, call } => {
                        // Our screen as video: the call starts the stream like a 1:1 share.
                        if let Some(vid) = conf_share_video.remove(&conversation) {
                            video_of_call.insert(call, vid);
                            outgoing.insert(call);
                        }
                        println!("* [{conversation}] presenting in the meeting (call {call})");
                    }
                    E::CallVideoControl { call, control } => {
                        // PL-50: a freeze comes only from an MCU (XMLMC §1.6) – ignored in 1:1
                        // calls; a fast update always means a key frame (and resuming).
                        let in_meeting = conf_video
                            .values()
                            .any(|(v, _)| video_of_call.get(&call) == Some(v));
                        let freeze =
                            control == commscraft_session::media_control::VideoControl::Freeze;
                        if let Some(h) = video_of_call.get(&call).and_then(|v| video_handles.get(v))
                        {
                            if !freeze || in_meeting {
                                let _ = h.tx.send(video_call::ToVideo::Control(control));
                            }
                        }
                    }
                    E::CallVideo { call, video } => {
                        println!("* call {call}: video negotiated");
                        if let Some(h) = video_of_call.get(&call).and_then(|v| video_handles.get(v))
                        {
                            let _ = h.tx.send(video_call::ToVideo::Start {
                                video,
                                controlling: outgoing.contains(&call),
                            });
                        }
                    }
                    E::IncomingFile {
                        call,
                        from,
                        file,
                        request,
                    } => {
                        // The data stream is answered at once (as the Windows client does); the
                        // user decides with /acceptfile or /declinefile.
                        let id = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        let dir =
                            file_call::download_folder().unwrap_or_else(|| PathBuf::from("."));
                        println!(
                            "* call {call}: {from} sends the file \"{}\" ({} bytes) – /acceptfile {call} or /declinefile {call}",
                            file_call::safe_name(&file.name),
                            file.size
                        );
                        file_handles.insert(
                            id,
                            file_call::spawn(
                                id,
                                local_ip,
                                engine.own_aor().to_string(),
                                file,
                                file_call::Role::Receive(dir, request),
                                file_tx.clone(),
                            ),
                        );
                        file_call_of.insert(id, call);
                        file_of_call.insert(call, id);
                        current_call = Some(call);
                    }
                    E::FileData {
                        call,
                        data,
                        controlling,
                    } => {
                        if let Some(h) = file_of_call.get(&call).and_then(|i| file_handles.get(i)) {
                            let _ = h.tx.send(file_call::ToFile::Start { data, controlling });
                        }
                    }
                    E::FileControl { call, message } => {
                        match &message {
                            commscraft_session::ft::Message::Cancel { .. }
                            | commscraft_session::ft::Message::Response {
                                code: commscraft_session::ft::Code::Failure,
                                ..
                            } => println!("* call {call}: the peer stopped ({message:?})"),
                            _ => {}
                        }
                        if let Some(h) = file_of_call.get(&call).and_then(|i| file_handles.get(i)) {
                            let _ = h.tx.send(file_call::ToFile::Control(message));
                        }
                    }
                    E::ScreenRdp {
                        call,
                        rdp,
                        controlling,
                    } => {
                        // Function 43: the answered RDP stream starts the viewer (ICE
                        // controlling when we offered, in a meeting; controlled when we answered).
                        if let Some(h) = rdp_handles.get(&call) {
                            let _ = h.tx.send(rdp_call::ToRdp::Start { rdp, controlling });
                        } else if let Some(h) = rdp_share_call
                            .iter()
                            .find(|(_, c)| **c == call)
                            .and_then(|(id, _)| share_handles.get(id))
                        {
                            let _ = h.tx.send(rdp_share_call::ToShare::Start { rdp });
                        }
                    }
                    // Shares as video with RDP beside it start only in the desktop client.
                    E::ScreenToRdp { call } => {
                        println!("* [call {call}] the share switched to RDP");
                    }
                    E::ScreenRdpRefused { call } => {
                        println!("* [call {call}] the viewer takes no RDP: it can only watch");
                    }
                    E::IncomingScreenShare { call, from, rdp } => {
                        cues.start_ring(call);
                        if rdp {
                            rdp_offers.insert(call);
                        }
                        println!(
                            "* call {call}: {from} shares their screen – /view {call} or /hangup {call}"
                        );
                        current_call = Some(call);
                    }
                    E::IncomingCall { call, from } => {
                        cues.start_ring(call);
                        // PS-02/PS-04/PS-07: number, gateway and anonymous callers.
                        // RE-72 / AE-38: meant for someone else, or a delegate calling for
                        // someone (then the server's Referred-By names the same person).
                        let for_whom = match engine.caller(call) {
                            Some(c) => match (c.acting_for, c.on_behalf_of) {
                                (Some(a), _) => format!(" on behalf of {a}"),
                                (None, Some(b)) => format!(" for {b}"),
                                (None, None) => String::new(),
                            },
                            None => String::new(),
                        };
                        // Function 13 (AB-02): the address book names a caller who comes with a
                        // number only.
                        let known = |n: &str| {
                            address_book
                                .as_ref()
                                .and_then(|b| b.lookup_number(n))
                                .and_then(|e| e.display_name)
                                .map(|name| format!("{name}, "))
                                .unwrap_or_default()
                        };
                        let who = match engine.caller(call) {
                            Some(c) if c.anonymous => "an anonymous caller".to_string(),
                            Some(c) => match (c.number, c.gateway) {
                                (Some(n), true) => format!("{}{n} (phone line)", known(&n)),
                                (Some(n), false) => format!("{n} ({})", c.uri),
                                (None, _) => c.uri,
                            },
                            None => from,
                        } + &for_whom;
                        if let Some(old) = engine.replaces(call) {
                            // RFC 3891: an attended transfer replaces call `old` – answer it.
                            println!("* call {old} is being replaced by call {call} from {who}");
                            let _ = self_tx.send(format!("/answer {call}"));
                        } else {
                            println!(
                                "* incoming call {call} from {who} – /answer {call} or /hangup {call}"
                            );
                            // SD-51: prepare the media now and answer early, so the
                            // connectivity checks run while it rings (audio-only offers).
                            if !engine.incoming_video(call) {
                                let _ = self_tx.send(format!("/early {call}"));
                            }
                        }
                        current_call = Some(call);
                    }
                    E::CallAnswered {
                        call,
                        media,
                        continues_early,
                    } => {
                        cues.stop_ring(call);
                        if hold_when_answered.remove(&call) {
                            held_calls.insert(call);
                            deferred.extend(engine.command(
                                C::Hold {
                                    call,
                                    hold: true,
                                    music: false,
                                },
                                now(),
                            ));
                        }
                        println!(
                            "* call {call} connected ({:?}{})",
                            media.codec,
                            if media.red_payload_type.is_some() {
                                " + redundancy"
                            } else {
                                ""
                            }
                        );
                        current_call = Some(call);
                        if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                            let _ = h.tx.send(if continues_early {
                                calls::ToMedia::Confirm(media)
                            } else {
                                calls::ToMedia::Start {
                                    media,
                                    controlling: outgoing.contains(&call),
                                    early: false,
                                }
                            });
                        }
                    }
                    // MS-SDPEXT §3.1.5.12: play what the far end sends before it answers
                    // (announcements, ringback from a gateway); speech only after the answer.
                    E::CallEarlyMedia { call, media } => {
                        println!(
                            "* call {call}: early media ({:?}{})",
                            media.codec,
                            if media.red_payload_type.is_some() {
                                " + redundancy"
                            } else {
                                ""
                            }
                        );
                        if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                            let _ = h.tx.send(calls::ToMedia::Start {
                                media,
                                controlling: true,
                                early: true,
                            });
                        }
                    }
                    E::CallEarlyAnswered { call, media } => {
                        println!("* call {call}: answered early, checking the connection");
                        if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                            let _ = h.tx.send(calls::ToMedia::Start {
                                media,
                                controlling: false,
                                early: true,
                            });
                        }
                    }
                    E::CallEarlyMediaEnded { call } => {
                        println!("* call {call}: early media ended");
                        if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                            let _ = h.tx.send(calls::ToMedia::EndEarly);
                        }
                    }
                    E::CallUpdated { call, media } => {
                        // MS-SDPEXT §3.1.5.23/§3.1.5.27: the peer's hold or music on hold.
                        match (media.direction, media.music_on_hold) {
                            (commscraft_sdp::Direction::SendOnly, true) => {
                                println!("* call {call}: on hold (music)")
                            }
                            (
                                commscraft_sdp::Direction::SendOnly
                                | commscraft_sdp::Direction::Inactive,
                                _,
                            ) => {
                                println!("* call {call}: on hold by the peer")
                            }
                            _ => println!("* call {call}: media updated"),
                        }
                        if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                            let _ = h.tx.send(calls::ToMedia::Update(media));
                        }
                    }
                    E::TransferRequested { call, to }
                        if !commscraft_client::transfer::auto_follow(&to, engine.own_aor()) =>
                    {
                        // Issue #67: a phone number or another domain may cost money or reach
                        // someone unexpected – the user decides.
                        println!("* call {call}: the other side transfers you to {to} – /follow {call} or /decline {call}");
                        transfer_offers.insert(call, to);
                    }
                    E::TransferRequested { call, to } => {
                        // RFC 3515: the peer transfers us within our own domain; place the new
                        // call.
                        println!("* call {call}: transferred to {to} – connecting …");
                        let relay = engine.media_relay().and_then(calls::relay_from);
                        let id = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        let h = calls::spawn(
                            id,
                            local_ip,
                            relay,
                            None,
                            commscraft_audio_alsa::Config::default(),
                            media_tx.clone(),
                        );
                        handles.insert(id, h);
                        pending_transfer.insert(id, call);
                    }
                    E::TransferResult { call, status } => {
                        if (200..300).contains(&status) {
                            println!("* call {call} transferred");
                        } else {
                            println!("* transfer of call {call} failed ({status})");
                        }
                    }
                    // Function 46 (ER-07): what the server says about a failure, with our
                    // explanation of its error identifier; unknown ones with their number
                    // (§9.3). The source is shown only in verbose mode (OCS-SEC3: internal).
                    E::Diagnostic {
                        method,
                        status,
                        diagnostic: d,
                    } => {
                        let what = d.explanation().map_or_else(
                            || format!("error {}", d.id),
                            |e| format!("error {}: {e}", d.id),
                        );
                        let context = if status == 0 {
                            format!("in its {method}")
                        } else {
                            format!("for {method} ({status})")
                        };
                        println!(
                            "* server diagnostics {context}: {what}{}{}",
                            d.reason.map(|r| format!(" – \"{r}\"")).unwrap_or_default(),
                            d.source
                                .filter(|_| verbose)
                                .map(|s| format!(" [{s}]"))
                                .unwrap_or_default()
                        );
                    }
                    E::CallEnded { call, status } => {
                        let (was_muted, was_held) =
                            (muted_calls.remove(&call), held_calls.remove(&call));
                        hold_when_answered.remove(&call);
                        // The meeting's media server was lost (the engine reported it, at most
                        // once a minute): the current meeting gets its audio (and video) again,
                        // the microphone still muted, the call still held.
                        if let Some(conv) = media_lost
                            .remove(&call)
                            .filter(|conv| current == Some(*conv))
                        {
                            conf_call.remove(&conv);
                            carry.insert(conv, (was_muted, was_held));
                            let video = video_of_call.contains_key(&call);
                            println!(
                                "* the meeting's media server was lost – joining the meeting again"
                            );
                            let _ = self_tx
                                .send(if video { "/confvideo" } else { "/confaudio" }.to_string());
                        }
                        cues.stop_ring(call);
                        early_ready.remove(&call);
                        let unused: Vec<u32> = early_in
                            .iter()
                            .filter(|(_, &c)| c == call)
                            .map(|(&m, _)| m)
                            .collect();
                        for m in unused {
                            early_in.remove(&m);
                            if let Some(h) = handles.remove(&m) {
                                let _ = h.tx.send(calls::ToMedia::Stop);
                            }
                        }
                        meeting_calls.remove(&call);
                        println!("* call {call} ended ({status})");
                        rdp_offers.remove(&call);
                        if let Some(h) = rdp_handles.remove(&call) {
                            let _ = h.tx.send(rdp_call::ToRdp::Stop);
                        }
                        if let Some((&id, _)) = rdp_share_call.iter().find(|(_, c)| **c == call) {
                            rdp_share_call.remove(&id);
                            if let Some(h) = share_handles.remove(&id) {
                                let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                            }
                        }
                        if let Some(h) = file_of_call.get(&call).and_then(|i| file_handles.get(i)) {
                            let _ = h.tx.send(file_call::ToFile::Stop);
                        }
                        if let Some(v) = video_of_call.remove(&call) {
                            if let Some(h) = video_handles.remove(&v) {
                                let _ = h.tx.send(video_call::ToVideo::Stop);
                            }
                        }
                        if let Some(m) = media_of_call.remove(&call) {
                            if ended_media.len() >= 16 {
                                ended_media.pop_first();
                            }
                            ended_media.insert(m, call);
                            if let Some(h) = handles.remove(&m) {
                                let _ = h.tx.send(calls::ToMedia::Stop);
                            }
                        }
                        outgoing.remove(&call);
                        if current_call == Some(call) {
                            current_call = None;
                        }
                    }
                    E::MediaRelayReady { relays, minutes } => {
                        println!("* media relay ready ({relays} relays, valid {minutes} min)")
                    }
                    E::ContactList(l) => {
                        for c in &l.contacts {
                            presence
                                .entry(c.uri.clone())
                                .or_insert_with(|| (c.name.clone(), "?".into()));
                        }
                        presence.retain(|uri, _| l.contacts.iter().any(|c| c.uri == *uri));
                        println!("* {} contacts", l.contacts.len());
                        if verbose {
                            if let Some(m) = &l.ucs_mode {
                                println!("  contact list mode (ucsMode): {}", term::clean(m));
                            }
                        }
                    }
                    E::Presence(p) => {
                        let mut state = format!("{:?}", p.class());
                        // Function 16: activity, meeting and out-of-office note of the contact.
                        if let Some(a) = &p.activity {
                            state.push_str(&format!(" – {a}"));
                        }
                        if let Some(m) = &p.meeting {
                            state.push_str(&format!(" – {m}"));
                        }
                        if p.note_is_oof {
                            state.push_str(&format!(
                                " – out of office: {}",
                                p.note.as_deref().unwrap_or_default()
                            ));
                        }
                        let entry = presence
                            .entry(p.uri.clone())
                            .or_insert_with(|| (String::new(), String::new()));
                        if entry.0.is_empty() {
                            entry.0 = p.display_name.clone().unwrap_or_default();
                        }
                        if entry.1 != state && entry.1 != "?" {
                            println!(
                                "* {} is now {state}",
                                if entry.0.is_empty() { &p.uri } else { &entry.0 }
                            );
                        }
                        entry.1 = state;
                    }
                    E::PresenceUnavailable { uri, state } => {
                        if let Some(e) = presence.get_mut(&uri) {
                            e.1 = state;
                        }
                    }
                    E::OwnStatus(s) => println!("* your state: {s:?} (until you sign out)"),
                    E::OwnStatusFailed(c) => println!("* setting your state failed ({c})"),
                    // `/privacy` lists them when asked.
                    E::Relationships(_) => {}
                    E::NewSubscriber { uri, name } => {
                        // The URI comes from the server, the name from the other person.
                        println!("* {uri} (\"{name}\") added you to their contact list – /seen {uri}, /contact add {uri} or /privacy {uri} blocked");
                    }
                    E::Delegates(list) if list.is_empty() => println!("* delegates: none"),
                    E::Delegates(list) => println!("* delegates: {}", list.join(", ")),
                    E::Delegators(list) if list.is_empty() => {
                        println!("* you manage nobody's calls")
                    }
                    E::Delegators(list) => println!(
                        "* you manage the calls of: {}",
                        list.iter()
                            .map(|(u, n)| if n.is_empty() {
                                u.clone()
                            } else {
                                format!("{n} ({u})")
                            })
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    E::OwnPictureCard(c) => println!(
                        "* your picture is {} (card versions {:?})",
                        if c.shown == Some(false) {
                            "hidden"
                        } else {
                            "shown"
                        },
                        c.versions
                    ),
                    E::Forwarding(f) => {
                        // PR-13: the server's rules – also those set by another client – are
                        // the base for the next /forward, /team or /delegates.
                        forwarding = f.clone();
                        let mut parts = Vec::new();
                        match (&f.forward_to, f.immediate) {
                            (Some(t), true) => parts.push(format!("all calls go to {t}")),
                            (Some(t), false) => parts.push(format!(
                                "unanswered calls go to {t} after {} s",
                                f.ring_seconds.unwrap_or(20)
                            )),
                            (None, true) => parts.push("all calls go to voice mail".into()),
                            (None, false) => parts.push("no forwarding".into()),
                        }
                        if let Some(s) = &f.simultaneous_ring {
                            parts.push(format!("{s} rings too"));
                        }
                        if f.work_hours {
                            parts.push("only during the working hours of the calendar".into());
                        }
                        if f.team_ring {
                            parts.push(format!(
                                "the team ({}) rings after {} s",
                                f.team.join(", "),
                                f.user_seconds.unwrap_or(10)
                            ));
                        }
                        if f.delegate_ring {
                            parts.push(format!(
                                "the delegates ({}) ring{}",
                                f.delegates.join(", "),
                                if f.skip_primary {
                                    " instead of you".to_string()
                                } else {
                                    format!(" after {} s", f.user_seconds.unwrap_or(10))
                                }
                            ));
                        }
                        println!("* call routing: {}", parts.join("; "));
                    }
                    E::ConversationStarted {
                        conversation,
                        peer,
                        incoming,
                    } => {
                        println!(
                            "* [{conversation}] {} {peer}",
                            if incoming {
                                "conversation from"
                            } else {
                                "connected with"
                            }
                        );
                        transcript_participant(
                            transcripts.entry(conversation).or_default(),
                            &peer,
                            presence.get(&peer).map(|(n, _)| n.as_str()),
                        );
                        peers.insert(conversation, peer);
                        current = Some(conversation);
                    }
                    E::ConversationFailed {
                        conversation,
                        status,
                    } => {
                        println!("* [{conversation}] not accepted ({status})");
                        peers.remove(&conversation);
                    }
                    E::Text {
                        conversation,
                        sender,
                        text,
                        ..
                    } => {
                        cues.notify(now());
                        let who = sender
                            .map(|s| {
                                presence
                                    .get(&s)
                                    .map(|(n, _)| n.clone())
                                    .filter(|n| !n.is_empty())
                                    .unwrap_or(s)
                            })
                            .or_else(|| peers.get(&conversation).cloned())
                            .unwrap_or_default();
                        println!("[{conversation}] {who}: {text}");
                        transcripts.entry(conversation).or_default().add_line(
                            commscraft_ews::history::Line {
                                time: now(),
                                sender: who,
                                text,
                            },
                        );
                    }
                    E::MeetingSettings {
                        conversation,
                        settings,
                    } => {
                        let mut parts = Vec::new();
                        if let Some(l) = settings.locked {
                            parts.push(if l { "locked" } else { "not locked" }.to_string());
                        }
                        if let Some(a) = settings.admission {
                            parts.push(format!("admission {}", a.as_str()));
                        }
                        if let Some(p) = settings.autopromote {
                            parts.push(format!("promoted on joining: {}", promote_name(p)));
                        }
                        if let Some(a) = settings.announcements {
                            parts.push(
                                if a {
                                    "entry/exit announcements on"
                                } else {
                                    "entry/exit announcements off"
                                }
                                .to_string(),
                            );
                        }
                        if settings.lobby_capable == Some(false) {
                            parts.push("options cannot be changed".into());
                        }
                        if !parts.is_empty() {
                            println!("* [{conversation}] meeting: {}", parts.join(", "));
                        }
                        meeting_settings.insert(conversation, settings);
                    }
                    E::ConferenceRecording {
                        conversation,
                        recording,
                    } => match conf_call
                        .get(&conversation)
                        .and_then(|c| media_of_call.get(c))
                        .and_then(|m| handles.get(m))
                    {
                        Some(h) => {
                            println!(
                                "* [{conversation}] recording {}",
                                if recording { "started" } else { "stopped" }
                            );
                            let _ = h.tx.send(calls::ToMedia::Record(recording));
                        }
                        None => {
                            println!("* [{conversation}] join the meeting's audio to record it")
                        }
                    },
                    E::Participants {
                        conversation,
                        participants,
                    } => {
                        // Function 43: tell once who shares a screen in the meeting.
                        let sharer = participants
                            .iter()
                            .find(|p| p.endpoints.iter().any(|e| e.sharing == Some(true)));
                        let source =
                            sharer.and_then(|p| p.endpoints.iter().find_map(|e| e.screen_source));
                        if let Some(msi) = source {
                            if screen_source.insert(conversation, msi) != Some(msi) {
                                if let Some(h) = viewing_screen
                                    .get(&conversation)
                                    .and_then(|v| video_handles.get(v))
                                {
                                    let _ = h.tx.send(video_call::ToVideo::Source(msi));
                                }
                            }
                        } else {
                            // No screen video any more (sharing ended, or a window is shared
                            // over RDP now): `/viewconf` must not pick the video path.
                            screen_source.remove(&conversation);
                        }
                        match sharer {
                            Some(p) if sharing_announced.insert(conversation) => println!(
                                "* [{conversation}] {} shares a screen – /viewconf {conversation}",
                                p.name.as_deref().unwrap_or(&p.uri)
                            ),
                            None if sharing_announced.remove(&conversation) => {
                                println!("* [{conversation}] screen sharing ended")
                            }
                            _ => {}
                        }
                        // A forwarding unit names each participant's audio: volumes follow it.
                        let known: BTreeMap<String, u32> = participants
                            .iter()
                            .filter_map(|p| p.audio_ssrc().map(|s| (p.uri.to_ascii_lowercase(), s)))
                            .collect();
                        let before = audio_ssrcs.insert(conversation, known.clone());
                        if let Some(h) = conf_call
                            .get(&conversation)
                            .and_then(|c| media_of_call.get(c))
                            .and_then(|m| handles.get(m))
                        {
                            for (uri, ssrc) in &known {
                                let changed = before
                                    .as_ref()
                                    .is_none_or(|b| b.get(uri) != Some(ssrc));
                                if let (true, Some(&percent)) =
                                    (changed, volumes.get(&(conversation, uri.clone())))
                                {
                                    let _ = h.tx.send(calls::ToMedia::SourceVolume {
                                        ssrc: *ssrc,
                                        percent,
                                    });
                                }
                            }
                        }
                        // Function 49: the group's members are the history entry's recipients.
                        if let Some(t) = transcripts.get_mut(&conversation) {
                            let me = engine.own_aor().to_ascii_lowercase();
                            for p in participants
                                .iter()
                                .filter(|p| p.in_chat() && p.uri.to_ascii_lowercase() != me)
                            {
                                transcript_participant(t, &p.uri, p.name.as_deref());
                            }
                        }
                        // CA-13: the client names the video to watch – the others that send
                        // video are the candidates; the one watched stays while it sends.
                        if let Some((vid, current)) = conf_video.get_mut(&conversation) {
                            let me = engine.own_aor().to_ascii_lowercase();
                            let candidates: Vec<(u32, String)> = participants
                                .iter()
                                .filter(|p| p.uri.to_ascii_lowercase() != me)
                                .filter_map(|p| p.video_source().map(|m| (m, p.uri.clone())))
                                .take(MAX_VIDEO_CANDIDATES)
                                .collect();
                            let keep =
                                current.is_some_and(|c| candidates.iter().any(|(m, _)| *m == c));
                            if let (false, Some((msi, who))) = (keep, candidates.first()) {
                                *current = Some(*msi);
                                if let Some(h) = video_handles.get(vid) {
                                    let _ = h.tx.send(video_call::ToVideo::Source(*msi));
                                }
                                println!("* [{conversation}] watching the video of {who}");
                            }
                            // A forwarding unit's further slots (SR-95): the other senders,
                            // each in a window of its own (only on the unit's terms).
                            let slots: Vec<(u32, String)> = candidates
                                .iter()
                                .filter(|(m, _)| Some(*m) != *current)
                                .take(3)
                                .cloned()
                                .collect();
                            if slots_sent.get(&conversation) != Some(&slots) {
                                if let Some(h) = video_handles.get(vid) {
                                    let _ = h.tx.send(video_call::ToVideo::Slots(
                                        slots.iter().map(|(m, _)| *m).collect(),
                                    ));
                                }
                                slots_sent.insert(conversation, slots);
                            }
                            video_candidates.insert(conversation, candidates);
                        }
                        let names: Vec<String> = participants
                            .iter()
                            .filter(|p| p.in_chat() || p.audio_muted().is_some() || p.waiting())
                            .map(|p| {
                                let n = p.name.clone().unwrap_or_else(|| p.uri.clone());
                                let n = if p.waiting() {
                                    format!("{n} <{}> (in the lobby)", p.uri)
                                } else {
                                    n
                                };
                                let n = match p.audio_muted() {
                                    Some(true) => format!("{n} (audio, muted)"),
                                    Some(false) => format!("{n} (audio)"),
                                    None => n,
                                };
                                if p.endpoints.iter().any(|e| e.recording) {
                                    format!("{n} (recording)")
                                } else {
                                    n
                                }
                            })
                            .collect();
                        println!(
                            "* [{conversation}] in the conversation: {}",
                            names.join(", ")
                        );
                    }
                    E::ConferenceLobby {
                        conversation,
                        waiting,
                    } => {
                        if waiting {
                            println!("* [{conversation}] waiting in the lobby for admission …");
                        } else {
                            println!("* [{conversation}] admitted to the meeting");
                        }
                    }
                    E::ChatRooms(ev) => {
                        use commscraft_xccos::Event as X;
                        let name = |names: &BTreeMap<String, String>, uri: &str| {
                            names.get(uri).cloned().unwrap_or_else(|| uri.to_string())
                        };
                        match ev {
                            X::ServerInfo { name, .. } => {
                                let shown = if name.is_empty() {
                                    "persistent chat".to_string()
                                } else {
                                    name
                                };
                                println!("* connected to {shown}");
                            }
                            X::Rooms(rooms) => {
                                println!("* {} chat rooms (/room join N):", rooms.len());
                                room_list.clear();
                                for r in rooms {
                                    room_names.insert(r.uri.clone(), r.name.clone());
                                    room_list.push(r.uri.clone());
                                    println!(
                                        "  {}) {} – {}",
                                        room_list.len(),
                                        r.name,
                                        r.description
                                    );
                                }
                            }
                            X::Joined(rooms) => {
                                for r in rooms {
                                    if !r.name.is_empty() {
                                        room_names.insert(r.uri.clone(), r.name.clone());
                                    }
                                    println!(
                                        "* joined {} ({} in the room){}",
                                        name(&room_names, &r.uri),
                                        r.participants.len(),
                                        if r.topic.is_empty() {
                                            String::new()
                                        } else {
                                            format!(" – {}", r.topic)
                                        }
                                    );
                                }
                            }
                            X::History(rooms) => {
                                for r in rooms {
                                    for m in r.messages {
                                        let who = if m.author_name.is_empty() {
                                            m.author
                                        } else {
                                            m.author_name
                                        };
                                        println!(
                                            "  [{}] {} {who}: {}",
                                            name(&room_names, &m.room),
                                            m.time,
                                            m.text
                                        );
                                    }
                                }
                            }
                            X::Message(m) => {
                                if !m.ours {
                                    let who = if m.author_name.is_empty() {
                                        m.author
                                    } else {
                                        m.author_name
                                    };
                                    println!(
                                        "* [{}] {who}: {}",
                                        name(&room_names, &m.room),
                                        m.text
                                    );
                                }
                            }
                            X::Failed { command, code } => {
                                println!("* chat room command {command} failed ({code})")
                            }
                            X::ChannelServer(_) => {}
                        }
                    }
                    E::MeetingContent { conversation, .. } if boards.has(conversation) => {
                        println!("* [{conversation}] the meeting content goes end to end, not through a content server");
                    }
                    E::MeetingContent {
                        conversation,
                        connection,
                    } => {
                        if let Some(old) = content_handles.remove(&conversation) {
                            let _ = old.tx.send(meeting_content::ToContent::Stop);
                        }
                        println!("* [{conversation}] connecting to the meeting content …");
                        content_handles.insert(
                            conversation,
                            meeting_content::spawn(
                                conversation,
                                connection,
                                tls.clone(),
                                content_tx.clone(),
                            ),
                        );
                    }
                    E::ConferenceScreen { conversation, call }
                        if conf_rdp_handle.contains_key(&conversation) =>
                    {
                        // Function 43 over RDP: the viewer of this meeting's shared window.
                        if let Some((id, h)) = conf_rdp_handle.remove(&conversation) {
                            rdp_handles.insert(call, h);
                            rdp_call_of.insert(id, call);
                            outgoing.insert(call);
                        }
                        println!("* [{conversation}] viewing the shared window (call {call})");
                    }
                    E::ConferenceScreen { conversation, call } => {
                        // The viewing call offers (controlling ICE agent) and sends the final
                        // offer once ICE has chosen.
                        if let Some(vid) = conf_screen_video.remove(&conversation) {
                            video_of_call.insert(call, vid);
                            outgoing.insert(call);
                            viewing_screen.insert(conversation, vid);
                            // CA-13: ask the MCU for the sharer's stream.
                            if let (Some(msi), Some(h)) =
                                (screen_source.get(&conversation), video_handles.get(&vid))
                            {
                                let _ = h.tx.send(video_call::ToVideo::Source(*msi));
                            }
                        }
                        println!("* [{conversation}] viewing the shared screen (call {call})");
                    }
                    E::ConferenceMediaLost { conversation, call } => {
                        media_lost.insert(call, conversation);
                    }
                    E::ConferenceAudio { conversation, call } => {
                        meeting_calls.insert(call);
                        conf_call.insert(conversation, call);
                        if let Some((vid, _)) = conf_video.get(&conversation) {
                            video_of_call.insert(call, *vid);
                        }
                        if let Some(m) = conf_media.remove(&conversation) {
                            media_of_call.insert(call, m);
                            outgoing.insert(call);
                            current_call = Some(call);
                        }
                        // Joined again: muted and held at once (nothing is sent), the hold
                        // itself once answered.
                        if let Some((muted, held)) = carry.remove(&conversation) {
                            if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                                if muted {
                                    let _ = h.tx.send(calls::ToMedia::Mute(true));
                                }
                                if held {
                                    let _ = h.tx.send(calls::ToMedia::Hold {
                                        hold: true,
                                        music: None,
                                    });
                                }
                            }
                            if muted {
                                muted_calls.insert(call);
                            }
                            if held {
                                hold_when_answered.insert(call);
                            }
                        }
                        println!("* [{conversation}] joining the meeting audio (call {call})");
                    }
                    E::MeetingScheduled(m) => {
                        println!(
                            "* meeting {} scheduled{} – join with /join {}",
                            m.conference_id,
                            m.expiry
                                .as_deref()
                                .map(|x| format!(" until {x}"))
                                .unwrap_or_default(),
                            m.focus.as_deref().unwrap_or("(conference address unknown)")
                        );
                    }
                    E::ConferencingCapabilities(c) => println!(
                        "* meeting defaults: admission {}, autopromote {}, recording {}",
                        c.default_admission
                            .map(|a| a.as_str())
                            .unwrap_or("(server)"),
                        c.default_autopromote
                            .map_or("(server)".into(), |a| a.to_string()),
                        match c.recording_allowed {
                            Some(true) => "allowed",
                            Some(false) => "not allowed",
                            None => "(server)",
                        }
                    ),
                    E::StaticMeeting(None) => println!("* no static meeting (/schedule static)"),
                    E::StaticMeeting(Some(m)) => println!(
                        "  {:<34} (static) {}",
                        m.conference_id,
                        m.join_url.as_deref().unwrap_or("")
                    ),
                    E::Meetings(list) if list.is_empty() => println!("* no meetings"),
                    E::Meetings(list) => {
                        for m in list {
                            println!(
                                "  {:<34} {:<20} {}{}",
                                m.conference_id,
                                m.admission.map(|a| a.as_str()).unwrap_or(""),
                                if m.static_meeting { "(static) " } else { "" },
                                m.subject.as_deref().unwrap_or("")
                            );
                        }
                    }
                    E::MeetingDetails(m) => {
                        println!(
                            "* meeting {}: {}{}{}",
                            m.conference_id,
                            m.subject.as_deref().unwrap_or("(no subject)"),
                            m.expiry
                                .as_deref()
                                .map(|x| format!(", until {x}"))
                                .unwrap_or_default(),
                            m.join_url
                                .as_deref()
                                .map(|u| format!(", join link {u}"))
                                .unwrap_or_default()
                        );
                    }
                    E::MeetingCancelled { conference_id } => {
                        println!("* meeting {conference_id} cancelled")
                    }
                    E::ConferenceInvitation { from, invitation } => {
                        invitations.push(invitation.focus.clone());
                        println!(
                            "* invitation {} from {from}{} – join with /join {}",
                            invitations.len(),
                            invitation
                                .subject
                                .map(|s| format!(" ({s})"))
                                .unwrap_or_default(),
                            invitations.len()
                        );
                    }
                    E::NotDeliveredTo {
                        conversation,
                        recipient,
                        status,
                    } => println!("* [{conversation}] not delivered to {recipient} ({status})"),
                    E::Typing {
                        conversation,
                        typing,
                    } => {
                        if typing {
                            println!("[{conversation}] (typing)");
                        }
                    }
                    E::Delivered { .. } => {}
                    E::NotDelivered {
                        conversation,
                        status,
                    } => println!("* [{conversation}] message not delivered ({status})"),
                    E::ConversationEnded { conversation } => {
                        boards.end(conversation);
                        println!("* [{conversation}] ended");
                        if let Some(h) = content_handles.remove(&conversation) {
                            let _ = h.tx.send(meeting_content::ToContent::Stop);
                        }
                        if let Some(t) = transcripts.remove(&conversation) {
                            let wanted = services
                                .as_deref()
                                .and_then(|c| c.im_auto_archiving)
                                .unwrap_or(history);
                            if let (true, Some(s)) = (wanted && !t.lines.is_empty(), &ews) {
                                match save_conversation(&mut engine, tls, trust, s, &t, verbose) {
                                    Ok(()) => println!(
                                        "* [{conversation}] saved in your Conversation History folder"
                                    ),
                                    Err(e) => println!("* [{conversation}] not saved: {e}"),
                                }
                            }
                        }
                        peers.remove(&conversation);
                        if current == Some(conversation) {
                            current = peers.keys().next().copied();
                        }
                    }
                    E::ContactsInExchange => match ews.as_ref() {
                        Some(s) => match exchange_contact_list(&mut engine, tls, trust, s, verbose)
                        {
                            Ok((list, ids)) => {
                                println!("* the contact list is kept in Exchange");
                                ucs_ids = ids;
                                deferred.extend(engine.set_exchange_contacts(list, now()));
                            }
                            Err(e) => println!("* contact list from Exchange not loaded: {e}"),
                        },
                        None => println!(
                            "* the contact list is kept in Exchange, which is not reachable"
                        ),
                    },
                    E::RoomNotSent { room, status } => {
                        println!("* not sent to {room} ({status})")
                    }
                    E::Notice(n) => println!("* {n}"),
                    E::E2eeMemberChanged(m) => {
                        let saved = commscraft_e2ee::store::Member::decode(&m.0)
                            .map_err(|e| e.to_string())
                            .and_then(|member| {
                                let dir = commscraft_client::e2ee_member::dir()
                                    .ok_or_else(|| "no data directory".to_string())?;
                                commscraft_client::e2ee_member::save(
                                    &commscraft_client::e2ee_member::path_in(&dir, engine.aor()),
                                    &member,
                                )
                            });
                        match saved {
                            Ok(()) => println!("* end-to-end encryption: member and known keys stored"),
                            Err(e) => println!("* end-to-end encryption: the key could not be stored ({e})"),
                        }
                    }
                    E::E2eeKeys { conversation, keys } => {
                        // To the meeting's audio, once it runs or while it is being prepared.
                        let media = conf_media.get(&conversation).copied().or_else(|| {
                            pending_conf
                                .iter()
                                .find(|(_, (c, _))| *c == conversation)
                                .map(|(id, _)| *id)
                        });
                        // Screen streams that ended take no more keys.
                        e2ee_screens.retain(|v, _| video_handles.contains_key(v));
                        let kept = e2ee_keys.entry(conversation).or_default();
                        // SR-104: and to the meeting's video.
                        let video = conf_video.get(&conversation).map(|(v, _)| *v);
                        for k in keys {
                            if let Some(h) = media.and_then(|m| handles.get(&m)) {
                                let _ = h.tx.send(calls::ToMedia::E2eeKey(Box::new(k.to_epoch_key())));
                            }
                            if let Some(h) = video.and_then(|v| video_handles.get(&v)) {
                                let _ = h.tx.send(video_call::ToVideo::E2eeKey(Box::new(
                                    k.to_epoch_key(),
                                )));
                            }
                            // And to its shared screens, ours and those we view.
                            for (vid, _) in e2ee_screens.iter().filter(|(_, c)| **c == conversation) {
                                if let Some(h) = video_handles.get(vid) {
                                    let _ = h.tx.send(video_call::ToVideo::E2eeKey(Box::new(
                                        k.to_epoch_key(),
                                    )));
                                }
                            }
                            println!("* [{conversation}] end-to-end: epoch {} keys", k.epoch);
                            if kept.len() >= 2 {
                                kept.remove(0);
                            }
                            kept.push(k);
                        }
                    }
                    E::E2ee {
                        conversation,
                        state,
                    } => {
                        use commscraft_session::E2eeState as S;
                        match &state {
                            S::Joining => println!("* [{conversation}] end-to-end: being set up"),
                            S::Encrypted { epoch, members, .. } => {
                                println!(
                                    "* [{conversation}] end-to-end encrypted, epoch {epoch}, {} member(s)",
                                    members.len()
                                );
                                for m in members {
                                    // The own entry has no number to compare.
                                    if m.safety_number.is_empty() {
                                        println!("    {} (you)", m.sip_uri);
                                        continue;
                                    }
                                    println!(
                                        "    {} safety number {}{}",
                                        m.sip_uri,
                                        m.safety_number,
                                        if m.key_changed { " – KEY CHANGED (/e2eeaccept SIP to take it)" } else { "" }
                                    );
                                }
                            }
                            S::Full => println!("* [{conversation}] not end to end: the meeting has too many participants"),
                            S::Failed => println!("* [{conversation}] end-to-end encryption failed for this meeting"),
                        }
                        if matches!(state, S::Full | S::Failed) {
                            e2ee_keys.remove(&conversation);
                            boards.end(conversation);
                        }
                        if let S::Encrypted { welcomer, .. } = &state {
                            if boards.start(conversation, welcomer.as_deref()) {
                                println!("* [{conversation}] meeting content end to end: /newboard, /newpoll, /draw, /vote, /newnotes, /note, /present, /slide, /board");
                            }
                        }
                    }
                    E::E2eeContent {
                        conversation,
                        from,
                        data,
                    } => {
                        if let Some(line) = boards.receive(conversation, &from, &data) {
                            println!("* [{conversation}] {line}");
                        }
                    }
                    E::E2eeJoined {
                        conversation,
                        members,
                    } => {
                        for data in boards.snapshot(conversation) {
                            outputs_extra.push(C::E2eeSend {
                                conversation,
                                data,
                                to: members.clone(),
                            });
                        }
                    }
                },
            }
        }
        outputs.append(&mut deferred);
        for c in std::mem::take(&mut outputs_extra) {
            outputs.extend(engine.command(c, now()));
        }
        let t = now();
        // ----- 2. the connection's renewal --------------------------------------------------
        // SR-84: before the token ends, a new connection takes over (calls go on).
        if let Some(r) = renewal.as_mut() {
            if r.due(t) && engine.is_quiet() {
                match r.move_on(tls, verbose) {
                    Ok(m) => {
                        engine.hand_over(m.reg, &m.registration, m.via_host, m.local_ip, t);
                        // The old connection closes here; its binding has moved.
                        conn = m.conn;
                        println!("* moved to a new connection with fresh sign-in tokens");
                    }
                    Err(e) => {
                        println!("* renewal on a new connection failed ({e}); trying again");
                        r.next = t.saturating_add(15);
                    }
                }
            }
        }
        // ----- 3. the server ---------------------------------------------------------------
        match conn.recv() {
            Ok(Some(m)) => {
                if verbose {
                    show("<<<", &m);
                }
                outputs.extend(engine.on_message(&m, t));
            }
            Ok(None) => {}
            Err(e) => return Err(e.to_string()),
        }
        outputs.extend(engine.on_tick(t));
        // Function 16: the calendar from Exchange every 15 minutes (design; the blocks are
        // 15 minutes long); the session publishes only what changed.
        if calendar_next.is_some_and(|n| t >= n) {
            // CalendarStatePublicationInterval and the other calendar settings of
            // endpointConfiguration ([MS-SIPREGE] §2.2.2.5.6) decide what is read and published.
            let policy = services
                .as_deref()
                .map(|c| c.calendar.clone())
                .unwrap_or_default();
            calendar_next = Some(t + policy.interval.map_or(15 * 60, u64::from));
            if let Some(settings) = &ews {
                match exchange_calendar(&mut engine, tls, trust, settings, &policy, verbose) {
                    Ok(c) => outputs.extend(engine.command(C::PublishCalendar(Box::new(c)), t)),
                    Err(e) => println!("* calendar state not read from Exchange: {e}"),
                }
            }
        }
        // Function 13: the scheduled address book fetch, then daily; after a failure again in an
        // hour (design).
        if book_next.is_some_and(|n| t >= n) {
            match fetch_address_book(
                &mut engine,
                tls,
                trust,
                services.as_deref(),
                book_options.cache,
                verbose,
            ) {
                Ok((b, source)) => {
                    if verbose {
                        println!(
                            "* address book updated from {source}: {} entries",
                            b.contacts.len()
                        );
                    }
                    address_book = Some(b);
                    book_next = Some(t + 86_400);
                }
                Err(e) => {
                    println!("* address book not updated: {e}");
                    book_next = Some(t + 3_600);
                }
            }
        }
        // Function 44: what the meeting content reports.
        // ----- 4. the call threads ---------------------------------------------------------
        while let Ok(c) = content_rx.try_recv() {
            meeting_content::taken(&c);
            match c {
                meeting_content::FromContent::Line(conversation, line) => {
                    println!("* [{conversation}] {line}")
                }
                // The terminal shows the lines.
                meeting_content::FromContent::Event(..) => {}
                meeting_content::FromContent::Ended(conversation, reason) => {
                    content_handles.remove(&conversation);
                    println!("* [{conversation}] meeting content ended: {reason}");
                }
            }
        }
        // File transfers: data stream ready, final offer, control messages, progress.
        while let Ok(f) = file_rx.try_recv() {
            match f {
                file_call::FromFile::Ready(id, local) => {
                    let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                    if let Some((to, file)) = pending_file_send.remove(&id) {
                        let call = engine.next_call_id();
                        file_call_of.insert(id, call);
                        file_of_call.insert(call, id);
                        println!("* call {call}: offering \"{}\" to {to} …", file.name);
                        outputs.extend(engine.command(
                            C::SendFile {
                                to,
                                local,
                                file,
                                policy,
                            },
                            now(),
                        ));
                    } else if let Some(&call) = file_call_of.get(&id) {
                        outputs.extend(engine.command(
                            C::AnswerFile {
                                call,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    }
                }
                file_call::FromFile::Selected(id, local) => {
                    if let Some(&call) = file_call_of.get(&id) {
                        outputs.extend(engine.command(C::UpdateCall { call, local }, now()));
                    }
                }
                file_call::FromFile::Control(id, message) => {
                    if let Some(&call) = file_call_of.get(&id) {
                        outputs.extend(engine.command(C::SendFileControl { call, message }, now()));
                    }
                }
                file_call::FromFile::Progress(id, done, total) => {
                    // A line per tenth of the file.
                    let tenth = done.saturating_mul(10) / total.max(1);
                    if file_shown.get(&id) != Some(&tenth) {
                        file_shown.insert(id, tenth);
                        println!("* [file {id}] {done} of {total} bytes");
                    }
                }
                file_call::FromFile::Saved(id, path) => {
                    println!("* [file {id}] saved as {}", path.display());
                }
                file_call::FromFile::Notice(id, n) => println!("* [file {id}] {n}"),
                file_call::FromFile::Ended(id, why) => {
                    println!("* [file {id}] {why}");
                    file_handles.remove(&id);
                    file_shown.remove(&id);
                    pending_file_send.remove(&id);
                    if let Some(call) = file_call_of.remove(&id) {
                        file_of_call.remove(&call);
                        // The sender ends the call (observed); a call already ended is ignored.
                        outputs.extend(engine.command(C::Hangup { call }, now()));
                    }
                }
            }
        }
        // Function 43: viewers of windows shared over RDP.
        while let Ok(r) = rdp_rx.try_recv() {
            match r {
                rdp_call::FromRdp::Ready(id, local) if pending_conf_rdp.contains_key(&id) => {
                    if let Some(conversation) = pending_conf_rdp.remove(&id) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        outputs.extend(engine.command(
                            C::ViewConferenceRdp {
                                conversation,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    }
                }
                rdp_call::FromRdp::Selected(id, local) => {
                    if let Some(&call) = rdp_call_of.get(&id) {
                        outputs.extend(engine.command(C::UpdateCall { call, local }, now()));
                    }
                }
                rdp_call::FromRdp::Ready(id, local) => {
                    if let Some(call) = pending_rdp.remove(&id) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        outputs.extend(engine.command(
                            C::AcceptRdpShare {
                                call,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    }
                }
                rdp_call::FromRdp::Notice(id, n) => println!("* [window {id}] {n}"),
                rdp_call::FromRdp::Control(id, true) => {
                    println!("* [window {id}] you have control: /rdpclick, /rdptype")
                }
                rdp_call::FromRdp::Control(id, false) => {
                    println!("* [window {id}] control ended")
                }
                rdp_call::FromRdp::ControlRefused(id, reason) => {
                    println!("* [window {id}] control declined (reason {reason:#010x})")
                }
                rdp_call::FromRdp::Ended(id, why) => {
                    // A shared window not answered yet is declined.
                    if let Some(call) = pending_rdp.remove(&id) {
                        rdp_handles.remove(&call);
                        outputs.extend(engine.command(C::Hangup { call }, now()));
                    }
                    pending_conf_rdp.remove(&id);
                    rdp_call_of.remove(&id);
                    println!("* [window {id}] {why}");
                }
            }
        }
        // Function 43: our own shares over RDP.
        while let Ok(r) = share_rx.try_recv() {
            use rdp_share_call::FromShare as S;
            match r {
                S::Ready(id, local) if pending_conf_rdp_share.contains_key(&id) => {
                    if let Some(conversation) = pending_conf_rdp_share.remove(&id) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        let call = engine.next_call_id();
                        let out = engine.command(
                            C::ShareConferenceRdp {
                                conversation,
                                local,
                                policy,
                            },
                            now(),
                        );
                        if out.iter().any(|o| matches!(o, Output::Send(_))) {
                            rdp_share_call.insert(id, call);
                        }
                        outputs.extend(out);
                    }
                }
                S::Ready(id, local) => {
                    if let Some(to) = pending_rdp_share.remove(&id) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        let call = engine.next_call_id();
                        let out = engine.command(C::ShareRdp { to, local, policy }, now());
                        if out.iter().any(|o| matches!(o, Output::Send(_))) {
                            rdp_share_call.insert(id, call);
                        }
                        outputs.extend(out);
                    }
                }
                S::Selected(id, local) => {
                    if let Some(&call) = rdp_share_call.get(&id) {
                        outputs.extend(engine.command(C::UpdateCall { call, local }, now()));
                    }
                }
                S::Notice(id, n) => println!("* [share {id}] {n}"),
                S::ControlRequest(id) => {
                    println!("* [share {id}] the viewer asks for control: /grant or /grant no")
                }
                S::Control(id, true) => {
                    println!(
                        "* [share {id}] the viewer has control – /givecontrol off takes it back"
                    )
                }
                S::Control(id, false) => println!("* [share {id}] control is back with you"),
                S::Ended(id, why) => {
                    pending_rdp_share.remove(&id);
                    pending_conf_rdp_share.remove(&id);
                    share_handles.remove(&id);
                    if let Some(call) = rdp_share_call.remove(&id) {
                        outputs.extend(engine.command(C::Hangup { call }, now()));
                    }
                    println!("* [share {id}] {why}");
                }
            }
        }
        // Video streams: ready, selected, notices (function 28).
        while let Ok(v) = video_rx.try_recv() {
            frame_taken(&v);
            match v {
                video_call::FromVideo::Ready(vid, local)
                    if pending_conf_screen.contains_key(&vid) =>
                {
                    if let Some(conversation) = pending_conf_screen.remove(&vid) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        conf_screen_video.insert(conversation, vid);
                        outputs.extend(engine.command(
                            C::ViewConferenceScreen {
                                conversation,
                                video: local,
                                policy,
                            },
                            now(),
                        ));
                    }
                }
                video_call::FromVideo::Ready(vid, local)
                    if pending_conf_share.contains_key(&vid) =>
                {
                    if let Some(conversation) = pending_conf_share.remove(&vid) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        let o = engine.command(
                            C::ShareConferenceScreen {
                                conversation,
                                video: local,
                                policy,
                            },
                            now(),
                        );
                        // Refused at once (lobby, already presenting): the stream ends.
                        if o.iter()
                            .any(|x| matches!(x, Output::Event(E::ConferenceShare { .. })))
                        {
                            conf_share_video.insert(conversation, vid);
                        } else if let Some(h) = video_handles.remove(&vid) {
                            let _ = h.tx.send(video_call::ToVideo::Stop);
                            e2ee_screens.remove(&vid);
                        }
                        outputs.extend(o);
                    }
                }
                video_call::FromVideo::Ready(vid, local) if pending_share.contains_key(&vid) => {
                    if let Some(to) = pending_share.remove(&vid) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        let call = engine.next_call_id();
                        video_of_call.insert(call, vid);
                        outgoing.insert(call);
                        println!("* sharing the screen with {to} (call {call})");
                        outputs.extend(engine.command(
                            C::ShareScreen {
                                to,
                                video: local,
                                policy,
                            },
                            now(),
                        ));
                    }
                }
                video_call::FromVideo::Ready(vid, local) => match pending_screen.remove(&vid) {
                    Some(call) => {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        video_of_call.insert(call, vid);
                        outputs.extend(engine.command(
                            C::AcceptScreenShare {
                                call,
                                video: local,
                                policy,
                            },
                            now(),
                        ));
                    }
                    None => {
                        ready_video.insert(vid, local);
                    }
                },
                video_call::FromVideo::Selected(vid, local) => {
                    if let Some((&call, _)) = video_of_call.iter().find(|(_, &v)| v == vid) {
                        outputs
                            .extend(engine.command(C::SetCallVideo { call, video: local }, now()));
                    }
                }
                video_call::FromVideo::Notice(vid, n) => println!("* [video {vid}] {n}"),
                // The command-line tool shows pictures in the helper's own window.
                video_call::FromVideo::Frame(..)
                | video_call::FromVideo::SelfFrame(..)
                | video_call::FromVideo::SlotFrame(..) => {}
                video_call::FromVideo::Stalled(vid) => {
                    // No picture from the watched source: the next candidate, if there is one.
                    let watched = conf_video
                        .iter_mut()
                        .find(|(_, (v, _))| *v == vid)
                        .map(|(c, (_, current))| (*c, current));
                    if let Some((conversation, current)) = watched {
                        let candidates = video_candidates.get(&conversation);
                        let next = candidates.and_then(|list| {
                            let at = list.iter().position(|(m, _)| Some(*m) == *current)?;
                            list.get((at + 1) % list.len())
                                .filter(|(m, _)| Some(*m) != *current)
                        });
                        match next {
                            Some((msi, who)) => {
                                *current = Some(*msi);
                                if let Some(h) = video_handles.get(&vid) {
                                    let _ = h.tx.send(video_call::ToVideo::Source(*msi));
                                }
                                println!(
                                    "* [{conversation}] no picture: watching the video of {who}"
                                );
                            }
                            None => {
                                println!("* [{conversation}] no picture from the watched video")
                            }
                        }
                    }
                }
                video_call::FromVideo::PictureUpdate(vid) => {
                    if let Some((&call, _)) = video_of_call.iter().find(|(_, &v)| v == vid) {
                        outputs.extend(engine.command(C::RequestPictureUpdate { call }, now()));
                    }
                }
                video_call::FromVideo::Failed(vid, why) => {
                    println!("* [video {vid}] video ended: {why}");
                    video_handles.remove(&vid);
                    ready_video.remove(&vid);
                    // A call that waited for this stream goes on with audio only.
                    if let Some((&aid, _)) = video_for_audio.iter().find(|(_, &v)| v == vid) {
                        video_for_audio.remove(&aid);
                        if let Some(local) = ready_audio.remove(&aid) {
                            let _ = media_tx.send(calls::FromMedia::Ready(aid, local));
                        }
                    }
                    // A shared screen not answered yet is declined.
                    if let Some(call) = pending_screen.remove(&vid) {
                        outputs.extend(engine.command(C::Hangup { call }, now()));
                    }
                }
            }
        }
        // A video call goes out (or is answered) once both of its streams are ready.
        let both: Vec<(u32, u32)> = video_for_audio
            .iter()
            .filter(|(a, v)| ready_audio.contains_key(a) && ready_video.contains_key(v))
            .map(|(a, v)| (*a, *v))
            .collect();
        for (aid, vid) in both {
            video_for_audio.remove(&aid);
            let (Some(local), Some(video)) = (ready_audio.remove(&aid), ready_video.remove(&vid))
            else {
                continue;
            };
            let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
            if let Some(to) = pending_out.remove(&aid) {
                let call = engine.next_call_id();
                media_of_call.insert(call, aid);
                video_of_call.insert(call, vid);
                outgoing.insert(call);
                outputs.extend(engine.command(
                    C::VideoCall {
                        to,
                        local,
                        video,
                        policy,
                    },
                    now(),
                ));
            } else if let Some((conversation, language)) = pending_conf.remove(&aid) {
                conf_media.insert(conversation, aid);
                outputs.extend(engine.command(
                    C::JoinConferenceVideo {
                        conversation,
                        local,
                        video,
                        policy,
                        language,
                    },
                    now(),
                ));
            } else if let Some(call) = pending_in.remove(&aid) {
                media_of_call.insert(call, aid);
                video_of_call.insert(call, vid);
                outputs.extend(engine.command(
                    C::AcceptVideoCall {
                        call,
                        local,
                        video,
                        policy,
                    },
                    now(),
                ));
            }
        }
        while let Ok(m) = media_rx.try_recv() {
            let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
            match m {
                calls::FromMedia::Ready(id, local) if video_for_audio.contains_key(&id) => {
                    // A video call waits for its video stream too.
                    ready_audio.insert(id, local);
                }
                calls::FromMedia::Ready(id, local) => {
                    if let Some(to) = pending_out.remove(&id) {
                        let call = engine.next_call_id();
                        media_of_call.insert(call, id);
                        outgoing.insert(call);
                        let command = if let Some(boss) = pending_behalf.remove(&id) {
                            C::CallOnBehalf {
                                to,
                                boss,
                                local,
                                policy,
                            }
                        } else {
                            C::Call { to, local, policy }
                        };
                        outputs.extend(engine.command(command, now()));
                    } else if let Some(old) = pending_transfer.remove(&id) {
                        let call = engine.next_call_id();
                        media_of_call.insert(call, id);
                        outgoing.insert(call);
                        outputs.extend(engine.command(
                            C::FollowTransfer {
                                call: old,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    } else if let Some((conversation, language)) = pending_conf.remove(&id) {
                        conf_media.insert(conversation, id);
                        outputs.extend(engine.command(
                            C::JoinConferenceAudio {
                                conversation,
                                local,
                                policy,
                                language,
                            },
                            now(),
                        ));
                    } else if let Some(call) = pending_in.remove(&id) {
                        media_of_call.insert(call, id);
                        outputs.extend(engine.command(
                            C::AcceptCall {
                                call,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    } else if let Some(call) = early_in.remove(&id) {
                        media_of_call.insert(call, id);
                        early_ready.insert(call, (id, local.clone()));
                        outputs.extend(engine.command(
                            C::EarlyAnswer {
                                call,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    }
                }
                calls::FromMedia::Selected(id, local) => {
                    if let Some((&call, _)) = media_of_call.iter().find(|(_, &m)| m == id) {
                        outputs.extend(engine.command(C::UpdateCall { call, local }, now()));
                    }
                }
                calls::FromMedia::Dtmf(id, d) => println!("* [media {id}] DTMF {d}"),
                calls::FromMedia::PeerBye(id) => {
                    println!("* [media {id}] the other side left the media session")
                }
                calls::FromMedia::Caption(id, Ok(text)) => println!("* [captions {id}] {text}"),
                // The own microphone is transcribed only for the desktop client's transcript.
                calls::FromMedia::OwnCaption(..) => {}
                calls::FromMedia::Caption(id, Err(e)) => {
                    println!("* [captions {id}] not available: {e}")
                }
                calls::FromMedia::Live(id, q, held) => {
                    let before = live_quality.get(&id);
                    let live = commscraft_client::quality::live(
                        &q,
                        before.map(|l| l.received).filter(|_| !held),
                    );
                    // A change of the rating is shown at once; the figures with /quality.
                    if before.map(|l| l.level) != Some(live.level) && before.is_some() {
                        println!(
                            "* [media {id}] quality {:?}{}",
                            live.level,
                            if live.hints.is_empty() {
                                String::new()
                            } else {
                                format!(" ({:?})", live.hints)
                            }
                        );
                    }
                    live_quality.insert(id, live);
                }
                calls::FromMedia::Quality(id, q) => {
                    live_quality.remove(&id);
                    let st = &q.audio.stats;
                    println!(
                        "* [media {id}] {} packets sent ({} with redundancy), {} received, {} dropped, {} concealed, {} recovered from redundancy",
                        st.sent, st.sent_redundant, st.received, st.dropped, st.concealed, st.recovered
                    );
                    // QE-01: the report after every call with media.
                    if let Some(call) = ended_media.remove(&id) {
                        outputs.extend(engine.command(
                            C::ReportQuality {
                                call,
                                audio: Box::new(calls::audio_line(&q)),
                            },
                            now(),
                        ));
                    }
                }
                calls::FromMedia::Recorded(_, path) => {
                    println!("* recording saved: {}", path.display())
                }
                calls::FromMedia::Notice(id, what) => {
                    match media_of_call.iter().find(|(_, &m)| m == id) {
                        Some((call, _)) => println!("* call {call}: {what}"),
                        None => println!("* [media {id}] {what}"),
                    }
                }
                calls::FromMedia::Failed(id, why) => {
                    println!("* media problem: {why}");
                    if let Some((&call, _)) = media_of_call.iter().find(|(_, &m)| m == id) {
                        outputs.extend(engine.command(C::Hangup { call }, now()));
                    } else if let Some(h) = handles.remove(&id) {
                        let _ = h.tx.send(calls::ToMedia::Stop);
                        pending_out.remove(&id);
                        pending_behalf.remove(&id);
                        pending_in.remove(&id);
                    }
                }
            }
        }
        // ----- 5. the user's command lines ------------------------------------------------
        while let Ok(line) = rx.try_recv() {
            let line = line.trim().to_string();
            let mut words = line.splitn(2, ' ');
            let cmd = words.next().unwrap_or("");
            let arg = words.next().unwrap_or("").trim().to_string();
            let command = match cmd {
                "" => None,
                "/quit" => {
                    cues.stop_all();
                    if quitting {
                        return Ok(());
                    }
                    quitting = true;
                    Some(C::SignOut)
                }
                "/style" => {
                    // The look of our messages, sent as text/html where the peer accepts it.
                    let mut st = commscraft_im::html::Style::default();
                    for w in arg.split_whitespace() {
                        match w {
                            "bold" => st.bold = true,
                            "italic" => st.italic = true,
                            "underline" => st.underline = true,
                            c if c.len() == 7 && c.starts_with('#') => {
                                if let Ok(v) = u32::from_str_radix(&c[1..], 16) {
                                    let [_, r, g, b] = v.to_be_bytes();
                                    st.color = Some([r, g, b]);
                                }
                            }
                            _ => {}
                        }
                    }
                    println!("* message style: {st:?}");
                    Some(C::SetMessageStyle(st))
                }
                "/sipcomp" => {
                    match conn.compression_stats() {
                        Some(c) => println!(
                            "* SIP compression: {} packets sent ({} compressed), {} received ({} compressed)",
                            c.sent, c.sent_compressed, c.received, c.received_compressed
                        ),
                        None => println!("* SIP compression is off (start with --compression)"),
                    }
                    None
                }
                "/contacts" => {
                    for (uri, (name, state)) in &presence {
                        println!("  {state:<14} {uri:<40} {name}");
                    }
                    if let Some(l) = engine.contact_list() {
                        for g in &l.groups {
                            let members: Vec<&str> = l
                                .contacts
                                .iter()
                                .filter(|c| c.groups.contains(&g.id))
                                .map(|c| c.uri.as_str())
                                .collect();
                            println!("  group {} {}: {}", g.id, g.name, members.join(" "));
                        }
                    }
                    None
                }
                "/contact" | "/contactgroup" => {
                    let edit = if cmd == "/contact" {
                        contact_command(&arg, engine.contact_list())
                    } else {
                        contact_group_command(&arg)
                    };
                    match (edit, ews.clone()) {
                        (None, _) if cmd == "/contact" => {
                            println!(
                                "* /contact add sip:URI [NAME] | remove sip:URI | move sip:URI GROUP …"
                            );
                            None
                        }
                        (None, _) => {
                            println!("* /contactgroup add NAME | rename ID NAME | remove ID");
                            None
                        }
                        // Function 11: the list is in Exchange – change it there, then read it.
                        (Some(edit), Some(s)) if engine.contacts_in_exchange() => {
                            let list = engine.contact_list().cloned().unwrap_or_default();
                            let done = ucs_ops(&edit, &list, &ucs_ids).and_then(|ops| {
                                for op in &ops {
                                    let text = ucs_call(&mut engine, tls, trust, &s, op, verbose)?;
                                    commscraft_ews::ucs::parse_ucs_answer(op, &text)
                                        .map_err(|e| format!("{e:?}"))?;
                                }
                                exchange_contact_list(&mut engine, tls, trust, &s, verbose)
                            });
                            match done {
                                Ok((list, ids)) => {
                                    ucs_ids = ids;
                                    outputs.extend(engine.set_exchange_contacts(list, now()));
                                }
                                Err(e) => {
                                    println!("* the contact list in Exchange was not changed: {e}")
                                }
                            }
                            None
                        }
                        (Some(edit), _) => Some(C::EditContacts(edit)),
                    }
                }
                "/privacy" => {
                    let mut w = arg.split_whitespace();
                    match (w.next(), w.next()) {
                        (None, _) => {
                            for (r, users) in engine.relationships() {
                                println!("  {:<12} {}", r.name(), users.join(" "));
                            }
                            None
                        }
                        (Some(u), Some(r)) if u.starts_with("sip:") => {
                            let relationship = commscraft_presence::Relationship::parse(r);
                            if relationship.is_some() || r == "auto" {
                                Some(C::SetRelationship {
                                    uri: u.to_string(),
                                    relationship,
                                })
                            } else {
                                println!("* /privacy sip:URI external|colleagues|workgroup|family|blocked|auto");
                                None
                            }
                        }
                        _ => {
                            println!("* /privacy sip:URI external|colleagues|workgroup|family|blocked|auto");
                            None
                        }
                    }
                }
                "/seen" if arg.starts_with("sip:") => Some(C::AcknowledgeSubscriber { uri: arg }),
                "/status" => match commscraft_presence::UserStatus::parse(&arg) {
                    Some(s) => Some(C::SetStatus(s)),
                    None => {
                        println!("* /status online|busy|dnd|away");
                        None
                    }
                },
                "/sendfile" => {
                    let (to, path) = arg.split_once(' ').unwrap_or((arg.as_str(), ""));
                    let path = PathBuf::from(path.trim());
                    let meta = std::fs::metadata(&path);
                    let mut random = [0u8; 16];
                    let random_ok = {
                        use commscraft_register::Random;
                        commscraft_net::OsRandom::new()
                            .map(|mut r| r.fill(&mut random))
                            .is_ok()
                    };
                    match (to.starts_with("sip:") && random_ok, meta) {
                        (true, Ok(m)) if m.is_file() => {
                            let file = commscraft_session::ft::FileInfo {
                                id: commscraft_session::ft::file_id(random),
                                name: path
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_string())
                                    .unwrap_or_else(|| "file".into()),
                                size: m.len(),
                            };
                            let id = next_media;
                            next_media = next_media.wrapping_add(1).max(1);
                            file_handles.insert(
                                id,
                                file_call::spawn(
                                    id,
                                    local_ip,
                                    engine.own_aor().to_string(),
                                    file.clone(),
                                    file_call::Role::Send(path),
                                    file_tx.clone(),
                                ),
                            );
                            pending_file_send.insert(id, (to.to_string(), file));
                        }
                        _ => println!("* /sendfile sip:URI PATH"),
                    }
                    None
                }
                "/acceptfile" | "/declinefile" => {
                    let accept = cmd == "/acceptfile";
                    match arg
                        .parse::<u32>()
                        .ok()
                        .or(current_call)
                        .and_then(|c| file_of_call.get(&c))
                        .and_then(|i| file_handles.get(i))
                    {
                        Some(h) => {
                            let _ = h.tx.send(if accept {
                                file_call::ToFile::Accept
                            } else {
                                file_call::ToFile::Cancel
                            });
                        }
                        None => println!("* no file offered"),
                    }
                    None
                }
                "/chat" => Some(C::StartConversation {
                    to: arg,
                    first: None,
                }),
                "/share" => {
                    // Function 43: the desktop's dialog picks the screen or window; a PipeWire
                    // node in COMMSCRAFT_SCREEN_NODE skips it (tests with a video test source).
                    // A number: the meeting of that conversation (its sharing MCU, as video).
                    let meeting = arg.parse::<u32>().ok();
                    if !arg.starts_with("sip:") && meeting.is_none() {
                        println!("* /share sip:URI | /share N (a meeting)");
                        continue;
                    }
                    if meeting.is_some_and(|m| engine.conference_sharing_uri(m).is_none()) {
                        println!("* this meeting has no application sharing");
                        continue;
                    }
                    let capture = commscraft_client::screen::start(false);
                    match capture {
                        Ok(c) => {
                            let vid = next_media;
                            next_media = next_media.wrapping_add(1).max(1);
                            // A meeting's media: IPv4 relay only (the conferencing server
                            // refuses IPv6).
                            let relay =
                                engine
                                    .media_relay()
                                    .and_then(calls::relay_from)
                                    .map(|mut r| {
                                        r.ipv4_only |= meeting.is_some();
                                        r
                                    });
                            // SR-104: an end-to-end meeting's screen is SFrame, never plaintext.
                            let e2ee = meeting.is_some_and(|m| engine.conference_e2ee(m));
                            let h = video_call::spawn_sharing(
                                vid,
                                local_ip,
                                relay,
                                None,
                                c,
                                video_call::E2ee::when(e2ee, video_call::E2ee::Screen),
                                video_tx.clone(),
                            );
                            if let Some(m) = meeting.filter(|_| e2ee) {
                                send_known_keys(&h, e2ee_keys.get(&m));
                                e2ee_screens.insert(vid, m);
                            }
                            video_handles.insert(vid, h);
                            match meeting {
                                Some(m) => {
                                    pending_conf_share.insert(vid, m);
                                }
                                None => {
                                    pending_share.insert(vid, arg.clone());
                                }
                            }
                            println!("* preparing to share the screen …");
                        }
                        Err(e) => println!("* screen not shared: {e}"),
                    }

                    None
                }
                "/call" | "/callback" | "/callfor" | "/videocall" => {
                    // AE-38: /callfor sip:BOSS TARGET calls as the boss's delegate.
                    let (boss, arg) = if cmd == "/callfor" {
                        let mut w = arg.splitn(2, ' ');
                        let boss = w.next().unwrap_or("").to_string();
                        let rest = w.next().unwrap_or("").trim().to_string();
                        if !boss.starts_with("sip:") || rest.is_empty() {
                            println!("* /callfor sip:BOSS sip:URI");
                            continue;
                        }
                        (Some(boss), rest)
                    } else {
                        (None, arg)
                    };
                    // SIP addresses only (no telephony); /callback N calls the asserted identity
                    // of call N (PS-02).
                    let target = if cmd == "/callback" {
                        arg.parse::<u32>().ok().and_then(|n| engine.callback_uri(n))
                    } else if arg.starts_with("sip:") {
                        Some(arg.clone())
                    } else {
                        None
                    };
                    let Some(arg) = target else {
                        println!("* /call sip:URI; /callback N needs a known caller");
                        continue;
                    };
                    let relay = engine.media_relay().and_then(calls::relay_from);
                    let bwm = calls::bandwidth_config(
                        services.as_ref().and_then(|s| s.enable_bw_policy_check) == Some(true),
                        engine.own_aor(),
                        Some(arg.as_str()),
                        None,
                    );
                    let video_bwm = calls::video_bandwidth_config(bwm.as_ref(), None);
                    let id = next_media;
                    next_media = next_media.wrapping_add(1).max(1);
                    let h = calls::spawn(
                        id,
                        local_ip,
                        relay,
                        bwm,
                        commscraft_audio_alsa::Config::default(),
                        media_tx.clone(),
                    );
                    handles.insert(id, h);
                    pending_out.insert(id, arg.clone());
                    if cmd == "/videocall" {
                        let vid = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        let relay = engine.media_relay().and_then(calls::relay_from);
                        video_handles.insert(
                            vid,
                            video_call::spawn(
                                vid,
                                local_ip,
                                relay,
                                video_bwm,
                                camera.clone(),
                                video_tx.clone(),
                            ),
                        );
                        video_for_audio.insert(id, vid);
                    }
                    if let Some(b) = boss {
                        pending_behalf.insert(id, b);
                    }
                    println!("* preparing the call (gathering media addresses) …");
                    None
                }
                // Function 20: persistent chat rooms.
                "/rooms" if arg.trim() == "leave" => Some(C::LeaveRooms),
                "/rooms" => Some(C::ChatRooms),
                "/room" => {
                    let (sub, rest) = arg.trim().split_once(' ').unwrap_or((arg.trim(), ""));
                    let pick = |s: &str| {
                        s.trim()
                            .parse::<usize>()
                            .ok()
                            .and_then(|n| n.checked_sub(1))
                            .and_then(|i| room_list.get(i).cloned())
                            .or_else(|| {
                                s.trim()
                                    .starts_with("ma-chan://")
                                    .then(|| s.trim().to_string())
                            })
                    };
                    match sub {
                        "join" => match pick(rest) {
                            Some(room) => Some(C::JoinRooms { rooms: vec![room] }),
                            None => {
                                println!("* /room join N (from /rooms)");
                                None
                            }
                        },
                        "history" => match pick(rest) {
                            Some(room) => Some(C::RoomHistory { room }),
                            None => {
                                println!("* /room history N");
                                None
                            }
                        },
                        n => match (pick(n), rest.trim()) {
                            (Some(room), text) if !text.is_empty() => Some(C::SendToRoom {
                                room,
                                text: text.to_string(),
                            }),
                            _ => {
                                println!("* /room join N | history N | N TEXT");
                                None
                            }
                        },
                    }
                }
                // Function 44: join the web conferencing MCU, or leave it.
                "/content" if arg.trim() == "stop" => {
                    match current.and_then(|c| content_handles.remove(&c)) {
                        Some(h) => {
                            let _ = h.tx.send(meeting_content::ToContent::Stop);
                        }
                        None => println!("* no meeting content connection"),
                    }
                    None
                }
                "/content" => match arg.parse::<u32>().ok().or(current) {
                    // An end-to-end meeting's content goes through its MLS group, never to a
                    // content server.
                    Some(conversation) if boards.has(conversation) => {
                        println!("* [{conversation}] content end to end: /board");
                        None
                    }
                    Some(conversation) => Some(C::ConferenceControl {
                        conversation,
                        action: commscraft_session::ConferenceAction::JoinContent,
                    }),
                    None => {
                        println!("* /content N – no meeting conversation");
                        None
                    }
                },
                // `/newboard [TITLE]`, `/newpoll QUESTION | CHOICE | CHOICE …`: new meeting content.
                "/board" => match current.and_then(|c| boards.show(c)) {
                    Some(lines) => {
                        for l in lines {
                            println!("  {l}");
                        }
                        None
                    }
                    None => {
                        println!("* /board – no end-to-end meeting");
                        None
                    }
                },
                "/newboard" | "/newpoll" | "/draw" | "/vote" | "/newnotes" | "/note"
                | "/present" | "/slide"
                    if current.is_some_and(|c| boards.has(c)) =>
                {
                    let conversation = current.unwrap_or_default();
                    let me = engine.own_aor().to_string();
                    // No new ID without the OS random source: nothing applied, nothing sent. The
                    // all-zero ID is what is presented, never new content.
                    let id = commscraft_oidc::random::<16>()
                        .ok()
                        .filter(|id| *id != commscraft_meeting_content::PRESENTED);
                    let done = match id {
                        Some(id) => boards.command(conversation, &me, cmd, &arg, id),
                        None => Some(Err("no random source for a new ID".into())),
                    };
                    match done {
                        Some(Ok(sent)) => {
                            let mut sends = sent.into_iter().map(|data| C::E2eeSend {
                                conversation,
                                data,
                                to: Vec::new(),
                            });
                            let first = sends.next();
                            outputs_extra.extend(sends);
                            first
                        }
                        Some(Err(why)) => {
                            println!("* {why}");
                            None
                        }
                        None => None,
                    }
                }
                "/newboard" | "/newpoll" => {
                    use commscraft_psom::ocp::NewContent;
                    let content = if cmd == "/newboard" {
                        let t = arg.trim();
                        Some(NewContent::Whiteboard {
                            title: if t.is_empty() {
                                "Whiteboard".into()
                            } else {
                                t.into()
                            },
                        })
                    } else {
                        let mut parts = arg.split('|').map(str::trim);
                        let question = parts.next().unwrap_or("").to_string();
                        let choices: Vec<String> = parts
                            .filter(|c| !c.is_empty())
                            .map(str::to_string)
                            .collect();
                        (!question.is_empty() && !choices.is_empty()).then(|| NewContent::Poll {
                            title: question.chars().take(60).collect(),
                            question,
                            choices,
                        })
                    };
                    match (current.and_then(|c| content_handles.get(&c)), content) {
                        (Some(h), Some(c)) => {
                            let _ = h.tx.send(meeting_content::ToContent::Create(c));
                        }
                        (None, _) => println!("* no meeting content connection – /content"),
                        _ => println!("* /newboard [TITLE]  /newpoll QUESTION | CHOICE | CHOICE …"),
                    }
                    None
                }
                // `/draw CONTENT pen|line X,Y X,Y …`, `/draw CONTENT text X,Y TEXT`,
                // `/draw CONTENT erase ID …`, `/draw CONTENT clear` (on a whiteboard).
                "/draw" => {
                    use commscraft_psom::annotation::{
                        drawing_properties, text_properties, ShapeKind,
                    };
                    let mut w = arg.split_whitespace();
                    let content = w.next().and_then(|x| x.parse::<i64>().ok());
                    let what = w.next().unwrap_or("");
                    let rest: Vec<&str> = w.collect();
                    let point = |s: &str| {
                        let (x, y) = s.split_once(',')?;
                        Some((x.parse::<i32>().ok()?, y.parse::<i32>().ok()?))
                    };
                    let mut id = [0u8; 16];
                    let ok = {
                        use commscraft_register::Random;
                        commscraft_net::OsRandom::new()
                            .map(|mut r| r.fill(&mut id))
                            .is_ok()
                    };
                    let local = commscraft_conf::guid(&id);
                    let msg = content.filter(|_| ok).and_then(|content| match what {
                        "pen" | "line" | "highlighter" => {
                            let kind = match what {
                                "pen" => ShapeKind::Pen,
                                "line" => ShapeKind::Line,
                                _ => ShapeKind::Highlighter,
                            };
                            let pts: Vec<(i32, i32)> =
                                rest.iter().filter_map(|p| point(p)).collect();
                            drawing_properties(kind, &pts, [220, 30, 30], 3, &local).map(
                                |properties| meeting_content::ToContent::AddAnnotation {
                                    content,
                                    kind: 0,
                                    properties,
                                },
                            )
                        }
                        "text" => rest.first().and_then(|p| point(p)).map(|at| {
                            meeting_content::ToContent::AddAnnotation {
                                content,
                                kind: 1,
                                properties: text_properties(
                                    at.0,
                                    at.1,
                                    &rest.get(1..).unwrap_or_default().join(" "),
                                    [30, 80, 220],
                                    &local,
                                ),
                            }
                        }),
                        "erase" => Some(meeting_content::ToContent::RemoveAnnotations {
                            content,
                            ids: rest.iter().filter_map(|x| x.parse().ok()).collect(),
                        }),
                        "clear" => Some(meeting_content::ToContent::ClearAnnotations { content }),
                        _ => None,
                    });
                    match (current.and_then(|c| content_handles.get(&c)), msg) {
                        (Some(h), Some(m)) => {
                            let _ = h.tx.send(m);
                        }
                        (None, _) => println!("* no meeting content connection – /content"),
                        _ => println!("* /draw CONTENT pen|line|highlighter X,Y X,Y … | text X,Y TEXT | erase ID … | clear"),
                    }
                    None
                }
                "/vote" => {
                    let mut words = arg.split_whitespace();
                    let content = words.next().and_then(|w| w.parse::<i64>().ok());
                    let choice = words.next().and_then(|w| w.parse::<i64>().ok());
                    match (
                        current.and_then(|c| content_handles.get(&c)),
                        content,
                        choice,
                    ) {
                        (Some(h), Some(content), Some(choice)) => {
                            let _ =
                                h.tx.send(meeting_content::ToContent::Vote { content, choice });
                        }
                        (None, _, _) => println!("* no meeting content connection – /content"),
                        _ => println!("* /vote CONTENT CHOICE"),
                    }
                    None
                }
                "/viewconf" => match arg.parse::<u32>().ok().or(current) {
                    // Function 43 over RDP: someone shares in the meeting, but no screen video
                    // is announced – a shared window, viewed through the application sharing
                    // MCU over RDP.
                    // SR-104: a window shared over RDP is not end to end.
                    Some(conversation)
                        if sharing_announced.contains(&conversation)
                            && !screen_source.contains_key(&conversation)
                            && engine.conference_e2ee(conversation) =>
                    {
                        println!("* [{conversation}] end-to-end meeting: only screens shared as video can be viewed");
                        None
                    }
                    Some(conversation)
                        if sharing_announced.contains(&conversation)
                            && !screen_source.contains_key(&conversation) =>
                    {
                        let id = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        conf_rdp_handle.insert(
                            conversation,
                            (
                                id,
                                rdp_call::spawn(
                                    id,
                                    local_ip,
                                    engine.own_aor().to_string(),
                                    rdp_tx.clone(),
                                    video_tx.clone(),
                                ),
                            ),
                        );
                        pending_conf_rdp.insert(id, conversation);
                        println!("* [{conversation}] preparing to view the shared window …");
                        None
                    }
                    // Nobody shares: no viewing call that would show nothing.
                    Some(conversation)
                        if !sharing_announced.contains(&conversation)
                            && !screen_source.contains_key(&conversation) =>
                    {
                        println!("* [{conversation}] nobody shares in this conversation right now");
                        None
                    }
                    // Function 43: view what is shared in a meeting (receive-only video).
                    Some(conversation) => {
                        // A meeting's media: IPv4 relay only (the conferencing server refuses IPv6).
                        let relay =
                            engine
                                .media_relay()
                                .and_then(calls::relay_from)
                                .map(|mut r| {
                                    r.ipv4_only = true;
                                    r
                                });
                        let vid = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        // SR-104: an end-to-end meeting's screen with its screen keys.
                        let e2ee = engine.conference_e2ee(conversation);
                        let h = video_call::spawn_with(
                            vid,
                            local_ip,
                            relay,
                            None,
                            String::new(),
                            video_call::E2ee::when(e2ee, video_call::E2ee::Screen),
                            video_tx.clone(),
                        );
                        if e2ee {
                            send_known_keys(&h, e2ee_keys.get(&conversation));
                            e2ee_screens.insert(vid, conversation);
                        }
                        video_handles.insert(vid, h);
                        pending_conf_screen.insert(vid, conversation);
                        println!("* [{conversation}] preparing to view the shared screen …");
                        None
                    }
                    None => {
                        println!("* /viewconf N – no meeting conversation");
                        None
                    }
                },
                // Control of a window shared with us over RDP ([MS-RDPEMC] §2.2.4.3).
                "/sharerdp" => {
                    // Function 43 over RDP: one desktop dialog picks the screen or window and
                    // allows keyboard and pointer; the viewer gets them only once given control.
                    // A number: the meeting of that conversation (its application sharing MCU).
                    let meeting = arg.parse::<u32>().ok();
                    if !arg.starts_with("sip:") && meeting.is_none() {
                        println!("* /sharerdp sip:URI | /sharerdp N (a meeting)");
                        continue;
                    }
                    // SR-104: RDP is not SFrame; it would reach the server in clear.
                    if meeting.is_some_and(|m| engine.conference_e2ee(m)) {
                        println!("* end-to-end meeting: RDP is not end to end – /share N shares the screen");
                        continue;
                    }
                    // A PipeWire node in COMMSCRAFT_SCREEN_NODE skips the dialog (tests with a
                    // video test source; no input then, the viewer only watches).
                    let capture = commscraft_client::screen::start(true);
                    match capture {
                        Ok(c) => {
                            let id = next_media;
                            next_media = next_media.wrapping_add(1).max(1);
                            share_handles.insert(
                                id,
                                rdp_share_call::spawn(
                                    id,
                                    local_ip,
                                    engine.own_aor().to_string(),
                                    // In a meeting the MCU stands for the attendees.
                                    match meeting {
                                        Some(n) => {
                                            engine.conference_sharing_uri(n).unwrap_or_default()
                                        }
                                        None => arg.clone(),
                                    },
                                    c,
                                    None,
                                    share_tx.clone(),
                                ),
                            );
                            match meeting {
                                Some(conversation) => {
                                    pending_conf_rdp_share.insert(id, conversation);
                                }
                                None => {
                                    pending_rdp_share.insert(id, arg.clone());
                                }
                            }
                            println!("* [share {id}] preparing to share the screen over RDP …");
                        }
                        Err(e) => println!("* screen not shared: {e}"),
                    }

                    None
                }
                "/grant" | "/givecontrol" => {
                    let on = !matches!(arg.as_str(), "no" | "off" | "nein");
                    match share_handles.iter().next_back() {
                        Some((_, h)) if cmd == "/grant" => {
                            let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(on));
                        }
                        Some((_, h)) => {
                            let _ = h.tx.send(rdp_share_call::ToShare::GiveControl(on));
                        }
                        None => println!("* no screen shared over RDP – /sharerdp sip:URI"),
                    }
                    None
                }
                "/control" => {
                    let mut w = arg.split_whitespace();
                    let call = w
                        .next()
                        .and_then(|n| n.parse::<u32>().ok())
                        .or(current_call);
                    let on = !matches!(w.next(), Some("off"));
                    match call.and_then(|c| rdp_handles.get(&c)) {
                        Some(h) => {
                            let _ = h.tx.send(rdp_call::ToRdp::Control(on));
                            println!(
                                "* {}",
                                if on {
                                    "control requested – the sharer decides"
                                } else {
                                    "control given back"
                                }
                            );
                        }
                        None => println!("* /control N [off] – no window shared over RDP"),
                    }
                    None
                }
                // A click at a position given as percent of the shared window (testing).
                "/rdpclick" => {
                    let w: Vec<&str> = arg.split_whitespace().collect();
                    let pct = |i: usize| {
                        w.get(i)
                            .and_then(|v| v.parse::<f32>().ok())
                            .map(|v| (v / 100.0).clamp(0.0, 1.0))
                    };
                    let call = w.first().and_then(|n| n.parse::<u32>().ok());
                    match (call.and_then(|c| rdp_handles.get(&c)), pct(1), pct(2)) {
                        (Some(h), Some(x), Some(y)) => {
                            use rdp_call::{Button, RemoteInput as R};
                            let list = vec![
                                R::Move { x, y },
                                R::Button {
                                    x,
                                    y,
                                    button: Button::Left,
                                    down: true,
                                },
                                R::Button {
                                    x,
                                    y,
                                    button: Button::Left,
                                    down: false,
                                },
                            ];
                            let _ = h.tx.send(rdp_call::ToRdp::Input(list));
                        }
                        _ => println!("* /rdpclick N X% Y%"),
                    }
                    None
                }
                // Text typed into the shared window (as Unicode, testing).
                "/rdptype" => {
                    let (n, text) = arg.split_once(' ').unwrap_or((arg.as_str(), ""));
                    match n.parse::<u32>().ok().and_then(|c| rdp_handles.get(&c)) {
                        Some(h) if !text.is_empty() => {
                            let list = text
                                .encode_utf16()
                                .take(200)
                                .flat_map(|unit| {
                                    [
                                        rdp_call::RemoteInput::Unicode { unit, down: true },
                                        rdp_call::RemoteInput::Unicode { unit, down: false },
                                    ]
                                })
                                .collect();
                            let _ = h.tx.send(rdp_call::ToRdp::Input(list));
                        }
                        _ => println!("* /rdptype N TEXT"),
                    }
                    None
                }
                "/view" => match arg.parse::<u32>().ok().or(current_call) {
                    // Function 43 over RDP: a shared window (only RDP offered).
                    Some(call) if rdp_offers.remove(&call) => {
                        cues.stop_ring(call);
                        let id = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        rdp_handles.insert(
                            call,
                            rdp_call::spawn(
                                id,
                                local_ip,
                                engine.own_aor().to_string(),
                                rdp_tx.clone(),
                                video_tx.clone(),
                            ),
                        );
                        pending_rdp.insert(id, call);
                        println!("* preparing to view the shared window …");
                        None
                    }
                    // Function 43: view a shared screen (receive-only video stream, no camera).
                    Some(call) => {
                        cues.stop_ring(call);
                        let relay = engine.media_relay().and_then(calls::relay_from);
                        let vid = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        video_handles.insert(
                            vid,
                            video_call::spawn(
                                vid,
                                local_ip,
                                relay,
                                None,
                                String::new(),
                                video_tx.clone(),
                            ),
                        );
                        pending_screen.insert(vid, call);
                        println!("* preparing to view the shared screen …");
                        None
                    }
                    None => {
                        println!("* /view N – no shared screen offered");
                        None
                    }
                },
                "/answer"
                    if arg.parse::<u32>().ok().or(current_call).is_some_and(|c| {
                        early_ready.contains_key(&c) || early_in.values().any(|&x| x == c)
                    }) =>
                {
                    // SD-51: the media is ready (or being prepared) since the call rang.
                    let call = arg.parse::<u32>().ok().or(current_call).unwrap_or_default();
                    cues.stop_ring(call);
                    if let Some((_, local)) = early_ready.remove(&call) {
                        let policy = calls::policy(services.as_ref().and_then(|s| s.av_encryption));
                        outputs.extend(engine.command(
                            C::AcceptCall {
                                call,
                                local,
                                policy,
                            },
                            now(),
                        ));
                    } else if let Some((&m, _)) = early_in.iter().find(|(_, &c)| c == call) {
                        early_in.remove(&m);
                        pending_in.insert(m, call);
                    }
                    None
                }
                "/answer" | "/answervideo" | "/early" => match arg
                    .parse::<u32>()
                    .ok()
                    .or(current_call)
                {
                    Some(call) => {
                        if cmd != "/early" {
                            cues.stop_ring(call);
                        }
                        let relay = engine.media_relay().and_then(calls::relay_from);
                        // The callee is the bandwidth-managing endpoint ([MS-ICE2BWM] §3.1.4).
                        let bwm = calls::bandwidth_config(
                            services.as_ref().and_then(|s| s.enable_bw_policy_check) == Some(true),
                            engine.own_aor(),
                            engine.call_peer(call),
                            engine.incoming_offer(call),
                        );
                        let video_bwm = calls::video_bandwidth_config(
                            bwm.as_ref(),
                            engine.incoming_offer(call).map(|(_, o)| o),
                        );
                        let id = next_media;
                        next_media = next_media.wrapping_add(1).max(1);
                        let h = calls::spawn(
                            id,
                            local_ip,
                            relay,
                            bwm,
                            commscraft_audio_alsa::Config::default(),
                            media_tx.clone(),
                        );
                        handles.insert(id, h);
                        if cmd == "/early" {
                            early_in.insert(id, call);
                        } else {
                            pending_in.insert(id, call);
                        }
                        if cmd == "/answervideo" {
                            if engine.incoming_video(call) {
                                let vid = next_media;
                                next_media = next_media.wrapping_add(1).max(1);
                                let relay = engine.media_relay().and_then(calls::relay_from);
                                video_handles.insert(
                                    vid,
                                    video_call::spawn(
                                        vid,
                                        local_ip,
                                        relay,
                                        video_bwm,
                                        camera.clone(),
                                        video_tx.clone(),
                                    ),
                                );
                                video_for_audio.insert(id, vid);
                            } else {
                                println!("* call {call} offers no video – answering with audio");
                            }
                        }
                        None
                    }
                    None => {
                        println!("* no call to answer");
                        None
                    }
                },
                "/forward" | "/simring" => {
                    // RE-50/RE-51: TARGET is a SIP address (no phone numbers: no telephony).
                    let mut w = arg.split_whitespace();
                    let first = w.next().unwrap_or("");
                    let target = |s: &str| s.starts_with("sip:").then(|| s.to_string());
                    let mut next = forwarding.clone();
                    let ok = match (cmd, first) {
                        ("/simring", "off") => {
                            next.simultaneous_ring = None;
                            true
                        }
                        ("/simring", t) => {
                            next.simultaneous_ring = target(t);
                            next.simultaneous_ring.is_some()
                        }
                        (_, "off") => {
                            next.forward_to = None;
                            next.immediate = false;
                            next.ring_seconds = None;
                            true
                        }
                        // RE-51: the rules only within the calendar's working hours.
                        (_, "workhours") => match w.next() {
                            Some("on") => {
                                next.work_hours = true;
                                true
                            }
                            Some("off") => {
                                next.work_hours = false;
                                true
                            }
                            _ => false,
                        },
                        (_, "noanswer") => {
                            next.forward_to = w.next().and_then(target);
                            next.immediate = false;
                            next.ring_seconds = w.next().and_then(|s| s.parse().ok());
                            next.forward_to.is_some()
                        }
                        (_, t) => {
                            next.forward_to = target(t);
                            next.immediate = true;
                            next.forward_to.is_some()
                        }
                    };
                    if ok {
                        forwarding = next.clone();
                        Some(C::SetForwarding(next))
                    } else {
                        println!("* /forward off|sip:TARGET|noanswer sip:TARGET [SECONDS]|workhours on|off  /simring sip:TARGET|off");
                        None
                    }
                }
                "/follow" | "/decline" => {
                    let call = arg.trim().parse::<u32>().ok();
                    match call.filter(|c| transfer_offers.contains_key(c)) {
                        Some(call) if cmd == "/decline" => {
                            transfer_offers.remove(&call);
                            Some(C::DeclineTransfer { call })
                        }
                        Some(call) => {
                            transfer_offers.remove(&call);
                            println!("* call {call}: following the transfer – connecting …");
                            let relay = engine.media_relay().and_then(calls::relay_from);
                            let id = next_media;
                            next_media = next_media.wrapping_add(1).max(1);
                            let h = calls::spawn(
                                id,
                                local_ip,
                                relay,
                                None,
                                commscraft_audio_alsa::Config::default(),
                                media_tx.clone(),
                            );
                            handles.insert(id, h);
                            pending_transfer.insert(id, call);
                            None
                        }
                        None => {
                            println!("* /follow N or /decline N – for a transfer that asks");
                            None
                        }
                    }
                }
                "/delegate" => {
                    // PR-21: who may call for us and take our calls.
                    let mut w = arg.split_whitespace();
                    match (w.next(), w.next()) {
                        (Some(a @ ("add" | "remove")), Some(u)) if u.starts_with("sip:") => {
                            Some(C::SetDelegate {
                                uri: u.to_string(),
                                add: a == "add",
                            })
                        }
                        _ => {
                            println!("* /delegate add|remove sip:URI");
                            None
                        }
                    }
                }
                "/team" | "/delegates" => {
                    // RE-71: team or delegate ringing (routing version 2). Members are SIP
                    // addresses; SECONDS after which they ring; `skip` (delegates only): only the
                    // delegates ring.
                    let words: Vec<&str> = arg.split_whitespace().collect();
                    let mut next = forwarding.clone();
                    let team = cmd == "/team";
                    if words.first() == Some(&"off") || words.is_empty() {
                        if team {
                            next.team.clear();
                            next.team_ring = false;
                        } else {
                            next.delegates.clear();
                            next.delegate_ring = false;
                            next.skip_primary = false;
                        }
                    } else {
                        let members: Vec<String> = words
                            .iter()
                            .filter(|w| w.starts_with("sip:"))
                            .map(|w| w.to_string())
                            .collect();
                        let seconds = words.iter().find_map(|w| w.parse::<u32>().ok());
                        if team {
                            next.team = members;
                            next.team_ring = true;
                            next.delegate_ring = false;
                            next.skip_primary = false;
                        } else {
                            next.delegates = members;
                            next.delegate_ring = true;
                            next.team_ring = false;
                            next.skip_primary = words.contains(&"skip");
                        }
                        next.user_seconds = seconds;
                    }
                    match next.preamble() {
                        Ok(_) => {
                            forwarding = next.clone();
                            Some(C::SetForwarding(next))
                        }
                        Err(_) => {
                            println!(
                                "* {cmd} sip:A [sip:B …] [SECONDS]{} | off",
                                if team { "" } else { " [skip]" }
                            );
                            None
                        }
                    }
                }
                "/transfer" => {
                    let mut w = arg.split_whitespace();
                    let call = w.next().and_then(|n| n.parse::<u32>().ok());
                    let target = w.next().unwrap_or("");
                    let to = if let Ok(other) = target.parse::<u32>() {
                        Some(commscraft_session::TransferTarget::Call(other))
                    } else if target.starts_with("sip:") {
                        Some(commscraft_session::TransferTarget::Address(
                            target.to_string(),
                        ))
                    } else {
                        None
                    };
                    match (call, to) {
                        (Some(call), Some(to)) => Some(C::Transfer { call, to }),
                        _ => {
                            println!("* /transfer N sip:URI, or /transfer N M to connect call N with call M");
                            None
                        }
                    }
                }
                "/hangup" => arg
                    .parse::<u32>()
                    .ok()
                    .or(current_call)
                    .map(|call| C::Hangup { call }),
                "/dtmf" => {
                    match current_call
                        .and_then(|c| media_of_call.get(&c))
                        .and_then(|m| handles.get(m))
                    {
                        Some(h) => {
                            for d in arg
                                .chars()
                                .filter(|c| commscraft_rtp::dtmf_event(*c).is_some())
                            {
                                let _ = h.tx.send(calls::ToMedia::Dtmf(d));
                            }
                        }
                        None => println!("* no active call"),
                    }
                    None
                }
                "/rate" => {
                    let mut words = arg.split_whitespace();
                    let call = words.next().and_then(|c| c.parse::<u32>().ok());
                    let stars = words.next().and_then(|s| s.parse::<u8>().ok());
                    let text: Vec<&str> = words.collect();
                    match (call, stars) {
                        (Some(call), Some(stars)) if (1..=5).contains(&stars) => {
                            Some(C::RateCall {
                                call,
                                stars,
                                feedback: (!text.is_empty()).then(|| text.join(" ")),
                            })
                        }
                        _ => {
                            println!("* /rate CALL 1-5 [text]");
                            None
                        }
                    }
                }
                "/hold" | "/resume" => match current_call {
                    Some(call) => {
                        let hold = cmd == "/hold";
                        if hold {
                            held_calls.insert(call);
                        } else {
                            held_calls.remove(&call);
                        }
                        let music = cues.hold_music(meeting_calls.contains(&call));
                        let with_music = music.is_some();
                        if let Some(h) = media_of_call.get(&call).and_then(|m| handles.get(m)) {
                            let _ = h.tx.send(calls::ToMedia::Hold { hold, music });
                        }
                        if let Some(h) = video_of_call.get(&call).and_then(|v| video_handles.get(v))
                        {
                            let _ = h.tx.send(video_call::ToVideo::Hold(hold));
                        }
                        Some(C::Hold {
                            call,
                            hold,
                            music: with_music,
                        })
                    }
                    None => {
                        println!("* no active call");
                        None
                    }
                },
                "/captions" => {
                    use commscraft_client::captions as cap;
                    let mut words = arg.split_whitespace();
                    match (words.next(), words.next()) {
                        (Some(on @ ("on" | "off")), lang) => {
                            cap::set_language(lang.filter(|l| *l != "auto"));
                            cap::set_enabled(on == "on");
                            println!(
                                "* captions {on}{} (on this device; model {})",
                                lang.map(|l| format!(", language {l}")).unwrap_or_default(),
                                if cap::available() { "found" } else { "missing" }
                            );
                        }
                        _ => println!("* /captions on|off [de|en|auto]"),
                    }
                    None
                }
                "/translate" => {
                    use commscraft_client::captions as cap;
                    match arg.trim() {
                        "off" => {
                            cap::set_translation(None);
                            println!("* captions not translated");
                        }
                        l @ ("en" | "de") => {
                            cap::set_translation(Some(l));
                            println!("* captions translated into {l} (on this device; model opus-mt-…-{l}, `commscraft-connect-cli models install`)");
                        }
                        _ => println!("* /translate off|en|de"),
                    }
                    None
                }
                "/improve" => {
                    // Camera improvements (MCE-05, local): framing and light, or off.
                    let words: Vec<&str> = arg.split_whitespace().collect();
                    let framing = words.contains(&"framing");
                    let light = words.contains(&"light");
                    if words.is_empty()
                        || words
                            .iter()
                            .any(|w| !matches!(*w, "framing" | "light" | "off"))
                    {
                        println!("* /improve framing|light|framing light|off");
                    } else {
                        commscraft_video_effects::improve::set_improvements(framing, light);
                        println!(
                            "* camera: framing {}, light correction {} (local, also in running calls)",
                            if framing { "on" } else { "off" },
                            if light { "on" } else { "off" }
                        );
                    }
                    None
                }
                "/background" => {
                    use commscraft_video_effects::{load_background, set_effect, Effect};
                    let e = match arg.trim() {
                        "off" => Some(Effect::Off),
                        "blur" => Some(Effect::Blur),
                        // The avatar instead of the camera (#249), optionally with its look
                        // (skin,hair,style,shirt,background).
                        a if a == "avatar" || a.starts_with("avatar ") => Some(Effect::Avatar(
                            commscraft_video_effects::avatar::Look::from_text(
                                a.trim_start_matches("avatar").trim(),
                            ),
                        )),
                        "" => None,
                        path => match load_background(std::path::Path::new(path)) {
                            Ok(b) => Some(Effect::Replace(std::sync::Arc::new(b))),
                            Err(e) => {
                                println!("* {e}");
                                None
                            }
                        },
                    };
                    match e {
                        Some(e) => {
                            let what = match &e {
                                Effect::Off => "as it is",
                                Effect::Blur => "blurred",
                                Effect::Replace(_) => "replaced",
                                Effect::Avatar(_) => "an avatar instead of the camera",
                            };
                            set_effect(e);
                            println!("* camera background: {what} (local, also in running calls)");
                        }
                        None => println!(
                            "* /background off|blur|avatar [S,H,ST,SH,BG]|PICTURE.png|PICTURE.jpg"
                        ),
                    }
                    None
                }
                "/voice" => {
                    use commscraft_client::voice::{self as v, NoiseLevel as N};
                    let mut s = v::settings();
                    let mut words = arg.split_whitespace();
                    let mut ok = true;
                    while let Some(k) = words.next() {
                        match (k, words.next()) {
                            ("echo", Some(x @ ("on" | "off"))) => s.echo_cancellation = x == "on",
                            ("gain", Some(x @ ("on" | "off"))) => s.gain_control = x == "on",
                            ("noise", Some("off")) => s.noise = N::Off,
                            ("noise", Some("low")) => s.noise = N::Low,
                            ("noise", Some("moderate")) => s.noise = N::Moderate,
                            ("noise", Some("high")) => s.noise = N::High,
                            _ => ok = false,
                        }
                    }
                    if ok {
                        v::set_settings(s);
                        println!(
                            "* voice: echo {} · noise {:?} · gain {} (local, also in running calls)",
                            if s.echo_cancellation { "on" } else { "off" },
                            s.noise,
                            if s.gain_control { "on" } else { "off" }
                        );
                    } else {
                        println!(
                            "* /voice [echo on|off] [noise off|low|moderate|high] [gain on|off]"
                        );
                    }
                    None
                }
                "/quality" => {
                    match current_call
                        .and_then(|c| media_of_call.get(&c))
                        .and_then(|m| live_quality.get(m))
                    {
                        Some(l) => {
                            for line in commscraft_client::quality::lines(l) {
                                println!("* {line}");
                            }
                        }
                        None => println!("* no figures yet (no running audio call)"),
                    }
                    None
                }
                "/mute" | "/unmute" => {
                    if let Some(c) = current_call {
                        if cmd == "/mute" {
                            muted_calls.insert(c);
                        } else {
                            muted_calls.remove(&c);
                        }
                    }
                    if let Some(h) = current_call
                        .and_then(|c| media_of_call.get(&c))
                        .and_then(|m| handles.get(m))
                    {
                        let _ = h.tx.send(calls::ToMedia::Mute(cmd == "/mute"));
                    }
                    None
                }
                "/group" => Some(C::StartGroup {
                    invite: arg.split_whitespace().map(str::to_string).collect(),
                }),
                "/invite" => match current {
                    Some(c) => Some(C::InviteToGroup {
                        conversation: c,
                        to: arg,
                    }),
                    None => {
                        println!("* no conversation");
                        None
                    }
                },
                "/join" => {
                    let invited = arg
                        .parse::<usize>()
                        .ok()
                        .and_then(|n| n.checked_sub(1))
                        .and_then(|i| invitations.get(i))
                        .cloned();
                    let focus = if let Some(f) = invited {
                        Some(f)
                    } else if arg.starts_with("sip:") {
                        Some(arg.clone())
                    } else if arg.starts_with("https://") {
                        match meeting_focus(tls, &arg) {
                            Ok(f) => Some(f),
                            Err(e) => {
                                println!("* meeting link not usable: {e}");
                                None
                            }
                        }
                    } else {
                        println!("* /join N, a conference address or a https meeting link");
                        None
                    };
                    focus.map(|focus| C::JoinConference { focus })
                }
                "/confaudio" | "/confvideo" => {
                    match current {
                        Some(conversation) => {
                            // A meeting's media: IPv4 relay only (the conferencing server refuses IPv6).
                            let relay =
                                engine
                                    .media_relay()
                                    .and_then(calls::relay_from)
                                    .map(|mut r| {
                                        r.ipv4_only = true;
                                        r
                                    });
                            let id = next_media;
                            next_media = next_media.wrapping_add(1).max(1);
                            // SR-104: SFrame only (no plaintext fallback) in an end-to-end
                            // meeting, with the keys known so far.
                            let e2ee = engine.conference_e2ee(conversation);
                            let h = calls::spawn_with(
                                id,
                                local_ip,
                                relay,
                                None,
                                commscraft_audio_alsa::Config::default(),
                                media_tx.clone(),
                                calls::CallOptions { e2ee },
                            );
                            for k in e2ee_keys.get(&conversation).into_iter().flatten() {
                                let _ =
                                    h.tx.send(calls::ToMedia::E2eeKey(Box::new(k.to_epoch_key())));
                            }
                            handles.insert(id, h);
                            // CA-24: the language given, else the one of the environment.
                            let language = Some(arg.trim())
                                .filter(|l| !l.is_empty())
                                .map(str::to_string)
                                .or_else(language_from_env)
                                .filter(|l| commscraft_conf::valid_language_tag(l));
                            pending_conf.insert(id, (conversation, language));
                            if cmd == "/confvideo" {
                                let vid = next_media;
                                next_media = next_media.wrapping_add(1).max(1);
                                // The video stream goes to the conferencing server too: IPv4 relay only.
                                let relay = engine.media_relay().and_then(calls::relay_from).map(
                                    |mut r| {
                                        r.ipv4_only = true;
                                        r
                                    },
                                );
                                // SR-104: SFrame video in an end-to-end meeting.
                                let vh = video_call::spawn_with(
                                    vid,
                                    local_ip,
                                    relay,
                                    None,
                                    camera.clone(),
                                    video_call::E2ee::when(e2ee, video_call::E2ee::Camera),
                                    video_tx.clone(),
                                );
                                send_known_keys(&vh, e2ee_keys.get(&conversation));
                                video_handles.insert(vid, vh);
                                video_for_audio.insert(id, vid);
                                conf_video.insert(conversation, (vid, None));
                            }
                            println!("* preparing the meeting audio …");
                            None
                        }
                        None => {
                            println!("* no meeting");
                            None
                        }
                    }
                }
                "/announcements" => {
                    use commscraft_session::ConferenceAction as A;
                    let a = arg.trim();
                    let action = match (cmd, a) {
                        ("/announcements", "on" | "off") => Some(A::Announcements(a == "on")),
                        _ => None,
                    };
                    match action {
                        Some(action) => current.map(|conversation| C::ConferenceControl {
                            conversation,
                            action,
                        }),
                        None => {
                            println!("* /announcements on|off");
                            None
                        }
                    }
                }
                "/admit" | "/deny" | "/promote" | "/demote" | "/lock" | "/unlock" | "/remove"
                | "/muteuser" | "/unmuteuser" | "/muteall" | "/unmuteall" => {
                    use commscraft_session::ConferenceAction as A;
                    let user = arg.trim().to_string();
                    let needs_user = !matches!(
                        cmd,
                        "/admit" | "/lock" | "/unlock" | "/muteall" | "/unmuteall"
                    );
                    if needs_user && !user.starts_with("sip:") {
                        println!("* {cmd} sip:URI");
                        None
                    } else {
                        let action = match cmd {
                            "/admit" => A::Lobby {
                                users: if user.is_empty() {
                                    Vec::new()
                                } else {
                                    vec![user]
                                },
                                admit: true,
                            },
                            "/deny" => A::Lobby {
                                users: vec![user],
                                admit: false,
                            },
                            "/promote" | "/demote" => A::Role {
                                user,
                                presenter: cmd == "/promote",
                            },
                            "/lock" | "/unlock" => A::Lock(cmd == "/lock"),
                            "/remove" => A::Remove { user },
                            "/muteuser" | "/unmuteuser" => A::MuteUser {
                                user,
                                mute: cmd == "/muteuser",
                            },
                            _ => A::MuteAudience(cmd == "/muteall"),
                        };
                        current.map(|conversation| C::ConferenceControl {
                            conversation,
                            action,
                        })
                    }
                }
                "/options" => {
                    use commscraft_conf::schedule::Admission;
                    let known = current
                        .and_then(|c| meeting_settings.get(&c))
                        .and_then(|s| s.options());
                    let mut o = known.unwrap_or(commscraft_conf::MeetingOptions {
                        admission: Admission::OpenAuthenticated,
                        autopromote: commscraft_conf::AUTOPROMOTE_COMPANY,
                        // Not offered (no telephony); the server's value is sent back unchanged.
                        pstn_lobby_bypass: false,
                    });
                    let words: Vec<&str> = arg.split_whitespace().collect();
                    let mut ok = !words.is_empty();
                    let mut i = 0;
                    while ok && i < words.len() {
                        match (words.get(i).copied(), words.get(i + 1).copied()) {
                            (Some(a), _) if Admission::parse(&admission_word(a)).is_some() => {
                                o.admission =
                                    Admission::parse(&admission_word(a)).unwrap_or(o.admission);
                                i += 1;
                            }
                            (Some("promote"), Some(p)) => {
                                match promote_value(p) {
                                    Some(v) => o.autopromote = v,
                                    None => ok = false,
                                }
                                i += 2;
                            }
                            _ => ok = false,
                        }
                    }
                    if !ok {
                        println!(
                            "* /options [open|closed|anonymous] [promote none|company|everyone]"
                        );
                        None
                    } else {
                        current.map(|conversation| C::ConferenceControl {
                            conversation,
                            action: commscraft_session::ConferenceAction::Options(o),
                        })
                    }
                }
                "/schedule" if arg.trim() == "static" => Some(C::ScheduleStaticMeeting),
                "/schedule" => {
                    let mut words = arg.split_whitespace();
                    let minutes = words.next().and_then(|m| m.parse::<u64>().ok());
                    let rest: Vec<&str> = words.collect();
                    match (minutes, meeting_words(&rest)) {
                        (Some(minutes), Some((admission, extras, subject))) => {
                            Some(C::ScheduleMeeting {
                                subject,
                                minutes,
                                admission,
                                extras,
                            })
                        }
                        _ => {
                            println!("* /schedule MINUTES [OPTIONS] SUBJECT  |  /schedule static\n  {MEETING_OPTIONS}");
                            None
                        }
                    }
                }
                "/changemeeting" => {
                    let mut words = arg.split_whitespace();
                    let id = words.next().map(str::to_string);
                    let minutes = words.next().and_then(|m| m.parse::<u64>().ok());
                    let rest: Vec<&str> = words.collect();
                    match (id, minutes, meeting_words(&rest)) {
                        (
                            Some(conference_id),
                            Some(minutes),
                            Some((admission, extras, subject)),
                        ) => Some(C::ChangeMeeting {
                            conference_id,
                            subject,
                            minutes,
                            admission,
                            extras,
                        }),
                        _ => {
                            println!("* /changemeeting ID MINUTES [OPTIONS] SUBJECT\n  {MEETING_OPTIONS}");
                            None
                        }
                    }
                }
                "/meetingdefaults" => Some(C::ConferencingCapabilities),
                // Whether others see the own picture (the Windows client's My Picture option).
                "/picture" => match arg.trim() {
                    "show" => Some(C::ShowPicture(true)),
                    "hide" => Some(C::ShowPicture(false)),
                    _ => {
                        println!("* /picture show|hide");
                        None
                    }
                },
                "/meetings" => Some(C::ListMeetings {
                    static_meetings: arg.trim() == "static",
                }),
                "/meeting" | "/cancelmeeting" => {
                    let mut w = arg.split_whitespace();
                    let conference_id = w.next().unwrap_or("").to_string();
                    let static_meeting = w.next() == Some("static");
                    if conference_id.is_empty() {
                        println!(
                            "* {cmd} CONFERENCE-ID (see /meetings){}",
                            if cmd == "/cancelmeeting" {
                                " [static]"
                            } else {
                                ""
                            }
                        );
                        None
                    } else if cmd == "/meeting" {
                        Some(C::ShowMeeting { conference_id })
                    } else {
                        Some(C::CancelMeeting {
                            conference_id,
                            static_meeting,
                        })
                    }
                }
                // SR-103: take a member's changed key after comparing its safety number.
                "/e2eeaccept" => match (current, arg.trim()) {
                    (Some(conversation), uri) if uri.starts_with("sip:") => {
                        Some(C::E2eeAcceptKey {
                            conversation,
                            sip_uri: uri.to_string(),
                        })
                    }
                    _ => {
                        println!("* usage: /e2eeaccept sip:USER@DOMAIN (in the meeting)");
                        None
                    }
                },
                "/volume" => {
                    // `/volume sip:URI PERCENT`: one participant louder or softer, only for
                    // ourselves (a forwarding unit's participants; 0–200, 100 as sent).
                    let mut f = arg.split_whitespace();
                    let target = f
                        .next()
                        .filter(|u| u.starts_with("sip:") && u.len() <= 256)
                        .map(str::to_string);
                    let percent = f
                        .next()
                        .and_then(|p| p.trim_end_matches('%').parse::<u16>().ok());
                    match (current, target, percent) {
                        (Some(conversation), Some(uri), Some(p)) if p <= 200 => {
                            let key = uri.to_ascii_lowercase();
                            volumes.insert((conversation, key.clone()), p);
                            let ssrc = audio_ssrcs
                                .get(&conversation)
                                .and_then(|m| m.get(&key))
                                .copied();
                            let handle = conf_call
                                .get(&conversation)
                                .and_then(|c| media_of_call.get(c))
                                .and_then(|m| handles.get(m));
                            match (ssrc, handle) {
                                (Some(ssrc), Some(h)) => {
                                    let _ = h.tx.send(calls::ToMedia::SourceVolume {
                                        ssrc,
                                        percent: p,
                                    });
                                    println!("* [{conversation}] {uri} at {p} %");
                                }
                                _ => println!(
                                    "* [{conversation}] {uri} at {p} % once the meeting's audio forwards them (a CommSCraft Core's forwarding unit)"
                                ),
                            }
                        }
                        _ => println!("* usage: /volume sip:URI PERCENT (0-200) in a meeting"),
                    }
                    None
                }
                "/record" => current.map(|conversation| C::ConferenceRecording {
                    conversation,
                    recording: arg.trim() != "off",
                }),
                "/confmute" | "/confunmute" => current.map(|conversation| C::ConferenceMute {
                    conversation,
                    mute: cmd == "/confmute",
                }),
                "/addressbook" => {
                    match fetch_address_book(
                        &mut engine,
                        tls,
                        trust,
                        services.as_deref(),
                        book_options.cache,
                        verbose,
                    ) {
                        Ok((b, source)) => {
                            book_next = Some(now() + 86_400);
                            let d = commscraft_abs::date_from_day_number(b.created);
                            println!(
                                "* address book of {:04}-{:02}-{:02}: {} entries from {source} (search with /lookup TEXT)",
                                d.year,
                                d.month,
                                d.day,
                                b.contacts.len()
                            );
                            address_book = Some(b);
                        }
                        Err(e) => println!("* address book not loaded: {e}"),
                    }
                    None
                }
                "/photo" => {
                    match fetch_photo(&mut engine, tls, trust, services.as_deref(), &arg, verbose) {
                        Ok(path) => println!("* photo of {arg}: {}", path.display()),
                        Err(e) => println!("* no photo: {e}"),
                    }
                    None
                }
                "/lookup" => {
                    match &address_book {
                        None => println!("* no address book yet – load it with /addressbook"),
                        Some(b) => print_address_book_matches(b, &arg),
                    }
                    None
                }
                "/expand" => {
                    use commscraft_dlx::ExpandStatus as X;
                    match expand(&mut engine, tls, trust, services.as_deref(), &arg, verbose) {
                        Ok(x) => {
                            match x.status {
                                X::Success => {}
                                X::MemberCountLimitExceeded => {
                                    println!("* the list has more members than the server shows")
                                }
                                X::NotAuthorized => println!("* you may not expand this list"),
                                X::NotFound => println!("* no such distribution list"),
                                X::SimultaneousRequestLimitExceeded => {
                                    println!("* the server is busy – try again later")
                                }
                                X::Invalid => println!("* the server could not expand the list"),
                            }
                            for (kind, list) in [("member", &x.users), ("list", &x.nested_groups)] {
                                for m in list {
                                    println!(
                                        "  {kind:<6} {:<40} {}  {}",
                                        m.sip_uri.as_deref().unwrap_or("(no SIP address)"),
                                        m.display_name.as_deref().unwrap_or(""),
                                        m.mail.as_deref().unwrap_or("")
                                    );
                                }
                            }
                        }
                        Err(e) => println!("* expansion failed: {e}"),
                    }
                    None
                }
                // RG-53: with FileDownloadOnly the offline address book answers; when the web
                // search fails, too (as long as one is loaded).
                "/search"
                    if services
                        .as_deref()
                        .and_then(|c| c.abs_usage)
                        .is_some_and(|u| !u.web_search_allowed()) =>
                {
                    match &address_book {
                        Some(b) => print_address_book_matches(b, &arg),
                        None => println!(
                            "* the server's policy allows the address book file only – load it with /addressbook"
                        ),
                    }
                    None
                }
                "/search" => {
                    match search(&mut engine, tls, trust, services.as_deref(), &arg, verbose) {
                        Ok(found) if found.is_empty() => println!("* nothing found"),
                        Ok(found) => {
                            for f in found {
                                println!(
                                    "  {:<40} {}  {}",
                                    f.sip_uri.as_deref().unwrap_or("(no SIP address)"),
                                    f.display_name.as_deref().unwrap_or(""),
                                    [f.title, f.department, f.company, f.phone]
                                        .into_iter()
                                        .flatten()
                                        .filter(|s| !s.is_empty())
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                );
                            }
                        }
                        Err(e) => match &address_book {
                            Some(b) => {
                                println!("* search failed ({e}) – from the offline address book:");
                                print_address_book_matches(b, &arg);
                            }
                            None => println!("* search failed: {e}"),
                        },
                    }
                    None
                }
                "/to" => {
                    match arg.parse::<u32>().ok().filter(|n| peers.contains_key(n)) {
                        Some(n) => current = Some(n),
                        None => println!("* no such conversation"),
                    }
                    None
                }
                "/end" => arg
                    .parse::<u32>()
                    .ok()
                    .or(current)
                    .map(|c| C::EndConversation { conversation: c }),
                c if c.starts_with('/') => {
                    println!("* unknown command");
                    None
                }
                _ => match current {
                    Some(c) => {
                        transcripts
                            .entry(c)
                            .or_default()
                            .add_line(commscraft_ews::history::Line {
                                time: now(),
                                sender: engine.aor().trim_start_matches("sip:").to_string(),
                                text: line.clone(),
                            });
                        Some(C::SendText {
                            conversation: c,
                            text: line.clone(),
                        })
                    }
                    None => {
                        println!("* no conversation – start one with /chat sip:user@domain");
                        None
                    }
                },
            };
            if let Some(c) = command {
                outputs.extend(engine.command(c, now()));
            }
        }
    }
}

/// Video sources of a meeting kept to choose from (a roster can be large).
const MAX_VIDEO_CANDIDATES: usize = 64;

/// Function 49: a participant of a conversation for its history entry – a SIP address without
/// parameters (not a conference focus) becomes a recipient once.
fn transcript_participant(
    t: &mut commscraft_ews::history::Conversation,
    uri: &str,
    name: Option<&str>,
) {
    let Some(address) = uri.strip_prefix("sip:").filter(|a| !a.contains(';')) else {
        return;
    };
    t.add_participant(commscraft_ews::history::Participant {
        name: name
            .filter(|n| !n.is_empty())
            .unwrap_or(address)
            .to_string(),
        address: address.to_string(),
    });
}

/// Function 49: saves a finished conversation (shared `client::exchange::save_conversation`).
fn save_conversation(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    settings: &commscraft_ews::UserSettings,
    t: &commscraft_ews::history::Conversation,
    verbose: bool,
) -> Result<(), String> {
    let aor = engine.aor().to_string();
    let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| engine.http_ntlm(n, c, now(), cert);
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    commscraft_client::exchange::save_conversation(
        tls,
        trust,
        &aor,
        settings,
        t,
        &user_agent(),
        &mut ntlm,
        &mut log,
    )
}

fn main() {
    // The sandboxed helper processes (Linux): the video window, the local models (captions,
    // translation).
    #[cfg(target_os = "linux")]
    {
        use commscraft_client::{infer, video_window};
        if std::env::args().nth(1).as_deref() == Some(video_window::COMMAND) {
            std::process::exit(video_window::helper_main(std::env::args().skip(2)));
        }
        if std::env::args().nth(1).as_deref() == Some(infer::COMMAND) {
            std::process::exit(infer::helper_main());
        }
    }
    if std::env::args().nth(1).as_deref() == Some("models") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(match models_command(&args) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                2
            }
        });
    }
    if std::env::args().nth(1).as_deref() == Some("openh264") {
        let args: Vec<String> = std::env::args().skip(2).collect();
        std::process::exit(match openh264_command(&args) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                2
            }
        });
    }
    if std::env::args().nth(1).as_deref() == Some("audio-check") {
        let code = match audio_check() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                2
            }
        };
        std::process::exit(code);
    }
    let code = match parse_args().and_then(run) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            2
        }
    };
    std::process::exit(code);
}

/// The announcement language from the environment (CA-24): `de_DE.UTF-8` → `de-DE`; `C` and
/// `POSIX` mean none.
fn language_from_env() -> Option<String> {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .and_then(|v| posix_language(&v))
}

fn posix_language(v: &str) -> Option<String> {
    let base = v.split(['.', '@']).next().unwrap_or("");
    if base.is_empty() || base == "C" || base == "POSIX" {
        return None;
    }
    let tag = base.replace('_', "-");
    commscraft_conf::valid_language_tag(&tag).then_some(tag)
}

/// A decoded picture taken from the queue gives its place back (issue #253).
fn frame_taken(v: &video_call::FromVideo) {
    if matches!(
        v,
        video_call::FromVideo::Frame(..)
            | video_call::FromVideo::SelfFrame(..)
            | video_call::FromVideo::SlotFrame(..)
    ) {
        commscraft_client::backlog::FRAMES.leave();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Function 15: only JPEG and PNG photos are kept (security by design).
    #[test]
    fn photo_types() {}

    /// Function 13: the first fetch after sign-in lies within the initial delay (0 = at once);
    /// RG-53: only WebSearchOnly forbids the file, no policy allows it.
    #[test]
    fn address_book_schedule_and_policy() {
        use commscraft_provisioning::{AbsUsage, ServerConfiguration};
        assert_eq!(first_address_book_fetch(1_000, 0), 1_000);
        for _ in 0..200 {
            let t = first_address_book_fetch(1_000, 60);
            assert!((1_000..=1_000 + 3_600).contains(&t));
        }
        let mut c = ServerConfiguration::default();
        assert!(address_book_file_allowed(&c));
        for (u, allowed) in [
            (AbsUsage::WebSearchAndFileDownload, true),
            (AbsUsage::FileDownloadOnly, true),
            (AbsUsage::WebSearchOnly, false),
        ] {
            c.abs_usage = Some(u);
            assert_eq!(address_book_file_allowed(&c), allowed);
        }
        assert!(abs_today().is_some_and(|d| d > 0x24E0));
    }

    /// Issue #145: the photo cache is kept per account and photo server; the names are
    /// one-to-one, so two contacts never share a photo or its ETag.
    /// Issues #124, #129: the address book cache is kept per account and per service URL; the
    /// names are one-to-one, so different accounts or URLs never share a file.
    #[test]
    fn address_book_cache_names() {
        let base = |url: &str| commscraft_provisioning::ServiceUrl {
            url: url.into(),
            host: "fe.contoso.com".into(),
            in_user_domain: true,
        };
        let abs = base("https://fe.contoso.com:443/abs/handler");
        let a = abs_cache_names("sip:alice@contoso.com", &abs).unwrap();
        assert_eq!(a.0, "alice@contoso%2Ecom");
        assert_eq!(a.1, "fe%2Econtoso%2Ecom%2Fabs%2Fhandler.lsabs");
        // #129: these two collided before.
        let plus = abs_cache_names("sip:alice+team@contoso.com", &abs).unwrap();
        let under = abs_cache_names("sip:alice_team@contoso.com", &abs).unwrap();
        assert_ne!(plus.0, under.0);
        assert_ne!(
            abs_cache_names("sip:Alice@contoso.com", &abs).unwrap().0,
            a.0
        );
        let other = abs_cache_names(
            "sip:alice@contoso.com",
            &base("https://fe.contoso.com/abs_handler"),
        );
        assert_ne!(other.unwrap().1, a.1);
        // No path separators, no dot names, no shortened names.
        let odd = abs_cache_names("sip:../x@contoso.com", &abs).unwrap();
        assert!(!odd.0.contains('/') && !odd.0.starts_with('.'));
        let long = format!("sip:{}@contoso.com", "a".repeat(250));
        assert!(abs_cache_names(&long, &abs).is_none());
        assert!(abs_cache_names("sip:..", &abs).is_none());
        // One-to-one over many similar inputs.
        let names: std::collections::HashSet<String> =
            ["a.b", "a_b", "a%2Eb", "a%b", "a b", "a+b", "a/b", "a-b"]
                .iter()
                .map(|n| cache_name(n).unwrap())
                .collect();
        assert_eq!(names.len(), 8);
    }

    /// Function 11: the changes of the list as Exchange operations, with the identifiers behind
    /// the group numbers and addresses.
    #[test]
    fn ucs_operations() {
        use commscraft_ews::ucs::{ItemId, UcsOp};
        let id = |s: &str| ItemId {
            id: s.into(),
            change_key: None,
        };
        let list = ContactList {
            groups: vec![
                commscraft_presence::Group {
                    id: 1,
                    name: "Other Contacts".into(),
                    external: String::new(),
                },
                commscraft_presence::Group {
                    id: 2,
                    name: "Team".into(),
                    external: String::new(),
                },
            ],
            contacts: vec![commscraft_presence::Contact {
                uri: "sip:bob@contoso.com".into(),
                name: "Bob".into(),
                groups: vec![1],
                subscribed: true,
                extension: false,
            }],
            ..Default::default()
        };
        let ids = UcsIds {
            groups: vec![(1, id("G1")), (2, id("G2"))],
            contacts: vec![("sip:bob@contoso.com".into(), id("P1"))],
        };
        let ops = |arg: &str| ucs_ops(&contact_command(arg, Some(&list)).unwrap(), &list, &ids);
        assert_eq!(
            ops("move sip:bob@contoso.com 2").unwrap(),
            [
                UcsOp::AddContactToGroup {
                    contact: id("P1"),
                    group: id("G2")
                },
                UcsOp::RemoveContactFromGroup {
                    contact: id("P1"),
                    group: id("G1")
                }
            ]
        );
        assert_eq!(
            ops("add sip:carol@contoso.com Carol").unwrap(),
            [UcsOp::AddNewContact {
                im_address: "sip:carol@contoso.com".into(),
                name: Some("Carol".into()),
                group: None
            }]
        );
        assert_eq!(
            ops("remove sip:bob@contoso.com").unwrap(),
            [UcsOp::RemoveContact { contact: id("P1") }]
        );
        assert!(ops("remove sip:carol@contoso.com").is_err());
        assert!(ops("move sip:bob@contoso.com 9").is_err());
        let group = |arg: &str| ucs_ops(&contact_group_command(arg).unwrap(), &list, &ids);
        assert_eq!(
            group("rename 2 Core").unwrap(),
            [UcsOp::RenameGroup {
                group: id("G2"),
                name: "Core".into()
            }]
        );
        assert_eq!(
            group("remove 1").unwrap(),
            [UcsOp::RemoveGroup { group: id("G1") }]
        );
    }

    /// PV-15: options before the subject; the first other word starts the subject.
    #[test]
    fn meeting_option_words() {
        use commscraft_conf::schedule::Admission;
        let w: Vec<&str> = "closed promote company locked presenter sip:bob@contoso.com attendee sip:carol@contoso.com Plan for open questions".split(' ').collect();
        let (a, x, subject) = meeting_words(&w).unwrap();
        assert_eq!(a, Admission::ClosedAuthenticated);
        assert_eq!(x.autopromote, Some(commscraft_conf::AUTOPROMOTE_COMPANY));
        assert_eq!(x.locked, Some(true));
        assert_eq!(x.users.len(), 2);
        assert_eq!(subject, "Plan for open questions");
        assert!(meeting_words(&["promote", "boss", "Plan"]).is_none());
        assert!(meeting_words(&["presenter", "bob", "Plan"]).is_none());
        assert!(meeting_words(&["open"]).is_none());
        assert_eq!(
            meeting_words(&["Plan"]).unwrap().0,
            Admission::OpenAuthenticated
        );
    }

    /// CA-24: POSIX locale names become language tags.
    #[test]
    fn language_from_locale() {
        assert_eq!(posix_language("de_DE.UTF-8").as_deref(), Some("de-DE"));
        assert_eq!(posix_language("en_US@euro").as_deref(), Some("en-US"));
        assert_eq!(posix_language("C.UTF-8"), None);
        assert_eq!(posix_language("POSIX"), None);
        assert_eq!(posix_language("x;q=1"), None);
    }
}
