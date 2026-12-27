//! Calls in the interactive mode: one media thread per call (gathering, ICE, SRTP, codec) with
//! two device threads (ALSA capture and playback). The SIP side stays in the
//! engine; this module only moves media and reports to the main loop.
//!
//! Security by design: devices are opened only for an answered call and closed when it ends;
//! every queue between threads is bounded (frames are dropped, never buffered without limit);
//! the relay password is handed to the media thread once and zeroised there. A missing or
//! failing microphone or speaker does not end the call: the call goes on with silence or without
//! sound, and the user is told (a call is never hung up because of a local device).

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::Arc;
use std::time::Duration;

use commscraft_audio_alsa as alsa;
use commscraft_call_media::{self as cm, CallMedia};
use commscraft_sdp as sdp;

/// Commands to a media thread.
pub enum ToMedia {
    /// The answer: start the media (`early`: from a provisional response, SD-50). A second
    /// `Start` (an answer from another fork) starts it again with the new answer.
    Start {
        /// The negotiated stream.
        media: Box<sdp::Negotiated>,
        /// Whether we are the controlling ICE agent.
        controlling: bool,
        /// See above.
        early: bool,
    },
    /// The 200 of the early media's fork: speech may start, its differences take effect.
    Confirm(Box<sdp::Negotiated>),
    /// 199: the early media's fork ended.
    EndEarly,
    /// A re-INVITE's answer: the media go on with it.
    Update(Box<sdp::Negotiated>),
    /// Sends a DTMF digit.
    Dtmf(char),
    /// Mutes (`true`) or unmutes the microphone.
    Mute(bool),
    /// The listener's volume (percent, 0–200) for one participant forwarded by a CommSCraft
    /// Core forwarding unit, by the SSRC the roster names (`src-id`).
    SourceVolume {
        /// The participant's SSRC.
        ssrc: u32,
        /// See above.
        percent: u16,
    },
    /// Hold or resume; with music, it goes to the peer instead of the microphone while we
    /// hold (SD-07).
    Hold {
        /// Hold (`true`) or resume.
        hold: bool,
        /// The music on hold, if any.
        music: Option<crate::cues::Sound>,
    },
    /// Record what is heard, with the microphone mixed in, into a WAV file (`recording`) –
    /// a meeting's audio; `false` stops it.
    Record(bool),
    /// Other devices during the call (MCE-05): the speaker's and the microphone's ALSA names
    /// (the adapter's checked [`alsa::Config`] fields); both device threads open again, the
    /// media goes on.
    Devices {
        /// The speaker device.
        speaker: String,
        /// The microphone device.
        microphone: String,
    },
    /// End to end (SR-104): the SFrame keys of a new epoch of the meeting's MLS group.
    E2eeKey(Box<commscraft_e2ee::media::EpochKey>),
    /// Ends the media.
    Stop,
}

/// How a call's media thread starts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CallOptions {
    /// A CommSCraft Core's end-to-end meeting (SR-104): `a=sframe`, every frame SFrame with
    /// the keys sent as [`ToMedia::E2eeKey`]; nothing is sent before them and no plaintext.
    pub e2ee: bool,
}

/// Reports of a media thread (with its local media id).
pub enum FromMedia {
    /// Gathering done: the SDP parameters for the INVITE or the 200 OK.
    Ready(u32, Box<sdp::Local>),
    /// ICE selected the path; the caller sends this as final offer (IC-07).
    Selected(u32, Box<sdp::Local>),
    /// A DTMF digit received.
    Dtmf(u32, char),
    /// The media failed (the reason).
    Failed(u32, String),
    /// Something the user should know that does not end the call (a missing audio device).
    Notice(u32, String),
    /// A recording was saved (or stopped at its size limit) in this file.
    Recorded(u32, std::path::PathBuf),
    /// The media ended: its quality figures for the report (function 45).
    Quality(u32, Box<cm::QualitySnapshot>),
    /// A caption of what the other side said (MCE-04, local), or once why there are none.
    Caption(u32, Result<String, String>),
    /// What we said, transcribed on the device (only for a transcript everyone agreed to).
    OwnCaption(u32, String),
    /// The figures so far, every few seconds while the call runs (the call window's view; MCE-03),
    /// and whether we hold the call (the other side then sends nothing).
    Live(u32, Box<cm::QualitySnapshot>, bool),
    /// The peer sent an RTCP BYE.
    PeerBye(u32),
}

/// The handle of a call's media thread.
pub struct MediaHandle {
    /// Where its commands go.
    pub tx: Sender<ToMedia>,
}

const CNAME: &str = "commscraft@linux";
/// How often the running call's figures go to the interface (design: RTCP reports come about
/// every 5 s, [MS-RTP] §3.2.1).
const LIVE_EVERY_MS: u64 = 2000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Whether the client is outside the company network (Autodiscover's access location
/// `External`): set at sign-in, read when a call picks its media relay and when a web service
/// (address book, search, Exchange) is chosen between its internal and external URL.
pub static OUTSIDE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// `internal` and `external` in the order of the client's location ([`OUTSIDE`]): outside the
/// company network the internal one cannot be reached, and every request would wait for it.
pub(crate) fn own_side_first<T>(internal: T, external: T) -> [T; 2] {
    side_first(
        internal,
        external,
        OUTSIDE.load(std::sync::atomic::Ordering::Relaxed),
    )
}

fn side_first<T>(internal: T, external: T, outside: bool) -> [T; 2] {
    if outside {
        [external, internal]
    } else {
        [internal, external]
    }
}

/// The first relay of the MS-AVEDGEA answer that resolves, those of the client's own side first:
/// internet relays outside the company network, intranet relays inside it. MRAS hands out both
/// when asked without a location (AV-05); which one a client uses is not specified – inference:
/// the relay of its own network (inside, the internet relay's name may resolve to an internal
/// host that runs no relay, observed in the lab).
pub fn relay_from(creds: &commscraft_avedgea::Credentials) -> Option<cm::Relay> {
    // Diagnosis (lab tests): no relay at all, as a peer that offers none.
    if std::env::var_os("COMMSCRAFT_NO_RELAY").is_some() {
        return None;
    }
    relay_for(creds, OUTSIDE.load(std::sync::atomic::Ordering::Relaxed))
}

/// A relay's address among those its name resolves to, and whether this host has a route to it
/// (`routed`): of the routed ones IPv4 first (a meeting's media take IPv4 only), else IPv6 – so a
/// client on an IPv6-only network reaches a relay named with both; without a route, IPv4 first.
fn relay_address(
    addrs: impl IntoIterator<Item = SocketAddr>,
    routed: impl Fn(SocketAddr) -> bool,
) -> Option<(std::net::IpAddr, bool)> {
    addrs
        .into_iter()
        .map(|a| (a.ip(), routed(a)))
        .min_by_key(|(ip, routed)| (!routed, ip.is_ipv6()))
}

fn relay_for(creds: &commscraft_avedgea::Credentials, outside: bool) -> Option<cm::Relay> {
    let own = if outside {
        commscraft_avedgea::Location::Internet
    } else {
        commscraft_avedgea::Location::Intranet
    };
    let mut relays: Vec<&commscraft_avedgea::Relay> = creds.relays.iter().collect();
    relays.sort_by_key(|r| r.location != Some(own));
    // One lookup per relay: its UDP and TCP ports then take the same address (and family).
    let routed = |a: SocketAddr| commscraft_net::route_source(a).is_some();
    let address = |r: &commscraft_avedgea::Relay| match &r.host {
        commscraft_avedgea::RelayHost::Address(a) => {
            Some((*a, routed(SocketAddr::new(*a, r.udp_port.unwrap_or(1)))))
        }
        commscraft_avedgea::RelayHost::Name(n) => {
            relay_address((n.as_str(), 0).to_socket_addrs().ok()?, routed)
        }
    };
    // The media go over UDP; a relay without a UDP port is skipped, one without a TCP port gets
    // no TCP allocation (both ports are optional, AV-04). The first relay this host has a route
    // to, in the order above; else the first that resolves.
    let found: Vec<(&commscraft_avedgea::Relay, SocketAddr, bool)> = relays
        .iter()
        .filter_map(|r| {
            let (ip, routed) = address(r)?;
            Some((*r, SocketAddr::new(ip, r.udp_port?), routed))
        })
        .collect();
    let (relay, server, _) = *found
        .iter()
        .find(|(_, _, routed)| *routed)
        .or_else(|| found.first())?;
    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
        let all: Vec<String> = relays
            .iter()
            .map(|r| {
                format!(
                    "{:?} {:?} udp {:?} tcp {:?}",
                    r.location, r.host, r.udp_port, r.tcp_port
                )
            })
            .collect();
        eprintln!("media relays: {} – using {server}", all.join("; "));
    }
    // TU-30: MRAS hands both out Base64-encoded (AV-04); the TURN server takes the decoded bytes
    // (observed in the lab against an A/V Edge: the encoded user name gets 436 Unknown User).
    let username = commscraft_sipae::base64::decode(&creds.username).ok()?;
    let password = zeroize::Zeroizing::new(commscraft_sipae::base64::decode(&creds.password).ok()?);
    Some(cm::Relay {
        server,
        tcp_server: relay.tcp_port.map(|p| SocketAddr::new(server.ip(), p)),
        username,
        password,
        ipv4_only: false,
        rfc8656: TURN_RFC8656.load(Ordering::Relaxed),
        tls: if TURN_RFC8656.load(Ordering::Relaxed) && relay.tcp_port.is_some() {
            relay_tls(&relay.host)
        } else {
            None
        },
    })
}

/// Starts the media thread of one call: gathers candidates, reports `Ready`, then runs the
/// call until `Stop`.
/// The TCP-only mode of [MS-ICE2] §3.1.4.8.1.3.1 for audio streams (on request, where UDP does
/// not get through): set once by the application.
pub static TCP_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// DTLS-SRTP for audio calls (SR-85): set at sign-in when the CommSCraft Core announces it in
/// `/.well-known/commscraft`; never at a Skype for Business Server.
pub static DTLS_SRTP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// AEAD_AES_256_GCM over SDES (SR-96): set at sign-in when the CommSCraft Core announces
/// `media.srtp_gcm`; never at a Skype for Business Server. The SDES key travels over TLS with a
/// hybrid post-quantum key exchange (SecP384r1MLKEM1024 first).
pub static SRTP_GCM: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Media keys for a stream (SR-85, SR-96, SR-97): every announced way is offered side by
/// side – the DTLS fingerprint (DTLS 1.3 with a hybrid post-quantum key exchange,
/// SecP384r1MLKEM1024 first, SRTP AEAD_AES_256_GCM first; keys only between the two
/// endpoints), the AES-256-GCM SDES key and the AES_CM SDES key. A peer with DTLS answers with
/// DTLS (the SDP layer prefers it), else with the strongest SDES suite it shares.
pub fn choose_keying(media: &mut commscraft_call_media::CallMedia, what: &str) {
    if SRTP_GCM.load(Ordering::Relaxed) {
        media.enable_gcm();
    }
    if DTLS_SRTP.load(Ordering::Relaxed) {
        // Without a certificate the call keeps SDES (the offer simply has no fingerprint).
        if let Err(e) = media.enable_dtls() {
            if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                eprintln!("DTLS-SRTP unavailable for {what}: {e}");
            }
        }
    }
}

/// TURN after RFC 8656 for UDP relays (SR-86): set at sign-in when the CommSCraft Core announces
/// it in `/.well-known/commscraft`; never at a Skype for Business Server (MS-TURN there).
pub static TURN_RFC8656: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// ICE after RFC 8445 (`a=ice-options:ice2`): set at sign-in at a CommSCraft Core; used for a
/// stream when the peer's description announces it too. Never at a Skype for Business Server
/// (MS-ICE2 there).
pub static ICE_RFC8445: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A selective forwarding unit for conference audio: set at sign-in when the CommSCraft Core
/// announces `media.sfu`; the offer then carries its terms (Cryptex, audio level), and only an
/// answer with them takes several sources. Never at a Skype for Business Server.
pub static SFU: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The client's verified TLS configuration for RFC 8656 relays over TLS (SR-86): set at sign-in.
static RELAY_TLS: std::sync::Mutex<Option<std::sync::Arc<rustls::ClientConfig>>> =
    std::sync::Mutex::new(None);

/// Keeps the sign-in's TLS configuration (system trust store and the user's CA file, TLS
/// 1.3/1.2) for TLS to RFC 8656 relays.
pub fn set_relay_tls(tls: &commscraft_net::TlsClient) {
    if let Ok(mut t) = RELAY_TLS.lock() {
        *t = Some(tls.config());
    }
}

/// TLS to an RFC 8656 relay's TCP port: the name its certificate must carry is the relay's
/// host name from MRAS, or its address where MRAS names none (SR-86).
fn relay_tls(host: &commscraft_avedgea::RelayHost) -> Option<cm::RelayTls> {
    let config = RELAY_TLS.lock().ok()?.clone()?;
    let name = match host {
        commscraft_avedgea::RelayHost::Name(n) => {
            rustls::pki_types::ServerName::try_from(n.clone()).ok()?
        }
        commscraft_avedgea::RelayHost::Address(a) => {
            rustls::pki_types::ServerName::IpAddress((*a).into())
        }
    };
    Some(cm::RelayTls { config, name })
}

/// Starts the media thread of call `id`; its reports go to `events`.
pub fn spawn(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    device: alsa::Config,
    events: Sender<FromMedia>,
) -> MediaHandle {
    spawn_with(
        id,
        local_ip,
        relay,
        bwm,
        device,
        events,
        CallOptions::default(),
    )
}

/// As [`spawn`], with options.
pub fn spawn_with(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    device: alsa::Config,
    events: Sender<FromMedia>,
    options: CallOptions,
) -> MediaHandle {
    let (tx, rx) = mpsc::channel::<ToMedia>();
    std::thread::spawn(move || run(id, local_ip, relay, bwm, device, rx, events, options));
    MediaHandle { tx }
}

// The thread's whole input, as `spawn_with` gets it.
#[allow(clippy::too_many_arguments)]
fn run(
    id: u32,
    local_ip: IpAddr,
    relay: Option<cm::Relay>,
    bwm: Option<cm::BwmConfig>,
    mut device: alsa::Config,
    rx: Receiver<ToMedia>,
    events: Sender<FromMedia>,
    options: CallOptions,
) {
    let t0 = now_ms();
    // Opus before the first description is written (offers list it when it can be coded).
    crate::opus::enable();
    let prepared = if TCP_ONLY.load(Ordering::Relaxed) {
        CallMedia::prepare_tcp_only(local_ip, relay.as_ref(), t0)
    } else {
        CallMedia::prepare(local_ip, relay.as_ref(), t0)
    };
    let (mut media, first) = match prepared {
        Ok(x) => x,
        Err(e) => {
            let _ = events.send(FromMedia::Failed(id, format!("media sockets: {e}")));
            return;
        }
    };
    drop(relay);
    if let Some(cfg) = bwm {
        media.enable_bandwidth_management(cfg);
    }
    choose_keying(&mut media, "audio");
    if ICE_RFC8445.load(Ordering::Relaxed) {
        media.enable_ice2();
    }
    if SFU.load(Ordering::Relaxed) {
        media.allow_sources();
    }
    if options.e2ee {
        media.enable_e2ee();
    }
    media.send_initial(first);
    while !media.gathered(now_ms()) {
        media.poll(now_ms());
        std::thread::sleep(Duration::from_millis(5));
    }
    // [MS-ICE2BWM] §3.1.4.2: every path refused – no answer is sent, the call fails.
    if media.bandwidth_blocked() {
        let _ = events.send(FromMedia::Failed(
            id,
            "the bandwidth policy allows no media path".into(),
        ));
        media.stop(now_ms());
        return;
    }
    let _ = events.send(FromMedia::Ready(id, Box::new(media.local_description())));

    // Wait for the answer (or the end of the call).
    let (negotiated, controlling, early) = loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(ToMedia::Start {
                media: n,
                controlling,
                early,
            }) => break (n, controlling, early),
            Ok(ToMedia::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                media.stop(now_ms());
                return;
            }
            Ok(ToMedia::E2eeKey(k)) => media.add_e2ee_key(&k),
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {
                media.poll(now_ms());
            }
        }
    };
    let started = if early {
        media.start_early(&negotiated, controlling, CNAME, now_ms())
    } else {
        media.start(&negotiated, controlling, CNAME, now_ms())
    };
    if let Err(e) = started {
        let _ = events.send(FromMedia::Failed(id, e));
        return;
    }
    device.rate = media.sample_rate();
    let rate = device.rate;
    let mut hold_media = crate::cues::HoldMedia::default();
    // Echo cancellation, noise suppression, gain control of the microphone (MCE-01; local).
    let mut voice = crate::voice::Voice::new(rate);
    // Live captions of the other side (MCE-04; local), when switched on.
    let (caption_tx, caption_rx) = mpsc::channel();
    let mut captions = crate::captions::Feed::new(caption_tx);
    // The own microphone, for a transcript (never while muted).
    let (own_tx, own_rx) = mpsc::channel();
    let mut own_captions = crate::captions::Feed::own(own_tx);
    let mut muted = false;
    // The final offer (IC-07) is a re-INVITE: only once the call is answered.
    let mut answered = !early;
    let mut selected_early = false;
    // Checks before the 200 may fail while the other side waits for the 200 before it checks
    // (SD-50/SD-51); then ICE starts again with the answer instead of ending the call.
    let mut early_failed = false;
    let mut recorder: Option<crate::recording::Recorder> = None;
    let (mut stop, mut cap_rx, mut play_tx) = start_devices(&device, &events, id);

    let mut playout_clock = FrameClock::new(now_ms(), 20);
    let mut final_sent = false;
    let mut live_at = now_ms() + LIVE_EVERY_MS;
    let mut held = false;
    let mut dtmf: std::collections::VecDeque<char> = std::collections::VecDeque::new();
    loop {
        let now = now_ms();
        let mut restarted = None;
        match rx.try_recv() {
            Ok(ToMedia::Stop) | Err(mpsc::TryRecvError::Disconnected) => break,
            Ok(ToMedia::Update(n)) => media.update(&n),
            Ok(ToMedia::Start {
                media: n,
                early,
                controlling: c,
            }) => {
                restarted = Some(if early {
                    media.start_early(&n, c, CNAME, now)
                } else {
                    media.start(&n, c, CNAME, now)
                });
                early_failed = false;
                answered = !early;
                final_sent = false;
                selected_early = false;
            }
            Ok(ToMedia::Confirm(n)) => {
                restarted = Some(if early_failed {
                    early_failed = false;
                    media.start(&n, controlling, CNAME, now)
                } else {
                    media.confirm(&n, controlling, CNAME, now)
                });
                answered = true;
                if selected_early && controlling && !final_sent {
                    final_sent = true;
                    if let Some(d) = media.final_description() {
                        let _ = events.send(FromMedia::Selected(id, Box::new(d)));
                    }
                }
            }
            Ok(ToMedia::EndEarly) => {
                media.end_early();
                selected_early = false;
            }
            Ok(ToMedia::Dtmf(d)) => {
                if dtmf.len() < 32 {
                    dtmf.push_back(d);
                }
            }
            Ok(ToMedia::Mute(m)) => {
                muted = m;
                hold_media.set_user_muted(m);
                media.set_muted(hold_media.muted());
            }
            Ok(ToMedia::Record(true)) if recorder.is_none() => {
                let made = crate::recording::folder()
                    .ok_or_else(|| std::io::Error::other("no home folder"))
                    .and_then(|d| crate::recording::Recorder::create(&d, rate, now / 1000));
                match made {
                    Ok(r) => recorder = Some(r),
                    Err(e) => {
                        let _ = events.send(FromMedia::Notice(id, format!("not recorded: {e}")));
                    }
                }
            }
            Ok(ToMedia::Record(false)) => {
                if let Some(Ok(p)) = recorder.take().map(crate::recording::Recorder::finish) {
                    let _ = events.send(FromMedia::Recorded(id, p));
                }
            }
            Ok(ToMedia::Record(true)) => {}
            Ok(ToMedia::E2eeKey(k)) => media.add_e2ee_key(&k),
            Ok(ToMedia::SourceVolume { ssrc, percent }) => {
                if !media.set_source_volume(ssrc, percent) {
                    let _ = events.send(FromMedia::Notice(
                        id,
                        "volume not set: too many participants with a volume of their own".into(),
                    ));
                }
            }
            Ok(ToMedia::Devices {
                speaker,
                microphone,
            }) => {
                let next = alsa::Config {
                    device: speaker,
                    capture_device: microphone,
                    ..device.clone()
                };
                if next.validate().is_ok()
                    && (next.device != device.device
                        || next.capture_device != device.capture_device)
                {
                    // The old device threads end and close their devices; new ones open.
                    stop.store(true, Ordering::Relaxed);
                    device = next;
                    (stop, cap_rx, play_tx) = start_devices(&device, &events, id);
                }
            }
            Ok(ToMedia::Hold { hold, music }) => {
                held = hold;
                hold_media.set_hold(hold, music.as_ref(), rate);
                media.set_hold(hold);
                media.set_hold_music(hold_media.has_music());
                media.set_muted(hold_media.muted());
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
        match restarted {
            Some(Err(e)) => {
                let _ = events.send(FromMedia::Failed(id, e));
                break;
            }
            // The devices run at the first answer's rate; another codec cannot be played.
            Some(Ok(())) if media.sample_rate() != rate => {
                let _ = events.send(FromMedia::Failed(
                    id,
                    "codec changed after early media".into(),
                ));
                break;
            }
            _ => {}
        }
        while let Ok(c) = caption_rx.try_recv() {
            let _ = events.send(FromMedia::Caption(id, c));
        }
        while let Ok(c) = own_rx.try_recv() {
            if let Ok(text) = c {
                let _ = events.send(FromMedia::OwnCaption(id, text));
            }
        }
        // The live figures for the call window (MCE-03), every few seconds.
        if now >= live_at {
            live_at = now + LIVE_EVERY_MS;
            if let Some(q) = media.quality() {
                let _ = events.send(FromMedia::Live(id, Box::new(q), held));
            }
        }
        // One digit at a time; the next one when the previous has been sent (RFC 4733).
        if let Some(&d) = dtmf.front() {
            if media.send_dtmf(d) {
                dtmf.pop_front();
            }
        }
        while let Ok(mut frame) = cap_rx.try_recv() {
            voice.capture(&mut frame);
            // The avatar's mouth follows the own voice (#249), never while muted or on hold.
            commscraft_video_effects::avatar::set_voice_level(&frame, muted || held);
            if !muted && !held {
                own_captions.feed(&frame, rate);
            }
            // The microphone paces the frames; while we hold with music, only the music is sent.
            let sent = hold_media.frame(&frame);
            if let Some(r) = recorder.as_mut() {
                r.microphone(&sent);
            }
            media.send_frame(&sent, now);
        }
        while playout_clock.due(now) {
            let frame = media.playout();
            // What the speaker plays is the echo reference – and what the captions write out.
            voice.render(&frame);
            captions.feed(&frame, rate);
            if let Some(r) = recorder.as_mut() {
                if !r.played(&frame) {
                    if let Some(Ok(p)) = recorder.take().map(crate::recording::Recorder::finish) {
                        let _ = events.send(FromMedia::Recorded(id, p));
                    }
                }
            }
            // Bounded: if the speaker falls behind, the frame is dropped.
            let _ = play_tx.try_send(frame);
        }
        for e in media.poll(now) {
            let report = match e {
                cm::Event::Selected if !answered => {
                    selected_early = true;
                    None
                }
                cm::Event::Selected if controlling && !final_sent => {
                    final_sent = true;
                    media
                        .final_description()
                        .map(|d| FromMedia::Selected(id, Box::new(d)))
                }
                cm::Event::Selected => None,
                cm::Event::Dtmf(d) => Some(FromMedia::Dtmf(id, d)),
                cm::Event::Failed(_) if !answered => {
                    early_failed = true;
                    None
                }
                cm::Event::Failed(why) => Some(FromMedia::Failed(id, why)),
                cm::Event::PeerBye => Some(FromMedia::PeerBye(id)),
                // The audio stream carries no video.
                cm::Event::Video(_) | cm::Event::Data(_) => None,
            };
            if let Some(r) = report {
                let _ = events.send(r);
            }
        }
        std::thread::sleep(Duration::from_millis(4));
    }
    stop.store(true, Ordering::Relaxed);
    if let Some(Ok(p)) = recorder.take().map(crate::recording::Recorder::finish) {
        let _ = events.send(FromMedia::Recorded(id, p));
    }
    if let Some(q) = media.quality() {
        let _ = events.send(FromMedia::Quality(id, Box::new(q)));
    }
    media.stop(now_ms());
}

/// The report's audio line from the media figures (QE-02; `offerer` is set by the engine).
pub fn audio_line(q: &cm::QualitySnapshot) -> commscraft_qoe::AudioLine {
    let s = |x: &commscraft_media::StreamQuality| commscraft_qoe::Stream {
        ssrc: x.ssrc,
        packets: x.packets,
        jitter_avg_ms: x.jitter_avg_ms,
        jitter_max_ms: x.jitter_max_ms,
        loss_avg_ppm: x.loss_avg_ppm,
        loss_max_ppm: x.loss_max_ppm,
        rtt_avg_ms: x.rtt_avg_ms,
        rtt_max_ms: x.rtt_max_ms,
    };
    commscraft_qoe::AudioLine {
        encrypted: q.encrypted,
        offerer: false,
        tcp: q.tcp,
        local: q.local,
        remote: q.remote,
        inbound: q.audio.inbound.as_ref().map(s),
        outbound: Some(s(&q.audio.outbound)),
        codec: q.audio.codec.to_string(),
        sample_rate: q.audio.sample_rate,
    }
}

/// The rhythm of the frames: an absolute schedule, so that the frames keep their rate however
/// late the loop looks at the clock (a schedule relative to "now" would run slow by the loop's
/// lateness and let the peer's packets pile up while the speaker starves). Lateness is caught up
/// frame by frame; after a real stall it starts over instead of bursting.
#[derive(Debug, Clone, Copy)]
struct FrameClock {
    next: u64,
    period: u64,
}

/// Further behind than this (milliseconds), the clock starts over.
const MAX_CATCH_UP_MS: u64 = 200;

impl FrameClock {
    fn new(now: u64, period: u64) -> FrameClock {
        FrameClock {
            next: now,
            period: period.max(1),
        }
    }

    /// True for each frame due at `now`.
    fn due(&mut self, now: u64) -> bool {
        if now < self.next {
            return false;
        }
        if now - self.next > MAX_CATCH_UP_MS {
            self.next = now;
        }
        self.next += self.period;
        true
    }
}

fn spawn_capture(
    device: alsa::Config,
    tx: SyncSender<Vec<i16>>,
    stop: Arc<AtomicBool>,
    events: Sender<FromMedia>,
    id: u32,
) {
    std::thread::spawn(move || {
        // Diagnosis (lab tests without a microphone): `COMMSCRAFT_TEST_MIC=FILE` – raw 16-bit
        // mono samples at the call's rate, sent in a loop instead of the microphone.
        if let Some(samples) = std::env::var_os("COMMSCRAFT_TEST_MIC")
            .and_then(|p| std::fs::read(p).ok())
            .map(|raw| {
                raw.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|b| i16::from_le_bytes(*b))
                    .collect::<Vec<i16>>()
            })
            .filter(|s| !s.is_empty())
        {
            let n = silence_frame(&device).len().max(1);
            let mut clock = FrameClock::new(now_ms(), u64::from(device.frame_ms.max(1)));
            let mut at = 0usize;
            while !stop.load(Ordering::Relaxed) {
                while clock.due(now_ms()) {
                    let frame: Vec<i16> = (0..n)
                        .map(|k| samples.get((at + k) % samples.len()).copied().unwrap_or(0))
                        .collect();
                    at = (at + n) % samples.len();
                    let _ = tx.try_send(frame);
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            return;
        }
        let mut frame = Vec::new();
        match alsa::Capture::open(&device) {
            Ok(mut mic) => {
                while !stop.load(Ordering::Relaxed) {
                    if let Err(e) = mic.read_frame(&mut frame) {
                        let _ = events.send(FromMedia::Notice(
                            id,
                            format!("microphone stopped ({e}); sending silence"),
                        ));
                        break;
                    }
                    let _ = tx.try_send(frame.clone());
                }
            }
            Err(e) => {
                let _ = events.send(FromMedia::Notice(
                    id,
                    format!("no microphone ({e}); sending silence"),
                ));
            }
        }
        // Without a microphone the call goes on: silence in the packet rhythm keeps the media
        // flowing for the peer (the speaker side is unaffected).
        let silence = silence_frame(&device);
        let mut clock = FrameClock::new(now_ms(), u64::from(device.frame_ms.max(1)));
        while !stop.load(Ordering::Relaxed) {
            while clock.due(now_ms()) {
                let _ = tx.try_send(silence.clone());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });
}

/// The two device threads (microphone, speaker) for a call, with their stop flag and queues.
fn start_devices(
    device: &alsa::Config,
    events: &Sender<FromMedia>,
    id: u32,
) -> (Arc<AtomicBool>, Receiver<Vec<i16>>, SyncSender<Vec<i16>>) {
    let stop = Arc::new(AtomicBool::new(false));
    let (cap_tx, cap_rx) = mpsc::sync_channel::<Vec<i16>>(8);
    let (play_tx, play_rx) = mpsc::sync_channel::<Vec<i16>>(8);
    spawn_capture(device.clone(), cap_tx, stop.clone(), events.clone(), id);
    spawn_playback(device.clone(), play_rx, stop.clone(), events.clone(), id);
    (stop, cap_rx, play_tx)
}

/// One frame of silence for the device's rate and packet time (`rate × frame_ms / 1000`
/// samples, bounded by one second of audio).
fn silence_frame(device: &alsa::Config) -> Vec<i16> {
    let samples = u64::from(device.rate)
        .saturating_mul(u64::from(device.frame_ms))
        .checked_div(1000)
        .unwrap_or(0)
        .min(u64::from(device.rate));
    vec![0; usize::try_from(samples).unwrap_or(0)]
}

fn spawn_playback(
    device: alsa::Config,
    rx: Receiver<Vec<i16>>,
    stop: Arc<AtomicBool>,
    events: Sender<FromMedia>,
    id: u32,
) {
    std::thread::spawn(move || {
        let mut speaker = match alsa::Playback::open(&device) {
            Ok(s) => Some(s),
            Err(e) => {
                let _ = events.send(FromMedia::Notice(
                    id,
                    format!("no speaker ({e}); the call goes on without sound"),
                ));
                None
            }
        };
        while !stop.load(Ordering::Relaxed) {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(frame) => {
                    // Without a speaker the frames are dropped; the queue never fills up.
                    if let Some(sp) = &mut speaker {
                        if let Err(e) = sp.write(&frame) {
                            let _ = events.send(FromMedia::Notice(
                                id,
                                format!("speaker stopped ({e}); the call goes on without sound"),
                            ));
                            speaker = None;
                        }
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
}

/// Plaintext media only after the user's explicit yes (`--allow-unencrypted-media`, issue
/// #212); a server cannot switch encryption off on its own.
static ALLOW_PLAINTEXT: AtomicBool = AtomicBool::new(false);

/// The user allows unencrypted RTP when the server provisions `DoNotSupport`.
pub fn allow_unencrypted_media(on: bool) {
    ALLOW_PLAINTEXT.store(on, Ordering::Relaxed);
}

/// The encryption policy from provisioning (SD-14): Require ⇒ required, Support ⇒ optional
/// without plaintext fallback (design), DoNotSupport ⇒ plaintext only if the user allowed it
/// ([`allow_unencrypted_media`]), else required – fail closed (issue #212); unknown ⇒ required.
pub fn policy(av: Option<commscraft_provisioning::AvEncryption>) -> sdp::Encryption {
    policy_with(av, ALLOW_PLAINTEXT.load(Ordering::Relaxed))
}

/// The server asks for unencrypted media but the user did not allow it: calls stay encrypted
/// (and may fail); worth a notice.
pub fn plaintext_refused(av: Option<commscraft_provisioning::AvEncryption>) -> bool {
    av == Some(commscraft_provisioning::AvEncryption::DoNotSupport)
        && !ALLOW_PLAINTEXT.load(Ordering::Relaxed)
}

fn policy_with(
    av: Option<commscraft_provisioning::AvEncryption>,
    allow_plaintext: bool,
) -> sdp::Encryption {
    match av {
        Some(commscraft_provisioning::AvEncryption::DoNotSupport) if allow_plaintext => {
            sdp::Encryption::Off
        }
        Some(commscraft_provisioning::AvEncryption::Support) => sdp::Encryption::Optional {
            allow_plaintext: false,
        },
        _ => sdp::Encryption::Required,
    }
}

/// The bandwidth management settings for a call when the server enables it (`enableBWPolicyCheck`,
/// [MS-SIPREGE]). `offer`: Call-ID and offer of an incoming call (the callee checks). Inference:
/// a peer in our own SIP domain is not federated, any other counts as enterprise federation;
/// locations are not known to the client ("unknown").
pub fn bandwidth_config(
    enabled: bool,
    own_aor: &str,
    peer: Option<&str>,
    offer: Option<(&str, &[u8])>,
) -> Option<cm::BwmConfig> {
    use commscraft_turn_bwm as b;
    if !enabled {
        return None;
    }
    let domain = |u: &str| u.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase());
    let federation = match (peer.and_then(domain), domain(own_aor)) {
        (Some(p), Some(o)) if p != o => b::Federation::Enterprise,
        _ => b::Federation::None,
    };
    Some(cm::BwmConfig {
        call_id: offer.map(|(c, _)| c.to_string()).unwrap_or_default(),
        profile: b::LocationProfile {
            peer: b::Location::Unknown,
            own: b::Location::Unknown,
            federation,
        },
        peer: offer.and_then(|(_, o)| sdp::offer_ice(o)),
        amount: cm::audio_amount(),
    })
}

/// The bandwidth management settings of a call's video stream: those of its audio stream with the
/// video reservation and, for the callee, the candidates of the offer's video line (each media
/// stream is managed on its own, [MS-ICE2BWM] §1.3).
pub fn video_bandwidth_config(
    audio: Option<&cm::BwmConfig>,
    offer: Option<&[u8]>,
) -> Option<cm::BwmConfig> {
    audio.map(|a| cm::BwmConfig {
        call_id: a.call_id.clone(),
        profile: a.profile,
        peer: offer.and_then(sdp::video::offer_video_ice),
        amount: cm::video_amount(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TU-30: the MRAS credentials (Base64 in the XML, AV-04) reach TURN decoded; a value that
    /// is not Base64 gives no relay.
    #[test]
    fn relay_credentials_are_decoded() {
        use commscraft_avedgea as av;
        let creds = |user: &str| av::Credentials {
            username: user.into(),
            password: zeroize::Zeroizing::new("NkWjWOauEzbKRaQrCNVyf6NXwHU=".into()),
            duration_minutes: 480,
            relays: vec![av::Relay {
                location: Some(av::Location::Internet),
                host: av::RelayHost::Address("192.0.2.40".parse().unwrap()),
                udp_port: Some(3478),
                tcp_port: Some(443),
            }],
        };
        let r = super::relay_from(&creds("AQAgAIao")).unwrap();
        assert_eq!(r.username, vec![0x01, 0x00, 0x20, 0x00, 0x86, 0xa8]);
        assert_eq!(r.password.len(), 20);
        assert_eq!(r.server, "192.0.2.40:3478".parse().unwrap());
        assert!(super::relay_from(&creds("not base64!")).is_none());
    }

    /// Of the relay's addresses with a route, IPv4 first, else IPv6: on an IPv6-only network a
    /// relay named with both is reached over IPv6; without any route, IPv4 first.
    #[test]
    fn relays_resolve_to_a_routed_address_ipv4_first() {
        use super::relay_address as pick;
        let a = |t: &str| t.parse::<SocketAddr>().unwrap();
        let ip = |t: &str| t.parse::<std::net::IpAddr>().unwrap();
        let both = [a("[2001:db8::40]:0"), a("192.0.2.40:0")];
        assert_eq!(pick(both, |_| true), Some((ip("192.0.2.40"), true)));
        assert_eq!(
            pick(both, |s| s.is_ipv6()),
            Some((ip("2001:db8::40"), true))
        );
        assert_eq!(pick(both, |_| false), Some((ip("192.0.2.40"), false)));
        let v6 = [a("[2001:db8::40]:0"), a("[2001:db8::41]:0")];
        assert_eq!(pick(v6, |_| true), Some((ip("2001:db8::40"), true)));
        assert_eq!(pick([], |_| true), None);
    }

    /// Outside the company network the external service comes first.
    #[test]
    fn the_own_side_comes_first() {
        assert_eq!(super::side_first("in", "out", false), ["in", "out"]);
        assert_eq!(super::side_first("in", "out", true), ["out", "in"]);
    }

    /// The relay of the client's own side comes first: intranet inside, internet outside.
    #[test]
    fn relay_follows_the_access_location() {
        use commscraft_avedgea as av;
        let relay = |location, ip: &str| av::Relay {
            location: Some(location),
            host: av::RelayHost::Address(ip.parse().unwrap()),
            udp_port: Some(3478),
            tcp_port: Some(443),
        };
        let creds = av::Credentials {
            username: "AQAgAIao".into(),
            password: zeroize::Zeroizing::new("NkWjWOauEzbKRaQrCNVyf6NXwHU=".into()),
            duration_minutes: 480,
            relays: vec![
                relay(av::Location::Internet, "192.0.2.40"),
                relay(av::Location::Intranet, "10.0.0.40"),
            ],
        };
        let inside = super::relay_for(&creds, false).unwrap();
        assert_eq!(inside.server, "10.0.0.40:3478".parse().unwrap());
        let outside = super::relay_for(&creds, true).unwrap();
        assert_eq!(outside.server, "192.0.2.40:3478".parse().unwrap());
        assert_eq!(outside.tcp_server, Some("192.0.2.40:443".parse().unwrap()));
        // AV-04: both ports are optional. Without a TCP port no TCP relay; without a UDP port
        // the relay is not used (the media go over UDP).
        let mut no_tcp = creds.relays.clone();
        no_tcp.iter_mut().for_each(|r| r.tcp_port = None);
        let c = av::Credentials {
            relays: no_tcp,
            password: creds.password.clone(),
            username: creds.username.clone(),
            duration_minutes: 480,
        };
        assert_eq!(super::relay_for(&c, true).unwrap().tcp_server, None);
        let mut no_udp = creds.relays.clone();
        no_udp[1].udp_port = None;
        let c = av::Credentials {
            relays: no_udp,
            password: creds.password.clone(),
            username: creds.username.clone(),
            duration_minutes: 480,
        };
        assert_eq!(
            super::relay_for(&c, false).unwrap().server,
            "192.0.2.40:3478".parse().unwrap()
        );
    }

    /// A loop that looks at the clock every 4 ms still gets exactly 50 frames per second – a
    /// schedule relative to "now" would give 20–24 ms per frame, and the peer's packets would
    /// pile up while the speaker starves.
    #[test]
    fn frames_keep_their_rate() {
        let mut c = FrameClock::new(1000, 20);
        let mut frames = 0;
        for now in (1000..11_000).step_by(4) {
            while c.due(now) {
                frames += 1;
            }
        }
        assert_eq!(frames, 500);
        // Lateness is caught up …
        let mut c = FrameClock::new(0, 20);
        assert!(c.due(0));
        let mut caught = 0;
        while c.due(100) {
            caught += 1;
        }
        assert_eq!(caught, 5);
        assert!(!c.due(100));
        // … but after a stall it starts over instead of bursting.
        let mut burst = 0;
        while c.due(10_000) {
            burst += 1;
        }
        assert_eq!(burst, 1);
        assert!(!c.due(10_019));
        assert!(c.due(10_020));
        // A clock that goes back gives nothing, it does not panic.
        assert!(!c.due(5));
    }

    #[test]
    fn bandwidth_config_rules() {
        assert!(
            bandwidth_config(false, "sip:a@contoso.com", None, None).is_none(),
            "off unless provisioned"
        );
        let c =
            bandwidth_config(true, "sip:a@contoso.com", Some("sip:b@contoso.com"), None).unwrap();
        assert_eq!(c.profile.federation, commscraft_turn_bwm::Federation::None);
        assert!(c.peer.is_none() && c.call_id.is_empty(), "caller: no check");
        let c = bandwidth_config(
            true,
            "sip:a@contoso.com",
            Some("sip:b@fabrikam.com"),
            Some(("id1", b"x")),
        )
        .unwrap();
        assert_eq!(
            c.profile.federation,
            commscraft_turn_bwm::Federation::Enterprise
        );
        assert_eq!(c.call_id, "id1");
    }

    /// Issue #212: a provisioned DoNotSupport no longer switches encryption off by itself.
    #[test]
    fn plaintext_media_needs_the_users_yes() {
        use commscraft_provisioning::AvEncryption as A;
        assert_eq!(
            policy_with(Some(A::DoNotSupport), false),
            sdp::Encryption::Required
        );
        assert_eq!(
            policy_with(Some(A::DoNotSupport), true),
            sdp::Encryption::Off
        );
        assert_eq!(
            policy_with(Some(A::Require), true),
            sdp::Encryption::Required
        );
        assert_eq!(policy_with(None, true), sdp::Encryption::Required);
        assert_eq!(
            policy_with(Some(A::Support), false),
            sdp::Encryption::Optional {
                allow_plaintext: false
            }
        );
    }

    #[test]
    fn silence_frame_size() {
        let cfg = |rate, frame_ms| alsa::Config {
            device: "default".into(),
            rate,
            frame_ms,
            ..alsa::Config::default()
        };
        // G.722 and G.711 at 20 ms ([MS-RTP] §2.2.1).
        assert_eq!(silence_frame(&cfg(16000, 20)).len(), 320);
        assert_eq!(silence_frame(&cfg(8000, 20)).len(), 160);
        assert!(silence_frame(&cfg(8000, 20)).iter().all(|&x| x == 0));
        // Hostile or broken settings stay bounded: never more than one second of audio.
        assert_eq!(silence_frame(&cfg(8000, u32::MAX)).len(), 8000);
        assert_eq!(silence_frame(&cfg(0, 20)).len(), 0);
    }
}
