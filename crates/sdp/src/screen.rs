//! Viewing a shared screen (function 43): the sharer's offer for desktop or application sharing
//! carries an `m=applicationsharing` line (RDP over RTP, SD-80/SD-81) and – video-based screen
//! sharing, from the 2015 servers – an `m=video` line labelled `applicationsharing-video`
//! (CS-03, [MS-CONFAS] 20250520 §3.2.5.1.2, pp. 15–16): H.264 UC as in video calls, `sendonly`
//! from the sharer.
//!
//! The viewer takes the video line (`recvonly`, label `applicationsharing-video`, bandwidth
//! declared with `a=x-mediabw:applicationsharing-video`, SD-61) and – until this client has an
//! RDP viewer – rejects the RDP line with port 0 ([RFC3264] §6); every other line is rejected as
//! well, in the offer's order.

use super::video::{answer_labelled_video_line, NegotiatedVideo, VideoLocal};
use super::*;

/// The label of the video stream of video-based screen sharing (CS-03).
pub const SCREEN_VIDEO_LABEL: &str = "applicationsharing-video";
/// Our receive bandwidth for the shared screen in kbit/s, declared at session level (SD-61;
/// design: the Windows sharer declared 12000 in its offer, observed in the lab).
pub const SCREEN_MEDIABW_KBPS: u32 = 12_000;

fn screen_line(s: &Session) -> Option<&Media> {
    s.media
        .iter()
        .find(|m| m.kind == "video" && m.port != 0 && m.attr("label") == Some(SCREEN_VIDEO_LABEL))
}

/// Whether an SDP offers video-based screen sharing (a video line with the screen label).
pub fn offered(offer: &[u8]) -> bool {
    parse(offer).ok().is_some_and(|s| screen_line(&s).is_some())
}

/// Whether an SDP offers RDP-based sharing (`m=applicationsharing`, SD-80).
pub fn offered_rdp(offer: &[u8]) -> bool {
    parse(offer).ok().is_some_and(|s| {
        s.media
            .iter()
            .any(|m| m.kind == "applicationsharing" && m.port != 0)
    })
}

/// The ICE candidates of the offer's screen video line.
pub fn offer_ice(offer: &[u8]) -> Option<Ice> {
    let s = parse(offer).ok()?;
    ice_of(&s, screen_line(&s)?)
}

/// Our answer as viewer: the screen video line taken (receive only), everything else rejected.
/// Fails when the offer has no screen video line we can take (H.264 UC, key, SSRC range).
pub fn answer(
    offer: &[u8],
    video: &VideoLocal,
    fresh_key: Key,
    policy: Encryption,
) -> Result<(String, NegotiatedVideo), Error> {
    let s = parse(offer)?;
    let index = s
        .media
        .iter()
        .position(|m| {
            m.kind == "video" && m.port != 0 && m.attr("label") == Some(SCREEN_VIDEO_LABEL)
        })
        .ok_or(Error::Syntax("no screen video"))?;
    let m = s.media.get(index).ok_or(Error::Syntax("no screen video"))?;
    let mut ours = video.clone();
    ours.media.direction = Direction::RecvOnly;
    let (section, negotiated) =
        answer_labelled_video_line(&s, m, &ours, fresh_key, policy, SCREEN_VIDEO_LABEL)
            .ok_or(Error::Syntax("screen video not acceptable"))?;
    let mut out = header(&video.media);
    out.push_str(&format!(
        "a=x-mediabw:{SCREEN_VIDEO_LABEL} send={SCREEN_MEDIABW_KBPS};recv={SCREEN_MEDIABW_KBPS}\r\n"
    ));
    for (i, line) in s.media.iter().enumerate() {
        if i == index {
            out.push_str(&section);
        } else {
            let fmts: Vec<String> = line.formats.iter().map(u8::to_string).collect();
            let fmts = if fmts.is_empty() {
                "0".to_string()
            } else {
                fmts.join(" ")
            };
            out.push_str(&format!("m={} 0 {} {fmts}\r\n", line.kind, line.proto));
        }
    }
    Ok((out, negotiated))
}

/// Our offer as viewer to the application sharing MCU of a meeting (CS-02, CS-03; [MS-CONFAS]
/// §3.2.5.1.2, pp. 15–16): the screen video line receive-only with the screen label and, as
/// the MCU expects an application sharing line, `m=applicationsharing` in the viewer role,
/// disabled with port 0 (no RDP viewer yet; inference – whether the MCU takes it is shown by
/// observed in the lab).
pub fn viewer_offer(video: &VideoLocal, policy: Encryption) -> Result<String, Error> {
    let proto = match policy {
        Encryption::Required => "RTP/SAVP",
        _ => "RTP/AVP",
    };
    let mut v = video.clone();
    v.media.direction = Direction::RecvOnly;
    if policy == Encryption::Off {
        v.media.key = None;
    }
    super::video::offer_dtls(&mut v);
    let mut out = header(&v.media);
    out.push_str(&format!(
        "a=x-mediabw:{SCREEN_VIDEO_LABEL} send={SCREEN_MEDIABW_KBPS};recv={SCREEN_MEDIABW_KBPS}\r\n"
    ));
    out.push_str("m=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:inactive\r\na=rtpmap:127 x-data/90000\r\n");
    out.push_str(&super::video::offered_section(
        &v,
        proto,
        SCREEN_VIDEO_LABEL,
    )?);
    Ok(out)
}

/// Our offer as sharer of the own screen, 1:1 (video-based screen sharing, function 43): as the
/// Windows client offers it (observed in the lab, L-107) – the screen video line send-only with the
/// screen label, required (`x-mediasettings`), bandwidth at session level – with the
/// application sharing line disabled (we share no RDP), port 0, role sharer.
pub fn sharer_offer(video: &VideoLocal, policy: Encryption) -> Result<String, Error> {
    let proto = match policy {
        Encryption::Required => "RTP/SAVP",
        _ => "RTP/AVP",
    };
    let mut v = video.clone();
    v.media.direction = Direction::SendOnly;
    if policy == Encryption::Off {
        v.media.key = None;
    }
    super::video::offer_dtls(&mut v);
    let mut out = header(&v.media);
    out.push_str(&format!(
        "a=x-mediabw:{SCREEN_VIDEO_LABEL} send={SCREEN_MEDIABW_KBPS};recv={SCREEN_MEDIABW_KBPS}\r\n"
    ));
    out.push_str(&format!(
        "a=x-mediasettings:{SCREEN_VIDEO_LABEL}=required\r\n"
    ));
    out.push_str("m=applicationsharing 0 TCP/RTP/AVP 127\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:inactive\r\na=rtpmap:127 x-data/90000\r\n");
    out.push_str(&super::video::offered_section(
        &v,
        proto,
        SCREEN_VIDEO_LABEL,
    )?);
    Ok(out)
}

/// What the viewer needs of a sharer's RDP line (SD-80, SD-81).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedRdp {
    /// The sharer's SRTP key.
    pub remote_key: Option<Key>,
    /// The sharer's ICE credentials and candidates.
    pub remote_ice: Option<Ice>,
    /// Where to send.
    pub remote_rtp: Endpoint,
    /// `x-applicationsharing-session-id`, if given.
    pub session_id: Option<String>,
    /// The ID of the RTP header extension `abs-send-time` both sides use ([RFC8285]): the
    /// Windows clients send every RDP packet with it (observed in the lab).
    pub abs_send_time: Option<u8>,
}

/// The URI of the absolute send time extension as the Windows clients write it (with
/// backslashes, observed in the lab); compared without regard to the slashes' direction.
const ABS_SEND_TIME: &str = "http://www.webrtc.org/experiments/rtp-hdrext/abs-send-time";

/// The offered `a=extmap` of `abs-send-time`: its ID (1 … 14, the one-byte form) and the line.
pub(crate) fn abs_send_time_of(m: &Media) -> Option<(u8, String)> {
    m.attrs("extmap").find_map(|v| {
        let (id, uri) = v.trim().split_once(' ')?;
        let id: u8 = id.trim().parse().ok().filter(|i| (1..=14).contains(i))?;
        let uri = uri.trim();
        (uri.replace('\\', "/").eq_ignore_ascii_case(ABS_SEND_TIME)
            && uri.len() <= 128
            && uri.chars().all(|c| c.is_ascii_graphic()))
        .then(|| (id, format!("a=extmap:{id} {uri}\r\n")))
    })
}

fn rdp_line(s: &Session) -> Option<&Media> {
    s.media.iter().find(|m| {
        m.kind == "applicationsharing"
            && m.port != 0
            && m.attr("x-applicationsharing-role") == Some("sharer")
    })
}

/// Our answer as RDP viewer to a sharer's offer without screen video (window sharing sends only
/// RDP, observed in the lab): `m=applicationsharing` over TCP with our ICE candidates (an active TCP
/// host candidate) and key, role viewer and content flow recvonly (SD-81, CS-02), RTCP on the
/// same port (`a=rtcp-mux`, as offered); the SDES key, no fingerprint (so no DTLS-SRTP even
/// with `a=setup`, [RFC5763] §5); the TCP connection comes from ICE.
/// As the Windows viewer answers (observed in the lab): `TCP/RTP/SAVP` when encrypted, the offered
/// `a=extmap` lines and `a=x-bwealgorithm:packetpair` taken over. Every other line is rejected
/// with port 0.
pub fn answer_rdp(
    offer: &[u8],
    local: &Local,
    fresh_key: Key,
    policy: Encryption,
) -> Result<(String, NegotiatedRdp), Error> {
    let s = parse(offer)?;
    let index = s
        .media
        .iter()
        .position(|m| {
            m.kind == "applicationsharing"
                && m.port != 0
                && m.attr("x-applicationsharing-role") == Some("sharer")
        })
        .ok_or(Error::Syntax("no RDP line"))?;
    let m = rdp_line(&s).ok_or(Error::Syntax("no RDP line"))?;
    if !m.formats.contains(&127) {
        return Err(Error::Syntax("no x-data payload type"));
    }
    let offered = keys_of(m).into_iter().next();
    let (my_key, remote_key) = match (offered, policy) {
        (Some(k), Encryption::Required | Encryption::Optional { .. }) => {
            let mut mine = fresh_key;
            mine.tag = k.tag;
            if mine.same_key(&k) {
                return Err(Error::Crypto("peer reused our key"));
            }
            (Some(mine), Some(k))
        }
        (
            None,
            Encryption::Off
            | Encryption::Optional {
                allow_plaintext: true,
            },
        ) => (None, None),
        (Some(_), Encryption::Off) => (None, None),
        _ => return Err(Error::Unencrypted),
    };
    let (rtp, _) = endpoints(&s, m)?;
    let session_id = m
        .attr("x-applicationsharing-session-id")
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_string);
    let mid = m
        .attr("mid")
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 16 && v.chars().all(|c| c.is_ascii_alphanumeric()));
    let proto = if my_key.is_some() {
        "TCP/RTP/SAVP"
    } else {
        m.proto.as_str()
    };
    let mut section = format!("m=applicationsharing {} {proto} 127\r\n", local.rtp_port);
    // RTCP shares the connection (`a=rtcp-mux`): candidates of component 1 only, no `a=rtcp`,
    // as the Windows viewer answers (observed in the lab). Only the passive TCP candidate when
    // there is one: the Windows sharer connects to it, and it takes the first remote candidate
    // it can use as the only source of the RTP it accepts – with our active candidate (port 9)
    // listed, it bound its receiver to that port and dropped all our RTP (observed in the lab).
    let mut one = local.clone();
    // The sharer's final offer after ICE names our candidate in `a=remote-candidates`; the
    // Windows viewer then answers with the sharer's candidate as its remote candidate for both
    // components and `a=setup:passive`, and only with that answer the sharer's transport
    // becomes connected and its receiver takes RTP (observed in the lab).
    let final_offer = m.attr("remote-candidates").is_some();
    if final_offer {
        let theirs = ice_of(&s, m).and_then(|i| {
            i.candidates
                .into_iter()
                .find(|c| c.component == 1)
                .map(|c| std::net::SocketAddr::new(c.address, c.port))
        });
        one.remote_candidates = theirs.map(|a| vec![(1, a), (2, a)]).unwrap_or_default();
    }
    if let Some(ice) = one.ice.as_mut() {
        ice.candidates.retain(|c| c.component == 1);
        if ice
            .candidates
            .iter()
            .any(|c| c.transport == crate::Transport::TcpPassive)
        {
            ice.candidates
                .retain(|c| c.transport == crate::Transport::TcpPassive);
        }
    }
    transport_attributes(&one, &mut section);
    if let Some(k) = &my_key {
        section.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
    }
    // The Windows viewer's setup and connection attributes (without a fingerprint: no DTLS).
    section.push_str(if final_offer {
        "a=setup:passive\r\na=connection:existing\r\n"
    } else {
        "a=setup:active\r\na=connection:existing\r\n"
    });
    if let Some(mid) = mid {
        section.push_str(&format!("a=mid:{mid}\r\n"));
    }
    section.push_str("a=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n");
    let abs_send_time = abs_send_time_of(m);
    for v in m.attrs("extmap").take(8) {
        let v = v.trim();
        if v.len() <= 160 && v.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            section.push_str(&format!("a=extmap:{v}\r\n"));
        }
    }
    if m.attr("x-bwealgorithm").map(str::trim) == Some("packetpair") {
        section.push_str("a=x-bwealgorithm:packetpair\r\n");
    }
    if let Some(id) = &session_id {
        section.push_str(&format!("a=x-applicationsharing-session-id:{id}\r\n"));
    }
    section.push_str("a=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:recvonly\r\n");
    let mut out = header(local);
    for (i, line) in s.media.iter().enumerate() {
        if i == index {
            out.push_str(&section);
        } else {
            let fmts: Vec<String> = line.formats.iter().map(u8::to_string).collect();
            let fmts = if fmts.is_empty() {
                "0".to_string()
            } else {
                fmts.join(" ")
            };
            out.push_str(&format!("m={} 0 {} {fmts}\r\n", line.kind, line.proto));
        }
    }
    Ok((
        out,
        NegotiatedRdp {
            remote_key,
            remote_ice: ice_of(&s, m),
            remote_rtp: rtp,
            session_id,
            abs_send_time: abs_send_time.map(|(id, _)| id),
        },
    ))
}

/// Whether an SDP offers RDP-based sharing from a sharer.
pub fn offered_rdp_sharer(offer: &[u8]) -> bool {
    parse(offer).ok().is_some_and(|s| rdp_line(&s).is_some())
}

/// The `abs-send-time` element we offer, in the form the Windows clients write (observed in the lab).
pub(crate) const ABS_SEND_TIME_OFFER: &str =
    "a=extmap:1 http:\\\\www.webrtc.org\\experiments\\rtp-hdrext\\abs-send-time\r\n";

/// Our offer as RDP viewer to the application sharing MCU of a meeting, for a shared window
/// (no screen video; [MS-CONFAS] §3.2.5.1.2, pp. 15–16; MS-SDPEXT §3.1.5.18): only
/// `m=applicationsharing` over TCP in the viewer role, content flow recvonly, with our ICE
/// candidates – the passive one first, as the Windows sharer took the first remote candidate it
/// could use as the only source of RTP (observed in the lab, 1:1) –, our key, RTCP on the same
/// connection and the send time extension the Windows clients use (inference: as in 1:1). The
/// final offer after ICE carries `local.remote_candidates` and `a=connection:existing`.
pub fn rdp_viewer_offer(local: &Local, policy: Encryption) -> Result<String, Error> {
    rdp_offer(local, policy, false)
}

/// Our offer as RDP sharer of the own screen or window, 1:1 (function 43, a share the viewer may
/// control): as the Windows sharer offers window sharing (observed in the lab) – only
/// `m=applicationsharing` over TCP, the sharer role, content flow sendonly, session ID 1, with
/// our ICE candidates (passive first), key, RTCP on the same connection and the send time
/// extension. The viewer connects to our passive candidate or we to its; the final offer after
/// ICE carries the remote candidates, as for the viewer's offer.
pub fn rdp_sharer_offer(local: &Local, policy: Encryption) -> Result<String, Error> {
    rdp_offer(local, policy, true)
}

fn rdp_offer(local: &Local, policy: Encryption, sharer: bool) -> Result<String, Error> {
    let (one, section) = rdp_section(local, policy, sharer)?;
    let mut out = header(&one);
    out.push_str(&section);
    Ok(out)
}

/// The `m=applicationsharing` section of our RDP offer and the description it was made of
/// (component 1 only, the passive candidate first).
fn rdp_section(local: &Local, policy: Encryption, sharer: bool) -> Result<(Local, String), Error> {
    let encrypted = policy != Encryption::Off && local.key.is_some();
    if policy == Encryption::Required && !encrypted {
        return Err(Error::Unencrypted);
    }
    let proto = if policy == Encryption::Required {
        "TCP/RTP/SAVP"
    } else {
        "TCP/RTP/AVP"
    };
    let mut one = local.clone();
    if let Some(ice) = one.ice.as_mut() {
        ice.candidates.retain(|c| c.component == 1);
        // Passive first, then the rest in their order.
        ice.candidates
            .sort_by_key(|c| c.transport != crate::Transport::TcpPassive);
    }
    let port = one
        .ice
        .as_ref()
        .and_then(|i| i.candidates.first())
        .map_or(one.rtp_port, |c| c.port);
    let mut out = format!("m=applicationsharing {port} {proto} 127\r\n");
    transport_attributes(&one, &mut out);
    if encrypted {
        if let Some(k) = &one.key {
            out.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
        }
    }
    out.push_str(if one.remote_candidates.is_empty() {
        "a=setup:active\r\na=connection:new\r\n"
    } else {
        "a=setup:active\r\na=connection:existing\r\n"
    });
    out.push_str("a=mid:1\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n");
    out.push_str(ABS_SEND_TIME_OFFER);
    out.push_str(if sharer {
        "a=x-applicationsharing-session-id:1\r\na=x-applicationsharing-role:sharer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:sendonly\r\n"
    } else {
        "a=x-applicationsharing-role:viewer\r\na=x-applicationsharing-media-type:rdp\r\na=x-applicationsharing-contentflow:recvonly\r\n"
    });
    Ok((one, out))
}

/// Our offer as sharer of the own screen when the viewer may ask for control, 1:1 (function 43):
/// as the Windows client offers a shared desktop (observed in the lab) – the RDP line of
/// [`rdp_sharer_offer`] (our data stream: ICE-TCP, key, sharer role, content flow sendonly) and
/// the screen video line of [`sharer_offer`], in H.264 UC only (it is made for the Windows
/// client, which takes no AV1), in one description. The Windows viewer takes both:
/// the RDP line with content flow inactive – the RDP session runs, without a picture, and
/// carries the request for control – and the picture as video; once control is given it
/// re-invites with RDP alone ([`switch_answer`]). A viewer that rejects the RDP line (port 0)
/// just watches the video. `local` is the data stream's description, `video` the screen video's.
pub fn hybrid_sharer_offer(
    local: &Local,
    video: &VideoLocal,
    policy: Encryption,
) -> Result<String, Error> {
    let (one, rdp) = rdp_section(local, policy, true)?;
    let proto = match policy {
        Encryption::Required => "RTP/SAVP",
        _ => "RTP/AVP",
    };
    let mut v = video.clone();
    v.media.direction = Direction::SendOnly;
    if policy == Encryption::Off {
        v.media.key = None;
    }
    super::video::offer_dtls(&mut v);
    let mut out = header(&one);
    out.push_str(&format!(
        "a=x-mediabw:{SCREEN_VIDEO_LABEL} send={SCREEN_MEDIABW_KBPS};recv={SCREEN_MEDIABW_KBPS}\r\n"
    ));
    out.push_str(&format!(
        "a=x-mediasettings:{SCREEN_VIDEO_LABEL}=required\r\n"
    ));
    out.push_str(&rdp);
    let mut section = super::video::labelled_video_section(
        &v,
        proto,
        super::video::H264UC_PT,
        Some(super::video::ULPFEC_PT),
        SCREEN_VIDEO_LABEL,
    )?;
    // The video stream has sockets of its own; another address gets its own connection line.
    if v.media.address != one.address {
        let (fam, addr) = match v.media.address {
            std::net::IpAddr::V4(a) => ("IP4", a.to_string()),
            std::net::IpAddr::V6(a) => ("IP6", a.to_string()),
        };
        if let Some(end) = section.find("\r\n") {
            section.insert_str(end + 2, &format!("c=IN {fam} {addr}\r\n"));
        }
    }
    out.push_str(&section);
    Ok(out)
}

/// Whether the viewer's re-offer asks to switch our video-based share to RDP (observed in the
/// lab: once the sharer gives control, the Windows viewer re-invites with the RDP line in the
/// viewer role, content flow recvonly, and the screen video line rejected with port 0).
pub fn offers_switch_to_rdp(offer: &[u8]) -> bool {
    parse(offer).ok().is_some_and(|s| {
        let rdp = s.media.iter().any(|m| {
            m.kind == "applicationsharing"
                && m.port != 0
                && m.attr("x-applicationsharing-role").map(str::trim) == Some("viewer")
                && m.attr("x-applicationsharing-contentflow").map(str::trim) == Some("recvonly")
        });
        rdp && screen_line(&s).is_none()
    })
}

/// Our answer as sharer to the viewer's switch ([`offers_switch_to_rdp`]), as the Windows sharer
/// answers it (observed in the lab): the RDP line of our data stream with the path ICE chose –
/// our selected candidate, the viewer's as remote candidate, `a=connection:existing` –, the
/// sharer role and content flow sendonly; every other line rejected with port 0. The viewer's
/// key must be the one it gave at the start (SD-13); `remote_key` is checked by the caller.
pub fn switch_answer(
    offer: &[u8],
    local: &Local,
    policy: Encryption,
) -> Result<(String, NegotiatedRdp), Error> {
    let s = parse(offer)?;
    let index = s
        .media
        .iter()
        .position(|m| m.kind == "applicationsharing" && m.port != 0)
        .ok_or(Error::Syntax("no RDP line"))?;
    let m = s.media.get(index).ok_or(Error::Syntax("no RDP line"))?;
    if !m.formats.contains(&127) {
        return Err(Error::Syntax("no x-data payload type"));
    }
    let remote_key = keys_of(m).into_iter().next();
    if policy == Encryption::Required && remote_key.is_none() {
        return Err(Error::Unencrypted);
    }
    if let (Some(mine), Some(theirs)) = (&local.key, &remote_key) {
        if mine.same_key(theirs) {
            return Err(Error::Crypto("peer reused our key"));
        }
    }
    let (rtp, _) = endpoints(&s, m)?;
    let (one, mut section) = rdp_section(local, policy, true)?;
    // The viewer's candidate as remote candidate when ICE gave us none yet.
    if one.remote_candidates.is_empty() {
        if let Some(c) =
            ice_of(&s, m).and_then(|i| i.candidates.into_iter().find(|c| c.component == 1))
        {
            let mut with = one.clone();
            let a = std::net::SocketAddr::new(c.address, c.port);
            with.remote_candidates = vec![(1, a), (2, a)];
            section = rdp_section(&with, policy, true)?.1;
        }
    }
    let mut out = header(&one);
    out.push_str(&format!(
        "a=x-mediabw:{SCREEN_VIDEO_LABEL} send={SCREEN_MEDIABW_KBPS};recv={SCREEN_MEDIABW_KBPS}\r\n"
    ));
    for (i, line) in s.media.iter().enumerate() {
        if i == index {
            out.push_str(&section);
        } else {
            let fmts: Vec<String> = line.formats.iter().map(u8::to_string).collect();
            let fmts = if fmts.is_empty() {
                "0".to_string()
            } else {
                fmts.join(" ")
            };
            out.push_str(&format!("m={} 0 {} {fmts}\r\n", line.kind, line.proto));
        }
    }
    let session_id = m
        .attr("x-applicationsharing-session-id")
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_string);
    Ok((
        out,
        NegotiatedRdp {
            remote_key,
            remote_ice: ice_of(&s, m),
            remote_rtp: rtp,
            session_id,
            abs_send_time: abs_send_time_of(m).map(|(id, _)| id),
        },
    ))
}

/// The MCU's answer to [`rdp_viewer_offer`]: its active `m=applicationsharing` line (the reverse
/// role, sharer; [MS-CONFAS] §3.2.5.1.2), its key for our tag, ICE, address, the session ID it
/// names and the send time extension if it takes it. A plaintext answer is refused under
/// `Encryption::Required`.
pub fn rdp_answer_to_offer(
    answer: &[u8],
    our_key: Option<&Key>,
    policy: Encryption,
) -> Result<NegotiatedRdp, Error> {
    rdp_answer_in_role(answer, our_key, policy, "sharer")
}

/// The viewer's answer to [`rdp_sharer_offer`]: as [`rdp_answer_to_offer`], in the viewer role.
pub fn rdp_viewer_answer(
    answer: &[u8],
    our_key: Option<&Key>,
    policy: Encryption,
) -> Result<NegotiatedRdp, Error> {
    rdp_answer_in_role(answer, our_key, policy, "viewer")
}

fn rdp_answer_in_role(
    answer: &[u8],
    our_key: Option<&Key>,
    policy: Encryption,
    role: &str,
) -> Result<NegotiatedRdp, Error> {
    let s = parse(answer)?;
    let m = s
        .media
        .iter()
        .find(|m| m.kind == "applicationsharing" && m.port != 0)
        .ok_or(Error::Syntax("no RDP line in the answer"))?;
    if m.attr("x-applicationsharing-role")
        .is_some_and(|r| r.trim() != role)
    {
        return Err(Error::Syntax("the answer is not in the expected role"));
    }
    let keys = keys_of(m);
    let remote_key = match our_key {
        Some(k) => keys.into_iter().find(|r| r.tag == k.tag),
        None => None,
    };
    if policy == Encryption::Required && remote_key.is_none() {
        return Err(Error::Unencrypted);
    }
    if let (Some(mine), Some(theirs)) = (our_key, &remote_key) {
        if mine.same_key(theirs) {
            return Err(Error::Crypto("peer reused our key"));
        }
    }
    let (rtp, _) = endpoints(&s, m)?;
    let session_id = m
        .attr("x-applicationsharing-session-id")
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 32 && v.chars().all(|c| c.is_ascii_alphanumeric()))
        .map(str::to_string);
    Ok(NegotiatedRdp {
        remote_key,
        remote_ice: ice_of(&s, m),
        remote_rtp: rtp,
        session_id,
        abs_send_time: abs_send_time_of(m).map(|(id, _)| id),
    })
}
