//! The video media description of H.264 UC calls (function 28; [MS-SDPEXT] 20250520 – SD-04,
//! SD-27, SD-60 … SD-66; example §4.1, p. 56): one `m=video` line with payload type 122
//! `X-H264UC/90000`, `a=fmtp:122 packetization-mode=1;mst-mode=NI-TC`, an SSRC range of 100,
//! RTCP feedback (`x-message app send:src,x-pli recv:src,x-pli` with `a=rtcp-rsize`) and
//! `a=label:main-video`. ICE and SRTP are those of the audio line, for their own ports.
//!
//! Answers name every `m=` line of the offer in its order; what we do not take is rejected with
//! port 0 ([RFC3264] §6).
//!
//! Between CommSCraft peers the same line also carries AV1 (`AV1/90000`, AOM RTP payload
//! v1.0.0 §7.2) and VP9 (`VP9/90000`, RFC 9628 §6.1), listed before H.264 UC when the local
//! side can code them ([`VideoLocal::codecs`]); the first format of the offer that both sides
//! take wins. An SfB peer or server does not know them and answers with H.264 UC as before.
//! FEC (x-ulpfecuc) goes with H.264 UC only.

use super::*;

/// Payload type of H.264 UC in the examples (SD-27).
pub const H264UC_PT: u8 = 122;
/// Our dynamic payload types of VP9 and AV1.
pub const VP9_PT: u8 = 98;
/// See [`VP9_PT`].
pub const AV1_PT: u8 = 99;

/// The video codecs of the main video line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VideoCodec {
    /// H.264 UC.
    H264Uc,
    /// VP9.
    Vp9,
    /// AV1.
    Av1,
}

impl VideoCodec {
    /// Its payload type.
    pub fn payload_type(self) -> u8 {
        match self {
            VideoCodec::H264Uc => H264UC_PT,
            VideoCodec::Vp9 => VP9_PT,
            VideoCodec::Av1 => AV1_PT,
        }
    }

    /// Its name for the user.
    pub fn name(self) -> &'static str {
        match self {
            VideoCodec::H264Uc => "H.264 UC",
            VideoCodec::Vp9 => "VP9",
            VideoCodec::Av1 => "AV1",
        }
    }

    fn rtpmap(self) -> &'static str {
        match self {
            VideoCodec::H264Uc => "X-H264UC/90000",
            VideoCodec::Vp9 => "VP9/90000",
            VideoCodec::Av1 => "AV1/90000",
        }
    }
}
/// Payload type of the FEC format in the examples (§4.1, p. 55; SD-28).
pub const ULPFEC_PT: u8 = 123;
const ULPFEC_NAME: &str = "x-ulpfecuc/90000";
/// The only accepted format parameters of H.264 UC (SD-27, §3.1.5.19, pp. 23–24).
pub const H264UC_FMTP: &str = "packetization-mode=1;mst-mode=NI-TC";
/// Size of the SSRC range of a video send stream (SD-64, §3.1.5.31.2, p. 46).
pub const VIDEO_SSRC_RANGE: u32 = 100;
/// Our send and receive bandwidth for main video in kbit/s, declared at session level with
/// `a=x-mediabw` (SD-61, §3.1.5.28, pp. 41–42): the peer keeps its video below our receive
/// limit (design value: room for 720p).
pub const MEDIABW_KBPS: u32 = 1500;

/// Puts `a=x-mediabw:main-video` into the session part (before the first media line).
fn with_mediabw(sdp: String) -> String {
    match sdp.find("m=") {
        Some(i) => {
            let (head, media) = sdp.split_at(i);
            format!(
                "{head}a=x-mediabw:main-video send={MEDIABW_KBPS};recv={MEDIABW_KBPS}\r\n{media}"
            )
        }
        None => sdp,
    }
}

/// Largest value of an SSRC range (§3.1.5.31.1, p. 45).
pub const SSRC_RANGE_MAX: u32 = 4_294_967_040;

/// Which RTCP feedback messages ([MS-RTP] §2.2.12) a side sends and receives (SD-63).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Feedback {
    /// Video source requests.
    pub send_src: bool,
    /// See `send_src`.
    pub recv_src: bool,
    /// Picture loss indications.
    pub send_pli: bool,
    /// See `send_pli`.
    pub recv_pli: bool,
}

/// Our video stream: its transport (ports, ICE, key, direction), its SSRC range and the codecs
/// we take besides H.264 UC, in our order of preference (AV1, VP9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoLocal {
    /// The transport.
    pub media: Local,
    /// Our SSRC range (first, last; `a=x-ssrc-range`).
    pub ssrc_range: (u32, u32),
    /// The further codecs.
    pub codecs: Vec<VideoCodec>,
}

/// The negotiated video stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedVideo {
    /// The codec.
    pub codec: VideoCodec,
    /// Its payload type.
    pub payload_type: u8,
    /// Where to send RTP.
    pub remote_rtp: Endpoint,
    /// Where to send RTCP.
    pub remote_rtcp: Endpoint,
    /// The peer's key; `None` = plaintext.
    pub remote_key: Option<Key>,
    /// The peer's ICE credentials and candidates.
    pub remote_ice: Option<Ice>,
    /// The direction the peer gave.
    pub direction: Direction,
    /// The payload type of FEC, if both sides take it (SD-28).
    pub fec_payload_type: Option<u8>,
    /// The peer's SSRC range (its send stream uses SSRCs from it).
    pub ssrc_range: (u32, u32),
    /// What the peer declared (its `send` is what we receive and vice versa).
    pub feedback: Feedback,
    /// DTLS-SRTP chosen for this stream (SR-85): the peer's fingerprint and setup; the SRTP keys
    /// come from the handshake, `remote_key` is then `None`.
    pub dtls: Option<Dtls>,
    /// A CommSCraft Core forwarding unit's terms on the video line (`a=x-commscraft-sfu` over
    /// SRTP): further sources come in slots (our design).
    pub sfu: bool,
    /// `a=sframe` on the peer's video section (draft-ietf-avtcore-rtp-sframe-03 §6), with
    /// Cryptex and Video Frame Marking (SR-104).
    pub sframe: bool,
    /// The extension ID of Video Frame Marking (RFC 9626) when `sframe`.
    pub frame_marking: Option<u8>,
}

fn valid_range((a, b): (u32, u32)) -> bool {
    a >= 1 && b >= a && b <= SSRC_RANGE_MAX
}

/// `a=x-ssrc-range:A-B` (§3.1.5.31.1).
fn ssrc_range_of(m: &Media) -> Option<(u32, u32)> {
    let (a, b) = m.attr("x-ssrc-range")?.split_once('-')?;
    let r = (a.trim().parse().ok()?, b.trim().parse().ok()?);
    valid_range(r).then_some(r)
}

/// `a=rtcp-fb:* x-message app send:… recv:…` (§3.1.5.30.2).
fn feedback_of(m: &Media) -> Feedback {
    let mut f = Feedback::default();
    for v in m.attrs("rtcp-fb") {
        let mut w = v.split_whitespace();
        if w.next() != Some("*") || w.next() != Some("x-message") || w.next() != Some("app") {
            continue;
        }
        for part in w {
            let (dir, caps) = match part.split_once(':') {
                Some(x) => x,
                None => continue,
            };
            for cap in caps.split(',') {
                match (dir, cap) {
                    ("send", "src") => f.send_src = true,
                    ("send", "x-pli") => f.send_pli = true,
                    ("recv", "src") => f.recv_src = true,
                    ("recv", "x-pli") => f.recv_pli = true,
                    _ => {}
                }
            }
        }
    }
    f
}

/// The payload type of H.264 UC in a video line, only with exactly our format parameters and
/// an SSRC range (SD-27: otherwise the format is ignored).
fn h264uc_pt(m: &Media) -> Option<u8> {
    ssrc_range_of(m)?;
    m.formats.iter().copied().find(|&pt| {
        let mapped = m.attrs("rtpmap").any(|v| {
            v.split_once(' ').is_some_and(|(p, name)| {
                p.trim().parse::<u8>().ok() == Some(pt)
                    && name.trim().eq_ignore_ascii_case("X-H264UC/90000")
            })
        });
        let fmtp = m.attrs("fmtp").any(|v| {
            v.split_once(' ').is_some_and(|(p, params)| {
                p.trim().parse::<u8>().ok() == Some(pt) && params.trim() == H264UC_FMTP
            })
        });
        mapped && fmtp
    })
}

/// The codec of a payload type of a video line: H.264 UC only as [`h264uc_pt`] accepts it, VP9
/// and AV1 by their rtpmap; all of them need an SSRC range (SD-64).
fn codec_of_pt(m: &Media, pt: u8) -> Option<VideoCodec> {
    ssrc_range_of(m)?;
    if h264uc_pt(m) == Some(pt) {
        return Some(VideoCodec::H264Uc);
    }
    let name = m.attrs("rtpmap").find_map(|v| {
        let (p, name) = v.split_once(' ')?;
        (p.trim().parse::<u8>().ok()? == pt).then(|| name.trim().to_ascii_uppercase())
    })?;
    match name.as_str() {
        "VP9/90000" => Some(VideoCodec::Vp9),
        "AV1/90000" => Some(VideoCodec::Av1),
        _ => None,
    }
}

/// The first format of a video line (in its order) that we take: H.264 UC always, the others
/// when listed in `ours`.
fn choose(m: &Media, ours: &[VideoCodec]) -> Option<(VideoCodec, u8)> {
    m.formats.iter().find_map(|&pt| {
        let c = codec_of_pt(m, pt)?;
        (c == VideoCodec::H264Uc || ours.contains(&c)).then_some((c, pt))
    })
}

/// The payload type of ULPFEC-UC in a video line (SD-28).
fn ulpfec_pt(m: &Media) -> Option<u8> {
    m.attrs("rtpmap").find_map(|v| {
        let (p, name) = v.split_once(' ')?;
        let pt = p.trim().parse::<u8>().ok()?;
        (name.trim().eq_ignore_ascii_case(ULPFEC_NAME) && m.formats.contains(&pt)).then_some(pt)
    })
}

/// Our `m=video` section (example §4.1, p. 56).
pub fn video_section(
    v: &VideoLocal,
    proto: &str,
    pt: u8,
    fec: Option<u8>,
) -> Result<String, Error> {
    labelled_video_section(v, proto, pt, fec, MAIN_VIDEO_LABEL)
}

/// The label of the main video stream (SD-62).
pub const MAIN_VIDEO_LABEL: &str = "main-video";

/// [`video_section`] with another `a=label` (video-based screen sharing:
/// `applicationsharing-video`, [MS-CONFAS] §3.2.5.1.2).
pub(crate) fn labelled_video_section(
    v: &VideoLocal,
    proto: &str,
    pt: u8,
    fec: Option<u8>,
    label: &str,
) -> Result<String, Error> {
    codec_section(
        v,
        proto,
        &[(VideoCodec::H264Uc, pt)],
        fec,
        label,
        crate::FRAME_MARKING_ID,
    )
}

/// An offered video section with `label`: our codecs first (AV1, VP9 as far as we take them),
/// H.264 UC for Skype for Business, then its FEC.
pub(crate) fn offered_section(v: &VideoLocal, proto: &str, label: &str) -> Result<String, Error> {
    let codecs: Vec<(VideoCodec, u8)> = v
        .codecs
        .iter()
        .copied()
        .filter(|c| *c != VideoCodec::H264Uc)
        .chain([VideoCodec::H264Uc])
        .map(|c| (c, c.payload_type()))
        .collect();
    codec_section(
        v,
        proto,
        &codecs,
        Some(ULPFEC_PT),
        label,
        crate::FRAME_MARKING_ID,
    )
}

/// A video section with these formats in this order (and FEC after them). `frame_marking` is
/// the extension ID of Video Frame Marking with SFrame: ours in an offer, the offer's in an
/// answer (RFC 8285 §7).
fn codec_section(
    v: &VideoLocal,
    proto: &str,
    codecs: &[(VideoCodec, u8)],
    fec: Option<u8>,
    label: &str,
    frame_marking: u8,
) -> Result<String, Error> {
    if !valid_range(v.ssrc_range) {
        return Err(Error::Syntax("SSRC range"));
    }
    let l = &v.media;
    let mut list: Vec<String> = codecs.iter().map(|(_, pt)| pt.to_string()).collect();
    if let Some(f) = fec {
        list.push(f.to_string());
    }
    let formats = list.join(" ");
    let mut s = format!("m=video {} {proto} {formats}\r\n", l.rtp_port);
    s.push_str(&format!(
        "a=x-ssrc-range:{}-{}\r\n",
        v.ssrc_range.0, v.ssrc_range.1
    ));
    // SD-63 / §3.1.5.30.3: feedback needs the reduced-size attribute too.
    s.push_str("a=rtcp-fb:* x-message app send:src,x-pli recv:src,x-pli\r\na=rtcp-rsize\r\n");
    s.push_str(&format!("a=label:{label}\r\n"));
    // A CommSCraft Core forwarding unit's terms: only on the main video over SRTP.
    if l.sfu.is_some() && proto.eq_ignore_ascii_case("RTP/SAVP") && label == MAIN_VIDEO_LABEL {
        s.push_str(&format!("a={}\r\n", crate::SFU_ATTRIBUTE));
    }
    if l.sframe && (l.key.is_some() || l.dtls.is_some()) {
        // SR-104: a forwarding unit without the keys learns frame boundaries and key frames
        // from Video Frame Marking (RFC 9626 §3.2), hidden from the network by Cryptex
        // (RFC 9335 §4).
        s.push_str(&format!(
            "a={}\r\na=cryptex\r\na=extmap:{frame_marking} {}\r\n",
            crate::SFRAME_ATTRIBUTE,
            crate::FRAME_MARKING_URI
        ));
    }
    transport_attributes(l, &mut s);
    if let Some(d) = &l.dtls {
        s.push_str(&format!(
            "a=fingerprint:{}\r\na=setup:{}\r\n",
            d.fingerprint.attribute(),
            d.setup.as_str()
        ));
    }
    if let Some(k) = &l.gcm {
        s.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
    }
    if let Some(k) = &l.key {
        s.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
    }
    s.push_str(&format!("a=rtcp:{}\r\n", l.rtcp_port));
    s.push_str(&format!("a={}\r\n", l.direction.as_str()));
    for (c, pt) in codecs {
        s.push_str(&format!("a=rtpmap:{pt} {}\r\n", c.rtpmap()));
        if *c == VideoCodec::H264Uc {
            s.push_str(&format!("a=fmtp:{pt} {H264UC_FMTP}\r\n"));
        }
    }
    if let Some(f) = fec {
        s.push_str(&format!("a=rtpmap:{f} {ULPFEC_NAME}\r\n"));
    }
    Ok(s)
}

/// SR-85 in a video offer as for audio: actpass (RFC 8842 §5.1), DTLS only beside an SRTP key.
pub(crate) fn offer_dtls(v: &mut VideoLocal) {
    if v.media.key.is_none() {
        v.media.dtls = None;
    }
    if let Some(d) = v.media.dtls.as_mut() {
        d.setup = Setup::ActPass;
    }
}

/// Our audio and video offer (audio first, as in the examples).
pub fn offer_with_video(
    audio: &Local,
    video: &VideoLocal,
    policy: Encryption,
) -> Result<String, Error> {
    let mut s = offer(audio, policy);
    let proto = match policy {
        Encryption::Required => "RTP/SAVP",
        _ => "RTP/AVP",
    };
    let mut v = video.clone();
    if policy == Encryption::Off {
        v.media.key = None;
        v.media.gcm = None;
    }
    offer_dtls(&mut v);
    s.push_str(&offered_section(&v, proto, MAIN_VIDEO_LABEL)?);
    Ok(with_mediabw(s))
}

/// Whether an offer has a video line we could take (H.264 UC with the NI-TC parameters and an
/// SSRC range, SD-27).
pub fn offered_video(offer: &[u8]) -> bool {
    parse(offer)
        .ok()
        .is_some_and(|s| video_line(&s).is_some_and(|m| h264uc_pt(m).is_some()))
}

/// The video codecs of an offer's video line we could take, in the offer's order (H.264 UC
/// with the NI-TC parameters, VP9, AV1; each with an SSRC range).
pub fn offered_video_codecs(offer: &[u8]) -> Vec<VideoCodec> {
    let Ok(s) = parse(offer) else {
        return Vec::new();
    };
    let Some(m) = video_line(&s) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &pt in &m.formats {
        if let Some(c) = codec_of_pt(m, pt) {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// The ICE candidates of an offer's video line (for the callee's bandwidth check of the video
/// stream, [MS-ICE2BWM] §3.1.4.8.1.1 – every media stream is managed on its own).
pub fn offer_video_ice(offer: &[u8]) -> Option<crate::Ice> {
    let s = parse(offer).ok()?;
    ice_of(&s, video_line(&s)?)
}

fn video_line(s: &Session) -> Option<&Media> {
    s.media.iter().find(|m| m.kind == "video" && m.port != 0)
}

/// A later offer of a call whose video line the peer rejected: the line stays, with port 0, after
/// the audio line (RFC 3264 §8: the number of media lines never decreases, a rejected stream is
/// offered again with port 0 – an A/V MCU refuses a re-INVITE without it with 488).
pub fn with_rejected_video(offer: String) -> String {
    let proto = offer
        .lines()
        .find_map(|l| l.strip_prefix("m=audio "))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .unwrap_or("RTP/AVP")
        .to_string();
    format!("{offer}m=video 0 {proto} {H264UC_PT}\r\n")
}

/// Why an answer gives no video (diagnosis for the user, design): the video line is missing or
/// has port 0, or which of our conditions its formats miss. Only format names and the payload
/// types are named – cleaned, bounded – no addresses and no keys.
pub fn why_no_video(answer: &[u8]) -> String {
    let Ok(s) = parse(answer) else {
        return "answer not readable".into();
    };
    let Some(m) = s.media.iter().find(|m| m.kind == "video") else {
        return "no video line in the answer".into();
    };
    if m.port == 0 {
        return "video line rejected (port 0)".into();
    }
    let clean = |v: &str| -> String {
        v.chars()
            .filter(|c| c.is_ascii_graphic())
            .take(40)
            .collect()
    };
    let formats: Vec<String> = m
        .formats
        .iter()
        .take(8)
        .map(|pt| {
            let name = m
                .attrs("rtpmap")
                .find_map(|v| {
                    let (p, name) = v.split_once(' ')?;
                    (p.trim().parse::<u8>().ok()? == *pt).then(|| clean(name))
                })
                .unwrap_or_else(|| "?".into());
            format!("{pt} {name}")
        })
        .collect();
    let mut missing = Vec::new();
    if m.attr("x-ssrc-range").is_none() {
        missing.push("no x-ssrc-range".to_string());
    } else if ssrc_range_of(m).is_none() {
        missing.push("invalid x-ssrc-range".to_string());
    }
    let h264 = m.formats.iter().find(|pt| {
        m.attrs("rtpmap").any(|v| {
            v.split_once(' ').is_some_and(|(p, name)| {
                p.trim().parse::<u8>().ok() == Some(**pt)
                    && name.trim().eq_ignore_ascii_case("X-H264UC/90000")
            })
        })
    });
    if let Some(pt) = h264 {
        let fmtp = m.attrs("fmtp").find_map(|v| {
            let (p, params) = v.split_once(' ')?;
            (p.trim().parse::<u8>().ok()? == *pt).then(|| clean(params.trim()))
        });
        match fmtp {
            Some(f) if f == H264UC_FMTP.replace(' ', "") => {}
            Some(f) => missing.push(format!("H.264 UC fmtp {f}")),
            None => missing.push("H.264 UC without fmtp".to_string()),
        }
    }
    format!(
        "video line with formats [{}]{}",
        formats.join(", "),
        if missing.is_empty() {
            String::new()
        } else {
            format!(": {}", missing.join(", "))
        }
    )
}

/// The peer's answer to our video line: `None` if it rejected video (port 0, no line, or no
/// acceptable H.264 UC format); an error if the line is there but unusable (key, encryption).
pub fn video_answer_to_offer(
    answer: &[u8],
    our_key: Option<&Key>,
    policy: Encryption,
) -> Result<Option<NegotiatedVideo>, Error> {
    video_answer_to_offer_keys(answer, our_key, None, policy)
}

/// As [`video_answer_to_offer`], with our offered GCM key beside the AES_CM one
/// (`Local::gcm`, RFC 7714 §14.1).
pub fn video_answer_to_offer_keys(
    answer: &[u8],
    our_key: Option<&Key>,
    our_gcm: Option<&Key>,
    policy: Encryption,
) -> Result<Option<NegotiatedVideo>, Error> {
    let s = parse(answer)?;
    let Some(m) = video_line(&s) else {
        return Ok(None);
    };
    // The answer names a subset of what we offered: its first known format wins.
    let (Some((codec, pt)), Some(range)) = (
        choose(m, &[VideoCodec::Av1, VideoCodec::Vp9]),
        ssrc_range_of(m),
    ) else {
        return Ok(None);
    };
    let secure = m.proto.eq_ignore_ascii_case("RTP/SAVP");
    // SR-85: a fingerprint and no key of ours in the answer takes DTLS-SRTP; the media layer
    // refuses it unless we offered DTLS (fail closed).
    let dtls = dtls_of(&s, m).filter(|_| secure);
    let answered_gcm = our_gcm.and_then(|o| {
        all_keys_of(m)
            .into_iter()
            .find(|k| k.tag == o.tag && k.suite == o.suite)
            .map(|k| (o, k))
    });
    let ours_answered = answered_gcm.is_some()
        || our_key.is_some_and(|o| keys_of(m).iter().any(|k| k.tag == o.tag));
    let dtls = dtls.filter(|_| !ours_answered);
    if dtls.is_some_and(|d| d.setup == Setup::ActPass) {
        return Err(Error::Crypto("an answer may not say actpass"));
    }
    let remote_key = if dtls.is_some() {
        None
    } else if let (true, Some((ours, k))) = (secure, answered_gcm) {
        if k.same_key(ours) {
            return Err(Error::Crypto("peer reused our key"));
        }
        Some(k)
    } else if secure {
        let ours = our_key.ok_or(Error::Crypto("SAVP answer without our offer of a key"))?;
        let k = keys_of(m)
            .into_iter()
            .find(|k| k.tag == ours.tag)
            .ok_or(Error::Crypto("no key with our tag"))?;
        if k.same_key(ours) {
            return Err(Error::Crypto("peer reused our key"));
        }
        Some(k)
    } else {
        match policy {
            Encryption::Off
            | Encryption::Optional {
                allow_plaintext: true,
            } => None,
            _ => return Err(Error::Unencrypted),
        }
    };
    let (rtp, rtcp) = endpoints(&s, m)?;
    // SFrame on video only with Frame Marking under Cryptex (SR-104).
    let frame_marking = crate::frame_marking_of(&s, m).filter(|_| crate::sframe_of(m));
    Ok(Some(NegotiatedVideo {
        codec,
        payload_type: pt,
        remote_rtp: rtp,
        remote_rtcp: rtcp,
        remote_key,
        remote_ice: ice_of(&s, m),
        direction: Direction::of(m),
        fec_payload_type: ulpfec_pt(m).filter(|_| codec == VideoCodec::H264Uc),
        ssrc_range: range,
        feedback: feedback_of(m),
        dtls,
        sfu: video_sfu(m) && secure,
        sframe: frame_marking.is_some(),
        frame_marking,
    }))
}

/// The forwarding unit's attribute on an SRTP video line.
fn video_sfu(m: &Media) -> bool {
    m.proto.eq_ignore_ascii_case("RTP/SAVP") && m.attr(crate::SFU_ATTRIBUTE).is_some()
}

/// The rejection of an offered media line we do not take ([RFC3264] §6: port 0, the offer's
/// formats).
fn rejected(m: &Media) -> String {
    let fmts: Vec<String> = m.formats.iter().map(u8::to_string).collect();
    let fmts = if fmts.is_empty() {
        "0".to_string()
    } else {
        fmts.join(" ")
    };
    format!("m={} 0 {} {fmts}\r\n", m.kind, m.proto)
}

/// Our answer to an offer with audio and possibly video. `video` is our video stream and a fresh
/// key, if we want to take video; every other `m=` line – and video without an acceptable H.264
/// UC format or key – is rejected with port 0, in the offer's order.
pub fn answer_with_video(
    offer: &[u8],
    local: &Local,
    fresh_key: Key,
    video: Option<(&VideoLocal, Key)>,
    policy: Encryption,
) -> Result<(String, Negotiated, Option<NegotiatedVideo>), Error> {
    let s = parse(offer)?;
    let (audio_sdp, negotiated) = answer_audio(offer, local, fresh_key, policy)?;
    let audio_part = audio_sdp
        .find("m=audio")
        .and_then(|i| audio_sdp.get(i..))
        .ok_or(Error::NoAudio)?;
    let audio_index = s
        .media
        .iter()
        .position(|m| m.kind == "audio" && m.port != 0)
        .ok_or(Error::NoAudio)?;
    let video_index = s
        .media
        .iter()
        .position(|m| m.kind == "video" && m.port != 0);
    let mut taken: Option<(String, NegotiatedVideo)> = None;
    if let (Some(vi), Some((ours, fresh))) = (video_index, video) {
        if let Some(m) = s.media.get(vi) {
            taken = answer_video_line(&s, m, ours, fresh, policy);
        }
    }
    let mut out = header(local);
    for (i, m) in s.media.iter().enumerate() {
        if i == audio_index {
            out.push_str(audio_part);
        } else if Some(i) == video_index && taken.is_some() {
            if let Some((section, _)) = &taken {
                out.push_str(section);
            }
        } else {
            out.push_str(&rejected(m));
        }
    }
    let out = if taken.is_some() {
        with_mediabw(out)
    } else {
        out
    };
    Ok((out, negotiated, taken.map(|(_, n)| n)))
}

/// Our answer section for an offered video line, or `None` to reject it.
fn answer_video_line(
    s: &Session,
    m: &Media,
    ours: &VideoLocal,
    fresh: Key,
    policy: Encryption,
) -> Option<(String, NegotiatedVideo)> {
    answer_labelled_video_line(s, m, ours, fresh, policy, MAIN_VIDEO_LABEL)
}

/// [`answer_video_line`] with the label of the answered stream.
pub(crate) fn answer_labelled_video_line(
    s: &Session,
    m: &Media,
    ours: &VideoLocal,
    fresh: Key,
    policy: Encryption,
    label: &str,
) -> Option<(String, NegotiatedVideo)> {
    let (codec, pt) = choose(m, &ours.codecs)?;
    let range = ssrc_range_of(m)?;
    let required = m.proto.eq_ignore_ascii_case("RTP/SAVP");
    let offered = offered_key(m, ours.media.gcm.is_some());
    // SR-85: an offer with a fingerprint and our own DTLS is answered with DTLS and no key; the
    // offerer's actpass makes us active (RFC 8842 §5.1).
    let their_dtls = dtls_of(s, m).filter(|_| policy != Encryption::Off && offered.is_some());
    let my_dtls = match (their_dtls, ours.media.dtls) {
        (Some(theirs), Some(mine)) => Some((
            theirs,
            Dtls {
                setup: match theirs.setup {
                    Setup::ActPass | Setup::Passive => Setup::Active,
                    Setup::Active => Setup::Passive,
                },
                ..mine
            },
        )),
        _ => None,
    };
    let (proto, my_key, remote_key) = match (offered, policy) {
        _ if my_dtls.is_some() => ("RTP/SAVP", None, None),
        (Some(k), Encryption::Required | Encryption::Optional { .. }) => {
            let mine = our_answer_key(&k, fresh, ours.media.gcm.as_ref());
            if mine.same_key(&k) {
                return None;
            }
            ("RTP/SAVP", Some(mine), Some(k))
        }
        (Some(_), Encryption::Off) if !required => ("RTP/AVP", None, None),
        (
            None,
            Encryption::Off
            | Encryption::Optional {
                allow_plaintext: true,
            },
        ) if !required => ("RTP/AVP", None, None),
        _ => return None,
    };
    // SD-64: our range must not overlap the peer's ranges in the same SDP (audio's included).
    let peer_ranges: Vec<(u32, u32)> = s.media.iter().filter_map(ssrc_range_of).collect();
    if peer_ranges
        .iter()
        .any(|(a, b)| *a <= ours.ssrc_range.1 && ours.ssrc_range.0 <= *b)
    {
        return None;
    }
    let (rtp, rtcp) = endpoints(s, m).ok()?;
    let remote_direction = Direction::of(m);
    let mut v = ours.clone();
    // RFC 8839 §5.1: IPv6 in `a=candidate` towards a peer that follows RFC 8445.
    if let std::borrow::Cow::Owned(l) = crate::answer_local(s, m, &ours.media) {
        v.media = l;
    }
    // The forwarding unit's terms only when offered, over SRTP, on the main video.
    v.media.sfu = ours
        .media
        .sfu
        .filter(|_| video_sfu(m) && proto == "RTP/SAVP" && label == MAIN_VIDEO_LABEL);
    // SFrame on video only with Frame Marking under Cryptex (SR-104).
    let frame_marking = crate::frame_marking_of(s, m).filter(|_| crate::sframe_of(m));
    v.media.sframe = ours.media.sframe && frame_marking.is_some();
    v.media.key = my_key;
    // One key in an answer: the accepted suite's (RFC 4568 §7.1.2).
    v.media.gcm = None;
    v.media.dtls = my_dtls.map(|(_, mine)| mine);
    v.media.ssrtp = false;
    v.media.direction = match remote_direction {
        Direction::SendOnly => Direction::RecvOnly,
        Direction::RecvOnly => Direction::SendOnly,
        Direction::Inactive => Direction::Inactive,
        Direction::SendRecv => ours.media.direction,
    };
    let fec = ulpfec_pt(m).filter(|_| codec == VideoCodec::H264Uc);
    let section = codec_section(
        &v,
        proto,
        &[(codec, pt)],
        fec,
        label,
        frame_marking.unwrap_or(crate::FRAME_MARKING_ID),
    )
    .ok()?;
    Some((
        section,
        NegotiatedVideo {
            codec,
            payload_type: pt,
            remote_rtp: rtp,
            remote_rtcp: rtcp,
            remote_key,
            remote_ice: ice_of(s, m),
            direction: remote_direction,
            fec_payload_type: fec,
            ssrc_range: range,
            feedback: feedback_of(m),
            dtls: my_dtls.map(|(theirs, _)| theirs),
            sfu: v.media.sfu.is_some(),
            sframe: v.media.sframe,
            frame_marking: frame_marking.filter(|_| v.media.sframe),
        },
    ))
}
