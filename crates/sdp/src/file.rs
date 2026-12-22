//! The data stream of a 1:1 file transfer: `m=data` over TCP with payload type 127
//! (`x-data/90000`), the transport of application sharing ([MS-SDPEXT] 20250520 §4.5, the codec
//! table; [MS-RTP] §2.2.1), ICE over TCP, SDES-SRTP, RTCP on the same connection.
//!
//! The lines as the Windows client writes them (observed in the owner's lab, two Windows
//! clients): the sender offers `a=sendonly`, `a=setup:passive`, `a=connection:new`, `a=mid:1`,
//! `a=rtcp-mux` and the send time extension; the receiver answers at once with its candidates of
//! component 1, its key, `a=setup:passive`, `a=connection:existing`, `a=recvonly`; after ICE the
//! sender's final offer names the chosen pair (`a=remote-candidates`, `a=setup:active`,
//! `a=connection:existing`). No fingerprint, so no DTLS ([RFC5763] §5): the SDES key protects the
//! stream.

use super::screen::{abs_send_time_of, NegotiatedRdp, ABS_SEND_TIME_OFFER};
use super::*;

fn data_line(s: &Session) -> Option<(usize, &Media)> {
    s.media
        .iter()
        .enumerate()
        .find(|(_, m)| m.kind == "data" && m.port != 0 && m.formats.contains(&127))
}

/// Whether an SDP offers a file transfer's data stream.
pub fn offered(offer: &[u8]) -> bool {
    parse(offer).ok().is_some_and(|s| data_line(&s).is_some())
}

/// Our offer as the sender: `m=data` with our candidates (component 1, the passive one first),
/// key, `sendonly`; with `local.remote_candidates` the final offer after ICE.
pub fn sender_offer(local: &Local, policy: Encryption) -> Result<String, Error> {
    let encrypted = policy != Encryption::Off && local.key.is_some();
    if policy == Encryption::Required && !encrypted {
        return Err(Error::Unencrypted);
    }
    let proto = if encrypted {
        "TCP/RTP/SAVP"
    } else {
        "TCP/RTP/AVP"
    };
    let mut one = local.clone();
    if let Some(ice) = one.ice.as_mut() {
        ice.candidates.retain(|c| c.component == 1);
        ice.candidates
            .sort_by_key(|c| c.transport != crate::Transport::TcpPassive);
    }
    let port = one
        .ice
        .as_ref()
        .and_then(|i| i.candidates.first())
        .map_or(one.rtp_port, |c| c.port);
    let mut out = header(&one);
    out.push_str(&format!("m=data {port} {proto} 127\r\n"));
    transport_attributes(&one, &mut out);
    if encrypted {
        if let Some(k) = &one.key {
            out.push_str(&format!("a=crypto:{}\r\n", k.attribute()));
        }
    }
    out.push_str(if one.remote_candidates.is_empty() {
        "a=setup:passive\r\na=connection:new\r\n"
    } else {
        "a=setup:active\r\na=connection:existing\r\n"
    });
    out.push_str("a=mid:1\r\na=sendonly\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n");
    out.push_str(ABS_SEND_TIME_OFFER);
    Ok(out)
}

/// Our answer as the receiver to a sender's offer (also to its final offer): `m=data` with our
/// candidates of component 1 (only the passive TCP one when there is one, as for RDP:
/// observed in the lab), our key for the offered tag, `recvonly`, the offered extensions; every other
/// line rejected with port 0.
pub fn answer(
    offer: &[u8],
    local: &Local,
    fresh_key: Key,
    policy: Encryption,
) -> Result<(String, NegotiatedRdp), Error> {
    let s = parse(offer)?;
    let (index, m) = data_line(&s).ok_or(Error::Syntax("no data line"))?;
    let offered = keys_of(m).into_iter().next();
    let (my_key, remote_key) = match (offered, policy) {
        (Some(k), Encryption::Required | Encryption::Optional { .. }) => {
            let mut mine = fresh_key;
            mine.tag = k.tag;
            if mine.key == k.key {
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
    let mid = m
        .attr("mid")
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 16 && v.chars().all(|c| c.is_ascii_alphanumeric()));
    let proto = if my_key.is_some() {
        "TCP/RTP/SAVP"
    } else {
        m.proto.as_str()
    };
    let mut section = format!("m=data {} {proto} 127\r\n", local.rtp_port);
    let mut one = local.clone();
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
    section.push_str("a=setup:passive\r\na=connection:existing\r\n");
    if let Some(mid) = mid {
        section.push_str(&format!("a=mid:{mid}\r\n"));
    }
    section.push_str("a=recvonly\r\na=rtpmap:127 x-data/90000\r\na=rtcp-mux\r\n");
    for v in m.attrs("extmap").take(8) {
        let v = v.trim();
        if v.len() <= 160 && v.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            section.push_str(&format!("a=extmap:{v}\r\n"));
        }
    }
    if m.attr("x-bwealgorithm").map(str::trim) == Some("packetpair") {
        section.push_str("a=x-bwealgorithm:packetpair\r\n");
    }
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
            session_id: None,
            abs_send_time: abs_send_time_of(m).map(|(id, _)| id),
        },
    ))
}

/// The receiver's answer to [`sender_offer`]: its data line, key for our tag, ICE and address.
/// A plaintext answer is refused under `Encryption::Required`.
pub fn answer_to_offer(
    answer: &[u8],
    our_key: Option<&Key>,
    policy: Encryption,
) -> Result<NegotiatedRdp, Error> {
    let s = parse(answer)?;
    let (_, m) = data_line(&s).ok_or(Error::Syntax("no data line in the answer"))?;
    let remote_key = match our_key {
        Some(k) => keys_of(m).into_iter().find(|r| r.tag == k.tag),
        None => None,
    };
    if policy == Encryption::Required && remote_key.is_none() {
        return Err(Error::Unencrypted);
    }
    if let (Some(mine), Some(theirs)) = (our_key, &remote_key) {
        if mine.key == theirs.key {
            return Err(Error::Crypto("peer reused our key"));
        }
    }
    let (rtp, _) = endpoints(&s, m)?;
    Ok(NegotiatedRdp {
        remote_key,
        remote_ice: ice_of(&s, m),
        remote_rtp: rtp,
        session_id: None,
        abs_send_time: abs_send_time_of(m).map(|(id, _)| id),
    })
}
