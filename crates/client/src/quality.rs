//! The running call's figures for the user (MCE-03): what RTP/RTCP measured locally – loss and
//! jitter both ways, the round-trip time, the codec, the counters and the media path – rated as
//! good, fair or poor with hints in plain language. Nothing here leaves the device; the quality
//! report to the server ([MS-QoE], function 45) is made elsewhere and stays as it is.
//!
//! The thresholds are a design choice. The delay follows ITU-T G.114 (05/2003) §2: up to 150 ms
//! one way is acceptable for most applications, beyond 400 ms one way it is unacceptable for
//! general network planning – as a round trip about 300 ms and 800 ms (inference: twice the
//! one-way delay). Loss and jitter limits are our own (design): from 3 % loss or 30 ms jitter
//! speech may sound choppy, from 10 % or 60 ms it usually does.

use commscraft_call_media::QualitySnapshot;

/// Loss in parts per million from which the call is fair / poor (design).
pub const LOSS_FAIR_PPM: u32 = 30_000;
/// See [`LOSS_FAIR_PPM`].
pub const LOSS_POOR_PPM: u32 = 100_000;
/// Interarrival jitter in ms from which the call is fair / poor (design).
pub const JITTER_FAIR_MS: u32 = 30;
/// See [`JITTER_FAIR_MS`].
pub const JITTER_POOR_MS: u32 = 60;
/// Round-trip time in ms from which the call is fair / poor (ITU-T G.114 §2, see above).
pub const RTT_FAIR_MS: u32 = 300;
/// See [`RTT_FAIR_MS`].
pub const RTT_POOR_MS: u32 = 800;

/// How good a call is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Good.
    Good,
    /// Fair.
    Fair,
    /// Poor.
    Poor,
}

/// Why the call is not good, or what the user should know about its path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hint {
    /// Packets get lost (either way): speech may sound choppy.
    Loss,
    /// Packets arrive unevenly: speech may sound choppy or late.
    Jitter,
    /// The round trip is long: talking over each other.
    Delay,
    /// Nothing arrived from the other side since the last figures.
    NoAudio,
    /// The media goes over TCP through the relay (UDP blocked): more delay possible.
    TcpRelay,
    /// The media is not encrypted.
    Unencrypted,
}

/// The figures of a running call as the user sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Live {
    /// Loss of what we receive / of what we send (as the other side reports it), ppm.
    pub loss_in_ppm: Option<u32>,
    /// See `loss_in_ppm`.
    pub loss_out_ppm: Option<u32>,
    /// Jitter of what we receive (ms).
    pub jitter_in_ms: Option<u32>,
    /// Jitter of what we send, as the other side reports it (ms).
    pub jitter_out_ms: Option<u32>,
    /// Round trip (ms).
    pub rtt_ms: Option<u32>,
    /// The codec.
    pub codec: &'static str,
    /// Its sample rate.
    pub sample_rate: u32,
    /// RTP packets received.
    pub received: u64,
    /// RTP packets sent.
    pub sent: u64,
    /// Frames concealed.
    pub concealed: u64,
    /// Frames recovered from redundancy.
    pub recovered: u64,
    /// Whether the media go through a relay.
    pub relayed: bool,
    /// Whether the path runs over TCP.
    pub tcp: bool,
    /// Whether the media are encrypted.
    pub encrypted: bool,
    /// Keys from DTLS-SRTP with the peer (SR-85).
    pub dtls_srtp: bool,
    /// The SRTP transform (SR-96).
    pub cipher: Option<&'static str>,
    /// The DTLS key exchange group (SR-97).
    pub key_exchange: Option<&'static str>,
    /// How good the call is.
    pub level: Level,
    /// Why it is not good.
    pub hints: Vec<Hint>,
}

/// The figures from a snapshot, rated; `received_before`: the packets received at the previous
/// figures (to see whether anything arrived since) – `None` while we hold the call.
pub fn live(q: &QualitySnapshot, received_before: Option<u64>) -> Live {
    let a = &q.audio;
    let inbound = a.inbound.as_ref();
    let mut l = Live {
        loss_in_ppm: inbound.and_then(|i| i.loss_now_ppm),
        loss_out_ppm: a.outbound.loss_now_ppm,
        jitter_in_ms: inbound.and_then(|i| i.jitter_now_ms),
        jitter_out_ms: a.outbound.jitter_now_ms,
        rtt_ms: a.outbound.rtt_now_ms,
        codec: a.codec,
        sample_rate: a.sample_rate,
        received: a.stats.received,
        sent: a.stats.sent,
        concealed: a.stats.concealed,
        recovered: a.stats.recovered,
        relayed: q.relayed,
        tcp: q.tcp,
        encrypted: q.encrypted,
        dtls_srtp: q.dtls_srtp,
        cipher: q.cipher,
        key_exchange: q.key_exchange,
        level: Level::Good,
        hints: Vec::new(),
    };
    let (level, hints) = assess(&l, received_before);
    l.level = level;
    l.hints = hints;
    l
}

/// The rating and the hints of the figures.
pub fn assess(l: &Live, received_before: Option<u64>) -> (Level, Vec<Hint>) {
    let rate = |v: Option<u32>, fair: u32, poor: u32| match v {
        Some(x) if x >= poor => Level::Poor,
        Some(x) if x >= fair => Level::Fair,
        _ => Level::Good,
    };
    let loss = rate(l.loss_in_ppm, LOSS_FAIR_PPM, LOSS_POOR_PPM).max(rate(
        l.loss_out_ppm,
        LOSS_FAIR_PPM,
        LOSS_POOR_PPM,
    ));
    let jitter = rate(l.jitter_in_ms, JITTER_FAIR_MS, JITTER_POOR_MS).max(rate(
        l.jitter_out_ms,
        JITTER_FAIR_MS,
        JITTER_POOR_MS,
    ));
    let delay = rate(l.rtt_ms, RTT_FAIR_MS, RTT_POOR_MS);
    // Only after audio arrived: while the call rings nothing can come yet.
    let silent = received_before.is_some_and(|b| b > 0 && l.received <= b);
    let mut hints = Vec::new();
    for (lv, h) in [
        (loss, Hint::Loss),
        (jitter, Hint::Jitter),
        (delay, Hint::Delay),
    ] {
        if lv > Level::Good {
            hints.push(h);
        }
    }
    if silent {
        hints.push(Hint::NoAudio);
    }
    if l.relayed && l.tcp {
        hints.push(Hint::TcpRelay);
    }
    if !l.encrypted {
        hints.push(Hint::Unencrypted);
    }
    let mut level = loss.max(jitter).max(delay);
    if silent {
        level = Level::Poor;
    }
    (level, hints)
}

/// The figures as text lines (the CLI's `/quality`).
pub fn lines(l: &Live) -> Vec<String> {
    let pct = |v: Option<u32>| {
        v.map_or("–".to_string(), |p| {
            format!("{:.1} %", f64::from(p) / 10_000.0)
        })
    };
    let ms = |v: Option<u32>| v.map_or("–".to_string(), |m| format!("{m} ms"));
    let path = match (l.relayed, l.tcp) {
        (true, true) => "relay (TCP)",
        (true, false) => "relay (UDP)",
        (false, true) => "direct (TCP)",
        (false, false) => "direct (UDP)",
    };
    let mut out = vec![
        format!("quality: {:?}", l.level),
        format!(
            "  loss: in {} out {} · jitter: in {} out {} · round trip {}",
            pct(l.loss_in_ppm),
            pct(l.loss_out_ppm),
            ms(l.jitter_in_ms),
            ms(l.jitter_out_ms),
            ms(l.rtt_ms)
        ),
        format!(
            "  {} {} Hz · {} sent, {} received, {} concealed, {} recovered · {path}, {}",
            l.codec,
            l.sample_rate,
            l.sent,
            l.received,
            l.concealed,
            l.recovered,
            match (l.encrypted, l.dtls_srtp, l.cipher) {
                (true, true, c) => format!(
                    "encrypted ({}, DTLS-SRTP, {})",
                    c.unwrap_or("SRTP"),
                    l.key_exchange.unwrap_or("ECDHE")
                ),
                (true, false, c) => format!("encrypted ({}, SDES)", c.unwrap_or("SRTP")),
                _ => "not encrypted".into(),
            }
        ),
    ];
    for h in &l.hints {
        out.push(format!("  hint: {h:?}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Live {
        Live {
            loss_in_ppm: Some(0),
            loss_out_ppm: Some(0),
            jitter_in_ms: Some(5),
            jitter_out_ms: Some(5),
            rtt_ms: Some(40),
            codec: "G722",
            sample_rate: 16000,
            received: 500,
            sent: 500,
            concealed: 0,
            recovered: 0,
            relayed: false,
            tcp: false,
            encrypted: true,
            dtls_srtp: false,
            cipher: None,
            key_exchange: None,
            level: Level::Good,
            hints: Vec::new(),
        }
    }

    /// The limits: below fair is good, from fair fair, from poor poor; the worst figure wins.
    #[test]
    fn thresholds() {
        assert_eq!(assess(&base(), Some(400)), (Level::Good, vec![]));
        let mut l = base();
        l.loss_out_ppm = Some(LOSS_FAIR_PPM);
        assert_eq!(assess(&l, None), (Level::Fair, vec![Hint::Loss]));
        l.loss_in_ppm = Some(LOSS_POOR_PPM);
        assert_eq!(assess(&l, None).0, Level::Poor);
        let mut l = base();
        l.jitter_in_ms = Some(JITTER_FAIR_MS - 1);
        l.rtt_ms = Some(RTT_FAIR_MS);
        assert_eq!(assess(&l, None), (Level::Fair, vec![Hint::Delay]));
        l.jitter_out_ms = Some(JITTER_POOR_MS);
        assert_eq!(
            assess(&l, None),
            (Level::Poor, vec![Hint::Jitter, Hint::Delay])
        );
        // Not yet measured counts as good.
        let mut l = base();
        l.rtt_ms = None;
        l.loss_in_ppm = None;
        assert_eq!(assess(&l, None).0, Level::Good);
    }

    /// Nothing received since the last figures is poor – once audio had arrived (not while the
    /// call rings); the path and encryption give hints only.
    #[test]
    fn silence_and_path() {
        let mut ringing = base();
        ringing.received = 0;
        assert_eq!(assess(&ringing, Some(0)), (Level::Good, vec![]));
        assert_eq!(
            assess(&base(), Some(500)),
            (Level::Poor, vec![Hint::NoAudio])
        );
        let mut l = base();
        l.relayed = true;
        l.tcp = true;
        l.encrypted = false;
        assert_eq!(
            assess(&l, Some(1)),
            (Level::Good, vec![Hint::TcpRelay, Hint::Unencrypted])
        );
        let text = lines(&l).join("\n");
        assert!(text.contains("relay (TCP)") && text.contains("not encrypted"));
        assert!(text.contains("loss: in 0.0 %"));
    }
}
