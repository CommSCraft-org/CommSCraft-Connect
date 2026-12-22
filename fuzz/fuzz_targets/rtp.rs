//! RTP packets, their one-byte header extensions (RFC 8285) and audio level (RFC 6464), RTCP
//! compounds and RTCP feedback.
#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = commscraft_rtp::parse(data);
    let _ = commscraft_rtp::header_extensions(data);
    let _ = commscraft_rtp::audio_level(data, 1);
    let _ = commscraft_rtp::parse_rtcp(data);
    let _ = commscraft_rtp::feedback::parse(data);
});
