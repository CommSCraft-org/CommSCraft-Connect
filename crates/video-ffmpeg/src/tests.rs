use super::*;
use commscraft_h264uc as uc;

/// A picture with a moving gradient (frame `n`), so the encoder has something to code.
fn gradient(width: u32, height: u32, n: u32) -> Picture {
    let (w, h) = (width as usize, height as usize);
    let mut data = Vec::with_capacity(Picture::i420_len(width, height));
    for y in 0..h {
        for x in 0..w {
            data.push(((x + y + n as usize * 4) % 220 + 16) as u8);
        }
    }
    data.extend(std::iter::repeat_n(128u8, 2 * (w / 2) * (h / 2)));
    Picture {
        width,
        height,
        data,
    }
}

fn mean_abs_diff(a: &Picture, b: &Picture) -> f64 {
    let n = (a.width * a.height) as usize;
    let sum: u64 = a.data[..n]
        .iter()
        .zip(&b.data[..n])
        .map(|(x, y)| u64::from(x.abs_diff(*y)))
        .sum();
    sum as f64 / n as f64
}

fn config() -> EncoderConfig {
    EncoderConfig {
        width: 320,
        height: 240,
        fps: 30,
        bitrate: 400_000,
        idr_interval: 300,
        hardware: false,
        screen: false,
    }
}

fn nal_types(au: &[u8]) -> Vec<u8> {
    uc::split_annex_b(au)
        .unwrap()
        .iter()
        .filter_map(|n| uc::nal_type(n))
        .collect()
}

/// I420 pictures survive the copy into an FFmpeg frame (with stride) and back.
#[test]
fn picture_frame_round_trip() {
    init().unwrap();
    let p = gradient(64, 48, 3);
    let f = to_frame(&p).unwrap();
    assert_eq!(from_frame(&f).unwrap(), p);
    assert!(to_frame(&Picture {
        width: 64,
        height: 48,
        data: vec![0; 10]
    })
    .is_err());
    assert!(to_frame(&Picture::filled(15, 48, 0, 0, 0)).is_err());
    assert!(to_frame(&Picture::filled(4096, 48, 0, 0, 0)).is_err());
}

/// PL-03 with OpenH264 (FFmpeg without GPL parts, as in the AppImage): constrained baseline,
/// SPS and PPS before the first and every requested IDR (Annex B), P slices between, decodable.
/// Runs where FFmpeg has `libopenh264`; the AppImage build sets
/// `COMMSCRAFT_REQUIRE_OPENH264=1` so that it cannot pass by skipping.
#[test]
fn openh264_constrained_baseline() {
    init().unwrap();
    // Missing, or the stand-in without an encoder (the AppImage before Cisco's download).
    let Ok(mut enc) = Encoder::new_software(VideoCodec::H264, "libopenh264", config()) else {
        assert!(
            std::env::var_os("COMMSCRAFT_REQUIRE_OPENH264").is_none(),
            "libopenh264 required but missing"
        );
        return;
    };
    let mut dec = Decoder::new().unwrap();
    let mut aus = Vec::new();
    let mut decoded = 0;
    for n in 0..12 {
        for au in enc.encode(&gradient(320, 240, n), n == 8).unwrap() {
            decoded += dec.decode(&au).unwrap().len();
            aus.push(au);
        }
    }
    assert_constrained_baseline(&aus);
    assert!(decoded >= 10, "decodable: {decoded}");
}

/// The fallback on Windows before Cisco's OpenH264 is there: Windows' own encoder (Media
/// Foundation) gives the same kind of stream – constrained baseline, SPS/PPS before every IDR, an
/// IDR on request – only later: it holds back a few pictures, how many depends on the machine
/// (four on the CI runners, six on a 6-core VM; measured), so 24 pictures are given and at least
/// 12 access units are expected.
#[cfg(windows)]
#[test]
fn media_foundation_constrained_baseline() {
    init().unwrap();
    let mut enc = Encoder::new_software(VideoCodec::H264, "h264_mf", config()).unwrap();
    let mut dec = Decoder::new().unwrap();
    let mut aus = Vec::new();
    let mut decoded = 0;
    for n in 0..24 {
        for au in enc.encode(&gradient(320, 240, n), n == 6).unwrap() {
            decoded += dec.decode(&au).unwrap().len();
            aus.push(au);
        }
    }
    eprintln!(
        "Media Foundation: {} access units for 24 pictures",
        aus.len()
    );
    assert!(aus.len() >= 12, "{} access units", aus.len());
    assert_constrained_baseline(&aus);
    assert!(decoded >= 8, "decodable: {decoded}");
}

/// PL-03 for 12 pictures with an IDR requested at the 9th: the first access unit is an IDR with
/// SPS and PPS (Annex B), SPS profile_idc 66 with constraint_set1 (constrained baseline), two
/// IDRs each with its SPS, P slices between.
fn assert_constrained_baseline(aus: &[Vec<u8>]) {
    let first = nal_types(aus.first().unwrap());
    assert!(
        first.contains(&7) && first.contains(&8) && first.contains(&5),
        "{first:?}"
    );
    let sps = uc::split_annex_b(aus.first().unwrap())
        .unwrap()
        .into_iter()
        .find(|n| uc::nal_type(n) == Some(7))
        .unwrap()
        .to_vec();
    assert_eq!(sps[1], 66);
    assert!(sps[2] & 0x40 != 0, "constraint_set1_flag");
    let idrs: Vec<_> = aus.iter().filter(|a| nal_types(a).contains(&5)).collect();
    assert_eq!(idrs.len(), 2, "the first picture and the requested one");
    assert!(
        idrs.iter().all(|a| nal_types(a).contains(&7)),
        "SPS before every IDR"
    );
    assert!(
        aus.iter().any(|a| nal_types(a).contains(&1)),
        "P slices between"
    );
}

/// PL-03: libx264 in constrained baseline – the first access unit is an IDR with SPS and
/// PPS (Annex B), later ones are not, until an IDR is requested; decoding gives back pictures
/// close to the originals.
#[test]
fn encode_decode_round_trip() {
    init().unwrap();
    let mut enc = Encoder::new(config()).unwrap();
    let mut dec = Decoder::new().unwrap();
    let mut decoded = Vec::new();
    let mut aus = Vec::new();
    for n in 0..12 {
        let pic = gradient(320, 240, n);
        for au in enc.encode(&pic, n == 8).unwrap() {
            for d in dec.decode(&au).unwrap() {
                decoded.push((pic.clone(), d));
            }
            aus.push(au);
        }
    }
    assert!(
        aus.len() >= 10,
        "zero latency: about one access unit per picture, got {} for 12",
        aus.len()
    );
    assert_constrained_baseline(&aus);
    assert!(!decoded.is_empty());
    for (orig, got) in &decoded {
        assert_eq!((got.width, got.height), (320, 240));
        assert!(mean_abs_diff(orig, got) < 6.0);
    }
}

/// The whole send/receive path without network: encoder → h264uc packetizer → depacketizer →
/// decoder.
#[test]
fn through_the_payload_format() {
    init().unwrap();
    let mut enc = Encoder::new(config()).unwrap();
    let layout = uc::StreamLayout::full(vec![uc::LayerDescription {
        coded_width: 320,
        coded_height: 240,
        display_width: 320,
        display_height: 240,
        bitrate: 400_000,
        fps_idx: 4,
        layer_type: 0,
        prid: 0,
        constrained_baseline: true,
    }])
    .unwrap();
    let mut pk = uc::Packetizer::new(1200, 0, layout).unwrap();
    let mut dp = uc::Depacketizer::new();
    let mut dec = Decoder::new().unwrap();
    let (mut seq, mut pictures) = (7u16, 0);
    for n in 0..6u32 {
        for au in enc.encode(&gradient(320, 240, n), false).unwrap() {
            for p in pk.packetize(&au).unwrap() {
                for out in dp.push(uc::RtpIn {
                    seq,
                    timestamp: n * 3000,
                    marker: p.marker,
                    payload: &p.data,
                }) {
                    match out {
                        uc::Output::AccessUnit { data, .. } => {
                            assert_eq!(
                                uc::split_annex_b(&data).unwrap(),
                                uc::split_annex_b(&au).unwrap(),
                                "the NAL units come back unchanged"
                            );
                            pictures += dec.decode(&data).unwrap().len();
                        }
                        uc::Output::Lost { .. } => panic!("nothing is lost here"),
                    }
                }
                seq = seq.wrapping_add(1);
            }
        }
    }
    assert!(pictures >= 5, "{pictures} pictures of 6");
}

/// Hostile decoder input: garbage and truncated access units give an error or nothing, never a
/// panic; oversized input is refused before FFmpeg.
#[test]
fn decoder_hostile_input() {
    init().unwrap();
    let mut dec = Decoder::new().unwrap();
    for junk in [
        vec![0u8; 0],
        vec![0, 0, 0, 1, 0x65, 0xff, 0xff, 0xff],
        vec![0, 0, 1, 0x67, 0x42],
        (0..5000u32).map(|i| (i * 31 % 256) as u8).collect(),
    ] {
        let _ = dec.decode(&junk);
    }
    assert_eq!(
        dec.decode(&vec![0; MAX_ACCESS_UNIT + 1]),
        Err(Error::TooLarge)
    );
}

/// Encoder parameter bounds and a picture of the wrong size.
#[test]
fn encoder_bounds() {
    init().unwrap();
    let bad = |f: fn(&mut EncoderConfig)| {
        let mut c = config();
        f(&mut c);
        Encoder::new(c).is_err()
    };
    assert!(bad(|c| c.fps = 0));
    assert!(bad(|c| c.bitrate = 10));
    assert!(bad(|c| c.width = 4000));
    assert!(bad(|c| c.idr_interval = 0));
    let mut enc = Encoder::new(config()).unwrap();
    assert!(enc.encode(&gradient(160, 120, 0), false).is_err());
    assert!(Camera::open("/etc/passwd", 640, 480, 30).is_err());
}

/// The camera of the machine (only with COMMSCRAFT_CAMERA=/dev/videoN; not in CI).
#[test]
fn camera_delivers_pictures() {
    let Ok(device) = std::env::var("COMMSCRAFT_CAMERA") else {
        return;
    };
    init().unwrap();
    let mut cam = Camera::open(&device, 640, 480, 30).unwrap();
    let mut enc = Encoder::new(EncoderConfig {
        width: 640,
        height: 480,
        ..config()
    })
    .unwrap();
    for _ in 0..10 {
        let p = cam.next_picture().unwrap();
        assert_eq!(p.data.len(), Picture::i420_len(640, 480));
        enc.encode(&p, false).unwrap();
    }
}

/// With `hardware` the GPU encodes if a VA-API device works (skipped otherwise); the
/// result is the same kind of stream – constrained baseline, IDR first and on request, SPS/PPS
/// with every IDR – and decodes like the software one.
#[test]
fn vaapi_encoder_when_available() {
    init().unwrap();
    let mut enc = Encoder::new(EncoderConfig {
        hardware: true,
        ..config()
    })
    .unwrap();
    eprintln!("encoder backend: {:?}", enc.backend());
    if enc.backend() == Backend::Software {
        return; // no VA-API here (CI): the fallback is what the user gets
    }
    let mut dec = Decoder::new().unwrap();
    let mut aus = Vec::new();
    let mut decoded = 0;
    for n in 0..12 {
        for au in enc.encode(&gradient(320, 240, n), n == 8).unwrap() {
            decoded += dec.decode(&au).unwrap().len();
            aus.push(au);
        }
    }
    assert!(aus.len() >= 10);
    let first = nal_types(aus.first().unwrap());
    assert!(
        first.contains(&7) && first.contains(&8) && first.contains(&5),
        "{first:?}"
    );
    let sps = uc::split_annex_b(aus.first().unwrap())
        .unwrap()
        .into_iter()
        .find(|n| uc::nal_type(n) == Some(7))
        .unwrap()
        .to_vec();
    assert_eq!(sps[1], 66, "baseline profile_idc");
    assert!(sps[2] & 0x40 != 0, "constraint_set1_flag");
    let idrs: Vec<usize> = aus
        .iter()
        .enumerate()
        .filter(|(_, a)| nal_types(a).contains(&5))
        .map(|(i, _)| i)
        .collect();
    assert!(idrs.len() >= 2, "IDR first and on request: {idrs:?}");
    for i in &idrs {
        assert!(nal_types(&aus[*i]).contains(&7), "SPS with every IDR");
    }
    assert!(decoded >= 10);
}

/// CPU load of the two paths (manual: `cargo test -p commscraft-video-ffmpeg encode_load --
/// --ignored` with COMMSCRAFT_HW=1 or 0, timed from outside).
#[test]
#[ignore]
fn encode_load() {
    init().unwrap();
    let hardware = std::env::var("COMMSCRAFT_HW").is_ok_and(|v| v == "1");
    let mut enc = Encoder::new(EncoderConfig {
        width: 1280,
        height: 720,
        bitrate: 1_500_000,
        hardware,
        ..config()
    })
    .unwrap();
    eprintln!("encoder backend: {:?}", enc.backend());
    let pictures: Vec<Picture> = (0..30).map(|n| gradient(1280, 720, n)).collect();
    for n in 0..300 {
        enc.encode(&pictures[n % 30], false).unwrap();
    }
}

/// NV12 to I420: the chroma planes are separated, the strides of the frame do not leak in.
#[test]
fn nv12_to_i420() {
    let mut f = ff::frame::Video::new(ff::format::Pixel::NV12, 16, 16);
    let stride = f.stride(0);
    for (i, b) in f.data_mut(0).iter_mut().enumerate() {
        *b = if i % stride < 16 { 10 } else { 99 };
    }
    let stride = f.stride(1);
    for (i, b) in f.data_mut(1).iter_mut().enumerate() {
        *b = match (i % stride < 16, i % 2) {
            (false, _) => 99,
            (true, 0) => 20,
            (true, _) => 30,
        };
    }
    let p = from_nv12(&f).unwrap();
    assert_eq!(p.data.len(), Picture::i420_len(16, 16));
    assert!(p.data[..256].iter().all(|b| *b == 10));
    assert!(p.data[256..320].iter().all(|b| *b == 20));
    assert!(p.data[320..384].iter().all(|b| *b == 30));
    let other = ff::frame::Video::new(ff::format::Pixel::YUV420P, 16, 16);
    assert!(from_nv12(&other).is_err());
}

/// Decoding on the GPU where a device exists gives the same pictures as on the CPU, also at a
/// height that is cropped from the coded size; without a device the CPU decodes.
#[test]
fn hardware_decoder_when_available() {
    init().unwrap();
    let mut enc = Encoder::new(EncoderConfig {
        width: 640,
        height: 360,
        ..config()
    })
    .unwrap();
    let mut gpu = Decoder::with_hardware(true).unwrap();
    let mut cpu = Decoder::new().unwrap();
    let (mut compared, mut used_gpu) = (0, false);
    let mut from_gpu = std::collections::VecDeque::new();
    let mut from_cpu = std::collections::VecDeque::new();
    for n in 0..30 {
        for au in enc.encode(&gradient(640, 360, n), n == 0).unwrap() {
            from_gpu.extend(gpu.decode(&au).unwrap());
            used_gpu |= gpu.backend() == Backend::Vaapi;
            from_cpu.extend(cpu.decode(&au).unwrap());
        }
        while let (Some(g), Some(c)) = (from_gpu.front(), from_cpu.front()) {
            assert_eq!((g.width, g.height), (640, 360));
            assert!(mean_abs_diff(g, c) < 2.0, "{}", mean_abs_diff(g, c));
            compared += 1;
            from_gpu.pop_front();
            from_cpu.pop_front();
        }
    }
    eprintln!("decoded on the GPU: {used_gpu}, compared {compared}");
    assert!(compared >= 10);
}

/// A stream of failures moves a GPU decoder to the CPU for good, and it still decodes.
#[test]
fn hardware_decoder_gives_up_on_bad_input() {
    init().unwrap();
    let mut dec = Decoder::with_hardware(true).unwrap();
    let junk = [0, 0, 0, 1, 0x65, 0xff, 0xff, 0xff];
    dec.errors = MAX_GPU_ERRORS - 1;
    dec.resizes = MAX_GPU_RESIZES;
    let _ = dec.decode(&junk);
    assert!(!dec.gpu);
    assert_eq!(dec.backend(), Backend::Software);
    let mut enc = Encoder::new(config()).unwrap();
    let mut decoded = 0;
    for n in 0..10 {
        for au in enc.encode(&gradient(320, 240, n), n == 0).unwrap() {
            decoded += dec.decode(&au).unwrap().len();
        }
    }
    assert!(decoded > 0);
}

/// The CPU time of this process so far, in clock ticks (user and system).
fn cpu_ticks() -> u64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let after = stat.rsplit(')').next().unwrap();
    let f: Vec<&str> = after.split_whitespace().collect();
    f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap()
}

/// CPU and wall time of decoding 720p with fine detail, all of it on this side of the test (not a
/// regular test; `cargo test --release decode_load -- --ignored --nocapture`, COMMSCRAFT_HW=1 or 0).
#[test]
#[ignore]
fn decode_load() {
    init().unwrap();
    let hardware = std::env::var("COMMSCRAFT_HW").is_ok_and(|v| v == "1");
    let big = std::env::var("COMMSCRAFT_1080").is_ok();
    let (w, h) = if big { (1920u32, 1080u32) } else { (1280, 720) };
    let mut enc = Encoder::new(EncoderConfig {
        width: w,
        height: h,
        bitrate: if big { 6_000_000 } else { 3_000_000 },
        ..config()
    })
    .unwrap();
    // Texture that moves: much harder to code than the gradient.
    let mut seed = 1u32;
    let texture: Vec<u8> = (0..(w * h * 2))
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect();
    let mut units = Vec::new();
    for n in 0..120u32 {
        let mut p = Picture::filled(w, h, 128, 128, 128);
        let shift = (n * 4) as usize;
        let (y, _) = p.data.split_at_mut((w * h) as usize);
        y.copy_from_slice(&texture[shift..shift + (w * h) as usize]);
        units.extend(enc.encode(&p, n == 0).unwrap());
    }
    let mut dec = Decoder::with_hardware(hardware).unwrap();
    let (cpu, wall) = (cpu_ticks(), std::time::Instant::now());
    let mut pictures = 0;
    for _ in 0..3 {
        for au in &units {
            pictures += dec.decode(au).unwrap().len();
        }
    }
    eprintln!(
        "decoder backend {:?}: {pictures} pictures, {:?}, {} CPU ticks",
        dec.backend(),
        wall.elapsed(),
        cpu_ticks() - cpu
    );
}

/// Where the time of GPU decoding goes: decoding alone, then download, then the conversion (not a
/// regular test).
#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn decode_phases() {
    init().unwrap();
    let big = std::env::var("COMMSCRAFT_1080").is_ok();
    let (w, h) = if big { (1920u32, 1080u32) } else { (1280, 720) };
    let mut enc = Encoder::new(EncoderConfig {
        width: w,
        height: h,
        bitrate: if big { 6_000_000 } else { 3_000_000 },
        ..config()
    })
    .unwrap();
    let mut seed = 1u32;
    let texture: Vec<u8> = (0..(w * h * 2))
        .map(|_| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        })
        .collect();
    let mut units = Vec::new();
    for n in 0..120u32 {
        let mut p = Picture::filled(w, h, 128, 128, 128);
        let shift = (n * 4) as usize;
        let (y, _) = p.data.split_at_mut((w * h) as usize);
        y.copy_from_slice(&texture[shift..shift + (w * h) as usize]);
        units.extend(enc.encode(&p, n == 0).unwrap());
    }
    for phase in ["decode only", "decode+download", "decode+download+convert"] {
        let mut dec = open_decoder(VideoCodec::H264, true).unwrap();
        let (cpu, wall) = (cpu_ticks(), std::time::Instant::now());
        let (mut n, mut hw) = (0, 0);
        let mut frame = ff::frame::Video::empty();
        for _ in 0..3 {
            for au in &units {
                dec.send_packet(&ff::Packet::copy(au)).unwrap();
                while dec.receive_frame(&mut frame).is_ok() {
                    n += 1;
                    if frame.format() != ff::format::Pixel::VAAPI {
                        continue;
                    }
                    hw += 1;
                    if phase != "decode only" {
                        let sw = hw::download(&frame).unwrap();
                        if phase == "decode+download+convert" {
                            from_nv12(&sw).unwrap();
                        }
                    }
                }
            }
        }
        eprintln!(
            "{phase}: {n} pictures ({hw} on the GPU), {:?}, {} CPU ticks",
            wall.elapsed(),
            cpu_ticks() - cpu
        );
    }
}

/// A GPU encoder changing size and bit rate next to a GPU decoder of another stream, as in a
/// meeting. Not a regular test: in one process (`COMMSCRAFT_STRESS_ROLE` unset) this hangs the
/// video engine of an integrated AMD GPU with VCN 4 within seconds. With `encoder` and `decoder` in
/// two processes it does not: that is why the decoder has a process of its own.
#[test]
#[ignore]
fn gpu_encoder_changing_next_to_a_decoder() {
    use std::sync::mpsc;
    init().unwrap();
    let var = |n: &str| std::env::var(n).unwrap_or_default();
    let seconds: u64 = var("COMMSCRAFT_SECONDS").parse().unwrap_or(30);
    let role = var("COMMSCRAFT_STRESS_ROLE");
    let (dec_gpu, enc_gpu) = (role != "encoder", role != "decoder");
    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(8);
    let decoder = std::thread::spawn(move || {
        let mut dec = Decoder::with_hardware(dec_gpu).unwrap();
        let mut held = std::collections::VecDeque::new();
        let (mut pictures, mut gpu) = (0u64, 0u64);
        while let Ok(au) = rx.recv() {
            for d in dec.decode_to_surfaces(&au).unwrap_or_default() {
                pictures += 1;
                gpu += u64::from(dec.backend() == Backend::Vaapi);
                // As the window: a few pictures stay in use.
                held.push_back(d);
                if held.len() > 3 {
                    held.pop_front();
                }
            }
        }
        (pictures, gpu)
    });
    let start = std::time::Instant::now();
    let sizes = [(320, 180), (640, 480), (640, 360), (320, 240)];
    let mut stream = Encoder::new(EncoderConfig {
        width: 320,
        height: 180,
        ..config()
    })
    .unwrap();
    let (mut changes, mut frame, mut on_gpu) = (0u32, 0u32, 0u32);
    while start.elapsed().as_secs() < seconds {
        let (w, h) = sizes[changes as usize % sizes.len()];
        changes += 1;
        let mut enc = Encoder::new(EncoderConfig {
            width: w,
            height: h,
            bitrate: 300_000 + changes % 50 * 7_000,
            hardware: enc_gpu,
            ..config()
        })
        .unwrap();
        on_gpu += u32::from(enc.backend() == Backend::Vaapi);
        let picture = gradient(w, h, frame);
        for n in 0..12 {
            frame += 1;
            enc.encode(&picture, n == 0).unwrap();
            for au in stream
                .encode(&gradient(320, 180, frame), frame == 1)
                .unwrap()
            {
                tx.send(au).unwrap();
            }
            std::thread::sleep(std::time::Duration::from_millis(16));
        }
    }
    drop(tx);
    let (pictures, gpu) = decoder.join().unwrap();
    eprintln!("changes {changes} ({on_gpu} on the GPU), pictures {pictures} ({gpu} on the GPU)");
}

/// Function 43: a BGRx screen frame (with a padded stride) becomes I420 of the wanted size;
/// white stays white, a short buffer is refused.
#[test]
fn screen_frame_to_i420() {
    init().unwrap();
    let (w, h, stride) = (64u32, 36u32, 64 * 4 + 16);
    let data = vec![255u8; (stride * h) as usize];
    let mut c = RgbConverter::new((32, 18)).unwrap();
    let p = c.convert(w, h, stride, Rgb4::Bgrx, &data).unwrap();
    assert_eq!((p.width, p.height), (32, 18));
    assert_eq!(p.data.len(), Picture::i420_len(32, 18));
    assert!(p.data[0] > 230, "white luma: {}", p.data[0]);
    assert!(c.convert(w, h, stride, Rgb4::Bgrx, &data[..100]).is_err());
}

/// A YUYV camera frame from PipeWire (camera portal, issue #257) becomes I420 of the size asked.
#[test]
fn camera_yuyv_frame_to_i420() {
    init().unwrap();
    let (w, h) = (64u32, 48u32);
    let stride = w * 2;
    let data: Vec<u8> = (0..stride * h)
        .map(|i| if i % 2 == 0 { 200 } else { 128 })
        .collect();
    let mut c = RgbConverter::new((32, 24)).unwrap();
    let p = c.convert(w, h, stride, Rgb4::Yuyv, &data).unwrap();
    assert_eq!((p.width, p.height), (32, 24));
    assert!(c.convert(63, h, stride, Rgb4::Yuyv, &data).is_err());
}

/// One entry per camera (index 0), named by the USB interface, else the product, else V4L2;
/// infrared cameras are left out.
#[test]
fn cameras_from_sysfs() {
    let root = std::env::temp_dir().join(format!("cs-v4l-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let node = |n: u32, index: &str, interface: Option<&str>, product: Option<&str>, name: &str| {
        let d = root.join(format!("video{n}"));
        let dev = d.join("device");
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(d.join("index"), format!("{index}\n")).unwrap();
        std::fs::write(d.join("name"), format!("{name}\n")).unwrap();
        if let Some(i) = interface {
            std::fs::write(dev.join("interface"), format!("{i}\n")).unwrap();
        }
        if let Some(p) = product {
            std::fs::write(d.join("product"), format!("{p}\n")).unwrap();
            // `device/../product` resolves to the node directory here.
        }
    };
    node(
        0,
        "0",
        Some("Lenovo Performance RGB Camera"),
        None,
        "Lenovo Performance Camera: Leno",
    );
    node(1, "1", Some("Lenovo Performance RGB Camera"), None, "meta");
    node(
        2,
        "0",
        Some("Lenovo Performance IR Camera"),
        None,
        "Lenovo Performance Camera: Leno",
    );
    node(10, "0", None, None, "Virtual\u{1b}Cam");
    let list = cameras_in(&root);
    let got: Vec<(&str, &str)> = list
        .iter()
        .map(|c| (c.path.as_str(), c.label.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("/dev/video0", "Lenovo Performance RGB Camera"),
            ("/dev/video10", "VirtualCam"),
        ]
    );
    assert!(cameras_in(&root.join("missing")).is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

/// SR-110: a camera name reaches DirectShow only as `video=NAME`; names that could change that
/// form (also bidi and format characters, which could make it pass for another camera) are refused
/// and not listed, infrared cameras and repeated names are left out.
#[test]
fn dshow_camera_names_are_checked() {
    let mut opts = ff::Dictionary::new();
    assert_eq!(
        dshow::input("HD Pro Webcam C920", &mut opts).unwrap(),
        ("video=HD Pro Webcam C920".to_string(), "dshow")
    );
    assert_eq!(opts.get("pixel_format"), Some("yuyv422"));
    for bad in [
        "",
        " Cam",
        "Cam ",
        "Cam:audio=Mic",
        "Cam\"x",
        "Cam\u{1b}",
        "Cam\u{202E}lanretnI",
        "Cam\u{200B}",
        "Cam\u{2066}x",
        &"x".repeat(129),
    ] {
        assert_eq!(
            dshow::input(bad, &mut opts),
            Err(Error::BadParameter("camera device")),
            "{bad:?}"
        );
    }
    let list = dshow::listed(
        [
            "Integrated Camera",
            "Integrated IR Camera",
            "Cam:audio=Mic",
            "Integrated Camera",
            "USB Video Device",
        ]
        .map(String::from),
    );
    let got: Vec<(&str, &str)> = list
        .iter()
        .map(|c| (c.path.as_str(), c.label.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("Integrated Camera", "Integrated Camera"),
            ("USB Video Device", "USB Video Device")
        ]
    );
    assert_eq!(
        dshow::listed((0..40).map(|n| format!("Cam {n}"))).len(),
        MAX_CAMERAS
    );
}

/// SR-110: FFmpeg has its DirectShow input; a camera that is not there fails with an error (the
/// CI runner has no camera), and Windows' list holds only names DirectShow may be given.
#[cfg(windows)]
#[test]
fn dshow_camera_absent_is_an_error() {
    init().unwrap();
    assert!(ff::device::input::video().any(|f| f.name() == "dshow"));
    assert!(matches!(
        Camera::open("CommSCraft absent camera", 640, 480, 30),
        Err(Error::NoCamera(_))
    ));
    assert_eq!(
        Camera::open("Cam:audio=Mic", 640, 480, 30).err(),
        Some(Error::BadParameter("camera device"))
    );
    for c in cameras() {
        assert!(dshow::name_ok(&c.path), "{c:?}");
    }
}

/// Cameras opened from several threads at once do not crash the process (FFmpeg's DirectShow
/// input crashed when two threads opened it together); each open of an absent camera fails.
#[cfg(windows)]
#[test]
fn dshow_opens_from_several_threads() {
    init().unwrap();
    let threads: Vec<_> = (0..4)
        .map(|n| {
            std::thread::spawn(move || {
                for i in 0..5 {
                    let name = format!("CommSCraft absent camera {n} {i}");
                    assert!(Camera::open(&name, 640, 480, 30).is_err());
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
}

/// An open that cannot get the DirectShow lock (another open or close stuck in a driver) gives
/// up after the bound instead of waiting for ever.
#[cfg(windows)]
#[test]
fn a_stuck_directshow_open_does_not_block_others_for_good() {
    init().unwrap();
    let held = dshow::open_guard().unwrap();
    let started = std::time::Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tx.send(Camera::open("CommSCraft absent camera", 640, 480, 30).err())
            .unwrap();
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(60)).unwrap();
    drop(held);
    assert_eq!(
        got,
        Some(Error::NoCamera(
            "another camera is still being opened".into()
        ))
    );
    assert!(started.elapsed() >= std::time::Duration::from_secs(9));
}

/// The camera list comes back on a thread that opened a camera through DirectShow (it once
/// waited there for ever; it is now bounded, whatever Windows does).
#[cfg(windows)]
#[test]
fn the_camera_list_returns_after_a_directshow_open() {
    init().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for i in 0..10 {
            let _ = Camera::open(&format!("CommSCraft absent camera {i}"), 640, 480, 30);
            let _ = cameras();
        }
        tx.send(()).unwrap();
    });
    assert!(
        rx.recv_timeout(std::time::Duration::from_secs(120)).is_ok(),
        "the camera list did not return"
    );
}

/// Opus through the system's FFmpeg: a tone survives encode → decode at 48 kHz, frames are
/// 20 ms, wrong sizes and oversized or empty payloads are refused.
#[test]
fn opus_round_trip() {
    init().unwrap();
    if !opus::available() {
        // The Windows build sets COMMSCRAFT_REQUIRE_OPUS=1 so that this cannot pass by skipping.
        assert!(
            std::env::var_os("COMMSCRAFT_REQUIRE_OPUS").is_none(),
            "libopus required but missing"
        );
        eprintln!("no libopus in this FFmpeg");
        return;
    }
    let mut enc = opus::OpusEncoder::new().unwrap();
    let mut dec = opus::OpusDecoder::new().unwrap();
    assert!(enc.encode(&[0; 100]).is_err());
    let mut energy = 0.0;
    let mut packets = 0;
    for f in 0..50usize {
        let pcm: Vec<i16> = (0..opus::FRAME)
            .map(|i| {
                let t = (f * opus::FRAME + i) as f64 / 48_000.0;
                (8000.0 * (2.0 * std::f64::consts::PI * 440.0 * t).sin()) as i16
            })
            .collect();
        let p = enc.encode(&pcm).unwrap();
        if p.is_empty() {
            continue;
        }
        packets += 1;
        assert!(p.len() < 400, "{} octets at 32 kbit/s", p.len());
        let out = dec.decode(&p).unwrap();
        assert_eq!(out.len(), opus::FRAME);
        if f > 10 {
            energy += out.iter().map(|&s| f64::from(s).powi(2)).sum::<f64>();
        }
    }
    assert!(packets >= 48, "{packets}");
    assert!(
        energy / (39.0 * opus::FRAME as f64) > 1e6,
        "the tone arrives"
    );
    // A constant rate (RFC 6562 §5): a tone, silence and noise give packets of one size.
    let mut sizes = std::collections::BTreeSet::new();
    let mut seed = 1u32;
    for f in 0..60usize {
        let pcm: Vec<i16> = (0..opus::FRAME)
            .map(|i| match f / 20 {
                0 => 0,
                1 => (8000.0 * (i as f64 / 9.0).sin()) as i16,
                _ => {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    (seed >> 16) as i16
                }
            })
            .collect();
        let p = enc.encode(&pcm).unwrap();
        if !p.is_empty() {
            sizes.insert(p.len());
        }
    }
    assert_eq!(sizes.len(), 1, "{sizes:?}");
    assert!(dec.decode(&[]).is_err());
    assert!(dec.decode(&vec![0u8; opus::MAX_PAYLOAD + 1]).is_err());
    // Garbage is an error or a frame, never a panic.
    let _ = dec.decode(&[0xff; 40]);
}

/// VP9 and AV1 on the CPU (and AV1 on the GPU where VA-API can): a packet for every picture
/// (real time, no look-ahead), the first and every requested one a key frame, and the decoder
/// gets the picture back through the RTP payload format.
#[test]
fn vp9_and_av1_round_trip() {
    use commscraft_video_payload as vp;
    init().unwrap();
    // A screen in AV1 stays on the CPU (SVT-AV1's screen content tools) even when the GPU
    // is allowed.
    for (codec, pcodec, hardware, screen) in [
        (VideoCodec::Vp9, vp::Codec::Vp9, false, false),
        (VideoCodec::Av1, vp::Codec::Av1, false, false),
        (VideoCodec::Av1, vp::Codec::Av1, true, false),
        (VideoCodec::Av1, vp::Codec::Av1, true, true),
    ] {
        if !video_codec_available(codec) {
            eprintln!("{codec:?}: not in this FFmpeg");
            continue;
        }
        let mut enc = match Encoder::for_codec(
            codec,
            EncoderConfig {
                width: 320,
                height: 240,
                fps: 30,
                bitrate: 300_000,
                idr_interval: 300,
                hardware,
                screen,
            },
        ) {
            Ok(e) => e,
            Err(e) if hardware && !screen => {
                eprintln!("{codec:?} on the GPU: {e:?}");
                continue;
            }
            Err(e) => panic!("{codec:?}: {e:?}"),
        };
        assert_eq!(enc.codec(), codec);
        if screen && screen_av1_available() {
            assert_eq!(enc.backend(), Backend::Software, "a screen on the CPU");
        }
        let mut dec = Decoder::for_codec(codec, false).unwrap();
        let mut packetizer = vp::Packetizer::new(pcodec, 1200, 1).unwrap();
        let mut depacketizer = vp::Depacketizer::new(pcodec);
        let mut seq = 0u16;
        let (mut units, mut keys, mut pictures) = (0, Vec::new(), 0);
        let mut last = None;
        for n in 0..30u32 {
            let src = gradient(320, 240, n);
            let out = enc.encode(&src, n == 20).unwrap();
            assert!(out.len() <= 1, "{codec:?}: one unit per picture");
            for unit in out {
                let key = vp::is_key(pcodec, &unit);
                if key {
                    keys.push(units);
                }
                units += 1;
                for p in packetizer.packetize(&unit, key).unwrap() {
                    for o in depacketizer.push(seq, n * 3000, p.marker, &p.payload) {
                        if let vp::Output::Frame { data, .. } = o {
                            for pic in dec.decode(&data).unwrap() {
                                assert_eq!((pic.width, pic.height), (320, 240));
                                pictures += 1;
                                last = Some((pic, src.clone()));
                            }
                        }
                    }
                    seq = seq.wrapping_add(1);
                }
            }
        }
        assert!(
            units >= 28,
            "{codec:?} {hardware}: {units} units for 30 pictures"
        );
        assert_eq!(keys.first(), Some(&0), "{codec:?}: starts with a key frame");
        assert!(
            keys.len() >= 2,
            "{codec:?} {hardware}: the requested key frame {keys:?}"
        );
        assert!(pictures >= 25, "{codec:?}: {pictures} pictures decoded");
        let (got, sent) = last.unwrap();
        assert!(
            mean_abs_diff(&got, &sent) < 25.0,
            "{codec:?}: picture similar"
        );
    }
}

/// The screen bound (a shared screen, the desktop on Windows): up to 7680 × 4352, nothing
/// empty.
#[test]
fn screen_pictures_are_bounded() {
    assert!(screen_size_ok(1920, 1080) && screen_size_ok(7680, 4352));
    assert!(!screen_size_ok(0, 1080) && !screen_size_ok(1920, 0));
    assert!(!screen_size_ok(7681, 1080) && !screen_size_ok(1920, 4353));
}

/// Whether this process has a desktop to capture: GDI gives a session's screen only to a
/// session a user signed in to, not to a service's or one signed in by key (as over SSH), where
/// FFmpeg's GDI input cannot take a picture (it opens but fails to capture). On the CI runners (`CI` set) there must be one.
#[cfg(windows)]
fn has_desktop() -> bool {
    init().unwrap();
    if std::env::var_os("CI").is_some() {
        return true;
    }
    let picture = ScreenGrab::open(5).and_then(|mut g| g.next_picture(|_, _| Some((320, 180))));
    match picture {
        Err(Error::Ffmpeg(e)) => {
            eprintln!("left out: no desktop to capture in this session ({e})");
            false
        }
        _ => true,
    }
}

/// SR-112: one area of the desktop (a monitor) is captured at its own size; an area beyond the
/// bound or outside the desktop is refused.
#[cfg(windows)]
#[test]
fn an_area_of_the_desktop_is_captured() {
    if !has_desktop() {
        return;
    }
    init().unwrap();
    assert!(matches!(
        ScreenGrab::open_with(5, Some((0, 0, 0, 100))),
        Err(Error::BadParameter(_))
    ));
    assert!(matches!(
        ScreenGrab::open_with(5, Some((0, 0, 100_000, 100))),
        Err(Error::BadParameter(_))
    ));
    assert!(ScreenGrab::open_with(5, Some((1_000_000, 0, 64, 64))).is_err());
    let mut grab = ScreenGrab::open_with(5, Some((0, 0, 200, 100))).unwrap();
    let mut area = (0, 0);
    let p = grab
        .next_picture(|w, h| {
            area = (w, h);
            Some((160, 80))
        })
        .unwrap()
        .unwrap();
    assert_eq!(area, (200, 100));
    assert_eq!((p.width, p.height), (160, 80));
}

/// SR-112: FFmpeg has its GDI input on Windows and captures the desktop within the bound as I420
/// of the size asked for; a rate outside the bounds and a target beyond the encoder's are
/// refused.
#[cfg(windows)]
#[test]
fn the_desktop_is_captured() {
    if !has_desktop() {
        return;
    }
    init().unwrap();
    assert!(matches!(ScreenGrab::open(0), Err(Error::BadParameter(_))));
    assert!(matches!(ScreenGrab::open(31), Err(Error::BadParameter(_))));
    let mut grab = ScreenGrab::open(5).unwrap();
    let mut desktop = (0, 0);
    let p = grab
        .next_picture(|w, h| {
            desktop = (w, h);
            Some((320, 180))
        })
        .unwrap()
        .unwrap();
    assert!(screen_size_ok(desktop.0, desktop.1), "{desktop:?}");
    assert_eq!((p.width, p.height), (320, 180));
    assert_eq!(p.data.len(), Picture::i420_len(320, 180));
    // A picture not wanted is let go; a target the encoder cannot take is refused.
    assert!(grab.next_picture(|_, _| None).unwrap().is_none());
    assert!(matches!(
        grab.next_picture(|_, _| Some((3840, 2160))),
        Err(Error::BadParameter(_))
    ));
}
