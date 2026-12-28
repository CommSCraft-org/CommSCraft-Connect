//! Commands that need no sign-in: the audio check and the downloads of OpenH264 and the models.

use super::*;

/// `audio-check`: local test of microphone and speaker through the codecs, no network.
/// Plays a 1020 Hz tone for one second, records for three seconds and plays the recording back;
/// all audio goes through encoder and decoder of the chosen codec.
pub(crate) fn audio_check() -> Result<(), String> {
    use commscraft_audio_alsa::{Capture, Config, Playback};
    let mut it = std::env::args().skip(2);
    let mut cfg = Config::default();
    let mut g711 = false;
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--device" => cfg.device = it.next().ok_or("--device needs a name")?,
            "--codec" => match it.next().as_deref() {
                Some("g722") => g711 = false,
                Some("pcma") => g711 = true,
                _ => return Err("--codec g722 or pcma".into()),
            },
            other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    if g711 {
        cfg.rate = 8000;
    }
    let codec_round_trip = |pcm: &[i16],
                            out: &mut Vec<i16>,
                            enc: &mut commscraft_g722::Encoder,
                            dec: &mut commscraft_g722::Decoder| {
        let mut payload = Vec::new();
        if g711 {
            commscraft_g711::Law::Alaw.encode(pcm, &mut payload);
            commscraft_g711::Law::Alaw.decode(&payload, out);
        } else {
            enc.encode(pcm, &mut payload);
            dec.decode(&payload, out);
        }
    };
    let (mut enc, mut dec) = (
        commscraft_g722::Encoder::new(),
        commscraft_g722::Decoder::new(),
    );
    let frame = cfg.frame_samples();
    let frames_per_second = (1000 / cfg.frame_ms) as usize;
    println!(
        "audio device {} at {} Hz, codec {}",
        cfg.device,
        cfg.rate,
        if g711 { "PCMA (G.711)" } else { "G.722" }
    );
    let mut speaker = Playback::open(&cfg).map_err(|e| e.to_string())?;
    println!("1/3 tone (1 s) …");
    let mut out = Vec::new();
    for f in 0..frames_per_second {
        let pcm: Vec<i16> = (0..frame)
            .map(|i| {
                let t = (f * frame + i) as f64 / f64::from(cfg.rate);
                (6000.0 * (2.0 * std::f64::consts::PI * 1020.0 * t).sin()) as i16
            })
            .collect();
        out.clear();
        codec_round_trip(&pcm, &mut out, &mut enc, &mut dec);
        speaker.write(&out).map_err(|e| e.to_string())?;
    }
    speaker.drain().map_err(|e| e.to_string())?;
    println!("2/3 speak now (3 s) …");
    let mut mic = Capture::open(&cfg).map_err(|e| e.to_string())?;
    let mut recording = Vec::new();
    let mut buf = Vec::new();
    let mut peak = 0i16;
    for _ in 0..frames_per_second * 3 {
        mic.read_frame(&mut buf).map_err(|e| e.to_string())?;
        peak = buf.iter().fold(peak, |p, s| p.max(s.saturating_abs()));
        codec_round_trip(&buf, &mut recording, &mut enc, &mut dec);
    }
    drop(mic);
    println!(
        "   input peak {:.1} dBFS",
        20.0 * (f64::from(peak.max(1)) / 32768.0).log10()
    );
    println!("3/3 playback (3 s) …");
    speaker.write(&recording).map_err(|e| e.to_string())?;
    speaker.drain().map_err(|e| e.to_string())?;
    println!("done");
    Ok(())
}

/// `commscraft-connect-cli openh264 [status | install | remove]`: Cisco's OpenH264 binary, which the
/// AppImage and the Windows program use for sending H.264 once downloaded (they carry a stand-in
/// that encodes nothing).
pub(crate) fn openh264_command(args: &[String]) -> Result<(), String> {
    if cfg!(windows) {
        return openh264_beside_program(args);
    }
    use commscraft_client::openh264::{self, Status};
    let dir = openh264::dir().ok_or("no data directory")?;
    let b = openh264::binary().ok_or("Cisco builds no OpenH264 for this machine's architecture")?;
    match args.first().map(String::as_str) {
        None | Some("status") => {
            let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
            let state = match openh264::status_in(&dir, b, &maps) {
                Status::Missing => "not downloaded",
                Status::Installed => "downloaded and checked (used from the next start)",
                Status::Active => "in use",
            };
            println!("Cisco OpenH264 {} in {}: {state}", b.version, dir.display());
            if !openh264::in_appimage() {
                println!("(only the AppImage uses it; packages and the Flatpak have their own H.264 encoder)");
            }
            Ok(())
        }
        Some("install") => {
            let (tls, ua) = start_openh264_download(b)?;
            openh264::install_in(&tls, &dir, b, &ua, &mut |_, _| true)
                .map_err(|e| e.to_string())?;
            println!("installed and checked (SHA-256): restart CommSCraft to use it");
            Ok(())
        }
        Some("remove") => openh264::remove_in(&dir, b).map_err(|e| e.to_string()),
        Some(other) => Err(format!(
            "unknown openh264 command {other}: status, install or remove"
        )),
    }
}

/// Cisco's notice and licence, then the TLS client and the user agent for the download.
fn start_openh264_download(
    b: &commscraft_client::openh264::Binary,
) -> Result<(commscraft_net::TlsClient, String), String> {
    use commscraft_client::openh264;
    println!("{}", openh264::NOTICE);
    println!("licence: {}", openh264::LICENCE_URL);
    println!("downloading {} …", b.url);
    let tls = commscraft_net::TlsClient::new(None).map_err(|e| e.to_string())?;
    Ok((tls, format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"))))
}

/// Windows: Cisco's DLL in the stand-in's place beside the program (the program's FFmpeg loads
/// it from there when the program starts).
fn openh264_beside_program(args: &[String]) -> Result<(), String> {
    use commscraft_client::openh264;
    let dir = openh264::program_dir().ok_or("the program's folder is not known")?;
    let b = openh264::binary().ok_or("Cisco builds no OpenH264 for this machine's architecture")?;
    match args.first().map(String::as_str) {
        None | Some("status") => {
            // The DLL beside the program is the one loaded when it started.
            let state = if openh264::beside_is_cisco(&dir, b) {
                "in use (checked, SHA-256)"
            } else {
                "not downloaded (the stand-in, which encodes nothing, is in use)"
            };
            println!("Cisco OpenH264 {} in {}: {state}", b.version, dir.display());
            Ok(())
        }
        Some("install") => {
            let (tls, ua) = start_openh264_download(b)?;
            openh264::install_beside(&tls, &dir, b, &ua, &mut |_, _| true).map_err(|e| {
                format!(
                    "{e} (the program's folder {} must be writable by you)",
                    dir.display()
                )
            })?;
            println!("installed and checked (SHA-256): restart CommSCraft to use it");
            Ok(())
        }
        Some("remove") => {
            openh264::remove_beside(&dir, b).map_err(|e| e.to_string())?;
            println!("the stand-in is back: restart CommSCraft");
            Ok(())
        }
        Some(other) => Err(format!(
            "unknown openh264 command {other}: status, install or remove"
        )),
    }
}

/// `commscraft-connect-cli models [list | install [NAME …] | remove NAME]`: the local models of this
/// release (setup assistant on the command line). `install` downloads from the model's official
/// source at the manifest's revision and checks every file; without a name all missing or
/// outdated ones.
pub(crate) fn models_command(args: &[String]) -> Result<(), String> {
    use commscraft_client::models::{self, Status};
    let root = models::root().ok_or("no data directory")?;
    match args.first().map(String::as_str) {
        None | Some("list") => {
            println!("local models in {}:", root.display());
            for m in models::MODELS {
                println!(
                    "  {:<10} {:?} – {:.1} GB – {:?} – {} @ {} ({})",
                    m.name,
                    m.function,
                    m.size() as f64 / 1e9,
                    models::status_in(&root, m),
                    m.repo,
                    m.revision.get(..8).unwrap_or(m.revision),
                    m.licence
                );
            }
            Ok(())
        }
        Some("install") => {
            let chosen: Vec<&models::Model> = if args.len() > 1 {
                args.iter()
                    .skip(1)
                    .map(|n| models::model(n).ok_or(format!("no model {n}")))
                    .collect::<Result<_, _>>()?
            } else {
                models::MODELS
                    .iter()
                    .filter(|m| models::status_in(&root, m) != Status::Current)
                    .collect()
            };
            let tls = commscraft_net::TlsClient::new(None).map_err(|e| e.to_string())?;
            let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
            for m in chosen {
                println!("{}: {} from {} …", m.name, m.size(), m.source_url());
                let mut shown = 0u64;
                models::install_in(&tls, &root, m, &ua, &mut |file, done, total| {
                    let pct = done.saturating_mul(100) / total.max(1);
                    if pct >= shown + 5 {
                        shown = pct;
                        println!("  {pct:>3} % ({file})");
                    }
                    true
                })
                .map_err(|e| format!("{}: {e}", m.name))?;
                println!("{}: installed and checked", m.name);
            }
            Ok(())
        }
        Some("remove") => {
            let name = args.get(1).ok_or("models remove NAME")?;
            let m = models::model(name).ok_or(format!("no model {name}"))?;
            models::remove_in(&root, m).map_err(|e| e.to_string())?;
            println!("{name}: removed");
            Ok(())
        }
        Some(other) => Err(format!(
            "unknown: {other} (models list | install [NAME …] | remove NAME)"
        )),
    }
}
