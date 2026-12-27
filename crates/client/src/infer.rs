//! The local models in a sandboxed process of their own (plan for #315 and I-22): live captions
//! (Whisper) and their translation (OPUS-MT) no longer run in the client. One helper per client
//! process (`<client> infer-captions`) loads each model once and serves numbered audio streams
//! over a `commscraft-helper-ipc` channel: audio in, text out.
//!
//! Security by design: the model files are parsed in the helper, not in the client that holds
//! the credentials and the network. Before it reads anything it confines itself
//! ([`crate::video_window::Profile::Infer`]): it may read the system's files and the models'
//! directory, nothing else; it can open no socket and start no program. The models are checked
//! against the manifest before they are parsed (issue #316). What it sends back is text,
//! bounded by the channel. A helper that fails is started again with the next audio.

use std::collections::{HashMap, HashSet};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};

use commscraft_captions::{model_dir, model_present, Segmenter, Transcriber};
use commscraft_helper_ipc::{Channel, Message};

/// The helper's command.
pub const COMMAND: &str = "infer-captions";
/// The setting keys.
pub const LANGUAGE: &str = "language";
/// See [`LANGUAGE`].
pub const TRANSLATE: &str = "translate";
/// Messages waiting for the helper's worker (20–100 ms of audio each; design).
const QUEUE: usize = 200;

/// What the worker gets from the channel.
enum Job {
    Audio(u8, u32, Vec<i16>),
    End(u8),
    Config(String, String),
}

/// The helper: reads the channel on standard input into a bounded queue (audio beyond is
/// dropped: the CPU is behind) and transcribes in a worker.
pub fn helper_main() -> i32 {
    let Ok(fd) = std::io::stdin().as_fd().try_clone_to_owned() else {
        return 2;
    };
    let channel = Arc::new(Channel::from_fd(fd));
    // Ends with the client (a parent that is already gone closed the channel: seen below).
    let _ = commscraft_helper_ipc::die_with_parent();
    // The GPU for the models is chosen before the sandbox, which then grants only its device.
    let (gpu, automatic) = compute_gpu();
    let devices = gpu.as_ref().map(|g| g.device_files()).unwrap_or_default();
    // Before any model file is read (issue #144: fail closed).
    if let Err(code) = crate::video_window::confine_infer(&devices) {
        let _ = channel.send(&Message::Notice(
            "captions: the model process cannot be confined".into(),
        ));
        return code;
    }
    let (tx, jobs) = std::sync::mpsc::sync_channel::<Job>(QUEUE);
    let closed = Arc::new(AtomicBool::new(false));
    let reader = {
        let channel = Arc::clone(&channel);
        let closed = Arc::clone(&closed);
        std::thread::spawn(move || {
            read_jobs(&channel, &tx);
            // The client is gone or said goodbye: what is queued is not worked off.
            closed.store(true, Ordering::SeqCst);
        })
    };
    work(&jobs, &channel, &closed, gpu, automatic);
    drop(jobs);
    let _ = reader.join();
    0
}

fn read_jobs(channel: &Channel, tx: &SyncSender<Job>) {
    while let Ok(m) = channel.recv() {
        let job = match m {
            Message::Audio {
                stream,
                rate,
                samples,
            } => {
                // A full queue: dropped (real time; the client also drops when we are behind).
                match tx.try_send(Job::Audio(stream, rate, samples)) {
                    Ok(()) | Err(TrySendError::Full(_)) => continue,
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            Message::StreamEnd { stream } => Job::End(stream),
            Message::Config { key, value } => Job::Config(key, value),
            Message::Close => return,
            _ => continue,
        };
        if tx.send(job).is_err() {
            return;
        }
    }
}

/// The models of the helper, loaded on first use.
struct Models {
    language: Option<String>,
    translate: Option<String>,
    whisper: Option<Result<Transcriber, String>>,
    translators: HashMap<String, Result<commscraft_translate::Translator, String>>,
    /// The GPU for encoder and decoder (I-22), or none: tract on the CPU.
    gpu: Option<commscraft_gpu_select::Gpu>,
    /// The GPU was chosen automatically: compare it with the CPU first.
    automatic: bool,
    /// The opened GPU, shared by captions and translation (opened on first use).
    device: Option<Result<std::sync::Arc<commscraft_gpu_infer::Gpu>, String>>,
}

/// The GPU the models compute on and whether it was chosen automatically:
/// `COMMSCRAFT_MODELS_GPU` = `cpu` (only the CPU), a render node (`renderD129`, always that GPU)
/// or unset/`auto` (the automatic choice; the first utterances then compare it with the CPU,
/// since a weak integrated GPU is slower than tract – measured).
fn compute_gpu() -> (Option<commscraft_gpu_select::Gpu>, bool) {
    use commscraft_gpu_select::{choose, list, Preference, Purpose};
    let preference = match std::env::var("COMMSCRAFT_MODELS_GPU")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("cpu") => Preference::CpuOnly,
        Some(n) if n.starts_with("renderD") => Preference::Node(n.to_string()),
        _ => Preference::Automatic,
    };
    let automatic = preference == Preference::Automatic;
    (choose(&list(), &preference, Purpose::Compute), automatic)
}

/// The Whisper encoder on the GPU (`commscraft-gpu-infer`).
struct GpuEncoder(commscraft_gpu_infer::whisper::Encoder);

impl commscraft_captions::Encode for GpuEncoder {
    fn encode(&self, mel: &[f32], frames: usize) -> Result<Vec<f32>, String> {
        self.0.encode(mel, frames).map_err(|e| e.to_string())
    }
}

/// The translation model on the GPU.
struct GpuTranslator(commscraft_gpu_infer::marian::Translator);

impl commscraft_translate::Compute for GpuTranslator {
    fn begin(&mut self, tokens: &[u32]) -> Result<(), String> {
        self.0.begin(tokens).map_err(|e| e.to_string())
    }

    fn next(&mut self, token: u32) -> Result<Vec<f32>, String> {
        self.0.next(token).map_err(|e| e.to_string())
    }
}

/// The Whisper decoder on the GPU.
struct GpuDecoder(commscraft_gpu_infer::whisper::Decoder);

impl commscraft_captions::Decode for GpuDecoder {
    fn begin(&mut self, features: &[f32], rows: usize) -> Result<(), String> {
        self.0.begin(features, rows).map_err(|e| e.to_string())
    }

    fn next(&mut self, token: u32) -> Result<Vec<f32>, String> {
        self.0.next(token).map_err(|e| e.to_string())
    }
}

fn verbose() -> bool {
    std::env::var_os("COMMSCRAFT_VERBOSE").is_some()
}

/// The longest encoder output the GPU decoder attends to (the full 30 s window).
const MAX_ENCODER_ROWS: usize = 1500;

/// Loads encoder and decoder onto the chosen GPU (one device for both); why not, when it
/// cannot (tract is used then).
fn gpu_whisper(
    device: std::sync::Arc<commscraft_gpu_infer::Gpu>,
    dir: &std::path::Path,
) -> Result<(GpuEncoder, GpuDecoder), String> {
    let name = device.name.clone();
    let encoder = commscraft_gpu_infer::whisper::Encoder::load(
        device.clone(),
        &dir.join("encoder_model.onnx"),
    )
    .map_err(|e| e.to_string())?;
    let decoder = commscraft_gpu_infer::whisper::Decoder::load(
        device,
        &dir.join("decoder_model.onnx"),
        MAX_ENCODER_ROWS,
    )
    .map_err(|e| e.to_string())?;
    if verbose() {
        eprintln!("captions: encoder and decoder compute on {name}");
    }
    Ok((GpuEncoder(encoder), GpuDecoder(decoder)))
}

impl Models {
    /// The chosen GPU, opened once for captions and translation; none: tract on the CPU.
    fn device(&mut self) -> Option<Result<std::sync::Arc<commscraft_gpu_infer::Gpu>, String>> {
        let gpu = self.gpu.as_ref()?;
        let opened = self.device.get_or_insert_with(|| {
            commscraft_gpu_infer::Gpu::open(gpu.pci_address().as_deref())
                .map(std::sync::Arc::new)
                .map_err(|e| e.to_string())
        });
        Some(opened.clone())
    }

    fn whisper(&mut self) -> Result<&mut Transcriber, String> {
        if self.whisper.is_none() {
            let dir = model_dir().ok_or("no data directory")?;
            let loaded = if !model_present(&dir) {
                Err(format!(
                    "the captions model is not set up (in {})",
                    dir.display()
                ))
            } else {
                let checked = if std::env::var_os("COMMSCRAFT_WHISPER_DIR").is_some() {
                    Ok(())
                } else {
                    crate::models::verify("whisper")
                };
                let device = self.device();
                let automatic = self.automatic;
                checked
                    .and_then(|()| {
                        Transcriber::load(&dir, self.language.as_deref()).map_err(|e| e.to_string())
                    })
                    .map(|mut t| {
                        match device.map(|d| d.and_then(|d| gpu_whisper(d, &dir))) {
                            Some(Ok((e, d))) => {
                                t.use_encoder(Box::new(e));
                                t.use_decoder(Box::new(d));
                                if automatic {
                                    t.calibrate();
                                }
                            }
                            Some(Err(e)) if verbose() => {
                                eprintln!("captions: on the CPU ({e})");
                            }
                            _ => {}
                        }
                        t
                    })
            };
            self.whisper = Some(loaded);
        }
        match self.whisper.as_mut() {
            Some(Ok(t)) => Ok(t),
            Some(Err(e)) => Err(e.clone()),
            None => Err("no model".into()),
        }
    }

    /// The caption with its translation below it ("» …"), when one is wanted and possible.
    fn translated(&mut self, text: String, from: Option<String>) -> String {
        let (Some(to), Some(from)) = (self.translate.clone(), from) else {
            return text;
        };
        if to == from {
            return text;
        }
        let pair = format!("{from}-{to}");
        let device = if self.translators.contains_key(&pair) {
            None
        } else {
            self.device()
        };
        let automatic = self.automatic;
        let t = self.translators.entry(pair.clone()).or_insert_with(|| {
            let dir = crate::models::root()
                .map(|r| r.join(format!("opus-mt-{pair}")))
                .ok_or_else(|| "no data directory".to_string())?;
            if !commscraft_translate::model_present(&dir) {
                return Err(format!(
                    "no translation model {from} to {to} (set it up in the setup assistant)"
                ));
            }
            crate::models::verify(&format!("opus-mt-{pair}"))
                .and_then(|()| {
                    commscraft_translate::Translator::load(&dir).map_err(|e| e.to_string())
                })
                .map(|mut t| {
                    match device.map(|d| {
                        d.and_then(|d| {
                            let name = d.name.clone();
                            commscraft_gpu_infer::marian::Translator::load(d, &dir)
                                .map(|g| (g, name))
                                .map_err(|e| e.to_string())
                        })
                    }) {
                        Some(Ok((g, name))) => {
                            t.use_gpu(Box::new(GpuTranslator(g)));
                            if automatic {
                                t.calibrate();
                            }
                            if verbose() {
                                eprintln!("translation {pair}: computes on {name}");
                            }
                        }
                        Some(Err(e)) if verbose() => {
                            eprintln!("translation {pair}: on the CPU ({e})");
                        }
                        _ => {}
                    }
                    t
                })
        });
        match t {
            Ok(t) => {
                let started = std::time::Instant::now();
                let done = t.translate(&text);
                if verbose() {
                    if let Some(choice) = t.choice() {
                        eprintln!("translation: {choice}");
                    }
                    eprintln!("translation: {} ms", started.elapsed().as_millis());
                } else if let Some(choice) = t.choice() {
                    if choice.contains("GPU:") {
                        eprintln!("translation: the GPU failed, {choice}");
                    }
                }
                match done {
                    Ok(tr) if !tr.is_empty() => format!("{text}\n» {tr}"),
                    _ => text,
                }
            }
            Err(e) => format!("{text}\n» ({e})"),
        }
    }
}

fn work(
    jobs: &Receiver<Job>,
    out: &Channel,
    closed: &AtomicBool,
    gpu: Option<commscraft_gpu_select::Gpu>,
    automatic: bool,
) {
    let mut models = Models {
        language: None,
        translate: None,
        whisper: None,
        translators: HashMap::new(),
        gpu,
        automatic,
        device: None,
    };
    let mut streams: HashMap<u8, Segmenter> = HashMap::new();
    // Streams that ended: their queued audio is dropped (stream numbers are not used again
    // while this helper runs).
    let mut ended: HashSet<u8> = HashSet::new();
    let mut reported = false;
    while let Ok(job) = jobs.recv() {
        if closed.load(Ordering::SeqCst) {
            return;
        }
        match job {
            Job::Config(key, value) => {
                let v = (!value.is_empty()).then_some(value);
                if key == LANGUAGE && v != models.language {
                    models.language = v;
                    // Loaded again with the new language on the next use.
                    models.whisper = None;
                } else if key == TRANSLATE {
                    models.translate = v;
                }
            }
            Job::End(stream) => {
                streams.remove(&stream);
                ended.insert(stream);
            }
            Job::Audio(stream, rate, samples) => {
                if ended.contains(&stream) {
                    continue;
                }
                let seg = streams.entry(stream).or_default();
                let Some(utterance) = seg.push(&samples, rate) else {
                    continue;
                };
                let started = std::time::Instant::now();
                let spoken_ms = utterance.len() / 16;
                let text = match models.whisper() {
                    Ok(t) => t
                        .transcribe(&utterance)
                        .map(|text| (text, t.last_language().map(str::to_string)))
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e),
                };
                if let Some(Ok(t)) = models.whisper.as_mut() {
                    if let Some(fault) = t.take_gpu_fault() {
                        eprintln!("captions: the GPU failed, on the CPU from now on ({fault})");
                    }
                    if let Some(choice) = t.take_choice() {
                        if verbose() {
                            eprintln!("captions: compared with the CPU: {choice}");
                        }
                    }
                }
                if verbose() {
                    let (enc, dec) = match models.whisper.as_ref() {
                        Some(Ok(t)) => t.timing(),
                        _ => Default::default(),
                    };
                    eprintln!(
                        "captions: {spoken_ms} ms of speech written out in {} ms (encoder {} ms, decoder {} ms)",
                        started.elapsed().as_millis(),
                        enc.as_millis(),
                        dec.as_millis()
                    );
                }
                let message = match text {
                    Ok((t, _)) if t.is_empty() => continue,
                    Ok((t, lang)) => Message::Text {
                        stream,
                        text: models.translated(t, lang),
                    },
                    // Why there are no captions: told once.
                    Err(e) if !reported => {
                        reported = true;
                        Message::Notice(e)
                    }
                    Err(_) => continue,
                };
                if out.send(&message).is_err() {
                    return;
                }
            }
        }
    }
}

/// Where the texts of a stream go, and whether it is still wanted.
pub(crate) struct Route {
    pub out: std::sync::mpsc::Sender<Result<String, String>>,
    pub live: Box<dyn Fn() -> bool + Send>,
}

/// The client's side: the running helper, its channel and the routes of its streams.
pub(crate) struct Client {
    channel: Arc<Channel>,
    child: std::process::Child,
    routes: Arc<Mutex<HashMap<u8, Route>>>,
    next: u8,
}

impl Client {
    /// Starts the helper and a thread that routes its texts.
    pub fn start() -> Result<Client, String> {
        let (mine, theirs) = Channel::pair().map_err(|e| e.to_string())?;
        let mut command =
            std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
        command
            .arg(COMMAND)
            .env_clear()
            .current_dir("/")
            .stdin(std::process::Stdio::from(theirs.into_fd()))
            .stdout(std::process::Stdio::null());
        // Where the models are, the user's choices about the sandbox and diagnosis.
        for name in [
            "HOME",
            "XDG_DATA_HOME",
            "COMMSCRAFT_WHISPER_DIR",
            "COMMSCRAFT_VIDEO_UNCONFINED",
            "COMMSCRAFT_SECCOMP_LEARN",
            "COMMSCRAFT_VERBOSE",
            "COMMSCRAFT_MODELS_GPU",
        ] {
            if let Some(v) = std::env::var_os(name) {
                command.env(name, v);
            }
        }
        // The GPU drivers would keep shader caches in the home directory, which the sandbox
        // does not allow: off (the kernels compile in well under a second).
        command
            .env("MESA_SHADER_CACHE_DISABLE", "true")
            .env("__GL_SHADER_DISK_CACHE", "0");
        let channel = Arc::new(mine);
        let routes: Arc<Mutex<HashMap<u8, Route>>> = Arc::new(Mutex::new(HashMap::new()));
        // The helper is started from the thread that routes its texts: its end signal
        // (`PR_SET_PDEATHSIG`) follows that thread, which lives as long as the helper's channel.
        let (started_tx, started) = std::sync::mpsc::channel();
        {
            let channel = Arc::clone(&channel);
            let routes = Arc::clone(&routes);
            std::thread::Builder::new()
                .name("captions".into())
                .spawn(move || {
                    let child = command.spawn();
                    let ok = child.is_ok();
                    let _ = started_tx.send(child);
                    if !ok {
                        return;
                    }
                    while let Ok(m) = channel.recv() {
                        let Ok(r) = routes.lock() else {
                            return;
                        };
                        match m {
                            Message::Text { stream, text } => {
                                if let Some(route) = r.get(&stream).filter(|x| (x.live)()) {
                                    let _ = route.out.send(Ok(text));
                                }
                            }
                            Message::Notice(text) => {
                                for route in r.values() {
                                    let _ = route.out.send(Err(text.clone()));
                                }
                            }
                            _ => {}
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
        }
        let child = started
            .recv()
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        Ok(Client {
            channel,
            child,
            routes,
            next: 0,
        })
    }

    /// Whether the helper still runs.
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// A new stream (`None` once all numbers were used: the caller starts a new helper).
    pub fn open(&mut self, route: Route) -> Option<u8> {
        self.next = self.next.checked_add(1)?;
        let stream = self.next;
        self.routes.lock().ok()?.insert(stream, route);
        Some(stream)
    }

    pub fn close(&self, stream: u8) {
        if let Ok(mut r) = self.routes.lock() {
            r.remove(&stream);
        }
        let _ = self.channel.send(&Message::StreamEnd { stream });
    }

    pub fn audio(&self, stream: u8, rate: u32, samples: Vec<i16>) {
        // Not waiting: a full socket (the helper is behind) drops the audio.
        let _ = self.channel.try_send(&Message::Audio {
            stream,
            rate,
            samples,
        });
    }

    pub fn config(&self, key: &str, value: &str) {
        let _ = self.channel.send(&Message::Config {
            key: key.into(),
            value: value.into(),
        });
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.channel.send(&Message::Close);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
