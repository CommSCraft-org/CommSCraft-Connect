//! Live captions computed on the device (MCE-04, beyond Windows parity): what is said in a call
//! is written out with OpenAI's Whisper, run by tract (pure Rust, on the CPU, matrix products
//! on all cores). The model is not bundled and never downloaded: the user places the ONNX export
//! of a Whisper checkpoint (`config.json`, `tokenizer.json`, `encoder_model.onnx`,
//! `decoder_model.onnx`, `decoder_with_past_model.onnx`, e.g. onnx-community/whisper-small) in a
//! directory; without them captions are unavailable. Nothing leaves the device and nothing is
//! kept: the text is only shown.
//!
//! Speed (design, measured with whisper-small): the encoder sees the utterance and a margin,
//! at least [`MIN_WINDOW_FRAMES`], instead of the export's fixed 30 s – its positional table is
//! cut to the window, one optimised encoder per window size in steps of [`WINDOW_STEP`] – and
//! the decoder keeps its key/value cache between tokens.
//!
//! The parts: [`Segmenter`] cuts the call audio into utterances (speech followed by a pause, at
//! most [`MAX_SEGMENT_S`] seconds); [`Transcriber`] turns one utterance into text (log-mel
//! spectrogram, encoder, greedy decoding); [`Vocabulary`] turns the token IDs back into text
//! (byte-level BPE as in GPT-2, read from `tokenizer.json`).

#![warn(missing_docs)]

pub mod mel;
pub mod segment;
pub mod vocab;

pub use segment::Segmenter;
pub use vocab::Vocabulary;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use tract_onnx::prelude::*;

/// The longest utterance given to the model at once (design; Whisper sees 30 s windows).
pub const MAX_SEGMENT_S: usize = 12;
/// The most tokens decoded for one utterance (Whisper's text context is 448; design).
const MAX_TOKENS: usize = 160;
/// Whisper's audio parameters (OpenAI's `audio.py`): 16 kHz, 400-point FFT, hop 160 (10 ms), a
/// 30 s window of 3000 frames.
pub const SAMPLE_RATE: usize = 16_000;
const N_FFT: usize = 400;
const HOP: usize = 160;
const FULL_WINDOW: usize = 3000;
/// The smallest encoder window (frames; 10 s – shorter ones cost words, measured; design).
pub const MIN_WINDOW_FRAMES: usize = 1000;
/// Window sizes come in steps of 2 s (frames), so that few encoders are built.
pub const WINDOW_STEP: usize = 200;
/// Whisper's limit for "no speech" (OpenAI's `transcribe.py`).
const NO_SPEECH_THRESHOLD: f32 = 0.6;
const FILES: [&str; 5] = [
    "config.json",
    "tokenizer.json",
    "encoder_model.onnx",
    "decoder_model.onnx",
    "decoder_with_past_model.onnx",
];

/// Why captions cannot be made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A model file is missing or unreadable.
    Missing(String),
    /// The model files are not a Whisper checkpoint we can use.
    Model(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Missing(e) => write!(f, "model files: {e}"),
            Error::Model(e) => write!(f, "model: {e}"),
        }
    }
}

fn model_err(e: impl std::fmt::Display) -> Error {
    Error::Model(e.to_string())
}

/// Where the user places the model: `$XDG_DATA_HOME/CommSCraft-Connect/models/whisper` (in the Flatpak
/// the sandbox's data directory), or `COMMSCRAFT_WHISPER_DIR`.
pub fn model_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("COMMSCRAFT_WHISPER_DIR") {
        return Some(PathBuf::from(d));
    }
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    Some(data.join("CommSCraft/models/whisper"))
}

/// Whether the model files are in place (cheap; the files are read when captions start).
pub fn model_present(dir: &Path) -> bool {
    FILES.iter().all(|f| dir.join(f).is_file())
}

type Plan = std::sync::Arc<TypedRunnableModel>;

/// What the model's `config.json` says about its shape.
#[derive(Debug, Clone, Copy)]
struct Shape {
    n_mels: usize,
    d_model: usize,
    layers: usize,
    heads: usize,
}

/// Another way to run the encoder (the GPU, I-22): the log-mel spectrogram (`n_mels` rows of
/// `frames` values) in, `frames / 2` rows of the model width out.
pub trait Encode: Send {
    /// The encoder output for `frames` mel frames.
    fn encode(&self, mel: &[f32], frames: usize) -> Result<Vec<f32>, String>;
}

/// Another way to run the decoder (the GPU, I-22), one token per step.
pub trait Decode: Send {
    /// Starts an utterance with the encoder output (`rows` rows of the model width).
    fn begin(&mut self, features: &[f32], rows: usize) -> Result<(), String>;
    /// Feeds the next token; the logits for the token after it.
    fn next(&mut self, token: u32) -> Result<Vec<f32>, String>;
}

/// The comparison of GPU and CPU on the first utterances (automatic choice, I-22): the first
/// utterance with text warms the GPU up, the second is timed on the GPU, the third on the CPU;
/// then encoder and decoder each keep the faster side.
#[derive(Default)]
struct Calibration {
    /// Utterances with text so far.
    seen: u32,
    /// The GPU's encoder ms per frame and decoder ms per token.
    gpu: Option<(f64, f64)>,
}

/// Fewer tokens than this say too little about the decoder's speed.
const CALIBRATION_MIN_TOKENS: usize = 3;

/// One Whisper model, ready to transcribe utterances (16 kHz mono).
pub struct Transcriber {
    /// The GPU-or-CPU comparison while it runs.
    calibration: Option<Calibration>,
    /// What the comparison chose (told once, diagnosis).
    choice: Option<String>,
    /// The decoder on the GPU, when one is set; tract is the fallback.
    decoder: Option<Box<dyn Decode>>,
    /// The encoder on the GPU, when one is set; tract is the fallback.
    gpu: Option<Box<dyn Encode>>,
    /// Why the GPU encoder was given up (told once by the caller).
    gpu_fault: Option<String>,
    /// How long the last utterance took in the encoder and the decoder (diagnosis).
    timing: (std::time::Duration, std::time::Duration),
    shape: Shape,
    /// The encoder as loaded (its positional table is cut per window size).
    encoder: InferenceModel,
    /// The encoder table's node.
    positions: usize,
    encoders: BTreeMap<usize, Plan>,
    first: Plan,
    step: Plan,
    filters: Vec<f32>,
    vocab: Vocabulary,
    language: Option<u32>,
    /// The language of the last utterance ("de", "en", …).
    last_language: Option<String>,
}

fn load_onnx(path: &Path) -> Result<InferenceModel, Error> {
    if !path.is_file() {
        return Err(Error::Missing(path.display().to_string()));
    }
    tract_onnx::onnx()
        .with_ignore_output_shapes(true)
        .with_ignore_value_info(true)
        .model_for_path(path)
        .map_err(model_err)
}

impl Transcriber {
    /// Loads the model from `dir`; `language` like "de" or "en", or `None` to detect it.
    pub fn load(dir: &Path, language: Option<&str>) -> Result<Self, Error> {
        // The matrix products on all cores (the rayon pool; tract is single-threaded otherwise).
        tract_linalg::multithread::set_default_executor(
            tract_linalg::multithread::Executor::RayonGlobal,
        );
        let read = |name: &str, max: u64| -> Result<Vec<u8>, Error> {
            let p = dir.join(name);
            let len = std::fs::metadata(&p)
                .map_err(|e| Error::Missing(format!("{name}: {e}")))?
                .len();
            if len > max {
                return Err(Error::Model(format!("{name} is too large")));
            }
            std::fs::read(&p).map_err(|e| Error::Missing(format!("{name}: {e}")))
        };
        let config: serde_json::Value =
            serde_json::from_slice(&read("config.json", 1_000_000)?).map_err(model_err)?;
        let num = |k: &str| {
            config
                .get(k)
                .and_then(|v| v.as_u64())
                .and_then(|v| usize::try_from(v).ok())
                .filter(|v| (1..=8192).contains(v))
                .ok_or_else(|| Error::Model(format!("config.json: {k}")))
        };
        let shape = Shape {
            n_mels: num("num_mel_bins")?,
            d_model: num("d_model")?,
            layers: num("decoder_layers")?,
            heads: num("decoder_attention_heads")?,
        };
        if !shape.d_model.is_multiple_of(shape.heads) {
            return Err(Error::Model("config.json: heads".into()));
        }
        let vocab = Vocabulary::from_json(&read("tokenizer.json", 50_000_000)?)?;
        let encoder = load_onnx(&dir.join("encoder_model.onnx"))?;
        let positions = encoder
            .nodes()
            .iter()
            .find(|n| {
                n.op_as::<tract_hir::ops::konst::Const>()
                    .is_some_and(|c| c.val().shape() == [FULL_WINDOW / 2, shape.d_model])
            })
            .map(|n| n.id)
            .ok_or(Error::Model("encoder: no positional table".into()))?;
        let first = Self::first_plan(&dir.join("decoder_model.onnx"), shape)?;
        let step = Self::step_plan(&dir.join("decoder_with_past_model.onnx"), shape)?;
        let language = match language {
            Some(l) => Some(
                vocab
                    .id(&format!("<|{l}|>"))
                    .ok_or_else(|| Error::Model(format!("no language token for {l}")))?,
            ),
            None => None,
        };
        Ok(Transcriber {
            calibration: None,
            choice: None,
            decoder: None,
            gpu: None,
            gpu_fault: None,
            timing: Default::default(),
            shape,
            encoder,
            positions,
            encoders: BTreeMap::new(),
            first,
            step,
            filters: mel::filters(SAMPLE_RATE, N_FFT, shape.n_mels),
            vocab,
            language,
            last_language: None,
        })
    }

    /// The decoder's first step: the prompt and the encoder states, all keys and values out.
    fn first_plan(path: &Path, s: Shape) -> Result<Plan, Error> {
        let mut m = load_onnx(path)?;
        let (t, e) = (m.symbols.sym("T"), m.symbols.sym("E"));
        m.set_input_fact(0, i64::fact([1.to_dim(), t.to_dim()]).into())
            .and_then(|_| {
                m.set_input_fact(
                    1,
                    f32::fact([1.to_dim(), e.to_dim(), s.d_model.to_dim()]).into(),
                )
            })
            .map_err(model_err)?;
        m.into_optimized()
            .and_then(|m| m.into_runnable())
            .map_err(model_err)
    }

    /// The decoder's further steps: one token and the cached keys and values.
    fn step_plan(path: &Path, s: Shape) -> Result<Plan, Error> {
        let mut m = load_onnx(path)?;
        let (p, e) = (m.symbols.sym("P"), m.symbols.sym("E"));
        let hd = s.d_model / s.heads;
        m.set_input_fact(0, i64::fact([1usize, 1]).into())
            .map_err(model_err)?;
        for l in 0..s.layers {
            for k in 0..4 {
                let seq = if k < 2 { p.to_dim() } else { e.to_dim() };
                m.set_input_fact(
                    1 + l * 4 + k,
                    f32::fact([1.to_dim(), s.heads.to_dim(), seq, hd.to_dim()]).into(),
                )
                .map_err(model_err)?;
            }
        }
        m.into_optimized()
            .and_then(|m| m.into_runnable())
            .map_err(model_err)
    }

    /// The encoder for a window of `frames` (its positional table cut to `frames / 2`).
    fn encoder_for(&mut self, frames: usize) -> Result<Plan, Error> {
        if let Some(p) = self.encoders.get(&frames) {
            return Ok(p.clone());
        }
        let mut m = self.encoder.clone();
        let full = m
            .node(self.positions)
            .op_as::<tract_hir::ops::konst::Const>()
            .ok_or(Error::Model("encoder: positional table".into()))?
            .val()
            .clone();
        let cut = full.slice(0, 0, frames / 2).map_err(model_err)?;
        let fact = InferenceFact::from(cut.clone());
        m.node_mut(self.positions).op =
            Box::new(tract_hir::ops::konst::Const::new(cut.into_arc_tensor()).map_err(model_err)?);
        m.set_outlet_fact(OutletId::new(self.positions, 0), fact)
            .and_then(|_| m.set_input_fact(0, f32::fact([1, self.shape.n_mels, frames]).into()))
            .map_err(model_err)?;
        let plan = m
            .into_optimized()
            .and_then(|m| m.into_runnable())
            .map_err(model_err)?;
        self.encoders.insert(frames, plan.clone());
        Ok(plan)
    }

    /// Runs the encoder on the GPU instead of tract (its output is checked against tract by
    /// the GPU crate's tests).
    pub fn use_encoder(&mut self, e: Box<dyn Encode>) {
        self.gpu = Some(e);
    }

    /// Compares GPU and CPU on the first utterances and keeps the faster side for the encoder
    /// and the decoder each (call after `use_encoder`/`use_decoder`).
    pub fn calibrate(&mut self) {
        self.calibration = Some(Calibration::default());
    }

    /// What the comparison chose, once.
    pub fn take_choice(&mut self) -> Option<String> {
        self.choice.take()
    }

    /// One utterance timed: the encoder's run (without building a plan) for `frames`, the
    /// decoder for `tokens`, and whether each ran on the GPU.
    fn calibrated(
        &mut self,
        enc: std::time::Duration,
        frames: usize,
        dec: std::time::Duration,
        tokens: usize,
        on_gpu: (bool, bool),
    ) {
        let Some(c) = self.calibration.as_mut() else {
            return;
        };
        if tokens < CALIBRATION_MIN_TOKENS || frames == 0 {
            return;
        }
        let per_frame = enc.as_secs_f64() * 1e3 / frames as f64;
        let per_token = dec.as_secs_f64() * 1e3 / tokens as f64;
        c.seen += 1;
        match c.seen {
            1 => {}
            2 => c.gpu = Some((per_frame, per_token)),
            _ => {
                let Some((ge, gd)) = c.gpu else {
                    self.calibration = None;
                    return;
                };
                let mut said = Vec::new();
                if self.gpu.is_some() && !on_gpu.0 {
                    let keep = ge < per_frame;
                    said.push(format!(
                        "encoder {} (GPU {ge:.3} ms/frame, CPU {per_frame:.3})",
                        if keep { "on the GPU" } else { "on the CPU" }
                    ));
                    if !keep {
                        self.gpu = None;
                    }
                }
                if self.decoder.is_some() && !on_gpu.1 {
                    let keep = gd < per_token;
                    said.push(format!(
                        "decoder {} (GPU {gd:.1} ms/token, CPU {per_token:.1})",
                        if keep { "on the GPU" } else { "on the CPU" }
                    ));
                    if !keep {
                        self.decoder = None;
                    }
                }
                self.choice = Some(said.join(", "));
                self.calibration = None;
            }
        }
    }

    /// Whether this utterance is the CPU's turn in the comparison.
    fn measuring_cpu(&self) -> bool {
        self.calibration.as_ref().is_some_and(|c| c.seen == 2)
    }

    /// Runs the decoder through `d` (the GPU) from now on.
    pub fn use_decoder(&mut self, d: Box<dyn Decode>) {
        self.decoder = Some(d);
    }

    /// Whether the decoder runs on the GPU.
    pub fn decoder_on_gpu(&self) -> bool {
        self.decoder.is_some()
    }

    /// How long the last utterance took: spectrogram and encoder, then the decoder.
    pub fn timing(&self) -> (std::time::Duration, std::time::Duration) {
        self.timing
    }

    /// Whether the encoder runs on the GPU.
    pub fn on_gpu(&self) -> bool {
        self.gpu.is_some()
    }

    /// Why the GPU encoder was given up, once.
    pub fn take_gpu_fault(&mut self) -> Option<String> {
        self.gpu_fault.take()
    }

    /// The GPU's features as tract's tensor; on any fault the GPU is given up for tract.
    fn encode_on_gpu(&mut self, mel: &[f32], frames: usize) -> Option<TValue> {
        let gpu = self.gpu.as_ref()?;
        let rows = frames / 2;
        let result = gpu.encode(mel, frames).and_then(|v| {
            let width = v.len().checked_div(rows).unwrap_or(0);
            if width == 0 || width * rows != v.len() {
                return Err("unexpected encoder output".to_string());
            }
            tract_ndarray::Array3::from_shape_vec((1, rows, width), v).map_err(|e| e.to_string())
        });
        match result {
            Ok(a) => Some(Tensor::from(a).into()),
            Err(e) => {
                self.gpu = None;
                self.gpu_fault = Some(e);
                None
            }
        }
    }

    fn token(&self, t: &str) -> Result<u32, Error> {
        self.vocab
            .id(t)
            .ok_or_else(|| Error::Model(format!("no token {t}")))
    }

    /// The window for an utterance of `samples`: the utterance and one second, at least
    /// [`MIN_WINDOW_FRAMES`], in steps of [`WINDOW_STEP`], at most 30 s.
    pub fn window(samples: usize) -> usize {
        (samples / HOP + 100)
            .max(MIN_WINDOW_FRAMES)
            .div_ceil(WINDOW_STEP)
            .saturating_mul(WINDOW_STEP)
            .min(FULL_WINDOW)
    }

    /// The text of one utterance (16 kHz mono, -1 … 1); empty when the model hears no speech.
    pub fn transcribe(&mut self, pcm: &[f32]) -> Result<String, Error> {
        let pcm = pcm
            .get(..pcm.len().min(MAX_SEGMENT_S * SAMPLE_RATE))
            .unwrap_or_default();
        let frames = Self::window(pcm.len());
        let mut padded = pcm.to_vec();
        padded.resize(frames * HOP, 0.0);
        let n_mels = self.shape.n_mels;
        let started = std::time::Instant::now();
        let mel = mel::log_mel(&padded, &self.filters, N_FFT, HOP, n_mels);
        let cpu_turn = self.measuring_cpu();
        let mut enc_run = std::time::Instant::now();
        let on_gpu = if cpu_turn {
            None
        } else {
            self.encode_on_gpu(&mel, frames)
        };
        let encoder_on_gpu = on_gpu.is_some();
        let input: Tensor = tract_ndarray::Array3::from_shape_vec((1, n_mels, frames), mel)
            .map_err(model_err)?
            .into();
        let mut enc_time = enc_run.elapsed();
        let features = match on_gpu {
            Some(f) => f,
            None => {
                let plan = self.encoder_for(frames)?;
                enc_run = std::time::Instant::now();
                let out = plan
                    .run(tvec!(input.into()))
                    .map_err(model_err)?
                    .into_iter()
                    .next()
                    .ok_or(Error::Model("encoder: no output".into()))?;
                enc_time = enc_run.elapsed();
                out
            }
        };
        let encoded = started.elapsed();
        let sot = self.token("<|startoftranscript|>")?;
        let eot = self.token("<|endoftext|>")?;
        if self.decoder.is_some() && !cpu_turn {
            match self.decode_on_gpu(&features, sot, eot) {
                Ok(text) => {
                    self.timing = (encoded, started.elapsed().saturating_sub(encoded));
                    let tokens = text.as_ref().map_or(0, Vec::len);
                    self.calibrated(
                        enc_time,
                        frames,
                        self.timing.1,
                        tokens,
                        (encoder_on_gpu, true),
                    );
                    return Ok(text
                        .map(|t| without_annotations(&self.vocab.decode(&t)))
                        .unwrap_or_default());
                }
                Err(e) => {
                    // Given up for tract, this utterance included.
                    self.decoder = None;
                    self.gpu_fault = Some(e);
                }
            }
        }
        let language = match self.language {
            Some(l) => l,
            None => self.detect_language(&features, sot)?,
        };
        self.last_language = self.vocab.language_code(language);
        let mut tokens: Vec<i64> = vec![
            i64::from(sot),
            i64::from(language),
            i64::from(self.token("<|transcribe|>")?),
            i64::from(self.token("<|notimestamps|>")?),
        ];
        let prompt = tokens.len();
        let ids: Tensor = tract_ndarray::Array2::from_shape_vec((1, prompt), tokens.clone())
            .map_err(model_err)?
            .into();
        let out = self
            .first
            .run(tvec!(ids.into(), features.clone()))
            .map_err(model_err)?;
        // No speech: the probability of the no-speech token right after the start token.
        if let Some(ns) = ["<|nospeech|>", "<|nocaptions|>"]
            .iter()
            .find_map(|t| self.vocab.id(t))
        {
            let p = softmax_at(logits_at(&out, 0)?, ns as usize);
            if p > NO_SPEECH_THRESHOLD {
                return Ok(String::new());
            }
        }
        let mut suppressed = vec![false; self.vocab.len()];
        for t in self.vocab.special_ids().filter(|&t| t != eot) {
            if let Some(s) = suppressed.get_mut(t as usize) {
                *s = true;
            }
        }
        let mut next = best(logits_at(&out, prompt - 1)?, &suppressed);
        let layers = self.shape.layers;
        // The caches: per layer the decoder's key and value (growing) and the encoder's (fixed).
        let mut own: Vec<TValue> = Vec::with_capacity(2 * layers);
        let mut cross: Vec<TValue> = Vec::with_capacity(2 * layers);
        for l in 0..layers {
            for k in 0..4 {
                let v = out
                    .get(1 + l * 4 + k)
                    .cloned()
                    .ok_or(Error::Model("decoder: missing cache output".into()))?;
                if k < 2 {
                    own.push(v);
                } else {
                    cross.push(v);
                }
            }
        }
        while next != eot && tokens.len() < prompt + MAX_TOKENS {
            tokens.push(i64::from(next));
            let ids: Tensor = tract_ndarray::Array2::from_shape_vec((1, 1), vec![i64::from(next)])
                .map_err(model_err)?
                .into();
            let mut inputs: TVec<TValue> = tvec!(ids.into());
            // Per layer: the decoder's key and value, then the encoder's.
            for (o, c) in own.as_chunks::<2>().0.iter().zip(cross.as_chunks::<2>().0) {
                inputs.extend(o.iter().cloned());
                inputs.extend(c.iter().cloned());
            }
            let out = self.step.run(inputs).map_err(model_err)?;
            next = best(logits_at(&out, 0)?, &suppressed);
            for (i, slot) in own.iter_mut().enumerate() {
                *slot = out
                    .get(1 + i)
                    .cloned()
                    .ok_or(Error::Model("decoder: missing cache output".into()))?;
            }
        }
        let text: Vec<u32> = tokens
            .get(prompt..)
            .unwrap_or_default()
            .iter()
            .filter_map(|&t| u32::try_from(t).ok())
            .collect();
        self.timing = (encoded, started.elapsed().saturating_sub(encoded));
        self.calibrated(
            enc_time,
            frames,
            self.timing.1,
            text.len(),
            (encoder_on_gpu, false),
        );
        Ok(without_annotations(&self.vocab.decode(&text)))
    }

    /// Greedy decoding on the GPU: the text's tokens, or `None` when the model hears no speech.
    /// Same steps as the tract path: the start token's logits give the language (unless set)
    /// and the no-speech probability, then the prompt, then one token at a time.
    fn decode_on_gpu(
        &mut self,
        features: &TValue,
        sot: u32,
        eot: u32,
    ) -> Result<Option<Vec<u32>>, String> {
        let transcribe = self.token("<|transcribe|>").map_err(|e| e.to_string())?;
        let no_timestamps = self.token("<|notimestamps|>").map_err(|e| e.to_string())?;
        let no_speech = ["<|nospeech|>", "<|nocaptions|>"]
            .iter()
            .find_map(|t| self.vocab.id(t));
        let view = features
            .to_plain_array_view::<f32>()
            .map_err(|e| e.to_string())?;
        let rows = match view.shape() {
            [1, rows, width] if *width == self.shape.d_model => *rows,
            _ => return Err("unexpected encoder output".into()),
        };
        let flat: Vec<f32> = view.iter().copied().collect();
        let langs: Vec<u32> = self.vocab.language_ids().collect();
        let mut suppressed = vec![false; self.vocab.len()];
        for t in self.vocab.special_ids().filter(|&t| t != eot) {
            if let Some(s) = suppressed.get_mut(t as usize) {
                *s = true;
            }
        }
        let fixed = self.language;
        let dec = self.decoder.as_mut().ok_or("no GPU decoder")?;
        dec.begin(&flat, rows)?;
        let first = dec.next(sot)?;
        let language = match fixed {
            Some(l) => l,
            None => langs
                .iter()
                .copied()
                .max_by(|a, b| {
                    let v = |t: &u32| first.get(*t as usize).copied().unwrap_or(f32::MIN);
                    v(a).total_cmp(&v(b))
                })
                .ok_or("no language tokens")?,
        };
        if let Some(ns) = no_speech {
            if softmax_at(first, ns as usize) > NO_SPEECH_THRESHOLD {
                self.last_language = self.vocab.language_code(language);
                return Ok(None);
            }
        }
        dec.next(language)?;
        dec.next(transcribe)?;
        let mut next = best(dec.next(no_timestamps)?, &suppressed);
        let mut text = Vec::new();
        while next != eot && text.len() < MAX_TOKENS {
            text.push(next);
            next = best(dec.next(next)?, &suppressed);
        }
        self.last_language = self.vocab.language_code(language);
        Ok(Some(text))
    }

    /// The language of the last utterance ("de", "en", …): set, or as detected.
    pub fn last_language(&self) -> Option<&str> {
        self.last_language.as_deref()
    }

    /// The most likely language token after the start token.
    fn detect_language(&self, features: &TValue, sot: u32) -> Result<u32, Error> {
        let langs: Vec<u32> = self.vocab.language_ids().collect();
        let ids: Tensor = tract_ndarray::Array2::from_shape_vec((1, 1), vec![i64::from(sot)])
            .map_err(model_err)?
            .into();
        let out = self
            .first
            .run(tvec!(ids.into(), features.clone()))
            .map_err(model_err)?;
        let logits = logits_at(&out, 0)?;
        langs
            .iter()
            .copied()
            .max_by(|a, b| {
                let v = |t: &u32| logits.get(*t as usize).copied().unwrap_or(f32::MIN);
                v(a).total_cmp(&v(b))
            })
            .ok_or(Error::Model("no language tokens".into()))
    }
}

/// The text without Whisper's descriptions of sounds – "[Klicken]", "[Musik]", "(Lachen)",
/// "*Applaus*" – which are not speech (observed in the lab: "[Klicken]" for a click). Bracketed parts
/// are removed, a line of nothing else becomes empty; whitespace is tidied.
pub fn without_annotations(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut close: Option<char> = None;
    for c in text.chars() {
        match (close, c) {
            (None, '[') => close = Some(']'),
            (None, '(') => close = Some(')'),
            (Some(end), c) if c == end => close = None,
            (Some(_), _) => {}
            (None, c) => out.push(c),
        }
    }
    // A bracket that never closes: keep the text as it was (it may be speech).
    if close.is_some() {
        out = text.to_string();
    }
    // "*Applaus*" as a whole line.
    let t = out.trim();
    if t.len() > 2 && t.starts_with('*') && t.ends_with('*') && !t[1..t.len() - 1].contains('*') {
        return String::new();
    }
    let words: Vec<&str> = out.split_whitespace().collect();
    let joined = words.join(" ");
    // Nothing but punctuation left: no caption.
    if joined.chars().all(|c| !c.is_alphanumeric()) {
        return String::new();
    }
    joined
        .replace(" ,", ",")
        .replace(" .", ".")
        .replace(" !", "!")
        .replace(" ?", "?")
}

/// The logits of position `pos` of the first output (1 × positions × vocabulary).
fn logits_at(out: &TVec<TValue>, pos: usize) -> Result<Vec<f32>, Error> {
    let view = out
        .first()
        .ok_or(Error::Model("decoder: no output".into()))?
        .to_plain_array_view::<f32>()
        .map_err(model_err)?;
    if view.ndim() != 3 || view.shape().get(1).is_none_or(|n| pos >= *n) {
        return Err(Error::Model("decoder: unexpected logits".into()));
    }
    Ok(view
        .index_axis(tract_ndarray::Axis(0), 0)
        .index_axis(tract_ndarray::Axis(0), pos)
        .iter()
        .copied()
        .collect())
}

/// The most likely token, special tokens (but the end) left out.
fn best(logits: Vec<f32>, suppressed: &[bool]) -> u32 {
    let mut top = (f32::NEG_INFINITY, 0u32);
    for (i, l) in (0u32..).zip(logits) {
        if l > top.0 && !suppressed.get(i as usize).copied().unwrap_or(false) {
            top = (l, i);
        }
    }
    top.1
}

/// The softmax probability of `index`.
fn softmax_at(logits: Vec<f32>, index: usize) -> f32 {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let sum: f32 = logits.iter().map(|l| (l - max).exp()).sum();
    logits
        .get(index)
        .map_or(0.0, |l| (l - max).exp() / sum.max(f32::MIN_POSITIVE))
}

#[cfg(test)]
mod tests;
