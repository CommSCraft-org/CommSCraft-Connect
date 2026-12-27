//! Local translation of captions (MCE-04, beyond Windows parity): OPUS-MT, the Marian models of
//! the University of Helsinki, as ONNX exports (`config.json`, `tokenizer.json`,
//! `encoder_model.onnx`, `decoder_model.onnx`, `decoder_with_past_model.onnx`; installed by the
//! setup assistant, one model per language pair), run by tract on the CPU or, when one is set,
//! on the GPU (`Compute`, I-22). Greedy decoding with the decoder's key/value cache. Nothing
//! leaves the device.

#![warn(missing_docs)]

pub mod unigram;

pub use unigram::Unigram;

use std::path::Path;
use tract_onnx::prelude::*;

/// The most tokens produced (a caption is short; design).
const MAX_OUT: usize = 200;

/// The shortest sentence (tokens) on which GPU and CPU are compared (a shorter one says little
/// about the speed).
const CALIBRATION_MIN_TOKENS: usize = 8;

/// The model computed elsewhere (the GPU, I-22): a sentence's tokens (end of sentence
/// included), then the logits after each token fed, starting with the decoder's start token.
pub trait Compute: Send {
    /// Starts a sentence with its tokens.
    fn begin(&mut self, tokens: &[u32]) -> Result<(), String>;
    /// Feeds the next token; the logits for the token after it.
    fn next(&mut self, token: u32) -> Result<Vec<f32>, String>;
}

/// Why the translator cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A model file is missing or unreadable.
    Missing(String),
    /// The model files cannot be used.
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

const FILES: [&str; 5] = [
    "config.json",
    "tokenizer.json",
    "encoder_model.onnx",
    "decoder_model.onnx",
    "decoder_with_past_model.onnx",
];

/// Whether all model files are in `dir`.
pub fn model_present(dir: &Path) -> bool {
    FILES.iter().all(|f| dir.join(f).is_file())
}

type Plan = std::sync::Arc<TypedRunnableModel>;

/// One language pair.
pub struct Translator {
    tok: Unigram,
    encoder: Plan,
    first: Plan,
    step: Plan,
    layers: usize,
    /// End of sentence, and the decoder's start (and padding) token.
    eos: u32,
    start: u32,
    /// The model on the GPU, when one is set; tract is the fallback.
    gpu: Option<Box<dyn Compute>>,
    /// Compare the GPU with the CPU on the next sentence long enough, keep the faster.
    calibrating: bool,
    /// What was chosen and why (told once, diagnosis).
    choice: Option<String>,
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

fn optimise(m: InferenceModel) -> Result<Plan, Error> {
    m.into_optimized()
        .and_then(|m| m.into_runnable())
        .map_err(model_err)
}

impl Translator {
    /// Loads the model from `dir`.
    pub fn load(dir: &Path) -> Result<Self, Error> {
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
                .filter(|v| *v <= 1_000_000)
                .ok_or_else(|| Error::Model(format!("config.json: {k}")))
        };
        let d_model = num("d_model")?;
        let layers = num("decoder_layers")?;
        let heads = num("decoder_attention_heads")?;
        let eos = u32::try_from(num("eos_token_id")?).map_err(model_err)?;
        let start = u32::try_from(num("decoder_start_token_id")?).map_err(model_err)?;
        if heads == 0 || !d_model.is_multiple_of(heads) || !(1..=64).contains(&layers) {
            return Err(Error::Model("config.json: shape".into()));
        }
        let tok = Unigram::from_json(&read("tokenizer.json", 50_000_000)?)?;
        let hd = d_model / heads;

        let mut enc = load_onnx(&dir.join("encoder_model.onnx"))?;
        let s = enc.symbols.sym("S");
        let ids = i64::fact([1.to_dim(), s.to_dim()]);
        enc.set_input_fact(0, ids.clone().into())
            .and_then(|_| enc.set_input_fact(1, ids.into()))
            .map_err(model_err)?;
        let encoder = optimise(enc)?;

        let mut first = load_onnx(&dir.join("decoder_model.onnx"))?;
        let (s, t) = (first.symbols.sym("S"), first.symbols.sym("T"));
        first
            .set_input_fact(0, i64::fact([1.to_dim(), s.to_dim()]).into())
            .and_then(|_| first.set_input_fact(1, i64::fact([1.to_dim(), t.to_dim()]).into()))
            .and_then(|_| {
                first.set_input_fact(
                    2,
                    f32::fact([1.to_dim(), s.to_dim(), d_model.to_dim()]).into(),
                )
            })
            .map_err(model_err)?;
        let first = optimise(first)?;

        let mut step = load_onnx(&dir.join("decoder_with_past_model.onnx"))?;
        let (s, p) = (step.symbols.sym("S"), step.symbols.sym("P"));
        step.set_input_fact(0, i64::fact([1.to_dim(), s.to_dim()]).into())
            .and_then(|_| step.set_input_fact(1, i64::fact([1usize, 1]).into()))
            .map_err(model_err)?;
        for l in 0..layers {
            for k in 0..4 {
                let seq = if k < 2 { p.to_dim() } else { s.to_dim() };
                step.set_input_fact(
                    2 + l * 4 + k,
                    f32::fact([1.to_dim(), heads.to_dim(), seq, hd.to_dim()]).into(),
                )
                .map_err(model_err)?;
            }
        }
        let step = optimise(step)?;
        Ok(Translator {
            tok,
            encoder,
            first,
            step,
            layers,
            eos,
            start,
            gpu: None,
            calibrating: false,
            choice: None,
        })
    }

    /// Computes on the GPU from now on (tract when it fails).
    pub fn use_gpu(&mut self, c: Box<dyn Compute>) {
        self.gpu = Some(c);
    }

    /// The GPU was chosen automatically: compare it with the CPU on the first sentence long
    /// enough and keep the faster (a weak integrated GPU can be slower than tract).
    pub fn calibrate(&mut self) {
        self.calibrating = true;
    }

    /// What was chosen and why, once.
    pub fn choice(&mut self) -> Option<String> {
        self.choice.take()
    }

    /// The translation of `text` (a caption), sentence by sentence – the model tends to stop
    /// after the first sentence of a longer input (seen with OPUS-MT en-de); empty gives empty.
    pub fn translate(&mut self, text: &str) -> Result<String, Error> {
        let mut out = Vec::new();
        for sentence in sentences(text) {
            let t = self.translate_one(&sentence)?;
            if !t.is_empty() {
                out.push(t);
            }
        }
        Ok(out.join(" "))
    }

    fn translate_one(&mut self, text: &str) -> Result<String, Error> {
        let mut ids = self.tok.encode(text);
        if ids.is_empty() {
            return Ok(String::new());
        }
        ids.truncate(500);
        ids.push(self.eos);
        let limit = (2 * ids.len() + 10).min(MAX_OUT);
        if self.gpu.is_some() {
            let started = std::time::Instant::now();
            match self.on_gpu(&ids, limit) {
                Ok(out) if self.calibrating && ids.len() >= CALIBRATION_MIN_TOKENS => {
                    let gpu = started.elapsed();
                    let started = std::time::Instant::now();
                    let cpu_out = self.on_cpu(&ids, limit)?;
                    let cpu = started.elapsed();
                    self.calibrating = false;
                    let on = if cpu < gpu {
                        self.gpu = None;
                        "CPU"
                    } else {
                        "GPU"
                    };
                    self.choice = Some(format!(
                        "translation on the {on} (a sentence took {} ms on the GPU, {} ms on the CPU)",
                        gpu.as_millis(),
                        cpu.as_millis()
                    ));
                    return Ok(self.tok.decode(if on == "CPU" { &cpu_out } else { &out }));
                }
                Ok(out) => return Ok(self.tok.decode(&out)),
                Err(e) => {
                    self.gpu = None;
                    self.choice = Some(format!("translation on the CPU (GPU: {e})"));
                }
            }
        }
        let out = self.on_cpu(&ids, limit)?;
        Ok(self.tok.decode(&out))
    }

    /// Greedy decoding on the GPU: the output tokens (without the end of sentence).
    fn on_gpu(&mut self, ids: &[u32], limit: usize) -> Result<Vec<u32>, String> {
        let (eos, start) = (self.eos, self.start);
        let gpu = self.gpu.as_mut().ok_or("no GPU")?;
        gpu.begin(ids)?;
        let mut next = best_of(&gpu.next(start)?, eos, start);
        let mut result = Vec::new();
        while next != eos && result.len() < limit {
            result.push(next);
            next = best_of(&gpu.next(next)?, eos, start);
        }
        Ok(result)
    }

    /// Greedy decoding with tract: the output tokens (without the end of sentence).
    fn on_cpu(&self, ids: &[u32], limit: usize) -> Result<Vec<u32>, Error> {
        let ids: Vec<i64> = ids.iter().copied().map(i64::from).collect();
        let n = ids.len();
        let input: Tensor = tract_ndarray::Array2::from_shape_vec((1, n), ids)
            .map_err(model_err)?
            .into();
        let mask: Tensor = tract_ndarray::Array2::<i64>::ones((1, n)).into();
        let states = self
            .encoder
            .run(tvec!(input.into(), mask.clone().into()))
            .map_err(model_err)?
            .into_iter()
            .next()
            .ok_or(Error::Model("encoder: no output".into()))?;
        let start: Tensor =
            tract_ndarray::Array2::from_shape_vec((1, 1), vec![i64::from(self.start)])
                .map_err(model_err)?
                .into();
        let out = self
            .first
            .run(tvec!(mask.clone().into(), start.into(), states))
            .map_err(model_err)?;
        let mut next = self.best(&out)?;
        let mut own: Vec<TValue> = Vec::with_capacity(2 * self.layers);
        let mut cross: Vec<TValue> = Vec::with_capacity(2 * self.layers);
        for l in 0..self.layers {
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
        let mut result: Vec<u32> = Vec::new();
        while next != self.eos && result.len() < limit {
            result.push(next);
            let ids: Tensor = tract_ndarray::Array2::from_shape_vec((1, 1), vec![i64::from(next)])
                .map_err(model_err)?
                .into();
            let mut inputs: TVec<TValue> = tvec!(mask.clone().into(), ids.into());
            for (o, c) in own.as_chunks::<2>().0.iter().zip(cross.as_chunks::<2>().0) {
                inputs.extend(o.iter().cloned());
                inputs.extend(c.iter().cloned());
            }
            let out = self.step.run(inputs).map_err(model_err)?;
            next = self.best(&out)?;
            for (i, slot) in own.iter_mut().enumerate() {
                *slot = out
                    .get(1 + i)
                    .cloned()
                    .ok_or(Error::Model("decoder: missing cache output".into()))?;
            }
        }
        Ok(result)
    }

    /// The most likely next token at the last position (the start/padding token never).
    fn best(&self, out: &TVec<TValue>) -> Result<u32, Error> {
        let view = out
            .first()
            .ok_or(Error::Model("decoder: no output".into()))?
            .to_plain_array_view::<f32>()
            .map_err(model_err)?;
        let len = view.shape().get(1).copied().unwrap_or(0);
        if view.ndim() != 3 || len == 0 {
            return Err(Error::Model("decoder: unexpected logits".into()));
        }
        let last = view
            .index_axis(tract_ndarray::Axis(0), 0)
            .index_axis(tract_ndarray::Axis(0), len - 1)
            .to_owned();
        Ok(best_of(last.iter(), self.eos, self.start))
    }
}

/// The most likely token of the logits (the start/padding token never; the end of sentence
/// when there is none).
fn best_of<'a>(logits: impl IntoIterator<Item = &'a f32>, eos: u32, start: u32) -> u32 {
    let mut top = (f32::NEG_INFINITY, eos);
    for (i, &l) in (0u32..).zip(logits) {
        if i != start && l > top.0 {
            top = (l, i);
        }
    }
    top.1
}

/// `text` cut into sentences after ".", "!" or "?" followed by a space (design: enough for
/// captions, which are short).
pub fn sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        cur.push(c);
        if matches!(c, '.' | '!' | '?') && chars.peek().is_none_or(|n| n.is_whitespace()) {
            let s = cur.trim().to_string();
            if !s.is_empty() {
                out.push(s);
            }
            cur.clear();
        }
    }
    let s = cur.trim().to_string();
    if !s.is_empty() {
        out.push(s);
    }
    out
}

#[cfg(test)]
mod tests;
