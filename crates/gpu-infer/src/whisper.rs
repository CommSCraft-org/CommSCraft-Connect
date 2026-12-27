//! The Whisper encoder on the GPU: the same computation as the ONNX file (`encoder_model.onnx` of
//! the installed model, Hugging Face export), built from the kernels. The weights are read from
//! the file's initializers: by name for the convolutions, biases and norms, through the node
//! that uses them for the matrix products (whose initializers have no name of their own).
//!
//! The model: two convolutions (kernel 3, the second with stride 2) with GELU, the positional
//! table, then per layer self-attention (heads of 64) and a feed-forward block, each after a
//! layer norm and added back; a last layer norm. Any number of mel frames up to the table's
//! length (twice its rows) is accepted, as CommSCraft shortens the window to the speech.
//!
//! The decoder (`decoder_model.onnx`): token embedding plus positional table, per layer masked
//! self-attention over the tokens so far (keys and values kept on the GPU), attention over the
//! encoder's output (its keys and values computed once per utterance) and a feed-forward block,
//! each after a layer norm and added back; a last layer norm; the logits are the product with
//! the token embedding (shared weights). One token per step, as a row times the weights.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use tract_onnx::pb;
use tract_onnx::prelude::Framework;

use crate::{Buffer, Error, Gpu, Params, ACCUMULATE, TRANS_B};

const HEAD: usize = 64;
const EPS: f32 = 1e-5;

struct Layer {
    ln1: (Buffer, Buffer),
    q: (Buffer, Buffer),
    k: Buffer,
    v: (Buffer, Buffer),
    out: (Buffer, Buffer),
    ln2: (Buffer, Buffer),
    fc1: (Buffer, Buffer),
    fc2: (Buffer, Buffer),
}

/// The Whisper encoder with its weights on the GPU (see the module header).
pub struct Encoder {
    gpu: Arc<Gpu>,
    mels: usize,
    width: usize,
    ffn: usize,
    positions: usize,
    conv1: (Buffer, Buffer),
    conv2: (Buffer, Buffer),
    pos: Buffer,
    layers: Vec<Layer>,
    ln: (Buffer, Buffer),
}

/// The initializers of the file, by name, with their shapes.
pub(crate) struct Weights {
    pub(crate) tensors: HashMap<String, (Vec<usize>, Vec<f32>)>,
    /// node name -> the initializer of its second input (matrix products).
    pub(crate) matmul: HashMap<String, String>,
}

fn values(t: &pb::TensorProto) -> Result<Vec<f32>, Error> {
    const FLOAT: i32 = 1;
    if t.data_type != FLOAT {
        return Err(Error::Model(format!("{}: not f32", t.name)));
    }
    if !t.float_data.is_empty() {
        return Ok(t.float_data.clone());
    }
    if !t.raw_data.len().is_multiple_of(4) {
        return Err(Error::Model(format!("{}: length", t.name)));
    }
    Ok(t.raw_data
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes(*b))
        .collect())
}

impl Weights {
    /// The width of a 1-D tensor.
    pub(crate) fn len_of(&self, name: &str) -> Result<usize, Error> {
        match self.tensors.get(name).map(|(d, _)| d.as_slice()) {
            Some([n]) => Ok(*n),
            _ => Err(Error::Model(format!("no {name}"))),
        }
    }

    /// The rows and columns of a 2-D tensor.
    pub(crate) fn dims2(&self, name: &str) -> Result<(usize, usize), Error> {
        match self.tensors.get(name).map(|(d, _)| d.as_slice()) {
            Some([r, c]) => Ok((*r, *c)),
            _ => Err(Error::Model(format!("no {name}"))),
        }
    }

    pub(crate) fn read(path: &Path) -> Result<Weights, Error> {
        let model = tract_onnx::onnx()
            .proto_model_for_path(path)
            .map_err(|e| Error::Model(e.to_string()))?;
        let graph = model.graph.ok_or_else(|| Error::Model("no graph".into()))?;
        let mut tensors = HashMap::new();
        for t in &graph.initializer {
            let dims = t
                .dims
                .iter()
                .map(|d| usize::try_from(*d).map_err(|_| Error::Model("shape".into())))
                .collect::<Result<Vec<_>, _>>()?;
            let v = values(t)?;
            if dims.iter().product::<usize>() != v.len() {
                return Err(Error::Model(format!("{}: shape and data differ", t.name)));
            }
            tensors.insert(t.name.clone(), (dims, v));
        }
        let matmul = graph
            .node
            .iter()
            .filter(|n| n.op_type == "MatMul")
            .filter_map(|n| Some((n.name.clone(), n.input.get(1)?.clone())))
            .collect();
        Ok(Weights { tensors, matmul })
    }

    pub(crate) fn get(&self, name: &str, shape: &[usize]) -> Result<&[f32], Error> {
        let (dims, v) = self
            .tensors
            .get(name)
            .ok_or_else(|| Error::Model(format!("no {name}")))?;
        if dims != shape {
            return Err(Error::Model(format!(
                "{name}: shape {dims:?}, not {shape:?}"
            )));
        }
        Ok(v)
    }

    /// The weight of a matrix product, by the node that uses it.
    pub(crate) fn product(&self, node: &str, shape: &[usize]) -> Result<&[f32], Error> {
        let init = self
            .matmul
            .get(node)
            .ok_or_else(|| Error::Model(format!("no node {node}")))?;
        self.get(init, shape)
    }
}

impl Encoder {
    /// Loads the encoder of `encoder_model.onnx` onto the GPU.
    pub fn load(gpu: Arc<Gpu>, path: &Path) -> Result<Encoder, Error> {
        let w = Weights::read(path)?;
        let (pdims, _) = w
            .tensors
            .get("embed_positions.weight")
            .ok_or_else(|| Error::Model("no positional table".into()))?;
        let (positions, width) = match pdims.as_slice() {
            [p, d] if *d % HEAD == 0 && *d > 0 => (*p, *d),
            _ => return Err(Error::Model("positional table".into())),
        };
        let (cdims, _) = w
            .tensors
            .get("conv1.weight")
            .ok_or_else(|| Error::Model("no conv1".into()))?;
        let mels = match cdims.as_slice() {
            [d, m, 3] if *d == width => *m,
            _ => return Err(Error::Model("conv1".into())),
        };
        let (fdims, _) = w
            .tensors
            .get("layers.0.fc1.bias")
            .ok_or_else(|| Error::Model("no fc1".into()))?;
        let ffn = *fdims.first().ok_or_else(|| Error::Model("fc1".into()))?;
        let up = |v: &[f32]| gpu.upload(v);
        let vector = |name: &str, n: usize| w.get(name, &[n]).and_then(up);
        let pair = |prefix: &str| -> Result<(Buffer, Buffer), Error> {
            Ok((
                vector(&format!("{prefix}.weight"), width)?,
                vector(&format!("{prefix}.bias"), width)?,
            ))
        };
        let conv1 = (
            w.get("conv1.weight", &[width, mels, 3]).and_then(up)?,
            vector("conv1.bias", width)?,
        );
        let conv2 = (
            w.get("conv2.weight", &[width, width, 3]).and_then(up)?,
            vector("conv2.bias", width)?,
        );
        let pos = w
            .get("embed_positions.weight", &[positions, width])
            .and_then(up)?;
        let mut layers = Vec::new();
        for i in 0.. {
            let node = |n: &str| format!("/layers.{i}/{n}/MatMul");
            if !w.matmul.contains_key(&node("self_attn/q_proj")) {
                break;
            }
            let square = |n: &str| w.product(&node(n), &[width, width]).and_then(up);
            let bias = |n: &str, len: usize| vector(&format!("layers.{i}.{n}.bias"), len);
            layers.push(Layer {
                ln1: pair(&format!("layers.{i}.self_attn_layer_norm"))?,
                q: (
                    square("self_attn/q_proj")?,
                    bias("self_attn.q_proj", width)?,
                ),
                k: square("self_attn/k_proj")?,
                v: (
                    square("self_attn/v_proj")?,
                    bias("self_attn.v_proj", width)?,
                ),
                out: (
                    square("self_attn/out_proj")?,
                    bias("self_attn.out_proj", width)?,
                ),
                ln2: pair(&format!("layers.{i}.final_layer_norm"))?,
                fc1: (
                    w.product(&node("fc1"), &[width, ffn]).and_then(up)?,
                    bias("fc1", ffn)?,
                ),
                fc2: (
                    w.product(&node("fc2"), &[ffn, width]).and_then(up)?,
                    bias("fc2", width)?,
                ),
            });
        }
        if layers.is_empty() {
            return Err(Error::Model("no layers".into()));
        }
        let ln = pair("layer_norm")?;
        Ok(Encoder {
            gpu,
            mels,
            width,
            ffn,
            positions,
            conv1,
            conv2,
            pos,
            layers,
            ln,
        })
    }

    /// The GPU the model's weights are on.
    pub fn gpu(&self) -> &Arc<Gpu> {
        &self.gpu
    }

    /// The mel bins the encoder takes.
    pub fn mels(&self) -> usize {
        self.mels
    }

    /// The encoder's output (`frames / 2` rows of the model width) for a log-mel spectrogram
    /// (`mels` rows of `frames` values, as the ONNX input).
    pub fn encode(&self, mel: &[f32], frames: usize) -> Result<Vec<f32>, Error> {
        let (d, f) = (self.width, frames);
        let t = f / 2;
        if f == 0 || !f.is_multiple_of(2) || t > self.positions || mel.len() != self.mels * f {
            return Err(Error::Model(format!("{f} frames do not fit the encoder")));
        }
        let heads = d / HEAD;
        let u = |x: usize| u32::try_from(x).map_err(|_| Error::Model("too large".into()));
        let (du, tu, fu, hu, ffu) = (u(d)?, u(t)?, u(f)?, u(heads)?, u(self.ffn)?);
        let g = &self.gpu;
        let input = g.upload(mel)?;
        let col1 = g.zeros(f * self.mels * 3)?;
        let h1 = g.zeros(f * d)?;
        let col2 = g.zeros(t * d * 3)?;
        let x = g.zeros(t * d)?;
        let y = g.zeros(t * d)?;
        let q = g.zeros(t * d)?;
        let k = g.zeros(t * d)?;
        let v = g.zeros(t * d)?;
        let o = g.zeros(t * d)?;
        let scores = g.zeros(heads * t * t)?;
        let ff = g.zeros(t * self.ffn)?;
        let out = g.zeros(t * d)?;

        let mut r = g.run();
        // conv1: [mels][f] -> [f][d]
        let mels = u(self.mels)?;
        r.im2col(
            &input,
            &col1,
            Params {
                m: fu,
                n: mels,
                k: fu,
                lda: 1,
                ..Params::default()
            },
        );
        r.matmul(
            &col1,
            &self.conv1.0,
            &h1,
            Some(&self.conv1.1),
            Params {
                m: fu,
                n: du,
                k: mels * 3,
                lda: mels * 3,
                ldb: mels * 3,
                ldc: du,
                flags: TRANS_B,
                ..Params::default()
            },
            1,
        );
        r.gelu(&h1, fu * du);
        // conv2 (stride 2): [f][d] -> [t][d]
        r.im2col(
            &h1,
            &col2,
            Params {
                m: tu,
                n: du,
                k: fu,
                lda: 2,
                flags: 1,
                ..Params::default()
            },
        );
        r.matmul(
            &col2,
            &self.conv2.0,
            &x,
            Some(&self.conv2.1),
            Params {
                m: tu,
                n: du,
                k: du * 3,
                lda: du * 3,
                ldb: du * 3,
                ldc: du,
                flags: TRANS_B,
                ..Params::default()
            },
            1,
        );
        r.gelu(&x, tu * du);
        r.add(&x, &self.pos, tu * du);
        let dense = |m: u32, n: u32, k: u32, flags: u32| Params {
            m,
            n,
            k,
            lda: k,
            ldb: n,
            ldc: n,
            flags,
            ..Params::default()
        };
        let head = u(HEAD)?;
        for l in &self.layers {
            r.layer_norm(&x, &y, &l.ln1.0, &l.ln1.1, tu, du, EPS);
            r.matmul(&y, &l.q.0, &q, Some(&l.q.1), dense(tu, du, du, 0), 1);
            r.matmul(&y, &l.k, &k, None, dense(tu, du, du, 0), 1);
            r.matmul(&y, &l.v.0, &v, Some(&l.v.1), dense(tu, du, du, 0), 1);
            // scores[h] = q_h · k_hᵀ
            r.matmul(
                &q,
                &k,
                &scores,
                None,
                Params {
                    m: tu,
                    n: tu,
                    k: head,
                    lda: du,
                    ldb: du,
                    ldc: tu,
                    sa: head,
                    sb: head,
                    sc: tu * tu,
                    flags: TRANS_B,
                    ..Params::default()
                },
                hu,
            );
            r.softmax(&scores, hu * tu, tu, 1.0 / (HEAD as f32).sqrt());
            // o_h = scores[h] · v_h
            r.matmul(
                &scores,
                &v,
                &o,
                None,
                Params {
                    m: tu,
                    n: head,
                    k: tu,
                    lda: tu,
                    ldb: du,
                    ldc: du,
                    sa: tu * tu,
                    sb: head,
                    sc: head,
                    ..Params::default()
                },
                hu,
            );
            r.matmul(
                &o,
                &l.out.0,
                &x,
                Some(&l.out.1),
                dense(tu, du, du, ACCUMULATE),
                1,
            );
            r.layer_norm(&x, &y, &l.ln2.0, &l.ln2.1, tu, du, EPS);
            r.matmul(&y, &l.fc1.0, &ff, Some(&l.fc1.1), dense(tu, ffu, du, 0), 1);
            r.gelu(&ff, tu * ffu);
            r.matmul(
                &ff,
                &l.fc2.0,
                &x,
                Some(&l.fc2.1),
                dense(tu, du, ffu, ACCUMULATE),
                1,
            );
        }
        r.layer_norm(&x, &out, &self.ln.0, &self.ln.1, tu, du, EPS);
        r.submit()?;
        g.read(&out, t * d)
    }
}

struct DecoderLayer {
    ln1: (Buffer, Buffer),
    q: (Buffer, Buffer),
    k: Buffer,
    v: (Buffer, Buffer),
    out: (Buffer, Buffer),
    ln2: (Buffer, Buffer),
    xq: (Buffer, Buffer),
    xk: Buffer,
    xv: (Buffer, Buffer),
    xout: (Buffer, Buffer),
    ln3: (Buffer, Buffer),
    fc1: (Buffer, Buffer),
    fc2: (Buffer, Buffer),
    /// The keys and values of the tokens so far ([positions][width]).
    own_k: Buffer,
    own_v: Buffer,
    /// The encoder output's keys and values ([rows][width], rows as in `begin`).
    cross_k: Buffer,
    cross_v: Buffer,
}

/// The Whisper decoder on the GPU, one token per step.
pub struct Decoder {
    gpu: Arc<Gpu>,
    width: usize,
    ffn: usize,
    vocab: usize,
    positions: usize,
    /// The largest encoder output (rows) the cross caches hold.
    max_rows: usize,
    embed: Buffer,
    pos: Buffer,
    layers: Vec<DecoderLayer>,
    ln: (Buffer, Buffer),
    // Work buffers of one step.
    x: Buffer,
    y: Buffer,
    q: Buffer,
    o: Buffer,
    ff: Buffer,
    scores: Buffer,
    logits: Buffer,
    /// Rows of the current encoder output, and the next position.
    rows: usize,
    step: usize,
}

impl Decoder {
    /// Loads the decoder of `decoder_model.onnx` onto the GPU; `max_rows` is the longest encoder
    /// output it will attend to (1500 for the full 30 s window).
    pub fn load(gpu: Arc<Gpu>, path: &Path, max_rows: usize) -> Result<Decoder, Error> {
        let w = Weights::read(path)?;
        let p = "model.decoder";
        let (vocab, width) = w.dims2(&format!("{p}.embed_tokens.weight"))?;
        let (positions, pw) = w.dims2(&format!("{p}.embed_positions.weight"))?;
        if width == 0 || width % HEAD != 0 || pw != width {
            return Err(Error::Model("decoder width".into()));
        }
        let ffn = w.len_of(&format!("{p}.layers.0.fc1.bias"))?;
        let up = |v: &[f32]| gpu.upload(v);
        let vector = |name: &str, n: usize| w.get(name, &[n]).and_then(up);
        let pair = |prefix: &str| -> Result<(Buffer, Buffer), Error> {
            Ok((
                vector(&format!("{prefix}.weight"), width)?,
                vector(&format!("{prefix}.bias"), width)?,
            ))
        };
        let embed = w
            .get(&format!("{p}.embed_tokens.weight"), &[vocab, width])
            .and_then(up)?;
        let pos = w
            .get(&format!("{p}.embed_positions.weight"), &[positions, width])
            .and_then(up)?;
        let mut layers = Vec::new();
        for i in 0.. {
            let node = |n: &str| format!("/model/decoder/layers.{i}/{n}/MatMul");
            if !w.matmul.contains_key(&node("self_attn/q_proj")) {
                break;
            }
            let square = |n: &str| w.product(&node(n), &[width, width]).and_then(up);
            let bias = |n: &str, len: usize| vector(&format!("{p}.layers.{i}.{n}.bias"), len);
            let with_bias = |n: &str| -> Result<(Buffer, Buffer), Error> {
                Ok((square(&n.replace('.', "/"))?, bias(n, width)?))
            };
            layers.push(DecoderLayer {
                ln1: pair(&format!("{p}.layers.{i}.self_attn_layer_norm"))?,
                q: with_bias("self_attn.q_proj")?,
                k: square("self_attn/k_proj")?,
                v: with_bias("self_attn.v_proj")?,
                out: with_bias("self_attn.out_proj")?,
                ln2: pair(&format!("{p}.layers.{i}.encoder_attn_layer_norm"))?,
                xq: with_bias("encoder_attn.q_proj")?,
                xk: square("encoder_attn/k_proj")?,
                xv: with_bias("encoder_attn.v_proj")?,
                xout: with_bias("encoder_attn.out_proj")?,
                ln3: pair(&format!("{p}.layers.{i}.final_layer_norm"))?,
                fc1: (
                    w.product(&node("fc1"), &[width, ffn]).and_then(up)?,
                    bias("fc1", ffn)?,
                ),
                fc2: (
                    w.product(&node("fc2"), &[ffn, width]).and_then(up)?,
                    bias("fc2", width)?,
                ),
                own_k: gpu.zeros(positions * width)?,
                own_v: gpu.zeros(positions * width)?,
                cross_k: gpu.zeros(max_rows * width)?,
                cross_v: gpu.zeros(max_rows * width)?,
            });
        }
        if layers.is_empty() {
            return Err(Error::Model("no decoder layers".into()));
        }
        let ln = pair(&format!("{p}.layer_norm"))?;
        let heads = width / HEAD;
        Ok(Decoder {
            x: gpu.zeros(width)?,
            y: gpu.zeros(width)?,
            q: gpu.zeros(width)?,
            o: gpu.zeros(width)?,
            ff: gpu.zeros(ffn)?,
            scores: gpu.zeros(heads * max_rows.max(positions))?,
            logits: gpu.zeros(vocab)?,
            gpu,
            width,
            ffn,
            vocab,
            positions,
            max_rows,
            embed,
            pos,
            layers,
            ln,
            rows: 0,
            step: 0,
        })
    }

    /// The vocabulary size (the length of the logits).
    pub fn vocab(&self) -> usize {
        self.vocab
    }

    /// Starts an utterance: the encoder output (`rows` rows of the model width); computes its
    /// keys and values for every layer and forgets the tokens of the last utterance.
    pub fn begin(&mut self, features: &[f32], rows: usize) -> Result<(), Error> {
        let d = self.width;
        if rows == 0 || rows > self.max_rows || features.len() != rows * d {
            return Err(Error::Model(format!(
                "{rows} encoder rows do not fit the decoder"
            )));
        }
        let u = |x: usize| u32::try_from(x).map_err(|_| Error::Model("too large".into()));
        let (du, ru) = (u(d)?, u(rows)?);
        let g = &self.gpu;
        let enc = g.upload(features)?;
        let mut r = g.run();
        let dense = Params {
            m: ru,
            n: du,
            k: du,
            lda: du,
            ldb: du,
            ldc: du,
            ..Params::default()
        };
        for l in &self.layers {
            r.matmul(&enc, &l.xk, &l.cross_k, None, dense, 1);
            r.matmul(&enc, &l.xv.0, &l.cross_v, Some(&l.xv.1), dense, 1);
        }
        r.submit()?;
        self.rows = rows;
        self.step = 0;
        Ok(())
    }

    /// Feeds the next token and returns the logits for the token after it.
    pub fn next(&mut self, token: u32) -> Result<Vec<f32>, Error> {
        let d = self.width;
        if self.rows == 0 {
            return Err(Error::Model("decoder: no utterance begun".into()));
        }
        if self.step >= self.positions || token as usize >= self.vocab {
            return Err(Error::Model(
                "decoder: token or position out of range".into(),
            ));
        }
        let u = |x: usize| u32::try_from(x).map_err(|_| Error::Model("too large".into()));
        let (du, fu, hu, head) = (u(d)?, u(self.ffn)?, u(d / HEAD)?, u(HEAD)?);
        let pos = u(self.step)?;
        let len = pos + 1;
        let rows = u(self.rows)?;
        let scale = 1.0 / (HEAD as f32).sqrt();
        let g = &self.gpu;
        let mut r = g.run();
        r.embed(&self.embed, token, &self.pos, pos, &self.x, 0, du, 1.0);
        let row = |n: u32, k: u32, flags: u32| Params {
            n,
            k,
            ldb: n,
            flags,
            ..Params::default()
        };
        // Attention of the one query row over `keys` rows of the caches.
        let attend = |r: &mut crate::Run<'_>,
                      kc: &Buffer,
                      vc: &Buffer,
                      keys: u32,
                      q: &Buffer,
                      o: &Buffer| {
            r.matmul(
                q,
                kc,
                &self.scores,
                None,
                Params {
                    m: 1,
                    n: keys,
                    k: head,
                    lda: du,
                    ldb: du,
                    ldc: keys,
                    sa: head,
                    sb: head,
                    sc: keys,
                    flags: TRANS_B,
                    ..Params::default()
                },
                hu,
            );
            r.softmax(&self.scores, hu, keys, scale);
            r.matmul(
                &self.scores,
                vc,
                o,
                None,
                Params {
                    m: 1,
                    n: head,
                    k: keys,
                    lda: keys,
                    ldb: du,
                    ldc: du,
                    sa: keys,
                    sb: head,
                    sc: head,
                    ..Params::default()
                },
                hu,
            );
        };
        for l in &self.layers {
            r.layer_norm(&self.x, &self.y, &l.ln1.0, &l.ln1.1, 1, du, EPS);
            r.gemv(&self.y, &l.q.0, &self.q, Some(&l.q.1), row(du, du, 0));
            let at = Params {
                offc: pos * du,
                ..row(du, du, 0)
            };
            r.gemv(&self.y, &l.k, &l.own_k, None, at);
            r.gemv(&self.y, &l.v.0, &l.own_v, Some(&l.v.1), at);
            attend(&mut r, &l.own_k, &l.own_v, len, &self.q, &self.o);
            r.gemv(
                &self.o,
                &l.out.0,
                &self.x,
                Some(&l.out.1),
                row(du, du, ACCUMULATE),
            );
            r.layer_norm(&self.x, &self.y, &l.ln2.0, &l.ln2.1, 1, du, EPS);
            r.gemv(&self.y, &l.xq.0, &self.q, Some(&l.xq.1), row(du, du, 0));
            attend(&mut r, &l.cross_k, &l.cross_v, rows, &self.q, &self.o);
            r.gemv(
                &self.o,
                &l.xout.0,
                &self.x,
                Some(&l.xout.1),
                row(du, du, ACCUMULATE),
            );
            r.layer_norm(&self.x, &self.y, &l.ln3.0, &l.ln3.1, 1, du, EPS);
            r.gemv(&self.y, &l.fc1.0, &self.ff, Some(&l.fc1.1), row(fu, du, 0));
            r.gelu(&self.ff, fu);
            r.gemv(
                &self.ff,
                &l.fc2.0,
                &self.x,
                Some(&l.fc2.1),
                row(du, fu, ACCUMULATE),
            );
        }
        r.layer_norm(&self.x, &self.y, &self.ln.0, &self.ln.1, 1, du, EPS);
        let vu = u(self.vocab)?;
        r.gemv(
            &self.y,
            &self.embed,
            &self.logits,
            None,
            Params {
                n: vu,
                k: du,
                ldb: du,
                flags: TRANS_B,
                ..Params::default()
            },
        );
        r.submit()?;
        self.step += 1;
        g.read(&self.logits, self.vocab)
    }
}
