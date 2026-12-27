//! The translation models (OPUS-MT, Marian; I-22) on the GPU: the same computation as the ONNX
//! files of the installed model (`encoder_model.onnx` and `decoder_model.onnx`, Hugging Face
//! export), built from the kernels. The weights are read as for Whisper: by name for biases,
//! norms and tables, through the node that uses them for the matrix products.
//!
//! The model (the files' graphs and `config.json`: post-norm, swish, scaled embedding): the
//! token embedding times √width plus the positional table; per encoder layer self-attention
//! (heads of 64) and a feed-forward block with swish, each added back and then layer-normed.
//! The decoder per layer masked self-attention over the tokens so far (keys and values kept on
//! the GPU), attention over the encoder's output (its keys and values computed once per
//! sentence, without leaving the GPU) and the feed-forward block, each added back and then
//! layer-normed; the logits are the product with the shared token embedding plus the final
//! bias. Encoder and decoder share the token embedding (Marian); when the files' tables differ,
//! each keeps its own.

use std::path::Path;
use std::sync::Arc;

use crate::whisper::Weights;
use crate::{Buffer, Error, Gpu, Params, ACCUMULATE, TRANS_B};

const HEAD: usize = 64;
const EPS: f32 = 1e-5;

/// One attention block: query, key, value and output projections, each with its bias.
struct Attention {
    q: (Buffer, Buffer),
    k: (Buffer, Buffer),
    v: (Buffer, Buffer),
    out: (Buffer, Buffer),
}

struct EncoderLayer {
    attn: Attention,
    ln1: (Buffer, Buffer),
    fc1: (Buffer, Buffer),
    fc2: (Buffer, Buffer),
    ln2: (Buffer, Buffer),
}

struct DecoderLayer {
    attn: Attention,
    ln1: (Buffer, Buffer),
    cross: Attention,
    ln2: (Buffer, Buffer),
    fc1: (Buffer, Buffer),
    fc2: (Buffer, Buffer),
    ln3: (Buffer, Buffer),
    /// The keys and values of the tokens so far ([positions][width]).
    own_k: Buffer,
    own_v: Buffer,
    /// The encoder output's keys and values ([positions][width]).
    cross_k: Buffer,
    cross_v: Buffer,
}

/// Encoder and decoder of one language pair on the GPU.
pub struct Translator {
    gpu: Arc<Gpu>,
    width: usize,
    ffn: usize,
    vocab: usize,
    /// The positional table's rows: the longest input and output.
    positions: usize,
    /// The encoder's token embedding, when it differs from the shared one.
    enc_embed: Option<Buffer>,
    enc_pos: Buffer,
    enc_layers: Vec<EncoderLayer>,
    embed: Buffer,
    dec_pos: Buffer,
    final_bias: Buffer,
    dec_layers: Vec<DecoderLayer>,
    // Work buffers: the encoder's rows ([positions][width] each) and the decoder's row.
    h: Buffer,
    h2: Buffer,
    q: Buffer,
    k: Buffer,
    v: Buffer,
    o: Buffer,
    ff: Buffer,
    scores: Buffer,
    x: Buffer,
    y: Buffer,
    xq: Buffer,
    xo: Buffer,
    xff: Buffer,
    logits: Buffer,
    /// Tokens of the current input, and the decoder's next position.
    rows: usize,
    step: usize,
}

fn u(x: usize) -> Result<u32, Error> {
    u32::try_from(x).map_err(|_| Error::Model("too large".into()))
}

/// The loading helpers of one file: vectors, weight and bias pairs, projections.
struct Loader<'a> {
    gpu: &'a Gpu,
    w: &'a Weights,
    width: usize,
}

impl Loader<'_> {
    fn vector(&self, name: &str, n: usize) -> Result<Buffer, Error> {
        self.w.get(name, &[n]).and_then(|v| self.gpu.upload(v))
    }

    /// `prefix.weight` and `prefix.bias` of the model width (layer norms).
    fn norm(&self, prefix: &str) -> Result<(Buffer, Buffer), Error> {
        Ok((
            self.vector(&format!("{prefix}.weight"), self.width)?,
            self.vector(&format!("{prefix}.bias"), self.width)?,
        ))
    }

    /// The weight of the product at `node` ([k][n]) and the bias `bias` ([n]).
    fn dense(&self, node: &str, bias: &str, k: usize, n: usize) -> Result<(Buffer, Buffer), Error> {
        Ok((
            self.w
                .product(node, &[k, n])
                .and_then(|v| self.gpu.upload(v))?,
            self.vector(bias, n)?,
        ))
    }

    /// An attention block: nodes `{node}/{x}_proj/MatMul`, biases `{name}.{x}_proj.bias`.
    fn attention(&self, node: &str, name: &str) -> Result<Attention, Error> {
        let d = self.width;
        let proj = |x: &str| {
            self.dense(
                &format!("{node}/{x}_proj/MatMul"),
                &format!("{name}.{x}_proj.bias"),
                d,
                d,
            )
        };
        Ok(Attention {
            q: proj("q")?,
            k: proj("k")?,
            v: proj("v")?,
            out: proj("out")?,
        })
    }
}

impl Translator {
    /// Loads `encoder_model.onnx` and `decoder_model.onnx` of the model directory onto the GPU.
    pub fn load(gpu: Arc<Gpu>, dir: &Path) -> Result<Translator, Error> {
        let dw = Weights::read(&dir.join("decoder_model.onnx"))?;
        let (vocab, width) = dw.dims2("model.shared.weight")?;
        let (positions, pw) = dw.dims2("model.decoder.embed_positions.weight")?;
        if width == 0 || !width.is_multiple_of(HEAD) || pw != width || positions == 0 {
            return Err(Error::Model("decoder width".into()));
        }
        let ffn = dw.len_of("model.decoder.layers.0.fc1.bias")?;
        let dec = Loader {
            gpu: &gpu,
            w: &dw,
            width,
        };
        let shared = dw.get("model.shared.weight", &[vocab, width])?;
        let embed = gpu.upload(shared)?;
        let dec_pos = dw
            .get("model.decoder.embed_positions.weight", &[positions, width])
            .and_then(|v| gpu.upload(v))?;
        let final_bias = dw
            .get("final_logits_bias", &[1, vocab])
            .and_then(|v| gpu.upload(v))?;
        let mut dec_layers = Vec::new();
        for i in 0.. {
            let node = format!("/model/decoder/layers.{i}");
            if !dw
                .matmul
                .contains_key(&format!("{node}/self_attn/q_proj/MatMul"))
            {
                break;
            }
            let name = format!("model.decoder.layers.{i}");
            dec_layers.push(DecoderLayer {
                attn: dec.attention(&format!("{node}/self_attn"), &format!("{name}.self_attn"))?,
                ln1: dec.norm(&format!("{name}.self_attn_layer_norm"))?,
                cross: dec.attention(
                    &format!("{node}/encoder_attn"),
                    &format!("{name}.encoder_attn"),
                )?,
                ln2: dec.norm(&format!("{name}.encoder_attn_layer_norm"))?,
                fc1: dec.dense(
                    &format!("{node}/fc1/MatMul"),
                    &format!("{name}.fc1.bias"),
                    width,
                    ffn,
                )?,
                fc2: dec.dense(
                    &format!("{node}/fc2/MatMul"),
                    &format!("{name}.fc2.bias"),
                    ffn,
                    width,
                )?,
                ln3: dec.norm(&format!("{name}.final_layer_norm"))?,
                own_k: gpu.zeros(positions * width)?,
                own_v: gpu.zeros(positions * width)?,
                cross_k: gpu.zeros(positions * width)?,
                cross_v: gpu.zeros(positions * width)?,
            });
        }
        if dec_layers.is_empty() {
            return Err(Error::Model("no decoder layers".into()));
        }

        let ew = Weights::read(&dir.join("encoder_model.onnx"))?;
        let enc = Loader {
            gpu: &gpu,
            w: &ew,
            width,
        };
        let own = ew.get("embed_tokens.weight", &[vocab, width])?;
        let enc_embed = if own == shared {
            None
        } else {
            Some(gpu.upload(own)?)
        };
        let enc_pos = ew
            .get("embed_positions.weight", &[positions, width])
            .and_then(|v| gpu.upload(v))?;
        if ew.len_of("layers.0.fc1.bias")? != ffn {
            return Err(Error::Model("encoder and decoder differ".into()));
        }
        let mut enc_layers = Vec::new();
        for i in 0.. {
            let node = format!("/layers.{i}");
            if !ew
                .matmul
                .contains_key(&format!("{node}/self_attn/q_proj/MatMul"))
            {
                break;
            }
            let name = format!("layers.{i}");
            enc_layers.push(EncoderLayer {
                attn: enc.attention(&format!("{node}/self_attn"), &format!("{name}.self_attn"))?,
                ln1: enc.norm(&format!("{name}.self_attn_layer_norm"))?,
                fc1: enc.dense(
                    &format!("{node}/fc1/MatMul"),
                    &format!("{name}.fc1.bias"),
                    width,
                    ffn,
                )?,
                fc2: enc.dense(
                    &format!("{node}/fc2/MatMul"),
                    &format!("{name}.fc2.bias"),
                    ffn,
                    width,
                )?,
                ln2: enc.norm(&format!("{name}.final_layer_norm"))?,
            });
        }
        if enc_layers.is_empty() {
            return Err(Error::Model("no encoder layers".into()));
        }
        let heads = width / HEAD;
        let rows = positions * width;
        Ok(Translator {
            h: gpu.zeros(rows)?,
            h2: gpu.zeros(rows)?,
            q: gpu.zeros(rows)?,
            k: gpu.zeros(rows)?,
            v: gpu.zeros(rows)?,
            o: gpu.zeros(rows)?,
            ff: gpu.zeros(positions * ffn)?,
            scores: gpu.zeros(heads * positions * positions)?,
            x: gpu.zeros(width)?,
            y: gpu.zeros(width)?,
            xq: gpu.zeros(width)?,
            xo: gpu.zeros(width)?,
            xff: gpu.zeros(ffn)?,
            logits: gpu.zeros(vocab)?,
            gpu,
            width,
            ffn,
            vocab,
            positions,
            enc_embed,
            enc_pos,
            enc_layers,
            embed,
            dec_pos,
            final_bias,
            dec_layers,
            rows: 0,
            step: 0,
        })
    }

    /// The GPU the model's weights are on.
    pub fn gpu(&self) -> &Arc<Gpu> {
        &self.gpu
    }

    /// The vocabulary size (the length of the logits).
    pub fn vocab(&self) -> usize {
        self.vocab
    }

    /// The longest input (tokens, end of sentence included) and output.
    pub fn positions(&self) -> usize {
        self.positions
    }

    /// Starts a sentence: encodes the tokens (end of sentence included) and computes the
    /// encoder output's keys and values for every decoder layer; forgets the last sentence.
    pub fn begin(&mut self, tokens: &[u32]) -> Result<(), Error> {
        let (d, n) = (self.width, tokens.len());
        if n == 0 || n > self.positions || tokens.iter().any(|&t| t as usize >= self.vocab) {
            return Err(Error::Model(format!(
                "{n} tokens do not fit the translation model"
            )));
        }
        let (du, nu, hu, fu, head) = (u(d)?, u(n)?, u(d / HEAD)?, u(self.ffn)?, u(HEAD)?);
        let scale = (d as f32).sqrt();
        let g = &self.gpu;
        let mut r = g.run();
        let table = self.enc_embed.as_ref().unwrap_or(&self.embed);
        for (i, &t) in (0u32..).zip(tokens) {
            r.embed(table, t, &self.enc_pos, i, &self.h, i, du, scale);
        }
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
        let attn_scale = 1.0 / (HEAD as f32).sqrt();
        for l in &self.enc_layers {
            let a = &l.attn;
            r.matmul(
                &self.h,
                &a.q.0,
                &self.q,
                Some(&a.q.1),
                dense(nu, du, du, 0),
                1,
            );
            r.matmul(
                &self.h,
                &a.k.0,
                &self.k,
                Some(&a.k.1),
                dense(nu, du, du, 0),
                1,
            );
            r.matmul(
                &self.h,
                &a.v.0,
                &self.v,
                Some(&a.v.1),
                dense(nu, du, du, 0),
                1,
            );
            r.matmul(
                &self.q,
                &self.k,
                &self.scores,
                None,
                Params {
                    m: nu,
                    n: nu,
                    k: head,
                    lda: du,
                    ldb: du,
                    ldc: nu,
                    sa: head,
                    sb: head,
                    sc: nu * nu,
                    flags: TRANS_B,
                    ..Params::default()
                },
                hu,
            );
            r.softmax(&self.scores, hu * nu, nu, attn_scale);
            r.matmul(
                &self.scores,
                &self.v,
                &self.o,
                None,
                Params {
                    m: nu,
                    n: head,
                    k: nu,
                    lda: nu,
                    ldb: du,
                    ldc: du,
                    sa: nu * nu,
                    sb: head,
                    sc: head,
                    ..Params::default()
                },
                hu,
            );
            r.matmul(
                &self.o,
                &a.out.0,
                &self.h,
                Some(&a.out.1),
                dense(nu, du, du, ACCUMULATE),
                1,
            );
            r.layer_norm(&self.h, &self.h2, &l.ln1.0, &l.ln1.1, nu, du, EPS);
            r.matmul(
                &self.h2,
                &l.fc1.0,
                &self.ff,
                Some(&l.fc1.1),
                dense(nu, fu, du, 0),
                1,
            );
            r.swish(&self.ff, nu * fu);
            r.matmul(
                &self.ff,
                &l.fc2.0,
                &self.h2,
                Some(&l.fc2.1),
                dense(nu, du, fu, ACCUMULATE),
                1,
            );
            r.layer_norm(&self.h2, &self.h, &l.ln2.0, &l.ln2.1, nu, du, EPS);
        }
        for l in &self.dec_layers {
            let c = &l.cross;
            r.matmul(
                &self.h,
                &c.k.0,
                &l.cross_k,
                Some(&c.k.1),
                dense(nu, du, du, 0),
                1,
            );
            r.matmul(
                &self.h,
                &c.v.0,
                &l.cross_v,
                Some(&c.v.1),
                dense(nu, du, du, 0),
                1,
            );
        }
        r.submit()?;
        self.rows = n;
        self.step = 0;
        Ok(())
    }

    /// Feeds the next token (the start token first) and returns the logits for the token after
    /// it.
    pub fn next(&mut self, token: u32) -> Result<Vec<f32>, Error> {
        let d = self.width;
        if self.rows == 0 {
            return Err(Error::Model("translation: no sentence begun".into()));
        }
        if self.step >= self.positions || token as usize >= self.vocab {
            return Err(Error::Model(
                "translation: token or position out of range".into(),
            ));
        }
        let (du, fu, hu, head) = (u(d)?, u(self.ffn)?, u(d / HEAD)?, u(HEAD)?);
        let pos = u(self.step)?;
        let len = pos + 1;
        let rows = u(self.rows)?;
        let attn_scale = 1.0 / (HEAD as f32).sqrt();
        let g = &self.gpu;
        let mut r = g.run();
        r.embed(
            &self.embed,
            token,
            &self.dec_pos,
            pos,
            &self.x,
            0,
            du,
            (d as f32).sqrt(),
        );
        let row = |n: u32, k: u32, flags: u32| Params {
            n,
            k,
            ldb: n,
            flags,
            ..Params::default()
        };
        // Attention of the one query row over `keys` rows of the caches.
        let attend = |r: &mut crate::Run<'_>, kc: &Buffer, vc: &Buffer, keys: u32| {
            r.matmul(
                &self.xq,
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
            r.softmax(&self.scores, hu, keys, attn_scale);
            r.matmul(
                &self.scores,
                vc,
                &self.xo,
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
        // Post-norm: each block adds to its input, the layer norm writes to the other row.
        let (mut cur, mut other) = (&self.x, &self.y);
        for l in &self.dec_layers {
            let a = &l.attn;
            r.gemv(cur, &a.q.0, &self.xq, Some(&a.q.1), row(du, du, 0));
            let at = Params {
                offc: pos * du,
                ..row(du, du, 0)
            };
            r.gemv(cur, &a.k.0, &l.own_k, Some(&a.k.1), at);
            r.gemv(cur, &a.v.0, &l.own_v, Some(&a.v.1), at);
            attend(&mut r, &l.own_k, &l.own_v, len);
            r.gemv(
                &self.xo,
                &a.out.0,
                cur,
                Some(&a.out.1),
                row(du, du, ACCUMULATE),
            );
            r.layer_norm(cur, other, &l.ln1.0, &l.ln1.1, 1, du, EPS);
            std::mem::swap(&mut cur, &mut other);
            let c = &l.cross;
            r.gemv(cur, &c.q.0, &self.xq, Some(&c.q.1), row(du, du, 0));
            attend(&mut r, &l.cross_k, &l.cross_v, rows);
            r.gemv(
                &self.xo,
                &c.out.0,
                cur,
                Some(&c.out.1),
                row(du, du, ACCUMULATE),
            );
            r.layer_norm(cur, other, &l.ln2.0, &l.ln2.1, 1, du, EPS);
            std::mem::swap(&mut cur, &mut other);
            r.gemv(cur, &l.fc1.0, &self.xff, Some(&l.fc1.1), row(fu, du, 0));
            r.swish(&self.xff, fu);
            r.gemv(
                &self.xff,
                &l.fc2.0,
                cur,
                Some(&l.fc2.1),
                row(du, fu, ACCUMULATE),
            );
            r.layer_norm(cur, other, &l.ln3.0, &l.ln3.1, 1, du, EPS);
            std::mem::swap(&mut cur, &mut other);
        }
        let vu = u(self.vocab)?;
        r.gemv(
            cur,
            &self.embed,
            &self.logits,
            Some(&self.final_bias),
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
