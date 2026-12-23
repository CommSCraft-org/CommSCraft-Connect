use super::*;

/// The machine's GPU, or `None` (CI has none: the GPU tests then only say so).
fn gpu() -> Option<Gpu> {
    match Gpu::open(None) {
        Ok(g) => Some(g),
        Err(e) => {
            eprintln!("skipped: {e}");
            None
        }
    }
}

fn data(n: usize, seed: u32) -> Vec<f32> {
    (0..n)
        .map(|i| {
            ((i as u32).wrapping_mul(2654435761).wrapping_add(seed) % 1000) as f32 / 500.0 - 1.0
        })
        .collect()
}

fn close(a: &[f32], b: &[f32], tol: f32) {
    assert_eq!(a.len(), b.len());
    let worst = a
        .iter()
        .zip(b)
        .map(|(x, y)| (x - y).abs() / (1.0 + y.abs()))
        .fold(0f32, f32::max);
    assert!(worst < tol, "difference {worst}");
}

/// A product with odd sizes (edges of the tiles), bias, a transposed B and accumulation.
#[test]
fn matmul_matches_the_cpu() {
    let Some(g) = gpu() else { return };
    // Small sizes take the 64-tile kernel, the large ones the 128-tile kernel; ragged edges.
    for (m, n, k) in [(70, 45, 33), (300, 270, 37), (257, 513, 20)] {
        for trans in [true, false] {
            matmul_case(&g, m, n, k, trans);
        }
    }
}

fn matmul_case(g: &Gpu, m: usize, n: usize, k: usize, trans: bool) {
    let a = data(m * k, 1);
    let b = data(k * n, 2);
    let bt: Vec<f32> = (0..n * k).map(|i| b[(i % k) * n + i / k]).collect();
    let bias = data(n, 3);
    let start = data(m * n, 4);
    let mut want = start.clone();
    for r in 0..m {
        for c in 0..n {
            let s: f32 = (0..k).map(|i| a[r * k + i] * b[i * n + c]).sum();
            want[r * n + c] += s + bias[c];
        }
    }
    let (ga, gb, gbias) = (
        g.upload(&a).unwrap(),
        g.upload(if trans { &bt } else { &b }).unwrap(),
        g.upload(&bias).unwrap(),
    );
    let gc = g.upload(&start).unwrap();
    let mut r = g.run();
    r.matmul(
        &ga,
        &gb,
        &gc,
        Some(&gbias),
        Params {
            m: m as u32,
            n: n as u32,
            k: k as u32,
            lda: k as u32,
            ldb: if trans { k as u32 } else { n as u32 },
            ldc: n as u32,
            flags: if trans {
                TRANS_B | ACCUMULATE
            } else {
                ACCUMULATE
            },
            ..Params::default()
        },
        1,
    );
    r.submit().unwrap();
    close(&g.read(&gc, m * n).unwrap(), &want, 1e-4);
}

/// Batches with strides: two heads side by side in one row, as in attention.
#[test]
fn batched_heads() {
    let Some(g) = gpu() else { return };
    let (t, head, heads) = (5, 4, 2);
    let w = head * heads;
    let q = data(t * w, 5);
    let k = data(t * w, 6);
    let mut want = vec![0f32; heads * t * t];
    for h in 0..heads {
        for i in 0..t {
            for j in 0..t {
                want[h * t * t + i * t + j] = (0..head)
                    .map(|e| q[i * w + h * head + e] * k[j * w + h * head + e])
                    .sum();
            }
        }
    }
    let (gq, gk) = (g.upload(&q).unwrap(), g.upload(&k).unwrap());
    let s = g.zeros(heads * t * t).unwrap();
    let mut r = g.run();
    r.matmul(
        &gq,
        &gk,
        &s,
        None,
        Params {
            m: t as u32,
            n: t as u32,
            k: head as u32,
            lda: w as u32,
            ldb: w as u32,
            ldc: t as u32,
            sa: head as u32,
            sb: head as u32,
            sc: (t * t) as u32,
            flags: TRANS_B,
            ..Params::default()
        },
        heads as u32,
    );
    r.submit().unwrap();
    close(&g.read(&s, heads * t * t).unwrap(), &want, 1e-5);
}

#[test]
fn norm_softmax_gelu_add() {
    let Some(g) = gpu() else { return };
    let (rows, width) = (3, 300);
    let x = data(rows * width, 7);
    let gamma = data(width, 8);
    let beta = data(width, 9);
    let mut want_ln = vec![0f32; rows * width];
    let mut want_sm = vec![0f32; rows * width];
    for r in 0..rows {
        let row = &x[r * width..(r + 1) * width];
        let mean = row.iter().sum::<f32>() / width as f32;
        let var = row.iter().map(|v| (v - mean).powi(2)).sum::<f32>() / width as f32;
        let mx = row.iter().map(|v| v * 0.5).fold(f32::MIN, f32::max);
        let sum: f32 = row.iter().map(|v| (v * 0.5 - mx).exp()).sum();
        for i in 0..width {
            want_ln[r * width + i] = (row[i] - mean) / (var + 1e-5).sqrt() * gamma[i] + beta[i];
            want_sm[r * width + i] = (row[i] * 0.5 - mx).exp() / sum;
        }
    }
    let (gx, gg, gb) = (
        g.upload(&x).unwrap(),
        g.upload(&gamma).unwrap(),
        g.upload(&beta).unwrap(),
    );
    let ln = g.zeros(rows * width).unwrap();
    let sm = g.upload(&x).unwrap();
    let ge = g.upload(&x).unwrap();
    let mut r = g.run();
    r.layer_norm(&gx, &ln, &gg, &gb, rows as u32, width as u32, 1e-5);
    r.softmax(&sm, rows as u32, width as u32, 0.5);
    r.gelu(&ge, (rows * width) as u32);
    r.add(&ge, &gx, (rows * width) as u32);
    r.submit().unwrap();
    close(&g.read(&ln, rows * width).unwrap(), &want_ln, 1e-5);
    close(&g.read(&sm, rows * width).unwrap(), &want_sm, 1e-5);
    // GELU (with erf) plus x
    let want_ge: Vec<f32> = x
        .iter()
        .map(|v| {
            let e = libm_erf(v / std::f32::consts::SQRT_2);
            0.5 * v * (1.0 + e) + v
        })
        .collect();
    close(&g.read(&ge, rows * width).unwrap(), &want_ge, 1e-5);
}

/// Swish (Marian's activation) and the scaled embedding row written at an offset.
#[test]
fn swish_and_scaled_embedding() {
    let Some(g) = gpu() else { return };
    let x = data(700, 3);
    let sw = g.upload(&x).unwrap();
    let (table, pos) = (data(4 * 8, 4), data(3 * 8, 5));
    let (gt, gp) = (g.upload(&table).unwrap(), g.upload(&pos).unwrap());
    let out = g.zeros(2 * 8).unwrap();
    let mut r = g.run();
    r.swish(&sw, 700);
    r.embed(&gt, 2, &gp, 1, &out, 1, 8, 2.5);
    r.submit().unwrap();
    let want: Vec<f32> = x.iter().map(|v| v / (1.0 + (-v).exp())).collect();
    close(&g.read(&sw, 700).unwrap(), &want, 1e-5);
    let mut want = vec![0f32; 8];
    want.extend((0..8).map(|i| 2.5 * table[16 + i] + pos[8 + i]));
    close(&g.read(&out, 16).unwrap(), &want, 1e-6);
}

/// erf by its series (|x| ≤ 1 here), as the reference.
fn libm_erf(x: f32) -> f32 {
    let x = f64::from(x);
    let mut term = x;
    let mut sum = x;
    for n in 1..30 {
        term *= -x * x / n as f64;
        sum += term / (2 * n + 1) as f64;
    }
    (sum * 2.0 / std::f64::consts::PI.sqrt()) as f32
}

/// im2col of both layouts, with padding and stride 2.
#[test]
fn im2col_layouts() {
    let Some(g) = gpu() else { return };
    let (ch, steps) = (3, 6);
    let cm = data(ch * steps, 10); // [ch][step]
    let tm: Vec<f32> = (0..steps * ch)
        .map(|i| cm[(i % ch) * steps + i / ch])
        .collect(); // [step][ch]
    let at = |t: usize, c: usize, kk: usize, stride: usize| -> f32 {
        let pos = (t * stride + kk) as i64 - 1;
        if pos < 0 || pos >= steps as i64 {
            0.0
        } else {
            cm[c * steps + pos as usize]
        }
    };
    for (stride, input, flags) in [(1, &cm, 0), (2, &tm, 1)] {
        let out_steps = steps / stride;
        let want: Vec<f32> = (0..out_steps * ch * 3)
            .map(|i| at(i / (ch * 3), (i % (ch * 3)) / 3, i % 3, stride))
            .collect();
        let gi = g.upload(input).unwrap();
        let go = g.zeros(want.len()).unwrap();
        let mut r = g.run();
        r.im2col(
            &gi,
            &go,
            Params {
                m: out_steps as u32,
                n: ch as u32,
                k: steps as u32,
                lda: stride as u32,
                flags,
                ..Params::default()
            },
        );
        r.submit().unwrap();
        assert_eq!(g.read(&go, want.len()).unwrap(), want);
    }
}

/// The encoder on the GPU gives what tract gives for the installed model (30 s window, the
/// ONNX file's full positional table). Needs a GPU and the model: run with `--ignored`.
#[test]
#[ignore]
fn encoder_matches_tract() {
    learn_syscalls();
    use tract_onnx::prelude::*;
    let dir = std::env::var_os("COMMSCRAFT_WHISPER_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| {
                std::path::PathBuf::from(h).join(".local/share/CommSCraft-Connect/models/whisper")
            })
        })
        .unwrap();
    let path = dir.join("encoder_model.onnx");
    let Some(g) = gpu() else { return };
    eprintln!("{}: 128 tiles {}", g.name, g.big_tiles());
    let enc = whisper::Encoder::load(std::sync::Arc::new(g), &path).unwrap();
    let frames = 3000;
    let mel: Vec<f32> = (0..enc.mels() * frames)
        .map(|i| (i as f32 * 0.013).sin() * 0.8)
        .collect();
    let t = std::time::Instant::now();
    let got = enc.encode(&mel, frames).unwrap();
    eprintln!("GPU first: {} ms", t.elapsed().as_millis());
    let t = std::time::Instant::now();
    let got2 = enc.encode(&mel, frames).unwrap();
    eprintln!("GPU: {} ms", t.elapsed().as_millis());
    assert_eq!(got, got2);
    // The window CommSCraft uses for a sentence (10 s).
    let short: Vec<f32> = (0..enc.mels())
        .flat_map(|m| mel[m * frames..m * frames + 1000].to_vec())
        .collect();
    for _ in 0..3 {
        let t = std::time::Instant::now();
        let s = enc.encode(&short, 1000).unwrap();
        eprintln!(
            "GPU 10 s: {} ms ({} values)",
            t.elapsed().as_millis(),
            s.len()
        );
    }
    let plan = tract_onnx::onnx()
        .with_ignore_output_shapes(true)
        .with_ignore_value_info(true)
        .model_for_path(&path)
        .unwrap()
        .with_input_fact(0, f32::fact([1, enc.mels(), frames]).into())
        .unwrap()
        .into_optimized()
        .unwrap()
        .into_runnable()
        .unwrap();
    let input: Tensor = tract_ndarray::Array3::from_shape_vec((1, enc.mels(), frames), mel)
        .unwrap()
        .into();
    for _ in 0..2 {
        let t = std::time::Instant::now();
        let _ = plan.run(tvec!(input.clone().into())).unwrap();
        eprintln!("tract 30 s: {} ms", t.elapsed().as_millis());
    }
    let want: Vec<f32> = plan.run(tvec!(input.into())).unwrap()[0]
        .to_plain_array_view::<f32>()
        .unwrap()
        .iter()
        .copied()
        .collect();
    let worst = got
        .iter()
        .zip(&want)
        .map(|(a, b)| (a - b).abs())
        .fold(0f32, f32::max);
    eprintln!("largest difference {worst}");
    assert!(worst < 1e-2, "{worst}");
}

#[test]
#[ignore]
fn matmul_speed() {
    let Some(g) = gpu() else { return };
    let (m, n, k) = (1500usize, 3072usize, 768usize);
    let ga = g.upload(&data(m * k, 1)).unwrap();
    let gb = g.upload(&data(n * k, 2)).unwrap();
    let gc = g.zeros(m * n).unwrap();
    let p = Params {
        m: m as u32,
        n: n as u32,
        k: k as u32,
        lda: k as u32,
        ldb: k as u32,
        ldc: n as u32,
        flags: TRANS_B,
        ..Params::default()
    };
    for reps in [1usize, 20] {
        let t = std::time::Instant::now();
        let mut r = g.run();
        for _ in 0..reps {
            r.matmul(&ga, &gb, &gc, None, p, 1);
        }
        r.submit().unwrap();
        let _ = g.read(&gc, 4).unwrap();
        let s = t.elapsed().as_secs_f64();
        eprintln!(
            "matmul x{reps}: {:.1} ms, {:.0} GFLOPS",
            s * 1e3,
            2.0 * (m * n * k * reps) as f64 / s / 1e9
        );
    }
}

/// The decoder on the GPU gives the logits tract gives for the installed model: four tokens
/// (start, German, transcribe, no timestamps) against a made-up encoder output of 500 rows.
/// Needs a GPU and the model: run with `--ignored`.
#[test]
#[ignore]
fn decoder_matches_tract() {
    learn_syscalls();
    use tract_onnx::prelude::*;
    let dir = std::env::var_os("COMMSCRAFT_WHISPER_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| {
                std::path::PathBuf::from(h).join(".local/share/CommSCraft-Connect/models/whisper")
            })
        })
        .unwrap();
    let path = dir.join("decoder_model.onnx");
    let Some(g) = gpu() else { return };
    let mut dec = whisper::Decoder::load(std::sync::Arc::new(g), &path, 1500).unwrap();
    let (rows, width) = (500usize, 768usize);
    let features: Vec<f32> = (0..rows * width)
        .map(|i| ((i as f32) * 0.0071).sin() * 0.9)
        .collect();
    let tokens: [i64; 4] = [50258, 50261, 50359, 50363];
    let t = std::time::Instant::now();
    dec.begin(&features, rows).unwrap();
    eprintln!("begin: {} ms", t.elapsed().as_millis());
    let mut got = Vec::new();
    for &tok in &tokens {
        got.push(dec.next(tok as u32).unwrap());
    }
    let t = std::time::Instant::now();
    for _ in 0..20 {
        dec.next(1000).unwrap();
    }
    eprintln!(
        "GPU decoder step: {:.1} ms",
        t.elapsed().as_secs_f64() * 1e3 / 20.0
    );
    let plan = tract_onnx::onnx()
        .with_ignore_output_shapes(true)
        .with_ignore_value_info(true)
        .model_for_path(&path)
        .unwrap()
        .with_input_fact(0, i64::fact([1, 4]).into())
        .unwrap()
        .with_input_fact(1, f32::fact([1, rows, width]).into())
        .unwrap()
        .into_optimized()
        .unwrap()
        .into_runnable()
        .unwrap();
    let ids: Tensor = tract_ndarray::Array2::from_shape_vec((1, 4), tokens.to_vec())
        .unwrap()
        .into();
    let enc: Tensor = tract_ndarray::Array3::from_shape_vec((1, rows, width), features)
        .unwrap()
        .into();
    let out = plan.run(tvec!(ids.into(), enc.into())).unwrap();
    let logits = out[0].to_plain_array_view::<f32>().unwrap();
    let vocab = dec.vocab();
    let mut worst = 0f32;
    for (pos, g) in got.iter().enumerate() {
        let want: Vec<f32> = logits
            .iter()
            .skip(pos * vocab)
            .take(vocab)
            .copied()
            .collect();
        let diff = g
            .iter()
            .zip(&want)
            .map(|(a, b)| (a - b).abs())
            .fold(0f32, f32::max);
        let argmax = |v: &[f32]| {
            v.iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .map(|x| x.0)
        };
        eprintln!(
            "position {pos}: largest difference {diff}, best {:?} / {:?}",
            argmax(g),
            argmax(&want)
        );
        assert_eq!(argmax(g), argmax(&want));
        worst = worst.max(diff);
    }
    assert!(worst < 2e-2, "{worst}");
}

/// Issue #315: with `COMMSCRAFT_SECCOMP_LEARN=1` the GPU tests run under the model helper's
/// system call filter in its learning mode, so the kernel log names every call of this GPU's
/// driver outside the allow list (measuring NVIDIA and Intel without the whole client); with
/// `COMMSCRAFT_SECCOMP_STRICT=1` under the filter itself, which must not change their results.
fn learn_syscalls() {
    let on = |name: &str| std::env::var(name).is_ok_and(|v| v.trim() == "1");
    if on(commscraft_seccomp::LEARN) {
        commscraft_seccomp::apply(commscraft_seccomp::Calls::Gpu).unwrap();
    } else if on("COMMSCRAFT_SECCOMP_STRICT") {
        for p in commscraft_seccomp::programs(commscraft_seccomp::Calls::Gpu, false).unwrap() {
            commscraft_seccomp::apply_program(&p).unwrap();
        }
    }
}

/// The translation model (OPUS-MT) on the GPU gives the logits of the ONNX files run by tract:
/// encoder, then the decoder on three tokens. `COMMSCRAFT_MT_TEST_DIR` (default: the installed
/// German–English model). Needs a GPU and the model: run with `--ignored`.
#[test]
#[ignore]
fn translator_matches_tract() {
    use tract_onnx::prelude::*;
    learn_syscalls();
    let dir = std::env::var_os("COMMSCRAFT_MT_TEST_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| {
                std::path::PathBuf::from(h)
                    .join(".local/share/CommSCraft-Connect/models/opus-mt-de-en")
            })
        })
        .unwrap();
    let Some(g) = gpu() else { return };
    let t = std::time::Instant::now();
    let mut tr = marian::Translator::load(std::sync::Arc::new(g), &dir).unwrap();
    eprintln!("load: {} ms", t.elapsed().as_millis());
    let vocab = tr.vocab();
    let pad = (vocab - 1) as i64;
    let input: Vec<i64> = vec![1530, 23, 2310, 9, 88, 4021, 3, 0];
    let out_tokens: Vec<i64> = vec![pad, 214, 32];
    let n = input.len();
    let t = std::time::Instant::now();
    tr.begin(&input.iter().map(|&t| t as u32).collect::<Vec<_>>())
        .unwrap();
    let got: Vec<Vec<f32>> = out_tokens
        .iter()
        .map(|&t| tr.next(t as u32).unwrap())
        .collect();
    eprintln!("GPU: {} ms", t.elapsed().as_millis());
    let t = std::time::Instant::now();
    for _ in 0..20 {
        tr.next(500).unwrap();
    }
    eprintln!(
        "GPU decoder step: {:.1} ms",
        t.elapsed().as_secs_f64() * 1e3 / 20.0
    );
    let plan = |file: &str, facts: Vec<InferenceFact>| {
        let mut m = tract_onnx::onnx()
            .with_ignore_output_shapes(true)
            .with_ignore_value_info(true)
            .model_for_path(dir.join(file))
            .unwrap();
        for (i, f) in facts.into_iter().enumerate() {
            m = m.with_input_fact(i, f).unwrap();
        }
        m.into_optimized().unwrap().into_runnable().unwrap()
    };
    let ids: Tensor = tract_ndarray::Array2::from_shape_vec((1, n), input.clone())
        .unwrap()
        .into();
    let mask: Tensor = tract_ndarray::Array2::<i64>::ones((1, n)).into();
    let enc = plan(
        "encoder_model.onnx",
        vec![i64::fact([1, n]).into(), i64::fact([1, n]).into()],
    );
    let states = enc
        .run(tvec!(ids.into(), mask.clone().into()))
        .unwrap()
        .remove(0);
    let width = states.shape()[2];
    let dec = plan(
        "decoder_model.onnx",
        vec![
            i64::fact([1, n]).into(),
            i64::fact([1, out_tokens.len()]).into(),
            f32::fact([1, n, width]).into(),
        ],
    );
    let toks: Tensor = tract_ndarray::Array2::from_shape_vec((1, 3), out_tokens.clone())
        .unwrap()
        .into();
    let out = dec.run(tvec!(mask.into(), toks.into(), states)).unwrap();
    let logits = out[0].to_plain_array_view::<f32>().unwrap();
    let argmax = |v: &[f32]| {
        v.iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map(|x| x.0)
    };
    let mut worst = 0f32;
    for (pos, g) in got.iter().enumerate() {
        let want: Vec<f32> = logits
            .iter()
            .skip(pos * vocab)
            .take(vocab)
            .copied()
            .collect();
        let diff = g
            .iter()
            .zip(&want)
            .map(|(a, b)| (a - b).abs())
            .fold(0f32, f32::max);
        eprintln!(
            "position {pos}: largest difference {diff}, best {:?} / {:?}",
            argmax(g),
            argmax(&want)
        );
        assert_eq!(argmax(g), argmax(&want));
        worst = worst.max(diff);
    }
    assert!(worst < 2e-2, "{worst}");
}
