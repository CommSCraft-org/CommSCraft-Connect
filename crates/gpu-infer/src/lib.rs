//! The local models on the GPU (I-22): own compute shaders (WGSL) on wgpu over Vulkan, one path
//! for AMD, Intel and NVIDIA, pure Rust, no `unsafe`. tract on the CPU stays the fallback; every
//! kernel and the model built from them are checked against tract or a CPU reference.
//!
//! The device is the one GPU chosen by `commscraft-gpu-select` (matched by its PCI address); a
//! software rasteriser (a "GPU" that is the CPU) is refused, since tract does that better.
//! Validation errors of wgpu are caught and returned instead of ending the process.

#![warn(missing_docs)]

use std::sync::{Arc, Mutex};

use wgpu::util::DeviceExt;

pub mod marian;
pub mod whisper;

#[cfg(test)]
mod tests;

const KERNELS: &str = include_str!("kernels.wgsl");
/// The largest buffer asked for (design: 1 GiB; the encoder needs well below).
const MAX_BUFFER: u64 = 1 << 30;

/// Why a GPU computation could not be done.
#[derive(Debug)]
pub enum Error {
    /// No usable GPU (none, only a software one, or not the chosen one).
    NoDevice(String),
    /// The GPU reported an error (validation, out of memory, lost device).
    Gpu(String),
    /// A model file or its shapes do not fit.
    Model(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NoDevice(e) => write!(f, "no GPU for the models: {e}"),
            Error::Gpu(e) => write!(f, "GPU: {e}"),
            Error::Model(e) => write!(f, "model: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// The parameters of a kernel call (same layout as `P` in the shader: 14 u32, 2 f32).
#[derive(Clone, Copy, Default)]
pub(crate) struct Params {
    pub m: u32,
    pub n: u32,
    pub k: u32,
    pub lda: u32,
    pub ldb: u32,
    pub ldc: u32,
    pub offa: u32,
    pub offb: u32,
    pub offc: u32,
    pub sa: u32,
    pub sb: u32,
    pub sc: u32,
    pub flags: u32,
    pub count: u32,
    pub scale: f32,
    pub eps: f32,
}

impl Params {
    fn bytes(&self) -> Vec<u8> {
        let words = [
            self.m, self.n, self.k, self.lda, self.ldb, self.ldc, self.offa, self.offb, self.offc,
            self.sa, self.sb, self.sc, self.flags, self.count,
        ];
        let mut b: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        b.extend_from_slice(&self.scale.to_le_bytes());
        b.extend_from_slice(&self.eps.to_le_bytes());
        b
    }
}

pub(crate) const TRANS_B: u32 = 1;
pub(crate) const BIAS: u32 = 2;
pub(crate) const ACCUMULATE: u32 = 4;
/// flags of the activation kernel: swish instead of GELU.
const SWISH: u32 = 1;

/// A tensor on the GPU (f32 values).
pub struct Buffer {
    buf: wgpu::Buffer,
    len: usize,
}

impl Buffer {
    /// The number of f32 values.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the tensor holds no values.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

struct Pipelines {
    matmul: wgpu::ComputePipeline,
    matmul_big: wgpu::ComputePipeline,
    im2col: wgpu::ComputePipeline,
    gelu: wgpu::ComputePipeline,
    add: wgpu::ComputePipeline,
    layer_norm: wgpu::ComputePipeline,
    softmax: wgpu::ComputePipeline,
    gemv: wgpu::ComputePipeline,
    embed: wgpu::ComputePipeline,
}

/// The chosen GPU with the kernels compiled.
pub struct Gpu {
    device: wgpu::Device,
    queue: wgpu::Queue,
    layout: wgpu::BindGroupLayout,
    pipelines: Pipelines,
    placeholder: wgpu::Buffer,
    /// What wgpu reported outside an error scope (taken after each run).
    fault: Arc<Mutex<Option<String>>>,
    /// Large products with 128 × 128 tiles (faster on some GPUs, slower on others: measured
    /// once when the GPU is opened).
    big_tiles: bool,
    /// The adapter's name and its driver, as shown to the user.
    pub name: String,
}

/// What a command list does, recorded and then run at once.
pub(crate) struct Run<'g> {
    gpu: &'g Gpu,
    encoder: wgpu::CommandEncoder,
}

fn f32_bytes(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn groups_1d(count: u32) -> (u32, u32) {
    let groups = count.div_ceil(256).max(1);
    if groups <= 65535 {
        (groups, 1)
    } else {
        (65535, groups.div_ceil(65535))
    }
}

fn rows_2d(rows: u32) -> (u32, u32) {
    if rows <= 65535 {
        (rows.max(1), 1)
    } else {
        (65535, rows.div_ceil(65535))
    }
}

impl Gpu {
    /// Opens the GPU with this PCI address (`0000:03:00.0`), or the first hardware GPU.
    pub fn open(pci: Option<&str>) -> Result<Gpu, Error> {
        pollster::block_on(Self::open_async(pci))
    }

    async fn open_async(pci: Option<&str>) -> Result<Gpu, Error> {
        let mut desc = wgpu::InstanceDescriptor::new_without_display_handle();
        desc.backends = wgpu::Backends::VULKAN;
        let instance = wgpu::Instance::new(desc);
        let adapters = instance.enumerate_adapters(wgpu::Backends::VULKAN).await;
        let usable = |a: &wgpu::Adapter| a.get_info().device_type != wgpu::DeviceType::Cpu;
        let adapter = adapters
            .into_iter()
            .filter(usable)
            .find(|a| pci.is_none_or(|p| a.get_info().device_pci_bus_id.eq_ignore_ascii_case(p)))
            .ok_or_else(|| {
                Error::NoDevice(match pci {
                    Some(p) => format!("no Vulkan device at {p}"),
                    None => "no Vulkan GPU".into(),
                })
            })?;
        let info = adapter.get_info();
        let supported = adapter.limits();
        let limits = wgpu::Limits {
            max_storage_buffer_binding_size: supported.max_storage_buffer_binding_size,
            max_buffer_size: supported.max_buffer_size.min(MAX_BUFFER),
            ..wgpu::Limits::default()
        };
        let (device, queue) = adapter
            .request_device(&wgpu::DeviceDescriptor {
                label: Some("commscraft-models"),
                required_limits: limits,
                ..Default::default()
            })
            .await
            .map_err(|e| Error::NoDevice(e.to_string()))?;
        let fault: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        {
            let fault = Arc::clone(&fault);
            device.on_uncaptured_error(Arc::new(move |e: wgpu::Error| {
                if let Ok(mut f) = fault.lock() {
                    f.get_or_insert_with(|| e.to_string());
                }
            }));
        }
        let scope = device.push_error_scope(wgpu::ErrorFilter::Validation);
        let entry = |binding: u32, ty: wgpu::BindingType| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::COMPUTE,
            ty,
            count: None,
        };
        let storage = |read_only: bool| wgpu::BindingType::Buffer {
            ty: wgpu::BufferBindingType::Storage { read_only },
            has_dynamic_offset: false,
            min_binding_size: None,
        };
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: None,
            entries: &[
                entry(0, storage(true)),
                entry(1, storage(true)),
                entry(2, storage(false)),
                entry(
                    3,
                    wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: None,
                    },
                ),
                entry(4, storage(true)),
            ],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: None,
            bind_group_layouts: &[Some(&layout)],
            immediate_size: 0,
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("kernels"),
            source: wgpu::ShaderSource::Wgsl(KERNELS.into()),
        });
        let pipeline = |entry: &str| {
            device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                label: Some(entry),
                layout: Some(&pipeline_layout),
                module: &module,
                entry_point: Some(entry),
                compilation_options: Default::default(),
                cache: None,
            })
        };
        let pipelines = Pipelines {
            matmul: pipeline("matmul"),
            matmul_big: pipeline("matmul_big"),
            im2col: pipeline("im2col"),
            gelu: pipeline("gelu"),
            add: pipeline("add"),
            layer_norm: pipeline("layer_norm"),
            softmax: pipeline("softmax"),
            gemv: pipeline("gemv"),
            embed: pipeline("embed"),
        };
        let placeholder = device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size: 16,
            usage: wgpu::BufferUsages::STORAGE,
            mapped_at_creation: false,
        });
        if let Some(e) = scope.pop().await {
            return Err(Error::Gpu(format!("kernels: {e}")));
        }
        let mut gpu = Gpu {
            device,
            queue,
            layout,
            pipelines,
            placeholder,
            fault,
            big_tiles: false,
            name: format!("{} ({})", info.name, info.driver),
        };
        gpu.big_tiles = gpu.big_tiles_faster()?;
        Ok(gpu)
    }

    /// Times both matmul kernels on a product of the size of a Whisper layer and says whether
    /// the 128-tile kernel won. Each kernel runs once to warm up, then three times timed.
    fn big_tiles_faster(&self) -> Result<bool, Error> {
        let (m, n, k) = (1024u32, 1024u32, 512u32);
        let a = self.zeros((m * k) as usize)?;
        let b = self.zeros((n * k) as usize)?;
        let c = self.zeros((m * n) as usize)?;
        let p = Params {
            m,
            n,
            k,
            lda: k,
            ldb: k,
            ldc: n,
            flags: TRANS_B,
            ..Params::default()
        };
        let time = |big: bool| -> Result<std::time::Duration, Error> {
            let mut r = self.run();
            r.matmul_with(&a, &b, &c, None, p, 1, big);
            r.submit()?;
            self.read(&c, 1)?;
            let start = std::time::Instant::now();
            let mut r = self.run();
            for _ in 0..3 {
                r.matmul_with(&a, &b, &c, None, p, 1, big);
            }
            r.submit()?;
            self.read(&c, 1)?;
            Ok(start.elapsed())
        };
        let small = time(false)?;
        let big = time(true)?;
        Ok(big < small)
    }

    /// Whether large products use the 128-tile kernel on this GPU.
    pub fn big_tiles(&self) -> bool {
        self.big_tiles
    }

    fn check_size(&self, len: usize) -> Result<u64, Error> {
        let bytes = (len as u64)
            .checked_mul(4)
            .filter(|b| *b <= self.device.limits().max_buffer_size)
            .ok_or_else(|| Error::Gpu(format!("buffer of {len} values too large")))?;
        Ok(bytes.max(16))
    }

    /// A tensor with these values.
    pub fn upload(&self, values: &[f32]) -> Result<Buffer, Error> {
        self.check_size(values.len())?;
        let mut bytes = f32_bytes(values);
        bytes.resize(bytes.len().max(16), 0);
        let buf = self
            .device
            .create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: None,
                contents: &bytes,
                usage: wgpu::BufferUsages::STORAGE
                    | wgpu::BufferUsages::COPY_SRC
                    | wgpu::BufferUsages::COPY_DST,
            });
        Ok(Buffer {
            buf,
            len: values.len(),
        })
    }

    /// A tensor of `len` values (zero).
    pub fn zeros(&self, len: usize) -> Result<Buffer, Error> {
        let size = self.check_size(len)?;
        let buf = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size,
            usage: wgpu::BufferUsages::STORAGE
                | wgpu::BufferUsages::COPY_SRC
                | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        Ok(Buffer { buf, len })
    }

    /// Writes values into a tensor from its start.
    pub fn write(&self, to: &Buffer, values: &[f32]) -> Result<(), Error> {
        if values.len() > to.len {
            return Err(Error::Gpu("write beyond the tensor".into()));
        }
        self.queue.write_buffer(&to.buf, 0, &f32_bytes(values));
        Ok(())
    }

    /// The first `len` values of a tensor (waits for the GPU).
    pub fn read(&self, from: &Buffer, len: usize) -> Result<Vec<f32>, Error> {
        if len > from.len {
            return Err(Error::Gpu("read beyond the tensor".into()));
        }
        let size = self.check_size(len)?;
        let staging = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: None,
            size,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let mut enc = self.device.create_command_encoder(&Default::default());
        enc.copy_buffer_to_buffer(&from.buf, 0, &staging, 0, size);
        self.queue.submit([enc.finish()]);
        let slice = staging.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        self.device
            .poll(wgpu::PollType::wait_indefinitely())
            .map_err(|e| Error::Gpu(e.to_string()))?;
        rx.recv()
            .map_err(|e| Error::Gpu(e.to_string()))?
            .map_err(|e| Error::Gpu(e.to_string()))?;
        let view = slice
            .get_mapped_range()
            .map_err(|e| Error::Gpu(e.to_string()))?;
        let values = view
            .as_chunks::<4>()
            .0
            .iter()
            .take(len)
            .map(|b| f32::from_le_bytes(*b))
            .collect();
        drop(view);
        staging.unmap();
        self.take_fault()?;
        Ok(values)
    }

    fn take_fault(&self) -> Result<(), Error> {
        match self.fault.lock().ok().and_then(|mut f| f.take()) {
            Some(e) => Err(Error::Gpu(e)),
            None => Ok(()),
        }
    }

    pub(crate) fn run(&self) -> Run<'_> {
        Run {
            gpu: self,
            encoder: self.device.create_command_encoder(&Default::default()),
        }
    }
}

impl Run<'_> {
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &mut self,
        pipeline: &wgpu::ComputePipeline,
        a: Option<&Buffer>,
        b: Option<&Buffer>,
        c: &Buffer,
        d: Option<&Buffer>,
        p: &Params,
        groups: (u32, u32, u32),
    ) {
        let g = self.gpu;
        let params = g
            .device
            .create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: None,
                contents: &p.bytes(),
                usage: wgpu::BufferUsages::UNIFORM,
            });
        fn or<'a>(x: Option<&'a Buffer>, placeholder: &'a wgpu::Buffer) -> &'a wgpu::Buffer {
            x.map(|x| &x.buf).unwrap_or(placeholder)
        }
        let bind = g.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: None,
            layout: &g.layout,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: or(a, &g.placeholder).as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: or(b, &g.placeholder).as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: c.buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: params.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: or(d, &g.placeholder).as_entire_binding(),
                },
            ],
        });
        let mut pass = self.encoder.begin_compute_pass(&Default::default());
        pass.set_pipeline(pipeline);
        pass.set_bind_group(0, &bind, &[]);
        pass.dispatch_workgroups(groups.0, groups.1, groups.2);
    }

    /// Batched matrix product (see `matmul` in the shader); `batch` in the third dimension.
    pub(crate) fn matmul(
        &mut self,
        a: &Buffer,
        b: &Buffer,
        c: &Buffer,
        bias: Option<&Buffer>,
        p: Params,
        batch: u32,
    ) {
        let big = self.gpu.big_tiles && p.m >= 256 && p.n >= 256;
        self.matmul_with(a, b, c, bias, p, batch, big);
    }

    /// `matmul` with the kernel chosen by the caller.
    #[allow(clippy::too_many_arguments)]
    fn matmul_with(
        &mut self,
        a: &Buffer,
        b: &Buffer,
        c: &Buffer,
        bias: Option<&Buffer>,
        p: Params,
        batch: u32,
        big: bool,
    ) {
        let mut p = p;
        if bias.is_some() {
            p.flags |= BIAS;
        }
        // Large products may use 128 × 128 tiles; small ones (attention heads, decoder rows)
        // would leave most of such a tile empty.
        let tile = if big { 128 } else { 64 };
        let groups = (
            p.n.div_ceil(tile).max(1),
            p.m.div_ceil(tile).max(1),
            batch.max(1),
        );
        let pl = if big {
            &self.gpu.pipelines.matmul_big
        } else {
            &self.gpu.pipelines.matmul
        };
        self.dispatch(pl, Some(a), Some(b), c, bias, &p, groups);
    }

    pub(crate) fn im2col(&mut self, x: &Buffer, out: &Buffer, p: Params) {
        let (gx, gy) = groups_1d(p.m * p.n * 3);
        let pl = &self.gpu.pipelines.im2col;
        self.dispatch(pl, Some(x), None, out, None, &p, (gx, gy, 1));
    }

    pub(crate) fn gelu(&mut self, x: &Buffer, count: u32) {
        self.activation(x, count, 0);
    }

    /// Swish (SiLU), x · sigmoid(x), in place (Marian).
    pub(crate) fn swish(&mut self, x: &Buffer, count: u32) {
        self.activation(x, count, SWISH);
    }

    fn activation(&mut self, x: &Buffer, count: u32, flags: u32) {
        let p = Params {
            count,
            flags,
            ..Params::default()
        };
        let (gx, gy) = groups_1d(count);
        let pl = &self.gpu.pipelines.gelu;
        self.dispatch(pl, None, None, x, None, &p, (gx, gy, 1));
    }

    /// x += y (first `count` values).
    pub(crate) fn add(&mut self, x: &Buffer, y: &Buffer, count: u32) {
        let p = Params {
            count,
            ..Params::default()
        };
        let (gx, gy) = groups_1d(count);
        let pl = &self.gpu.pipelines.add;
        self.dispatch(pl, Some(y), None, x, None, &p, (gx, gy, 1));
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn layer_norm(
        &mut self,
        x: &Buffer,
        out: &Buffer,
        gamma: &Buffer,
        beta: &Buffer,
        rows: u32,
        width: u32,
        eps: f32,
    ) {
        let p = Params {
            m: rows,
            n: width,
            eps,
            ..Params::default()
        };
        let (gx, gy) = rows_2d(rows);
        let pl = &self.gpu.pipelines.layer_norm;
        self.dispatch(pl, Some(x), Some(gamma), out, Some(beta), &p, (gx, gy, 1));
    }

    pub(crate) fn softmax(&mut self, x: &Buffer, rows: u32, width: u32, scale: f32) {
        let p = Params {
            m: rows,
            n: width,
            scale,
            ..Params::default()
        };
        let (gx, gy) = rows_2d(rows);
        let pl = &self.gpu.pipelines.softmax;
        self.dispatch(pl, None, None, x, None, &p, (gx, gy, 1));
    }

    /// One row times a matrix (see `gemv` in the shader): `p.n` columns, `p.k` values, offsets
    /// and strides as there.
    pub(crate) fn gemv(
        &mut self,
        a: &Buffer,
        b: &Buffer,
        c: &Buffer,
        bias: Option<&Buffer>,
        p: Params,
    ) {
        let mut p = p;
        if bias.is_some() {
            p.flags |= BIAS;
        }
        let cols = if p.flags & TRANS_B != 0 { 8 } else { 32 };
        let (gx, gy) = rows_2d(p.n.div_ceil(cols));
        let pl = &self.gpu.pipelines.gemv;
        self.dispatch(pl, Some(a), Some(b), c, bias, &p, (gx, gy, 1));
    }

    /// out[at] = scale · table[row] + positions[pos] (rows of `width`; `at` a row of `out`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn embed(
        &mut self,
        table: &Buffer,
        row: u32,
        positions: &Buffer,
        pos: u32,
        out: &Buffer,
        at: u32,
        width: u32,
        scale: f32,
    ) {
        let p = Params {
            offa: row.saturating_mul(width),
            offb: pos.saturating_mul(width),
            offc: at.saturating_mul(width),
            count: width,
            scale,
            ..Params::default()
        };
        let (gx, gy) = groups_1d(width);
        let pl = &self.gpu.pipelines.embed;
        self.dispatch(pl, Some(table), Some(positions), out, None, &p, (gx, gy, 1));
    }

    /// Runs what was recorded.
    pub(crate) fn submit(self) -> Result<(), Error> {
        let Run { gpu, encoder } = self;
        let scope = gpu.device.push_error_scope(wgpu::ErrorFilter::Validation);
        gpu.queue.submit([encoder.finish()]);
        if let Some(e) = pollster::block_on(scope.pop()) {
            return Err(Error::Gpu(e.to_string()));
        }
        gpu.take_fault()
    }
}
