//! The GPUs of this machine, and which one CommSCraft uses (plan for #315 and I-22): one choice
//! for video decoding and the local models, made once, and the only device the sandboxed
//! helpers get.
//!
//! The render nodes (`/dev/dri/renderD*`, not the display devices `card*`) are found through
//! `/sys/class/drm`, with their PCI vendor and kernel driver. A render node allows computing and
//! decoding but no mode setting, so a helper never gets control of the screen. NVIDIA's
//! proprietary driver needs its own device files besides (`/dev/nvidiactl`, `/dev/nvidia0`,
//! `/dev/nvidia-uvm`). Reads of `/sys` are short and bounded; nothing is opened for writing.

#![warn(missing_docs)]

use std::path::{Path, PathBuf};

/// Who made the GPU (PCI vendor ID).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    /// AMD (0x1002).
    Amd,
    /// Intel (0x8086).
    Intel,
    /// NVIDIA (0x10de).
    Nvidia,
    /// Any other vendor, with its PCI vendor ID.
    Other(u16),
}

impl Vendor {
    fn of(id: u16) -> Vendor {
        match id {
            0x1002 => Vendor::Amd,
            0x8086 => Vendor::Intel,
            0x10de => Vendor::Nvidia,
            other => Vendor::Other(other),
        }
    }

    /// The vendor's name for the user: `"AMD"`, `"Intel"`, `"NVIDIA"`, else `"GPU"`.
    pub fn name(self) -> &'static str {
        match self {
            Vendor::Amd => "AMD",
            Vendor::Intel => "Intel",
            Vendor::Nvidia => "NVIDIA",
            Vendor::Other(_) => "GPU",
        }
    }
}

/// One GPU as its render node shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gpu {
    /// `renderD128` …
    pub node: String,
    /// Who made it.
    pub vendor: Vendor,
    /// The kernel driver (`amdgpu`, `i915`, `xe`, `nouveau`, `nvidia` …).
    pub driver: String,
}

impl Gpu {
    /// `/dev/dri/renderD…`
    pub fn device(&self) -> PathBuf {
        Path::new("/dev/dri").join(&self.node)
    }

    /// The device files a sandboxed helper needs for this GPU: its render node, and for NVIDIA's
    /// proprietary driver its control and memory devices (only those that exist).
    pub fn device_files(&self) -> Vec<PathBuf> {
        let mut files = vec![self.device()];
        if self.driver == "nvidia" {
            for f in ["/dev/nvidiactl", "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools"] {
                files.push(PathBuf::from(f));
            }
            // The card's own device: the minor number is not the render node's.
            for i in 0..8 {
                files.push(PathBuf::from(format!("/dev/nvidia{i}")));
            }
        }
        files.retain(|f| f.exists());
        files
    }

    /// The PCI address of the GPU (`0000:03:00.0`), as Vulkan reports it for the device, so a
    /// compute API opens the same GPU as the one chosen here.
    pub fn pci_address(&self) -> Option<String> {
        pci_address_in(Path::new("/sys/class/drm"), &self.node)
    }

    /// Whether the GPU is likely to decode video with VA-API: Mesa's drivers (AMD, and Intel's
    /// own) do; NVIDIA's proprietary driver does not without an extra translation layer.
    pub fn video_capable(&self) -> bool {
        matches!(self.vendor, Vendor::Amd | Vendor::Intel) || self.driver == "nouveau"
    }
}

/// What the GPU is chosen for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Decoding and encoding video (VA-API).
    Video,
    /// The local models (I-22).
    Compute,
}

/// The user's choice in the options.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Preference {
    /// The best GPU for the purpose.
    #[default]
    Automatic,
    /// No GPU at all: everything on the CPU.
    CpuOnly,
    /// This render node (`renderD129`).
    Node(String),
}

/// The longest value read from a file of `/sys` (design).
const MAX_SYS: u64 = 256;

fn read_short(path: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).ok()?;
    let mut s = String::new();
    f.take(MAX_SYS).read_to_string(&mut s).ok()?;
    Some(s.trim().to_string())
}

/// The GPUs of this machine.
pub fn list() -> Vec<Gpu> {
    list_in(Path::new("/sys/class/drm"))
}

fn pci_address_in(drm: &Path, node: &str) -> Option<String> {
    let target = std::fs::read_link(drm.join(node).join("device")).ok()?;
    let name = target.file_name()?.to_str()?;
    // dddd:bb:dd.f
    let ok = name.len() == 12
        && name.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b':',
            10 => b == b'.',
            _ => b.is_ascii_hexdigit(),
        });
    ok.then(|| name.to_ascii_lowercase())
}

/// The GPUs below a `/sys/class/drm` tree (tests give their own).
pub fn list_in(drm: &Path) -> Vec<Gpu> {
    let Ok(entries) = std::fs::read_dir(drm) else {
        return Vec::new();
    };
    let mut gpus: Vec<Gpu> = entries
        .flatten()
        .take(64)
        .filter_map(|e| {
            let node = e.file_name().to_str()?.to_string();
            let number = node.strip_prefix("renderD")?;
            if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let device = e.path().join("device");
            let vendor = read_short(&device.join("vendor"))?;
            let id = u16::from_str_radix(vendor.trim_start_matches("0x"), 16).ok()?;
            let driver = std::fs::read_link(device.join("driver"))
                .ok()
                .and_then(|d| d.file_name()?.to_str().map(str::to_string))
                .unwrap_or_default();
            Some(Gpu {
                node,
                vendor: Vendor::of(id),
                driver,
            })
        })
        .collect();
    gpus.sort_by(|a, b| a.node.cmp(&b.node));
    gpus
}

/// The GPU for a purpose, as the user prefers: for video one with a VA-API driver; for the
/// models a discrete one first (NVIDIA, then AMD), then Intel. `None`: the CPU.
pub fn choose(gpus: &[Gpu], preference: &Preference, purpose: Purpose) -> Option<Gpu> {
    match preference {
        Preference::CpuOnly => None,
        Preference::Node(n) => gpus.iter().find(|g| &g.node == n).cloned(),
        Preference::Automatic => {
            let rank = |g: &Gpu| match (purpose, g.vendor) {
                (Purpose::Video, _) if !g.video_capable() => None,
                (Purpose::Video, Vendor::Amd) => Some(0),
                (Purpose::Video, Vendor::Intel) => Some(1),
                (Purpose::Video, _) => Some(2),
                (Purpose::Compute, Vendor::Nvidia) if g.driver == "nvidia" => Some(0),
                (Purpose::Compute, Vendor::Amd) => Some(1),
                (Purpose::Compute, Vendor::Intel) => Some(2),
                (Purpose::Compute, _) => Some(3),
            };
            gpus.iter()
                .filter_map(|g| rank(g).map(|r| (r, g)))
                .min_by_key(|(r, g)| (*r, g.node.clone()))
                .map(|(_, g)| g.clone())
        }
    }
}

// The fixtures are `/sys` trees with symbolic links, as only Unix makes them.
#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    /// A `/sys/class/drm` tree as on a machine with NVIDIA and Intel, and one with AMD.
    fn tree(name: &str, gpus: &[(&str, &str, &str)]) -> PathBuf {
        let root = std::env::temp_dir().join(format!("cc-gpu-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (node, vendor, driver) in gpus {
            let dev = root.join(node).join("device");
            std::fs::create_dir_all(&dev).unwrap();
            std::fs::write(dev.join("vendor"), format!("{vendor}\n")).unwrap();
            let drv = root.join("drivers").join(driver);
            std::fs::create_dir_all(&drv).unwrap();
            std::os::unix::fs::symlink(&drv, dev.join("driver")).unwrap();
        }
        // Not render nodes: ignored.
        std::fs::create_dir_all(root.join("card0")).unwrap();
        std::fs::create_dir_all(root.join("renderDx")).unwrap();
        root
    }

    #[test]
    fn finds_and_chooses() {
        let two = tree(
            "two",
            &[
                ("renderD128", "0x10de", "nvidia"),
                ("renderD129", "0x8086", "i915"),
            ],
        );
        let gpus = list_in(&two);
        assert_eq!(gpus.len(), 2);
        assert_eq!(gpus[0].vendor, Vendor::Nvidia);
        assert_eq!(gpus[1].driver, "i915");
        // Video on Intel (VA-API), the models on NVIDIA.
        let video = choose(&gpus, &Preference::Automatic, Purpose::Video).unwrap();
        assert_eq!(video.node, "renderD129");
        let compute = choose(&gpus, &Preference::Automatic, Purpose::Compute).unwrap();
        assert_eq!(compute.node, "renderD128");
        assert_eq!(choose(&gpus, &Preference::CpuOnly, Purpose::Compute), None);
        assert_eq!(
            choose(
                &gpus,
                &Preference::Node("renderD129".into()),
                Purpose::Compute
            )
            .unwrap()
            .vendor,
            Vendor::Intel
        );
        assert_eq!(
            choose(
                &gpus,
                &Preference::Node("renderD200".into()),
                Purpose::Video
            ),
            None
        );
        let deck = tree("deck", &[("renderD128", "0x1002", "amdgpu")]);
        let gpus = list_in(&deck);
        assert_eq!(
            choose(&gpus, &Preference::Automatic, Purpose::Video).map(|g| g.vendor),
            Some(Vendor::Amd)
        );
        // Only NVIDIA (proprietary): no VA-API, video on the CPU.
        let only = tree("only-nvidia", &[("renderD128", "0x10de", "nvidia")]);
        assert_eq!(
            choose(&list_in(&only), &Preference::Automatic, Purpose::Video),
            None
        );
        // No tree: nothing.
        assert!(list_in(Path::new("/nonexistent/drm")).is_empty());
        for t in [two, deck, only] {
            let _ = std::fs::remove_dir_all(t);
        }
    }

    /// This machine's own GPUs can be listed (whatever they are).
    #[test]
    fn lists_this_machine() {
        for g in list() {
            assert!(g.node.starts_with("renderD"));
            assert!(g.device_files().iter().all(|f| f.starts_with("/dev")));
        }
    }

    /// The PCI address comes from the device link (as `/sys` has it); anything else is refused.
    #[test]
    fn pci_address_from_the_device_link() {
        let root = std::env::temp_dir().join(format!("cc-gpu-{}-pci", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (node, target) in [("renderD128", "0000:9E:00.0"), ("renderD129", "pci0000:00")] {
            let real = root.join("devices").join(target);
            std::fs::create_dir_all(&real).unwrap();
            std::fs::create_dir_all(root.join(node)).unwrap();
            std::os::unix::fs::symlink(&real, root.join(node).join("device")).unwrap();
        }
        assert_eq!(
            pci_address_in(&root, "renderD128").as_deref(),
            Some("0000:9e:00.0")
        );
        assert_eq!(pci_address_in(&root, "renderD129"), None);
        assert_eq!(pci_address_in(&root, "renderD130"), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
