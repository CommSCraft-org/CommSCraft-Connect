//! The desktop's audio devices as the desktop names them, and how one stream reaches one of
//! them without changing the system's default devices.
//!
//! The list comes from the PipeWire registry: every node of the media class `Audio/Sink`
//! (speakers, headsets' playback) or `Audio/Source` (microphones), with its `node.name` (stable
//! identifier) and `node.description` (the name the desktop's sound settings show). A stream
//! goes to one device through the PipeWire ALSA plugin with the PCM argument `NODE`
//! (`pipewire:NODE=<node.name>`, the plugin's `50-pipewire.conf`): only that stream is routed,
//! the default devices stay as they are – as the Windows client's choice applies to itself only.
//!
//! Security by design: names and descriptions from the registry are bounded; a node name is
//! taken only from the characters an ALSA device name of CommSCraft may contain, so it cannot
//! add PCM arguments of its own.

#![warn(missing_docs)]

use std::cell::RefCell;
use std::rc::Rc;

/// What a device does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Plays (speakers, headset).
    Playback,
    /// Records (microphone).
    Capture,
}

/// One audio device of the desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Whether it plays or records.
    pub kind: Kind,
    /// PipeWire's `node.name` (stable across restarts).
    pub node: String,
    /// The name the desktop shows (`node.description`, else `node.nick`, else the node name).
    pub label: String,
}

impl Device {
    /// The ALSA device name that sends a stream to this device only.
    pub fn alsa_name(&self) -> String {
        format!("pipewire:NODE={}", self.node)
    }
}

/// Why the list could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// PipeWire could not be asked; the text says why.
    PipeWire(String),
}

/// Most devices listed (design).
pub const MAX_DEVICES: usize = 64;
/// Longest node name taken (design; the ALSA device name stays below 128 characters).
const MAX_NODE: usize = 100;
/// Longest label shown (design).
const MAX_LABEL: usize = 120;

/// A device from a registry node's properties; `None` for nodes that are no audio device or
/// whose name is not usable.
pub fn device_of(
    class: Option<&str>,
    node: Option<&str>,
    description: Option<&str>,
    nick: Option<&str>,
) -> Option<Device> {
    let kind = match class? {
        "Audio/Sink" => Kind::Playback,
        "Audio/Source" => Kind::Capture,
        _ => return None,
    };
    let node = node?;
    let usable = !node.is_empty()
        && node.len() <= MAX_NODE
        && node
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c));
    if !usable {
        return None;
    }
    let printable = |s: &str| -> String {
        s.chars()
            .filter(|c| !c.is_control())
            .take(MAX_LABEL)
            .collect::<String>()
            .trim()
            .to_string()
    };
    let label = [description, nick]
        .into_iter()
        .flatten()
        .map(printable)
        .find(|l| !l.is_empty())
        .unwrap_or_else(|| node.to_string());
    Some(Device {
        kind,
        node: node.to_string(),
        label,
    })
}

/// The audio devices PipeWire knows, playback first, each kind sorted by label.
pub fn list() -> Result<Vec<Device>, Error> {
    use pipewire as pw;
    let e = |x: pw::Error| Error::PipeWire(x.to_string());
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(e)?;
    let context = pw::context::ContextRc::new(&mainloop, None).map_err(e)?;
    let core = context.connect_rc(None).map_err(e)?;
    let registry = core.get_registry().map_err(e)?;
    let found: Rc<RefCell<Vec<Device>>> = Rc::new(RefCell::new(Vec::new()));
    let done = Rc::new(std::cell::Cell::new(false));
    let pending = core.sync(0).map_err(e)?;
    let (done1, loop1) = (done.clone(), mainloop.clone());
    let _core_listener = core
        .add_listener_local()
        .done(move |id, seq| {
            if id == pw::core::PW_ID_CORE && seq == pending {
                done1.set(true);
                loop1.quit();
            }
        })
        .register();
    let found1 = found.clone();
    let _registry_listener = registry
        .add_listener_local()
        .global(move |g| {
            if g.type_ != pw::types::ObjectType::Node {
                return;
            }
            let Some(p) = g.props else { return };
            let d = device_of(
                p.get("media.class"),
                p.get("node.name"),
                p.get("node.description"),
                p.get("node.nick"),
            );
            if let Some(d) = d {
                let mut list = found1.borrow_mut();
                if list.len() < MAX_DEVICES && !list.iter().any(|x| x.node == d.node) {
                    list.push(d);
                }
            }
        })
        .register();
    while !done.get() {
        mainloop.run();
    }
    let mut out = found.borrow().clone();
    out.sort_by(|a, b| {
        (a.kind == Kind::Capture, a.label.to_lowercase())
            .cmp(&(b.kind == Kind::Capture, b.label.to_lowercase()))
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sinks and sources become devices with the desktop's name; other nodes do not.
    #[test]
    fn nodes_become_devices() {
        let d = device_of(
            Some("Audio/Sink"),
            Some("alsa_output.pci-0000_00_1f.3.analog-stereo"),
            Some("Eingebautes Tonsystem Analog Stereo"),
            Some("ALC897 Analog"),
        )
        .unwrap();
        assert_eq!(d.kind, Kind::Playback);
        assert_eq!(d.label, "Eingebautes Tonsystem Analog Stereo");
        assert_eq!(
            d.alsa_name(),
            "pipewire:NODE=alsa_output.pci-0000_00_1f.3.analog-stereo"
        );
        let m = device_of(
            Some("Audio/Source"),
            Some("bluez_input.AA_BB_CC_DD_EE_FF.0"),
            None,
            Some("Headset"),
        )
        .unwrap();
        assert_eq!((m.kind, m.label.as_str()), (Kind::Capture, "Headset"));
        assert!(device_of(Some("Video/Source"), Some("v4l2_input.x"), None, None).is_none());
        assert!(device_of(Some("Stream/Output/Audio"), Some("firefox"), None, None).is_none());
        assert!(device_of(None, Some("x"), None, None).is_none());
    }

    /// A node name with characters that could add PCM arguments, or too long, is not taken; a
    /// label is printable and bounded.
    #[test]
    fn hostile_names_are_refused() {
        for bad in ["a,EXCLUSIVE=1", "a b", "a;b", "", &"n".repeat(MAX_NODE + 1)] {
            assert!(
                device_of(Some("Audio/Sink"), Some(bad), None, None).is_none(),
                "{bad}"
            );
        }
        let d = device_of(
            Some("Audio/Sink"),
            Some("node"),
            Some(&format!("Laut\u{1b}[2Jsprecher{}", "x".repeat(200))),
            None,
        )
        .unwrap();
        assert!(d.label.starts_with("Laut[2Jsprecher"));
        assert_eq!(d.label.chars().count(), MAX_LABEL);
        assert_eq!(
            device_of(Some("Audio/Source"), Some("mic"), Some("  "), None)
                .unwrap()
                .label,
            "mic"
        );
    }
}
