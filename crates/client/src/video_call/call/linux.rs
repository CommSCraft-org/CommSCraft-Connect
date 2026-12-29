//! The Linux part of video calls: the camera through the desktop's Camera portal (the Flatpak,
//! issue #257) and the shared screen (the screen cast portal).

use super::*;

/// Inside the Flatpak sandbox (it has no `/dev/video*`, issue #257).
fn sandboxed() -> bool {
    std::path::Path::new("/.flatpak-info").exists()
}

/// The camera through the desktop's Camera portal: in the sandbox, or when chosen.
pub(super) fn portal_wanted(device: &str) -> bool {
    sandboxed() || device == "portal"
}

/// Whether the Camera portal offers a camera.
pub(super) fn portal_camera_present() -> bool {
    commscraft_screen_capture::camera_present()
}

/// Opens the camera through the Camera portal (`device`: the `/dev/videoN` chosen, if any).
pub(super) fn camera_portal(device: &str) -> Result<CameraSource, String> {
    let chosen = device.starts_with("/dev/video").then_some(device);
    let c = commscraft_screen_capture::start_camera_portal(WIDTH, HEIGHT, FPS, chosen)
        .map_err(|e| e.to_string())?;
    let conv = vf::RgbConverter::new((WIDTH, HEIGHT)).map_err(|e| format!("{e:?}"))?;
    Ok(CameraSource::Portal(c, conv))
}

/// The next picture of the Camera portal, at most two seconds away.
pub(super) fn portal_picture(
    c: &mut crate::screen::Capture,
    conv: &mut vf::RgbConverter,
) -> Result<vf::Picture, String> {
    let f = c
        .frames
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| "no picture from the camera portal".to_string())?;
    let layout = match f.pixels {
        commscraft_screen_capture::Pixels::Yuy2 => vf::Rgb4::Yuyv,
        commscraft_screen_capture::Pixels::Bgrx => vf::Rgb4::Bgrx,
        commscraft_screen_capture::Pixels::Rgbx => vf::Rgb4::Rgbx,
        commscraft_screen_capture::Pixels::Bgra => vf::Rgb4::Bgra,
        commscraft_screen_capture::Pixels::Rgba => vf::Rgb4::Rgba,
    };
    conv.convert(f.width, f.height, f.stride, layout, &f.data)
        .map_err(|e| format!("{e:?}"))
}

/// The screen cast portal's pictures as a shared screen's source: the desktop sends a picture
/// only when the screen changes, so the last one is kept to be sent again.
pub(super) struct PortalScreen {
    capture: crate::screen::Capture,
    last: Option<commscraft_screen_capture::Frame>,
    /// The converter and the size it converts to.
    converter: Option<((u32, u32), vf::RgbConverter)>,
}

impl PortalScreen {
    pub(super) fn new(capture: crate::screen::Capture) -> Result<PortalScreen, String> {
        Ok(PortalScreen {
            capture,
            last: None,
            converter: None,
        })
    }
}

impl screen::ScreenSource for PortalScreen {
    fn next(
        &mut self,
        due_at: u64,
        repeat: bool,
        size: &dyn Fn(u32, u32) -> (u32, u32),
    ) -> Result<Option<vf::Picture>, String> {
        let received = self.capture.frames.recv_timeout(Duration::from_millis(200));
        // Judged when the picture came (or the wait ended), not before.
        let due = now_ms() >= due_at;
        match received {
            Ok(f) => {
                self.last = Some(f);
                if !due {
                    return Ok(None);
                }
            }
            Err(e) => {
                // A cast that ended keeps its last picture until the share is stopped.
                if e == mpsc::RecvTimeoutError::Disconnected {
                    std::thread::sleep(Duration::from_millis(200));
                }
                if !(due && repeat) {
                    return Ok(None);
                }
            }
        }
        let Some(f) = self.last.as_ref() else {
            return Ok(None);
        };
        let to = size(f.width, f.height);
        let converter = match &mut self.converter {
            Some((size, c)) if *size == to => c,
            _ => {
                let c = vf::RgbConverter::new(to).map_err(|e| format!("{e:?}"))?;
                &mut self.converter.insert((to, c)).1
            }
        };
        let layout = match f.pixels {
            commscraft_screen_capture::Pixels::Bgrx => vf::Rgb4::Bgrx,
            commscraft_screen_capture::Pixels::Rgbx => vf::Rgb4::Rgbx,
            commscraft_screen_capture::Pixels::Bgra => vf::Rgb4::Bgra,
            commscraft_screen_capture::Pixels::Rgba => vf::Rgb4::Rgba,
            commscraft_screen_capture::Pixels::Yuy2 => vf::Rgb4::Yuyv,
        };
        Ok(converter
            .convert(f.width, f.height, f.stride, layout, &f.data)
            .ok())
    }
}
