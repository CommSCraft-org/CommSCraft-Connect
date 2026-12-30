//! The icon's pictures, the same on every platform: the brand icon scaled to the sizes the
//! notification area asks for, with the own status as a dot at the lower right (RGBA).

use commscraft_ui::model::Presence;

/// The brand icon as RGBA.
#[derive(Clone)]
pub(super) struct Icon {
    pub(super) w: u32,
    pub(super) h: u32,
    pub(super) rgba: Vec<u8>,
}

/// The colour of the status dot (RGB): green available, red busy, yellow away, grey otherwise.
pub(super) fn dot_colour(p: Presence) -> [u8; 3] {
    match p {
        Presence::Available => [0x6b, 0xb7, 0x00],
        Presence::Busy | Presence::InACall | Presence::DoNotDisturb => [0xc4, 0x31, 0x4b],
        Presence::BeRightBack | Presence::Inactive | Presence::Away | Presence::OffWork => {
            [0xf8, 0xc4, 0x00]
        }
        Presence::Offline | Presence::Unknown => [0x8a, 0x88, 0x86],
    }
}

/// The brand icon at `size` × `size` with the dot of `presence` (none while signed out).
pub(super) fn marked(base: &Icon, size: u32, presence: Option<Presence>) -> Option<Vec<u8>> {
    let mut rgba = scale(base, size)?;
    if let Some(p) = presence {
        dot(&mut rgba, size, p);
    }
    Some(rgba)
}

/// Box-filtered downscale of the square brand icon to `size` × `size`.
pub(super) fn scale(base: &Icon, size: u32) -> Option<Vec<u8>> {
    if base.w == 0 || base.h == 0 || size == 0 || base.rgba.len() != (base.w * base.h * 4) as usize
    {
        return None;
    }
    let mut out = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let (x0, x1) = (
                x * base.w / size,
                ((x + 1) * base.w / size).max(x * base.w / size + 1),
            );
            let (y0, y1) = (
                y * base.h / size,
                ((y + 1) * base.h / size).max(y * base.h / size + 1),
            );
            let mut acc = [0u32; 4];
            let mut n = 0u32;
            for sy in y0..y1.min(base.h) {
                for sx in x0..x1.min(base.w) {
                    let i = ((sy * base.w + sx) * 4) as usize;
                    let a = u32::from(*base.rgba.get(i + 3)?);
                    for (c, v) in acc.iter_mut().take(3).enumerate() {
                        *v += u32::from(*base.rgba.get(i + c)?) * a;
                    }
                    acc[3] += a;
                    n += 1;
                }
            }
            let o = ((y * size + x) * 4) as usize;
            let [r, g, b, a] = acc;
            let channel = |v: u32| {
                v.checked_div(a)
                    .and_then(|c| u8::try_from(c).ok())
                    .unwrap_or(0)
            };
            let alpha = u8::try_from(a / n.max(1)).unwrap_or(255);
            out.get_mut(o..o + 4)?
                .copy_from_slice(&[channel(r), channel(g), channel(b), alpha]);
        }
    }
    Some(out)
}

/// The status dot of `p`: a filled dot with a white ring at the lower right; Do Not Disturb
/// gets a white bar.
pub(super) fn dot(rgba: &mut [u8], size: u32, p: Presence) {
    let (rgb, bar) = (dot_colour(p), p == Presence::DoNotDisturb);
    let r = size as f32 * 0.22;
    let (cx, cy) = (size as f32 - r - 0.5, size as f32 - r - 0.5);
    for y in 0..size {
        for x in 0..size {
            let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
            let d = (dx * dx + dy * dy).sqrt();
            let colour = if d <= r - 1.2 {
                if bar && dy.abs() <= r * 0.18 && dx.abs() <= r * 0.55 {
                    [255, 255, 255]
                } else {
                    rgb
                }
            } else if d <= r {
                [255, 255, 255]
            } else {
                continue;
            };
            let o = ((y * size + x) * 4) as usize;
            if let Some(px) = rgba.get_mut(o..o + 4) {
                let [r, g, b] = colour;
                px.copy_from_slice(&[r, g, b, 255]);
            }
        }
    }
}
