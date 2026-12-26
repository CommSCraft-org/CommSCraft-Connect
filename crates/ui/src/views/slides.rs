//! A presentation of an end-to-end meeting on the conversation's stage: the slide drawn to
//! fit, the arrows that move it on for everybody, browsing on one's own, and the presenter's
//! notes below it (only at the presenter's client).

use std::sync::Arc;

use crate::app::{CommsUi, UiIntent};
use crate::model::ConvKey;
use crate::slides::{Align, Area, Encoded, SlideItem, SlideView, VAlign};
use crate::theme::Palette;
use egui::{Color32, Pos2, Rect, Stroke, Ui, Vec2};

/// 1/100 mm per point.
const PER_PT: f32 = 2540.0 / 72.0;
/// Slide pictures' textures by the picture's address: the picture (kept, so its address is
/// not given to another), its texture (`None`: it does not decode) and the pass it was last
/// drawn in.
pub type Textures =
    std::collections::BTreeMap<usize, (Arc<Encoded>, Option<egui::TextureHandle>, u64)>;

/// Textures of slide pictures kept: beyond them those not shown in this pass go.
const MAX_TEXTURES: usize = 1024;
/// Pixels of the pictures drawn on one slide: beyond them a picture is not drawn, so no slide
/// takes the view's memory (32 Mi, 128 MiB as RGBA).
const MAX_SLIDE_PIXELS: u64 = 32 * 1024 * 1024;

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

pub fn stage(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, content: i64) {
    let t = app.t;
    let own = app.slide_own.get(&(key, content)).copied();
    // Only what this pass draws is taken from the item (not its other slides and notes).
    let Some((title, count, at, slide, notes)) = app
        .state
        .conversation(key)
        .and_then(|c| c.content.as_ref())
        .and_then(|m| m.items.iter().find(|i| i.id == content))
        .and_then(|i| {
            let deck = i.deck.as_ref()?;
            let count = deck.slides.len().max(1);
            let at = own.unwrap_or(deck.at).min(count - 1);
            let slide = deck.slides.get(at).cloned().flatten();
            let notes = deck.notes.get(at).filter(|n| !n.is_empty()).cloned();
            Some((i.title.clone(), count, at, slide, notes))
        })
    else {
        return;
    };
    ui.horizontal(|ui| {
        let title = if title.is_empty() {
            t.content_slides.to_string()
        } else {
            title
        };
        ui.add(egui::Label::new(egui::RichText::new(title).strong()).truncate());
        ui.separator();
        let go = |app: &mut CommsUi, to: usize| match own {
            Some(_) => {
                app.slide_own.insert((key, content), to);
            }
            None => app.emit(UiIntent::PresentSlide {
                key,
                content,
                at: to,
            }),
        };
        if ui
            .add_enabled(at > 0, egui::Button::new("◀"))
            .on_hover_text(t.slides_previous)
            .clicked()
        {
            go(app, at - 1);
        }
        ui.label(format!(
            "{} {} {} {count}",
            t.slides_slide,
            at + 1,
            t.slides_of
        ));
        if ui
            .add_enabled(at + 1 < count, egui::Button::new("▶"))
            .on_hover_text(t.slides_next)
            .clicked()
        {
            go(app, at + 1);
        }
        ui.separator();
        match own {
            None => {
                if ui
                    .button(t.slides_private)
                    .on_hover_text(t.slides_hint)
                    .clicked()
                {
                    app.slide_own.insert((key, content), at);
                }
            }
            Some(_) => {
                if ui.button(t.slides_follow).clicked() {
                    app.slide_own.remove(&(key, content));
                }
            }
        }
    });
    let room = ui.available_size();
    let notes_h = if notes.is_some() {
        (room.y * 0.22).clamp(48.0, 160.0)
    } else {
        0.0
    };
    let area = Vec2::new(room.x, (room.y - notes_h - 6.0).max(60.0));
    let (rect, _) = ui.allocate_exact_size(area, egui::Sense::hover());
    match slide {
        Some(slide) => draw(app, ui, rect, &slide),
        None => {
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                t.slides_loading,
                egui::FontId::proportional(crate::theme::text::BODY),
                pal.muted,
            );
        }
    }
    if let Some(lines) = &notes {
        ui.add_space(6.0);
        ui.label(egui::RichText::new(t.slides_notes).strong());
        egui::ScrollArea::vertical()
            .id_salt(("slide-notes", key.0, content))
            .max_height(notes_h)
            .show(ui, |ui| {
                for l in lines {
                    ui.label(l);
                }
            });
    }
}

/// The slide within `rect`, as large as fits with its own proportions.
fn draw(app: &CommsUi, ui: &Ui, rect: Rect, s: &SlideView) {
    let (w, h) = (s.width.max(1) as f32, s.height.max(1) as f32);
    let scale = (rect.width() / w).min(rect.height() / h);
    let size = Vec2::new(w * scale, h * scale);
    let page = Rect::from_center_size(rect.center(), size);
    let painter = ui.painter_at(page);
    painter.rect_filled(page, 0.0, rgb(s.background.unwrap_or([255, 255, 255])));
    let at = |x: i32, y: i32| page.min + Vec2::new(x as f32 * scale, y as f32 * scale);
    let area =
        |a: &Area| Rect::from_min_size(at(a.x, a.y), Vec2::new(a.w as f32, a.h as f32) * scale);
    let mut pixels = MAX_SLIDE_PIXELS;
    for item in &s.items {
        match item {
            SlideItem::Shape {
                points,
                closed,
                triangles,
                fill,
                line,
            } => {
                let pts: Vec<Pos2> = points.iter().map(|(x, y)| at(*x, *y)).collect();
                if let (true, Some(f), false) = (*closed, fill, triangles.is_empty()) {
                    let mut mesh = egui::Mesh::default();
                    for p in &pts {
                        mesh.colored_vertex(*p, rgb(*f));
                    }
                    mesh.indices.clone_from(triangles);
                    painter.add(egui::Shape::mesh(mesh));
                }
                if let Some((c, width)) = line {
                    let stroke = Stroke::new((*width as f32 * scale).max(1.0), rgb(*c));
                    if *closed {
                        painter.add(egui::Shape::closed_line(pts, stroke));
                    } else {
                        painter.add(egui::Shape::line(pts, stroke));
                    }
                }
            }
            SlideItem::Picture { area: a, picture } => {
                let tex = picture
                    .as_ref()
                    .and_then(|p| texture(app, ui.ctx(), p, &mut pixels));
                if let Some(tex) = tex {
                    let uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
                    painter.image(tex.id(), area(a), uv, Color32::WHITE);
                }
            }
            SlideItem::Text {
                area: a,
                valign,
                lines,
            } => text(ui, &painter, area(a), scale, *valign, lines),
        }
    }
}

/// A text box: each paragraph laid out on its own (its own alignment), wrapped to the box.
fn text(
    ui: &Ui,
    painter: &egui::Painter,
    r: Rect,
    scale: f32,
    valign: VAlign,
    lines: &[crate::slides::TextLine],
) {
    let mut galleys = Vec::new();
    let mut height = 0.0f32;
    for l in lines {
        let first = l.runs.first();
        let px = |size: u16| {
            // In steps of half a pixel, so a window's size does not make every size a new font.
            ((f32::from(size) / 10.0 * PER_PT * scale) * 2.0)
                .round()
                .max(2.0)
                / 2.0
        };
        let indent = if l.level > 0 {
            let base = first.map_or(18.0, |r| px(r.size));
            f32::from(l.level) * base * 1.2
        } else {
            0.0
        };
        let mut job = egui::text::LayoutJob::default();
        job.wrap.max_width = (r.width() - indent).max(8.0);
        job.halign = match l.align {
            Align::Centre => egui::Align::Center,
            Align::End => egui::Align::RIGHT,
            Align::Start | Align::Justify => egui::Align::LEFT,
        };
        let format = |run: &crate::slides::TextRun| egui::TextFormat {
            font_id: egui::FontId::new(
                px(run.size),
                if run.bold {
                    crate::theme::bold()
                } else {
                    egui::FontFamily::Proportional
                },
            ),
            color: rgb(run.colour),
            italics: run.italic,
            underline: if run.underline {
                Stroke::new(1.0, rgb(run.colour))
            } else {
                Stroke::NONE
            },
            ..Default::default()
        };
        if l.level > 0 {
            if let Some(r0) = first {
                job.append("• ", 0.0, format(r0));
            }
        }
        for run in &l.runs {
            job.append(&run.text, 0.0, format(run));
        }
        if l.runs.is_empty() {
            // An empty paragraph keeps its line.
            job.append(
                " ",
                0.0,
                egui::TextFormat::simple(egui::FontId::proportional(px(180)), Color32::TRANSPARENT),
            );
        }
        let g = ui.fonts_mut(|f| f.layout_job(job));
        height += g.size().y;
        galleys.push((g, indent, l.align));
    }
    let mut y = match valign {
        VAlign::Top => r.top(),
        VAlign::Middle => r.center().y - height / 2.0,
        VAlign::Bottom => r.bottom() - height,
    };
    for (g, indent, align) in galleys {
        let x = match align {
            Align::Centre => r.center().x + indent / 2.0,
            Align::End => r.right(),
            Align::Start | Align::Justify => r.left() + indent,
        };
        let h = g.size().y;
        painter.galley(Pos2::new(x, y), g, Color32::BLACK);
        y += h;
    }
}

/// The texture of a slide's picture, decoded and made when first shown (a picture that does
/// not decode is not tried again), within the slide's `pixels` left.
fn texture(
    app: &CommsUi,
    ctx: &egui::Context,
    p: &Arc<Encoded>,
    pixels: &mut u64,
) -> Option<egui::TextureHandle> {
    let key = Arc::as_ptr(p).addr();
    let pass = ctx.cumulative_pass_nr();
    let mut cache = app.slide_textures.borrow_mut();
    let take = |t: &egui::TextureHandle, pixels: &mut u64| {
        let [w, h] = t.resolution();
        let n = u64::try_from(w.saturating_mul(h)).unwrap_or(u64::MAX);
        *pixels = pixels.checked_sub(n)?;
        Some(t.clone())
    };
    if let Some((_, t, used)) = cache.get_mut(&key) {
        *used = pass;
        return t.as_ref().and_then(|t| take(t, pixels));
    }
    if cache.len() >= MAX_TEXTURES {
        // Those not drawn in this pass go; the slide's own stay.
        cache.retain(|_, e| e.2 == pass);
    }
    let decoded = app.picture_decoder.and_then(|d| d(p)).and_then(|rgba| {
        let (w, h) = (
            usize::try_from(rgba.width).ok()?,
            usize::try_from(rgba.height).ok()?,
        );
        (w.checked_mul(h)?.checked_mul(4)? == rgba.pixels.len()).then_some((w, h, rgba))
    });
    let Some((w, h, rgba)) = decoded else {
        cache.insert(key, (p.clone(), None, pass));
        return None;
    };
    let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba.pixels);
    let t = ctx.load_texture(format!("slide:{key}"), img, egui::TextureOptions::LINEAR);
    // The picture is kept with its texture, so its address is not given to another meanwhile.
    cache.insert(key, (p.clone(), Some(t.clone()), pass));
    take(&t, pixels)
}
