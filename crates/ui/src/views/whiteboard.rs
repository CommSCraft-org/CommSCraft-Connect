//! A meeting's whiteboard on the conversation's stage (function 44): the shapes as the server
//! keeps them, drawn in whiteboard units (the Windows client's pixels at 100 %), with the tools
//! of the Windows client's whiteboard: pen, highlighter, line, text and eraser, colours and
//! clearing.

use crate::app::{BoardTool, CommsUi, UiIntent};
use crate::content::{Draw, Shape, ShapeKind};
use crate::model::ConvKey;
use crate::theme::Palette;
use egui::{Color32, Pos2, Rect, Sense, Stroke, Ui, Vec2};

/// The colours offered (black, red, blue, green, yellow; design).
pub const COLOURS: [[u8; 3]; 5] = [
    [0, 0, 0],
    [220, 30, 30],
    [30, 80, 220],
    [20, 150, 60],
    [255, 255, 0],
];

/// The smallest canvas (design: about the Windows client's whiteboard at its first size).
const MIN_CANVAS: Vec2 = Vec2::new(960.0, 640.0);
/// Points closer than this to the last one are not taken into a stroke.
const STEP: f32 = 3.0;

fn color(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

/// The smallest stage: the tools and some board beside them.
const MIN_STAGE: Vec2 = Vec2::new(TOOLS_WIDTH + 360.0, 260.0);

/// The width of the tools at the whiteboard's right.
pub const TOOLS_WIDTH: f32 = 132.0;

/// The whiteboard with its tools in a column at its right, as in the Windows client.
pub fn stage(app: &mut CommsUi, ui: &mut Ui, pal: &Palette, key: ConvKey, content: i64) {
    let t = app.t;
    let Some(item) = app
        .state
        .conversation(key)
        .and_then(|c| c.content.as_ref())
        .and_then(|m| m.items.iter().find(|i| i.id == content))
        .cloned()
    else {
        return;
    };
    // At least room for some board beside the tools (an embedded window grows to it).
    let rect = Rect::from_min_size(ui.max_rect().min, ui.max_rect().size().max(MIN_STAGE));
    let tools = Rect::from_min_max(
        Pos2::new(rect.right() - TOOLS_WIDTH, rect.top()),
        rect.right_bottom(),
    );
    let board = rect.with_max_x(tools.left() - 6.0);
    let mut col = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(tools.shrink2(Vec2::new(6.0, 0.0)))
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    let ui_tools = &mut col;
    let width = ui_tools.available_width();
    let title = if item.title.is_empty() {
        t.content_whiteboard.to_string()
    } else {
        item.title.clone()
    };
    ui_tools.add(egui::Label::new(egui::RichText::new(title).color(Color32::WHITE)).truncate());
    ui_tools.add_space(6.0);
    for (tool, label) in [
        (BoardTool::Pen, t.board_pen),
        (BoardTool::Highlighter, t.board_highlighter),
        (BoardTool::Line, t.board_line),
        (BoardTool::Text, t.board_text),
        (BoardTool::Eraser, t.board_eraser),
    ] {
        let b = egui::Button::new(label).selected(app.board_tool == tool);
        if ui_tools.add_sized([width, 24.0], b).clicked() {
            app.board_tool = tool;
            app.board_draft.clear();
        }
    }
    ui_tools.add_space(6.0);
    ui_tools.horizontal_wrapped(|ui| {
        for c in COLOURS {
            let (r, resp) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::click());
            ui.painter().rect_filled(r, 3.0, color(c));
            if app.board_color == c {
                ui.painter().rect_stroke(
                    r.expand(2.0),
                    3.0,
                    Stroke::new(2.0, Color32::WHITE),
                    egui::StrokeKind::Outside,
                );
            }
            if resp.clicked() {
                app.board_color = c;
            }
        }
    });
    ui_tools.add_space(6.0);
    if ui_tools
        .add_enabled(
            !item.shapes.is_empty(),
            egui::Button::new(t.board_clear).min_size(Vec2::new(width, 24.0)),
        )
        .clicked()
    {
        app.emit(UiIntent::Draw {
            key,
            content,
            draw: Draw::Clear,
        });
    }
    if ui_tools
        .add_sized([width, 24.0], egui::Button::new(t.board_close))
        .clicked()
    {
        app.board_open.remove(&key);
        app.board_closed.insert(key);
        app.board_draft.clear();
        app.board_typing = None;
    }
    let mut area = ui.new_child(egui::UiBuilder::new().max_rect(board));
    egui::ScrollArea::both()
        .id_salt(("board", key.0, content))
        .auto_shrink([false, false])
        // Dragging draws, also on touch screens; the scroll bars and the wheel scroll.
        .scroll_source(egui::containers::scroll_area::ScrollSource {
            drag: egui::containers::scroll_area::DragScroll::Never,
            ..Default::default()
        })
        .show(&mut area, |ui| {
            canvas(app, ui, pal, key, content, &item.shapes)
        });
    // The children take the whole stage: the parent knows the space is used.
    ui.advance_cursor_after_rect(rect);
}

fn canvas(
    app: &mut CommsUi,
    ui: &mut Ui,
    _pal: &Palette,
    key: ConvKey,
    content: i64,
    shapes: &[Shape],
) {
    // The canvas grows with what is drawn on it.
    let mut size = MIN_CANVAS.max(ui.available_size());
    for s in shapes {
        for p in s.points.iter().chain(std::iter::once(&s.at)) {
            size = size.max(Vec2::new(p.0 as f32 + 80.0, p.1 as f32 + 80.0));
        }
    }
    let sense = if app.board_tool == BoardTool::Text {
        Sense::click()
    } else {
        Sense::click_and_drag()
    };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    let name = app.t.board_canvas;
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::accesskit::Role::Canvas, true, name));
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, Color32::WHITE);
    let to_screen = |p: (i32, i32)| rect.min + Vec2::new(p.0 as f32, p.1 as f32);
    let to_board = |p: Pos2| ((p.x - rect.min.x), (p.y - rect.min.y));
    for s in shapes {
        paint(&painter, s, &to_screen);
    }
    // The stroke being drawn.
    let tool = app.board_tool;
    let ink = app.board_color;
    if let Some(p) = resp.interact_pointer_pos() {
        let b = to_board(p);
        match tool {
            // A drag starts where the button went down (the first frame of a drag is not always
            // reported as its start).
            BoardTool::Pen | BoardTool::Highlighter => {
                if resp.dragged() {
                    if app.board_draft.is_empty() {
                        let start = ui.input(|i| i.pointer.press_origin()).map_or(b, to_board);
                        app.board_draft.push(start);
                    }
                    let far = app
                        .board_draft
                        .last()
                        .is_none_or(|l| ((l.0 - b.0).powi(2) + (l.1 - b.1).powi(2)).sqrt() >= STEP);
                    if far && app.board_draft.len() < crate::content::MAX_SHAPE_POINTS {
                        app.board_draft.push(b);
                    }
                }
            }
            BoardTool::Line => {
                if resp.dragged() {
                    if app.board_draft.is_empty() {
                        let start = ui.input(|i| i.pointer.press_origin()).map_or(b, to_board);
                        app.board_draft = vec![start, b];
                    } else if let Some(last) = app.board_draft.get_mut(1) {
                        *last = b;
                    }
                }
            }
            BoardTool::Eraser => {
                if resp.clicked() || resp.dragged() {
                    let hit = shapes.iter().rev().find(|s| s.hit(b, 4.0)).map(|s| s.id);
                    if let Some(id) = hit.filter(|id| !app.board_erased.contains(id)) {
                        app.board_erased.insert(id);
                        app.emit(UiIntent::Draw {
                            key,
                            content,
                            draw: Draw::Erase(vec![id]),
                        });
                    }
                }
            }
            BoardTool::Text => {
                if resp.clicked() {
                    app.board_typing = Some((content, b, String::new()));
                }
            }
        }
    }
    if !app.board_draft.is_empty() {
        // The Windows client's default thicknesses (observed: pen 2, highlighter 6, line 3).
        let (kind, width) = match tool {
            BoardTool::Highlighter => (ShapeKind::Highlighter, 6),
            BoardTool::Line => (ShapeKind::Line, 3),
            _ => (ShapeKind::Pen, 2),
        };
        let round = |(x, y): (f32, f32)| (x.round() as i32, y.round() as i32);
        let draft = Shape {
            id: 0,
            z: 0,
            kind,
            at: (0, 0),
            points: app.board_draft.iter().map(|p| round(*p)).collect(),
            color: ink,
            width,
            text: String::new(),
            size: 0,
        };
        paint(&painter, &draft, &to_screen);
        if resp.drag_stopped() {
            let points: Vec<(i32, i32)> = app.board_draft.drain(..).map(round).collect();
            if points.len() >= 2 {
                app.emit(UiIntent::Draw {
                    key,
                    content,
                    draw: Draw::Stroke {
                        kind,
                        points,
                        color: ink,
                        width,
                    },
                });
            }
        }
    }
    if !ui.input(|i| i.pointer.any_down()) {
        app.board_erased.clear();
    }
    // Typing a text: a field where the user clicked; Enter places it, Escape drops it.
    if let Some((c, at, mut text)) = app.board_typing.take() {
        if c != content {
            app.board_typing = Some((c, at, text));
            return;
        }
        let r = Rect::from_min_size(rect.min + Vec2::new(at.0, at.1), Vec2::new(260.0, 24.0));
        let mut done = false;
        let mut keep = true;
        ui.put(r, |ui: &mut Ui| {
            let out = ui.add(
                egui::TextEdit::singleline(&mut text)
                    .text_color(color(ink))
                    .background_color(Color32::from_white_alpha(230)),
            );
            if out.lost_focus() {
                if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    done = true;
                } else {
                    keep = false;
                }
            } else {
                out.request_focus();
            }
            out
        });
        if done && !text.trim().is_empty() {
            app.emit(UiIntent::Draw {
                key,
                content,
                draw: Draw::Text {
                    at: (at.0.round() as i32, at.1.round() as i32),
                    text,
                    color: ink,
                },
            });
        } else if keep && !done {
            app.board_typing = Some((c, at, text));
        }
    }
}

/// Draws one shape.
fn paint(painter: &egui::Painter, s: &Shape, to_screen: &dyn Fn((i32, i32)) -> Pos2) {
    let pts: Vec<Pos2> = s.points.iter().map(|p| to_screen(*p)).collect();
    match s.kind {
        ShapeKind::Text => {
            // FONTSIZE is in points; a point is 4/3 pixels at 100 %.
            let px = (s.size.max(6) as f32 * 4.0 / 3.0).min(200.0);
            painter.text(
                to_screen(s.at),
                egui::Align2::LEFT_TOP,
                &s.text,
                egui::FontId::proportional(px),
                color(s.color),
            );
        }
        ShapeKind::Highlighter => {
            let c = Color32::from_rgba_unmultiplied(s.color[0], s.color[1], s.color[2], 110);
            painter.add(egui::Shape::line(
                pts,
                Stroke::new(s.width.max(4) as f32 * 2.0, c),
            ));
        }
        _ => {
            let st = Stroke::new(s.width.max(1) as f32, color(s.color));
            if let [one] = pts.as_slice() {
                painter.circle_filled(*one, st.width / 2.0, st.color);
            } else {
                painter.add(egui::Shape::line(pts, st));
            }
        }
    }
}
