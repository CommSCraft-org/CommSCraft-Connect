//! Keyboard navigation as in the Windows client: every list is one Tab stop and the arrow keys
//! move inside it, F6 (Shift+F6 backwards) moves between the regions of a window.
//!
//! A list is drawn between [`Nav::begin_list`] and [`Nav::end_list`]; its rows ask
//! [`Nav::sense`] whether they take the keyboard focus and report themselves with
//! [`Nav::row`]. Only one row of a list is focusable: the one the user was on last, else the
//! first. Up and Down, Home and End move the focus along the rows (in the order of the previous
//! pass, which is the order on screen). Left and Right are left to the row (a group header
//! closes and opens with them).
//!
//! Regions are reported with [`Nav::region`]: an area and the element that takes the focus
//! when F6 reaches it; every list is a region of its own, entered at its Tab stop. Outside a list everything stays as egui does it.

use egui::{Id, Key, Modifiers, Rect, Response, Sense, Ui};
use std::collections::HashMap;

/// The keyboard state of one window; kept in [`crate::app::CommsUi`].
#[derive(Default)]
pub struct Nav {
    /// The list being drawn now.
    list: Option<&'static str>,
    /// Per list: the row that is the list's Tab stop.
    cursor: HashMap<&'static str, String>,
    /// Per list: the rows of the previous pass, in order.
    prev: HashMap<&'static str, Vec<String>>,
    /// Per list: the rows of this pass so far.
    now: HashMap<&'static str, Vec<String>>,
    /// Per list: how often a row key was seen this pass (a contact can be in two groups).
    seen: HashMap<(&'static str, String), usize>,
    /// The row that gets the focus when it is drawn next.
    pending: Option<(&'static str, String)>,
    /// The regions of the previous and of this pass: area and the element F6 focuses.
    regions_prev: Vec<(Rect, Id)>,
    regions_now: Vec<(Rect, Id)>,
    /// F6 (+1) or Shift+F6 (−1) pressed this pass.
    jump: i32,
}

impl Nav {
    /// Reads F6 and Shift+F6 at the start of a pass.
    pub fn begin_pass(&mut self, ctx: &egui::Context) {
        self.jump = 0;
        // Shift first: without it F6 alone would also take Shift+F6.
        if ctx.input_mut(|i| i.consume_key(Modifiers::SHIFT, Key::F6)) {
            self.jump = -1;
        } else if ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::F6)) {
            self.jump = 1;
        }
    }

    /// Rows drawn from now on belong to `list`.
    pub fn begin_list(&mut self, list: &'static str) {
        self.list = Some(list);
        self.now.entry(list).or_default().clear();
    }

    /// The list is drawn.
    pub fn end_list(&mut self) {
        self.list = None;
    }

    /// The key under which the next row with `key` is kept (the n-th occurrence of it).
    fn slot(&self, list: &'static str, key: &str) -> String {
        let n = self
            .seen
            .get(&(list, key.to_string()))
            .copied()
            .unwrap_or(0);
        format!("{key}#{n}")
    }

    /// Whether the row `key` of the current list is its Tab stop.
    fn is_stop(&self, list: &'static str, slot: &str) -> bool {
        let prev = self.prev.get(list);
        match self.cursor.get(list) {
            Some(c) if prev.is_some_and(|p| p.iter().any(|k| k == c)) => c == slot,
            // No valid stop yet: the first row of the list.
            _ => self.now.get(list).is_none_or(Vec::is_empty),
        }
    }

    /// The sense of a row: `base` without taking the focus unless the row is its list's Tab stop
    /// (or the row is the one the arrow keys go to). Outside a list `base` itself.
    pub fn sense(&self, key: &str, base: Sense) -> Sense {
        let Some(list) = self.list else {
            return base;
        };
        let slot = self.slot(list, key);
        let pending = self
            .pending
            .as_ref()
            .is_some_and(|(l, k)| *l == list && *k == slot);
        if pending || self.is_stop(list, &slot) {
            base
        } else {
            base - Sense::FOCUSABLE
        }
    }

    /// A row of the current list was drawn: it takes the focus when the arrow keys went to it,
    /// and while it has the focus the arrow keys, Home and End move along the list.
    pub fn row(&mut self, ui: &Ui, key: &str, resp: &Response) {
        let Some(list) = self.list else {
            return;
        };
        let slot = self.slot(list, key);
        // The list's Tab stop is also where F6 enters the list.
        if self.is_stop(list, &slot) {
            self.regions_now.push((ui.clip_rect(), resp.id));
        }
        *self.seen.entry((list, key.to_string())).or_insert(0) += 1;
        self.now.entry(list).or_default().push(slot.clone());
        if self
            .pending
            .as_ref()
            .is_some_and(|(l, k)| *l == list && *k == slot)
        {
            self.pending = None;
            resp.request_focus();
            resp.scroll_to_me(None);
        }
        if !resp.has_focus() {
            return;
        }
        self.cursor.insert(list, slot.clone());
        // The arrow keys belong to the list, not to egui's moving of the focus by position.
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                resp.id,
                egui::EventFilter {
                    horizontal_arrows: true,
                    vertical_arrows: true,
                    ..Default::default()
                },
            );
        });
        let rows = self.prev.get(list).cloned().unwrap_or_default();
        let Some(at) = rows.iter().position(|k| *k == slot) else {
            return;
        };
        let key_pressed = |k| ui.input_mut(|i| i.consume_key(Modifiers::NONE, k));
        let target = if key_pressed(Key::ArrowDown) {
            rows.get(at + 1)
        } else if key_pressed(Key::ArrowUp) {
            at.checked_sub(1).and_then(|i| rows.get(i))
        } else if key_pressed(Key::Home) {
            rows.first()
        } else if key_pressed(Key::End) {
            rows.last()
        } else {
            None
        };
        if let Some(t) = target {
            self.cursor.insert(list, t.clone());
            self.pending = Some((list, t.clone()));
        }
    }

    /// A region of the window: `area`, and `anchor` takes the focus when F6 reaches it.
    pub fn region(&mut self, area: Rect, anchor: Id) {
        self.regions_now.push((area, anchor));
    }

    /// At the end of a pass: the rows become the order for the next one; F6 moves the focus to
    /// the next region (the one after the region holding the focus, else the first).
    pub fn end_pass(&mut self, ctx: &egui::Context) {
        for (list, rows) in self.now.drain() {
            self.prev.insert(list, rows);
        }
        self.seen.clear();
        self.list = None;
        self.regions_prev = std::mem::take(&mut self.regions_now);
        if self.jump == 0 || self.regions_prev.is_empty() {
            return;
        }
        let n = self.regions_prev.len();
        let focused = ctx
            .memory(|m| m.focused())
            .and_then(|id| ctx.read_response(id))
            .map(|r| r.rect.center());
        // The innermost region holding the focus.
        let here = focused.and_then(|p| {
            self.regions_prev
                .iter()
                .enumerate()
                .filter(|(_, (a, _))| a.contains(p))
                .min_by(|(_, (a, _)), (_, (b, _))| a.area().total_cmp(&b.area()))
                .map(|(i, _)| i)
        });
        let next = match (here, self.jump > 0) {
            (Some(i), true) => (i + 1) % n,
            (Some(i), false) => (i + n - 1) % n,
            (None, true) => 0,
            (None, false) => n - 1,
        };
        if let Some((_, id)) = self.regions_prev.get(next) {
            let id = *id;
            ctx.memory_mut(|m| m.request_focus(id));
        }
        self.jump = 0;
    }
}
