//! Styles: a property is looked up along a style's parents, then in its family's default
//! style.
//!
//! **Documented:** styles (`<style:style>`, ODF 1.4 Part 3 §16.2) have a family
//! (`style:family`, §19.480) and may name a parent (`style:parent-style-name`, §19.510) whose
//! properties they inherit; `<style:default-style>` (§16.4) gives a family's defaults; common
//! styles are in `<office:styles>`, automatic ones in `<office:automatic-styles>` of the same
//! file as their user (§3.15.2, §3.15.3). Properties are the attributes of the
//! `<style:*-properties>` children (§17).
//!
//! **Inference:** properties of all kinds are kept in one map per style (their attribute
//! names do not overlap where we read them); a chain is followed at most [`MAX_CHAIN`] styles
//! deep, so a loop ends.

use std::collections::BTreeMap;

use commscraft_xml::Element;

use crate::ns;

const MAX_CHAIN: usize = 16;

/// A style: its family, parent and properties.
#[derive(Debug, Default, Clone)]
pub struct Style {
    /// The parent style's name.
    pub parent: Option<String>,
    /// The properties (attribute name → value).
    pub props: BTreeMap<String, String>,
    /// `draw:fill-image` etc. referenced by name are kept by [`Styles`]; the list style of
    /// a presentation style is not read.
    pub family: String,
}

/// Where a style name is looked up: the automatic styles of the file that uses it, then the
/// common ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// The automatic styles of `content.xml`.
    Content,
    /// The automatic styles of `styles.xml`.
    Styles,
}

/// The styles of a presentation.
#[derive(Debug, Default)]
pub struct Styles {
    common: BTreeMap<(String, String), Style>,
    content: BTreeMap<(String, String), Style>,
    styles: BTreeMap<(String, String), Style>,
    defaults: BTreeMap<String, Style>,
    /// `draw:fill-image` names → their `xlink:href`.
    pub fill_images: BTreeMap<String, String>,
    /// `draw:gradient` names → (start, end) colours.
    pub gradients: BTreeMap<String, (u32, u32)>,
    /// Master pages by name.
    pub masters: BTreeMap<String, Element>,
    /// Page layouts by name → (width, height) in 1/100 mm.
    pub layouts: BTreeMap<String, (i32, i32)>,
}

fn read_style(e: &Element) -> Style {
    let mut s = Style {
        parent: e.attr("style:parent-style-name").map(str::to_string),
        family: e.attr("style:family").unwrap_or_default().to_string(),
        props: BTreeMap::new(),
    };
    for p in e.elements() {
        if p.namespace.as_deref() == Some(ns::STYLE) && p.name.ends_with("-properties") {
            for a in &p.attributes {
                s.props.insert(a.name.clone(), a.value.clone());
            }
        }
    }
    s
}

impl Styles {
    /// Adds the styles of one file (`styles.xml`, `content.xml`, or a flat document's
    /// root, which has them all).
    pub fn add(&mut self, root: &Element, scope: Scope) {
        for part in root.elements() {
            if part.namespace.as_deref() != Some(ns::OFFICE) {
                continue;
            }
            match part.name.as_str() {
                "styles" => {
                    for e in part.elements() {
                        self.common_or_default(e);
                    }
                }
                "automatic-styles" => {
                    for e in part.elements() {
                        if e.namespace.as_deref() == Some(ns::STYLE) && e.name == "style" {
                            let s = read_style(e);
                            let key = (
                                s.family.clone(),
                                e.attr("style:name").unwrap_or_default().to_string(),
                            );
                            match scope {
                                Scope::Content => self.content.insert(key, s),
                                Scope::Styles => self.styles.insert(key, s),
                            };
                        } else if e.namespace.as_deref() == Some(ns::STYLE)
                            && e.name == "page-layout"
                        {
                            self.layout(e);
                        }
                    }
                }
                "master-styles" => {
                    for e in part.elements() {
                        if e.namespace.as_deref() == Some(ns::STYLE) && e.name == "master-page" {
                            if let Some(n) = e.attr("style:name") {
                                self.masters.insert(n.to_string(), e.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn layout(&mut self, e: &Element) {
        let Some(name) = e.attr("style:name") else {
            return;
        };
        let Some(p) = e.child("page-layout-properties") else {
            return;
        };
        let w = p.attr("fo:page-width").and_then(crate::geom::length);
        let h = p.attr("fo:page-height").and_then(crate::geom::length);
        if let (Some(w), Some(h)) = (w, h) {
            if w > 0 && h > 0 {
                self.layouts.insert(name.to_string(), (w, h));
            }
        }
    }

    fn common_or_default(&mut self, e: &Element) {
        let draw = e.namespace.as_deref() == Some(ns::DRAW);
        match (e.namespace.as_deref() == Some(ns::STYLE), e.name.as_str()) {
            (true, "style") => {
                let s = read_style(e);
                let name = e.attr("style:name").unwrap_or_default().to_string();
                self.common.insert((s.family.clone(), name), s);
            }
            (true, "default-style") => {
                let s = read_style(e);
                self.defaults.insert(s.family.clone(), s);
            }
            (true, "page-layout") => self.layout(e),
            _ if draw && e.name == "fill-image" => {
                if let (Some(n), Some(h)) = (e.attr("draw:name"), e.attr("xlink:href")) {
                    self.fill_images.insert(n.to_string(), h.to_string());
                }
            }
            _ if draw && e.name == "gradient" => {
                let c = |a| e.attr(a).and_then(crate::geom::colour);
                if let (Some(n), Some(a), Some(b)) = (
                    e.attr("draw:name"),
                    c("draw:start-color"),
                    c("draw:end-color"),
                ) {
                    self.gradients.insert(n.to_string(), (a, b));
                }
            }
            _ => {}
        }
    }

    /// A style by family and name: the automatic one of `scope`, else the common one.
    pub fn get(&self, scope: Scope, family: &str, name: &str) -> Option<&Style> {
        let key = (family.to_string(), name.to_string());
        let auto = match scope {
            Scope::Content => self.content.get(&key),
            Scope::Styles => self.styles.get(&key),
        };
        auto.or_else(|| self.common.get(&key))
    }

    /// Whether a style of that name exists (automatic or common).
    pub fn exists(&self, scope: Scope, family: &str, name: &str) -> bool {
        self.get(scope, family, name).is_some()
    }

    /// The styles of a chain from `name` up its parents (an automatic style's parent is a
    /// common one).
    pub fn chain(&self, scope: Scope, family: &str, name: &str) -> Vec<&Style> {
        let mut out = Vec::new();
        let mut next = self.get(scope, family, name);
        while let Some(s) = next {
            if out.len() >= MAX_CHAIN {
                break;
            }
            out.push(s);
            next = s.parent.as_deref().and_then(|p| self.get(scope, family, p));
        }
        out
    }

    /// The default style of a family.
    pub fn default_of(&self, family: &str) -> Option<&Style> {
        self.defaults.get(family)
    }
}

/// A lookup of properties: the styles in order of precedence.
#[derive(Debug, Default, Clone)]
pub struct Props<'a> {
    /// The styles, the first one wins.
    pub styles: Vec<&'a Style>,
}

impl<'a> Props<'a> {
    /// The first value of `key` along the styles.
    pub fn get(&self, key: &str) -> Option<&'a str> {
        self.styles
            .iter()
            .find_map(|s| s.props.get(key).map(String::as_str))
    }

    /// A font size in 1/10 pt: percentages scale what comes after them.
    pub fn font_size(&self) -> Option<f64> {
        let mut factor = 1.0;
        for s in &self.styles {
            if let Some(v) = s.props.get("fo:font-size") {
                if let Some(p) = crate::geom::percent(v) {
                    factor *= p;
                } else if let Some(size) = crate::geom::font_size(v) {
                    return Some(size * factor);
                }
            }
        }
        None
    }
}
