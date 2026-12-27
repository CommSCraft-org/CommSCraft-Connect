//! OpenDocument presentations (ODF 1.4) read into slides for end-to-end meetings.
//!
//! Only the presenter's client reads the file; members get the slides of
//! [`commscraft_meeting_content::slides`] – shapes, text boxes and pictures re-encoded here –
//! and never the file itself.
//!
//! **Documented (OASIS OpenDocument 1.4):** a presentation is a package (Part 2 §2.2.1, §3)
//! whose `content.xml` holds `<office:presentation>` (Part 3 §3.6) with one `<draw:page>`
//! per slide (§10.2.4), and whose `styles.xml` holds the styles and master pages (§16.9:
//! every drawing page is linked to one master page, its common background); or one flat XML
//! file, `<office:document>` (§3.1.2). Drawing shapes (§10.3), frames with text boxes or images
//! (§10.4.2–§10.4.4), custom shapes (§10.6.1), the notes page of a slide
//! (`<presentation:notes>`, §16.19); paragraphs, headings, lists and spans (§5.1, §5.3, §6.1);
//! fill and stroke (§20.118, §20.119, §20.167, §20.408, §20.410), text properties
//! (§20.187, §20.190, §20.191, §20.193, §20.223).
//!
//! **Inference (our choices):** what is not drawn – animations, transitions, hatches, bitmap
//! fills of shapes, 3D scenes, curves of custom shapes with formulas, embedded objects
//! (only their replacement picture), vector pictures (SVG, WMF, EMF) without a raster
//! replacement – is left out; gradients are drawn in the middle of their colours; text is
//! not rotated; the client's own fonts are used. Placeholders without text are not drawn,
//! and neither are the master's placeholders (title, outline, footer, date, page number).
//!
//! Security (every file is hostile, also the user's own): the package within the bounds of
//! [`zip`], XML read with `commscraft-xml` (no DTD, bounded depth and nodes), at most
//! [`MAX_FILE`] octets, [`commscraft_meeting_content::slides::MAX_SLIDES`] slides and
//! [`commscraft_meeting_content::slides::MAX_ITEMS`] items per slide (the rest is counted
//! as left out), pictures decoded within [`picture::MAX_PIXELS`].

#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::rc::Rc;

use commscraft_meeting_content::slides::{
    Align, Item, Line, Paragraph, Rect, Run, Slide, VAlign, MAX_ITEMS, MAX_LEVEL, MAX_PARAGRAPHS,
    MAX_RUN, MAX_RUNS, MAX_SHAPE_POINTS, MAX_SLIDES,
};
use commscraft_xml::{Element, Limits, Node};

use geom::Affine;
use style::{Props, Scope, Styles};

pub mod geom;
pub mod picture;
pub mod style;
pub mod zip;

#[cfg(test)]
mod tests;

/// Octets of a presentation file.
pub const MAX_FILE: usize = 64 * 1024 * 1024;
/// Octets of one XML part.
pub const MAX_XML: usize = 16 * 1024 * 1024;
/// Groups within groups.
const MAX_DEPTH: usize = 16;
/// Lines of a slide's notes kept for the presenter.
pub const MAX_NOTES: usize = 256;

/// Why a presentation could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a presentation, or broken.
    Malformed,
    /// Beyond a bound.
    TooLarge,
    /// Encrypted (a password): not read.
    Encrypted,
    /// A package feature not supported (Zip64, other compression, split archives).
    Unsupported,
    /// No slide.
    Empty,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "not an OpenDocument presentation, or a broken one",
            Error::TooLarge => "the presentation is too large",
            Error::Encrypted => "the presentation is protected by a password",
            Error::Unsupported => "the presentation's package is not supported",
            Error::Empty => "the presentation has no slides",
        })
    }
}

impl std::error::Error for Error {}

pub(crate) mod ns {
    pub const OFFICE: &str = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
    pub const STYLE: &str = "urn:oasis:names:tc:opendocument:xmlns:style:1.0";
    pub const TEXT: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";
    pub const DRAW: &str = "urn:oasis:names:tc:opendocument:xmlns:drawing:1.0";
    pub const PRESENTATION: &str = "urn:oasis:names:tc:opendocument:xmlns:presentation:1.0";
    pub const TABLE: &str = "urn:oasis:names:tc:opendocument:xmlns:table:1.0";
    pub const DR3D: &str = "urn:oasis:names:tc:opendocument:xmlns:dr3d:1.0";
    pub const DC: &str = "http://purl.org/dc/elements/1.1/";
    pub const MANIFEST: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
}

/// The MIME types of a presentation and its template (ODF 1.4 Part 2 §3.3, Part 3 Appendix C).
const MIME: [&str; 2] = [
    "application/vnd.oasis.opendocument.presentation",
    "application/vnd.oasis.opendocument.presentation-template",
];

/// A picture of a slide before it is encoded for the members.
#[derive(Debug, Clone)]
pub struct Raw {
    /// The item it belongs to in [`Page::slide`].
    pub item: usize,
    /// The picture file's bytes, from the package.
    pub data: Rc<Vec<u8>>,
}

/// One slide as read, with its pictures and notes.
#[derive(Debug, Clone)]
pub struct Page {
    /// The slide's name.
    pub name: String,
    /// The slide; its pictures are not encoded yet (see [`Page::pictures`]).
    pub slide: Slide,
    /// The pictures, not encoded yet.
    pub pictures: Vec<Raw>,
    /// The notes for the presenter, line by line.
    pub notes: Vec<String>,
    /// Elements not drawn (beyond a bound, or not supported).
    pub left_out: usize,
}

/// A presentation as read.
#[derive(Debug, Clone)]
pub struct Presentation {
    /// The title.
    pub title: String,
    /// The slides.
    pub pages: Vec<Page>,
    /// Slides beyond [`MAX_SLIDES`], left out.
    pub more: usize,
}

fn is(e: &Element, ns: &str, name: &str) -> bool {
    e.namespace.as_deref() == Some(ns) && e.name == name
}

fn xml(data: &[u8]) -> Result<Element, Error> {
    if data.len() > MAX_XML {
        return Err(Error::TooLarge);
    }
    let s = std::str::from_utf8(data).map_err(|_| Error::Malformed)?;
    let limits = Limits {
        max_input: MAX_XML,
        max_depth: 96,
        max_attributes: 128,
        max_name_len: 256,
        max_nodes: 1_000_000,
    };
    commscraft_xml::parse(s, &limits).map_err(|e| match e {
        commscraft_xml::Error::TooLarge
        | commscraft_xml::Error::TooDeep
        | commscraft_xml::Error::TooManyNodes
        | commscraft_xml::Error::TooManyAttributes => Error::TooLarge,
        _ => Error::Malformed,
    })
}

/// Pictures of the package, by name, each read once.
struct Files<'a> {
    zip: Option<zip::Zip<'a>>,
    read: BTreeMap<String, Option<Rc<Vec<u8>>>>,
}

impl Files<'_> {
    fn get(&mut self, href: &str) -> Option<Rc<Vec<u8>>> {
        // A relative IRI within the package (Part 2 §3.7); external links are not followed.
        let name = href.strip_prefix("./").unwrap_or(href);
        if name.contains("://") || name.starts_with('/') || name.contains("..") {
            return None;
        }
        if let Some(v) = self.read.get(name) {
            return v.clone();
        }
        let v = self
            .zip
            .as_ref()
            .and_then(|z| z.file(name).ok().flatten())
            .map(Rc::new);
        self.read.insert(name.to_string(), v.clone());
        v
    }
}

/// Reads the presentation at `path`: at most [`MAX_FILE`] octets, then as [`read`]; a
/// presentation without a title takes the file's name. Errors as text, for the presenter.
pub fn read_file(path: &std::path::Path) -> Result<Presentation, String> {
    use std::io::Read;
    let named = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let f = std::fs::File::open(path).map_err(|e| named(&e))?;
    let max = u64::try_from(MAX_FILE).unwrap_or(u64::MAX);
    let mut data = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|e| named(&e))?;
    let mut p = read(&data).map_err(|e| named(&e))?;
    if p.title.is_empty() {
        p.title = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    Ok(p)
}

/// Reads a presentation: a package (`.odp`, `.otp`) or a flat XML file (`.fodp`).
pub fn read(data: &[u8]) -> Result<Presentation, Error> {
    if data.len() > MAX_FILE {
        return Err(Error::TooLarge);
    }
    let mut styles = Styles::default();
    let (content, meta, files) = if zip::Zip::looks_like(data) {
        let z = zip::Zip::read(data)?;
        // "mimetype" should be there (Part 2 §2.2.1 C); when it is, it names a presentation.
        if z.has("mimetype") {
            let m = z.file("mimetype")?.unwrap_or_default();
            let m = String::from_utf8_lossy(&m);
            if !MIME.contains(&m.trim()) {
                return Err(Error::Malformed);
            }
        }
        // An encrypted entry (Part 2 §3.4) is named in the manifest.
        if let Some(m) = z.file("META-INF/manifest.xml")? {
            let m = xml(&m)?;
            let encrypted = m.elements().any(|f| {
                is(f, ns::MANIFEST, "file-entry")
                    && f.elements().any(|e| is(e, ns::MANIFEST, "encryption-data"))
            });
            if encrypted {
                return Err(Error::Encrypted);
            }
        }
        if let Some(s) = z.file("styles.xml")? {
            styles.add(&xml(&s)?, Scope::Styles);
        }
        let content = xml(&z.file("content.xml")?.ok_or(Error::Malformed)?)?;
        let meta = z.file("meta.xml").ok().flatten().and_then(|m| xml(&m).ok());
        let files = Files {
            zip: Some(z),
            read: BTreeMap::new(),
        };
        (content, meta, files)
    } else {
        let doc = xml(data)?;
        if !is(&doc, ns::OFFICE, "document") {
            return Err(Error::Malformed);
        }
        styles.add(&doc, Scope::Styles);
        let files = Files {
            zip: None,
            read: BTreeMap::new(),
        };
        (doc.clone(), Some(doc), files)
    };
    if !matches!(content.name.as_str(), "document-content" | "document") {
        return Err(Error::Malformed);
    }
    styles.add(&content, Scope::Content);
    let body = content
        .elements()
        .find(|e| is(e, ns::OFFICE, "body"))
        .and_then(|b| b.elements().find(|e| is(e, ns::OFFICE, "presentation")))
        .ok_or(Error::Malformed)?;
    let mut r = Reader {
        styles: &styles,
        files,
        inline: BTreeMap::new(),
    };
    let mut pages = Vec::new();
    let mut more = 0usize;
    for page in body.elements().filter(|e| is(e, ns::DRAW, "page")) {
        if pages.len() >= usize::from(MAX_SLIDES) {
            more += 1;
            continue;
        }
        pages.push(r.page(page));
    }
    if pages.is_empty() {
        return Err(Error::Empty);
    }
    let title = meta
        .as_ref()
        .and_then(|m| {
            let meta = m.elements().find(|e| is(e, ns::OFFICE, "meta"))?;
            let t = meta.elements().find(|e| is(e, ns::DC, "title"))?.text();
            let t = t.trim();
            (!t.is_empty()).then(|| t.to_string())
        })
        .unwrap_or_default();
    Ok(Presentation { title, pages, more })
}

/// The text of a slide's title placeholder.
pub fn slide_title(p: &Page) -> Option<String> {
    p.slide.lines().into_iter().next()
}

struct Reader<'a> {
    styles: &'a Styles,
    files: Files<'a>,
    /// A flat file's inline pictures by their content, so one used on several slides (a
    /// master's background) is the same picture and shared.
    inline: BTreeMap<u64, Vec<Rc<Vec<u8>>>>,
}

/// What a page is being built of.
struct Out {
    items: Vec<Item>,
    pictures: Vec<Raw>,
    left_out: usize,
}

impl Out {
    fn push(&mut self, item: Item) -> Option<usize> {
        if self.items.len() >= MAX_ITEMS {
            self.left_out += 1;
            return None;
        }
        self.items.push(item);
        Some(self.items.len() - 1)
    }
}

/// Presentation classes of placeholders (Part 3 §19.393).
const PLACEHOLDERS: [&str; 16] = [
    "title",
    "outline",
    "subtitle",
    "text",
    "graphic",
    "object",
    "chart",
    "table",
    "orgchart",
    "page",
    "notes",
    "handout",
    "header",
    "footer",
    "date-time",
    "page-number",
];

#[derive(Clone, Copy)]
struct Ctx {
    scope: Scope,
    master: bool,
    depth: usize,
}

impl<'a> Reader<'a> {
    fn page(&mut self, page: &Element) -> Page {
        let st = self.styles;
        let master = page
            .attr("draw:master-page-name")
            .and_then(|m| st.masters.get(m));
        let (width, height) = master
            .and_then(|m| m.attr("style:page-layout-name"))
            .and_then(|l| st.layouts.get(l))
            .copied()
            // 28 cm × 15.75 cm (16:9) when no layout is named (inference).
            .unwrap_or((28000, 15750));
        let mut out = Out {
            items: Vec::new(),
            pictures: Vec::new(),
            left_out: 0,
        };
        let page_props = |scope, name: Option<&str>| Props {
            styles: name
                .map(|n| st.chain(scope, "drawing-page", n))
                .unwrap_or_default(),
        };
        let own = page_props(Scope::Content, page.attr("draw:style-name"));
        let base = page_props(
            Scope::Styles,
            master.and_then(|m| m.attr("draw:style-name")),
        );
        // The page's own fill if it has one, else the master's; white when neither does.
        let fill_of = if own.get("draw:fill").is_some() {
            &own
        } else {
            &base
        };
        let page_rect = Rect {
            x: 0,
            y: 0,
            w: u32::try_from(width).unwrap_or(0),
            h: u32::try_from(height).unwrap_or(0),
        };
        // No fill shows the page itself: white (inference, as office suites show it).
        let mut background = Some(0xFF_FFFF);
        match fill_of.get("draw:fill") {
            Some("bitmap") => {
                if let Some(data) = fill_of
                    .get("draw:fill-image-name")
                    .and_then(|n| st.fill_images.get(n))
                    .and_then(|h| self.files.get(h))
                {
                    self.picture(&mut out, page_rect, data);
                }
            }
            _ => {
                if let Some(c) = fill(fill_of, st) {
                    background = Some(c);
                }
            }
        }
        if let Some(m) = master {
            let ctx = Ctx {
                scope: Scope::Styles,
                master: true,
                depth: 0,
            };
            for e in m.elements() {
                self.shape(e, ctx, Affine::ID, &mut out);
            }
        }
        let ctx = Ctx {
            scope: Scope::Content,
            master: false,
            depth: 0,
        };
        let mut notes = Vec::new();
        for e in page.elements() {
            if is(e, ns::PRESENTATION, "notes") {
                notes = self.notes(e);
            } else {
                self.shape(e, ctx, Affine::ID, &mut out);
            }
        }
        Page {
            name: page.attr("draw:name").unwrap_or_default().to_string(),
            slide: Slide {
                width: u32::try_from(width).unwrap_or(1),
                height: u32::try_from(height).unwrap_or(1),
                background,
                items: out.items,
            },
            pictures: out.pictures,
            notes,
            left_out: out.left_out,
        }
    }

    fn notes(&self, notes: &Element) -> Vec<String> {
        let mut lines = Vec::new();
        // The notes are the text of the notes page's frames (its preview of the slide is a
        // page thumbnail).
        for f in notes.elements().filter(|e| is(e, ns::DRAW, "frame")) {
            for tb in f.elements().filter(|e| is(e, ns::DRAW, "text-box")) {
                let mut paras = Vec::new();
                let props = Props::default();
                self.paragraphs(tb, &props, 0, None, Scope::Content, &mut paras, 0);
                for p in paras {
                    if lines.len() >= MAX_NOTES {
                        return lines;
                    }
                    lines.push(p.runs.iter().map(|r| r.text.as_str()).collect());
                }
            }
        }
        lines
    }

    /// The graphic properties of a shape: its `draw:style-name` (graphic) or its
    /// `presentation:style-name` (presentation), then the family's defaults.
    fn graphic(&self, e: &Element, scope: Scope) -> Props<'a> {
        let st = self.styles;
        let mut styles = Vec::new();
        if let Some(n) = e.attr("presentation:style-name") {
            styles.extend(st.chain(scope, "presentation", n));
        }
        if let Some(n) = e.attr("draw:style-name") {
            styles.extend(st.chain(scope, "graphic", n));
        }
        styles.extend(st.default_of("graphic"));
        Props { styles }
    }

    fn shape(&mut self, e: &Element, ctx: Ctx, outer: Affine, out: &mut Out) {
        if e.namespace.as_deref() != Some(ns::DRAW) {
            // A 3D scene is a shape not drawn; animations, forms and other namespaces' elements
            // (an application's own, ODF 1.4 Part 1 §5.2) draw nothing.
            out.left_out += usize::from(e.namespace.as_deref() == Some(ns::DR3D));
            return;
        }
        if ctx.depth > MAX_DEPTH {
            out.left_out += 1;
            return;
        }
        let class = e.attr("presentation:class");
        if ctx.master && class.is_some_and(|c| PLACEHOLDERS.contains(&c)) {
            return;
        }
        let len = |a: &str| e.attr(a).and_then(geom::length);
        let rect = Rect {
            x: len("svg:x").unwrap_or(0),
            y: len("svg:y").unwrap_or(0),
            w: len("svg:width")
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
            h: len("svg:height")
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(0),
        };
        let t = match e.attr("draw:transform") {
            Some(s) => match Affine::parse(s) {
                Some(t) => t,
                None => {
                    out.left_out += 1;
                    return;
                }
            },
            None => Affine::ID,
        };
        // The transformation applies to the shape in its own position (Part 3 §19.228), then
        // that of the groups around it.
        let t = outer.then(t);
        let props = self.graphic(e, ctx.scope);
        let st = self.styles;
        let fill = match props.get("draw:fill") {
            Some("solid") | Some("hatch") => props.get("draw:fill-color").and_then(geom::colour),
            Some("gradient") => props
                .get("draw:fill-gradient-name")
                .and_then(|n| st.gradients.get(n))
                .map(|(a, b)| mix(*a, *b)),
            _ => None,
        };
        let line = match props.get("draw:stroke") {
            Some("solid") | Some("dash") => Some(Line {
                colour: props
                    .get("svg:stroke-color")
                    .and_then(geom::colour)
                    .unwrap_or(0),
                width: props
                    .get("svg:stroke-width")
                    .and_then(geom::length)
                    .and_then(|w| u32::try_from(w).ok())
                    .unwrap_or(0),
            }),
            _ => None,
        };
        let inner = Ctx {
            depth: ctx.depth + 1,
            ..ctx
        };
        match e.name.as_str() {
            "g" | "a" => {
                for c in e.elements() {
                    self.shape(c, inner, t, out);
                }
            }
            "frame" => self.frame(e, ctx, rect, t, &props, fill, line, out),
            "rect" | "ellipse" | "circle" | "polygon" | "polyline" | "line" | "connector"
            | "path" | "custom-shape" => {
                let polys = outline(e, rect);
                if polys.is_empty() && !matches!(e.name.as_str(), "custom-shape") {
                    out.left_out += 1;
                }
                for (pts, closed) in polys {
                    let pts: Option<Vec<(i32, i32)>> = pts.iter().map(|p| t.point(*p)).collect();
                    match pts {
                        Some(points) if (2..=MAX_SHAPE_POINTS).contains(&points.len()) => {
                            let (fill, line) = if closed { (fill, line) } else { (None, line) };
                            if fill.is_some() || line.is_some() {
                                out.push(Item::Shape {
                                    points,
                                    closed,
                                    fill,
                                    line,
                                });
                            }
                        }
                        _ => out.left_out += 1,
                    }
                }
                // Text in a shape is centred in it unless its style says otherwise.
                let valign = valign(&props, VAlign::Middle);
                self.text(e, ctx.scope, t.bounds(rect), valign, &props, None, out);
            }
            "page-thumbnail" | "layer-set" | "control" => {}
            _ => out.left_out += 1,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn frame(
        &mut self,
        e: &Element,
        ctx: Ctx,
        rect: Rect,
        t: Affine,
        props: &Props<'a>,
        fill: Option<u32>,
        line: Option<Line>,
        out: &mut Out,
    ) {
        let bounds = t.bounds(rect);
        if fill.is_some() || line.is_some() {
            let corners = [
                (0.0, 0.0),
                (f64::from(rect.w), 0.0),
                (f64::from(rect.w), f64::from(rect.h)),
                (0.0, f64::from(rect.h)),
            ];
            let base = t.then(Affine::translate(f64::from(rect.x), f64::from(rect.y)));
            let points: Option<Vec<(i32, i32)>> = corners.iter().map(|p| base.point(*p)).collect();
            if let Some(points) = points {
                out.push(Item::Shape {
                    points,
                    closed: true,
                    fill,
                    line,
                });
            }
        }
        // An outline's levels take their sizes from its style's levels.
        let outline = (e.attr("presentation:class") == Some("outline"))
            .then(|| e.attr("presentation:style-name"))
            .flatten();
        for c in e.elements() {
            if is(c, ns::DRAW, "text-box") {
                let valign = valign(props, VAlign::Top);
                self.text(c, ctx.scope, bounds, valign, props, outline, out);
                return;
            }
            if is(c, ns::DRAW, "image") {
                if let Some(data) = self.image_data(c) {
                    if picture::decodable(&data) {
                        if let Some(r) = bounds {
                            self.picture(out, r, data);
                        }
                        return;
                    }
                }
                continue;
            }
            if is(c, ns::TABLE, "table") {
                self.table(c, ctx.scope, bounds, props, out);
                return;
            }
        }
        // Nothing drawable in the frame (an object without a raster replacement, a vector
        // picture): left out, unless it is an empty placeholder.
        if e.attr("presentation:placeholder") != Some("true") {
            out.left_out += 1;
        }
    }

    fn image_data(&mut self, img: &Element) -> Option<Rc<Vec<u8>>> {
        if let Some(b) = img.elements().find(|c| is(c, ns::OFFICE, "binary-data")) {
            // A flat file's picture in base64 (RFC 2045), its href then ignored (§10.4.5).
            let data = base64(&b.text())?;
            let hash = {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                data.hash(&mut h);
                h.finish()
            };
            let same = self.inline.entry(hash).or_default();
            if let Some(d) = same.iter().find(|d| ***d == data) {
                return Some(d.clone());
            }
            let d = Rc::new(data);
            same.push(d.clone());
            return Some(d);
        }
        img.attr("xlink:href").and_then(|h| self.files.get(h))
    }

    fn picture(&mut self, out: &mut Out, rect: Rect, data: Rc<Vec<u8>>) {
        let item = Item::Picture {
            rect,
            // Encoded later (see [`Presentation::slides`]).
            source: commscraft_meeting_content::slides::Source::Shared(0),
        };
        if let Some(i) = out.push(item) {
            out.pictures.push(Raw { item: i, data });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn text(
        &self,
        e: &Element,
        scope: Scope,
        rect: Option<Rect>,
        valign: VAlign,
        props: &Props<'a>,
        outline: Option<&str>,
        out: &mut Out,
    ) {
        let mut paragraphs = Vec::new();
        self.paragraphs(e, props, 0, outline, scope, &mut paragraphs, 0);
        if paragraphs.len() > MAX_PARAGRAPHS {
            out.left_out += paragraphs.len() - MAX_PARAGRAPHS;
            paragraphs.truncate(MAX_PARAGRAPHS);
        }
        if paragraphs
            .iter()
            .all(|p| p.runs.iter().all(|r| r.text.trim().is_empty()))
        {
            return;
        }
        if let Some(rect) = rect {
            out.push(Item::Text {
                rect,
                valign,
                paragraphs,
            });
        }
    }

    /// A table's rows, a paragraph each with its cells' texts.
    fn table(
        &self,
        t: &Element,
        scope: Scope,
        rect: Option<Rect>,
        props: &Props<'a>,
        out: &mut Out,
    ) {
        let mut paragraphs = Vec::new();
        let rows = t
            .elements()
            .flat_map(|r| {
                if is(r, ns::TABLE, "table-rows") || is(r, ns::TABLE, "table-header-rows") {
                    r.elements().collect::<Vec<_>>()
                } else {
                    vec![r]
                }
            })
            .filter(|r| is(r, ns::TABLE, "table-row"));
        for row in rows {
            let mut cells = Vec::new();
            for cell in row.elements().filter(|c| is(c, ns::TABLE, "table-cell")) {
                let mut ps = Vec::new();
                self.paragraphs(cell, props, 0, None, scope, &mut ps, 0);
                let text: Vec<String> = ps
                    .iter()
                    .map(|p| p.runs.iter().map(|r| r.text.as_str()).collect())
                    .collect();
                cells.push(text.join(" "));
            }
            let mut runs = Vec::new();
            push_text(&mut runs, &cells.join(" | "), &self.run_style(props));
            paragraphs.push(Paragraph {
                align: Align::Start,
                level: 0,
                runs,
            });
        }
        if let Some(rect) = rect {
            if !paragraphs.is_empty() {
                paragraphs.truncate(MAX_PARAGRAPHS);
                out.push(Item::Text {
                    rect,
                    valign: VAlign::Top,
                    paragraphs,
                });
            }
        }
    }

    /// Paragraphs of `e` (a text box, a shape, a list): `level` the list depth, `outline`
    /// the outline style whose levels give the sizes.
    #[allow(clippy::too_many_arguments)]
    fn paragraphs(
        &self,
        e: &Element,
        frame: &Props<'a>,
        level: u8,
        outline: Option<&str>,
        scope: Scope,
        out: &mut Vec<Paragraph>,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        for c in e.elements() {
            if out.len() > MAX_PARAGRAPHS {
                return;
            }
            if c.namespace.as_deref() != Some(ns::TEXT) {
                continue;
            }
            match c.name.as_str() {
                "p" | "h" => {
                    let props = self.paragraph_props(c, frame, level, outline, scope);
                    self.paragraph(c, &props, level, scope, out);
                }
                "list" => {
                    let l = level.saturating_add(1).min(MAX_LEVEL);
                    for item in c.elements() {
                        if is(item, ns::TEXT, "list-item") {
                            self.paragraphs(item, frame, l, outline, scope, out, depth + 1);
                        } else if is(item, ns::TEXT, "list-header") {
                            self.paragraphs(item, frame, 0, outline, scope, out, depth + 1);
                        }
                    }
                }
                "section" => self.paragraphs(c, frame, level, outline, scope, out, depth + 1),
                _ => {}
            }
        }
    }

    fn paragraph_props(
        &self,
        p: &Element,
        frame: &Props<'a>,
        level: u8,
        outline: Option<&str>,
        scope: Scope,
    ) -> Props<'a> {
        let st = self.styles;
        let mut styles = Vec::new();
        if let Some(n) = p.attr("text:style-name") {
            styles.extend(st.chain(scope, "paragraph", n));
        }
        // An outline's deeper levels take their sizes from "<master>-outline<n>"
        // (inference from LibreOffice's presentation styles).
        if let Some(o) = outline.filter(|_| level > 1) {
            let mut name = None;
            let mut next = Some(o.to_string());
            for _ in 0..16 {
                let Some(n) = next.take() else { break };
                if let Some(prefix) = n.strip_suffix("-outline1") {
                    name = Some(format!("{prefix}-outline{level}"));
                    break;
                }
                next = st
                    .get(scope, "presentation", &n)
                    .and_then(|s| s.parent.clone());
            }
            if let Some(n) = name {
                styles.extend(st.chain(scope, "presentation", &n));
            }
        }
        styles.extend(frame.styles.iter().copied());
        styles.extend(st.default_of("paragraph"));
        Props { styles }
    }

    fn run_style(&self, props: &Props<'a>) -> RunStyle {
        let bold = props
            .get("fo:font-weight")
            .is_some_and(|w| w == "bold" || w.parse::<u32>().is_ok_and(|n| n >= 600));
        let italic = matches!(props.get("fo:font-style"), Some("italic" | "oblique"));
        let underline = props
            .get("style:text-underline-style")
            .is_some_and(|u| u != "none");
        let colour = match props.get("fo:color").and_then(geom::colour) {
            Some(c) if props.get("style:use-window-font-color") != Some("true") => c,
            _ => 0,
        };
        let size = props
            .font_size()
            .map(|s| {
                s.round()
                    .clamp(1.0, f64::from(commscraft_meeting_content::slides::MAX_FONT))
            })
            .map_or(180, |s| s as u16);
        RunStyle {
            size,
            colour,
            bold,
            italic,
            underline,
        }
    }

    fn paragraph(
        &self,
        p: &Element,
        props: &Props<'a>,
        level: u8,
        scope: Scope,
        out: &mut Vec<Paragraph>,
    ) {
        let align = match props.get("fo:text-align") {
            Some("center") => Align::Centre,
            Some("end" | "right") => Align::End,
            Some("justify") => Align::Justify,
            _ => Align::Start,
        };
        let mut lines: Vec<Vec<Run>> = vec![Vec::new()];
        let mut at_start = true;
        self.spans(p, props, scope, &mut lines, &mut at_start, 0);
        for (i, runs) in lines.into_iter().enumerate() {
            if out.len() > MAX_PARAGRAPHS {
                return;
            }
            let mut runs = runs;
            runs.truncate(MAX_RUNS);
            out.push(Paragraph {
                align,
                // A line break continues the item without a bullet of its own.
                level: if i == 0 { level } else { 0 },
                runs,
            });
        }
    }

    /// The runs of a paragraph or span; a line break starts a new line.
    fn spans(
        &self,
        e: &Element,
        props: &Props<'a>,
        scope: Scope,
        lines: &mut Vec<Vec<Run>>,
        at_start: &mut bool,
        depth: usize,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        let style = self.run_style(props);
        for n in &e.children {
            let Some(runs) = lines.last_mut() else {
                return;
            };
            match n {
                Node::Text(t) => {
                    // White space collapses to one space, none at the paragraph's start
                    // (Part 3 §6.1.2).
                    let mut s = String::with_capacity(t.len());
                    let mut space =
                        *at_start || runs.last().is_some_and(|r: &Run| r.text.ends_with(' '));
                    for ch in t.chars() {
                        if matches!(ch, ' ' | '\t' | '\n' | '\r') {
                            if !space {
                                s.push(' ');
                                space = true;
                            }
                        } else if !ch.is_control() {
                            s.push(ch);
                            space = false;
                        }
                    }
                    if !s.is_empty() {
                        *at_start = false;
                        push_text(runs, &s, &style);
                    }
                }
                Node::Element(c) if c.namespace.as_deref() == Some(ns::TEXT) => {
                    match c.name.as_str() {
                        "s" => {
                            let n = c
                                .attr("text:c")
                                .and_then(|v| v.parse::<usize>().ok())
                                .unwrap_or(1)
                                .min(64);
                            push_text(runs, &" ".repeat(n), &style);
                            *at_start = false;
                        }
                        "tab" => {
                            push_text(runs, "    ", &style);
                            *at_start = false;
                        }
                        "line-break" => {
                            if lines.len() <= MAX_PARAGRAPHS {
                                lines.push(Vec::new());
                            }
                            *at_start = true;
                        }
                        "span" | "a" | "meta" | "ruby" | "ruby-base" => {
                            let mut inner = Vec::new();
                            if let Some(n) = c.attr("text:style-name") {
                                inner.extend(self.styles.chain(scope, "text", n));
                            }
                            inner.extend(props.styles.iter().copied());
                            let p = Props { styles: inner };
                            self.spans(c, &p, scope, lines, at_start, depth + 1);
                        }
                        // Notes, annotations, bookmarks, change marks: not shown.
                        "note" | "bookmark" | "bookmark-start" | "bookmark-end"
                        | "soft-page-break" | "change" | "change-start" | "change-end"
                        | "ruby-text" => {}
                        // Fields show their current text.
                        _ => self.spans(c, props, scope, lines, at_start, depth + 1),
                    }
                }
                Node::Element(_) => {}
            }
        }
    }
}

struct RunStyle {
    size: u16,
    colour: u32,
    bold: bool,
    italic: bool,
    underline: bool,
}

/// Adds text to the runs, to the last one when it has the same style, split at
/// [`MAX_RUN`] octets.
fn push_text(runs: &mut Vec<Run>, text: &str, s: &RunStyle) {
    let same = |r: &Run| {
        r.size == s.size
            && r.colour == s.colour
            && r.bold == s.bold
            && r.italic == s.italic
            && r.underline == s.underline
    };
    let mut rest = text;
    while !rest.is_empty() {
        let full = runs.len() >= MAX_RUNS;
        let last = runs
            .last_mut()
            .filter(|r| same(r) && r.text.len() < MAX_RUN);
        // No new run beyond the bound: the rest of the text is left out.
        if last.is_none() && full {
            return;
        }
        let room = last.as_ref().map_or(MAX_RUN, |r| MAX_RUN - r.text.len());
        let mut cut = rest.len().min(room);
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut == 0 {
            // No room in the last run for the next character: a new run.
            if full {
                return;
            }
            runs.push(Run {
                text: String::new(),
                size: s.size,
                colour: s.colour,
                bold: s.bold,
                italic: s.italic,
                underline: s.underline,
            });
            continue;
        }
        let (head, tail) = rest.split_at(cut);
        match last {
            Some(r) => r.text.push_str(head),
            None => runs.push(Run {
                text: head.to_string(),
                size: s.size,
                colour: s.colour,
                bold: s.bold,
                italic: s.italic,
                underline: s.underline,
            }),
        }
        rest = tail;
    }
}

fn mix(a: u32, b: u32) -> u32 {
    let ch = |c: u32, s: u32| (c >> s) & 0xFF;
    [16, 8, 0]
        .iter()
        .fold(0, |acc, &s| acc | ((ch(a, s) + ch(b, s)) / 2) << s)
}

fn fill(p: &Props<'_>, st: &Styles) -> Option<u32> {
    match p.get("draw:fill") {
        Some("solid") | Some("hatch") => p.get("draw:fill-color").and_then(geom::colour),
        Some("gradient") => p
            .get("draw:fill-gradient-name")
            .and_then(|n| st.gradients.get(n))
            .map(|(a, b)| mix(*a, *b)),
        _ => None,
    }
}

fn valign(p: &Props<'_>, default: VAlign) -> VAlign {
    match p.get("draw:textarea-vertical-align") {
        Some("top") => VAlign::Top,
        Some("middle") => VAlign::Middle,
        Some("bottom") => VAlign::Bottom,
        _ => default,
    }
}

/// A shape's outline in page coordinates before its transformation: polygons and whether
/// each is closed.
fn outline(e: &Element, r: Rect) -> Vec<geom::Outline> {
    let (x, y, w, h) = (
        f64::from(r.x),
        f64::from(r.y),
        f64::from(r.w),
        f64::from(r.h),
    );
    let at = |pts: Vec<(f64, f64)>| pts.into_iter().map(|(px, py)| (x + px, y + py)).collect();
    let rect = || vec![(x, y), (x + w, y), (x + w, y + h), (x, y + h)];
    // Points in the view box, scaled into the shape's rectangle.
    let in_box = |pts: Vec<(f64, f64)>, vb: (f64, f64, f64, f64)| -> Vec<(f64, f64)> {
        pts.into_iter()
            .map(|(px, py)| (x + (px - vb.0) * w / vb.2, y + (py - vb.1) * h / vb.3))
            .collect()
    };
    match e.name.as_str() {
        "rect" => vec![(rect(), true)],
        "ellipse" | "circle" => {
            if w > 0.0 && h > 0.0 {
                vec![(at(geom::ellipse(w, h)), true)]
            } else {
                let cx = e.attr("svg:cx").and_then(geom::length).map(f64::from);
                let cy = e.attr("svg:cy").and_then(geom::length).map(f64::from);
                let rr = e.attr("svg:r").and_then(geom::length).map(f64::from);
                match (cx, cy, rr) {
                    (Some(cx), Some(cy), Some(rr)) if rr > 0.0 => {
                        let pts = geom::ellipse(2.0 * rr, 2.0 * rr)
                            .into_iter()
                            .map(|(px, py)| (cx - rr + px, cy - rr + py))
                            .collect();
                        vec![(pts, true)]
                    }
                    _ => Vec::new(),
                }
            }
        }
        "line" | "connector" => {
            let l = |a| e.attr(a).and_then(geom::length).map(f64::from);
            match (l("svg:x1"), l("svg:y1"), l("svg:x2"), l("svg:y2")) {
                (Some(x1), Some(y1), Some(x2), Some(y2)) => vec![(vec![(x1, y1), (x2, y2)], false)],
                _ => Vec::new(),
            }
        }
        "path" => {
            let vb = e.attr("svg:viewBox").and_then(geom::view_box).unwrap_or((
                0.0,
                0.0,
                w.max(1.0),
                h.max(1.0),
            ));
            e.attr("svg:d")
                .and_then(|d| geom::svg_path(d, MAX_SHAPE_POINTS))
                .unwrap_or_default()
                .into_iter()
                .map(|(pts, closed)| (in_box(pts, vb), closed))
                .collect()
        }
        "polygon" | "polyline" => {
            let vb = e.attr("svg:viewBox").and_then(geom::view_box).unwrap_or((
                0.0,
                0.0,
                w.max(1.0),
                h.max(1.0),
            ));
            match e
                .attr("draw:points")
                .and_then(|p| geom::points(p, MAX_SHAPE_POINTS))
            {
                Some(pts) if pts.len() >= 2 => vec![(in_box(pts, vb), e.name == "polygon")],
                _ => Vec::new(),
            }
        }
        "custom-shape" => {
            let Some(g) = e.elements().find(|c| is(c, ns::DRAW, "enhanced-geometry")) else {
                return Vec::new();
            };
            let kind = g.attr("draw:type").unwrap_or("non-primitive");
            let mirrored = |pts: Vec<(f64, f64)>| -> Vec<(f64, f64)> {
                let mh = g.attr("draw:mirror-horizontal") == Some("true");
                let mv = g.attr("draw:mirror-vertical") == Some("true");
                pts.into_iter()
                    .map(|(px, py)| {
                        (
                            if mh { 2.0 * x + w - px } else { px },
                            if mv { 2.0 * y + h - py } else { py },
                        )
                    })
                    .collect()
            };
            if let Some(path) = g
                .attr("draw:enhanced-path")
                .and_then(|p| geom::enhanced_path(p, MAX_SHAPE_POINTS))
            {
                let vb = g
                    .attr("svg:viewBox")
                    .and_then(geom::view_box)
                    .unwrap_or((0.0, 0.0, 21600.0, 21600.0));
                return path
                    .into_iter()
                    .map(|(pts, closed)| (mirrored(in_box(pts, vb)), closed))
                    .collect();
            }
            match kind {
                "rectangle" | "round-rectangle" | "flowchart-process" | "mso-spt1" => {
                    vec![(rect(), true)]
                }
                "ellipse" | "circle" | "flowchart-connector" => {
                    vec![(at(geom::ellipse(w, h)), true)]
                }
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

/// Base64 (RFC 4648 §4), white space ignored; `None` if malformed or beyond [`MAX_FILE`].
fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0;
    let mut pad = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                pad += 1;
                continue;
            }
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        };
        if pad > 0 {
            return None;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
            if out.len() > MAX_FILE {
                return None;
            }
        }
    }
    (pad <= 2).then_some(out)
}

impl Presentation {
    /// What is not shown: elements left out of the slides, and pages beyond [`MAX_SLIDES`].
    pub fn left_out(&self) -> (usize, usize) {
        let items = self
            .pages
            .iter()
            .map(|p| p.left_out)
            .fold(0, usize::saturating_add);
        (items, self.more)
    }

    /// The slides with their pictures encoded, all together within `budget` octets as
    /// encoded objects, each within [`commscraft_meeting_content::slides::MAX_SLIDE`]:
    /// pictures get smaller step by step until they fit. `TooLarge` with the slide's index
    /// when one does not fit even then.
    pub fn slides(&self, budget: usize) -> Result<picture::Deck, (Error, usize)> {
        picture::fit(self, budget)
    }
}
