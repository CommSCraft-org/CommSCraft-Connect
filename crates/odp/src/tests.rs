#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use super::*;
use commscraft_meeting_content::slides::{Format, Source, MAX_SLIDE};

const NS: &str = r#"xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:presentation="urn:oasis:names:tc:opendocument:xmlns:presentation:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" xmlns:svg="urn:oasis:names:tc:opendocument:xmlns:svg-compatible:1.0" xmlns:xlink="http://www.w3.org/1999/xlink" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/""#;

fn styles() -> String {
    format!(
        r##"<office:document-styles {NS}><office:styles>
<style:default-style style:family="graphic"><style:graphic-properties draw:fill="none" draw:stroke="none"/></style:default-style>
<style:style style:name="Plan-title" style:family="presentation"><style:graphic-properties draw:textarea-vertical-align="middle"/><style:paragraph-properties fo:text-align="center"/><style:text-properties fo:font-size="44pt" fo:color="#112233"/></style:style>
<style:style style:name="Plan-outline1" style:family="presentation"><style:text-properties fo:font-size="32pt"/></style:style>
<style:style style:name="Plan-outline2" style:family="presentation" style:parent-style-name="Plan-outline1"><style:text-properties fo:font-size="28pt"/></style:style>
<draw:fill-image draw:name="Back" xlink:href="Pictures/back.png"/>
</office:styles><office:automatic-styles>
<style:page-layout style:name="PM1"><style:page-layout-properties fo:page-width="28cm" fo:page-height="15.75cm"/></style:page-layout>
<style:style style:name="Mdp1" style:family="drawing-page"><style:drawing-page-properties draw:fill="solid" draw:fill-color="#eeeeee"/></style:style>
<style:style style:name="Mgr1" style:family="graphic"><style:graphic-properties draw:fill="solid" draw:fill-color="#336699" draw:stroke="none"/></style:style>
</office:automatic-styles><office:master-styles>
<style:master-page style:name="Plan" style:page-layout-name="PM1" draw:style-name="Mdp1">
<draw:rect draw:style-name="Mgr1" svg:x="0cm" svg:y="0cm" svg:width="28cm" svg:height="1cm"/>
<draw:frame presentation:class="title" presentation:style-name="Plan-title" svg:x="1cm" svg:y="1cm" svg:width="26cm" svg:height="3cm"><draw:text-box/></draw:frame>
</style:master-page></office:master-styles></office:document-styles>"##
    )
}

fn content(pages: &str) -> String {
    format!(
        r##"<office:document-content {NS}><office:automatic-styles>
<style:style style:name="dp2" style:family="drawing-page"><style:drawing-page-properties draw:fill="bitmap" draw:fill-image-name="Back"/></style:style>
<style:style style:name="gr1" style:family="graphic"><style:graphic-properties draw:fill="solid" draw:fill-color="#ff0000" draw:stroke="solid" svg:stroke-color="#000000" svg:stroke-width="0.1cm"/></style:style>
<style:style style:name="P1" style:family="paragraph"><style:paragraph-properties fo:text-align="end"/></style:style>
<style:style style:name="T1" style:family="text"><style:text-properties fo:font-weight="bold" fo:font-style="italic" fo:font-size="150%"/></style:style>
</office:automatic-styles><office:body><office:presentation>{pages}</office:presentation></office:body></office:document-content>"##
    )
}

const PAGE1: &str = r#"<draw:page draw:name="page1" draw:master-page-name="Plan">
<draw:frame presentation:class="title" presentation:style-name="Plan-title" svg:x="1cm" svg:y="1cm" svg:width="26cm" svg:height="3cm"><draw:text-box><text:p>  Hello   <text:span text:style-name="T1">big</text:span><text:s text:c="2"/>world</text:p></draw:text-box></draw:frame>
<draw:frame presentation:class="outline" presentation:style-name="Plan-outline1" svg:x="1cm" svg:y="5cm" svg:width="26cm" svg:height="9cm"><draw:text-box><text:list><text:list-item><text:p>First</text:p><text:list><text:list-item><text:p>Deeper<text:line-break/>more</text:p></text:list-item></text:list></text:list-item></text:list></draw:text-box></draw:frame>
<draw:frame presentation:class="subtitle" presentation:placeholder="true" svg:x="1cm" svg:y="5cm" svg:width="2cm" svg:height="2cm"><draw:text-box/></draw:frame>
<draw:custom-shape draw:style-name="gr1" svg:x="2cm" svg:y="2cm" svg:width="4cm" svg:height="2cm"><text:p text:style-name="P1">Box</text:p><draw:enhanced-geometry draw:type="rectangle" draw:enhanced-path="M 0 0 L 21600 0 21600 21600 0 21600 Z N"/></draw:custom-shape>
<draw:ellipse draw:style-name="gr1" draw:transform="rotate (0) translate (10cm 10cm)" svg:width="2cm" svg:height="2cm"/>
<draw:frame svg:x="20cm" svg:y="10cm" svg:width="4cm" svg:height="3cm"><draw:image xlink:href="Pictures/vector.svg"/><draw:image xlink:href="Pictures/photo.png"/></draw:frame>
<anim:par xmlns:anim="urn:oasis:names:tc:opendocument:xmlns:animation:1.0"/><dr3d:scene xmlns:dr3d="urn:oasis:names:tc:opendocument:xmlns:dr3d:1.0"/>
<presentation:notes><draw:frame presentation:class="notes"><draw:text-box><text:p>Say hello</text:p></draw:text-box></draw:frame></presentation:notes>
</draw:page>"#;

const PAGE2: &str = r#"<draw:page draw:name="page2" draw:master-page-name="Plan" draw:style-name="dp2"><draw:frame svg:x="1cm" svg:y="1cm" svg:width="10cm" svg:height="4cm"><table:table><table:table-row><table:table-cell><text:p>a</text:p></table:table-cell><table:table-cell><text:p>b</text:p></table:table-cell></table:table-row></table:table></draw:frame></draw:page>"#;

/// A PNG of `w` × `h`, opaque or not.
fn png(w: u32, h: u32, alpha: u8) -> Vec<u8> {
    let img = image::RgbaImage::from_fn(w, h, |x, y| {
        image::Rgba([
            (x % 256) as u8,
            (y % 256) as u8,
            ((x * y) % 256) as u8,
            alpha,
        ])
    });
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    out
}

fn package(pages: &str, pictures: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let styles = styles();
    let content = content(pages);
    let meta = format!(
        "<office:document-meta {NS}><office:meta><dc:title>Quarter plan</dc:title></office:meta></office:document-meta>"
    );
    let mut entries: Vec<(&str, &[u8], bool)> = vec![
        ("mimetype", MIME[0].as_bytes(), false),
        ("styles.xml", styles.as_bytes(), true),
        ("content.xml", content.as_bytes(), true),
        ("meta.xml", meta.as_bytes(), true),
    ];
    for (n, d) in pictures {
        entries.push((n, d, false));
    }
    zip::tests::zip(&entries)
}

#[test]
fn a_presentation_becomes_slides() {
    let pics = [
        ("Pictures/photo.png", png(800, 600, 255)),
        ("Pictures/back.png", png(64, 36, 128)),
        ("Pictures/vector.svg", b"<svg/>".to_vec()),
    ];
    let p = read(&package(&format!("{PAGE1}{PAGE2}"), &pics)).unwrap();
    assert_eq!(p.title, "Quarter plan");
    assert_eq!(p.pages.len(), 2);
    let one = &p.pages[0];
    assert_eq!(one.name, "page1");
    assert_eq!(one.notes, ["Say hello"]);
    assert_eq!((one.slide.width, one.slide.height), (28000, 15750));
    assert_eq!(one.slide.background, Some(0xee_eeee));
    // The 3D scene is left out, the animation draws nothing; the empty placeholder and the
    // master's title placeholder are not drawn at all.
    assert_eq!(one.left_out, 1);
    assert_eq!(
        one.slide.lines(),
        ["Hello big  world", "• First", "  • Deeper", "more", "Box"]
    );
    let items = &one.slide.items;
    // The master's bar first, then the slide's items in their order.
    let Item::Shape { fill, points, .. } = &items[0] else {
        panic!("{:?}", items[0])
    };
    assert_eq!((*fill, points[2]), (Some(0x33_6699), (28000, 1000)));
    let Item::Text {
        paragraphs, valign, ..
    } = &items[1]
    else {
        panic!()
    };
    assert_eq!(*valign, VAlign::Middle);
    assert_eq!(paragraphs[0].align, Align::Centre);
    let runs = &paragraphs[0].runs;
    assert_eq!(
        (runs[0].text.as_str(), runs[0].size, runs[0].colour),
        ("Hello ", 440, 0x11_2233)
    );
    assert!(runs[1].bold && runs[1].italic && runs[1].size == 660);
    let Item::Text { paragraphs, .. } = &items[2] else {
        panic!()
    };
    assert_eq!(paragraphs[0].runs[0].size, 320);
    assert_eq!(paragraphs[1].runs[0].size, 280);
    assert_eq!(paragraphs[1].level, 2);
    let Item::Shape {
        fill, line, points, ..
    } = &items[3]
    else {
        panic!()
    };
    assert_eq!(*fill, Some(0xff_0000));
    assert_eq!(line.map(|l| l.width), Some(100));
    assert_eq!(points[1], (6000, 2000));
    let Item::Text { paragraphs, .. } = &items[4] else {
        panic!()
    };
    assert_eq!(paragraphs[0].align, Align::End);
    let Item::Shape { points, .. } = &items[5] else {
        panic!()
    };
    assert_eq!(points.len(), 64);
    assert_eq!(points[0], (12000, 11000));
    // The vector picture is skipped for its raster replacement.
    assert!(matches!(items[6], Item::Picture { .. }));
    assert_eq!(one.pictures.len(), 1);
    // A bitmap background, and a table as text.
    let two = &p.pages[1];
    assert!(matches!(two.slide.items[0], Item::Picture { rect, .. } if rect.w == 28000));
    assert_eq!(two.slide.lines(), ["a | b"]);

    let deck = p.slides(8 * 1024 * 1024).unwrap();
    let slides = &deck.slides;
    let Item::Picture {
        source: Source::Inline(picture),
        rect,
    } = &slides[0].items[6]
    else {
        panic!()
    };
    // Opaque: JPEG, scaled to the frame at 1920 px per slide width.
    assert_eq!(picture.format, Format::Jpeg);
    let (w, h, _) = picture::decode(picture.format, &picture.data).unwrap();
    assert_eq!(rect.w, 4000);
    assert!(w <= 275 && h <= 206, "{w}x{h}");
    let Item::Picture {
        source: Source::Inline(picture),
        ..
    } = &slides[1].items[0]
    else {
        panic!()
    };
    assert_eq!(picture.format, Format::Png);
    assert!(deck.pictures.is_empty());
    assert!(slides.iter().all(Slide::check));
}

#[test]
fn pictures_get_smaller_until_the_slides_fit() {
    // Noise does not compress: a full-page picture per slide.
    let noise: Vec<u8> = {
        let mut x = 0x1234_5678u32;
        let img = image::RgbImage::from_fn(1920, 1080, |_, _| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            image::Rgb([x as u8, (x >> 8) as u8, (x >> 16) as u8])
        });
        let mut out = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
            .unwrap();
        out
    };
    let page = r#"<draw:page draw:master-page-name="Plan"><draw:frame svg:x="0cm" svg:y="0cm" svg:width="28cm" svg:height="15.75cm"><draw:image xlink:href="Pictures/n.png"/></draw:frame></draw:page>"#;
    let p = read(&package(
        &page.repeat(4),
        &[("Pictures/n.png", noise.clone())],
    ))
    .unwrap();
    let all = p.slides(64 * 1024 * 1024).unwrap();
    let size = picture::tests_len;
    // The same picture on every slide is sent once, shared.
    assert_eq!(all.pictures.len(), 1);
    assert!(all.slides.iter().all(|s| s.items.iter().any(|i| matches!(
        i,
        Item::Picture {
            source: Source::Shared(0),
            ..
        }
    ))));
    assert!(size(&all) <= MAX_SLIDE + 4 * 100);
    let budget = 100 * 1024;
    assert!(size(&all) > budget);
    let small = p.slides(budget).unwrap();
    assert!(size(&small) <= budget, "{}", size(&small));
    assert!(size(&small) < size(&all));
    assert_eq!(p.slides(1000).unwrap_err().0, Error::TooLarge);
    // Four different pictures: each slide its own, all smaller until they fit.
    let pages: String = (0..4)
        .map(|i| page.replace("n.png", &format!("n{i}.png")))
        .collect();
    let pics: Vec<(String, Vec<u8>)> = (0..4)
        .map(|i| (format!("Pictures/n{i}.png"), noise.clone()))
        .collect();
    let pics: Vec<(&str, Vec<u8>)> = pics.iter().map(|(n, d)| (n.as_str(), d.clone())).collect();
    let p = read(&package(&pages, &pics)).unwrap();
    let all = p.slides(64 * 1024 * 1024).unwrap();
    assert!(all.pictures.is_empty());
    let budget = 512 * 1024;
    assert!(size(&all) > budget);
    let small = p.slides(budget).unwrap();
    assert!(size(&small) <= budget && size(&small) < size(&all));
}

#[test]
fn hostile_files_are_refused() {
    assert_eq!(read(b"").unwrap_err(), Error::Malformed);
    assert_eq!(read(b"<x/>").unwrap_err(), Error::Malformed);
    // A text document is no presentation.
    let z = zip::tests::zip(&[(
        "mimetype",
        b"application/vnd.oasis.opendocument.text",
        false,
    )]);
    assert_eq!(read(&z).unwrap_err(), Error::Malformed);
    // No slides.
    assert_eq!(read(&package("", &[])).unwrap_err(), Error::Empty);
    // Encrypted entries named in the manifest.
    let manifest = r#"<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0"><manifest:file-entry manifest:full-path="content.xml"><manifest:encryption-data/></manifest:file-entry></manifest:manifest>"#;
    let z = zip::tests::zip(&[
        ("mimetype", MIME[0].as_bytes(), false),
        ("META-INF/manifest.xml", manifest.as_bytes(), true),
        ("content.xml", b"\x01\x02", false),
    ]);
    assert_eq!(read(&z).unwrap_err(), Error::Encrypted);
    // A DTD (entities) is never read.
    let doc = format!(
        r#"<!DOCTYPE x [<!ENTITY a "b">]><office:document {NS}><office:body><office:presentation><draw:page/></office:presentation></office:body></office:document>"#
    );
    assert_eq!(read(doc.as_bytes()).unwrap_err(), Error::Malformed);
    // More slides than the bound: the rest is counted.
    let many = "<draw:page/>".repeat(usize::from(MAX_SLIDES) + 3);
    let p = read(&package(&many, &[])).unwrap();
    assert_eq!((p.pages.len(), p.more), (usize::from(MAX_SLIDES), 3));
    // Pictures outside the package are never read.
    let page = r#"<draw:page><draw:frame svg:width="1cm" svg:height="1cm"><draw:image xlink:href="../../etc/passwd"/></draw:frame><draw:frame svg:width="1cm" svg:height="1cm"><draw:image xlink:href="file:///etc/passwd"/></draw:frame></draw:page>"#;
    let p = read(&package(page, &[])).unwrap();
    assert!(p.pages[0].pictures.is_empty());
    assert_eq!(p.pages[0].left_out, 2);
    // Groups nested deeper than the bound stop there.
    let deep = format!(
        "<draw:page>{}<draw:rect svg:width=\"1cm\" svg:height=\"1cm\"/>{}</draw:page>",
        "<draw:g>".repeat(40),
        "</draw:g>".repeat(40)
    );
    let p = read(&package(&deep, &[])).unwrap();
    assert!(p.pages[0].slide.items.is_empty());
    // Too many items: the rest counted as left out.
    let lots = format!(
        "<draw:page>{}</draw:page>",
        r#"<draw:rect draw:style-name="gr1" svg:width="1cm" svg:height="1cm"/>"#
            .repeat(MAX_ITEMS + 5)
    );
    let p = read(&package(&lots, &[])).unwrap();
    assert_eq!(p.pages[0].slide.items.len(), MAX_ITEMS);
    assert_eq!(p.pages[0].left_out, 5);
    assert!(p.pages[0].slide.check());
}

#[test]
fn a_flat_presentation_reads_like_a_package() {
    let img = png(4, 4, 255);
    let b64 = {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in img.chunks(3) {
            let n = c.iter().fold(0u32, |a, b| a << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            for i in 0..=c.len() {
                s.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
            for _ in c.len()..3 {
                s.push('=');
            }
        }
        s
    };
    let doc = format!(
        r#"<office:document {NS}><office:meta><dc:title>Flat</dc:title></office:meta><office:body><office:presentation><draw:page><draw:frame svg:width="2cm" svg:height="2cm"><draw:image><office:binary-data>{b64}</office:binary-data></draw:image></draw:frame><draw:frame svg:width="2cm" svg:height="1cm"><draw:text-box><text:p>Hi</text:p></draw:text-box></draw:frame></draw:page></office:presentation></office:body></office:document>"#
    );
    let p = read(doc.as_bytes()).unwrap();
    assert_eq!(p.title, "Flat");
    assert_eq!(p.pages[0].pictures.len(), 1);
    assert_eq!(p.pages[0].slide.lines(), ["Hi"]);
    assert!(base64("ab$c").is_none());
    assert_eq!(base64("aGk=").unwrap(), b"hi");
    let s = p.slides(1 << 20).unwrap();
    assert!(
        matches!(&s.slides[0].items[0], Item::Picture { source: Source::Inline(p), .. } if p.plausible())
    );
}

/// Packages and flat documents changed byte by byte (a fixed pseudo-random sequence) read or
/// are refused, never panic, and what reads is within the content's bounds.
#[test]
fn damaged_presentations_never_panic() {
    let pics = [("Pictures/photo.png", png(16, 16, 255))];
    let whole = package(&format!("{PAGE1}{PAGE2}"), &pics);
    let flat = format!(
        r#"<office:document {NS}><office:body><office:presentation>{PAGE1}{PAGE2}</office:presentation></office:body></office:document>"#
    )
    .into_bytes();
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for base in [&whole, &flat] {
        for _ in 0..400 {
            let mut d = base.clone();
            for _ in 0..1 + next() % 8 {
                let at = (next() % d.len() as u64) as usize;
                d[at] = (next() & 0xFF) as u8;
            }
            if next() % 4 == 0 {
                d.truncate((next() % d.len() as u64) as usize);
            }
            if let Ok(p) = read(&d) {
                assert!(p.pages.iter().all(|pg| pg.slide.check()));
            }
        }
    }
}

/// A table row of more text than a paragraph's runs take stays within the bounds.
#[test]
fn long_table_rows_stay_within_the_bounds() {
    let cell = "x".repeat(4096);
    let row: String = (0..300)
        .map(|_| format!("<table:table-cell><text:p>{cell}</text:p></table:table-cell>"))
        .collect();
    let doc = format!(
        r#"<office:document {NS}><office:body><office:presentation><draw:page><draw:frame svg:width="10cm" svg:height="5cm"><table:table><table:table-row>{row}</table:table-row></table:table></draw:frame></draw:page></office:presentation></office:body></office:document>"#
    );
    let p = read(doc.as_bytes()).unwrap();
    assert!(p.pages[0].slide.check());
}
