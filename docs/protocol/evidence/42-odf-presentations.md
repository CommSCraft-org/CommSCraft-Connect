# Evidence: OpenDocument presentations in end-to-end meetings

Status: 2026-12-26. A member of an end-to-end meeting at a CommSCraft Core presents an
OpenDocument presentation: the client reads the file (crate `commscraft-odp`), turns each page
into a slide of shapes, text boxes and pictures, and sends the slides through the meeting's MLS
group as content (crate `meeting-content`, SR-106, SR-107). Nothing of this goes to Skype for
Business Server; its PowerPoint sharing is unchanged.

Sources: OASIS Open Document Format for Office Applications (OpenDocument) Version 1.4,
Part 2 (Packages) and Part 3 (OpenDocument Schema), OASIS Standard; PKWARE .ZIP File Format
Specification (APPNOTE.TXT) version 6.2.0. The documents are not committed; they are cited.

| ID | Requirement | Evidence |
|---|---|---|
| OD-01 | An OpenDocument package is a Zip file; a "mimetype" file shall be the first file, not compressed, without an extra field; its content equals the manifest's media type of "/" | ODF 1.4 Part 2 §2.2.1, §3.3 |
| OD-02 | Encrypted file entries are described by `<manifest:encryption-data>` in the manifest (which is never encrypted); encrypted entries are flagged STORED | ODF 1.4 Part 2 §3.4.1, §4.4 |
| OD-03 | Zip structure: local file header, file data, central directory, end of central directory record; Zip64 is signalled by 0xFFFF / 0xFFFFFFFF in the classic fields; general purpose bit 0 marks an encrypted file, bit 6 strong encryption, bit 13 an encrypted central directory; methods 0 (stored) and 8 (deflated) | APPNOTE 6.2.0, "General Format of a .ZIP file" parts A, F, G–I and J (general purpose bit flag, compression method) |
| OD-04 | A document is either a package (content.xml, styles.xml, meta.xml) or a single flat XML document with `<office:document>` as its root; a presentation's body is `<office:presentation>` | ODF 1.4 Part 3 §2.2.1, §3.1.2, §3.6 |
| OD-05 | A slide is `<draw:page>` with its master page (`draw:master-page-name`), its drawing-page style and its presenter notes in `<presentation:notes>` | ODF 1.4 Part 3 §10.2.4, §16.9, §16.19 |
| OD-06 | Shapes: rectangle, line, polyline, polygon, path (`svg:d`), circle, ellipse, connector, custom shape with an enhanced path; frames hold a text box or an image, the image as an IRI or as `<office:binary-data>` (base64) | ODF 1.4 Part 3 §10.3, §10.4.2–§10.4.5, §10.6.1, §19.145, §19.530 |
| OD-07 | Placement: `svg:x`, `svg:y`, `svg:width`, `svg:height` as lengths; `draw:transform` as a list of rotate, scale, translate, skew and matrix; lengths with units (cm, mm, in, pt, pc, px) | ODF 1.4 Part 3 §18.3.19, §19.228 |
| OD-08 | A placeholder's role is `presentation:class` (title, outline, notes, …); an empty placeholder is not part of the slide's content (inference from §19.393 and §19.411 `presentation:placeholder`) | ODF 1.4 Part 3 §19.393 |
| OD-09 | Text: paragraphs, headings, lists, spans, line breaks, `text:s` and `text:tab`; white space collapsed as in §6.1.2 | ODF 1.4 Part 3 §5.1, §5.3, §6.1, §6.1.2 |
| OD-10 | Styles: a style's properties are inherited from its parent (`style:parent-style-name`) and the default style of its family; fill (`draw:fill`, colour, gradient, bitmap), stroke and text properties (font size, also as a percentage, weight, style, underline, colour) | ODF 1.4 Part 3 §3.15, §16.2, §20.118 ff. |
| OD-11 | **Inference:** what is not drawn | 3D scenes (`dr3d:`), OLE objects, charts, media, animations and transitions, fonts beyond the client's own, formulas and modifiers of enhanced paths, gradients other than as the mix of their two colours, and vector images inside frames; a slide counts what it left out and the presenter is told |
