//! The OC package that creates meeting content: an Open Packaging Convention container with the
//! manifest `OcpManifest.xml` ([MS-PSOM] 20250520 §3.2.4.1.4, pp. 59–60; manifest schema
//! §3.2.4.1.4.2, pp. 61–67; sample package §7, p. 107). OPC is a ZIP file with a
//! `[Content_Types].xml` part (ECMA-376 Part 2 §10.1; ZIP: PKWARE APPNOTE 6.3.x §4.3). The
//! entries are stored, not compressed – OPC allows both.

/// Namespaces of the manifest (§3.2.4.1.4.2).
pub const NS_OCP: &str = "http://schemas.microsoft.com/2008/12/ocp";
/// See [`NS_OCP`].
pub const NS_DETAIL: &str = "http://schemas.microsoft.com/2008/12/ocp-content-detail";
/// Longest title and texts we put into a manifest (design).
pub const MAX_TEXT: usize = 256;
/// Most choices of a poll (the PollContent's seven places, §3.1.4.1.14).
pub const MAX_CHOICES: usize = 7;

/// Content we create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NewContent {
    /// An empty whiteboard (whiteboard-type `empty`).
    Whiteboard {
        /// The title.
        title: String,
    },
    /// A poll with its question and choices.
    Poll {
        /// The title.
        title: String,
        /// The question.
        question: String,
        /// The choices.
        choices: Vec<String>,
    },
}

impl NewContent {
    /// The title as it is reserved and put into the manifest: the server uses it as a file name
    /// and refuses unsupported characters (FailedInvalidTitle, §3.1.4.1.4: "a chosen value" of
    /// length, characters not supported) – those of Windows file names are left out (inference,
    /// observed in the lab: a "?" was refused), at most 64 characters (design).
    pub fn title(&self) -> String {
        let raw = match self {
            NewContent::Whiteboard { title } | NewContent::Poll { title, .. } => title,
        };
        raw.chars()
            .filter(|c| !c.is_control() && !"\\/:*?\"<>|".contains(*c))
            .take(64)
            .collect::<String>()
            .trim()
            .trim_end_matches('.')
            .to_string()
    }
}

/// What a TitleReservationStatus means (§3.1.4.1.4).
pub fn reservation_status(status: i64) -> &'static str {
    match status {
        3 | 4 => "the title is already reserved",
        7 => "too many reservations",
        8 => "the cookie is in use",
        9 => "not allowed (presenters only)",
        10 | 11 => "the title is not allowed",
        _ => "the title was not reserved",
    }
}

fn escape(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_TEXT)
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&apos;".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// `OcpManifest.xml`: createContent with the common part (title, presented at once) and the
/// content detail of the type. `None` for an empty title or a poll without question or choices.
pub fn manifest(content: &NewContent) -> Option<String> {
    let title = content.title();
    if title.is_empty() {
        return None;
    }
    let (kind, detail) = match content {
        NewContent::Whiteboard { .. } => (
            "Content.Whiteboard",
            format!(
                "<whiteboardContent xmlns=\"{NS_DETAIL}\"><whiteboardType>empty</whiteboardType></whiteboardContent>"
            ),
        ),
        NewContent::Poll {
            question, choices, ..
        } => {
            let choices: Vec<&String> = choices
                .iter()
                .filter(|c| !c.trim().is_empty())
                .take(MAX_CHOICES)
                .collect();
            if question.trim().is_empty() || choices.is_empty() {
                return None;
            }
            let list: String = choices
                .iter()
                .map(|c| format!("<choice>{}</choice>", escape(c.trim())))
                .collect();
            (
                "Content.Poll",
                format!(
                    "<pollContent xmlns=\"{NS_DETAIL}\"><question>{}</question><choices>{list}</choices><rememberPastUsers>false</rememberPastUsers><customizationXml></customizationXml></pollContent>",
                    escape(question.trim())
                ),
            )
        }
    };
    Some(format!(
        "<ocp xmlns=\"{NS_OCP}\"><createContent><common><title>{}</title><presented>true</presented></common><contentDetail type=\"{kind}\">{detail}</contentDetail></createContent></ocp>",
        escape(&title)
    ))
}

const CONTENT_TYPES: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?><Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"xml\" ContentType=\"text/xml\"/></Types>";

/// CRC-32 (ISO-HDLC, reflected 0xEDB88320) as ZIP uses it (APPNOTE §4.4.7).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// The package: `[Content_Types].xml` and `OcpManifest.xml`, stored. Returns the package and
/// its unpacked size (the sum of the parts), for sRequestUpload (§3.3.4.1.4.1).
pub fn package(manifest: &str) -> Option<(Vec<u8>, u64)> {
    let parts: [(&str, &[u8]); 2] = [
        ("[Content_Types].xml", CONTENT_TYPES.as_bytes()),
        ("OcpManifest.xml", manifest.as_bytes()),
    ];
    let mut out = Vec::new();
    let mut central = Vec::new();
    let mut unpacked = 0u64;
    for (name, data) in parts {
        let size = u32::try_from(data.len()).ok()?;
        let name_len = u16::try_from(name.len()).ok()?;
        let offset = u32::try_from(out.len()).ok()?;
        let crc = crc32(data);
        unpacked += u64::from(size);
        // Local file header (APPNOTE §4.3.7): version 2.0, no flags, stored, no date.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0x0021u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // Central directory header (§4.3.12).
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x0021u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&name_len.to_le_bytes());
        central.extend_from_slice(&[0u8; 12]);
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = u32::try_from(out.len()).ok()?;
    let cd_size = u32::try_from(central.len()).ok()?;
    out.extend_from_slice(&central);
    // End of central directory (§4.3.16).
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Some((out, unpacked))
}
