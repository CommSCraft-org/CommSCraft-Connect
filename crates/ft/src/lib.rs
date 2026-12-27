//! 1:1 file transfer (function "send a file"): the control messages
//! (`application/ms-filetransfer+xml`) and the framing of the file in the data stream.
//!
//! Evidence (no Microsoft specification describes these messages – searched in MS-SDPEXT, MS-ICE2,
//! MS-SIPRE, MS-SIPAE, MS-OCSPROT, MS-SRTP, MS-TURN, MS-RTP, MS-OCER, MS-CONFBAS, MS-SIPAPP):
//! - The transport is documented: the data stream of application sharing, `m=data` with
//!   `TCP/RTP/SAVP 127`, `x-data/90000` ([MS-SDPEXT] 20250520 §4.5 and the codec table,
//!   [MS-RTP] §2.2.1), `data` as a device type ([MS-SDPEXT] §3.1.5.29.1).
//! - The control messages: **observed** in the owner's lab between two Windows clients (a sender
//!   offering a file in the INVITE, the receiver accepting by INFO), and **secondary** (public
//!   captures of Lync 2010 and Skype for Business Online, the SIPE project's description – facts
//!   only, no code). The namespace, element and attribute names and the order of the messages
//!   below are those observed.
//! - The framing of the file in the data stream (a 3-octet header: type, then the length big
//!   endian; start and end carry the request ID as text) is **secondary** (SIPE only) and checked
//!   by interop tests with the Windows client.
//!
//! The flow (observed): INVITE `multipart/mixed` with the SDP and a `publishFile` request (ID 1);
//! the receiver answers the INVITE at once and, when the user accepts, sends INFO `response
//! code="success"` for request 1, then a `downloadFile` request; the sender answers `pending`,
//! sends the file, the receiver reports `fileTransferProgress` with the received range, the
//! sender answers `success` and ends the session with BYE.
//!
//! Security by design: the XML goes through the bounded `commscraft-xml` reader (no DTD, no
//! entities beyond the predefined ones); every field is bounded (names, IDs, sizes); the framing
//! reader keeps at most one frame and fails closed on an unknown type.

#![warn(missing_docs)]

pub mod frame;
pub mod transfer;

use commscraft_xml as xml;

/// The namespace of the control messages (observed).
pub const NAMESPACE: &str = "http://schemas.microsoft.com/rtc/2009/05/filetransfer";
/// The content type of the control messages, in the INVITE and in INFO (observed).
pub const CONTENT_TYPE: &str = "application/ms-filetransfer+xml";
/// Longest file name taken (design: longer than any file system's 255 octets is refused).
pub const MAX_NAME: usize = 1024;
/// Longest file ID taken (observed: a GUID in braces; design bound).
pub const MAX_ID: usize = 128;
/// Largest control message read (design).
pub const MAX_MESSAGE: usize = 16 * 1024;

/// Why a control message was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not well-formed, or not a file transfer message.
    Xml(String),
    /// A required element or attribute is missing or out of range.
    Field(&'static str),
    /// The quoted-printable body is broken.
    Encoding,
}

/// A file as offered: its ID (a GUID in braces), name and size in octets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileInfo {
    /// The file's ID.
    pub id: String,
    /// The file name.
    pub name: String,
    /// The size in octets.
    pub size: u64,
}

/// The result of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// Done.
    Success,
    /// Accepted; the result follows.
    Pending,
    /// Refused or failed (see `reason`).
    Failure,
}

impl Code {
    fn as_str(self) -> &'static str {
        match self {
            Code::Success => "success",
            Code::Pending => "pending",
            Code::Failure => "failure",
        }
    }
}

/// One control message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// The sender offers a file (in the INVITE).
    Publish {
        /// The request's ID.
        request: u32,
        /// The file.
        file: FileInfo,
    },
    /// The receiver asks for the file (its ID and name; the size is known from the offer).
    Download {
        /// The request's ID.
        request: u32,
        /// The file's ID.
        id: String,
        /// The file name.
        name: String,
    },
    /// Either side stops a transfer (`transfer` = the ID of the download request).
    Cancel {
        /// The request's ID.
        request: u32,
        /// See above.
        transfer: u32,
        /// The file's ID.
        id: String,
    },
    /// The answer to a request; `reason` with a failure (`requestCancelled`, …).
    Response {
        /// The ID of the request answered.
        request: u32,
        /// The result.
        code: Code,
        /// See above.
        reason: Option<String>,
    },
    /// The receiver's report: octets `from` … `to` (inclusive) of transfer `transfer` arrived.
    Progress {
        /// The report's notify ID.
        notify: u32,
        /// See above.
        transfer: u32,
        /// See above.
        from: u64,
        /// See above.
        to: u64,
    },
}

/// Parses a control message (the body of an INFO, or the INVITE's part, already decoded).
pub fn parse(body: &str) -> Result<Message, Error> {
    if body.len() > MAX_MESSAGE {
        return Err(Error::Xml("too large".into()));
    }
    let limits = xml::Limits {
        max_input: MAX_MESSAGE,
        max_depth: 8,
        max_attributes: 8,
        max_name_len: 64,
        max_nodes: 64,
    };
    let root = xml::parse(body, &limits).map_err(|e| Error::Xml(format!("{e:?}")))?;
    if root.namespace.as_deref() != Some(NAMESPACE) {
        return Err(Error::Xml("not a file transfer message".into()));
    }
    let number = |e: &xml::Element, attr: &'static str| -> Result<u32, Error> {
        e.attr(attr)
            .and_then(|v| v.trim().parse().ok())
            .ok_or(Error::Field(attr))
    };
    match root.name.as_str() {
        "request" => {
            let request = number(&root, "requestId")?;
            let op = root.elements().next().ok_or(Error::Field("request"))?;
            match op.name.as_str() {
                "publishFile" => {
                    let info = op.child("fileInfo").ok_or(Error::Field("fileInfo"))?;
                    let size = text(info, "size")?
                        .parse::<u64>()
                        .map_err(|_| Error::Field("size"))?;
                    Ok(Message::Publish {
                        request,
                        file: FileInfo {
                            id: bounded(text(info, "id")?, MAX_ID, "id")?,
                            name: bounded(text(info, "name")?, MAX_NAME, "name")?,
                            size,
                        },
                    })
                }
                "downloadFile" => {
                    let info = op.child("fileInfo").ok_or(Error::Field("fileInfo"))?;
                    Ok(Message::Download {
                        request,
                        id: bounded(text(info, "id")?, MAX_ID, "id")?,
                        name: bounded(text(info, "name").unwrap_or_default(), MAX_NAME, "name")?,
                    })
                }
                "cancelTransfer" => {
                    let transfer = text(op, "transferId")?
                        .parse()
                        .map_err(|_| Error::Field("transferId"))?;
                    let id = op
                        .child("fileInfo")
                        .and_then(|i| text(i, "id").ok())
                        .unwrap_or_default();
                    Ok(Message::Cancel {
                        request,
                        transfer,
                        id: bounded(id, MAX_ID, "id")?,
                    })
                }
                _ => Err(Error::Field("request")),
            }
        }
        "response" => {
            let request = number(&root, "requestId")?;
            let code = match root.attr("code") {
                Some("success") => Code::Success,
                Some("pending") => Code::Pending,
                Some("failure") => Code::Failure,
                _ => return Err(Error::Field("code")),
            };
            let reason = root
                .attr("reason")
                .map(|r| r.chars().take(64).collect::<String>());
            Ok(Message::Response {
                request,
                code,
                reason,
            })
        }
        "notify" => {
            let notify = number(&root, "notifyId")?;
            let p = root
                .child("fileTransferProgress")
                .ok_or(Error::Field("fileTransferProgress"))?;
            let transfer = text(p, "transferId")?
                .parse()
                .map_err(|_| Error::Field("transferId"))?;
            let range = p
                .child("bytesReceived")
                .ok_or(Error::Field("bytesReceived"))?;
            let from = text(range, "from")?
                .parse()
                .map_err(|_| Error::Field("from"))?;
            let to = text(range, "to")?.parse().map_err(|_| Error::Field("to"))?;
            Ok(Message::Progress {
                notify,
                transfer,
                from,
                to,
            })
        }
        _ => Err(Error::Xml("unknown message".into())),
    }
}

fn text(e: &xml::Element, name: &'static str) -> Result<String, Error> {
    e.child(name)
        .map(|c| c.text().trim().to_string())
        .ok_or(Error::Field(name))
}

fn bounded(s: String, max: usize, what: &'static str) -> Result<String, Error> {
    if s.len() > max || s.chars().any(char::is_control) {
        return Err(Error::Field(what));
    }
    Ok(s)
}

fn file_info(id: &str, name: &str, size: Option<u64>) -> String {
    let size = size
        .map(|s| format!("<size>{s}</size>\r\n"))
        .unwrap_or_default();
    format!(
        "<fileInfo embedded=\"false\">\r\n<id>{}</id>\r\n<name>{}</name>\r\n{size}</fileInfo>\r\n",
        xml::escape(id),
        xml::escape(name)
    )
}

/// The sender's offer (observed: request 1 in the INVITE, `embedded="false"`).
pub fn publish(request: u32, file: &FileInfo) -> String {
    format!(
        "<request xmlns=\"{NAMESPACE}\" requestId=\"{request}\">\r\n<publishFile>\r\n{}</publishFile>\r\n</request>",
        file_info(&file.id, &file.name, Some(file.size))
    )
}

/// The receiver's request for the file.
pub fn download(request: u32, id: &str, name: &str) -> String {
    format!(
        "<request xmlns=\"{NAMESPACE}\" requestId=\"{request}\">\r\n<downloadFile>\r\n{}</downloadFile>\r\n</request>",
        file_info(id, name, None)
    )
}

/// Stops transfer `transfer` (secondary: SIPE's description).
pub fn cancel(request: u32, transfer: u32, file: &FileInfo) -> String {
    format!(
        "<request xmlns=\"{NAMESPACE}\" requestId=\"{request}\">\r\n<cancelTransfer>\r\n<transferId>{transfer}</transferId>\r\n{}</cancelTransfer>\r\n</request>",
        file_info(&file.id, &file.name, None)
    )
}

/// The answer to request `request`.
pub fn response(request: u32, code: Code, reason: Option<&str>) -> String {
    let reason = reason
        .map(|r| format!(" reason=\"{}\"", xml::escape(r)))
        .unwrap_or_default();
    format!(
        "<response xmlns=\"{NAMESPACE}\" requestId=\"{request}\" code=\"{}\"{reason}/>",
        code.as_str()
    )
}

/// The receiver's report that octets `from` … `to` arrived.
pub fn progress(notify: u32, transfer: u32, from: u64, to: u64) -> String {
    format!(
        "<notify xmlns=\"{NAMESPACE}\" notifyId=\"{notify}\">\r\n<fileTransferProgress>\r\n<transferId>{transfer}</transferId>\r\n<bytesReceived>\r\n<from>{from}</from>\r\n<to>{to}</to>\r\n</bytesReceived>\r\n</fileTransferProgress>\r\n</notify>"
    )
}

/// A new file ID: a GUID in braces from 16 random octets (version 4 layout, upper case as
/// observed).
pub fn file_id(random: [u8; 16]) -> String {
    let mut r = random;
    r[6] = (r[6] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    let h: String = r.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{{{}-{}-{}-{}-{}}}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Decodes a quoted-printable body (RFC 2045 §6.7; the Windows client sends the INVITE's XML
/// part so – observed): `=XX` octets and soft line breaks (`=` at the end of a line).
pub fn decode_quoted_printable(body: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while let Some(&b) = body.get(i) {
        if b != b'=' {
            out.push(b);
            i += 1;
            continue;
        }
        let rest = body.get(i + 1..).unwrap_or_default();
        match rest {
            [b'\r', b'\n', ..] => i += 3,
            [b'\n', ..] => i += 2,
            [] => i += 1,
            [h, l, ..] => {
                let v = |c: u8| (c as char).to_digit(16);
                match (v(*h), v(*l)) {
                    (Some(h), Some(l)) => out.push((h * 16 + l) as u8),
                    _ => return Err(Error::Encoding),
                }
                i += 3;
            }
            [_] => return Err(Error::Encoding),
        }
    }
    Ok(out)
}

/// Encodes as quoted-printable (RFC 2045 §6.7): printable ASCII but `=` as is, everything else
/// as `=XX`, soft line breaks before 76 characters; CRLF line breaks are kept.
pub fn encode_quoted_printable(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + body.len() / 8);
    let mut line = 0usize;
    let bytes = body.as_bytes();
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            out.push_str("\r\n");
            line = 0;
            i += 2;
            continue;
        }
        let piece = if (b' '..=b'~').contains(&b) && b != b'=' {
            (b as char).to_string()
        } else {
            format!("={b:02X}")
        };
        if line + piece.len() > 75 {
            out.push_str("=\r\n");
            line = 0;
        }
        line += piece.len();
        out.push_str(&piece);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests;
