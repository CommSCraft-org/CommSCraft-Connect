//! The PSOM client: authentication, versioning, the root channel and the meeting content
//! objects (PO-02, PO-06, PO-07, PO-08). Sans I/O: bytes in, bytes and events out.
//!
//! Sources: [MS-PSOM] 20250520 §3.2.3 (connection, pp. 52–56), §3.2.4.1 (client methods,
//! pp. 56–58), §3.1.4.1 (interfaces, pp. 28–51), §2.2.2 (proxy ids, pp. 22–23), examples §4
//! (pp. 92–100).
//!
//! Proxy ids: the peer that connects an object numbers its connects 1, 2, 3 …; the other side
//! knows the object under the negated number, and every proxy id read from the network is
//! negated before the lookup (§2.2.2, p. 22). The root object of a channel has id 0.

use crate::iface::{self, Kind, Version};
use crate::wire::{Op, Reader, Record};
use crate::{encode_generic_int, encode_string, Error};
use std::collections::{BTreeMap, HashMap};

/// Signature of the connection join and of the server's confirmation (§3.2.3.1.1.2, p. 54).
pub const SIGNATURE: [u8; 4] = [0x70, 0x77, 0x32, 0x00];
/// Keep-alive interval of `ping` on ConnMgr (§3.2.2, p. 52).
pub const PING_INTERVAL_MS: u64 = 30_000;
/// Longest sAuthId we send (design; the example token has 32 characters, p. 92).
pub const MAX_AUTH_ID: usize = 1024;
/// Most objects we keep (design): content, extensions and annotation containers of one meeting.
pub const MAX_OBJECTS: usize = 4096;
/// Most annotations we keep per container (design).
pub const MAX_ANNOTATIONS: usize = 2048;
/// Most bytes of property values we keep per annotation (design; a long ink stroke's DATA is a
/// few kilobytes).
pub const MAX_ANNOTATION_BYTES: usize = 32 * 1024;

// ConnMgr server methods (§3.3.3.1.3, p. 80).
const SRV_VERSION: u8 = 1;
const SRV_ADD_PROTOCOL: u8 = 2;
const SRV_DONE_PROTOCOLS: u8 = 3;
const SRV_LOOKUP: u8 = 5;
const SRV_PING: u8 = 6;

/// What the meeting content tells us.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Versioning finished, the root channel is open.
    Connected,
    /// cMeetingReady: the meeting state was sent (§3.2.4.1.1.1, p. 56).
    Ready,
    /// cSetUrlBase: the URL base the meeting names.
    UrlBase(String),
    /// cUsersAdded: users (ID, URI, name).
    UsersAdded(Vec<(i64, String, String)>),
    /// cUsersRemoved: their IDs.
    UsersRemoved(Vec<i64>),
    /// cContentAdded: new content and its type.
    ContentAdded {
        /// The content's ID.
        content: i64,
        /// Its type.
        kind: String,
    },
    /// cContentRemoved.
    ContentRemoved(i64),
    /// cSetActiveContent.
    ActiveContent(i64),
    /// cSetActivePresenter.
    ActivePresenter(i64),
    /// cSetTitle.
    Title {
        /// The content's ID.
        content: i64,
        /// The title.
        title: String,
    },
    /// cSetPresentInfo: whether and by whom it is presented.
    Presented {
        /// The content's ID.
        content: i64,
        /// Whether it is presented.
        presented: bool,
        /// The presenter's user ID.
        presenter: i64,
    },
    /// cSetOwnerId.
    Owner {
        /// The content's ID.
        content: i64,
        /// The owner's user ID.
        user: i64,
    },
    /// cSetNativeFileInfo: the file behind the content.
    FileInfo {
        /// The content's ID.
        content: i64,
        /// The file name.
        name: String,
        /// The size in bytes.
        size: i64,
    },
    /// cSetQuestion: a poll's question and choices.
    PollQuestion {
        /// The poll's content ID.
        content: i64,
        /// The question.
        question: String,
        /// The choices.
        choices: Vec<String>,
    },
    /// cSetResults: the votes per choice.
    PollResults {
        /// The poll's content ID.
        content: i64,
        /// The votes, in the order of the choices.
        results: Vec<i64>,
    },
    /// cSetOpenState.
    PollOpen {
        /// The poll's content ID.
        content: i64,
        /// Whether votes are taken.
        open: bool,
    },
    /// cSetResultsState.
    PollResultsVisible {
        /// The poll's content ID.
        content: i64,
        /// Whether the results are shown to everyone.
        visible: bool,
    },
    /// cSetLocalVote: our own vote.
    PollLocalVote {
        /// The poll's content ID.
        content: i64,
        /// The choice.
        choice: i64,
    },
    /// The number of annotations (ink, shapes, text) on a whiteboard or slide set.
    Annotations {
        /// The content's ID.
        content: i64,
        /// The number.
        count: usize,
    },
    /// Annotations added to a whiteboard or slide set, with their properties
    /// (cAddAnnotationBatch, §3.1.4.1.12.1, pp. 46–47).
    AnnotationsAdded {
        /// The content's ID.
        content: i64,
        /// The annotations.
        added: Vec<Annotation>,
    },
    /// Annotations whose properties or text changed, as they are now (cChangePropertiesBatch,
    /// cChangeTextBatch).
    AnnotationsUpdated {
        /// The content's ID.
        content: i64,
        /// The annotations.
        updated: Vec<Annotation>,
    },
    /// The server refused an annotation request (the cError… method's name).
    AnnotationRefused {
        /// The content's ID.
        content: i64,
        /// The method's name.
        what: String,
    },
    /// Content we asked for exists now (cContentCreated, §3.2.4.1.3.1).
    ContentCreated {
        /// The content's ID.
        content: i64,
        /// The cookie of our request.
        cookie: i64,
    },
    /// Creating content failed: the step and the server's reason.
    CreationFailed {
        /// The cookie of our request.
        cookie: i64,
        /// The step and the reason.
        why: String,
    },
    /// Annotations removed; `all` for cClearAnnotations.
    AnnotationsRemoved {
        /// The content's ID.
        content: i64,
        /// The annotations' IDs.
        ids: Vec<i64>,
        /// See above.
        all: bool,
    },
    /// cSetSlideCount.
    Slides {
        /// The content's ID.
        content: i64,
        /// The number of slides.
        count: i64,
    },
    /// cSetLocation: where the presentation is.
    SlideLocation {
        /// The content's ID.
        content: i64,
        /// The location as sent.
        location: String,
    },
    /// cSetNotesTitles: the shared notes' titles.
    NotesTitles {
        /// The content's ID.
        content: i64,
        /// The notebook.
        notebook: String,
        /// The section.
        section: String,
        /// The page.
        page: String,
    },
    /// The server closed the connection (Close, or Break with its reason).
    Closed(String),
}

/// One annotation of a whiteboard or slide set as the server sends it (§3.1.4.1.12, p. 45: the
/// Annotation Properties table names the properties; their values are strings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    /// The annotation's ID.
    pub id: i64,
    /// Its generation.
    pub gen: i64,
    /// 0 drawing, 1 text, 2 image, 3 telepointer (§3.1.4.1.12, sAddAnnotation, p. 84).
    pub kind: i64,
    /// The owner's user ID.
    pub owner: i64,
    /// The properties (name, value).
    pub properties: Vec<(String, String)>,
}

/// Most properties taken per annotation (design; the table names 16).
pub const MAX_PROPERTIES: usize = 32;

/// One text delta of a text annotation (sChangeText / cChangeTextBatch, §3.1.4.1.12.1): the
/// positions and the characters; an empty string deletes the range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextDelta {
    /// Where the range begins.
    pub begin: i64,
    /// Where it ends.
    pub end: i64,
    /// The new characters.
    pub characters: String,
}

impl Annotation {
    /// A property's value.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.properties
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Sets the given properties (new names are added), within [`MAX_PROPERTIES`] and
    /// [`MAX_ANNOTATION_BYTES`]; what does not fit is dropped.
    fn merge(&mut self, props: Vec<(String, String)>) {
        for (k, v) in props {
            if let Some(slot) = self.properties.iter_mut().find(|(n, _)| *n == k) {
                slot.1 = v;
            } else if self.properties.len() < MAX_PROPERTIES {
                self.properties.push((k, v));
            }
        }
        let mut total = 0usize;
        self.properties.retain(|(k, v)| {
            total = total.saturating_add(k.len()).saturating_add(v.len());
            total <= MAX_ANNOTATION_BYTES
        });
    }
}

/// Applies text deltas: each replaces the UTF-16 positions `begin..end` with its characters
/// (observed in the lab: typing "eu" after "N" came as 1..1 "eu", a backspace as 2..3 ""; the
/// positions as UTF-16 units are an inference – the Windows client's strings). Positions out of
/// range are clamped; the result is bounded.
pub fn apply_text(text: &str, deltas: &[TextDelta]) -> String {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    for d in deltas {
        let len = units.len();
        let b = usize::try_from(d.begin).unwrap_or(0).min(len);
        let e = usize::try_from(d.end).unwrap_or(0).clamp(b, len);
        units.splice(b..e, d.characters.encode_utf16());
        units.truncate(MAX_ANNOTATION_BYTES / 2);
    }
    String::from_utf16_lossy(&units)
}

/// Entry `i` of a count array as a length (0 when missing or negative).
fn count_at(counts: &[i64], i: usize) -> usize {
    counts
        .get(i)
        .copied()
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0)
}

/// Splits the long name and value arrays of a batch by the per-annotation counts (bounded).
fn split_pairs(counts: &[i64], names: &[String], values: &[String]) -> Vec<Vec<(String, String)>> {
    let mut at = 0usize;
    (0..counts.len())
        .map(|i| {
            let end = at
                .saturating_add(count_at(counts, i))
                .min(names.len())
                .min(values.len());
            let pairs = names
                .get(at..end)
                .unwrap_or_default()
                .iter()
                .cloned()
                .zip(values.get(at..end).unwrap_or_default().iter().cloned())
                .take(MAX_PROPERTIES)
                .collect();
            at = end;
            pairs
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    WaitAuth,
    Versioning,
    Open,
    Closed,
}

#[derive(Debug, Clone)]
struct Object {
    kind: Kind,
    /// The content this object belongs to (Content, its extension, an annotation container).
    content: Option<i64>,
}

#[derive(Debug, Clone, Default)]
struct ContentEntry {
    kind: String,
    proxy: Option<i64>,
    extension: Option<i64>,
}

/// The PSOM client of one meeting content connection (sans I/O).
pub struct Client {
    state: State,
    buf: Vec<u8>,
    out: Vec<u8>,
    rx_channel: u32,
    tx_channel: u32,
    server_protocols: BTreeMap<String, Vec<(i64, i64)>>,
    server_done: bool,
    negotiated: BTreeMap<Kind, Version>,
    objects: HashMap<i64, Object>,
    server_connects: i64,
    client_connects: i64,
    contents: BTreeMap<i64, ContentEntry>,
    annotations: HashMap<i64, BTreeMap<i64, Annotation>>,
    /// Content being created, by cookie: the OC package and its unpacked size.
    creations: BTreeMap<i64, Creation>,
    next_cookie: i64,
    last_ping: u64,
}

/// Content being created ([MS-PSOM] §3.2.4.1.4: sReserveTitle, sRequestUpload, the upload
/// stream, sUploadFinished, cContentCreated).
#[derive(Debug, Clone)]
struct Creation {
    package: Vec<u8>,
    unpacked: u64,
    /// The upload stream the server gave us, and the data groups not yet confirmed.
    stream: Option<i64>,
    pending_writes: usize,
}

/// Most content creations at once (design).
pub const MAX_CREATIONS: usize = 4;
/// Size of one data group written to the upload stream (design; the document sets none).
pub const DATA_GROUP: usize = 32 * 1024;

/// Our object id for an id in the server's operations (its negation, as everywhere in this
/// client); i64::MIN has none and is refused instead of overflowing (found by fuzzing).
fn ours(server_id: i64) -> Result<i64, Error> {
    server_id.checked_neg().ok_or(Error::Overflow)
}

fn call(proxy: i64, method: u8, params: Vec<u8>) -> Op {
    Op::Call {
        proxy,
        method,
        params,
    }
}

impl Client {
    /// A new client and the connection join to send first: signature, authentication version
    /// 0, the length and the bytes of sAuthId (§3.2.3.1.1.1–3.2.3.1.1.2, pp. 53–54). Only the
    /// `tls` mode is implemented; `fwdtls` would need the proxy header first (open).
    pub fn new(auth_id: &str, now_ms: u64) -> Result<(Self, Vec<u8>), Error> {
        if auth_id.is_empty() || auth_id.len() > MAX_AUTH_ID || !auth_id.is_ascii() {
            return Err(Error::BadFrame);
        }
        let mut first = SIGNATURE.to_vec();
        first.extend_from_slice(&0u32.to_be_bytes());
        let len = u32::try_from(auth_id.len()).map_err(|_| Error::BadFrame)?;
        first.extend_from_slice(&len.to_be_bytes());
        first.extend_from_slice(auth_id.as_bytes());
        let me = Self {
            state: State::WaitAuth,
            buf: Vec::new(),
            out: Vec::new(),
            rx_channel: 0,
            tx_channel: 0,
            server_protocols: BTreeMap::new(),
            server_done: false,
            negotiated: BTreeMap::new(),
            objects: HashMap::new(),
            server_connects: 0,
            client_connects: 0,
            contents: BTreeMap::new(),
            annotations: HashMap::new(),
            creations: BTreeMap::new(),
            next_cookie: 1,
            last_ping: now_ms,
        };
        Ok((me, first))
    }

    /// Bytes to send since the last call.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// Whether versioning finished and the root channel is open.
    pub fn is_open(&self) -> bool {
        self.state == State::Open
    }

    /// The negotiated version of an interface.
    pub fn negotiated(&self, kind: Kind) -> Option<i32> {
        self.negotiated.get(&kind).map(|v| v.version)
    }

    fn record(&mut self, r: &Record) -> Result<(), Error> {
        let bytes = r.encode()?;
        self.out.extend_from_slice(&bytes);
        Ok(())
    }

    fn send_on(&mut self, channel: u32, op: &Op) -> Result<(), Error> {
        if self.tx_channel != channel {
            self.record(&Record::SetChannel(channel))?;
            self.tx_channel = channel;
        }
        let body = op.encode()?;
        self.record(&Record::Rpc(body))
    }

    /// The keep-alive: `ping` on ConnMgr on channel zero every 30 s (§3.1.6, p. 51).
    pub fn tick(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.state != State::Open || now_ms.saturating_sub(self.last_ping) < PING_INTERVAL_MS {
            return Ok(());
        }
        self.last_ping = now_ms;
        let back = self.tx_channel;
        self.send_on(0, &call(0, SRV_PING, Vec::new()))?;
        if back != 0 {
            self.record(&Record::SetChannel(back))?;
            self.tx_channel = back;
        }
        Ok(())
    }

    /// Votes in a poll: sVote with the choice 0…6, or −1 for no vote (§3.1.4.1.14, p. 48).
    pub fn vote(&mut self, content: i64, choice: i64) -> Result<(), Error> {
        if !(-1..=6).contains(&choice) {
            return Err(Error::BadFrame);
        }
        let ext = self
            .contents
            .get(&content)
            .and_then(|c| c.extension)
            .filter(|p| self.objects.get(p).is_some_and(|o| o.kind == Kind::Poll))
            .ok_or(Error::BadFrame)?;
        let v = self.version_of(Kind::Poll).ok_or(Error::UnknownObject)?;
        let method = iface::server_index(Kind::Poll, &v, "sVote").ok_or(Error::UnknownMethod)?;
        let mut params = Vec::new();
        encode_generic_int(choice, &mut params);
        self.send_on(2, &call(ext, method, params))
    }

    /// The annotation container of a content (whiteboard or slides).
    fn container_of(&self, content: i64) -> Result<i64, Error> {
        self.objects
            .iter()
            .filter(|(_, o)| o.kind == Kind::AnnotationContainer && o.content == Some(content))
            .map(|(id, _)| *id)
            .min()
            .ok_or(Error::BadFrame)
    }

    fn annotation_call(&mut self, content: i64, name: &str, params: Vec<u8>) -> Result<(), Error> {
        let proxy = self.container_of(content)?;
        let v = self
            .version_of(Kind::AnnotationContainer)
            .ok_or(Error::UnknownObject)?;
        let method =
            iface::server_index(Kind::AnnotationContainer, &v, name).ok_or(Error::UnknownMethod)?;
        self.send_on(2, &call(proxy, method, params))
    }

    /// Asks to add an annotation (sAddAnnotation, §3.1.4.1.12.1, p. 84): type 0 drawing, 1 text,
    /// 2 image; the properties as name–value pairs (String[][]: each inner array holds the name
    /// and the value – inference, observed in the lab).
    pub fn add_annotation(
        &mut self,
        content: i64,
        kind: i64,
        properties: &[(String, String)],
    ) -> Result<(), Error> {
        if !(0..=2).contains(&kind) || properties.len() > MAX_PROPERTIES {
            return Err(Error::BadFrame);
        }
        let mut params = Vec::new();
        encode_generic_int(kind, &mut params);
        encode_generic_int(
            i64::try_from(properties.len()).map_err(|_| Error::BadFrame)?,
            &mut params,
        );
        for (k, v) in properties {
            encode_generic_int(2, &mut params);
            encode_string(k, &mut params)?;
            encode_string(v, &mut params)?;
        }
        self.annotation_call(content, "sAddAnnotation", params)
    }

    /// Asks to change a text annotation (sChangeText): `begin..end` is replaced by `characters`
    /// (observed: the server sends its deltas so).
    pub fn change_text(
        &mut self,
        content: i64,
        id: i64,
        gen: i64,
        version: i64,
        deltas: &[TextDelta],
    ) -> Result<(), Error> {
        let n = i64::try_from(deltas.len()).map_err(|_| Error::BadFrame)?;
        let mut params = Vec::new();
        encode_generic_int(id, &mut params);
        encode_generic_int(gen, &mut params);
        encode_generic_int(version, &mut params);
        encode_generic_int(n, &mut params);
        for d in deltas {
            encode_generic_int(d.begin, &mut params);
        }
        encode_generic_int(n, &mut params);
        for d in deltas {
            encode_generic_int(d.end, &mut params);
        }
        encode_generic_int(n, &mut params);
        for d in deltas {
            encode_string(&d.characters, &mut params)?;
        }
        self.annotation_call(content, "sChangeText", params)
    }

    /// Asks to remove annotations (sRemoveAnnotations; the cookie comes back in the answer).
    pub fn remove_annotations(&mut self, content: i64, ids: &[i64]) -> Result<(), Error> {
        let mut params = Vec::new();
        encode_generic_int(
            i64::try_from(ids.len()).map_err(|_| Error::BadFrame)?,
            &mut params,
        );
        for id in ids {
            encode_generic_int(*id, &mut params);
        }
        encode_generic_int(0, &mut params);
        self.annotation_call(content, "sRemoveAnnotations", params)
    }

    /// Asks to remove every annotation (sClearAnnotations).
    pub fn clear_annotations(&mut self, content: i64) -> Result<(), Error> {
        self.annotation_call(content, "sClearAnnotations", Vec::new())
    }

    /// The first object of a kind (the server connects one ContentManager and UploadManager).
    fn object_of(&self, kind: Kind) -> Option<i64> {
        self.objects
            .iter()
            .filter(|(_, o)| o.kind == kind)
            .map(|(id, _)| *id)
            .min()
    }

    fn server_call(
        &mut self,
        proxy: i64,
        kind: Kind,
        name: &str,
        nth: usize,
        params: Vec<u8>,
    ) -> Result<(), Error> {
        let v = self.version_of(kind).ok_or(Error::UnknownObject)?;
        let method = iface::server_index_nth(kind, &v, name, nth).ok_or(Error::UnknownMethod)?;
        self.send_on(2, &call(proxy, method, params))
    }

    /// Creates content ([MS-PSOM] §3.2.4.1.4, sample §7): reserves its title (sReserveTitle,
    /// the first overload) and keeps the OC package for the upload that follows the
    /// reservation. Returns the cookie that [`Event::ContentCreated`] or
    /// [`Event::CreationFailed`] names.
    pub fn create_content(&mut self, content: &crate::ocp::NewContent) -> Result<i64, Error> {
        if self.creations.len() >= MAX_CREATIONS {
            return Err(Error::BadFrame);
        }
        let manifest = crate::ocp::manifest(content).ok_or(Error::BadFrame)?;
        let (package, unpacked) = crate::ocp::package(&manifest).ok_or(Error::BadFrame)?;
        let manager = self
            .object_of(Kind::ContentManager)
            .ok_or(Error::UnknownObject)?;
        let cookie = self.next_cookie;
        self.next_cookie = (self.next_cookie % i64::from(i32::MAX)) + 1;
        let mut params = Vec::new();
        encode_string(&content.title(), &mut params)?;
        encode_generic_int(cookie, &mut params);
        self.server_call(manager, Kind::ContentManager, "sReserveTitle", 0, params)?;
        self.creations.insert(
            cookie,
            Creation {
                package,
                unpacked,
                stream: None,
                pending_writes: 0,
            },
        );
        Ok(cookie)
    }

    fn fail_creation(&mut self, cookie: i64, why: String, events: &mut Vec<Event>) {
        if self.creations.remove(&cookie).is_some() {
            events.push(Event::CreationFailed { cookie, why });
        }
    }

    /// Closes the connection: Close records on the root channel, then on channel zero
    /// (§2.2.1.1.1, p. 20).
    pub fn close(&mut self) -> Result<(), Error> {
        if self.state == State::Open {
            self.record(&Record::SetChannel(2))?;
            self.record(&Record::Close)?;
        }
        self.record(&Record::SetChannel(0))?;
        self.record(&Record::Close)?;
        self.state = State::Closed;
        Ok(())
    }

    /// Bytes from the server. An error means the connection must end (§3.1.5, p. 51).
    pub fn on_bytes(&mut self, data: &[u8], now_ms: u64) -> Result<Vec<Event>, Error> {
        if self.state == State::Closed {
            return Ok(Vec::new());
        }
        if self.buf.len().saturating_add(data.len()) > crate::wire::MAX_RECORD + 16 {
            return Err(Error::BadFrame);
        }
        self.buf.extend_from_slice(data);
        let mut events = Vec::new();
        if self.state == State::WaitAuth {
            let Some(head) = self.buf.get(..4) else {
                return Ok(events);
            };
            if head != SIGNATURE {
                return Err(Error::BadFrame);
            }
            self.buf.drain(..4);
            self.state = State::Versioning;
            self.last_ping = now_ms;
            self.start_versioning()?;
        }
        while let Some((record, used)) = Record::decode(&self.buf)? {
            self.buf.drain(..used);
            match record {
                Record::SetChannel(c) => self.rx_channel = c,
                Record::Close => {
                    self.state = State::Closed;
                    events.push(Event::Closed(String::new()));
                    break;
                }
                Record::Break(reason) => {
                    self.state = State::Closed;
                    events.push(Event::Closed(reason));
                    break;
                }
                Record::Rpc(body) => self.on_op(&Op::decode(&body)?, &mut events)?,
                // Only the client opens a channel (§2.2.1.1.5, p. 21).
                Record::RpcOpen { .. } => return Err(Error::BadFrame),
            }
        }
        Ok(events)
    }

    /// SetChannel 0, then version, an addProtocol per interface and doneProtocols
    /// (§3.2.3.1.2, pp. 54–55; example §4.1.3–4.1.4, pp. 93–95).
    fn start_versioning(&mut self) -> Result<(), Error> {
        self.record(&Record::SetChannel(0))?;
        self.tx_channel = 0;
        let mut p = Vec::new();
        encode_generic_int(iface::CONNMGR_CLIENT_HASH, &mut p);
        self.send_on(0, &call(0, SRV_VERSION, p))?;
        for i in iface::INTERFACES {
            let mut p = Vec::new();
            encode_string(i.name, &mut p)?;
            let versions: Vec<(i64, i64)> = i
                .versions
                .iter()
                .map(|v| (i64::from(v.version), v.sum()))
                .collect();
            let count = i64::try_from(versions.len()).map_err(|_| Error::Overflow)?;
            encode_generic_int(count, &mut p);
            for (v, _) in &versions {
                encode_generic_int(*v, &mut p);
            }
            encode_generic_int(count, &mut p);
            for (_, h) in &versions {
                encode_generic_int(*h, &mut p);
            }
            self.send_on(0, &call(0, SRV_ADD_PROTOCOL, p))?;
        }
        self.send_on(0, &call(0, SRV_DONE_PROTOCOLS, Vec::new()))
    }

    /// After both doneProtocols: per interface the highest version both sides announce with
    /// the same hash; the same version with another hash ends the connection (§3.2.3.1.2,
    /// p. 54). Then RPCOpen of channel 2 with `lookup`, and SetChannel 2 (§3.2.3.1.4, p. 55;
    /// example §4.2, p. 96 – the ignored lookup arguments are taken from it).
    fn finish_versioning(&mut self, events: &mut Vec<Event>) -> Result<(), Error> {
        for i in iface::INTERFACES {
            let theirs = self.server_protocols.get(i.name);
            let mut best: Option<Version> = None;
            for v in i.versions {
                let Some(theirs) = theirs else { break };
                for &(version, hash) in theirs {
                    if version == i64::from(v.version) {
                        if hash != v.sum() {
                            return Err(Error::HashMismatch);
                        }
                        if best.is_none_or(|b| b.version < v.version) {
                            best = Some(*v);
                        }
                    }
                }
            }
            if let Some(b) = best {
                self.negotiated.insert(i.kind, b);
            }
        }
        for required in [
            Kind::Meeting,
            Kind::ContentManager,
            Kind::ContentUserManager,
        ] {
            if !self.negotiated.contains_key(&required) {
                return Err(Error::HashMismatch);
            }
        }
        let mut p = Vec::new();
        encode_string("TODO-ryanfa-remove", &mut p)?;
        encode_string("NotUsed", &mut p)?;
        encode_generic_int(-7_932_100_958_924_279_543, &mut p);
        let body = call(0, SRV_LOOKUP, p).encode()?;
        self.record(&Record::RpcOpen { channel: 2, body })?;
        self.record(&Record::SetChannel(2))?;
        self.tx_channel = 2;
        self.objects.insert(
            0,
            Object {
                kind: Kind::Meeting,
                content: None,
            },
        );
        self.state = State::Open;
        events.push(Event::Connected);
        Ok(())
    }

    fn on_op(&mut self, op: &Op, events: &mut Vec<Event>) -> Result<(), Error> {
        if self.rx_channel == 0 {
            return match op {
                Op::Call {
                    proxy: 0,
                    method,
                    params,
                } => self.on_connmgr(*method, params, events),
                _ => Err(Error::BadFrame),
            };
        }
        if self.rx_channel != 2 || self.state != State::Open {
            return Err(Error::BadFrame);
        }
        match op {
            Op::Connect { parent, part, hash } => self.on_connect(ours(*parent)?, part, *hash),
            Op::Close { proxy } => {
                let id = ours(*proxy)?;
                if let Some(o) = self.objects.remove(&id) {
                    if o.kind == Kind::Content {
                        if let Some(c) = o.content.and_then(|c| self.contents.get_mut(&c)) {
                            c.proxy = None;
                        }
                    }
                    self.annotations.remove(&id);
                }
                Ok(())
            }
            Op::Call {
                proxy,
                method,
                params,
            } => self.on_call(ours(*proxy)?, *method, params, events),
        }
    }

    fn on_connmgr(
        &mut self,
        method: u8,
        params: &[u8],
        events: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let mut r = Reader::new(params);
        match (self.state, method) {
            // version(stubHash): the server's ConnMgr hash (§3.2.3.1.3.1.1, p. 55).
            (State::Versioning, 1) => {
                if r.int()? != iface::CONNMGR_SERVER_HASH {
                    return Err(Error::HashMismatch);
                }
                Ok(())
            }
            (State::Versioning, 2) => {
                let name = r.string()?;
                let versions = r.ints()?;
                let hashes = r.ints()?;
                if versions.len() != hashes.len() || self.server_protocols.len() >= 256 {
                    return Err(Error::BadFrame);
                }
                self.server_protocols
                    .insert(name, versions.into_iter().zip(hashes).collect());
                Ok(())
            }
            (State::Versioning, 3) if !self.server_done => {
                self.server_done = true;
                self.finish_versioning(events)
            }
            // ping (§3.2.3.1.3.1.4, p. 55): a no-op, in any state after authentication.
            (_, 4) => Ok(()),
            _ => Err(Error::BadFrame),
        }
    }

    fn version_of(&self, kind: Kind) -> Option<Version> {
        self.negotiated.get(&kind).copied()
    }

    fn add_object(&mut self, id: i64, kind: Kind, content: Option<i64>) -> Result<(), Error> {
        if self.objects.len() >= MAX_OBJECTS || self.objects.contains_key(&id) {
            return Err(Error::BadFrame);
        }
        self.objects.insert(id, Object { kind, content });
        Ok(())
    }

    /// A child the server connects (§2.2.2.1.1, p. 23): the parts of Meeting (§3.1.4.1.6.2),
    /// ContentManager (§3.1.4.1.4.2), UploadManager (§3.1.4.1.8.2) and the annotation container
    /// of a whiteboard or slide set (§3.1.4.1.13.2, §3.1.4.1.11.2). The hash must be the server
    /// interface hash of the negotiated version.
    ///
    /// Part names are compared without regard to case: the Children lists write
    /// "ContentUserManager", the example connects "contentUserManager" (§4.3, p. 97).
    fn on_connect(&mut self, parent: i64, part: &str, hash: i64) -> Result<(), Error> {
        let parent_obj = self
            .objects
            .get(&parent)
            .cloned()
            .ok_or(Error::UnknownObject)?;
        let part = part.to_ascii_lowercase();
        let kind = match (parent_obj.kind, part.as_str()) {
            (Kind::Meeting, "contentmanager") => Kind::ContentManager,
            (Kind::Meeting, "contentusermanager") => Kind::ContentUserManager,
            (Kind::ContentManager, "uploadmanager") => Kind::UploadManager,
            (Kind::UploadManager, "uploadstreams") => Kind::UploadStream,
            (Kind::Whiteboard | Kind::Ppt, "annotationcontainer") => Kind::AnnotationContainer,
            _ => return Err(Error::UnknownObject),
        };
        let v = self.version_of(kind).ok_or(Error::UnknownObject)?;
        if v.server_hash != hash {
            return Err(Error::HashMismatch);
        }
        self.server_connects = self.server_connects.checked_add(1).ok_or(Error::Overflow)?;
        let id = -self.server_connects;
        self.add_object(id, kind, parent_obj.content)
    }

    /// A child we connect: our next number, the parent under our id, our client interface
    /// hash (§2.2.2.1.1, p. 23).
    fn connect(
        &mut self,
        parent: i64,
        part: &str,
        kind: Kind,
        content: i64,
    ) -> Result<Option<i64>, Error> {
        let Some(v) = self.version_of(kind) else {
            return Ok(None);
        };
        self.client_connects = self.client_connects.checked_add(1).ok_or(Error::Overflow)?;
        let id = self.client_connects;
        self.add_object(id, kind, Some(content))?;
        self.send_on(
            2,
            &Op::Connect {
                parent,
                part: part.to_string(),
                hash: v.client_hash,
            },
        )?;
        Ok(Some(id))
    }

    fn on_call(
        &mut self,
        id: i64,
        method: u8,
        params: &[u8],
        events: &mut Vec<Event>,
    ) -> Result<(), Error> {
        let obj = self.objects.get(&id).cloned().ok_or(Error::UnknownObject)?;
        let v = self.version_of(obj.kind).ok_or(Error::UnknownObject)?;
        let name = iface::client_method(obj.kind, &v, method).ok_or(Error::UnknownMethod)?;
        let mut r = Reader::new(params);
        let content = obj.content.unwrap_or(0);
        match (obj.kind, name) {
            // Meeting (§3.2.4.1.1.1, p. 56); cSetInfo is ignored.
            (Kind::Meeting, "cMeetingReady") => events.push(Event::Ready),
            (Kind::Meeting, "cSetUrlBase") => events.push(Event::UrlBase(r.string()?)),
            // ContentUserManager (§3.2.4.1.2.1, p. 57).
            (Kind::ContentUserManager, "cUsersAdded") => {
                let ids = r.ints()?;
                let uris = r.strings()?;
                let names = r.strings()?;
                if ids.len() != uris.len() || ids.len() != names.len() {
                    return Err(Error::BadFrame);
                }
                let users = ids
                    .into_iter()
                    .zip(uris)
                    .zip(names)
                    .map(|((i, u), n)| (i, u, n))
                    .collect();
                events.push(Event::UsersAdded(users));
            }
            (Kind::ContentUserManager, "cUsersRemoved") => {
                events.push(Event::UsersRemoved(r.ints()?))
            }
            // ContentManager (§3.2.4.1.3.1, pp. 57–58). Content is connected by us as
            // "content.<id>" (§3.1.4.1.4.2, p. 33).
            (Kind::ContentManager, "cContentAdded") => {
                let cid = r.int()?;
                let kind = r.string()?;
                if self.contents.len() >= MAX_OBJECTS {
                    return Err(Error::BadFrame);
                }
                let proxy = self.connect(id, &format!("content.{cid}"), Kind::Content, cid)?;
                self.contents.insert(
                    cid,
                    ContentEntry {
                        kind: kind.clone(),
                        proxy,
                        extension: None,
                    },
                );
                events.push(Event::ContentAdded { content: cid, kind });
            }
            (Kind::ContentManager, "cContentRemoved") => {
                let cid = r.int()?;
                if let Some(c) = self.contents.remove(&cid) {
                    for p in c.proxy.into_iter().chain(c.extension) {
                        self.objects.remove(&p);
                        self.annotations.remove(&p);
                    }
                }
                events.push(Event::ContentRemoved(cid));
            }
            // Creating content (§3.2.4.1.3.1, §3.2.4.1.4): the reservation, then the upload.
            (Kind::ContentManager, "cReserveTitleCompleted") => {
                let status = r.int()?;
                let cookie = r.int()?;
                if !self.creations.contains_key(&cookie) {
                    return Ok(());
                }
                // TitleReservationStatus 1: ReservedForCreation (the table of §3.1.4.1.4).
                if status != 1 {
                    let why = format!("{} ({status})", crate::ocp::reservation_status(status));
                    self.fail_creation(cookie, why, events);
                    return Ok(());
                }
                let (packed, unpacked) = match self.creations.get(&cookie) {
                    Some(c) => (c.package.len(), c.unpacked),
                    None => return Ok(()),
                };
                let manager = self
                    .object_of(Kind::UploadManager)
                    .ok_or(Error::UnknownObject)?;
                let mut params = Vec::new();
                encode_generic_int(
                    i64::try_from(packed).map_err(|_| Error::Overflow)?,
                    &mut params,
                );
                encode_generic_int(
                    i64::try_from(unpacked).map_err(|_| Error::Overflow)?,
                    &mut params,
                );
                encode_generic_int(cookie, &mut params);
                // The client's overload is the second one (the first is server to server).
                self.server_call(manager, Kind::UploadManager, "sRequestUpload", 1, params)?;
            }
            (Kind::ContentManager, "cContentCreated") => {
                let content = r.int()?;
                let cookie = r.int()?;
                if self.creations.remove(&cookie).is_some() {
                    events.push(Event::ContentCreated { content, cookie });
                }
            }
            (Kind::UploadManager, "cAcceptUpload") => {
                let cookie = r.int()?;
                let stream = r.object()?.map(|p| -p);
                let Some(stream) = stream.filter(|s| {
                    self.objects
                        .get(s)
                        .is_some_and(|o| o.kind == Kind::UploadStream)
                }) else {
                    self.fail_creation(cookie, "no upload stream".into(), events);
                    return Ok(());
                };
                let Some(package) = self.creations.get(&cookie).map(|c| c.package.clone()) else {
                    return Ok(());
                };
                let mut groups = 0usize;
                for (n, chunk) in package.chunks(DATA_GROUP).enumerate() {
                    let mut params = Vec::new();
                    encode_generic_int(
                        i64::try_from(chunk.len()).map_err(|_| Error::Overflow)?,
                        &mut params,
                    );
                    params.extend_from_slice(chunk);
                    encode_generic_int(i64::try_from(n).map_err(|_| Error::Overflow)?, &mut params);
                    self.server_call(stream, Kind::UploadStream, "sWrite", 0, params)?;
                    groups += 1;
                }
                if let Some(c) = self.creations.get_mut(&cookie) {
                    c.stream = Some(stream);
                    c.pending_writes = groups;
                }
            }
            (Kind::UploadStream, "cWriteComplete") => {
                let _bytes = r.int()?;
                let done = self.creations.iter_mut().find_map(|(cookie, c)| {
                    if c.stream == Some(id) && c.pending_writes > 0 {
                        c.pending_writes -= 1;
                        (c.pending_writes == 0).then_some(*cookie)
                    } else {
                        None
                    }
                });
                if let Some(cookie) = done {
                    let manager = self
                        .object_of(Kind::UploadManager)
                        .ok_or(Error::UnknownObject)?;
                    let mut params = Vec::new();
                    encode_generic_int(cookie, &mut params);
                    params.push(0);
                    self.server_call(manager, Kind::UploadManager, "sUploadFinished", 0, params)?;
                }
            }
            (Kind::UploadManager, "cRejectUpload") => {
                let cookie = r.int()?;
                let reason = r.int()?;
                self.fail_creation(cookie, format!("upload refused ({reason})"), events);
            }
            (Kind::UploadManager, "cUploadFinished") => {
                let cookie = r.int()?;
                let reason = r.int()?;
                // UploadFinishReason 0: Ok (§3.2.4.1.4, p. 60).
                if reason != 0 {
                    self.fail_creation(cookie, format!("upload failed ({reason})"), events);
                }
            }
            (Kind::ContentManager, "cSetActiveContent") => {
                events.push(Event::ActiveContent(r.int()?))
            }
            (Kind::ContentManager, "cSetActivePresenter") => {
                events.push(Event::ActivePresenter(r.int()?))
            }
            // Content (§3.1.4.1.5.1, pp. 33–35): on cConnectCompleted we connect
            // "extendedContent" (§3.1.4.1.5.2, p. 36).
            (Kind::Content, "cConnectCompleted") => {
                let ext_kind = self
                    .contents
                    .get(&content)
                    .and_then(|c| iface::extended_kind(&c.kind));
                let already = self.contents.get(&content).and_then(|c| c.extension);
                if let (Some(k), None) = (ext_kind, already) {
                    let ext = self.connect(id, "extendedContent", k, content)?;
                    if let Some(c) = self.contents.get_mut(&content) {
                        c.extension = ext;
                    }
                }
            }
            (Kind::Content, "cSetNativeFileInfo") => {
                let name = r.string()?;
                let _key = r.bytes()?;
                let _iv = r.bytes()?;
                let _hash = r.bytes()?;
                let size = r.int()?;
                events.push(Event::FileInfo {
                    content,
                    name,
                    size,
                });
            }
            (Kind::Content, "cSetOwnerId") => events.push(Event::Owner {
                content,
                user: r.int()?,
            }),
            (Kind::Content, "cSetPresentInfo") => {
                let presented = r.boolean()?;
                let presenter = r.int()?;
                events.push(Event::Presented {
                    content,
                    presented,
                    presenter,
                });
            }
            (Kind::Content, "cSetTitle") => events.push(Event::Title {
                content,
                title: r.string()?,
            }),
            // PollContent (§3.1.4.1.14.1, p. 48).
            (Kind::Poll, "cSetLocalVote") => events.push(Event::PollLocalVote {
                content,
                choice: r.int()?,
            }),
            (Kind::Poll, "cSetOpenState") => events.push(Event::PollOpen {
                content,
                open: r.boolean()?,
            }),
            (Kind::Poll, "cSetQuestion") => {
                let question = r.string()?;
                let choices = r.strings()?;
                events.push(Event::PollQuestion {
                    content,
                    question,
                    choices,
                });
            }
            (Kind::Poll, "cSetResults") => events.push(Event::PollResults {
                content,
                results: r.ints()?,
            }),
            (Kind::Poll, "cSetResultsState") => events.push(Event::PollResultsVisible {
                content,
                visible: r.boolean()?,
            }),
            // PptContent (§3.1.4.1.11.1, pp. 41–44).
            (Kind::Ppt, "cSetLocation") => events.push(Event::SlideLocation {
                content,
                location: r.string()?,
            }),
            (Kind::Ppt, "cSetSlideCount") => events.push(Event::Slides {
                content,
                count: r.int()?,
            }),
            // SharedNotesContent (§3.1.4.1.15.1, p. 49).
            (Kind::SharedNotes, "cSetNotesTitles") => {
                let notebook = r.string()?;
                let section = r.string()?;
                let page = r.string()?;
                events.push(Event::NotesTitles {
                    content,
                    notebook,
                    section,
                    page,
                });
            }
            // AnnotationContainer (§3.1.4.1.12.1, pp. 46–47; the methods p. 87 ff.). The batches
            // carry parallel arrays; the counts say how many entries of the long arrays belong to
            // each annotation.
            (
                Kind::AnnotationContainer,
                "cAddAnnotationBatch"
                | "cChangePropertiesBatch"
                | "cChangeTextBatch"
                | "cClearAnnotations"
                | "cRemoveAnnotation"
                | "cRemoveAnnotations",
            ) => {
                let set = self.annotations.entry(id).or_default();
                match name {
                    "cAddAnnotationBatch" => {
                        // ids, gens, types, ownerIds, modifierIds, propertyCounts, properties,
                        // values.
                        let ids = r.ints()?;
                        let gens = r.ints()?;
                        let types = r.ints()?;
                        let owners = r.ints()?;
                        let _modifiers = r.ints()?;
                        let counts = r.ints()?;
                        let names = r.strings()?;
                        let values = r.strings()?;
                        let props = split_pairs(&counts, &names, &values);
                        let mut added = Vec::new();
                        for (i, (a, properties)) in ids.iter().zip(props).enumerate() {
                            if set.len() >= MAX_ANNOTATIONS && !set.contains_key(a) {
                                continue;
                            }
                            let mut an = Annotation {
                                id: *a,
                                gen: gens.get(i).copied().unwrap_or(0),
                                kind: types.get(i).copied().unwrap_or(0),
                                owner: owners.get(i).copied().unwrap_or(0),
                                properties: Vec::new(),
                            };
                            an.merge(properties);
                            set.insert(*a, an.clone());
                            added.push(an);
                        }
                        if !added.is_empty() {
                            events.push(Event::AnnotationsAdded { content, added });
                        }
                    }
                    "cChangePropertiesBatch" => {
                        // ids, gens, modifierIds, propertyCounts, properties, values.
                        let ids = r.ints()?;
                        let gens = r.ints()?;
                        let _modifiers = r.ints()?;
                        let counts = r.ints()?;
                        let names = r.strings()?;
                        let values = r.strings()?;
                        let mut updated = Vec::new();
                        for (i, (a, props)) in ids
                            .iter()
                            .zip(split_pairs(&counts, &names, &values))
                            .enumerate()
                        {
                            if let Some(an) = set.get_mut(a) {
                                an.gen = gens.get(i).copied().unwrap_or(an.gen);
                                an.merge(props);
                                updated.push(an.clone());
                            }
                        }
                        if !updated.is_empty() {
                            events.push(Event::AnnotationsUpdated { content, updated });
                        }
                    }
                    "cChangeTextBatch" => {
                        // ids, gens, modifierIds, textVersions, deltaCounts, begins, ends,
                        // characters.
                        let ids = r.ints()?;
                        let gens = r.ints()?;
                        let _modifiers = r.ints()?;
                        let versions = r.ints()?;
                        let counts = r.ints()?;
                        let begins = r.ints()?;
                        let ends = r.ints()?;
                        let chars = r.strings()?;
                        let mut at = 0usize;
                        let mut updated = Vec::new();
                        for (i, a) in ids.iter().enumerate() {
                            let end = at
                                .saturating_add(count_at(&counts, i))
                                .min(begins.len())
                                .min(ends.len())
                                .min(chars.len());
                            let deltas: Vec<TextDelta> = (at..end)
                                .filter_map(|k| {
                                    Some(TextDelta {
                                        begin: *begins.get(k)?,
                                        end: *ends.get(k)?,
                                        characters: chars.get(k)?.clone(),
                                    })
                                })
                                .collect();
                            at = end;
                            if let Some(an) = set.get_mut(a) {
                                an.gen = gens.get(i).copied().unwrap_or(an.gen);
                                let text = apply_text(an.get("TEXT").unwrap_or(""), &deltas);
                                let mut props = vec![("TEXT".to_string(), text)];
                                if let Some(v) = versions.get(i) {
                                    props.push(("TEXTVERSION".to_string(), v.to_string()));
                                }
                                an.merge(props);
                                updated.push(an.clone());
                            }
                        }
                        if !updated.is_empty() {
                            events.push(Event::AnnotationsUpdated { content, updated });
                        }
                    }
                    "cClearAnnotations" => {
                        set.clear();
                        events.push(Event::AnnotationsRemoved {
                            content,
                            ids: Vec::new(),
                            all: true,
                        });
                    }
                    "cRemoveAnnotation" => {
                        let a = r.int()?;
                        set.remove(&a);
                        events.push(Event::AnnotationsRemoved {
                            content,
                            ids: vec![a],
                            all: false,
                        });
                    }
                    _ => {
                        let ids = r.ints()?;
                        for a in &ids {
                            set.remove(a);
                        }
                        events.push(Event::AnnotationsRemoved {
                            content,
                            ids,
                            all: false,
                        });
                    }
                }
                let count = set.len();
                events.push(Event::Annotations { content, count });
            }
            // The server refused one of our annotation requests.
            (Kind::AnnotationContainer, n) if n.starts_with("cError") => {
                events.push(Event::AnnotationRefused {
                    content,
                    what: n.to_string(),
                });
            }
            // Every other declared method is valid and carries nothing we show.
            _ => {}
        }
        Ok(())
    }
}
