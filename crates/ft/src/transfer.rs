//! The two sides of one transfer as state machines (no I/O): which control messages go out for
//! which received message and user decision, in the order observed between two Windows clients
//! (see the crate documentation). The adapter moves the bytes and the SIP messages.
//!
//! Request and notify IDs are counted by each side on its own (observed: a Windows receiver
//! answered our offer's ID 1 and asked for the file under its own ID 14, progress under notify
//! 16; a Windows sender offered under ID 7): a response names the ID of the request it answers,
//! the start and end frames the ID of the download request.

use crate::{frame, Code, FileInfo, Message};

/// The ID of our offer in the INVITE (observed from a Windows sender in a new conversation: 1).
pub const PUBLISH_REQUEST: u32 = 1;
/// The ID of our download request (our own count; observed from Windows: 2, or higher later in
/// a conversation).
pub const DOWNLOAD_REQUEST: u32 = 2;
/// The notify ID of our progress report (our own count; any value is taken).
pub const PROGRESS_NOTIFY: u32 = 4;
/// The reason of a declined offer or a stopped transfer (secondary: SIPE's description).
pub const CANCELLED: &str = "requestCancelled";

/// How a transfer stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Still going.
    Running,
    /// The whole file arrived (receiver) or was confirmed (sender).
    Done,
    /// The peer declined or stopped it, or we did.
    Cancelled,
    /// The peer broke the protocol (the reason).
    Failed(String),
}

/// The sending side.
#[derive(Debug, Clone)]
pub struct Sender {
    file: FileInfo,
    /// The download request we answered `pending`: the file goes out under its ID.
    transfer: Option<u32>,
    /// All offered octets and the end frame went out (only then is the peer's report of the
    /// whole file a completion).
    all_sent: bool,
    outcome: Outcome,
}

impl Sender {
    /// The sender of an offered file.
    pub fn new(file: FileInfo) -> Self {
        Self {
            file,
            transfer: None,
            all_sent: false,
            outcome: Outcome::Running,
        }
    }

    /// The caller sent exactly the offered octets and the end frame.
    pub fn all_sent(&mut self) {
        self.all_sent = true;
    }

    /// The file offered.
    pub fn file(&self) -> &FileInfo {
        &self.file
    }

    /// How the transfer stands.
    pub fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    /// The download request to send the file for (start and end frames carry it).
    pub fn transfer(&self) -> Option<u32> {
        self.transfer
    }

    /// A control message of the receiver; the messages to answer with.
    pub fn on_message(&mut self, m: &Message) -> Vec<Message> {
        if self.outcome != Outcome::Running {
            return Vec::new();
        }
        match m {
            Message::Response {
                request: PUBLISH_REQUEST,
                code: Code::Failure,
                ..
            } => {
                self.outcome = Outcome::Cancelled;
                Vec::new()
            }
            Message::Response { .. } => Vec::new(),
            Message::Download { request, id, .. } => {
                if *id != self.file.id || self.transfer.is_some() {
                    return vec![Message::Response {
                        request: *request,
                        code: Code::Failure,
                        reason: Some(CANCELLED.into()),
                    }];
                }
                self.transfer = Some(*request);
                vec![Message::Response {
                    request: *request,
                    code: Code::Pending,
                    reason: None,
                }]
            }
            Message::Progress { transfer, to, .. } => {
                let last = self.file.size.saturating_sub(1);
                if Some(*transfer) == self.transfer && *to >= last {
                    if !self.all_sent {
                        // The receiver cannot have the whole file yet (design: fail closed).
                        self.outcome = Outcome::Failed(
                            "the receiver reported the file before it was sent".into(),
                        );
                        return Vec::new();
                    }
                    self.outcome = Outcome::Done;
                    vec![Message::Response {
                        request: *transfer,
                        code: Code::Success,
                        reason: None,
                    }]
                } else {
                    Vec::new()
                }
            }
            Message::Cancel { request, .. } => {
                self.outcome = Outcome::Cancelled;
                vec![Message::Response {
                    request: *request,
                    code: Code::Success,
                    reason: None,
                }]
            }
            Message::Publish { .. } => Vec::new(),
        }
    }

    /// We stop: the cancel request for a running transfer (none before the download).
    pub fn cancel(&mut self, request: u32) -> Vec<Message> {
        self.outcome = Outcome::Cancelled;
        match self.transfer {
            Some(transfer) => vec![Message::Cancel {
                request,
                transfer,
                id: self.file.id.clone(),
            }],
            None => Vec::new(),
        }
    }
}

/// The receiving side.
#[derive(Debug, Clone)]
pub struct Receiver {
    file: FileInfo,
    /// The ID of the sender's offer (the response to it names it).
    publish: u32,
    accepted: bool,
    started: bool,
    received: u64,
    outcome: Outcome,
}

impl Receiver {
    /// The offered file and the ID of the sender's `publishFile` request.
    pub fn new(file: FileInfo, publish: u32) -> Self {
        Self {
            file,
            publish,
            accepted: false,
            started: false,
            received: 0,
            outcome: Outcome::Running,
        }
    }

    /// The file offered.
    pub fn file(&self) -> &FileInfo {
        &self.file
    }

    /// How the transfer stands.
    pub fn outcome(&self) -> &Outcome {
        &self.outcome
    }

    /// Octets received so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// The user takes the file: accept the offer, then ask for the file (observed order).
    pub fn accept(&mut self) -> Vec<Message> {
        if self.accepted || self.outcome != Outcome::Running {
            return Vec::new();
        }
        self.accepted = true;
        vec![
            Message::Response {
                request: self.publish,
                code: Code::Success,
                reason: None,
            },
            Message::Download {
                request: DOWNLOAD_REQUEST,
                id: self.file.id.clone(),
                name: self.file.name.clone(),
            },
        ]
    }

    /// The user declines or stops. Before the download nothing is sent: the Windows receiver
    /// only ends the call (BYE, observed); a running download is stopped with `cancelTransfer`
    /// (secondary: SIPE's description).
    pub fn decline(&mut self) -> Vec<Message> {
        if self.outcome != Outcome::Running {
            return Vec::new();
        }
        self.outcome = Outcome::Cancelled;
        if self.accepted {
            vec![Message::Cancel {
                request: DOWNLOAD_REQUEST + 1,
                transfer: DOWNLOAD_REQUEST,
                id: self.file.id.clone(),
            }]
        } else {
            Vec::new()
        }
    }

    /// A control message of the sender; the messages to answer with.
    pub fn on_message(&mut self, m: &Message) -> Vec<Message> {
        if self.outcome != Outcome::Running {
            return Vec::new();
        }
        match m {
            Message::Response {
                request: DOWNLOAD_REQUEST,
                code: Code::Failure,
                reason,
            } => {
                self.outcome = Outcome::Failed(reason.clone().unwrap_or_else(|| "refused".into()));
                Vec::new()
            }
            Message::Cancel { request, .. } => {
                self.outcome = Outcome::Cancelled;
                vec![Message::Response {
                    request: *request,
                    code: Code::Success,
                    reason: None,
                }]
            }
            _ => Vec::new(),
        }
    }

    /// A frame of the data stream: the file octets to write, and the messages to send (the
    /// progress report once the whole file arrived).
    pub fn on_frame(&mut self, e: frame::Event) -> (Vec<u8>, Vec<Message>) {
        if self.outcome != Outcome::Running {
            return (Vec::new(), Vec::new());
        }
        // Issue #484: before the user's yes only connectivity checks may come over the data
        // stream; file data then ends the transfer.
        if !self.accepted {
            self.outcome = Outcome::Failed("data before the acceptance".into());
            return (Vec::new(), Vec::new());
        }
        match e {
            frame::Event::Start(DOWNLOAD_REQUEST) => {
                self.started = true;
                (Vec::new(), Vec::new())
            }
            frame::Event::Data(d) if self.started => {
                let n = d.len() as u64;
                match self.received.checked_add(n) {
                    Some(total) if total <= self.file.size => {
                        self.received = total;
                        (d, Vec::new())
                    }
                    _ => {
                        self.outcome = Outcome::Failed("more data than the offered size".into());
                        (Vec::new(), Vec::new())
                    }
                }
            }
            frame::Event::End(DOWNLOAD_REQUEST) if self.started => {
                if self.received == self.file.size {
                    self.outcome = Outcome::Done;
                    (
                        Vec::new(),
                        vec![Message::Progress {
                            notify: PROGRESS_NOTIFY,
                            transfer: DOWNLOAD_REQUEST,
                            from: 0,
                            to: self.file.size.saturating_sub(1),
                        }],
                    )
                } else {
                    self.outcome = Outcome::Failed("the file is incomplete".into());
                    (Vec::new(), Vec::new())
                }
            }
            _ => {
                self.outcome = Outcome::Failed("unexpected frame".into());
                (Vec::new(), Vec::new())
            }
        }
    }
}
