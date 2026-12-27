//! IM conversations: starting one, sending text, matching requests to a conversation's dialog and
//! taking incoming INVITEs and in-conversation requests.
//!
//! Moved out of `lib.rs` unchanged; the evidence and the security rules are in its header.

use super::*;

impl<R: Random> Engine<R> {
    pub(super) fn start_conversation(
        &mut self,
        to: &str,
        first: Option<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(peer) = pres::checked_sip_uri(to) else {
            out.push(Output::Event(Event::Notice(
                "not a usable SIP address".into(),
            )));
            return;
        };
        if self.convs.len() >= MAX_CONVERSATIONS {
            out.push(Output::Event(Event::Notice(
                "too many open conversations".into(),
            )));
            return;
        }
        let id = self.next_conv;
        self.next_conv = self.next_conv.wrapping_add(1).max(1);
        let mut m = self.request("INVITE", &peer, &peer);
        if let Some(text) = &first {
            im::first_message_header(&mut m, text);
        }
        im::invite_body(&mut m, self.cfg.local_ip, false);
        self.convs.insert(
            id,
            Conversation {
                peer,
                dialog: None,
                queue: first.into_iter().collect(),
                group: None,
                timer: None,
                html: false,
                rtf: false,
                urgent: false,
            },
        );
        self.send_request(m, Purpose::Invite(id), now, out);
        if let Some(p) = self
            .pending
            .values_mut()
            .find(|p| p.purpose == Purpose::Invite(id))
        {
            // An INVITE may ring longer than a transaction (RFC 3261 §13.3.1.1, timer C ≥ 3 min).
            p.deadline = now + 180;
        }
    }

    pub(super) fn send_text(
        &mut self,
        id: ConversationId,
        text: String,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Some(c) = self.convs.get_mut(&id) else {
            return;
        };
        let Some(mut d) = c.dialog.take() else {
            c.queue.push(text);
            return;
        };
        let urgent = c.urgent;
        // A colour reaches the Windows client only in Rich Text Format; bold, italic and
        // underline in either form.
        let msg = if c.rtf && !self.message_style.is_plain() {
            im::message_rtf(
                &mut d,
                &im::html::to_rtf(&im::printable(&text), &self.message_style),
            )
        } else if c.html && !self.message_style.is_plain() {
            im::message_html(
                &mut d,
                &im::html::to_html(&im::printable(&text), &self.message_style),
            )
        } else {
            im::message(&mut d, &text)
        };
        c.dialog = Some(d);
        match msg {
            Ok(mut m) => {
                if urgent {
                    im::mark_urgent(&mut m);
                }
                self.complete(&mut m);
                self.send_request(m, Purpose::Message(id), now, out);
            }
            Err(e) => out.push(Output::Event(Event::Notice(format!(
                "message not sent ({e:?})"
            )))),
        }
    }

    pub(super) fn in_dialog(
        &mut self,
        id: ConversationId,
        f: impl FnOnce(&mut Dialog) -> Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Some(c) = self.convs.get_mut(&id) else {
            return;
        };
        let Some(mut d) = c.dialog.take() else { return };
        let mut m = f(&mut d);
        c.dialog = Some(d);
        self.complete(&mut m);
        self.send_request(m, Purpose::Ignore, now, out);
    }

    /// An INVITE of a peer (out of dialog): accept IM sessions, refuse everything else.
    pub(super) fn on_invite(&mut self, req: &Message, now: u64, out: &mut Vec<Output>) {
        if self.invite_is_blocked(req) {
            // The same answer as the server's block flag ([MS-SIPRE] §3.9.5.2, step 1).
            let r = response_to(req, 480, "Temporarily Unavailable");
            self.send_plain(r, now, out);
            return;
        }
        if header_token(req, "Content-Type").as_deref() == Some(conf::INVITATION_TYPE) {
            self.on_invitation(req, now, out);
            return;
        }
        if let Some((offer, file, request)) = file::incoming(req) {
            self.on_incoming_file(req, offer, file, request, now, out);
            return;
        }
        if let Some((offer, _)) = call::screen_sdp_part(req) {
            let _ = self.on_incoming_call(req, offer, call::Incoming::Screen, now, out);
            return;
        }
        if let Some(offer) = call::audio_sdp(req) {
            let _ = self.on_incoming_call(req, offer, call::Incoming::Audio, now, out);
            return;
        }
        if let Some((offer, _)) = call::rdp_sdp_part(req) {
            let _ = self.on_incoming_call(req, offer, call::Incoming::Rdp, now, out);
            return;
        }
        let is_sdp = header_token(req, "Content-Type").as_deref() == Some("application/sdp");
        if !is_sdp || im::check_sdp(&req.body).is_err() {
            // Audio/video and other sessions come with M3; 488 = not acceptable here.
            let r = response_to(req, 488, "Not Acceptable Here");
            self.send_plain(r, now, out);
            return;
        }
        if self.convs.len() >= MAX_CONVERSATIONS {
            let r = response_to(req, 486, "Busy Here");
            self.send_plain(r, now, out);
            return;
        }
        let tag = self.hex(5);
        let Ok(dialog) = Dialog::from_request(req, &tag) else {
            let r = response_to(req, 400, "Bad Request");
            self.send_plain(r, now, out);
            return;
        };
        let group = Self::dialed_out_group(req);
        let peer = match &group {
            Some(g) => g.focus.clone().unwrap_or_default(),
            None => dialog.remote_uri.clone(),
        };
        let mut ok = response_to(req, 200, "OK");
        for h in ok.headers.iter_mut().filter(|h| h.name == "To") {
            h.value = format!("{};tag={tag}", h.value);
        }
        for rr in req.header_values("Record-Route") {
            ok.push_header("Record-Route", rr);
        }
        ok.push_header("Contact", &format!("<{}>", self.gruu));
        // CI-03: ms-sender, so that the IM MCU tells us the sender of every message.
        ok.push_header("Supported", "ms-sender");
        // RFC 4028 §9: confirm the session timer of the offer.
        let timer = group::our_session_timer(req, false, now);
        if let Some(se) = req.single("Session-Expires").ok().flatten() {
            let refresher = if timer.is_some() { "uas" } else { "uac" };
            if let Some(n) = se.split(';').next().map(str::trim) {
                if n.parse::<u64>().is_ok() {
                    ok.push_header("Session-Expires", &format!("{n};refresher={refresher}"));
                    ok.push_header("Require", "timer");
                }
            }
        }
        ok.push_header("Content-Type", "application/sdp");
        ok.body = im::sdp(self.cfg.local_ip, group.is_some()).into_bytes();
        self.send_plain(ok, now, out);
        let id = self.next_conv;
        self.next_conv = self.next_conv.wrapping_add(1).max(1);
        self.convs.insert(
            id,
            Conversation {
                peer: peer.clone(),
                dialog: Some(dialog),
                queue: Vec::new(),
                group: group.map(Box::new),
                timer,
                html: im::accepts_html(&req.body),
                rtf: im::accepts_rtf(&req.body),
                urgent: false,
            },
        );
        out.push(Output::Event(Event::ConversationStarted {
            conversation: id,
            peer,
            incoming: true,
        }));
        // CI-13: the IM MCU dialled out to us; join the focus of the same conference too, for
        // the roster (participants, the A/V MCU for conference audio). Only if the announced
        // focus belongs to the calling MCU's conference.
        let focus = self
            .convs
            .get(&id)
            .and_then(|c| c.group.as_ref())
            .and_then(|g| g.focus.clone());
        let mcu = self
            .convs
            .get(&id)
            .and_then(|c| c.dialog.as_ref())
            .map(|d| d.remote_uri.clone());
        if let (Some(focus), Some(mcu)) = (focus, mcu) {
            if conf::same_conference(&focus, &mcu) {
                self.join_focus(id, now, out);
            }
        }
    }

    pub(super) fn on_conversation_request(
        &mut self,
        id: ConversationId,
        req: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        if req.method().is_some_and(|m| m.eq_ignore_ascii_case("ACK")) {
            return;
        }
        if req
            .method()
            .is_some_and(|m| m.eq_ignore_ascii_case("UPDATE"))
        {
            // Session refresh by the peer (RFC 4028).
            let mut r = response_to(req, 200, "OK");
            r.push_header("Supported", "timer");
            self.send_plain(r, now, out);
            return;
        }
        let is_group = self.convs.get(&id).is_some_and(|c| c.group.is_some());
        let (incoming, answer) = im::handle_request(req);
        self.send_plain(answer, now, out);
        match incoming {
            im::Incoming::Text(text) => {
                let sender = if is_group {
                    req.single("Ms-Sender")
                        .ok()
                        .flatten()
                        .and_then(conf::ms_sender)
                        .map(|(_, uri)| uri)
                } else {
                    None
                };
                out.push(Output::Event(Event::Text {
                    conversation: id,
                    sender,
                    text,
                    spans: Vec::new(),
                    urgent: im::is_urgent(req),
                }))
            }
            im::Incoming::Formatted(spans) => {
                let sender = if is_group {
                    req.single("Ms-Sender")
                        .ok()
                        .flatten()
                        .and_then(conf::ms_sender)
                        .map(|(_, uri)| uri)
                } else {
                    None
                };
                out.push(Output::Event(Event::Text {
                    conversation: id,
                    sender,
                    text: im::printable(&im::html::plain(&spans)),
                    spans,
                    urgent: im::is_urgent(req),
                }))
            }
            im::Incoming::Typing(typing) => out.push(Output::Event(Event::Typing {
                conversation: id,
                typing,
            })),
            im::Incoming::Bye => {
                if is_group {
                    // The IM MCU ended the session (ejection or end, CI-09): leave the conference.
                    if let Some(c) = self.convs.get_mut(&id) {
                        c.dialog = None;
                    }
                    self.leave_group(id, now, out, true);
                } else {
                    self.convs.remove(&id);
                    out.push(Output::Event(Event::ConversationEnded { conversation: id }));
                }
            }
            im::Incoming::Refused(_) => {}
        }
    }
}
