//! Group IM in the engine: create an ad-hoc conference, join it through the focus, follow the
//! roster, join the IM MCU, invite participants by dial-out, delivery notifications, leave.
//!
//! Evidence: files 18, 19, 21 (CB-10 … CB-37, PV-01 … PV-11, CI-01 … CI-12). Flow:
//! [MS-CONFBAS] 20250520 §1.3.2 (pp. 17–19); [MS-CONFIM] 20250520 §4.1.1 (join, pp. 28–40),
//! §4.1.2 (dial-out, pp. 41–51), §4.2 (MESSAGE, 202 and IMDN, pp. 52–58), §4.3.2 (leave,
//! pp. 67–70); session refresh: [MS-CONFBAS] §4.2.2 (pp. 124–125), RFC 4028 §10.
//!
//! Security by design: only checked SIP URIs reach requests and XML; a conference is joined only
//! on the user's command; the roster is bounded (`conf`); requests in the focus dialog are
//! answered (INFO, UPDATE, BYE) or refused; delivery notifications are matched to our own
//! message IDs and time out after 10 s (CI-05).

use super::*;

/// RFC 4028 session timer of a dialog that we refresh: interval and the next refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionTimer {
    pub interval: u64,
    pub next: u64,
}

/// Session-Expires of a message: we refresh if the refresher is our side (`uac` when we sent the
/// INVITE, `uas` when we received it; RFC 4028 §7.4, §9). Interval bounded to 90 s … 1 day.
pub(crate) fn our_session_timer(m: &Message, we_are_uac: bool, now: u64) -> Option<SessionTimer> {
    let v = m.single("Session-Expires").ok().flatten()?;
    let mut parts = v.split(';');
    let interval: u64 = parts.next()?.trim().parse().ok()?;
    let refresher = parts
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("refresher"))
        .map(|(_, v)| v.trim().to_ascii_lowercase());
    let ours = match refresher.as_deref() {
        Some("uac") => we_are_uac,
        Some("uas") => !we_are_uac,
        _ => false,
    };
    ours.then(|| {
        let interval = interval.clamp(90, 86_400);
        SessionTimer {
            interval,
            next: now + interval / 2,
        }
    })
}

/// State of a group conversation.
#[derive(Debug, Clone, Default)]
pub(crate) struct Group {
    /// Conference URI of the focus (known after addConference or from the invitation).
    pub focus: Option<String>,
    pub organizer: bool,
    /// The IM session was created by the IM MCU calling us (dial-out to us, CI-01); the focus is
    /// joined afterwards for the roster when Ms-Focus-Uri names the same conference (CI-13).
    pub dialed_out: bool,
    pub focus_dialog: Option<Dialog>,
    pub focus_timer: Option<SessionTimer>,
    pub roster_dialog: Option<Dialog>,
    pub roster_refresh_at: Option<u64>,
    pub roster: conf::Roster,
    /// The INVITE to the IM MCU was sent.
    pub chat_requested: bool,
    /// Participants to invite once the IM MCU session is up.
    pub invitees: Vec<String>,
    /// Message-Ids answered with 202 and waiting for their IMDN (CI-05), with the deadline.
    pub imdn: Vec<(u32, u64)>,
    /// Since when we wait in the lobby (CB-23).
    pub lobby_since: Option<u64>,
    /// The call to the A/V MCU (conference audio).
    pub av_call: Option<CallId>,
    /// The viewing call to the application sharing MCU (function 43).
    pub screen_call: Option<CallId>,
    /// Our sharing call to the application sharing MCU (function 43).
    pub share_call: Option<CallId>,
    /// How often the focus factory refused an MCU type (`mcuTypeNotAvailable`): an index into
    /// [`MCU_STEPS`], the MCU types asked for in the next request.
    pub fallback: usize,
}

/// The notice when the desktop would be shared in a meeting that takes a single window only
/// (CS-11, [MS-CONFAS] v20250520 §3.3.5.7.3, p. 26: clients MUST NOT share the desktop there).
pub(crate) const WINDOW_ONLY: &str = "this meeting takes a single window only – share a window";

/// The MCU types a new conference asks for, step by step after `mcuTypeNotAvailable` (PV-12):
/// all; without data conferencing (a CommSCraft Core has none, but application sharing); without
/// application sharing; the IM MCU only.
const MCU_STEPS: [&[conf::McuType]; 4] = [
    &[
        conf::McuType::Chat,
        conf::McuType::AudioVideo,
        conf::McuType::ApplicationSharing,
        conf::McuType::DataConf,
    ],
    &[
        conf::McuType::Chat,
        conf::McuType::AudioVideo,
        conf::McuType::ApplicationSharing,
    ],
    &[conf::McuType::Chat, conf::McuType::AudioVideo],
    &[conf::McuType::Chat],
];

impl Group {
    /// Created with the IM MCU only.
    fn chat_only(&self) -> bool {
        self.fallback + 1 >= MCU_STEPS.len()
    }
}

/// How long we wait in the lobby before leaving (CB-23 recommends an own timeout; design).
pub const LOBBY_TIMEOUT: u64 = 15 * 60;

/// Upper bound of participants invited at once (design).
pub const MAX_INVITEES: usize = 32;

/// What a conference media join carries besides audio: the announcement language (CA-24) and
/// our video stream (function 28).
#[derive(Default)]
pub(crate) struct ConfMedia<'a> {
    pub language: Option<&'a str>,
    pub video: Option<&'a sdp::video::VideoLocal>,
}

impl<R: Random> Engine<R> {
    fn new_conversation(&mut self, peer: String, group: Option<Group>) -> Option<ConversationId> {
        if self.convs.len() >= MAX_CONVERSATIONS {
            return None;
        }
        let id = self.next_conv;
        self.next_conv = self.next_conv.wrapping_add(1).max(1);
        self.convs.insert(
            id,
            Conversation {
                peer,
                dialog: None,
                queue: Vec::new(),
                group: group.map(Box::new),
                timer: None,
                html: false,
                rtf: false,
                urgent: false,
            },
        );
        Some(id)
    }

    pub(crate) fn next_c3p(&mut self) -> u32 {
        self.c3p_request = self.c3p_request.wrapping_add(1);
        self.c3p_request
    }

    fn group_mut(&mut self, id: ConversationId) -> Option<&mut Group> {
        self.convs.get_mut(&id).and_then(|c| c.group.as_deref_mut())
    }

    /// Forgets the conference's audio and viewing calls that have ended: a call ends on many
    /// paths (our hang-up, the MCU's BYE, a refused offer), and the conference must allow a
    /// new one afterwards.
    fn forget_ended_calls(&mut self, id: ConversationId) {
        let calls = &self.calls;
        if let Some(g) = self.convs.get_mut(&id).and_then(|c| c.group.as_deref_mut()) {
            g.av_call = g.av_call.filter(|c| calls.contains_key(c));
            g.screen_call = g.screen_call.filter(|c| calls.contains_key(c));
            g.share_call = g.share_call.filter(|c| calls.contains_key(c));
        }
    }

    /// `StartGroup`: addConference to the focus factory (PV-02, PV-09).
    pub(crate) fn start_group(&mut self, invite: &[String], now: u64, out: &mut Vec<Output>) {
        let Some(factory) = self.focus_factory.clone() else {
            out.push(Output::Event(Event::Notice(
                "the server announced no conferencing service (focusFactoryUri)".into(),
            )));
            return;
        };
        let mut invitees = Vec::new();
        for u in invite.iter().take(MAX_INVITEES) {
            match pres::checked_sip_uri(u) {
                Ok(u) if !u.eq_ignore_ascii_case(&self.cfg.aor) => invitees.push(u),
                Ok(_) => {}
                Err(_) => out.push(Output::Event(Event::Notice(format!(
                    "not a usable SIP address: {}",
                    pres::printable(u)
                )))),
            }
        }
        let group = Group {
            organizer: true,
            invitees,
            ..Group::default()
        };
        let Some(id) = self.new_conversation("conference".into(), Some(group)) else {
            out.push(Output::Event(Event::Notice(
                "too many open conversations".into(),
            )));
            return;
        };
        self.send_add_conference(id, &factory, now, out);
    }

    /// addConference with the IM MCU, the A/V MCU, the application sharing MCU and the web
    /// conferencing MCU, so that the conversation can add audio, a shared screen and meeting
    /// content later (PV-12; the MCU set of the example in [MS-CONFPRO] §4.1, p. 41); after a
    /// `mcuTypeNotAvailable` refusal without application sharing and web conferencing, then with
    /// the IM MCU only.
    fn send_add_conference(
        &mut self,
        id: ConversationId,
        factory: &str,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let step = self.group_mut(id).map_or(0, |g| g.fallback);
        let mcus = MCU_STEPS
            .get(step)
            .copied()
            .unwrap_or(&[conf::McuType::Chat]);
        let mut random = [0u8; 16];
        self.reg.fill_random(&mut random);
        let request_id = self.next_c3p();
        let body = match conf::add_conference(
            request_id,
            &self.cfg.aor,
            factory,
            &conf::conference_id(&random),
            mcus,
        ) {
            Ok(b) => b,
            Err(e) => {
                self.convs.remove(&id);
                out.push(Output::Event(Event::Notice(format!(
                    "conference not created ({e:?})"
                ))));
                return;
            }
        };
        let mut m = self.request("SERVICE", factory, factory);
        m.push_header("Content-Type", conf::CONTENT_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::CreateConference(id), now, out);
    }

    /// `JoinConference`: join an existing conference (invitation) as attendee.
    pub(crate) fn join_conference(&mut self, focus: &str, now: u64, out: &mut Vec<Output>) {
        if !conf::is_focus_uri(focus) {
            out.push(Output::Event(Event::Notice(
                "not a conference address".into(),
            )));
            return;
        }
        let group = Group {
            focus: Some(focus.to_string()),
            ..Group::default()
        };
        match self.new_conversation(focus.to_string(), Some(group)) {
            Some(id) => self.join_focus(id, now, out),
            None => out.push(Output::Event(Event::Notice(
                "too many open conversations".into(),
            ))),
        }
    }

    /// INVITE to the focus with addUser (CB-10, CB-11).
    pub(crate) fn join_focus(&mut self, id: ConversationId, now: u64, out: &mut Vec<Output>) {
        let Some(g) = self.group_mut(id) else { return };
        let (Some(focus), organizer) = (g.focus.clone(), g.organizer) else {
            return;
        };
        let role = if organizer {
            conf::Role::Presenter
        } else {
            conf::Role::Attendee
        };
        let mut random = [0u8; 16];
        self.reg.fill_random(&mut random);
        let request_id = self.next_c3p();
        let Ok(body) = conf::add_user_join(
            request_id,
            &self.cfg.aor,
            &focus,
            &conf::guid(&random),
            role,
        ) else {
            self.fail_group(id, 400, out);
            return;
        };
        let mut m = self.request("INVITE", &focus, &focus);
        m.push_header("Supported", "timer");
        m.push_header("Supported", "ms-sender");
        m.push_header("Content-Type", conf::CONTENT_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::JoinFocus(id), now, out);
    }

    fn fail_group(&mut self, id: ConversationId, status: u16, out: &mut Vec<Output>) {
        self.e2ee_leave(id);
        self.convs.remove(&id);
        out.push(Output::Event(Event::ConversationFailed {
            conversation: id,
            status,
        }));
    }

    pub(crate) fn on_conference_created(
        &mut self,
        id: ConversationId,
        resp: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let r = std::str::from_utf8(&resp.body)
            .ok()
            .and_then(|b| conf::parse_response(b).ok());
        match r {
            Some(r) if r.code == conf::Code::Success && r.command == "addConference" => {
                match r.conference.filter(|c| conf::is_focus_uri(c)) {
                    Some(focus) => {
                        if let Some(c) = self.convs.get_mut(&id) {
                            c.peer = focus.clone();
                        }
                        if let Some(g) = self.group_mut(id) {
                            g.focus = Some(focus);
                        }
                        self.join_focus(id, now, out);
                    }
                    None => self.fail_group(id, 500, out),
                }
            }
            Some(r) => {
                // PV-12: an MCU type is not there – once more with fewer (MCU_STEPS), at last
                // with the IM MCU only.
                let refused = r.reason.as_deref() == Some("mcuTypeNotAvailable");
                let factory = self.focus_factory.clone().filter(|_| refused);
                // One step further, unless it is the last.
                let mut chat_only = None;
                if let Some(g) = self
                    .group_mut(id)
                    .filter(|g| factory.is_some() && !g.chat_only())
                {
                    g.fallback += 1;
                    chat_only = Some(g.chat_only());
                }
                if let (Some(chat_only), Some(factory)) = (chat_only, factory) {
                    if chat_only {
                        out.push(Output::Event(Event::Notice(
                            "the server offers no conference audio; chat only".into(),
                        )));
                    }
                    self.send_add_conference(id, &factory, now, out);
                    return;
                }
                out.push(Output::Event(Event::Notice(format!(
                    "conference not created ({})",
                    r.reason.unwrap_or_else(|| "failure".into())
                ))));
                self.fail_group(id, 500, out);
            }
            None => self.fail_group(id, 500, out),
        }
    }

    /// 200 OK of the focus: dialog, ACK, granted role, session timer, then the roster
    /// subscription (CB-12, CB-20).
    pub(crate) fn on_focus_joined(
        &mut self,
        id: ConversationId,
        request: &Message,
        resp: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(d) = Dialog::from_response(request, resp) else {
            self.fail_group(id, 500, out);
            return;
        };
        let invite_cseq = request.cseq().ok().flatten().map_or(1, |x| x.number);
        let mut ack = im::ack_for_2xx(&d, invite_cseq);
        self.complete(&mut ack);
        self.send_plain(ack, now, out);
        let r = std::str::from_utf8(&resp.body)
            .ok()
            .and_then(|b| conf::parse_response(b).ok());
        if r.as_ref().is_some_and(|r| r.code == conf::Code::Failure) {
            let mut bye = d.clone();
            let mut m = bye.request("BYE");
            self.complete(&mut m);
            self.send_request(m, Purpose::Ignore, now, out);
            // CI-13: a dialled-out IM session goes on without the roster.
            if self.group_mut(id).is_some_and(|g| g.dialed_out) {
                out.push(Output::Event(Event::Notice(
                    "conference state not available; the chat goes on".into(),
                )));
            } else {
                self.fail_group(id, 403, out);
            }
            return;
        }
        let timer = our_session_timer(resp, true, now);
        let Some(g) = self.group_mut(id) else { return };
        g.focus_dialog = Some(d);
        g.focus_timer = timer;
        let Some(focus) = g.focus.clone() else { return };
        let mut m = self.request("SUBSCRIBE", &focus, &focus);
        m.push_header("Event", "conference");
        m.push_header("Accept", conf::ROSTER_TYPE);
        m.push_header("Supported", "com.microsoft.autoextend");
        m.push_header("Supported", "ms-benotify");
        m.push_header("Proxy-Require", "ms-benotify");
        m.push_header("Supported", "ms-piggyback-first-notify");
        self.send_request(m, Purpose::Roster(id), now, out);
        self.e2ee_join(id, now, out);
    }

    pub(crate) fn on_roster_subscribed(
        &mut self,
        id: ConversationId,
        request: &Message,
        resp: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let expires = expires_of(resp).unwrap_or(3600).max(60);
        let Some(g) = self.group_mut(id) else { return };
        if g.roster_dialog.is_none() {
            g.roster_dialog = Dialog::from_response(request, resp).ok();
        }
        g.roster_refresh_at = Some(now + expires * 4 / 5);
        if !resp.body.is_empty() {
            self.on_roster_document(id, resp, now, out);
        }
    }

    pub(crate) fn on_roster_document(
        &mut self,
        id: ConversationId,
        m: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        if header_token(m, "Content-Type").as_deref() != Some(conf::ROSTER_TYPE) {
            return;
        }
        let Ok(body) = std::str::from_utf8(&m.body) else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let Some(g) = self.group_mut(id) else { return };
        let Some(focus) = g.focus.clone() else { return };
        let settings_before = g.roster.settings.clone();
        let sharing_before = g.roster.sharing.clone();
        match g.roster.apply(body, &focus) {
            Ok(true) => {
                if g.roster.settings != settings_before {
                    out.push(Output::Event(Event::MeetingSettings {
                        conversation: id,
                        settings: g.roster.settings.clone(),
                    }));
                }
                if g.roster.sharing != sharing_before {
                    out.push(Output::Event(Event::SharingLimits {
                        conversation: id,
                        caps: g.roster.sharing.clone(),
                    }));
                }
                // CB-23: our focus endpoint on-hold = lobby; connected = admitted.
                let waiting = g.roster.in_lobby(&aor);
                if waiting != g.lobby_since.is_some() {
                    g.lobby_since = waiting.then_some(now);
                    out.push(Output::Event(Event::ConferenceLobby {
                        conversation: id,
                        waiting,
                    }));
                }
                let Some(g) = self.group_mut(id) else { return };
                let participants = g.roster.participants.clone();
                let join_chat = !g.chat_requested && g.roster.chat_uri.is_some();
                out.push(Output::Event(Event::Participants {
                    conversation: id,
                    participants,
                }));
                if join_chat {
                    self.join_chat(id, now, out);
                }
            }
            Ok(false) => {}
            Err(e) => out.push(Output::Event(Event::Notice(format!(
                "unusable conference state ({e:?})"
            )))),
        }
    }

    /// INVITE to the IM MCU (CI-01, CI-02, CI-03; [MS-CONFIM] §4.1.1 step 10, p. 36).
    fn join_chat(&mut self, id: ConversationId, now: u64, out: &mut Vec<Output>) {
        let Some(g) = self.group_mut(id) else { return };
        let Some(chat) = g.roster.chat_uri.clone() else {
            return;
        };
        g.chat_requested = true;
        let mut m = self.request("INVITE", &chat, &chat);
        m.push_header("Supported", "timer");
        m.push_header("Supported", "ms-sender");
        im::invite_body(&mut m, self.cfg.local_ip, true);
        self.send_request(m, Purpose::Invite(id), now, out);
    }

    /// CI-30: the invitation to the conference sent to the invitee itself, as clients that take
    /// conference invitations expect it (archived UCC API documentation "Invite Users to a
    /// Conference"): an INVITE with
    /// `application/ms-conf-invite+xml` naming the focus. The invitee joins the focus on its own;
    /// a 200 is acknowledged and the dialog ended at once, as nothing else follows on it.
    /// `Supported: ms-sender` as in [SIPE] `sipe-conf.c` l. 808–811 (secondary evidence).
    pub(crate) fn send_invitation(
        &mut self,
        focus: &str,
        invitee: &str,
        audio: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(body) = conf::invitation_body(focus, None, audio) else {
            return;
        };
        let mut m = self.request("INVITE", invitee, invitee);
        m.push_header("Supported", "ms-sender");
        m.push_header("Content-Type", conf::INVITATION_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::ConfInvitation, now, out);
    }

    /// The invitation was accepted: ACK, then BYE – the invitee joins the focus by itself.
    pub(crate) fn on_invitation_accepted(
        &mut self,
        request: &Message,
        resp: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(mut d) = Dialog::from_response(request, resp) else {
            return;
        };
        let cseq = request.cseq().ok().flatten().map_or(1, |x| x.number);
        let mut ack = im::ack_for_2xx(&d, cseq);
        self.complete(&mut ack);
        self.send_plain(ack, now, out);
        let mut bye = d.request("BYE");
        self.complete(&mut bye);
        self.send_request(bye, Purpose::Ignore, now, out);
    }

    /// The IM MCU session is up: invite the waiting participants.
    pub(crate) fn on_chat_joined(&mut self, id: ConversationId, now: u64, out: &mut Vec<Output>) {
        let invitees = match self.group_mut(id) {
            Some(g) if !g.dialed_out => std::mem::take(&mut g.invitees),
            _ => return,
        };
        for u in invitees {
            self.invite_participant(id, &u, now, out);
        }
    }

    /// Invites a participant: the conference invitation only (CI-30), as the Windows client
    /// does it. The IM MCU's dial-out (addUser, CB-37) is not sent along any more: the Windows
    /// client rejects it once it has the invitation (`52010`, "Reject the incoming dial out
    /// from MCU"), and the failed addUser read as a declined invitation although the invitee
    /// joined (observed in the lab). Queued until the conference and its roster are known, which
    /// tells whether audio is offered.
    pub(crate) fn invite_participant(
        &mut self,
        id: ConversationId,
        invitee: &str,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(invitee) = pres::checked_sip_uri(invitee) else {
            out.push(Output::Event(Event::Notice(
                "not a usable SIP address".into(),
            )));
            return;
        };
        let Some(g) = self.group_mut(id) else {
            out.push(Output::Event(Event::Notice("no such conversation".into())));
            return;
        };
        // A conference the IM MCU dialled us into goes on without the focus when the focus
        // refused us (CI-13): then nobody is invited into it.
        if g.dialed_out && g.focus_dialog.is_none() {
            out.push(Output::Event(Event::Notice(
                "invitations are only possible in conferences joined through the focus".into(),
            )));
            return;
        }
        // Joined through the focus, a dialled-out conference need not wait for the roster.
        let ready = g.roster.chat_uri.is_some() || g.dialed_out;
        let (Some(focus), true) = (g.focus.clone(), ready) else {
            if g.invitees.len() < MAX_INVITEES {
                g.invitees.push(invitee);
            }
            return;
        };
        // Audio is announced only when the conference's audio is in use (we are in it): a chat
        // with an A/V MCU in reserve is shown by the invitee as a chat, as the Windows client
        // does it (interop, observed in the lab: an invitation with `audio` is shown as a call).
        let audio = !g.chat_only() && g.roster.av_uri.is_some() && g.av_call.is_some();
        self.send_invitation(&focus, &invitee, audio, now, out);
    }

    /// The final C3P answer of a command, in a 200 OK or an INFO of the focus (CB-31).
    pub(crate) fn on_c3p_answer(&mut self, id: ConversationId, body: &[u8], out: &mut Vec<Output>) {
        let Some(r) = std::str::from_utf8(body)
            .ok()
            .and_then(|b| conf::parse_response(b).ok())
        else {
            return;
        };
        if r.command != "addUser" && r.code == conf::Code::Failure {
            out.push(Output::Event(Event::Notice(format!(
                "[{id}] {} refused ({})",
                r.command,
                r.reason.clone().unwrap_or_else(|| "failure".into())
            ))));
        }
        // CB-36: the web conferencing MCU's dial-in answer names its PSOM connection.
        if r.command == "addUser" && r.code == conf::Code::Success && !r.connection_info.is_empty()
        {
            match conf::DataConnection::from_info(&r.connection_info) {
                Ok(connection) => out.push(Output::Event(Event::MeetingContent {
                    conversation: id,
                    connection,
                })),
                Err(e) => out.push(Output::Event(Event::Notice(format!(
                    "[{id}] the meeting content cannot be reached ({e:?})"
                )))),
            }
        }
        if r.command == "addUser" && r.code == conf::Code::Failure {
            out.push(Output::Event(Event::Notice(format!(
                "[{id}] invitation of {} failed ({})",
                r.user.unwrap_or_default(),
                r.reason.unwrap_or_else(|| "failure".into())
            ))));
        }
    }

    /// 202 Accepted of the IM MCU: wait for the IMDN of this Message-Id (CI-05).
    pub(crate) fn on_message_accepted(&mut self, id: ConversationId, resp: &Message, now: u64) {
        let mid = conf::message_id(resp.single("Message-Id").ok().flatten());
        if let Some(g) = self.group_mut(id) {
            if g.imdn.len() < 64 {
                g.imdn.push((mid, now + conf::IMDN_TIMEOUT));
            }
        }
    }

    /// IMDN in a BENOTIFY of the IM MCU (CI-05).
    pub(crate) fn on_imdn(&mut self, id: ConversationId, m: &Message, out: &mut Vec<Output>) {
        if header_token(m, "Content-Type").as_deref() != Some(conf::IMDN_TYPE) {
            return;
        }
        let Some(imdn) = std::str::from_utf8(&m.body)
            .ok()
            .and_then(|b| conf::parse_imdn(b).ok())
        else {
            return;
        };
        let Some(g) = self.group_mut(id) else { return };
        let Some(pos) = g.imdn.iter().position(|(mid, _)| *mid == imdn.message_id) else {
            return;
        };
        g.imdn.remove(pos);
        if imdn.failures.is_empty() {
            out.push(Output::Event(Event::Delivered { conversation: id }));
        }
        for (recipient, status) in imdn.failures {
            out.push(Output::Event(Event::NotDeliveredTo {
                conversation: id,
                recipient,
                status,
            }));
        }
    }

    /// A request of the focus in our focus dialog: C3P INFO, session refresh, ejection.
    pub(crate) fn on_focus_request(
        &mut self,
        id: ConversationId,
        req: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let method = req.method().unwrap_or("").to_ascii_uppercase();
        match method.as_str() {
            "ACK" => {}
            "INFO" if self.on_focus_ds(id, req, now, out) => {}
            "INFO" => {
                let r = response_to(req, 200, "OK");
                self.send_plain(r, now, out);
                self.on_c3p_answer(id, &req.body, out);
            }
            "UPDATE" => {
                let mut r = response_to(req, 200, "OK");
                r.push_header("Supported", "timer");
                self.send_plain(r, now, out);
            }
            "BYE" => {
                let r = response_to(req, 200, "OK");
                self.send_plain(r, now, out);
                self.leave_group(id, now, out, false);
            }
            _ => {
                let r = response_to(req, 405, "Method Not Allowed");
                self.send_plain(r, now, out);
            }
        }
    }

    /// Leave: BYE to the IM MCU, unsubscribe the roster, BYE to the focus ([MS-CONFIM] §4.3.2).
    /// `by_us`: false when the focus ended the dialog (no BYE to the focus then).
    pub(crate) fn leave_group(
        &mut self,
        id: ConversationId,
        now: u64,
        out: &mut Vec<Output>,
        by_us: bool,
    ) {
        self.e2ee_leave(id);
        let Some(c) = self.convs.remove(&id) else {
            return;
        };
        if let Some(mut d) = c.dialog {
            let mut m = d.request("BYE");
            self.complete(&mut m);
            self.send_request(m, Purpose::Ignore, now, out);
        }
        if let Some(g) = c.group {
            if let Some(call) = g.av_call {
                self.hangup(call, now, out);
            }
            if let Some(call) = g.screen_call {
                self.hangup(call, now, out);
            }
            if let Some(mut d) = g.roster_dialog {
                let mut m = d.request("SUBSCRIBE");
                self.complete(&mut m);
                m.push_header("Event", "conference");
                m.push_header("Expires", "0");
                self.send_request(m, Purpose::Ignore, now, out);
            }
            if let (Some(mut d), true) = (g.focus_dialog, by_us) {
                let mut m = d.request("BYE");
                self.complete(&mut m);
                self.send_request(m, Purpose::Ignore, now, out);
            }
        }
        out.push(Output::Event(Event::ConversationEnded { conversation: id }));
    }

    /// Clock for groups and session timers: dialog refresh by UPDATE, roster refresh, IMDN
    /// timeouts (CI-05: treat as 408 for all).
    pub(crate) fn group_tick(&mut self, now: u64, out: &mut Vec<Output>) {
        let ids: Vec<ConversationId> = self.convs.keys().copied().collect();
        let mut lobby_expired = Vec::new();
        for id in ids {
            let Some(c) = self.convs.get_mut(&id) else {
                continue;
            };
            let mut sends: Vec<(Message, Purpose)> = Vec::new();
            if let (Some(t), Some(d)) = (c.timer.as_mut(), c.dialog.as_mut()) {
                if now >= t.next {
                    t.next = now + t.interval / 2;
                    let mut m = d.request("UPDATE");
                    m.push_header("Supported", "timer");
                    sends.push((m, Purpose::Ignore));
                }
            }
            let mut timed_out = 0usize;
            if let Some(g) = c.group.as_deref_mut() {
                if let (Some(t), Some(d)) = (g.focus_timer.as_mut(), g.focus_dialog.as_mut()) {
                    if now >= t.next {
                        t.next = now + t.interval / 2;
                        let mut m = d.request("UPDATE");
                        m.push_header("Supported", "timer");
                        sends.push((m, Purpose::Ignore));
                    }
                }
                if let (Some(at), Some(d)) = (g.roster_refresh_at, g.roster_dialog.as_mut()) {
                    if now >= at {
                        g.roster_refresh_at = Some(now + 3600);
                        let mut m = d.request("SUBSCRIBE");
                        m.push_header("Event", "conference");
                        m.push_header("Accept", conf::ROSTER_TYPE);
                        m.push_header("Supported", "ms-benotify");
                        m.push_header("Proxy-Require", "ms-benotify");
                        sends.push((m, Purpose::Roster(id)));
                    }
                }
                let before = g.imdn.len();
                g.imdn.retain(|(_, deadline)| now < *deadline);
                timed_out = before - g.imdn.len();
                if g.lobby_since.is_some_and(|t| now >= t + LOBBY_TIMEOUT) {
                    lobby_expired.push(id);
                }
            }
            for _ in 0..timed_out {
                out.push(Output::Event(Event::NotDelivered {
                    conversation: id,
                    status: 408,
                }));
            }
            for (mut m, purpose) in sends {
                self.complete(&mut m);
                self.send_request(m, purpose, now, out);
            }
        }
        for id in lobby_expired {
            out.push(Output::Event(Event::Notice(format!(
                "[{id}] not admitted from the lobby in time"
            ))));
            self.leave_group(id, now, out, true);
        }
    }

    /// `JoinConferenceAudio`: an ordinary audio call to the A/V MCU of the conference (CA-01,
    /// CA-02: the INVITE itself joins, no addUser dial-in); the call belongs to the conversation
    /// and ends with it.
    pub(crate) fn join_conference_audio(
        &mut self,
        id: ConversationId,
        local: sdp::Local,
        policy: sdp::Encryption,
        extra: ConfMedia<'_>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let ConfMedia { language, video } = extra;
        // CA-24: one language, no parameters – otherwise none is sent.
        let language = language.filter(|l| conf::valid_language_tag(l));
        self.forget_ended_calls(id);
        let av = match self.group_mut(id) {
            Some(g) if g.lobby_since.is_some() => {
                out.push(Output::Event(Event::Notice("still in the lobby".into())));
                return;
            }
            Some(g) if g.av_call.is_some() => {
                out.push(Output::Event(Event::Notice("audio already joined".into())));
                return;
            }
            Some(g) => g.roster.av_uri.clone(),
            None => None,
        };
        let Some(av) = av else {
            out.push(Output::Event(Event::Notice(
                "this conference has no audio".into(),
            )));
            return;
        };
        let call = self.next_call_id();
        let before = self.calls.len();
        // SD-12: offer SRTP and client SSRTP to the MCU; it answers with one of them.
        let mut local = local;
        local.ssrtp = policy != sdp::Encryption::Off;
        let headers: Vec<(String, String)> = language
            .map(|l| vec![("Accept-Language".to_string(), l.to_string())])
            .unwrap_or_default();
        self.start_call_with(
            &av,
            local,
            policy,
            crate::call::Extras {
                headers: &headers,
                video,
                screen: false,
                rdp: false,
                share: false,
                file: None,
            },
            now,
            out,
        );
        if self.calls.len() > before {
            if let Some(g) = self.group_mut(id) {
                g.av_call = Some(call);
            }
            out.push(Output::Event(Event::ConferenceAudio {
                conversation: id,
                call,
            }));
        }
    }

    /// `ViewConferenceScreen` (function 43): view what is shared in the conference – a call to
    /// its application sharing MCU (CS-01: dial-in by INVITE) with our viewer offer
    /// (`sdp::screen::viewer_offer`); the call belongs to the conversation and ends with it.
    /// `ShareConferenceScreen` (function 43): the sharer's INVITE to the conference's
    /// application sharing MCU (CS-01, dial-in only) with the sharer offer of video-based screen
    /// sharing – `m=applicationsharing` sharer with port 0, the screen video line send-only with
    /// content flow `inactive` (CS-02, CS-03). A sharer before us gets a BYE from the MCU (CS-07).
    pub(crate) fn share_conference_screen(
        &mut self,
        id: ConversationId,
        video: sdp::video::VideoLocal,
        policy: sdp::Encryption,
        window: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        self.forget_ended_calls(id);
        let uri = match self.group_mut(id) {
            Some(g) if g.lobby_since.is_some() => {
                out.push(Output::Event(Event::Notice("still in the lobby".into())));
                return;
            }
            Some(g) if g.share_call.is_some() => {
                out.push(Output::Event(Event::Notice("already presenting".into())));
                return;
            }
            Some(g) if !window && g.roster.sharing.window_only() => {
                out.push(Output::Event(Event::Notice(WINDOW_ONLY.into())));
                return;
            }
            // CS-11: a server that takes no screen shared as video (RDP only, the way older
            // servers share).
            Some(g) if !g.roster.sharing.allows_video() => {
                out.push(Output::Event(Event::Notice(
                    "this meeting takes shared screens only over RDP".into(),
                )));
                return;
            }
            Some(g) => g.roster.as_uri.clone(),
            None => None,
        };
        let Some(uri) = uri else {
            out.push(Output::Event(Event::Notice(
                "this conference has no application sharing".into(),
            )));
            return;
        };
        let local = video.media.clone();
        let started = self.start_call_with(
            &uri,
            local,
            policy,
            crate::call::Extras {
                video: Some(&video),
                screen: true,
                share: true,
                ..Default::default()
            },
            now,
            out,
        );
        if let Some(call) = started {
            self.screen_calls.insert(call);
            self.share_calls.insert(call);
            if let Some(g) = self.group_mut(id) {
                g.share_call = Some(call);
            }
            out.push(Output::Event(Event::ConferenceShare {
                conversation: id,
                call,
            }));
        }
    }

    pub(crate) fn view_conference_screen(
        &mut self,
        id: ConversationId,
        video: sdp::video::VideoLocal,
        policy: sdp::Encryption,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        self.forget_ended_calls(id);
        let uri = match self.group_mut(id) {
            Some(g) if g.lobby_since.is_some() => {
                out.push(Output::Event(Event::Notice("still in the lobby".into())));
                return;
            }
            Some(g) if g.screen_call.is_some() => {
                out.push(Output::Event(Event::Notice("already viewing".into())));
                return;
            }
            Some(g) => g.roster.as_uri.clone(),
            None => None,
        };
        let Some(uri) = uri else {
            out.push(Output::Event(Event::Notice(
                "nothing is shared in this conference".into(),
            )));
            return;
        };
        let local = video.media.clone();
        let started = self.start_call_with(
            &uri,
            local,
            policy,
            crate::call::Extras {
                video: Some(&video),
                screen: true,
                ..Default::default()
            },
            now,
            out,
        );
        if let Some(call) = started {
            self.screen_calls.insert(call);
            if let Some(g) = self.group_mut(id) {
                g.screen_call = Some(call);
            }
            out.push(Output::Event(Event::ConferenceScreen {
                conversation: id,
                call,
            }));
        }
    }

    /// `ShareConferenceRdp` (function 43): share our screen in the conference over RDP, so
    /// attendees may ask for control – the INVITE to its application sharing MCU (CS-01, dial-in
    /// only) with our RDP sharer offer (`sdp::screen::rdp_sharer_offer`: sharer role, content flow
    /// `sendonly`, CS-02), as the Windows client shares a window in a meeting (observed in the
    /// lab). The MCU answers in the viewer role; the final offer follows ICE, our active TCP
    /// candidate towards its passive one (observed in the lab). A sharer before us gets a BYE
    /// from the MCU (CS-07).
    pub(crate) fn share_conference_rdp(
        &mut self,
        id: ConversationId,
        local: sdp::Local,
        policy: sdp::Encryption,
        window: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        self.forget_ended_calls(id);
        let uri = match self.group_mut(id) {
            Some(g) if g.lobby_since.is_some() => {
                out.push(Output::Event(Event::Notice("still in the lobby".into())));
                return;
            }
            Some(g) if g.share_call.is_some() => {
                out.push(Output::Event(Event::Notice("already presenting".into())));
                return;
            }
            Some(g) if !window && g.roster.sharing.window_only() => {
                out.push(Output::Event(Event::Notice(WINDOW_ONLY.into())));
                return;
            }
            // CS-11: a server that takes no sharing over RDP.
            Some(g) if !g.roster.sharing.allows_rdp() => {
                out.push(Output::Event(Event::Notice(
                    "this meeting takes no sharing over RDP".into(),
                )));
                return;
            }
            Some(g) => g.roster.as_uri.clone(),
            None => None,
        };
        let Some(uri) = uri else {
            out.push(Output::Event(Event::Notice(
                "this conference has no application sharing".into(),
            )));
            return;
        };
        let Some(call) = self.share_rdp(&uri, local, policy, now, out) else {
            return;
        };
        if let Some(g) = self.group_mut(id) {
            g.share_call = Some(call);
        }
        out.push(Output::Event(Event::ConferenceShare {
            conversation: id,
            call,
        }));
    }

    /// `ViewConferenceRdp` (function 43): view a window shared in the conference – a call to its
    /// application sharing MCU with our RDP viewer offer (`sdp::screen::rdp_viewer_offer`);
    /// the call belongs to the conversation and ends with it.
    pub(crate) fn view_conference_rdp(
        &mut self,
        id: ConversationId,
        local: sdp::Local,
        policy: sdp::Encryption,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        self.forget_ended_calls(id);
        let uri = match self.group_mut(id) {
            Some(g) if g.lobby_since.is_some() => {
                out.push(Output::Event(Event::Notice("still in the lobby".into())));
                return;
            }
            Some(g) if g.screen_call.is_some() => {
                out.push(Output::Event(Event::Notice("already viewing".into())));
                return;
            }
            Some(g) => g.roster.as_uri.clone(),
            None => None,
        };
        let Some(uri) = uri else {
            out.push(Output::Event(Event::Notice(
                "nothing is shared in this conference".into(),
            )));
            return;
        };
        let started = self.start_call_with(
            &uri,
            local,
            policy,
            crate::call::Extras {
                rdp: true,
                ..Default::default()
            },
            now,
            out,
        );
        if let Some(call) = started {
            self.screen_calls.insert(call);
            self.rdp_calls.insert(call);
            if let Some(g) = self.group_mut(id) {
                g.screen_call = Some(call);
            }
            out.push(Output::Event(Event::ConferenceScreen {
                conversation: id,
                call,
            }));
        }
    }

    /// A C3P command over INFO in the focus dialog (CB-31); `build` gets the request ID, our
    /// URI, the focus and the A/V MCU URI.
    fn send_c3p(
        &mut self,
        id: ConversationId,
        build: impl FnOnce(u32, &str, &str, Option<&str>) -> Result<String, conf::Error>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let request_id = self.next_c3p();
        let aor = self.cfg.aor.clone();
        let Some(g) = self.group_mut(id) else { return };
        let Some(focus) = g.focus.clone() else { return };
        let av = g.roster.av_uri.clone();
        let Ok(body) = build(request_id, &aor, &focus, av.as_deref()) else {
            out.push(Output::Event(Event::Notice("not a usable command".into())));
            return;
        };
        let Some(g) = self.group_mut(id) else { return };
        let Some(mut d) = g.focus_dialog.take() else {
            out.push(Output::Event(Event::Notice(
                "not joined to the focus".into(),
            )));
            return;
        };
        let mut m = d.request("INFO");
        if let Some(g) = self.group_mut(id) {
            g.focus_dialog = Some(d);
        }
        self.complete(&mut m);
        m.push_header("Supported", "timer");
        m.push_header("Content-Type", conf::CONTENT_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::C3p(id), now, out);
    }

    /// `ConferenceMute`: modifyEndpointMedia with our audio's keys from the roster (CA-20).
    /// Unmuting is refused by the MCU if the role may not (mayModifyOwnFilters).
    pub(crate) fn conference_mute(
        &mut self,
        id: ConversationId,
        mute: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let (aor, gruu) = (self.cfg.aor.clone(), self.gruu.clone());
        let Some(keys) = self
            .group_mut(id)
            .and_then(|g| g.roster.own_audio(&aor, &gruu))
        else {
            out.push(Output::Event(Event::Notice(
                "our audio is not in the conference yet".into(),
            )));
            return;
        };
        self.send_c3p(
            id,
            |r, from, focus, av| {
                conf::modify_endpoint_media(
                    r,
                    from,
                    focus,
                    av.ok_or(conf::Error::BadValue("no A/V MCU"))?,
                    &keys,
                    mute,
                )
            },
            now,
            out,
        );
    }

    /// `ConferenceRecording` ([MS-CONFBAS] §4.4.9, pp. 156–160): the focus does not check the
    /// recording policy, the client does – meetingPolicy AllowRecording and the conference's
    /// recording-allowed (§2.2.2.3, p. 30); then modifyEndpoint with or without client-recording.
    pub(crate) fn conference_recording(
        &mut self,
        id: ConversationId,
        recording: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let conference_allows = self
            .group_mut(id)
            .and_then(|g| g.roster.settings.recording_allowed);
        if recording && self.recording_policy == Some(false) {
            out.push(Output::Event(Event::Notice(
                "recording is not allowed by your meeting policy".into(),
            )));
            return;
        }
        if recording && conference_allows == Some(false) {
            out.push(Output::Event(Event::Notice(
                "recording is not allowed in this meeting".into(),
            )));
            return;
        }
        let (aor, gruu) = (self.cfg.aor.clone(), self.gruu.clone());
        let Some((user, endpoint)) = self
            .group_mut(id)
            .and_then(|g| g.roster.own_focus_endpoint(&aor, &gruu))
        else {
            out.push(Output::Event(Event::Notice(
                "we are not in the meeting's roster yet".into(),
            )));
            return;
        };
        self.send_c3p(
            id,
            |r, from, focus, _| {
                conf::modify_endpoint_recording(r, from, focus, &user, &endpoint, recording)
            },
            now,
            out,
        );
        out.push(Output::Event(Event::ConferenceRecording {
            conversation: id,
            recording,
        }));
    }

    /// `ConferenceControl`: presenter commands (CB-33: only presenters; the focus checks too).
    pub(crate) fn conference_control(
        &mut self,
        id: ConversationId,
        action: ConferenceAction,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let aor = self.cfg.aor.clone();
        let Some(g) = self.group_mut(id) else { return };
        let presenter = g.roster.is_presenter(&aor);
        // Joining the meeting content is for every participant; the rest is for presenters.
        if !presenter && !matches!(action, ConferenceAction::JoinContent) {
            out.push(Output::Event(Event::Notice(
                "only presenters can do that".into(),
            )));
            return;
        }
        let roster = g.roster.clone();
        match action {
            ConferenceAction::Lobby { users, admit } => {
                let users = if users.is_empty() {
                    roster.lobby()
                } else {
                    users
                };
                if users.is_empty() {
                    out.push(Output::Event(Event::Notice("nobody in the lobby".into())));
                    return;
                }
                self.send_c3p(
                    id,
                    |r, f, focus, _| conf::set_lobby_access(r, f, focus, &users, admit),
                    now,
                    out,
                );
            }
            ConferenceAction::Role { user, presenter } => {
                let role = if presenter {
                    conf::Role::Presenter
                } else {
                    conf::Role::Attendee
                };
                self.send_c3p(
                    id,
                    |r, f, focus, _| conf::modify_user_roles(r, f, focus, &user, role),
                    now,
                    out,
                );
            }
            ConferenceAction::Options(options) => {
                // CB-42/CB-43: refuse what the focus says it does not allow.
                let s = &roster.settings;
                let refused = if s.lobby_capable == Some(false) {
                    Some("the admission policy of this meeting cannot be changed")
                } else if options.admission == conf::schedule::Admission::Anonymous
                    && s.anonymous_allowed == Some(false)
                {
                    Some("anonymous admission is not allowed for this meeting")
                } else if s
                    .autopromote_allowed
                    .is_some_and(|a| options.autopromote & !a != 0)
                {
                    Some("that automatic promotion is not allowed for this meeting")
                } else if options.pstn_lobby_bypass && s.pstn_lobby_bypass_allowed == Some(false) {
                    Some("phone callers may not bypass the lobby in this meeting")
                } else {
                    None
                };
                if let Some(why) = refused {
                    out.push(Output::Event(Event::Notice(why.into())));
                    return;
                }
                let locked = s.locked.unwrap_or(false);
                self.send_c3p(
                    id,
                    |r, f, focus, _| conf::modify_conference_options(r, f, focus, locked, &options),
                    now,
                    out,
                );
            }
            ConferenceAction::Lock(locked) => {
                // CB-42: when the options are known they are sent along, so locking does not
                // reset them.
                let options = roster.settings.options();
                self.send_c3p(
                    id,
                    |r, f, focus, _| match &options {
                        Some(o) => conf::modify_conference_options(r, f, focus, locked, o),
                        None => conf::modify_conference_lock(r, f, focus, locked),
                    },
                    now,
                    out,
                );
            }
            ConferenceAction::End => {
                self.send_c3p(
                    id,
                    |r, f, focus, _| conf::end_conference(r, f, focus),
                    now,
                    out,
                );
            }
            ConferenceAction::Remove { user } => {
                self.send_c3p(
                    id,
                    |r, f, focus, _| conf::delete_user(r, f, focus, &user),
                    now,
                    out,
                );
            }
            ConferenceAction::MuteUser { user, mute } => {
                let Some(keys) = roster.audio_of(&user) else {
                    out.push(Output::Event(Event::Notice(
                        "that participant has no audio".into(),
                    )));
                    return;
                };
                self.send_c3p(
                    id,
                    |r, f, focus, av| {
                        conf::modify_endpoint_media(
                            r,
                            f,
                            focus,
                            av.ok_or(conf::Error::BadValue("no A/V MCU"))?,
                            &keys,
                            mute,
                        )
                    },
                    now,
                    out,
                );
            }
            ConferenceAction::Announcements(enabled) => {
                // CA-21 / [MS-CONFAV] §3.2.5.5: not modifiable ⇒ the MCU refuses anyway.
                if roster.settings.announcements_modifiable == Some(false) {
                    out.push(Output::Event(Event::Notice(
                        "the announcements of this meeting cannot be changed".into(),
                    )));
                    return;
                }
                self.send_c3p(
                    id,
                    |r, f, focus, av| {
                        conf::modify_conference_announcements(
                            r,
                            f,
                            focus,
                            av.ok_or(conf::Error::BadValue("no A/V MCU"))?,
                            enabled,
                        )
                    },
                    now,
                    out,
                );
            }
            ConferenceAction::JoinContent => {
                let data = self.group_mut(id).and_then(|g| g.roster.data_uri.clone());
                let Some(data) = data else {
                    out.push(Output::Event(Event::Notice(
                        "this conference has no web conferencing (data-conf) MCU".into(),
                    )));
                    return;
                };
                let mut random = [0u8; 16];
                self.reg.fill_random(&mut random);
                let guid = conf::guid(&random);
                self.send_c3p(
                    id,
                    |r, f, focus, _| conf::add_user_dial_in(r, f, focus, &data, &guid, presenter),
                    now,
                    out,
                );
            }
            ConferenceAction::MuteAudience(mute) => {
                self.send_c3p(
                    id,
                    |r, f, focus, av| {
                        conf::mute_audience(
                            r,
                            f,
                            focus,
                            av.ok_or(conf::Error::BadValue("no A/V MCU"))?,
                            mute,
                        )
                    },
                    now,
                    out,
                );
            }
        }
    }

    /// An INVITE of the IM MCU calling us (dial-out to us, CI-01) carries `Ms-Focus-Uri`.
    pub(crate) fn dialed_out_group(req: &Message) -> Option<Group> {
        let v = req.single("Ms-Focus-Uri").ok().flatten()?;
        let focus = commscraft_sip_msg::parse_name_addr(v).ok()?.uri;
        conf::is_focus_uri(&focus).then(|| Group {
            focus: Some(focus),
            dialed_out: true,
            chat_requested: true,
            ..Group::default()
        })
    }

    /// An invitation INVITE (`application/ms-conf-invite+xml`, secondary evidence K-CI-3):
    /// accepted as delivered (200 OK, no session), the user decides about joining.
    pub(crate) fn on_invitation(&mut self, req: &Message, now: u64, out: &mut Vec<Output>) {
        let inv = std::str::from_utf8(&req.body)
            .ok()
            .and_then(|b| conf::parse_invitation(b).ok());
        let from = req
            .from()
            .ok()
            .flatten()
            .and_then(|f| pres::checked_sip_uri(f.uri.split(';').next().unwrap_or("")).ok());
        let (Some(invitation), Some(from)) = (inv, from) else {
            let r = response_to(req, 488, "Not Acceptable Here");
            self.send_plain(r, now, out);
            return;
        };
        let tag = self.hex(5);
        let mut ok = response_to(req, 200, "OK");
        for h in ok.headers.iter_mut().filter(|h| h.name == "To") {
            h.value = format!("{};tag={tag}", h.value);
        }
        ok.push_header("Contact", &format!("<{}>", self.gruu));
        self.send_plain(ok, now, out);
        out.push(Output::Event(Event::ConferenceInvitation {
            from,
            invitation,
        }));
    }
}
