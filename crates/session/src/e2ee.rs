//! End-to-end encrypted meetings at a CommSCraft Core (SR-103): the member credential by SIP
//! SERVICE, the MLS group by INFO in the focus dialog, the SFrame keys of each epoch to the
//! media path, and the contacts' keys checked against the pins (SR-100).
//!
//! Only when the app hands over the member and the Core key fingerprints announced in
//! `/.well-known/commscraft` ([`Command::E2eeSetup`]): a Skype for Business server announces
//! none, so nothing here runs there.

use commscraft_e2ee::engine::conference;
use commscraft_e2ee::store::Member;
use commscraft_e2ee::wire::{
    CredentialRequest, CredentialResponse, DsMessage, CREDENTIAL_REQUEST_TYPE,
    CREDENTIAL_RESPONSE_TYPE, DS_TYPE, MAX_DS_MESSAGE,
};
use commscraft_mls_suite::credential::{fingerprint, safety_number, Pin, FINGERPRINT_LEN};
use commscraft_register::Random;
use commscraft_sip_msg::Message;
use zeroize::Zeroizing;

use crate::{header_token, response_to, ConversationId, Engine, Event, Output, Purpose};

/// How often refused content goes again, and how much of it waits at most: messages and
/// octets (a whole presentation, padded, waits behind a pause).
const MAX_CONTENT_TRIES: u8 = 5;
const MAX_CONTENT_RETRIES: usize = 1024;
const MAX_RETRY_OCTETS: usize = 24 * 1024 * 1024;
/// The longest Retry-After taken for content, in seconds (a longer one is cut to it).
const MAX_RETRY_AFTER: u64 = 60;
/// The slowest uplink a member's parts are given time for, in octets a second (256 kbit/s): the
/// answer to a part may come that much later for the octets queued before and with it.
const SLOW_UPLINK: usize = 32 * 1024;

/// The seconds of a response's Retry-After ([RFC 3261] §20.33: delta-seconds, comment and
/// parameters after it ignored).
pub(crate) fn retry_after(resp: &Message) -> Option<u64> {
    let v = resp.single("Retry-After").ok().flatten()?;
    let digits: String = v.trim().chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// A credential is renewed when it runs out within a day.
pub const RENEW_AHEAD_SECS: u64 = 24 * 3600;

/// Secret bytes in commands and events: never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(pub Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// The SFrame base key of one epoch, for the media path of a conference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eeKey {
    /// The epoch.
    pub epoch: u64,
    /// The base key.
    pub base_key: Secret,
    /// Members in the group.
    pub group_size: u32,
    /// Our index in the group.
    pub own_index: u32,
}

impl E2eeKey {
    /// The key for the media path.
    pub fn to_epoch_key(&self) -> commscraft_e2ee::media::EpochKey {
        commscraft_e2ee::media::EpochKey {
            epoch: self.epoch,
            base_key: self.base_key.0.clone(),
            group_size: self.group_size,
            own_index: self.own_index,
        }
    }
}

/// A member of an end-to-end encrypted conference, as the UI shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E2eeMember {
    /// The member's SIP URI.
    pub sip_uri: String,
    /// The 60-digit safety number of this member and us (empty for us).
    pub safety_number: String,
    /// Its key differs from the one pinned before: shown as a warning.
    pub key_changed: bool,
}

/// The state of a conference's end-to-end encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum E2eeState {
    /// Waiting for the group (the welcome or our own group).
    Joining,
    /// Every frame is encrypted for these members.
    Encrypted {
        /// The epoch.
        epoch: u64,
        /// The members.
        members: Vec<E2eeMember>,
        /// The member whose commit added this one (none for the group's creator): only its
        /// snapshot of the meeting's content counts. Known before any content comes.
        welcomer: Option<String>,
    },
    /// The group has its maximum of members: this conference is not end to end for us.
    Full,
    /// The group could not be used (an unusable message, a refused commit).
    Failed,
}

pub(crate) struct E2ee {
    member: Member,
    announced: Vec<[u8; FINGERPRINT_LEN]>,
    requested: bool,
}

impl std::fmt::Debug for E2ee {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2ee")
            .field("member", &self.member)
            .field("announced", &self.announced.len())
            .finish_non_exhaustive()
    }
}

impl<R: Random> Engine<R> {
    /// [`Command::E2eeSetup`]: the stored member and the announced fingerprints.
    pub(crate) fn e2ee_setup(
        &mut self,
        member: &Secret,
        announced: Vec<[u8; FINGERPRINT_LEN]>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Ok(member) = Member::decode(&member.0) else {
            out.push(Output::Event(Event::Notice(
                "end-to-end encryption: the stored key is not usable".into(),
            )));
            return;
        };
        // Core keys of an earlier answer are kept only while they are still announced.
        let mut member = member;
        member
            .core_keys
            .retain(|k| announced.contains(&fingerprint(k)));
        self.e2ee = (!announced.is_empty()).then(|| {
            Box::new(E2ee {
                member,
                announced,
                requested: false,
            })
        });
        self.e2ee_renew(now, out);
    }

    /// The address as the CommSCraft Core's credential names it: in lower case (it checks the
    /// proof of possession over that form).
    fn e2ee_uri(&self) -> String {
        self.cfg.aor.to_ascii_lowercase()
    }

    /// Requests a credential if there is none valid for at least [`RENEW_AHEAD_SECS`].
    pub(crate) fn e2ee_renew(&mut self, now: u64, out: &mut Vec<Output>) {
        let aor = self.e2ee_uri();
        let Some(e) = self.e2ee.as_mut() else { return };
        if e.requested
            || e.member
                .credential_valid(&aor, now, now.saturating_add(RENEW_AHEAD_SECS))
        {
            return;
        }
        let Ok(req) = CredentialRequest::new(&aor, &e.member.secret, &e.member.public) else {
            return;
        };
        e.requested = true;
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", CREDENTIAL_REQUEST_TYPE);
        m.push_header("Accept", CREDENTIAL_RESPONSE_TYPE);
        m.body = req.encode();
        self.send_request(m, Purpose::E2eeCredential, now, out);
    }

    pub(crate) fn on_e2ee_credential(&mut self, resp: &Message, now: u64, out: &mut Vec<Output>) {
        let aor = self.e2ee_uri();
        let Some(e) = self.e2ee.as_mut() else { return };
        e.requested = false;
        let accepted = (header_token(resp, "Content-Type").as_deref()
            == Some(CREDENTIAL_RESPONSE_TYPE))
        .then(|| CredentialResponse::decode(&resp.body).ok())
        .flatten()
        .and_then(|r| r.accept(&e.announced, &aor, &e.member.public, now).ok());
        match accepted {
            Some((credential, core_keys)) => {
                e.member.credential = credential;
                e.member.core_keys = core_keys;
                out.push(Output::Event(Event::E2eeMemberChanged(Secret(
                    e.member.encode(),
                ))));
            }
            None => out.push(Output::Event(Event::Notice(
                "end-to-end encryption: the server's credential is not usable".into(),
            ))),
        }
    }

    pub(crate) fn on_e2ee_credential_failed(&mut self, code: u16, out: &mut Vec<Output>) {
        if let Some(e) = self.e2ee.as_mut() {
            e.requested = false;
        }
        out.push(Output::Event(Event::Notice(format!(
            "end-to-end encryption: no credential ({code})"
        ))));
    }

    /// After the focus accepted us: join the conference's MLS group, if this is a CommSCraft
    /// Core with end-to-end meetings and we hold a valid credential.
    pub(crate) fn e2ee_join(&mut self, id: ConversationId, now: u64, out: &mut Vec<Output>) {
        let aor = self.e2ee_uri();
        let Some(e) = self.e2ee.as_ref() else { return };
        let Ok(mut c) = conference(&e.member, &aor, now) else {
            self.e2ee_renew(now, out);
            return;
        };
        let Ok(join) = c.join() else { return };
        self.e2ee_confs.insert(id, c);
        out.push(Output::Event(Event::E2ee {
            conversation: id,
            state: E2eeState::Joining,
        }));
        self.send_ds(id, &join, now, out);
    }

    pub(crate) fn e2ee_leave(&mut self, id: ConversationId) {
        self.e2ee_confs.remove(&id);
        self.e2ee_retry.retain(|(_, c, ..)| *c != id);
    }

    fn send_ds(&mut self, id: ConversationId, msg: &DsMessage, now: u64, out: &mut Vec<Output>) {
        let purpose = if matches!(msg, DsMessage::Application { .. }) {
            Purpose::E2eeContent(id, 0)
        } else {
            Purpose::E2eeDs(id)
        };
        // A commit with a large welcome goes in parts, each in its own INFO (SR-108).
        self.e2ee_part_id = self.e2ee_part_id.wrapping_add(1);
        let Some(bodies) = msg.encode_parts(self.e2ee_part_id) else {
            // Beyond what a receiver puts together: the group could not go on without it.
            if self.e2ee_confs.remove(&id).is_some() {
                out.push(Output::Event(Event::E2ee {
                    conversation: id,
                    state: E2eeState::Failed,
                }));
            }
            return;
        };
        // Parts go out one after the other: each one's answer may wait for the ones before it
        // on a slow uplink.
        let mut queued = 0usize;
        for body in bodies {
            queued = queued.saturating_add(body.len());
            let late = u64::try_from(queued / SLOW_UPLINK).unwrap_or(u64::MAX);
            self.send_ds_body(id, body, purpose.clone(), now, late, out);
        }
    }

    /// Sends `body` in the focus dialog; its answer may come `late` seconds after the usual
    /// transaction time.
    fn send_ds_body(
        &mut self,
        id: ConversationId,
        body: Vec<u8>,
        purpose: Purpose,
        now: u64,
        late: u64,
        out: &mut Vec<Output>,
    ) {
        if body.len() > MAX_DS_MESSAGE {
            return;
        }
        let Some(g) = self.convs.get_mut(&id).and_then(|c| c.group.as_deref_mut()) else {
            return;
        };
        let Some(mut d) = g.focus_dialog.take() else {
            return;
        };
        let mut m = d.request("INFO");
        g.focus_dialog = Some(d);
        self.complete(&mut m);
        m.push_header("Content-Type", DS_TYPE);
        m.body = body;
        let deadline = now
            .saturating_add(crate::TRANSACTION_TIMEOUT)
            .saturating_add(late);
        self.send_request_until(m, purpose, now, deadline, out);
    }

    /// The focus refused content. For now – 503 with Retry-After (RFC 3261 §21.5.4: without
    /// it, a 503 counts as 500), as a CommSCraft Core answers beyond a member's allowance –
    /// it goes again after the time the focus asks for, at least 1, 2, 4, 8 and 16 seconds
    /// for the five tries; otherwise, or after that, it is lost and the user told.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn e2ee_content_refused(
        &mut self,
        id: ConversationId,
        tries: u8,
        body: &[u8],
        code: u16,
        retry: Option<u64>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        if let (503, Some(after)) = (code, retry) {
            if tries < MAX_CONTENT_TRIES
                && self.e2ee_room(body.len())
                && self.e2ee_confs.contains_key(&id)
            {
                let wait = after.clamp(1u64 << tries, MAX_RETRY_AFTER);
                let at = now.saturating_add(wait);
                // RFC 3261 §21.5.4: nothing more to the focus until then; content sent in the
                // meantime waits for that time too.
                self.e2ee_retry.push((at, id, tries + 1, body.to_vec()));
                return;
            }
        }
        out.push(Output::Event(Event::Notice(format!(
            "[{id}] meeting content not sent ({code})"
        ))));
    }

    /// Whether `n` more octets may wait to be sent again.
    fn e2ee_room(&self, n: usize) -> bool {
        let waiting: usize = self.e2ee_retry.iter().map(|r| r.3.len()).sum();
        self.e2ee_retry.len() < MAX_CONTENT_RETRIES && waiting.saturating_add(n) <= MAX_RETRY_OCTETS
    }

    /// Refused content that is due goes again (as it was: a changed epoch is answered with
    /// Later, and the engine sends it anew).
    pub(crate) fn e2ee_tick(&mut self, now: u64, out: &mut Vec<Output>) {
        if self.e2ee_retry.is_empty() {
            return;
        }
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.e2ee_retry)
            .into_iter()
            .partition(|(at, ..)| *at <= now);
        self.e2ee_retry = later;
        for (_, id, tries, body) in due {
            if self.e2ee_confs.contains_key(&id) {
                self.send_ds_body(id, body, Purpose::E2eeContent(id, tries), now, 0, out);
            }
        }
    }

    /// `E2eeSend`: the content to the group's members, once this member is in the group.
    pub(crate) fn e2ee_send(
        &mut self,
        id: ConversationId,
        data: &[u8],
        to: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let sent = self.e2ee_confs.get_mut(&id).map(|c| c.send(data, to));
        match sent {
            Some(Ok(m)) => {
                // The focus asked for a pause (503 with Retry-After): this waits behind it.
                let pause = self
                    .e2ee_retry
                    .iter()
                    .filter(|(at, c, ..)| *c == id && *at > now)
                    .map(|(at, ..)| *at)
                    .max();
                match pause {
                    Some(at) => {
                        let m = m.encode();
                        if self.e2ee_room(m.len()) {
                            self.e2ee_retry.push((at, id, 0, m));
                        } else {
                            out.push(Output::Event(Event::Notice(format!(
                                "[{id}] meeting content not sent (too much waiting)"
                            ))));
                        }
                    }
                    None => self.send_ds(id, &m, now, out),
                }
            }
            Some(Err(_)) | None => out.push(Output::Event(Event::Notice(format!(
                "[{id}] meeting content not sent (not in the end-to-end group)"
            )))),
        }
    }

    /// An INFO of the focus with a delivery-service message; true if it was one.
    pub(crate) fn on_focus_ds(
        &mut self,
        id: ConversationId,
        req: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) -> bool {
        if header_token(req, "Content-Type").as_deref() != Some(DS_TYPE) {
            return false;
        }
        if !self.e2ee_confs.contains_key(&id) {
            let r = response_to(req, 488, "Not Acceptable Here");
            self.send_plain(r, now, out);
            return true;
        }
        let r = response_to(req, 200, "OK");
        self.send_plain(r, now, out);
        // SR-108: a part waits for the others; the message once all are in.
        let Some(msg) = self
            .e2ee_confs
            .get_mut(&id)
            .and_then(|c| c.assemble(&req.body).transpose())
        else {
            return true;
        };
        let full = msg == Ok(DsMessage::Full);
        let replies = match self.e2ee_confs.get_mut(&id) {
            Some(c) => msg.and_then(|m| c.handle(m)),
            None => return true,
        };
        let state = match replies {
            _ if full => Some(E2eeState::Full),
            Ok(replies) => {
                for m in replies {
                    self.send_ds(id, &m, now, out);
                }
                None
            }
            Err(_) => Some(E2eeState::Failed),
        };
        if let Some(state) = state {
            self.e2ee_confs.remove(&id);
            out.push(Output::Event(Event::E2ee {
                conversation: id,
                state,
            }));
            return true;
        }
        self.e2ee_report(id, out);
        true
    }

    /// New keys to the media path, the members to the UI, new contacts pinned; the content
    /// that arrived and the members this member added.
    fn e2ee_report(&mut self, id: ConversationId, out: &mut Vec<Output>) {
        let aor = self.e2ee_uri();
        let Some(c) = self.e2ee_confs.get_mut(&id) else {
            return;
        };
        for (from, data) in c.take_content() {
            out.push(Output::Event(Event::E2eeContent {
                conversation: id,
                from,
                data,
            }));
        }
        let lost = c.take_lost();
        if lost > 0 {
            out.push(Output::Event(Event::Notice(format!(
                "[{id}] meeting content not delivered ({lost} item(s))"
            ))));
        }
        let unpadded = c.take_unpadded();
        if unpadded > 0 {
            out.push(Output::Event(Event::Notice(format!(
                "[{id}] meeting content of a member with an older version not read ({unpadded} item(s)): content and video of end-to-end meetings need the same version at every member"
            ))));
        }
        let members = c.take_joined();
        if !members.is_empty() {
            out.push(Output::Event(Event::E2eeJoined {
                conversation: id,
                members,
            }));
        }
        let keys: Vec<E2eeKey> = c
            .take_keys()
            .into_iter()
            .map(|k| E2eeKey {
                epoch: k.epoch,
                base_key: Secret(k.base_key),
                group_size: k.group_size,
                own_index: k.own_index,
            })
            .collect();
        if keys.is_empty() {
            return;
        }
        let (Some(epoch), roster) = (c.epoch(), c.members()) else {
            return;
        };
        let welcomer = c.welcomer().map(str::to_owned);
        out.push(Output::Event(Event::E2eeKeys {
            conversation: id,
            keys,
        }));
        let Some(e) = self.e2ee.as_mut() else { return };
        let own = e.member.public.clone();
        let mut pinned = false;
        let members = roster
            .into_iter()
            .map(|m| {
                let me = m.sip_uri.eq_ignore_ascii_case(&aor) && m.key == own;
                let pin = if me {
                    Pin::Same
                } else {
                    e.member.pins.observe(&m.sip_uri, &m.key)
                };
                pinned |= pin == Pin::New;
                E2eeMember {
                    safety_number: if me {
                        String::new()
                    } else {
                        safety_number(&aor, &own, &m.sip_uri, &m.key)
                    },
                    key_changed: pin == Pin::Changed,
                    sip_uri: m.sip_uri,
                }
            })
            .collect();
        if pinned {
            out.push(Output::Event(Event::E2eeMemberChanged(Secret(
                e.member.encode(),
            ))));
        }
        out.push(Output::Event(Event::E2ee {
            conversation: id,
            state: E2eeState::Encrypted {
                epoch,
                members,
                welcomer,
            },
        }));
    }

    /// The user compared the safety number and accepts the contact's new key.
    pub(crate) fn e2ee_accept_key(
        &mut self,
        id: ConversationId,
        sip_uri: &str,
        out: &mut Vec<Output>,
    ) {
        let key = self
            .e2ee_confs
            .get(&id)
            .and_then(|c| c.members().into_iter().find(|m| m.sip_uri == sip_uri))
            .map(|m| m.key);
        let (Some(key), Some(e)) = (key, self.e2ee.as_mut()) else {
            return;
        };
        e.member.pins.accept(sip_uri, &key);
        out.push(Output::Event(Event::E2eeMemberChanged(Secret(
            e.member.encode(),
        ))));
    }
}

/// The call path asks whether a conference's media is SFrame.
impl<R: Random> Engine<R> {
    /// True from our join of the group on (also while waiting for it): the conference's
    /// media is then SFrame only.
    pub fn conference_e2ee(&self, id: ConversationId) -> bool {
        self.e2ee_confs.contains_key(&id)
    }
}
