//! Messages for a signed-out contact, sent by mail through Exchange after a short wait.

use super::*;

impl Session {
    /// Offline IM is offered: the server's policy asks for it (`EvaluateOfflineIM`, observed),
    /// automatic archiving is not turned off (documented condition) and Exchange is in reach.
    pub(super) fn offline_im_allowed(&self) -> bool {
        let c = self.services.as_deref();
        c.and_then(|c| c.evaluate_offline_im) == Some(true)
            && c.and_then(|c| c.im_auto_archiving) != Some(false)
            && self.photos.is_some()
    }

    /// The capabilities once signed in, with offline IM as the policy says.
    pub(super) fn capabilities(&self) -> Capabilities {
        let mut c = online_capabilities(self.engine.has_persistent_chat());
        c.offline_im = if self.offline_im_allowed() {
            Gate::Available
        } else {
            Gate::Unavailable(Reason::ServerDisabled)
        };
        c
    }

    /// A conversation this side opened with one contact of the user's own SIP domain was
    /// refused with 480 (the contact is signed out): its messages wait for the
    /// missed-conversation mail. Contacts of other domains are left out on purpose – there the
    /// mail would be a plain one (documented) and leave the organisation.
    pub(super) fn queue_for_mail(&mut self, conversation: u32, status: u16) -> Option<ConvKey> {
        let peer = self.started_with.remove(&conversation)?;
        if !self.offline_im_allowed() || !offline_im_peer(self.engine.aor(), &peer, status) {
            return None;
        }
        let key = self.opened.get(&conversation).copied().or_else(|| {
            self.keys
                .iter()
                .find(|(_, v)| **v == conversation)
                .map(|(k, _)| *k)
        })?;
        self.opened.remove(&conversation);
        self.keys.remove(&key);
        let lines = self
            .transcripts
            .remove(&conversation)
            .map(|t| t.lines)
            .unwrap_or_default();
        for l in lines {
            self.offline_im.queue.push(&peer, l.time, l.text);
        }
        self.offline_im.keys.insert(key, peer);
        Some(key)
    }

    /// The result of a missed-conversation mail.
    pub(super) fn offline_done(&mut self, peer: String, r: Result<(), String>, out: &Out) {
        self.offline_im.pending.remove(&peer);
        match r {
            Ok(()) => {
                trace_line("messages for a signed-out contact sent as a missed-conversation mail");
                out.event(AppEvent::OfflineSent { peer, ok: true })
            }
            Err(e) => {
                out.notice(
                    NoticeKind::Warning,
                    format!("messages for a signed-out contact not sent: {e}"),
                );
                out.event(AppEvent::OfflineSent { peer, ok: false })
            }
        }
    }

    /// The session ends: on signing out everything waiting goes now; then mails already handed
    /// to the Exchange thread are waited for (bounded), so their result is still shown. What
    /// stays unconfirmed is shown as not delivered. After a lost connection the messages not
    /// yet handed keep waiting for the next connection.
    pub(super) fn end_offline(
        &mut self,
        signed_out: bool,
        done: &Receiver<crate::photos::Done>,
        out: &Out,
    ) {
        if signed_out {
            self.offline_im.queue.hurry();
            self.offline_tick(now(), out);
        }
        let until = Instant::now() + OFFLINE_WAIT;
        while !self.offline_im.pending.is_empty() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match done.recv_timeout(left) {
                Ok(crate::photos::Done::OfflineIm(peer, r)) => self.offline_done(peer, r, out),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let unconfirmed: Vec<String> = std::mem::take(&mut self.offline_im.pending)
            .into_iter()
            .collect();
        if !unconfirmed.is_empty() {
            out.notice(
                NoticeKind::Warning,
                "messages for a signed-out contact: the mail was not confirmed before the connection ended",
            );
        }
        for peer in unconfirmed {
            out.event(AppEvent::OfflineSent { peer, ok: false });
        }
    }

    /// Sends the missed-conversation mails that are due.
    pub(super) fn offline_tick(&mut self, now: u64, out: &Out) {
        use commscraft_ews::offline_im::Missed;
        // Not yet signed in again after a reconnection: the messages keep waiting.
        if self.photos.is_none() {
            return;
        }
        for (peer, messages) in self.offline_im.queue.due(now) {
            let from_name = if self.profile.name.is_empty() {
                self.profile.uri.trim_start_matches("sip:").to_string()
            } else {
                self.profile.name.clone()
            };
            let mail = Missed {
                from_uri: self.profile.uri.clone(),
                from_name,
                to_uri: peer.clone(),
                to_name: self.contact_name(&peer).unwrap_or_default(),
                to_address: String::new(),
                messages,
            };
            let handed = self.photos.as_ref().is_some_and(|p| p.offline_im(mail));
            if handed {
                self.offline_im.pending.insert(peer);
            } else {
                out.event(AppEvent::OfflineSent { peer, ok: false });
                out.notice(
                    NoticeKind::Warning,
                    "messages for a signed-out contact not sent: Exchange is not reachable",
                );
            }
        }
    }

    pub(super) fn session_of(&self, key: ConvKey, session: Option<u32>) -> Option<u32> {
        session.or_else(|| self.keys.get(&key).copied())
    }
}
