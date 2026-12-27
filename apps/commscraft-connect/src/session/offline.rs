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
}

/// How long the end of a session waits for mails already handed to the Exchange thread
/// (design: as long as signing out may take).
pub(super) const OFFLINE_WAIT: Duration = Duration::from_secs(10);

/// At most this many signed-out contacts wait at once (design).
pub(super) const OFFLINE_PEERS: usize = 32;

impl OfflineIm {
    /// Everything that waits or is unconfirmed, for an end without a new connection: these
    /// contacts' messages are shown as not delivered.
    pub(super) fn give_up(&mut self) -> Vec<String> {
        let mut peers: Vec<String> = std::mem::take(&mut self.pending).into_iter().collect();
        peers.extend(self.queue.due(u64::MAX).into_iter().map(|(p, _)| p));
        self.keys.clear();
        peers.sort();
        peers.dedup();
        peers
    }
}

impl OfflineQueue {
    /// Adds a message; false when it was dropped (too many contacts or messages).
    pub(super) fn push(&mut self, peer: &str, t: u64, text: String) -> bool {
        use commscraft_ews::offline_im::{Message, MAX_MESSAGES};
        let peer = peer.to_ascii_lowercase();
        if !self.0.contains_key(&peer) && self.0.len() >= OFFLINE_PEERS {
            return false;
        }
        let waiting = self.0.entry(peer).or_insert_with(|| (t, Vec::new()));
        if waiting.1.len() >= MAX_MESSAGES {
            return false;
        }
        waiting.1.push(Message { time: t, text });
        true
    }

    /// The mails that are due: two minutes after the first message (documented), at once when
    /// a mail is full.
    pub(super) fn due(
        &mut self,
        now: u64,
    ) -> Vec<(String, Vec<commscraft_ews::offline_im::Message>)> {
        use commscraft_ews::offline_im::{DELAY_SECS, MAX_MESSAGES};
        let ready: Vec<String> = self
            .0
            .iter()
            .filter(|(_, (first, m))| {
                now >= first.saturating_add(DELAY_SECS) || m.len() >= MAX_MESSAGES
            })
            .map(|(p, _)| p.clone())
            .collect();
        ready
            .into_iter()
            .filter_map(|p| self.0.remove(&p).map(|(_, m)| (p, m)))
            .collect()
    }

    /// Everything is due now (signing out).
    pub(super) fn hurry(&mut self) {
        for w in self.0.values_mut() {
            w.0 = 0;
        }
    }
}

/// Offline IM: the messages waiting per contact (lower-case SIP URI), each list with the time of
/// its first message. Bounded: at most [`OFFLINE_PEERS`] contacts and
/// [`commscraft_ews::offline_im::MAX_MESSAGES`] messages each.
#[derive(Debug, Default)]
pub(super) struct OfflineQueue(
    pub(super) BTreeMap<String, (u64, Vec<commscraft_ews::offline_im::Message>)>,
);

/// Offline IM state that outlives one connection: a connection lost and built anew keeps the
/// waiting messages, so they still go once signed in again.
#[derive(Debug, Default)]
pub(super) struct OfflineIm {
    /// The messages waiting per contact.
    pub(super) queue: OfflineQueue,
    /// Interface conversations whose contact is signed out.
    pub(super) keys: BTreeMap<ConvKey, String>,
    /// Mails handed to the Exchange thread whose result has not come yet.
    pub(super) pending: BTreeSet<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_to_a_signed_out_colleague_wait_two_minutes_for_one_mail() {
        let me = "alice@beispiel.invalid";
        assert!(offline_im_peer(me, "sip:bob@Beispiel.invalid", 480));
        assert!(!offline_im_peer(me, "sip:bob@beispiel.invalid", 486));
        assert!(!offline_im_peer(me, "sip:bob@anders.invalid", 480));
        assert!(!offline_im_peer(me, "bob@beispiel.invalid", 480));
        assert!(!offline_im_peer(
            "ohne-domain",
            "sip:bob@beispiel.invalid",
            480
        ));
        assert!(!offline_im_peer(
            me,
            "sip:alice@beispiel.invalid;gruu;opaque=app:conf:focus:id:X",
            480
        ));
        let mut q = OfflineQueue::default();
        assert!(q.push("sip:Bob@beispiel.invalid", 1000, "eins".into()));
        assert!(q.push("sip:bob@beispiel.invalid", 1030, "zwei".into()));
        assert!(q.due(1119).is_empty());
        let due = q.due(1120);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].0, "sip:bob@beispiel.invalid");
        assert_eq!(due[0].1.len(), 2);
        assert!(q.due(5000).is_empty());
        // Bounded: messages per contact (then due at once) and contacts.
        for i in 0..commscraft_ews::offline_im::MAX_MESSAGES {
            assert!(q.push("sip:bob@beispiel.invalid", 2000, i.to_string()));
        }
        assert!(!q.push("sip:bob@beispiel.invalid", 2000, "zu viel".into()));
        assert_eq!(q.due(2000).len(), 1);
        for i in 0..OFFLINE_PEERS {
            assert!(q.push(&format!("sip:p{i}@beispiel.invalid"), 3000, "x".into()));
        }
        assert!(!q.push("sip:noch@beispiel.invalid", 3000, "x".into()));
        // Signing out: everything goes now.
        q.hurry();
        assert_eq!(q.due(3000).len(), OFFLINE_PEERS);
    }

    #[test]
    fn messages_for_a_signed_out_contact_are_never_dropped_without_a_word() {
        let mut o = OfflineIm::default();
        assert!(o
            .queue
            .push("sip:bob@beispiel.invalid", 10, "wartet".into()));
        o.pending.insert("sip:carl@beispiel.invalid".into());
        o.pending.insert("sip:bob@beispiel.invalid".into());
        o.keys.insert(ConvKey(1), "sip:bob@beispiel.invalid".into());
        // A lost connection keeps it all (the state is carried to the next session).
        let carried = std::mem::take(&mut o);
        assert_eq!(carried.queue.0.len(), 1);
        assert_eq!(carried.pending.len(), 2);
        // No new connection: every contact once, as not delivered; nothing stays behind.
        let mut carried = carried;
        assert_eq!(
            carried.give_up(),
            vec![
                "sip:bob@beispiel.invalid".to_string(),
                "sip:carl@beispiel.invalid".to_string()
            ]
        );
        assert!(
            carried.queue.0.is_empty() && carried.pending.is_empty() && carried.keys.is_empty()
        );
        assert!(carried.give_up().is_empty());
    }
}
