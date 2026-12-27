//! The long-lived subscriptions (contact list, presence of the contacts, own categories): subscribe,
//! refresh, retry, the documents they bring and unsubscribing.
//!
//! Moved out of `lib.rs` unchanged; the evidence and the security rules are in its header.

use super::*;

impl<R: Random> Engine<R> {
    pub(super) fn subscribe(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        let Some(sub) = self.subs.get(index).cloned() else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let m = match &sub.kind {
            SubKind::ContactList => {
                let mut m = self.request("SUBSCRIBE", &aor, &aor);
                pres::contacts_headers(&mut m, false);
                if self.ucs {
                    pres::ucs_headers(&mut m);
                }
                m
            }
            SubKind::SelfRoaming => {
                let mut m = self.request("SUBSCRIBE", &aor, &aor);
                pres::self_subscribe(&mut m);
                m
            }
            SubKind::Presence {
                target,
                uris,
                single,
            } => {
                let to = if *single { target.clone() } else { aor.clone() };
                let mut m = self.request("SUBSCRIBE", target, &to);
                if *single {
                    pres::single_headers(&mut m, false);
                } else {
                    pres::batch_headers(&mut m, false);
                }
                let mut id = [0u8; 4];
                self.reg.fill_random(&mut id);
                let delegates = self.delegate_uris();
                match pres::batch_body(
                    &aor,
                    uris,
                    u32::from_be_bytes(id) & 0x7fff_ffff,
                    true,
                    &delegates,
                ) {
                    Ok(b) => m.body = b.into_bytes(),
                    Err(_) => return,
                }
                m
            }
        };
        if let Some(s) = self.subs.get_mut(index) {
            s.retry_at = None;
        }
        self.send_request(m, Purpose::Subscribe(index), now, out);
    }

    pub(super) fn refresh(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        let Some(sub) = self.subs.get_mut(index) else {
            return;
        };
        let Some(mut d) = sub.dialog.take() else {
            return;
        };
        let mut m = d.request("SUBSCRIBE");
        let kind = sub.kind.clone();
        sub.dialog = Some(d);
        sub.refresh_at = None;
        self.complete(&mut m);
        match &kind {
            SubKind::ContactList => {
                m.push_header("Event", "vnd-microsoft-roaming-contacts");
                m.push_header("Accept", "application/vnd-microsoft-roaming-contacts+xml");
                if self.ucs {
                    pres::ucs_headers(&mut m);
                }
            }
            SubKind::SelfRoaming => pres::self_subscribe(&mut m),
            SubKind::Presence { uris, single, .. } => {
                m.push_header("Event", "presence");
                m.push_header("Accept", "application/msrtc-event-categories+xml, application/rlmi+xml, multipart/related");
                if !*single {
                    m.push_header("Require", "adhoclist, categoryList");
                    m.push_header("Supported", "eventlist");
                }
                m.push_header("Content-Type", "application/msrtc-adrl-categorylist+xml");
                let mut id = [0u8; 4];
                self.reg.fill_random(&mut id);
                let delegates = self.delegate_uris();
                if let Ok(b) = pres::batch_body(
                    &self.cfg.aor,
                    uris,
                    u32::from_be_bytes(id) & 0x7fff_ffff,
                    true,
                    &delegates,
                ) {
                    m.body = b.into_bytes();
                }
            }
        }
        self.send_request(m, Purpose::Refresh(index), now, out);
    }

    pub(super) fn schedule_retry(&mut self, index: usize, now: u64) {
        if let Some(s) = self.subs.get_mut(index) {
            s.dialog = None;
            s.refresh_at = None;
            s.retry_at = Some(now + RESUBSCRIBE_DELAY);
        }
    }

    /// A 2xx to a SUBSCRIBE: dialog, refresh time, piggybacked document (SIP-04).
    pub(super) fn on_subscribed(
        &mut self,
        index: usize,
        req: &Message,
        resp: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let expires = expires_of(resp).unwrap_or(0);
        if let Some(s) = self.subs.get_mut(index) {
            if s.dialog.is_none() {
                s.dialog = Dialog::from_response(req, resp).ok();
            }
            s.refresh_at = (expires > 0).then(|| now + (expires * 4 / 5).max(1));
        }
        if !resp.body.is_empty() {
            self.on_document(index, resp, now, out);
        }
        if expires == 0 {
            self.schedule_retry(index, now);
        }
    }

    pub(super) fn on_document(
        &mut self,
        index: usize,
        m: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let Some(kind) = self.subs.get(index).map(|s| s.kind.clone()) else {
            return;
        };
        match kind {
            SubKind::ContactList => {
                if let Ok(body) = std::str::from_utf8(&m.body) {
                    self.on_contact_document(index, body, now, out);
                }
            }
            SubKind::SelfRoaming => {
                let Ok(body) = std::str::from_utf8(&m.body) else {
                    return;
                };
                match pres::parse_self_routing(body) {
                    Ok(r) => self.on_self_routing(r, out),
                    Err(e) => out.push(Output::Event(Event::Notice(format!(
                        "unusable self document ({e:?})"
                    )))),
                }
                if let Ok(Some(d)) = pres::parse_delegates(body) {
                    self.on_delegates(d, now, out);
                }
                if let Ok(Some(card)) = pres::parse_self_picture_card(body) {
                    if self.picture_card.as_ref() != Some(&card) {
                        out.push(Output::Event(Event::OwnPictureCard(card.clone())));
                        self.picture_card = Some(card);
                    }
                }
                self.self_seen = true;
                self.apply_picture(now, out);
                if let Ok(Some(c)) = pres::parse_containers(body) {
                    let before = self.relationships();
                    self.on_containers(c);
                    let after = self.relationships();
                    if after != before || !self.relationships_told {
                        self.relationships_told = true;
                        out.push(Output::Event(Event::Relationships(after)));
                    }
                } else if self.containers.is_none() {
                    // The first self document without containers: the user has none yet.
                    self.containers = Some(BTreeMap::new());
                }
                self.apply_manifest(now, out);
                if let Ok(Some(l)) = pres::parse_subscribers(body) {
                    self.on_delegators(&l, now, out);
                    self.on_subscribers(l, now, out);
                }
            }
            SubKind::Presence { .. } => match pres::parse_batch(m) {
                Ok((states, contacts)) => {
                    for c in contacts {
                        out.push(Output::Event(Event::Presence(c)));
                    }
                    self.on_resource_states(states, now, out);
                }
                Err(e) => out.push(Output::Event(Event::Notice(format!(
                    "unusable presence document ({e:?})"
                )))),
            },
        }
    }

    pub(super) fn resubscribe_now(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        if let Some(s) = self.subs.get_mut(index) {
            s.dialog = None;
            s.refresh_at = None;
        }
        self.subscribe(index, now, out);
    }

    /// The contact list changed: one batch subscription per 100 contacts to the own AOR.
    /// The addresses of the current presence subscriptions.
    pub(super) fn subscribed_presence_uris(&self) -> Vec<String> {
        self.subs
            .iter()
            .filter_map(|s| match &s.kind {
                SubKind::Presence { uris, .. } => Some(uris.iter().cloned()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Batch subscriptions for further addresses, next to the existing ones.
    pub(super) fn add_presence_subscriptions(
        &mut self,
        uris: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let aor = self.cfg.aor.clone();
        for chunk in uris.chunks(pres::MAX_BATCH) {
            if self.subs.len() >= MAX_SUBSCRIPTIONS {
                break;
            }
            self.subs.push(Subscription {
                kind: SubKind::Presence {
                    target: aor.clone(),
                    uris: chunk.to_vec(),
                    single: false,
                },
                dialog: None,
                refresh_at: None,
                retry_at: None,
            });
            let i = self.subs.len() - 1;
            self.subscribe(i, now, out);
        }
    }

    pub(super) fn replace_presence_subscriptions(
        &mut self,
        uris: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        // The same addresses as subscribed already (the contact list came again, e.g. from
        // Exchange and from the server): nothing to change – a teardown would only bring late
        // answers to ended dialogs (481).
        {
            let mut want: Vec<String> = uris.iter().map(|u| u.to_ascii_lowercase()).collect();
            for w in &self.watched {
                want.push(w.to_ascii_lowercase());
            }
            want.sort();
            want.dedup();
            let mut have: Vec<String> = self
                .subscribed_presence_uris()
                .iter()
                .map(|u| u.to_ascii_lowercase())
                .collect();
            have.sort();
            have.dedup();
            if !have.is_empty() && want == have {
                return;
            }
        }
        // Existing presence subscriptions are ended (RFC 3265 §3.3.4) and replaced. They come
        // after the contact list and the self subscription; transactions of removed or shifted
        // indices are dropped.
        let old: Vec<usize> = (0..self.subs.len())
            .filter(|i| {
                matches!(
                    self.subs.get(*i).map(|s| &s.kind),
                    Some(SubKind::Presence { .. })
                )
            })
            .collect();
        for i in old.iter().rev() {
            self.unsubscribe(*i, now, out);
            self.subs.remove(*i);
        }
        if let Some(first) = old.first().copied() {
            self.pending.retain(|_, p| {
                !matches!(p.purpose, Purpose::Subscribe(i) | Purpose::Refresh(i) if i >= first)
            });
        }
        // The watched addresses go with the contact list's.
        let mut uris = uris;
        for w in &self.watched {
            if !uris.contains(w) {
                uris.push(w.clone());
            }
        }
        let aor = self.cfg.aor.clone();
        for chunk in uris.chunks(pres::MAX_BATCH) {
            if self.subs.len() >= MAX_SUBSCRIPTIONS {
                break;
            }
            self.subs.push(Subscription {
                kind: SubKind::Presence {
                    target: aor.clone(),
                    uris: chunk.to_vec(),
                    single: false,
                },
                dialog: None,
                refresh_at: None,
                retry_at: None,
            });
            let i = self.subs.len() - 1;
            self.subscribe(i, now, out);
        }
    }

    /// RLMI states: follow `resubscribe` to the pool or with single subscriptions
    /// (§3.4.5.1.3.1); report everything else.
    fn on_resource_states(
        &mut self,
        states: Vec<pres::ResourceState>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let mut pools: Vec<(String, Vec<String>)> = Vec::new();
        for st in states {
            if st.state == "active" || st.state == "pending" {
                continue;
            }
            let Ok(uri) = pres::checked_sip_uri(&st.uri) else {
                continue;
            };
            if st.state == "resubscribe" {
                match st.pool_fqdn {
                    Some(pool) => match pools.iter_mut().find(|(p, _)| *p == pool) {
                        Some((_, v)) => v.push(uri),
                        None => pools.push((pool, vec![uri])),
                    },
                    None => self.add_presence_sub(uri.clone(), vec![uri], true, now, out),
                }
            } else {
                out.push(Output::Event(Event::PresenceUnavailable {
                    uri,
                    state: st.state,
                }));
            }
        }
        for (pool, uris) in pools {
            for chunk in uris.chunks(pres::MAX_BATCH) {
                self.add_presence_sub(pool.clone(), chunk.to_vec(), false, now, out);
            }
        }
    }

    fn add_presence_sub(
        &mut self,
        target: String,
        uris: Vec<String>,
        single: bool,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let exists = self.subs.iter().any(|s| matches!(&s.kind, SubKind::Presence { target: t, uris: u, .. } if *t == target && *u == uris));
        if exists || self.subs.len() >= MAX_SUBSCRIPTIONS {
            return;
        }
        self.subs.push(Subscription {
            kind: SubKind::Presence {
                target,
                uris,
                single,
            },
            dialog: None,
            refresh_at: None,
            retry_at: None,
        });
        let i = self.subs.len() - 1;
        self.subscribe(i, now, out);
    }

    pub(super) fn unsubscribe(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        let Some(sub) = self.subs.get_mut(index) else {
            return;
        };
        let Some(mut d) = sub.dialog.take() else {
            return;
        };
        let event = match sub.kind {
            SubKind::ContactList => "vnd-microsoft-roaming-contacts",
            SubKind::SelfRoaming => pres::ROAMING_SELF_EVENT,
            SubKind::Presence { .. } => "presence",
        };
        let mut m = d.request("SUBSCRIBE");
        self.complete(&mut m);
        m.push_header("Event", event);
        m.push_header("Expires", "0");
        self.send_request(m, Purpose::Ignore, now, out);
    }

    /// A NOTIFY in one of our subscription dialogs (RFC 3265 §3.2.4; SIP-02).
    pub(super) fn on_notify(
        &mut self,
        index: usize,
        req: &Message,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let ok = response_to(req, 200, "OK");
        self.send_plain(ok, now, out);
        if !req.body.is_empty() {
            self.on_document(index, req, now, out);
        }
        let state = header_token(req, "subscription-state").unwrap_or_default();
        if state == "terminated" && !self.contacts_moved_by(index, req, out) {
            self.schedule_retry(index, now);
        }
    }

    /// PR-51 (§4.14.2, p. 198): a contact list (BE)NOTIFY that ends the subscription with 2186 –
    /// the list moved to Exchange. Returns whether it did.
    pub(super) fn contacts_moved_by(
        &mut self,
        index: usize,
        req: &Message,
        out: &mut Vec<Output>,
    ) -> bool {
        let contacts = matches!(
            self.subs.get(index).map(|s| &s.kind),
            Some(SubKind::ContactList)
        );
        let terminated = header_token(req, "subscription-state").as_deref() == Some("terminated");
        let moved = contacts
            && terminated
            && self.ucs
            && commscraft_ocer::Diagnostic::from_message(req).is_some_and(|d| d.id == 2186);
        if moved {
            self.on_contacts_moved(index, out);
        }
        moved
    }

    /// Ends a subscription and takes it out; transactions of later subscriptions follow their
    /// shifted index, those of this one are dropped.
    pub(super) fn remove_subscription(&mut self, index: usize, now: u64, out: &mut Vec<Output>) {
        if index >= self.subs.len() {
            return;
        }
        self.unsubscribe(index, now, out);
        self.subs.remove(index);
        self.pending.retain(
            |_, p| !matches!(p.purpose, Purpose::Subscribe(i) | Purpose::Refresh(i) if i == index),
        );
        for p in self.pending.values_mut() {
            match &mut p.purpose {
                Purpose::Subscribe(i) | Purpose::Refresh(i) if *i > index => *i -= 1,
                _ => {}
            }
        }
    }

    /// Subscribes to these addresses now, with the context: one already in a subscription is
    /// subscribed again in its dialog (the context goes with every SUBSCRIBE), any other joins
    /// the watched addresses.
    pub(super) fn subscribe_with_context(
        &mut self,
        uris: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let mut new = Vec::new();
        let mut again = Vec::new();
        for u in uris {
            let Ok(u) = pres::checked_sip_uri(&u) else {
                continue;
            };
            let found = self.subs.iter().position(|s| {
                matches!(&s.kind, SubKind::Presence { uris, .. } if uris.iter().any(|x| x.eq_ignore_ascii_case(&u)))
            });
            match found {
                Some(i) if !again.contains(&i) => again.push(i),
                Some(_) => {}
                None if self.watched.len() < MAX_WATCHED
                    && !self.watched.iter().any(|w| w.eq_ignore_ascii_case(&u)) =>
                {
                    self.watched.push(u.clone());
                    new.push(u);
                }
                None => {}
            }
        }
        for i in again {
            let has_dialog = self.subs.get(i).is_some_and(|s| s.dialog.is_some());
            if has_dialog {
                self.refresh(i, now, out);
            }
            // Without a dialog the subscription is being set up or retried, with the context.
        }
        self.add_presence_subscriptions(new, now, out);
    }
}
