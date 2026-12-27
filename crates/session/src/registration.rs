//! The registration and what follows it: the bootstrap after signing in (provisioning, the
//! media relay), the own endpoint and status publications, delegates and the routing rules.
//!
//! Moved out of `lib.rs` unchanged; the evidence and the security rules are in its header.

use super::*;

impl<R: Random> Engine<R> {
    pub(super) fn on_registrar_events(
        &mut self,
        events: Vec<RegEvent>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        for e in events {
            match e {
                RegEvent::Send(m) => {
                    if let Some(k) = &mut self.keepalive {
                        k.on_data_sent(now);
                    }
                    out.push(Output::Send(m));
                }
                RegEvent::Registered(r) => {
                    let first = !self.registered;
                    self.registered = true;
                    if let Some(g) = &r.gruu {
                        self.gruu = g.clone();
                    }
                    if self.keepalive.is_none() {
                        if let Some(t) = r.keepalive_timeout {
                            self.keepalive = Some(KeepAlive::new(t, now));
                        }
                    }
                    out.push(Output::Event(Event::Registered(r)));
                    if first {
                        self.bootstrap(now, out);
                    }
                }
                RegEvent::Unregistered => {
                    self.registered = false;
                    out.push(Output::Event(Event::SignedOut));
                }
                RegEvent::Deregistered(d) => self.ended(
                    &format!("deregistered by the server: {d:?}"),
                    out,
                    matches!(d, Deregistration::Unregistered),
                ),
                RegEvent::Redirected(t) => {
                    self.clear(out);
                    out.push(Output::Event(Event::Redirected {
                        host: t.host,
                        port: t.port,
                        in_user_domain: t.in_user_domain,
                    }));
                }
                RegEvent::SurvivableMode => out.push(Output::Event(Event::Notice(
                    "the server works in survivable mode".into(),
                ))),
                RegEvent::CertificateNeeded { sts_uri } => {
                    out.push(Output::Event(Event::CertificateNeeded { sts_uri }))
                }
                RegEvent::Authentication { scheme, fallback } => {
                    let text = match fallback {
                        Some(why) => format!("{why} – signing in with {}", scheme.name()),
                        None => format!("signing in with {}", scheme.name()),
                    };
                    out.push(Output::Event(Event::Notice(text)));
                }
                RegEvent::Failed(f) => self.ended(&format!("{f:?}"), out, false),
            }
        }
    }

    pub(super) fn ended(&mut self, why: &str, out: &mut Vec<Output>, _by_policy: bool) {
        self.clear(out);
        out.push(Output::Event(Event::RegistrationEnded(why.to_string())));
    }

    /// The registration is gone: pending requests, subscriptions and conversations end.
    pub(super) fn clear(&mut self, out: &mut Vec<Output>) {
        self.registered = false;
        self.pending.clear();
        self.subs.clear();
        for id in self.convs.keys().copied().collect::<Vec<_>>() {
            out.push(Output::Event(Event::ConversationEnded { conversation: id }));
        }
        self.convs.clear();
    }

    /// OCS-UC03: after the first registration publish the endpoint and subscribe to the contact
    /// list (the presence subscriptions follow when the list is known).
    pub(super) fn bootstrap(&mut self, now: u64, out: &mut Vec<Output>) {
        // Endpoint-bound calendar publications ended with the last registration; the static
        // working hours stay (PR-02).
        let keep = self.calendar.working_hours.take();
        let mailbox = std::mem::take(&mut self.calendar.mailbox);
        self.calendar = pres::calendar::Calendar {
            mailbox,
            working_hours: keep,
            ..Default::default()
        };
        for (slot, v) in self.calendar_versions.iter_mut().enumerate() {
            if !pres::calendar::slot_present(&self.calendar, slot) {
                *v = 0;
            }
        }
        self.fetch_provisioning(now, out);
        self.publish_endpoint(now, out);
        self.subs.push(Subscription {
            kind: SubKind::ContactList,
            dialog: None,
            refresh_at: None,
            retry_at: None,
        });
        self.subscribe(0, now, out);
        // PR-13 / O-RE-3: our routing rules as the server keeps them.
        self.subs.push(Subscription {
            kind: SubKind::SelfRoaming,
            dialog: None,
            refresh_at: None,
            retry_at: None,
        });
        self.subscribe(1, now, out);
    }

    /// In-band provisioning (RG-40 … RG-43), piggybacked answer (Expires: 0).
    pub(super) fn fetch_provisioning(&mut self, now: u64, out: &mut Vec<Output>) {
        let via = self.via();
        let tag = self.hex(5);
        let call_id = self.hex(16);
        let m = prov::subscribe(&prov::Request {
            aor: &self.cfg.aor,
            gruu: &self.gruu,
            epid: &self.cfg.epid,
            from_tag: &tag,
            call_id: &call_id,
            cseq: 1,
            via: &via,
            user_agent: &self.cfg.user_agent,
            subnet: None,
        });
        self.send_request(m, Purpose::Provisioning, now, out);
    }

    /// SERVICE to the Media Relay Authentication Service (MS-AVEDGEA §3.1.5, AV-01 … AV-03).
    pub(super) fn fetch_media_relay(&mut self, now: u64, out: &mut Vec<Output>) {
        let Some(mras) = self.mras_uri.clone() else {
            return;
        };
        let mut id = [0u8; 4];
        self.reg.fill_random(&mut id);
        let request_id = u32::from_be_bytes(id) & 0x7fff_ffff;
        let Ok(body) = avedgea::request(request_id, &self.cfg.aor, &mras) else {
            return;
        };
        let mut m = self.request("SERVICE", &mras, &mras);
        m.push_header("Content-Type", avedgea::CONTENT_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::MediaRelay(request_id), now, out);
    }

    /// The current media relay credentials (for the TURN client of a call).
    pub fn media_relay(&self) -> Option<&avedgea::Credentials> {
        self.media_relay.as_ref()
    }

    /// The user's SIP domain (host part of the AOR).
    pub fn user_domain(&self) -> String {
        self.cfg
            .aor
            .rsplit_once('@')
            .map(|(_, d)| d.to_ascii_lowercase())
            .unwrap_or_default()
    }

    /// The sign-in's user name and password handed to `f` (a form for a web service, the UCWA
    /// password grant); `None` without a password.
    pub fn with_credentials<T>(&self, f: impl FnOnce(&str, &str) -> T) -> Option<T> {
        self.reg.with_credentials(f)
    }

    /// A Kerberos token for HTTP Negotiate to `host` (`None` without Kerberos).
    pub fn http_kerberos(
        &mut self,
        host: &str,
        server_certificate: Option<&[u8]>,
    ) -> Option<Result<Vec<u8>, String>> {
        self.reg.http_kerberos(host, server_certificate)
    }

    /// Whether the web services are tried with Kerberos first.
    pub fn uses_http_kerberos(&self) -> bool {
        self.reg.uses_http_kerberos()
    }

    /// The AUTHENTICATE_MESSAGE for NTLM over HTTP (web services); the password stays in the
    /// registrar.
    pub fn http_ntlm(
        &mut self,
        negotiate: &[u8],
        challenge: &[u8],
        now: u64,
        server_certificate: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        self.reg
            .http_ntlm(negotiate, challenge, now, server_certificate)
            .map_err(|e| format!("{e:?}"))
    }

    /// I-17: the own phone state for calls and meetings ([MS-PRES] §2.2.2.7.1).
    pub(super) fn publish_phone_state(
        &mut self,
        activity: Option<pres::PhoneActivity>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) =
            pres::publish_phone_state_body(&self.cfg.aor, &endpoint, activity, self.phone_versions)
        else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishPhoneState(activity), now, out);
    }

    pub(super) fn publish_endpoint(&mut self, now: u64, out: &mut Vec<Output>) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) = pres::publish_endpoint_body(
            &self.cfg.aor,
            &endpoint,
            &self.cfg.machine_name,
            self.machine.availability(),
            &self.user_location,
            self.endpoint_versions,
        ) else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishEndpoint, now, out);
    }

    /// PR-13 / O-RE-3: the routing category as the self subscription reports it – its versions
    /// for the next publication (PR-05) and the user's rules (set here or by another client).
    /// Rules with e911active are those of another client's emergency call and are not taken as
    /// the user's.
    pub(super) fn on_self_routing(&mut self, r: pres::SelfRouting, out: &mut Vec<Output>) {
        if r.block_version.is_some() {
            self.block_version = r.block_version;
        }
        for (slot, v) in self.routing_versions.iter_mut().zip(r.versions) {
            if let Some(v) = v {
                *slot = v;
            }
        }
        // The first self document holds the whole state (inference from the subscription's
        // full state): without a routing category the user has no rules – reported once, so
        // that a client can offer the settings.
        if r.rules.is_none() && !self.routing_known {
            self.routing_known = true;
            out.push(Output::Event(
                Event::Forwarding(pres::Forwarding::default()),
            ));
        }
        if let Some(f) = r.rules.filter(|f| !f.e911_active) {
            if !self.routing_known || self.routing_rules != f {
                self.routing_rules = f.clone();
                self.routing_known = true;
                out.push(Output::Event(Event::Forwarding(f)));
            }
        }
    }

    /// PR-21: our delegate list changed (self document or setDelegates answer).
    pub(super) fn on_delegates(&mut self, d: pres::Delegates, now: u64, out: &mut Vec<Output>) {
        if self.delegates.as_ref() != Some(&d) {
            out.push(Output::Event(Event::Delegates(d.uris.clone())));
            let before: Vec<String> = self
                .delegates
                .as_ref()
                .map(|o| o.uris.clone())
                .unwrap_or_default();
            self.delegates = Some(d.clone());
            // PR-53: a new delegate is told through a subscription to it whose context carries
            // `delegation` ([MS-PRES] 20250520 §2.2.2.4.1, p. 42) – at every sign-in, so that a
            // delegation set up elsewhere reaches the delegate too.
            let mut changed: Vec<String> = d
                .uris
                .iter()
                .filter(|u| !before.iter().any(|b| b.eq_ignore_ascii_case(u)))
                .cloned()
                .collect();
            let removed: Vec<String> = before
                .iter()
                .filter(|b| !d.uris.iter().any(|u| u.eq_ignore_ascii_case(b)))
                .cloned()
                .collect();
            for r in removed {
                // A subscription of its own (the delegate is no contact) ends: its subscriber
                // entry goes, which the Windows client reports as "removed as a delegate"
                // (observed in the lab). In a shared subscription the delegate is subscribed
                // again without `delegation`: the server keeps the latest context ([MS-PRES]
                // 20250520 §3.6.5.1, pp. 107–108).
                let own = self.subs.iter().position(|s| {
                    matches!(&s.kind, SubKind::Presence { uris, .. }
                        if !uris.is_empty() && uris.iter().all(|x| x.eq_ignore_ascii_case(&r)))
                });
                match own {
                    Some(i) => {
                        self.watched.retain(|w| !w.eq_ignore_ascii_case(&r));
                        self.remove_subscription(i, now, out);
                    }
                    None => changed.push(r),
                }
            }
            self.subscribe_with_context(changed, now, out);
        }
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

    /// The addresses our delegations name (PR-53), for the subscription bodies.
    pub(super) fn delegate_uris(&self) -> Vec<String> {
        self.delegates
            .as_ref()
            .map(|d| d.uris.clone())
            .unwrap_or_default()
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

    /// PR-53: the subscribers that made the user their delegate; reported when the list changes,
    /// and their presence is watched like a contact's.
    pub(super) fn on_delegators(
        &mut self,
        list: &[pres::Subscriber],
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let mut bosses: Vec<(String, String)> = list
            .iter()
            .filter(|s| s.delegator)
            .map(|s| (s.uri.clone(), s.name.clone()))
            .collect();
        bosses.sort();
        bosses.dedup();
        if self.delegators.as_ref() == Some(&bosses) {
            return;
        }
        let subscribed = self.subscribed_presence_uris();
        let new: Vec<String> = bosses
            .iter()
            .map(|(u, _)| u.clone())
            .filter(|u| {
                !subscribed.iter().any(|w| w.eq_ignore_ascii_case(u))
                    && !self.watched.iter().any(|w| w.eq_ignore_ascii_case(u))
            })
            .collect();
        out.push(Output::Event(Event::Delegators(bosses.clone())));
        self.delegators = Some(bosses);
        let mut add = Vec::new();
        for u in new {
            if self.watched.len() < MAX_WATCHED {
                self.watched.push(u.clone());
                add.push(u);
            }
        }
        self.add_presence_subscriptions(add, now, out);
    }

    /// `SetDelegate` (PR-21): setDelegates at the list's current version; without a known list
    /// version the server corrects it with a 409 (retried once).
    pub(super) fn set_delegate(&mut self, uri: &str, add: bool, now: u64, out: &mut Vec<Output>) {
        let version = self.delegates.as_ref().map(|d| d.version).unwrap_or(0);
        let body = match pres::set_delegate_body(version, uri, add) {
            Ok(b) => b,
            Err(_) => {
                out.push(Output::Event(Event::Notice(
                    "not a usable SIP address".into(),
                )));
                return;
            }
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", pres::SET_DELEGATE_TYPE);
        m.body = body.into_bytes();
        self.send_request(
            m,
            Purpose::SetDelegate {
                uri: uri.to_string(),
                add,
            },
            now,
            out,
        );
    }

    /// RE-50: the routing preamble into the routing category (private, [MS-PRES] §2.2.2.7.7).
    pub(super) fn publish_routing(
        &mut self,
        rules: pres::Forwarding,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let body = pres::publish_routing_body(&self.cfg.aor, &rules, self.routing_versions);
        let body = match body {
            Ok(b) => b,
            Err(e) => {
                out.push(Output::Event(Event::Notice(format!(
                    "forwarding not usable ({e:?})"
                ))));
                return;
            }
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishRouting(Box::new(rules)), now, out);
    }

    /// Function 16: the changed calendar publications (`presence::calendar`).
    pub(super) fn publish_calendar(
        &mut self,
        cal: pres::calendar::Calendar,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let slots = pres::calendar::slots(&cal, &self.calendar);
        if slots.is_empty() {
            return;
        }
        let endpoint = self.reg.instance().to_string();
        let body = match pres::calendar::publish_body(
            &self.cfg.aor,
            &endpoint,
            &cal,
            &self.calendar,
            &slots,
            &self.calendar_versions,
        ) {
            Ok(b) => b,
            Err(e) => {
                out.push(Output::Event(Event::Notice(format!(
                    "calendar state not published ({e:?})"
                ))));
                return;
            }
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishCalendar(Box::new(cal)), now, out);
    }

    pub(super) fn publish_status(
        &mut self,
        status: pres::UserStatus,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) =
            pres::publish_state_body(&self.cfg.aor, status, self.status_versions, Some(&endpoint))
        else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishStatus(status), now, out);
    }

    pub(super) fn reset_status(&mut self, now: u64, out: &mut Vec<Output>) {
        let endpoint = self.reg.instance().to_string();
        let Ok(body) = pres::clear_state_body(&self.cfg.aor, self.status_versions, Some(&endpoint))
        else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::ResetStatus, now, out);
    }

    /// Publishes the picture choice when it differs from the picture card (no card: shown). Waits
    /// for the first self document, which says whether a card exists and at which versions.
    pub(super) fn apply_picture(&mut self, now: u64, out: &mut Vec<Output>) {
        let Some(want) = self.picture_wanted else {
            return;
        };
        if !self.registered || !self.self_seen {
            return;
        }
        let shown = self
            .picture_card
            .as_ref()
            .is_none_or(|c| c.shown != Some(false));
        if shown == want {
            return;
        }
        let versions = self
            .picture_card
            .as_ref()
            .map(|c| c.versions.clone())
            .unwrap_or_default();
        let Ok(body) = pres::publish_picture_body(&self.cfg.aor, want, &versions) else {
            return;
        };
        // Published once per choice; the self document then reports the new card.
        self.picture_wanted = None;
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishPicture, now, out);
    }

    pub(super) fn publish_note(&mut self, note: Option<&str>, now: u64, out: &mut Vec<Output>) {
        let Ok(body) = pres::publish_note_body(&self.cfg.aor, note, self.note_versions) else {
            return;
        };
        let present = note.is_some_and(|n| !pres::printable(n).trim().is_empty());
        self.last_note = note.map(str::to_string);
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", "application/msrtc-category-publish+xml");
        m.body = body.into_bytes();
        self.send_request(m, Purpose::PublishNote(present), now, out);
    }
}
