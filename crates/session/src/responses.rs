//! What comes back from the network: answers to our requests (success, conflict, failure,
//! diagnostics) and requests of the network, each matched to what it belongs to.
//!
//! Moved out of `lib.rs` unchanged; the evidence and the security rules are in its header.

use super::*;

impl<R: Random> Engine<R> {
    pub(super) fn on_response(&mut self, resp: &Message, now: u64, out: &mut Vec<Output>) {
        let (Ok(Some(call_id)), Ok(Some(cseq))) = (resp.call_id(), resp.cseq()) else {
            return;
        };
        let key = (call_id.to_string(), cseq.number);
        let Some(code) = resp.status_code() else {
            return;
        };
        // Issue #70 / RFC 3261 §17.1.3: a response belongs to a client transaction only with the
        // same top Via branch, CSeq method and From tag as the request.
        if !self
            .pending
            .get(&key)
            .is_some_and(|p| same_transaction(&p.request, resp, cseq.method))
        {
            return;
        }
        if code < 200 {
            if let Some((purpose, request)) = self
                .pending
                .get(&key)
                .map(|p| (p.purpose.clone(), p.request.clone()))
            {
                // ER-04: progress reports (e.g. 101) of an INVITE, kept for a report.
                if request.method() == Some("INVITE") {
                    if let Some(v) = resp.header_values("ms-diagnostics").next() {
                        if self.progress_diagnostics.contains_key(&key)
                            || self.progress_diagnostics.len() < MAX_PROGRESS_CALLS
                        {
                            let list = self.progress_diagnostics.entry(key.clone()).or_default();
                            if list.len() < commscraft_ocer::MAX_PROGRESS {
                                list.push(v.chars().take(commscraft_ocer::MAX_HEADER).collect());
                            }
                        }
                    }
                }
                self.on_call_provisional(&purpose, &request, resp, now, out);
            }
            return;
        }
        let progress = self.progress_diagnostics.remove(&key).unwrap_or_default();
        let Some(p) = self.pending.remove(&key) else {
            return;
        };
        if (200..300).contains(&code) {
            self.on_success(p, resp, now, out);
        } else {
            if p.request.method() == Some("INVITE") {
                let ack = im::ack_for_failure(&p.request, resp);
                self.send_plain(ack, now, out);
            }
            if p.purpose == Purpose::ReportError {
                // ER-05: whether the server takes further reports.
                let diag = commscraft_ocer::Diagnostic::from_message(resp);
                let retry = resp.single("Retry-After").ok().flatten().is_some();
                self.report_errors = commscraft_ocer::keep_reporting(code, retry, diag.as_ref());
                return;
            }
            // Failures the session handles itself are not reported to the user: ending a
            // subscription (`Ignore`) and a subscription the server no longer knows (481, it
            // subscribes again at once).
            let handled = p.purpose == Purpose::Ignore
                || (code == 481
                    && matches!(p.purpose, Purpose::Subscribe(_) | Purpose::Refresh(_)));
            // A 409 the session retries with the server's current version (PR-05) is handled
            // too: only a conflict it gives up on reaches the user.
            if code == 409 {
                if let Some(retry) = self.on_conflict(&p, resp) {
                    match retry {
                        Purpose::PublishEndpoint => self.publish_endpoint(now, out),
                        Purpose::PublishPhoneState(a) => {
                            // Only if it is still what should be published.
                            if a == self.phone_state {
                                self.publish_phone_state(a, now, out)
                            }
                        }
                        Purpose::PublishStatus(s) => self.publish_status(s, now, out),
                        Purpose::PublishCalendar(c) => self.publish_calendar(*c, now, out),
                        Purpose::PublishRouting(f) => self.publish_routing(*f, now, out),
                        Purpose::SetDelegate { uri, add } => self.set_delegate(&uri, add, now, out),
                        Purpose::PublishBlock => self.publish_block(now, out),
                        Purpose::ResetStatus => self.reset_status(now, out),
                        Purpose::PublishNote(_) => {
                            let note = self.last_note.clone();
                            self.publish_note(note.as_deref(), now, out)
                        }
                        _ => {}
                    }
                    return;
                }
            }
            if !handled {
                self.on_diagnostics(&p.request, resp, code, progress, now, out);
            }
            // PV-11: an error response of the focus factory may carry the C3P answer with the
            // reason (example §4.3: 404 with conferenceDoesNotExist).
            if let Purpose::Schedule(op) = &p.purpose {
                if !resp.body.is_empty() {
                    self.on_schedule_answer(op.clone(), &resp.body, now, out);
                    return;
                }
            }
            // PR-51 (§4.14.3.1, pp. 199–200): 488 with 2165 – the list is in Exchange.
            if let Purpose::Subscribe(i) | Purpose::Refresh(i) = p.purpose {
                let contacts = matches!(
                    self.subs.get(i).map(|s| &s.kind),
                    Some(SubKind::ContactList)
                );
                let in_exchange = code == 488
                    && commscraft_ocer::Diagnostic::from_message(resp)
                        .is_some_and(|d| d.id == 2165);
                if contacts && in_exchange && self.ucs {
                    self.on_contacts_moved(i, out);
                    return;
                }
            }
            if let Purpose::E2eeContent(id, tries) = p.purpose {
                let retry = e2ee::retry_after(resp);
                self.e2ee_content_refused(id, tries, &p.request.body, code, retry, now, out);
                return;
            }
            self.on_failure(p, code, now, out);
        }
    }

    /// Function 46: the diagnostics of a failed request are shown (ER-01, ER-07); a failed
    /// INVITE that the server explains is reported to it with its progress reports (ER-04),
    /// unless the peer simply did not take the call or the server takes no reports any more
    /// (ER-05).
    fn on_diagnostics(
        &mut self,
        request: &Message,
        resp: &Message,
        code: u16,
        progress: Vec<String>,
        now: u64,
        out: &mut Vec<Output>,
    ) {
        let method = request.method().unwrap_or("").to_string();
        let raw = resp.header_values("ms-diagnostics").next().map(|v| {
            v.chars()
                .take(commscraft_ocer::MAX_HEADER)
                .collect::<String>()
        });
        if let Some(d) = commscraft_ocer::Diagnostic::from_message(resp) {
            out.push(Output::Event(Event::Diagnostic {
                method: method.clone(),
                status: code,
                diagnostic: d,
            }));
        }
        // Only what the server explains: an INVITE without diagnostics, or one the peer simply
        // did not take (offline, busy, cancelled, declined), is not reported (design).
        if method != "INVITE"
            || raw.is_none()
            || matches!(code, 480 | 486 | 487 | 600 | 603)
            || !self.report_errors
        {
            return;
        }
        let tag = |v: Option<&str>| {
            v.and_then(|v| {
                v.split(';')
                    .find_map(|p| p.trim().strip_prefix("tag="))
                    .map(str::to_string)
            })
        };
        let uri = |v: Option<&str>| {
            v.and_then(|v| commscraft_sip_msg::parse_name_addr(v).ok())
                .map(|n| n.uri)
        };
        let report = commscraft_ocer::Report {
            from_uri: None,
            to_uri: uri(request.single("To").ok().flatten()),
            call_id: request.call_id().ok().flatten().unwrap_or("").to_string(),
            from_tag: tag(request.single("From").ok().flatten()),
            to_tag: tag(resp.single("To").ok().flatten()),
            request_type: method,
            content_type: request
                .single("Content-Type")
                .ok()
                .flatten()
                .map(str::to_string),
            response_code: code,
            diag_header: raw,
            progress,
        };
        let Ok(body) = commscraft_ocer::report_error_body(&report) else {
            return;
        };
        let aor = self.cfg.aor.clone();
        let mut m = self.request("SERVICE", &aor, &aor);
        m.push_header("Content-Type", commscraft_ocer::REPORT_ERROR_TYPE);
        m.body = body.into_bytes();
        self.send_request(m, Purpose::ReportError, now, out);
    }

    /// PR-05: a 409 with `curVersion` – remember the versions and retry once.
    fn on_conflict(&mut self, p: &Pending, resp: &Message) -> Option<Purpose> {
        // Issue #67: a server that keeps reporting new versions gets at most this many retries
        // until a publication succeeds.
        let slot = conflict_slot(&p.purpose)?;
        let used = self.conflict_retries.get_mut(slot)?;
        if *used >= MAX_CONFLICT_RETRIES {
            return None;
        }
        *used += 1;
        let body = std::str::from_utf8(&resp.body).ok()?;
        let conflicts = pres::parse_fault(body).ok()?;
        let target = match p.purpose {
            Purpose::PublishEndpoint => &mut self.endpoint_versions,
            Purpose::PublishPhoneState(_) => &mut self.phone_versions,
            Purpose::PublishStatus(_) | Purpose::ResetStatus => &mut self.status_versions[..],
            Purpose::PublishNote(_) => &mut self.note_versions[..],
            Purpose::PublishRouting(_) => &mut self.routing_versions[..],
            Purpose::PublishCalendar(ref c) => {
                // The fault's index counts the publications of this request (slots in order).
                let slots = pres::calendar::slots(c, &self.calendar);
                let mut changed = false;
                for f in conflicts {
                    let slot = slots.get((f.index as usize).saturating_sub(1));
                    if let Some(v) = slot.and_then(|s| self.calendar_versions.get_mut(*s)) {
                        if *v != f.cur_version {
                            *v = f.cur_version;
                            changed = true;
                        }
                    }
                }
                return changed.then(|| p.purpose.clone());
            }
            Purpose::PublishBlock => {
                let cur = conflicts.first()?.cur_version;
                if self.block_version == Some(cur) {
                    return None;
                }
                self.block_version = Some(cur);
                return Some(p.purpose.clone());
            }
            Purpose::SetDelegate { .. } => {
                // PR-21 / §2.2.2.10.4: one list version.
                let cur = conflicts.first()?.cur_version;
                let d = self.delegates.get_or_insert_with(pres::Delegates::default);
                if d.version == cur {
                    return None;
                }
                d.version = cur;
                return Some(p.purpose.clone());
            }
            _ => return None,
        };
        let mut changed = false;
        for c in conflicts {
            if let Some(v) = target.get_mut((c.index as usize).saturating_sub(1)) {
                if *v != c.cur_version {
                    *v = c.cur_version;
                    changed = true;
                }
            }
        }
        changed.then(|| p.purpose.clone())
    }

    fn on_success(&mut self, p: Pending, resp: &Message, now: u64, out: &mut Vec<Output>) {
        if let Some(used) = conflict_slot(&p.purpose).and_then(|i| self.conflict_retries.get_mut(i))
        {
            *used = 0;
        }
        match p.purpose {
            Purpose::Subscribe(i) | Purpose::Refresh(i) => {
                self.on_subscribed(i, &p.request, resp, now, out)
            }
            Purpose::PublishEndpoint => {
                self.endpoint_versions = self.endpoint_versions.map(|v| v + 1)
            }
            Purpose::PublishPhoneState(_) => {
                self.phone_versions = self.phone_versions.map(|v| v + 1)
            }
            Purpose::Provisioning => match prov::from_message(resp) {
                Ok(Some(p)) => {
                    self.container_manifest = p.container_manifest().cloned();
                    self.apply_manifest(now, out);
                    if let Some(g) = p.group("meetingPolicy") {
                        // A policy group comes as one instance of properties (RG-43).
                        let allow = g.get("AllowRecording").or_else(|| {
                            g.instances.first().and_then(|i| {
                                i.iter()
                                    .find(|(n, _)| n.eq_ignore_ascii_case("AllowRecording"))
                                    .map(|(_, v)| v.as_str())
                            })
                        });
                        self.recording_policy = allow.map(|v| v.eq_ignore_ascii_case("true"));
                    }
                    // Function 20: the persistent chat pool, when enabled ([MS-SIPREGE]
                    // §2.2.2.5.11, p. 71).
                    if let Some(g) = p.group("persistentChatConfiguration") {
                        let enabled = g
                            .get("EnablePersistentChat")
                            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
                        self.persistent_chat_pool = g
                            .get("DefaultPersistentChatPoolUri")
                            .filter(|_| enabled)
                            .and_then(|u| pres::checked_sip_uri(u.trim()).ok());
                    }
                    if let Some(g) = p.group("ServerConfiguration") {
                        let mut c = prov::ServerConfiguration::from_group(g, &self.user_domain());
                        if let Some(e) = p.group("endpointConfiguration") {
                            c.apply_endpoint_configuration(e);
                        }
                        self.focus_factory = c
                            .focus_factory_uri
                            .as_deref()
                            .and_then(|u| pres::checked_sip_uri(u).ok());
                        self.qos_uri = c
                            .qos_uri
                            .as_deref()
                            .and_then(|u| pres::checked_sip_uri(u).ok());
                        self.mras_uri = c
                            .mras_uri
                            .as_deref()
                            .and_then(|u| pres::checked_sip_uri(u).ok());
                        out.push(Output::Event(Event::Provisioned(Box::new(c))));
                        // AV-09: fetch relay credentials during bootstrap.
                        self.fetch_media_relay(now, out);
                    }
                }
                Ok(None) => out.push(Output::Event(Event::Notice(
                    "provisioning without document".into(),
                ))),
                Err(e) => out.push(Output::Event(Event::Notice(format!(
                    "unusable provisioning ({e:?})"
                )))),
            },
            Purpose::PublishCalendar(c) => {
                // A published instance has the next version; a deleted one starts again at 0.
                for slot in pres::calendar::slots(&c, &self.calendar) {
                    if let Some(v) = self.calendar_versions.get_mut(slot) {
                        *v = if pres::calendar::slot_present(&c, slot) {
                            *v + 1
                        } else {
                            0
                        };
                    }
                }
                self.calendar = *c;
            }
            Purpose::PublishStatus(s) => {
                self.status_versions = self.status_versions.map(|v| v + 1);
                out.push(Output::Event(Event::OwnStatus(s)));
            }
            // A removed publication starts again at version 0 (as for the calendar slots).
            // The aggregate then follows this endpoint's machine state, published as active
            // (3500; §3.8.5.1.2.2, inference while no calendar state is busier).
            Purpose::ResetStatus => {
                self.status_versions = [0; 2];
                out.push(Output::Event(Event::OwnStatus(pres::UserStatus::Online)));
            }
            // The self subscription reports the new card and its versions.
            Purpose::PublishPicture => {}
            Purpose::PublishNote(present) => {
                self.note_versions = if present {
                    self.note_versions.map(|v| v + 1)
                } else {
                    [0; 3]
                };
            }
            Purpose::ContactEdit => self.on_contact_edit_answered(resp, now, out),
            Purpose::SetMembers
            | Purpose::ManifestMembers
            | Purpose::ReportError
            | Purpose::AcknowledgeSubscriber => {}
            Purpose::PublishBlock => self.block_version = Some(self.block_version.unwrap_or(0) + 1),
            Purpose::SetDelegate { .. } => {
                // §2.2.2.10.3: the 200 carries the complete delegate list.
                if let Some(d) = std::str::from_utf8(&resp.body)
                    .ok()
                    .and_then(|b| pres::parse_delegates(b).ok().flatten())
                {
                    self.on_delegates(d, now, out);
                }
            }
            Purpose::PublishRouting(f) => {
                self.routing_versions = self.routing_versions.map(|v| v + 1);
                self.routing_rules = (*f).clone();
                self.routing_known = true;
                out.push(Output::Event(Event::Forwarding(*f)));
            }
            Purpose::Invite(id) => {
                let Some(c) = self.convs.get_mut(&id) else {
                    return;
                };
                let (Ok(d), Ok(())) = (
                    Dialog::from_response(&p.request, resp),
                    im::check_sdp(&resp.body),
                ) else {
                    out.push(Output::Event(Event::ConversationFailed {
                        conversation: id,
                        status: 488,
                    }));
                    return;
                };
                let peer = c.peer.clone();
                let queue = std::mem::take(&mut c.queue);
                c.dialog = Some(d.clone());
                c.html = im::accepts_html(&resp.body);
                c.rtf = im::accepts_rtf(&resp.body);
                c.timer = group::our_session_timer(resp, true, now);
                let is_group = c.group.is_some();
                let invite_cseq = p.request.cseq().ok().flatten().map_or(1, |x| x.number);
                let mut ack = im::ack_for_2xx(&d, invite_cseq);
                self.complete(&mut ack);
                self.send_plain(ack, now, out);
                out.push(Output::Event(Event::ConversationStarted {
                    conversation: id,
                    peer,
                    incoming: false,
                }));
                for text in queue {
                    self.send_text(id, text, now, out);
                }
                if is_group {
                    self.on_chat_joined(id, now, out);
                }
            }
            Purpose::Message(id) => {
                if resp.status_code() == Some(202) {
                    self.on_message_accepted(id, resp, now);
                } else {
                    out.push(Output::Event(Event::Delivered { conversation: id }))
                }
            }
            Purpose::CreateConference(id) => self.on_conference_created(id, resp, now, out),
            Purpose::Schedule(op) => self.on_schedule_answer(op, &resp.body, now, out),
            Purpose::Quality => {}
            Purpose::CallInvite(id) => self.on_call_answered(id, &p.request, resp, now, out),
            Purpose::CallReinvite(id) => {
                self.on_call_reinvite_answered(id, &p.request, resp, now, out)
            }
            Purpose::Refer(id) => {
                let code = resp.status_code().unwrap_or(500);
                self.on_refer_answered(id, code, now, out)
            }
            Purpose::MediaRelay(request_id) => {
                let parsed = std::str::from_utf8(&resp.body)
                    .map_err(|_| avedgea::Error::BadValue("UTF-8"))
                    .and_then(|b| avedgea::parse_response(b, request_id));
                match parsed {
                    Ok(c) => {
                        // Refresh at 90 % of the lifetime (design; AV-06 token lifetime).
                        self.media_relay_refresh_at =
                            Some(now + u64::from(c.duration_minutes) * 60 * 9 / 10);
                        out.push(Output::Event(Event::MediaRelayReady {
                            relays: c.relays.len(),
                            minutes: c.duration_minutes,
                        }));
                        self.media_relay = Some(c);
                    }
                    Err(e) => {
                        self.media_relay_refresh_at = Some(now + 300);
                        out.push(Output::Event(Event::Notice(format!(
                            "unusable media relay answer ({e:?})"
                        ))));
                    }
                }
            }
            Purpose::JoinFocus(id) => self.on_focus_joined(id, &p.request, resp, now, out),
            Purpose::E2eeCredential => self.on_e2ee_credential(resp, now, out),
            Purpose::E2eeDs(_) | Purpose::E2eeContent(..) => {}
            Purpose::Roster(id) => self.on_roster_subscribed(id, &p.request, resp, now, out),
            Purpose::C3p(id) => {
                if resp.status_code() == Some(200) && !resp.body.is_empty() {
                    self.on_c3p_answer(id, &resp.body, out);
                }
            }
            Purpose::RoomsInvite => {
                if resp.status_code().is_some_and(|c| (200..300).contains(&c)) {
                    let req = p.request.clone();
                    self.on_rooms_answer(&req, resp, now, out);
                }
            }
            Purpose::RoomsInfo | Purpose::RoomsSend(_) => {}
            Purpose::ConfInvitation => {
                if resp.status_code().is_some_and(|c| (200..300).contains(&c)) {
                    let req = p.request.clone();
                    self.on_invitation_accepted(&req, resp, now, out);
                }
            }
            Purpose::Ignore => {}
        }
    }

    pub(super) fn on_failure(&mut self, p: Pending, code: u16, now: u64, out: &mut Vec<Output>) {
        match p.purpose {
            Purpose::Subscribe(i) | Purpose::Refresh(i) => {
                // 481: the dialog is gone – subscribe again at once; otherwise retry later.
                if code == 481 {
                    self.resubscribe_now(i, now, out);
                } else {
                    self.schedule_retry(i, now);
                }
            }
            Purpose::PublishStatus(_) | Purpose::ResetStatus => {
                out.push(Output::Event(Event::OwnStatusFailed(code)))
            }
            Purpose::PublishNote(_) => out.push(Output::Event(Event::Notice(format!(
                "note not published ({code})"
            )))),
            Purpose::PublishPicture => out.push(Output::Event(Event::Notice(format!(
                "picture setting not published ({code})"
            )))),
            Purpose::PublishCalendar(_) => out.push(Output::Event(Event::Notice(format!(
                "calendar state not published ({code})"
            )))),
            Purpose::PublishRouting(_) => out.push(Output::Event(Event::Notice(format!(
                "forwarding not set ({code})"
            )))),
            Purpose::ContactEdit => self.on_contact_edit_failed(code, now, out),
            Purpose::SetMembers => self.on_set_members_failed(code, now, out),
            Purpose::ManifestMembers => self.on_manifest_members_failed(code, now, out),
            Purpose::AcknowledgeSubscriber => out.push(Output::Event(Event::Notice(format!(
                "subscriber not acknowledged ({code})"
            )))),
            Purpose::PublishBlock => out.push(Output::Event(Event::Notice(format!(
                "calls of blocked users are refused only here, not at the server ({code})"
            )))),
            Purpose::SetDelegate { .. } => out.push(Output::Event(Event::Notice(format!(
                "delegate not changed ({code})"
            )))),
            Purpose::PublishEndpoint => out.push(Output::Event(Event::Notice(format!(
                "endpoint publication failed ({code})"
            )))),
            Purpose::PublishPhoneState(_) => out.push(Output::Event(Event::Notice(format!(
                "the own phone state was not published ({code})"
            )))),
            Purpose::MediaRelay(_) => {
                // Retry later; calls then work only without the relay.
                self.media_relay_refresh_at = Some(now + 300);
                out.push(Output::Event(Event::Notice(format!(
                    "media relay credentials not available ({code})"
                ))));
            }
            Purpose::Provisioning => out.push(Output::Event(Event::Notice(format!(
                "provisioning failed ({code})"
            )))),
            Purpose::Invite(id) => {
                if self.convs.get(&id).is_some_and(|c| c.group.is_some()) {
                    out.push(Output::Event(Event::Notice(format!(
                        "the IM conference refused us ({code})"
                    ))));
                    self.leave_group(id, now, out, true);
                } else {
                    self.convs.remove(&id);
                    out.push(Output::Event(Event::ConversationFailed {
                        conversation: id,
                        status: code,
                    }));
                }
            }
            // CI-13: the IM session the MCU dialled out to us goes on without the roster.
            Purpose::JoinFocus(id)
                if self
                    .convs
                    .get(&id)
                    .and_then(|c| c.group.as_ref())
                    .is_some_and(|g| g.dialed_out) =>
            {
                out.push(Output::Event(Event::Notice(format!(
                    "conference state not available ({code}); the chat goes on"
                ))));
            }
            Purpose::CreateConference(id) | Purpose::JoinFocus(id) => {
                self.convs.remove(&id);
                out.push(Output::Event(Event::ConversationFailed {
                    conversation: id,
                    status: code,
                }));
            }
            Purpose::Roster(id) => {
                // Without roster no chat URI: give up unless the chat session is already up.
                let joined = self.convs.get(&id).is_some_and(|c| c.dialog.is_some());
                if !joined {
                    out.push(Output::Event(Event::Notice(format!(
                        "conference state not available ({code})"
                    ))));
                    self.leave_group(id, now, out, true);
                }
            }
            Purpose::CallInvite(id) => {
                self.transferred_call_result(id, code, now, out);
                self.on_call_failed(id, code, out)
            }
            Purpose::Refer(id) => self.on_refer_answered(id, code, now, out),
            Purpose::CallReinvite(id) => {
                if let Some(h) = self.hybrid_calls.get_mut(&id) {
                    h.busy = false;
                }
                out.push(Output::Event(Event::Notice(format!(
                    "call {id}: update refused ({code})"
                ))))
            }
            Purpose::C3p(id) => out.push(Output::Event(Event::Notice(format!(
                "[{id}] conference command failed ({code})"
            )))),
            Purpose::E2eeCredential => self.on_e2ee_credential_failed(code, out),
            // No answer: lost, the group stays.
            Purpose::E2eeContent(id, tries) => {
                self.e2ee_content_refused(id, tries, &p.request.body, code, None, now, out)
            }
            Purpose::E2eeDs(id) => {
                if self.e2ee_confs.remove(&id).is_some() {
                    out.push(Output::Event(Event::E2ee {
                        conversation: id,
                        state: E2eeState::Failed,
                    }));
                }
            }
            Purpose::Schedule(_) => out.push(Output::Event(Event::Notice(format!(
                "meeting request failed ({code})"
            )))),
            Purpose::Quality => out.push(Output::Event(Event::Notice(format!(
                "quality report not accepted ({code})"
            )))),
            Purpose::Message(id) => out.push(Output::Event(Event::NotDelivered {
                conversation: id,
                status: code,
            })),
            Purpose::RoomsInvite => self.rooms_failed(code, out),
            Purpose::RoomsSend(room) => out.push(Output::Event(Event::RoomNotSent {
                room: room.clone(),
                status: code,
            })),
            Purpose::RoomsInfo => out.push(Output::Event(Event::Notice(format!(
                "the chat room server did not take the request ({code})"
            )))),
            // The invitation is the only way we invite (CI-30): its failure is the invitee's.
            Purpose::ConfInvitation => {
                let invitee = match &p.request.start {
                    commscraft_sip_msg::StartLine::Request { uri, .. } => uri.clone(),
                    _ => String::new(),
                };
                out.push(Output::Event(Event::Notice(format!(
                    "invitation of {invitee} failed ({code})"
                ))));
            }
            // An optional report that timed out is not repeated.
            Purpose::ReportError => {}
            Purpose::Ignore => {}
        }
    }

    pub(super) fn on_request(&mut self, req: &Message, now: u64, out: &mut Vec<Output>) {
        let method = req.method().unwrap_or("").to_ascii_uppercase();
        // ER-01: the server may say in a BYE or CANCEL why it ends a session (§2.2.1.1).
        if method == "BYE" || method == "CANCEL" {
            if let Some(d) = commscraft_ocer::Diagnostic::from_message(req) {
                out.push(Output::Event(Event::Diagnostic {
                    method: method.clone(),
                    status: 0,
                    diagnostic: d,
                }));
            }
        }
        // SIP-05: a BENOTIFY is never answered (we do not offer it, but a server may send it).
        if method == "BENOTIFY" {
            if let Some(i) = self
                .subs
                .iter()
                .position(|s| s.dialog.as_ref().is_some_and(|d| d.is_peer_request(req)))
            {
                if !req.body.is_empty() {
                    self.on_document(i, req, now, out);
                }
                self.contacts_moved_by(i, req, out);
            } else if let Some(id) = self.roster_of(req) {
                self.on_roster_document(id, req, now, out);
            } else if let Some(id) = self.chat_of(req) {
                self.on_imdn(id, req, out);
            }
            return;
        }
        // SD-51 / RFC 3262 §4, RFC 3261 §8.2.2.3: we send no reliable provisional responses, so
        // an INVITE that requires them is refused with 420 (MS clients never require 100rel).
        if method == "INVITE"
            && req
                .header_values("Require")
                .flat_map(|v| v.split(','))
                .any(|t| t.trim().eq_ignore_ascii_case("100rel"))
        {
            let mut r = response_to(req, 420, "Bad Extension");
            r.push_header("Unsupported", "100rel");
            self.send_plain(r, now, out);
            return;
        }
        if let Some(id) = self.roster_of(req) {
            if method == "NOTIFY" {
                let ok = response_to(req, 200, "OK");
                self.send_plain(ok, now, out);
                self.on_roster_document(id, req, now, out);
                if header_token(req, "subscription-state").as_deref() == Some("terminated") {
                    self.leave_group(id, now, out, true);
                }
            } else {
                let r = response_to(req, 405, "Method Not Allowed");
                self.send_plain(r, now, out);
            }
            return;
        }
        if let Some(id) = self.focus_of(req) {
            self.on_focus_request(id, req, now, out);
            return;
        }
        if self.rooms_of(req) {
            self.on_rooms_request(req, now, out);
            return;
        }
        if let Some(i) = self
            .subs
            .iter()
            .position(|s| s.dialog.as_ref().is_some_and(|d| d.is_peer_request(req)))
        {
            if method == "NOTIFY" {
                self.on_notify(i, req, now, out);
            } else {
                let r = response_to(req, 405, "Method Not Allowed");
                self.send_plain(r, now, out);
            }
            return;
        }
        if method == "PRACK" {
            if let Some(id) = self.early_answered_call_of(req) {
                self.on_prack(id, req, now, out);
                return;
            }
        }
        if let Some(id) = self.call_of(req) {
            self.on_call_request(id, req, now, out);
            return;
        }
        let conv = self
            .convs
            .iter()
            .find(|(_, c)| c.dialog.as_ref().is_some_and(|d| d.is_peer_request(req)))
            .map(|(id, _)| *id);
        if let Some(id) = conv {
            self.on_conversation_request(id, req, now, out);
            return;
        }
        let has_to_tag = req
            .to()
            .ok()
            .flatten()
            .is_some_and(|t| t.param("tag").is_some());
        match (method.as_str(), has_to_tag) {
            ("INVITE", false) => self.on_invite(req, now, out),
            ("ACK", _) => {}
            ("CANCEL", false) => self.on_cancel(req, now, out),
            ("OPTIONS", false) => {
                let mut r = response_to(req, 200, "OK");
                r.push_header("Accept", "application/sdp");
                self.send_plain(r, now, out);
            }
            (_, true) => {
                // A request in a dialog we do not know (RFC 3261 §12.2.2).
                let r = response_to(req, 481, "Call/Transaction Does Not Exist");
                self.send_plain(r, now, out);
            }
            _ => {
                let r = response_to(req, 501, "Not Implemented");
                self.send_plain(r, now, out);
            }
        }
    }

    fn roster_of(&self, req: &Message) -> Option<ConversationId> {
        self.convs
            .iter()
            .find(|(_, c)| {
                c.group
                    .as_ref()
                    .and_then(|g| g.roster_dialog.as_ref())
                    .is_some_and(|d| d.is_peer_request(req))
            })
            .map(|(id, _)| *id)
    }

    fn focus_of(&self, req: &Message) -> Option<ConversationId> {
        self.convs
            .iter()
            .find(|(_, c)| {
                c.group
                    .as_ref()
                    .and_then(|g| g.focus_dialog.as_ref())
                    .is_some_and(|d| d.is_peer_request(req))
            })
            .map(|(id, _)| *id)
    }

    /// The group conversation whose IM MCU dialog `req` belongs to; an IMDN BENOTIFY may come
    /// outside the dialog, then the sender (the MCU conference URI) decides (inference, CI-05).
    fn chat_of(&self, req: &Message) -> Option<ConversationId> {
        let from = req
            .from()
            .ok()
            .flatten()
            .map(|f| f.uri.to_ascii_lowercase());
        self.convs
            .iter()
            .find(|(_, c)| {
                c.group.is_some()
                    && c.dialog.as_ref().is_some_and(|d| {
                        d.is_peer_request(req)
                            || from
                                .as_deref()
                                .is_some_and(|f| f == d.remote_uri.to_ascii_lowercase())
                    })
            })
            .map(|(id, _)| *id)
    }
}

/// RFC 3261 §17.1.3 (and the From tag, as the registrar checks it): `resp` answers `req`.
fn same_transaction(req: &Message, resp: &Message, cseq_method: &str) -> bool {
    let method = req
        .method()
        .is_some_and(|m| m.eq_ignore_ascii_case(cseq_method));
    let branch = top_branch(req).is_some() && top_branch(req) == top_branch(resp);
    let tag = |m: &Message| {
        m.from()
            .ok()
            .flatten()
            .and_then(|f| f.param("tag").map(str::to_string))
    };
    method && branch && tag(req) == tag(resp)
}

/// The top Via branch of a message.
fn top_branch(m: &Message) -> Option<&str> {
    m.header_values("Via")
        .next()
        .and_then(|v| v.split(',').next())
        .and_then(|v| v.split(';').find_map(|p| p.trim().strip_prefix("branch=")))
}

/// The retry counter of an operation that 409 conflicts can hit (issue #70).
fn conflict_slot(p: &Purpose) -> Option<usize> {
    match p {
        Purpose::PublishEndpoint => Some(0),
        Purpose::PublishStatus(_) => Some(1),
        Purpose::PublishRouting(_) => Some(2),
        Purpose::SetDelegate { .. } => Some(3),
        Purpose::PublishBlock => Some(4),
        Purpose::PublishCalendar(_) => Some(5),
        Purpose::PublishNote(_) => Some(6),
        Purpose::PublishPhoneState(_) => Some(7),
        Purpose::ResetStatus => Some(1),
        _ => None,
    }
}

/// Most 409 retries in a row before a publication is given up (issue #67, design).
const MAX_CONFLICT_RETRIES: u8 = 3;

/// Open INVITEs whose progress diagnostics are kept for an error report (ER-04; design).
const MAX_PROGRESS_CALLS: usize = 16;
