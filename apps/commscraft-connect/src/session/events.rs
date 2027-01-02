//! What the engine reports: its outputs carried out, its events turned into interface events.

use super::*;

impl Session {
    /// Engine outputs: SIP to the server, events to the interface. `Some` ends the session.
    pub(super) fn handle_outputs(
        &mut self,
        outputs: Vec<Output>,
        out: &Out,
    ) -> Result<Option<Result<(), Ended>>, Ended> {
        let mut more = Vec::new();
        for o in outputs {
            match o {
                Output::Send(m) => {
                    trace(">>>", &m);
                    if let Err(e) = self.conn.send(&m) {
                        return Err(Ended::Lost(e.to_string()));
                    }
                }
                Output::SendRaw(b) => {
                    if let Err(e) = self.conn.send_raw(b) {
                        return Err(Ended::Lost(e.to_string()));
                    }
                }
                Output::Event(e) => {
                    if let Some(done) = self.event(e, out, &mut more) {
                        return Ok(Some(done));
                    }
                }
            }
        }
        // The presence of people a call started with, unless they are contacts with a name: it
        // brings their name from the contact card (I-19; the subscription skips addresses
        // already watched).
        let peers: Vec<String> = out
            .peers
            .lock()
            .map(|mut p| std::mem::take(&mut *p))
            .unwrap_or_default()
            .into_iter()
            .filter(|u| self.contact_name(u).is_none())
            .collect();
        if !peers.is_empty() {
            more.extend(self.engine.command(C::WatchPresence { uris: peers }, now()));
        }
        // I-17: while a call runs the own state says "on the phone", in a meeting's audio "in a
        // conference" – published as this endpoint's phoneState, removed when the last call ends.
        let phone = if self
            .conf_call
            .values()
            .any(|c| self.media_of_call.contains_key(c))
        {
            Some(pres::PhoneActivity::InAConference)
        } else if !self.media_of_call.is_empty() {
            Some(pres::PhoneActivity::OnThePhone)
        } else {
            None
        };
        if phone != self.phone_state && self.signed_in {
            self.phone_state = phone;
            more.extend(self.engine.command(C::PhoneState(phone), now()));
        }
        if more.is_empty() {
            Ok(None)
        } else {
            self.handle_outputs(more, out)
        }
    }

    pub(super) fn event(
        &mut self,
        e: E,
        out: &Out,
        more: &mut Vec<Output>,
    ) -> Option<Result<(), Ended>> {
        let t = now();
        match e {
            E::Registered(_) => {
                if !self.signed_in {
                    self.signed_in = true;
                    self.e2ee_setup(t, out, more);
                    let aor = self.engine.aor().to_string();
                    let name = aor
                        .trim_start_matches("sip:")
                        .split('@')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let organisation = aor
                        .rsplit_once('@')
                        .map(|(_, d)| d.to_string())
                        .unwrap_or_default();
                    self.profile = Profile {
                        uri: aor,
                        name,
                        presence: Presence::Available,
                        organisation,
                        note: String::new(),
                    };
                    out.event(AppEvent::SignedIn(self.profile.clone()));
                    // A new registration (also after a lost connection): its rooms anew.
                    self.rooms_loaded = false;
                    more.extend(self.rooms_at_sign_in());
                    // The own presence as the server works it out (machine state, calendar, other
                    // endpoints): the own address joins the batch subscription.
                    more.extend(self.engine.command(
                        C::WatchPresence {
                            uris: vec![self.profile.uri.clone()],
                        },
                        now(),
                    ));
                    self.photos = Some(crate::photos::Photos::start(
                        self.tls.clone(),
                        self.trust.clone(),
                        self.engine.aor().to_string(),
                        self.photo_ntlm.clone(),
                        self.photo_done.clone(),
                    ));
                    self.want_photos();
                    out.event(AppEvent::Capabilities(self.capabilities()));
                    out.event(AppEvent::Connection(Connection::Connected));
                }
            }
            E::SignedOut => return Some(Ok(())),
            E::RegistrationEnded(why) => return Some(Err(Ended::Lost(why))),
            E::Redirected {
                host,
                port,
                in_user_domain,
            } => {
                return Some(Err(Ended::Redirected {
                    host,
                    port,
                    in_user_domain,
                }))
            }
            E::CertificateNeeded { sts_uri } => {
                // Function 6: get the user certificate once, then start the sign-in again.
                if self.certificate_tried {
                    return Some(Err(Ended::Failed(
                        "the server still asks for a certificate".into(),
                    )));
                }
                // Getting a certificate needs the password: without one (a sign-in with the
                // stored certificate, which is missing or expired now) the user is asked for it.
                if !self.password_given {
                    return Some(Err(Ended::Failed(
                        "password needed: the stored certificate is missing or has expired".into(),
                    )));
                }
                self.certificate_tried = true;
                out.notice(NoticeKind::Info, "getting a user certificate for TLS-DSK …");
                let Some(dir) = commscraft_client::tlsdsk::identity_dir(self.engine.aor()) else {
                    return Some(Err(Ended::Failed("no place for the certificate".into())));
                };
                let aor = self.engine.aor().to_string();
                let epid = self.engine.epid().to_string();
                let ua = format!("CommSCraft/{}", env!("CARGO_PKG_VERSION"));
                let uses_kerberos = self.engine.uses_http_kerberos();
                let engine = std::cell::RefCell::new(&mut self.engine);
                let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| {
                    engine
                        .try_borrow_mut()
                        .map_err(|_| "credentials busy".to_string())?
                        .http_ntlm(n, c, now(), cert)
                };
                let mut kerberos = |host: &str, cert: Option<&[u8]>| {
                    engine.try_borrow_mut().ok()?.http_kerberos(host, cert)
                };
                let mut log = |l: &str| {
                    if verbose() {
                        eprintln!("{l}");
                    }
                };
                match commscraft_client::tlsdsk::provision_certificate(
                    &self.tls,
                    &self.trust,
                    &sts_uri,
                    &aor,
                    &epid,
                    &dir,
                    &ua,
                    &mut ntlm,
                    uses_kerberos.then_some(
                        &mut kerberos as &mut commscraft_client::directory::HttpKerberos<'_>,
                    ),
                    &mut log,
                ) {
                    Ok(days) => {
                        out.notice(
                            NoticeKind::Info,
                            format!("user certificate received (valid for {days} more days)"),
                        );
                        more.extend(self.engine.start(now()));
                    }
                    Err(e) => return Some(Err(Ended::Failed(format!("TLS-DSK: {e}")))),
                }
            }
            E::Provisioned(c) => {
                // Issue #212: the server cannot switch media encryption off.
                if calls::plaintext_refused(c.av_encryption) {
                    out.notice(
                        NoticeKind::Warning,
                        String::from(
                            "the server provisions calls without encryption; they stay encrypted and may fail",
                        ),
                    );
                }
                // The offline address book: the cached copy at once, then brought up to date
                // in the background (as the Windows client uses its local copy at once).
                if self.address_book.is_none() {
                    if let Some(today) = commscraft_client::address_book::abs_today(now()) {
                        self.address_book = commscraft_client::address_book::cached(
                            self.engine.aor(),
                            &self.trust,
                            &c,
                            today,
                        )
                        .map(Box::new);
                    }
                    if let Some(p) = &self.photos {
                        p.address_book(&c);
                    }
                }
                self.ask_provisioned_hosts(&c, out);
                self.services = Some(c);
                self.want_photos();
                if self.signed_in {
                    out.event(AppEvent::Capabilities(self.capabilities()));
                }
                more.extend(self.rooms_at_sign_in());
            }
            E::ChatRooms(x) => more.extend(self.rooms_event(x, out)),
            E::RoomNotSent { room, status } => out.event(AppEvent::RoomNotSent { room, status }),
            E::ContactList(l) => {
                trace_line(&format!(
                    "contact list: {} contacts, groups {:?}",
                    l.contacts.len(),
                    l.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>()
                ));
                // Diagnosis (I-15): which contacts are expected, to compare with the presence
                // lines; whether the list names them only by the address.
                if verbose() {
                    for c in &l.contacts {
                        let named = !c.name.trim().is_empty()
                            && c.name != c.uri
                            && c.name != c.uri.trim_start_matches("sip:");
                        eprintln!(
                            "contact: {} name {}",
                            c.uri,
                            if named { "yes" } else { "address only" }
                        );
                    }
                }
                // A list the server marks as migrated to Exchange is its copy ([MS-OXWSCOS],
                // interop: the server still sends it); changes and their identifiers come from
                // Exchange, so the list is read there – and kept in Exchange's numbering.
                if self.exchange_lists > 0 {
                    self.exchange_lists -= 1;
                } else if l.ucs_mode.as_deref() == Some("migrated") {
                    if let Some(p) = &self.photos {
                        p.contacts(None);
                    }
                }
                let list = contacts_of(&l);
                out.event(AppEvent::DistributionGroups(distribution_groups_of(&l)));
                out.event(AppEvent::GroupOrder(
                    l.groups
                        .iter()
                        .filter_map(|g| match pres::group_extension(&g.external) {
                            pres::GroupExtension::Plain if g.name != "~" => Some(g.name.clone()),
                            pres::GroupExtension::Distribution { email } => {
                                Some(format!("dg:{email}"))
                            }
                            _ => None,
                        })
                        .collect(),
                ));
                out.event(AppEvent::Groups(
                    l.groups
                        .iter()
                        .filter(|g| {
                            g.name != "~"
                                && pres::group_extension(&g.external) == pres::GroupExtension::Plain
                        })
                        .map(|g| g.name.clone())
                        .collect(),
                ));
                self.contact_list = Some(l.clone());
                self.contact_uris = list.iter().map(|c| c.uri.clone()).take(2000).collect();
                out.event(AppEvent::Contacts(list));
                self.want_photos();
            }
            // Function 11: the list lives in Exchange – read it there (EX-04/EX-05).
            E::ContactsInExchange => match &self.photos {
                Some(p) => p.contacts(None),
                None => out.notice(
                    NoticeKind::Info,
                    "the contact list is kept in Exchange, which is not reachable",
                ),
            },
            E::Presence(p) => {
                // Diagnosis of "presence unknown" (I-15): what the server computed for this
                // contact – availability, activity, whether a name came (no note
                // text, no name text).
                if verbose() {
                    eprintln!(
                        "presence: {}: availability {} activity {} name {}",
                        p.uri,
                        p.availability.map_or("none".into(), |a| a.to_string()),
                        p.activity.as_deref().unwrap_or("none"),
                        if p.display_name.is_some() {
                            "yes"
                        } else {
                            "no"
                        },
                    );
                }
                if let Some(n) = &p.photo_note {
                    if std::env::var_os("COMMSCRAFT_VERBOSE").is_some() {
                        eprintln!("presence: {}: contactCard photo: {n}", p.uri);
                    }
                }
                // An Exchange photo source published in a contactCard (PR-36, KB4484501): the
                // photo thread may use its EWS endpoint when Autodiscover finds none.
                if let (Some(ph), Some(photos)) = (&p.exchange_photo, &self.photos) {
                    let own = self
                        .engine
                        .aor()
                        .rsplit('@')
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    let host = commscraft_url::parse_https(&ph.ews_url).map(|u| u.host);
                    // Only a contact of the user's own SIP domain may name the Exchange server
                    // (its presence comes from the own pool); external contacts' addresses are
                    // never used – the sign-in would go to them.
                    let colleague = same_organisation(&p.uri, &own);
                    match host {
                        Some(h) if colleague => {
                            if commscraft_url::in_domain(&h, &own) || self.trust.trusts(&h) {
                                if self.ews_hints.len() < 8 && !self.ews_hints.contains(&ph.ews_url)
                                {
                                    self.ews_hints.push(ph.ews_url.clone());
                                    photos.ews_hint(&ph.ews_url);
                                    // Exchange may be reachable through this endpoint: the
                                    // appointments not loaded yet are asked for at once.
                                    if !self.calendar_ok {
                                        self.calendar_next = None;
                                    }
                                }
                            } else {
                                // Outside the SIP domain and not agreed to yet: the user is
                                // asked once, as the Windows client asks (issue #313); the
                                // endpoint waits for the answer.
                                let domain = h.clone();
                                if self.trust_pending.len() < 8
                                    && !self.trust_pending.iter().any(|(_, u)| u == &ph.ews_url)
                                {
                                    self.trust_pending
                                        .push((domain.clone(), ph.ews_url.clone()));
                                }
                                if !self.trust_asked.contains(&domain) && self.trust_asked.len() < 8
                                {
                                    self.trust_asked.push(domain.clone());
                                    self.trust_queue.push((domain, h.clone(), false));
                                    self.ask_trust(out);
                                }
                            }
                        }
                        Some(h) if verbose() => {
                            eprintln!(
                                "ignoring the Exchange server {h} named by the external contact {}",
                                p.uri
                            );
                        }
                        _ => {}
                    }
                }
                out.event(AppEvent::LastActive {
                    uri: p.uri.clone(),
                    at: p.last_active,
                });
                out.event(AppEvent::Location {
                    uri: p.uri.clone(),
                    location: p.location.clone().unwrap_or_default(),
                });
                if p.device.is_some() || p.video.is_some() {
                    out.event(AppEvent::DeviceInfo {
                        uri: p.uri.clone(),
                        mobile: p.device.as_deref().map(|d| d == "mobile"),
                        video: p.video,
                    });
                }
                // Our own name as the server publishes it in our contact card (I-18): until it
                // comes, the address's user part stands in.
                if p.uri == self.engine.aor() {
                    if let Some(n) = p
                        .display_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|n| !n.is_empty() && *n != self.profile.name)
                    {
                        self.profile.name = n.to_string();
                        out.event(AppEvent::OwnName(self.profile.name.clone()));
                    }
                }
                out.event(AppEvent::OutOfOffice {
                    uri: p.uri.clone(),
                    oof: p.note_is_oof && p.note.as_deref().is_some_and(|n| !n.trim().is_empty()),
                });
                out.event(AppEvent::Presence {
                    presence: p
                        .availability
                        .map(|a| presence_of(a, p.activity.as_deref())),
                    note: p.note.clone().unwrap_or_default(),
                    name: p.display_name.clone(),
                    uri: p.uri,
                })
            }
            E::PresenceUnavailable { uri, state } => {
                // Diagnosis of "presence unknown" (I-15): the server ended or refused the
                // subscription of this contact.
                if verbose() {
                    eprintln!("presence: {uri}: subscription {state} – shown as unknown");
                }
                out.event(AppEvent::Presence {
                    uri,
                    presence: Some(Presence::Unknown),
                    note: String::new(),
                    name: None,
                })
            }
            E::OwnStatus(s) => out.event(AppEvent::OwnPresence(presence_of(
                s.availability(),
                s.activity(),
            ))),
            E::OwnStatusFailed(code) => {
                out.notice(NoticeKind::Error, format!("status not changed ({code})"))
            }
            E::ConversationStarted {
                conversation,
                peer,
                incoming,
            } => {
                // The options: a stranger – outside the own domain and not a contact – is not
                // taken; the conversation ends before it is shown.
                if incoming
                    && self.block_strangers
                    && !self.groups.contains(&conversation)
                    && !is_conference_uri(&peer)
                    && self.is_stranger(&peer)
                {
                    trace_line("a conversation from a stranger was declined (options)");
                    more.extend(
                        self.engine
                            .command(C::EndConversation { conversation }, now()),
                    );
                    return None;
                }
                let name = self.contact_name(&peer);
                history_participant(
                    self.transcripts.entry(conversation).or_default(),
                    &peer,
                    name.as_deref(),
                );
                if self.groups.contains(&conversation) || is_conference_uri(&peer) {
                    self.groups.insert(conversation);
                    out.event(AppEvent::GroupStarted {
                        session: conversation,
                        title: self.group_title(conversation),
                    });
                } else {
                    self.want_photo(&peer);
                    out.event(AppEvent::ConversationStarted {
                        session: conversation,
                        peer,
                        incoming,
                    });
                }
            }
            E::ConversationFailed {
                conversation,
                status,
            } => {
                if let Some(key) = self.queue_for_mail(conversation, status) {
                    out.event(AppEvent::OfflineQueued { key });
                    return None;
                }
                match self.opened.remove(&conversation) {
                    Some(key) => out.event(AppEvent::OpeningFailed { key, status }),
                    None => out.event(AppEvent::ConversationFailed {
                        session: conversation,
                        status,
                    }),
                }
            }
            E::Text {
                conversation,
                sender,
                text,
                spans,
                urgent,
            } => {
                if self.alert_sounds() {
                    self.cues.notify(now_ms());
                }
                let who = sender.clone().unwrap_or_default();
                let name = self.contact_name(&who);
                let entry = self.transcripts.entry(conversation).or_default();
                if !who.is_empty() {
                    history_participant(entry, &who, name.as_deref());
                }
                entry.add_line(commscraft_ews::history::Line {
                    time: t,
                    sender: name.unwrap_or_else(|| who.trim_start_matches("sip:").to_string()),
                    text: text.clone(),
                });
                out.event(AppEvent::Text {
                    session: conversation,
                    sender,
                    text,
                    runs: spans
                        .into_iter()
                        .map(|s| commscraft_ui::model::TextRun {
                            text: s.text,
                            bold: s.bold,
                            italic: s.italic,
                            underline: s.underline,
                            strike: s.strike,
                            color: s.color,
                        })
                        .collect(),
                    at: t,
                    urgent,
                })
            }
            E::Typing {
                conversation,
                typing,
            } => {
                trace_line(&format!("typing in conversation {conversation}: {typing}"));
                out.event(AppEvent::Typing {
                    session: conversation,
                    typing,
                })
            }
            E::Delivered { conversation } => out.event(AppEvent::Delivered {
                session: conversation,
            }),
            E::NotDelivered {
                conversation,
                status,
            } => out.event(AppEvent::NotDelivered {
                session: conversation,
                status,
            }),
            E::NotDeliveredTo {
                conversation,
                recipient,
                status,
            } => out.event(AppEvent::NotDeliveredTo {
                session: conversation,
                recipient,
                status,
            }),
            // An end-to-end meeting's content goes only through its group, never in clear.
            E::MeetingContent { conversation, .. }
                if self.e2ee_content.contains_key(&conversation) => {}
            E::MeetingContent {
                conversation,
                connection,
            } => {
                self.stop_content(conversation);
                out.event(AppEvent::ContentConnecting {
                    session: conversation,
                });
                let h = meeting_content::spawn(
                    conversation,
                    connection,
                    self.tls.clone(),
                    self.content_tx.clone(),
                );
                self.content.insert(conversation, (h, BTreeMap::new()));
            }
            E::ConversationEnded { conversation } => {
                self.e2ee_content.remove(&conversation);
                self.started_with.remove(&conversation);
                self.meeting_choice.remove(&conversation);
                self.recorded.remove(&conversation);
                // Function 49: the finished conversation into the Conversation History folder,
                // as the server's policy says, else as the user chose.
                if let Some(tr) = self.transcripts.remove(&conversation) {
                    let wanted = self
                        .services
                        .as_deref()
                        .and_then(|c| c.im_auto_archiving)
                        .unwrap_or(self.save_history);
                    if let (true, Some(p)) = (wanted && !tr.lines.is_empty(), &self.photos) {
                        p.save_history(tr);
                    }
                }
                self.stop_content(conversation);
                self.opened.remove(&conversation);
                self.keys.retain(|_, v| *v != conversation);
                out.event(AppEvent::ConversationEnded {
                    session: conversation,
                })
            }
            E::ConferenceRecording {
                conversation,
                recording,
            } => match self.conf_call.get(&conversation).copied() {
                Some(call) => {
                    if recording {
                        self.recorded.insert(conversation);
                    } else {
                        self.recorded.remove(&conversation);
                    }
                    self.to_media(call, calls::ToMedia::Record(recording))
                }
                None if recording => {
                    out.notice(NoticeKind::Warning, "join the meeting's audio to record it")
                }
                None => {}
            },
            E::Participants {
                conversation,
                participants,
            } => {
                let own = self.engine.aor().to_string();
                // A forwarding unit names each participant's audio: volumes follow its SSRC.
                let known: BTreeMap<String, u32> = participants
                    .iter()
                    .filter_map(|p| p.audio_ssrc().map(|s| (p.uri.to_ascii_lowercase(), s)))
                    .collect();
                let before = self.audio_ssrcs.insert(conversation, known.clone());
                if let Some(call) = self.conf_call.get(&conversation).copied() {
                    for (uri, ssrc) in &known {
                        let changed = before.as_ref().is_none_or(|b| b.get(uri) != Some(ssrc));
                        if let (true, Some(&percent)) =
                            (changed, self.volumes.get(&(conversation, uri.clone())))
                        {
                            self.to_media(
                                call,
                                calls::ToMedia::SourceVolume {
                                    ssrc: *ssrc,
                                    percent,
                                },
                            );
                        }
                    }
                }
                // Our display name as the conference knows it.
                if let Some(n) = participants
                    .iter()
                    .find(|p| p.uri == own)
                    .and_then(|p| p.name.clone())
                    .filter(|n| !n.trim().is_empty() && *n != self.profile.name)
                {
                    self.profile.name = n;
                    out.event(AppEvent::OwnName(self.profile.name.clone()));
                }
                let others: Vec<String> = participants
                    .iter()
                    .filter(|p| p.uri != own && p.in_chat())
                    .map(|p| {
                        p.name
                            .clone()
                            .unwrap_or_else(|| p.uri.trim_start_matches("sip:").to_string())
                    })
                    .take(3)
                    .collect();
                if !others.is_empty() {
                    self.group_titles.insert(conversation, others.join(", "));
                }
                self.groups.insert(conversation);
                out.event(AppEvent::GroupStarted {
                    session: conversation,
                    title: self.group_title(conversation),
                });
                if let Some(focus) = self.engine.conference_focus(conversation) {
                    out.event(AppEvent::ConferenceFocus {
                        session: conversation,
                        focus,
                    });
                }
                // CA-13: the others that send video are the candidates for the meeting video.
                let me = self.engine.own_aor().to_ascii_lowercase();
                let candidates: Vec<u32> = participants
                    .iter()
                    .filter(|p| p.uri.to_ascii_lowercase() != me)
                    .filter_map(|p| p.video_source())
                    .take(64)
                    .collect();
                self.v.video_candidates.insert(conversation, candidates);
                let uris: BTreeMap<u32, String> = participants
                    .iter()
                    .filter(|p| p.uri.to_ascii_lowercase() != me)
                    .filter_map(|p| p.video_source().map(|m| (m, p.uri.clone())))
                    .take(64)
                    .collect();
                self.v.video_uris.insert(conversation, uris);
                self.watch_meeting_video(conversation);
                self.fill_video_slots(conversation, out);
                // Function 43: who shares, and whether as video (its source) or a window.
                let sharer = participants
                    .iter()
                    .find(|p| p.endpoints.iter().any(|e| e.sharing == Some(true)));
                match sharer.and_then(|p| p.endpoints.iter().find_map(|e| e.screen_source)) {
                    Some(msi) => {
                        if self.v.screen_source.insert(conversation, msi) != Some(msi) {
                            // CA-13: the screen being viewed follows the new source.
                            if let Some(h) = self
                                .v
                                .conf_viewing
                                .get(&conversation)
                                .and_then(|vid| self.v.handles.get(vid))
                            {
                                let _ = h.tx.send(video_call::ToVideo::Source(msi));
                            }
                        }
                    }
                    None => {
                        self.v.screen_source.remove(&conversation);
                    }
                }
                let sharer_name = sharer.map(|p| p.name.clone().unwrap_or_else(|| p.uri.clone()));
                if sharer_name.is_some() {
                    self.v.sharing.insert(conversation);
                } else {
                    self.v.sharing.remove(&conversation);
                }
                out.event(AppEvent::ConferenceSharing {
                    session: conversation,
                    sharer: sharer_name,
                });
                out.event(AppEvent::Participants {
                    session: conversation,
                    participants: participants
                        .iter()
                        .map(|p| Participant {
                            uri: p.uri.clone(),
                            name: p.name.clone().unwrap_or_default(),
                            presenter: p.roles.iter().any(|r| r == "presenter"),
                            waiting: p.waiting(),
                            muted: p.audio_muted(),
                            in_chat: p.in_chat(),
                            video: p.video_source().is_some(),
                            sharing: p.endpoints.iter().any(|e| e.sharing == Some(true)),
                            recording: p.endpoints.iter().any(|e| e.recording),
                            volume: p.audio_ssrc().map(|_| {
                                self.volumes
                                    .get(&(conversation, p.uri.to_ascii_lowercase()))
                                    .copied()
                                    .unwrap_or(100)
                            }),
                        })
                        .collect(),
                });
            }
            // As the Windows client (interop, observed in the lab): an invitation to a chat without
            // audio is joined at once and its conversation appears; one with audio is asked.
            E::ConferenceInvitation { from, invitation } if invitation.im && !invitation.audio => {
                if self.alert_sounds() {
                    self.cues.notify(now_ms());
                }
                trace_line(&format!("chat invitation from {from} joined"));
                let id = self.engine.next_conversation_id();
                self.groups.insert(id);
                more.extend(self.engine.command(
                    C::JoinConference {
                        focus: invitation.focus,
                    },
                    now(),
                ));
            }
            E::ConferenceInvitation { from, invitation } => {
                if self.alert_sounds() {
                    self.cues.notify(now_ms());
                }
                out.notice(
                    NoticeKind::Info,
                    format!(
                        "{} invites you to a meeting (Meetings)",
                        from.trim_start_matches("sip:")
                    ),
                );
                out.event(AppEvent::Invitation(commscraft_ui::model::Invitation {
                    from,
                    focus: invitation.focus,
                    subject: invitation.subject.unwrap_or_default(),
                }))
            }
            // CS-11: a meeting that takes a single application offers windows only.
            E::SharingLimits { conversation, caps } => {
                out.event(AppEvent::SharingLimits {
                    session: conversation,
                    window_only: caps.window_only(),
                });
            }
            E::MeetingSettings {
                conversation,
                settings,
            } => {
                use commscraft_conf::schedule::Admission as Ad;
                use commscraft_ui::model::{MeetingAccess as M, Presenters as P};
                let autopromote = settings.autopromote.unwrap_or(0);
                out.event(AppEvent::MeetingSettings {
                    session: conversation,
                    view: commscraft_ui::model::MeetingView {
                        locked: settings.locked.unwrap_or(false),
                        access: match settings.admission {
                            Some(Ad::ClosedAuthenticated) => M::Invited,
                            Some(Ad::Anonymous) => M::Anyone,
                            _ => M::Organisation,
                        },
                        presenters: if autopromote & commscraft_conf::AUTOPROMOTE_EVERYONE != 0 {
                            P::Everyone
                        } else if autopromote & commscraft_conf::AUTOPROMOTE_COMPANY != 0 {
                            P::Organisation
                        } else {
                            P::Nobody
                        },
                        phone_bypass: settings.pstn_lobby_bypass.unwrap_or(false),
                        announcements: settings.announcements.unwrap_or(false),
                    },
                })
            }
            E::ConferenceLobby { waiting: true, .. } => out.notice(
                NoticeKind::Info,
                "waiting in the lobby until a presenter admits you",
            ),
            E::Meetings(list) => {
                trace_line(&format!("meetings: {}", list.len()));
                // The list names IDs only; the details bring subject, expiry and link.
                for m in list.iter().take(MEETING_DETAILS) {
                    more.extend(self.engine.command(
                        C::ShowMeeting {
                            conference_id: m.conference_id.clone(),
                        },
                        now(),
                    ));
                }
                out.event(AppEvent::Meetings(
                    list.iter().filter_map(meeting_of).collect(),
                ))
            }
            // A new or changed meeting: join it if asked (meet now); the list is read again.
            E::MeetingScheduled(m) => {
                if let (true, Some(focus)) = (std::mem::take(&mut self.join_scheduled), &m.focus) {
                    more.extend(self.engine.command(
                        C::JoinConference {
                            focus: focus.clone(),
                        },
                        now(),
                    ));
                }
                more.extend(self.engine.command(
                    C::ListMeetings {
                        static_meetings: m.static_meeting,
                    },
                    now(),
                ));
            }
            // The own static meeting; its details bring the link.
            E::StaticMeeting(m) => {
                if let Some(m) = &m {
                    more.extend(self.engine.command(
                        C::ShowMeeting {
                            conference_id: m.conference_id.clone(),
                        },
                        now(),
                    ));
                }
                out.event(AppEvent::StaticMeeting(m.as_deref().and_then(meeting_of)))
            }
            // Only the dial-in numbers were read from it (no telephony).
            E::ConferencingCapabilities(_) => {}
            E::MeetingDetails(m) => {
                trace_line(&format!(
                    "meeting details: {} subject {} expiry {} link {}",
                    m.conference_id,
                    m.subject.is_some(),
                    m.expiry.is_some(),
                    m.join_url.is_some()
                ));
                if let Some(m) = meeting_of_details(&m) {
                    out.event(AppEvent::MeetingDetails(m));
                }
            }
            E::MeetingCancelled { conference_id } => {
                out.event(AppEvent::MeetingCancelled(conference_id))
            }
            // The viewing call of a meeting's shared screen or window (function 43).
            E::ConferenceScreen { conversation, call } => {
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: String::new(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::ConferenceCall {
                    id: call,
                    session: conversation,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                self.outgoing.insert(call);
                self.v.viewing.insert(call);
                if let Some((rid, h)) = self.v.conf_rdp.remove(&conversation) {
                    self.v.rdp.insert(call, h);
                    self.v.rdp_call_of.insert(rid, call);
                } else if let Some(vid) = self.v.conf_screen_video.remove(&conversation) {
                    self.v.of_call.insert(call, vid);
                    self.v.conf_viewing.insert(conversation, vid);
                    // CA-13: ask the MCU for the sharer's stream.
                    if let (Some(msi), Some(h)) = (
                        self.v.screen_source.get(&conversation),
                        self.v.handles.get(&vid),
                    ) {
                        let _ = h.tx.send(video_call::ToVideo::Source(*msi));
                    }
                }
            }
            // Our screen in a meeting: a call of its own (its own small window with "stop
            // presenting"), not on the meeting's stage.
            E::ConferenceShare { conversation, call } => {
                if let Some(id) = self.v.conf_rdp_share.remove(&conversation) {
                    // Over RDP: the sharing bar offers control as in a 1:1 share.
                    self.v.rdp_share_call.insert(id, call);
                    self.v.share_control.insert(call, ShareControl::default());
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: String::new(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::CallKind {
                        id: call,
                        kind: CallKind::Sharing,
                    });
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(ShareControl::default()),
                    });
                } else if let Some(vid) = self.v.conf_share_video.remove(&conversation) {
                    self.v.of_call.insert(call, vid);
                    self.v.own_shares.insert(call);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: String::new(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::CallKind {
                        id: call,
                        kind: CallKind::Sharing,
                    });
                }
            }
            E::ConferenceAudio { conversation, call } => {
                trace_line(&format!(
                    "meeting audio: conversation {conversation} call {call} media {}",
                    self.media_of_call.contains_key(&call)
                ));
            }
            E::IncomingCall { call, from } => {
                if self.sounds {
                    self.cues.start_ring(call);
                }
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: from,
                    incoming: true,
                    at: t,
                });
                // RE-72 / AE-38: meant for someone else, or a delegate calling for someone.
                if let Some(c) = self.engine.caller(call) {
                    if c.acting_for.is_some() || c.on_behalf_of.is_some() {
                        out.event(AppEvent::CallFor {
                            id: call,
                            meant_for: c.on_behalf_of.clone(),
                            acting_for: c.acting_for.clone(),
                        });
                    }
                }
                if self.engine.incoming_video(call) {
                    out.event(AppEvent::CallOffersVideo { id: call });
                } else {
                    // SD-51: prepare the media now and answer early, so the connectivity checks
                    // run while it rings.
                    let id = self.spawn_media(None, Some(call));
                    self.early_in.insert(id, call);
                }
            }
            E::CallVideo { call, video } => {
                self.to_video(
                    call,
                    video_call::ToVideo::Start {
                        video,
                        controlling: self.outgoing.contains(&call),
                    },
                );
                if self.v.own_shares.remove(&call) {
                    // Our share was answered: connected; the window shows no video of theirs.
                    out.event(AppEvent::CallConnected { id: call, at: t });
                } else if self.v.of_call.contains_key(&call) {
                    if self.v.viewing.remove(&call) {
                        out.event(AppEvent::CallConnected { id: call, at: t });
                    }
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Window,
                    });
                }
            }
            // PL-50: a freeze comes only from an MCU – ignored in 1:1 calls.
            // The other side adds video (as the Windows client's camera button): taken with a
            // video stream of ours (receiving only without a camera).
            E::CallVideoOffered { call } => {
                if self.v.of_call.contains_key(&call) {
                    more.extend(self.engine.command(C::DeclineCallVideo { call }, t));
                } else {
                    let vid = self.spawn_video(None, true, false);
                    self.v.pending_accept.insert(vid, call);
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Starting,
                    });
                }
            }
            E::CallVideoControl { call, control } => {
                // PL-50: a freeze comes only from an MCU – followed in meetings only.
                let in_meeting = self
                    .v
                    .of_call
                    .get(&call)
                    .is_some_and(|v| self.v.conf_video.values().any(|(w, _)| w == v));
                if in_meeting || control != commscraft_session::media_control::VideoControl::Freeze
                {
                    self.to_video(call, video_call::ToVideo::Control(control));
                }
            }
            E::ScreenRdp {
                call,
                rdp,
                controlling,
            } => {
                if let Some(h) = self.v.rdp.get(&call) {
                    let _ = h.tx.send(rdp_call::ToRdp::Start { rdp, controlling });
                    if self.v.viewing.remove(&call) {
                        out.event(AppEvent::CallConnected { id: call, at: t });
                    }
                } else if let Some(h) = self.share_of_call(call) {
                    // Our screen over RDP was answered: the viewer's session starts (beside the
                    // video, the video's answer connected the call).
                    let _ = h.tx.send(rdp_share_call::ToShare::Start { rdp });
                    if !self.v.hybrid_calls.contains(&call) {
                        out.event(AppEvent::CallConnected { id: call, at: t });
                    }
                }
            }
            E::ScreenToRdp { call } => {
                // The viewer has control and switched the call to RDP: the video ends, the
                // picture goes over RDP.
                self.v.hybrid_calls.remove(&call);
                if let Some(h) = self
                    .v
                    .of_call
                    .remove(&call)
                    .and_then(|v| self.v.handles.remove(&v))
                {
                    let _ = h.tx.send(video_call::ToVideo::Stop);
                }
                if let Some(h) = self.share_of_call(call) {
                    let _ = h.tx.send(rdp_share_call::ToShare::Resume);
                }
            }
            E::ScreenRdpRefused { call } => {
                // The viewer watches the video only: no control, no sharing bar.
                self.v.hybrid_calls.remove(&call);
                if let Some(id) = self
                    .v
                    .rdp_share_call
                    .iter()
                    .find(|(_, c)| **c == call)
                    .map(|(id, _)| *id)
                {
                    self.v.rdp_share_call.remove(&id);
                    if let Some(h) = self.v.rdp_shares.remove(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                    }
                }
                self.v.share_control.remove(&call);
                out.event(AppEvent::ShareControl { call, state: None });
                out.notice(
                    NoticeKind::Info,
                    "the viewer can only watch: it cannot ask for control",
                );
            }
            E::CallRinging { call } => out.event(AppEvent::CallRinging { id: call }),
            E::CallAnswered {
                call,
                media,
                continues_early,
            } => {
                self.cues.stop_ring(call);
                out.event(AppEvent::CallConnected { id: call, at: t });
                let m = if continues_early {
                    calls::ToMedia::Confirm(media)
                } else {
                    calls::ToMedia::Start {
                        media,
                        controlling: self.outgoing.contains(&call),
                        early: false,
                    }
                };
                self.to_media(call, m);
                more.extend(self.meeting_call_answered(call, out));
            }
            E::CallEarlyMedia { call, media } => self.to_media(
                call,
                calls::ToMedia::Start {
                    media,
                    controlling: true,
                    early: true,
                },
            ),
            E::CallEarlyAnswered { call, media } => self.to_media(
                call,
                calls::ToMedia::Start {
                    media,
                    controlling: false,
                    early: true,
                },
            ),
            E::CallEarlyMediaEnded { call } => self.to_media(call, calls::ToMedia::EndEarly),
            E::CallUpdated { call, media } => self.to_media(call, calls::ToMedia::Update(media)),
            E::ConferenceMediaLost { conversation, call } => {
                self.media_lost.insert(call, conversation);
            }
            E::CallEnded { call, status } => {
                // The meeting's media server was lost (the engine reported it, at most once a
                // minute): its audio is joined again, and its video if the camera was on (the
                // client never turns it on by itself). Otherwise the user's choices for the
                // meeting's call end with it.
                let rejoin = match self.media_lost.remove(&call) {
                    Some(conv) => {
                        let off = self.meeting_choice.get(&conv).is_some_and(|c| c.video_off);
                        Some((conv, self.v.of_call.contains_key(&call) && !off))
                    }
                    None => {
                        if let Some(conv) = self.meeting_of_call(call) {
                            self.meeting_choice.remove(&conv);
                        }
                        None
                    }
                };
                if let Some(h) = self
                    .files
                    .of_call
                    .get(&call)
                    .and_then(|i| self.files.handles.get(i))
                {
                    let _ = h.tx.send(file_call::ToFile::Stop);
                }
                self.v.own_shares.remove(&call);
                self.early_ready.remove(&call);
                let unused: Vec<u32> = self
                    .early_in
                    .iter()
                    .filter(|(_, &c)| c == call)
                    .map(|(&m, _)| m)
                    .collect();
                for m in unused {
                    self.early_in.remove(&m);
                    if let Some(h) = self.media.remove(&m) {
                        let _ = h.tx.send(calls::ToMedia::Stop);
                    }
                }
                out.event(AppEvent::QualityRating(self.engine.quality_service()));
                if let Some(vid) = self.v.of_call.get(&call).copied() {
                    self.v.conf_video.retain(|_, (v, _)| *v != vid);
                }
                self.cues.stop_ring(call);
                self.stop_video(call);
                if let Some(id) = self.media_of_call.remove(&call) {
                    if let Some(h) = self.media.remove(&id) {
                        let _ = h.tx.send(calls::ToMedia::Stop);
                        // The stopped media sends its figures once: the quality report then.
                        if self.ended_media.len() >= 16 {
                            self.ended_media.pop_first();
                        }
                        self.ended_media.insert(id, call);
                    }
                }
                self.outgoing.remove(&call);
                out.event(AppEvent::CallEnded {
                    id: call,
                    status,
                    at: t,
                });
                if let Some((conversation, video)) = rejoin {
                    self.conf_call.remove(&conversation);
                    out.notice(
                        NoticeKind::Info,
                        "the meeting's media server was lost – joining the meeting again",
                    );
                    let (aid, bwm) = self.spawn_meeting_media(conversation);
                    self.pending_conf.insert(aid, conversation);
                    if video {
                        let vid = self.spawn_meeting_video(conversation, bwm);
                        self.v.for_audio.insert(aid, vid);
                    }
                }
            }
            E::TransferResult { call, status } => {
                if (200..300).contains(&status) {
                    out.notice(NoticeKind::Info, "the call was transferred");
                } else {
                    out.notice(
                        NoticeKind::Error,
                        format!("transfer of the call failed ({status}); the call stays"),
                    );
                }
                let _ = call;
            }
            // Issue #67: a transfer to a person of the own SIP domain is followed as in the
            // Windows client; a phone number or another domain is declined (no telephony, and
            // nobody unexpected is called).
            E::TransferRequested { call, to }
                if commscraft_client::transfer::auto_follow(&to, self.engine.aor()) =>
            {
                let id = self.spawn_media(Some(&to), None);
                self.pending_transfer.insert(id, (call, to));
            }
            E::TransferRequested { call, to } => {
                out.notice(
                    NoticeKind::Info,
                    format!("the other side wanted to transfer the call to {to}; declined (only people of your own domain are connected)"),
                );
                more.extend(self.engine.command(C::DeclineTransfer { call }, t));
            }
            E::IncomingScreenShare { call, from, rdp } => {
                if self.sounds {
                    self.cues.start_ring(call);
                }
                self.v.screen_offers.insert(call, rdp);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: from,
                    incoming: true,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Screen,
                });
            }
            E::Relationships(list) => {
                use commscraft_ui::model::Relation as R;
                let list = list
                    .into_iter()
                    .map(|(r, users)| {
                        let r = match r {
                            pres::Relationship::External => R::External,
                            pres::Relationship::Colleagues => R::Colleagues,
                            pres::Relationship::Workgroup => R::Workgroup,
                            pres::Relationship::Family => R::Family,
                            pres::Relationship::Blocked => R::Blocked,
                        };
                        (r, users)
                    })
                    .collect();
                out.event(AppEvent::Relationships(list));
            }
            E::Delegators(list) => out.event(AppEvent::Delegators(list)),
            E::Delegates(list) => {
                self.delegate_list = list.clone();
                out.event(AppEvent::Delegates(list));
            }
            E::Forwarding(f) => {
                out.event(AppEvent::Forwarding(commscraft_ui::model::CallForwarding {
                    forward_to: f.forward_to.clone(),
                    immediate: f.immediate,
                    ring_seconds: f.ring_seconds,
                    simultaneous_ring: f.simultaneous_ring.clone(),
                    work_hours: f.work_hours,
                    team: f.team.clone(),
                    team_ring: f.team_ring,
                    delegate_ring: f.delegate_ring,
                    skip_primary: f.skip_primary,
                    user_seconds: f.user_seconds,
                }));
                self.routing = f;
            }
            E::NewSubscriber { uri, name } => {
                // Their presence and contact card, as for a contact: the view shows the status,
                // and the name from the card (the subscription skips addresses already watched).
                more.extend(self.engine.command(
                    C::WatchPresence {
                        uris: vec![uri.clone()],
                    },
                    now(),
                ));
                out.event(AppEvent::NewSubscriber(commscraft_ui::model::Subscriber {
                    uri,
                    name,
                    presence: commscraft_ui::model::Presence::Unknown,
                }))
            }
            E::Diagnostic {
                method,
                status,
                diagnostic,
            } => {
                let why = commscraft_ocer::explain(diagnostic.id)
                    .map(str::to_string)
                    .or(diagnostic.reason)
                    .unwrap_or_default();
                out.notice(NoticeKind::Warning, format!("{method} {status}: {why}"));
            }
            E::IncomingFile {
                call,
                from,
                file,
                request,
            } => {
                // The data stream is answered at once (as the Windows client does); the user
                // decides in the conversation.
                let id = self.next_id();
                let dir =
                    file_call::download_folder().unwrap_or_else(|| std::path::PathBuf::from("."));
                out.event(AppEvent::FileOffered {
                    id,
                    peer: from,
                    name: file_call::safe_name(&file.name),
                    size: file.size,
                    incoming: true,
                    at: t,
                });
                let h = file_call::spawn(
                    id,
                    self.local_ip,
                    self.engine.own_aor().to_string(),
                    file,
                    file_call::Role::Receive(dir, request),
                    self.files.tx.clone(),
                );
                self.files.handles.insert(id, h);
                self.files.call_of.insert(id, call);
                self.files.of_call.insert(call, id);
            }
            E::FileData {
                call,
                data,
                controlling,
            } => {
                if let Some(h) = self
                    .files
                    .of_call
                    .get(&call)
                    .and_then(|i| self.files.handles.get(i))
                {
                    let _ = h.tx.send(file_call::ToFile::Start { data, controlling });
                }
            }
            E::FileControl { call, message } => {
                if let Some(h) = self
                    .files
                    .of_call
                    .get(&call)
                    .and_then(|i| self.files.handles.get(i))
                {
                    let _ = h.tx.send(file_call::ToFile::Control(message));
                }
            }
            E::Notice(n) => out.notice(NoticeKind::Info, n),
            E::E2eeMemberChanged(m) => {
                let aor = self.engine.aor().to_string();
                let saved = commscraft_e2ee::store::Member::decode(&m.0)
                    .map_err(|e| e.to_string())
                    .and_then(|member| {
                        let dir = commscraft_client::e2ee_member::dir()
                            .ok_or_else(|| "no data directory".to_string())?;
                        commscraft_client::e2ee_member::save(
                            &commscraft_client::e2ee_member::path_in(&dir, &aor),
                            &member,
                        )
                    });
                if let Err(e) = saved {
                    out.notice(
                        NoticeKind::Info,
                        format!("end-to-end encryption: the key could not be stored ({e})"),
                    );
                }
            }
            E::E2eeKeys { conversation, keys } => {
                // Screen streams that ended take no more keys.
                let handles = &self.v.handles;
                self.v.e2ee_screens.retain(|v, _| handles.contains_key(v));
                let kept = self.e2ee_keys.entry(conversation).or_default();
                for k in keys {
                    if let Some(media) = self
                        .conf_call
                        .get(&conversation)
                        .and_then(|c| self.media_of_call.get(c))
                        .and_then(|m| self.media.get(m))
                    {
                        let _ = media
                            .tx
                            .send(calls::ToMedia::E2eeKey(Box::new(k.to_epoch_key())));
                    }
                    // SR-104: the meeting's video, running or still being set up.
                    let call = self.conf_call.get(&conversation).copied();
                    let mut videos: Vec<u32> = self
                        .v
                        .conf_video
                        .get(&conversation)
                        .map(|(vid, _)| *vid)
                        .into_iter()
                        .chain(call.and_then(|c| self.v.of_call.get(&c).copied()))
                        .chain(
                            self.v
                                .pending_add
                                .iter()
                                .filter(|(_, c)| Some(**c) == call)
                                .map(|(v, _)| *v),
                        )
                        .chain(
                            self.v
                                .for_audio
                                .iter()
                                .filter(|(a, _)| self.pending_conf.get(a) == Some(&conversation))
                                .map(|(_, v)| *v),
                        )
                        // Its shared screens, ours and those we view.
                        .chain(
                            self.v
                                .e2ee_screens
                                .iter()
                                .filter(|(_, c)| **c == conversation)
                                .map(|(v, _)| *v),
                        )
                        .collect();
                    videos.sort_unstable();
                    videos.dedup();
                    for vid in videos {
                        if let Some(h) = self.v.handles.get(&vid) {
                            let _ =
                                h.tx.send(video_call::ToVideo::E2eeKey(Box::new(k.to_epoch_key())));
                        }
                    }
                    if kept.len() >= 2 {
                        kept.remove(0);
                    }
                    kept.push(k);
                }
            }
            E::E2eeContent {
                conversation,
                from,
                data,
            } => {
                let changes = self
                    .e2ee_content
                    .get_mut(&conversation)
                    .and_then(|c| c.receive(&from, &data).ok());
                if let Some(changes) = changes {
                    self.e2ee_changes(conversation, changes, out);
                }
            }
            E::E2eeJoined {
                conversation,
                members,
            } => {
                // The content so far to the members this member added (one sender: the
                // committer that added them).
                let parts = self
                    .e2ee_content
                    .get(&conversation)
                    .map(|c| c.snapshot())
                    .unwrap_or_default();
                for data in parts {
                    more.extend(self.engine.command(
                        C::E2eeSend {
                            conversation,
                            data,
                            to: members.clone(),
                        },
                        now(),
                    ));
                }
            }
            E::E2ee {
                conversation,
                state,
            } => {
                if matches!(
                    state,
                    commscraft_session::E2eeState::Full | commscraft_session::E2eeState::Failed
                ) {
                    self.e2ee_keys.remove(&conversation);
                    if self.e2ee_content.remove(&conversation).is_some() {
                        out.event(AppEvent::ContentEnded {
                            session: conversation,
                            reason: "end-to-end encryption ended".into(),
                        });
                    }
                }
                if matches!(state, commscraft_session::E2eeState::Encrypted { .. })
                    && !self.e2ee_content.contains_key(&conversation)
                {
                    // No content server in an end-to-end meeting: a content connection of
                    // the meeting is closed, the group carries the content.
                    self.stop_content(conversation);
                    let (c, changes) = crate::e2ee_content::E2eeContent::new(self.engine.aor());
                    self.e2ee_content.insert(conversation, c);
                    out.event(AppEvent::ContentConnecting {
                        session: conversation,
                    });
                    self.e2ee_changes(conversation, changes, out);
                }
                if let commscraft_session::E2eeState::Encrypted {
                    welcomer: Some(w), ..
                } = &state
                {
                    if let Some(c) = self.e2ee_content.get_mut(&conversation) {
                        c.welcomed_by(w);
                    }
                }
                out.event(AppEvent::MeetingE2ee {
                    session: conversation,
                    state: e2ee_view(state),
                });
            }
            // Not shown by the desktop interface yet.
            _ => {}
        }
        None
    }
}
