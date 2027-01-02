//! What the interface asks for ([`ToWorker`]), turned into engine commands and thread messages.

use super::*;

impl Session {
    pub(super) fn command(&mut self, c: ToWorker, out: &Out) -> Vec<Output> {
        let t = now();
        match c {
            ToWorker::ResetStatus => self.engine.command(C::ResetStatus, t),
            ToWorker::SetDelegate { uri, add } if uri.starts_with("sip:") => {
                self.engine.command(C::SetDelegate { uri, add }, t)
            }
            ToWorker::SetDelegate { .. } => Vec::new(),
            ToWorker::CallOnBehalf { peer, boss } => {
                let id = self.spawn_media(Some(&peer), None);
                self.pending_on_behalf.insert(id, (peer, boss));
                Vec::new()
            }
            ToWorker::SetForwarding(f) => {
                // RE-50/RE-51: only SIP addresses (contacts), no phone numbers; the rest of
                // the server's rules (team, delegates) is kept.
                let sip = |t: Option<String>| t.filter(|t| t.starts_with("sip:"));
                let mut next = self.routing.clone();
                next.forward_to = sip(f.forward_to);
                next.immediate = f.immediate && next.forward_to.is_some();
                next.ring_seconds = f.ring_seconds.map(|s| s.clamp(5, 1200));
                next.simultaneous_ring = sip(f.simultaneous_ring);
                next.work_hours = f.work_hours;
                next.e911_active = false;
                // RE-71: the team call group from the contacts; the delegates ringing uses the
                // delegate list the server keeps (PR-21).
                next.team = f
                    .team
                    .into_iter()
                    .filter(|m| m.starts_with("sip:"))
                    .take(commscraft_presence::MAX_ROUTING_TARGETS)
                    .collect();
                next.team_ring = f.team_ring && !next.team.is_empty();
                next.delegates = self
                    .delegate_list
                    .iter()
                    .take(commscraft_presence::MAX_ROUTING_TARGETS)
                    .cloned()
                    .collect();
                next.delegate_ring =
                    f.delegate_ring && !next.team_ring && !next.delegates.is_empty();
                next.skip_primary = f.skip_primary && next.delegate_ring;
                next.user_seconds = f.user_seconds.map(|s| s.min(1200));
                match next.preamble() {
                    Ok(_) => self.engine.command(C::SetForwarding(next), t),
                    Err(e) => {
                        out.notice(
                            NoticeKind::Warning,
                            format!("call forwarding not changed: {e:?}"),
                        );
                        Vec::new()
                    }
                }
            }
            ToWorker::AnswerTrust(yes) => {
                if let Some(host) = self.grant_asking.take() {
                    self.answer_grant(&host, yes);
                    self.ask_trust(out);
                    return Vec::new();
                }
                let Some(domain) = self.trust_asking.take() else {
                    return Vec::new();
                };
                let waiting: Vec<String> = self
                    .trust_pending
                    .iter()
                    .filter(|(d, _)| *d == domain)
                    .map(|(_, u)| u.clone())
                    .collect();
                self.trust_pending.retain(|(d, _)| *d != domain);
                if yes {
                    self.trust.remember(&domain);
                    if let Some(photos) = &self.photos {
                        photos.trust_domain(&domain);
                        // A provisioned address book service: its files are fetched now (the
                        // search and the distribution lists use it from the next request on).
                        if self.trust_provisioned.contains(&domain) {
                            if let Some(c) = self.services.as_deref() {
                                photos.address_book(c);
                            }
                        }
                        for url in waiting {
                            if self.ews_hints.len() < 8 && !self.ews_hints.contains(&url) {
                                photos.ews_hint(&url);
                                self.ews_hints.push(url);
                            }
                        }
                        if !self.calendar_ok {
                            self.calendar_next = None;
                        }
                    }
                }
                self.ask_trust(out);
                Vec::new()
            }
            ToWorker::ScheduleMeeting {
                subject,
                minutes,
                access,
                join,
            } => {
                self.join_scheduled = join;
                self.engine.command(
                    C::ScheduleMeeting {
                        subject,
                        minutes,
                        admission: admission_of(access),
                        extras: meeting_extras(),
                    },
                    t,
                )
            }
            ToWorker::ChangeMeeting {
                conference_id,
                subject,
                minutes,
                access,
            } => self.engine.command(
                C::ChangeMeeting {
                    conference_id,
                    subject,
                    minutes,
                    admission: admission_of(access),
                    extras: meeting_extras(),
                },
                t,
            ),
            ToWorker::CancelMeeting { conference_id } => self.engine.command(
                C::CancelMeeting {
                    conference_id,
                    static_meeting: false,
                },
                t,
            ),
            ToWorker::JoinMeetingLink(link) => {
                match &self.photos {
                    Some(p) => p.meeting_link(&link),
                    None => out.notice(NoticeKind::Warning, "not signed in"),
                }
                Vec::new()
            }
            ToWorker::ParticipantVolume {
                session,
                user,
                percent,
            } => {
                let key = user.to_ascii_lowercase();
                let percent = percent.min(200);
                self.volumes.insert((session, key.clone()), percent);
                let ssrc = self
                    .audio_ssrcs
                    .get(&session)
                    .and_then(|m| m.get(&key))
                    .copied();
                if let (Some(ssrc), Some(call)) = (ssrc, self.conf_call.get(&session).copied()) {
                    self.to_media(call, calls::ToMedia::SourceVolume { ssrc, percent });
                }
                Vec::new()
            }
            ToWorker::ConferenceCommand {
                session,
                command: commscraft_ui::model::ConfCommand::Record(recording),
            } => self.engine.command(
                C::ConferenceRecording {
                    conversation: session,
                    recording,
                },
                t,
            ),
            ToWorker::ConferenceCommand { session, command } => {
                use commscraft_session::ConferenceAction as A;
                use commscraft_ui::model::ConfCommand as K;
                let action = match command {
                    K::Admit(users) => A::Lobby { users, admit: true },
                    K::Deny(user) => A::Lobby {
                        users: vec![user],
                        admit: false,
                    },
                    K::Role { user, presenter } => A::Role { user, presenter },
                    K::Remove(user) => A::Remove { user },
                    K::MuteUser { user, mute } => A::MuteUser { user, mute },
                    K::MuteAudience(m) => A::MuteAudience(m),
                    K::Lock(l) => A::Lock(l),
                    K::Options {
                        access,
                        presenters,
                        phone_bypass,
                    } => A::Options(commscraft_conf::MeetingOptions {
                        admission: admission_of(access),
                        autopromote: match presenters {
                            commscraft_ui::model::Presenters::Nobody => 0,
                            commscraft_ui::model::Presenters::Organisation => {
                                commscraft_conf::AUTOPROMOTE_COMPANY
                            }
                            commscraft_ui::model::Presenters::Everyone => {
                                commscraft_conf::AUTOPROMOTE_EVERYONE
                                    | commscraft_conf::AUTOPROMOTE_COMPANY
                            }
                        },
                        pstn_lobby_bypass: phone_bypass,
                    }),
                    K::Announcements(on) => A::Announcements(on),
                    K::End => A::End,
                    K::Record(_) => return Vec::new(),
                };
                self.engine.command(
                    C::ConferenceControl {
                        conversation: session,
                        action,
                    },
                    t,
                )
            }
            ToWorker::AudioDevices {
                audio_device,
                mic_device,
            } => {
                self.set_call_devices(audio_device, mic_device);
                Vec::new()
            }
            ToWorker::MachineActivity(a) => {
                trace_line(&format!("machine state: {a:?}"));
                self.engine.command(C::SetMachineActivity(a), t)
            }
            ToWorker::SetNote(n) => self.engine.command(C::SetNote(Some(n)), t),
            ToWorker::SetPresence(p) => match user_status(p) {
                Some(st) => self.engine.command(C::SetStatus(st), t),
                None => Vec::new(),
            },
            // As the Windows client: the conversation is only set up with its first message, which
            // the invitation carries (the other side sees it at once).
            ToWorker::StartConversation { key, peer } => {
                self.unstarted.insert(key, peer);
                Vec::new()
            }
            // Offline IM: the contact is signed out – the message joins the waiting ones.
            ToWorker::SendText {
                key,
                session: None,
                text,
            } if self.offline_im.keys.contains_key(&key) => {
                if let Some(peer) = self.offline_im.keys.get(&key).cloned() {
                    self.offline_im.queue.push(&peer, t, text);
                    out.event(AppEvent::OfflineQueued { key });
                }
                Vec::new()
            }
            ToWorker::SendText { key, session, text }
                if session.is_none()
                    && !self.keys.contains_key(&key)
                    && self.unstarted.contains_key(&key) =>
            {
                let Some(peer) = self.unstarted.remove(&key) else {
                    return Vec::new();
                };
                let id = self.engine.next_conversation_id();
                self.opened.insert(id, key);
                self.keys.insert(key, id);
                if !is_conference_uri(&peer) {
                    self.started_with.insert(id, peer.clone());
                }
                let me = if self.profile.name.is_empty() {
                    self.profile.uri.trim_start_matches("sip:").to_string()
                } else {
                    self.profile.name.clone()
                };
                self.transcripts
                    .entry(id)
                    .or_default()
                    .add_line(commscraft_ews::history::Line {
                        time: t,
                        sender: me,
                        text: text.clone(),
                    });
                let mut o = self.engine.command(
                    C::StartConversation {
                        to: peer,
                        first: Some(text),
                    },
                    t,
                );
                // The first message (sent once the session is up) already with high priority.
                if self.urgent_keys.contains(&key) {
                    o.extend(self.engine.command(
                        C::SetUrgent {
                            conversation: id,
                            urgent: true,
                        },
                        t,
                    ));
                }
                o
            }
            ToWorker::SetUrgent {
                key,
                session,
                urgent,
            } => {
                if urgent {
                    self.urgent_keys.insert(key);
                } else {
                    self.urgent_keys.remove(&key);
                }
                match self.session_of(key, session) {
                    Some(conversation) => self.engine.command(
                        C::SetUrgent {
                            conversation,
                            urgent,
                        },
                        t,
                    ),
                    None => Vec::new(),
                }
            }
            ToWorker::SendText { key, session, text } => match self.session_of(key, session) {
                Some(conversation) => {
                    let me = if self.profile.name.is_empty() {
                        self.profile.uri.trim_start_matches("sip:").to_string()
                    } else {
                        self.profile.name.clone()
                    };
                    self.transcripts.entry(conversation).or_default().add_line(
                        commscraft_ews::history::Line {
                            time: t,
                            sender: me,
                            text: text.clone(),
                        },
                    );
                    self.engine.command(C::SendText { conversation, text }, t)
                }
                None => {
                    out.notice(
                        NoticeKind::Error,
                        "message not sent: the conversation is not open",
                    );
                    Vec::new()
                }
            },
            ToWorker::Typing {
                key,
                session,
                typing,
            } => match self.session_of(key, session) {
                Some(conversation) => self.engine.command(
                    C::Typing {
                        conversation,
                        typing,
                    },
                    t,
                ),
                None => Vec::new(),
            },
            // Closing a conversation with a signed-out contact: its waiting messages still go.
            ToWorker::EndConversation { key, .. } if self.offline_im.keys.contains_key(&key) => {
                self.offline_im.keys.remove(&key);
                Vec::new()
            }
            ToWorker::EndConversation { key, session } => match self.session_of(key, session) {
                Some(conversation) => self.engine.command(C::EndConversation { conversation }, t),
                None => Vec::new(),
            },
            ToWorker::StartGroup { invite } => {
                let id = self.engine.next_conversation_id();
                self.groups.insert(id);
                self.engine.command(C::StartGroup { invite }, t)
            }
            ToWorker::InviteToGroup { session, peer } => self.engine.command(
                C::InviteToGroup {
                    conversation: session,
                    to: peer,
                },
                t,
            ),
            ToWorker::JoinConference { focus } => {
                let id = self.engine.next_conversation_id();
                self.groups.insert(id);
                self.engine.command(C::JoinConference { focus }, t)
            }
            ToWorker::RefreshMeetings => {
                self.calendar_next = None;
                let mut o = self.engine.command(
                    C::ListMeetings {
                        static_meetings: false,
                    },
                    t,
                );
                o.extend(self.engine.command(
                    C::ListMeetings {
                        static_meetings: true,
                    },
                    t,
                ));
                o
            }
            ToWorker::CreateStaticMeeting => self.engine.command(C::ScheduleStaticMeeting, t),
            ToWorker::ShareConferenceRdp { conversation, .. }
                if self.engine.conference_e2ee(conversation) =>
            {
                // SR-104: RDP is not SFrame; it would reach the server in clear. The screen
                // alone is shared end to end as video.
                out.notice(
                    NoticeKind::Info,
                    "This meeting is end-to-end encrypted: share without giving control",
                );
                Vec::new()
            }
            ToWorker::ShareConferenceRdp {
                conversation,
                capture,
                window,
            } => {
                // In a meeting the MCU stands for the attendees: RDP alone, as the Windows
                // client shares to it (observed in the lab).
                let Some(mcu) = self.engine.conference_sharing_uri(conversation) else {
                    out.notice(
                        NoticeKind::Warning,
                        "this meeting has no application sharing",
                    );
                    return Vec::new();
                };
                let id = self.next_id();
                let h = rdp_share_call::spawn(
                    id,
                    self.local_ip,
                    self.engine.own_aor().to_string(),
                    mcu,
                    capture.0,
                    None,
                    self.v.share_tx.clone(),
                );
                self.v.rdp_shares.insert(id, h);
                self.v.rdp_share_conf.insert(id, conversation);
                if window {
                    self.v.window_shares.insert(id);
                }
                Vec::new()
            }
            // Sharing with control over RDP is refused before it gets here on macOS
            // (`rdp_capture`).
            #[cfg(not(any(target_os = "linux", windows)))]
            ToWorker::ShareRdp { to, capture } => {
                drop((to, capture));
                Vec::new()
            }
            #[cfg(any(target_os = "linux", windows))]
            ToWorker::ShareRdp { to, capture } => {
                // As the Windows client shares a desktop: the screen as video, an RDP session
                // beside it for the request for control, RDP alone once the viewer has control.
                let (for_rdp, for_video, switch) = capture.0.split();
                let id = self.next_id();
                let h = rdp_share_call::spawn(
                    id,
                    self.local_ip,
                    self.engine.own_aor().to_string(),
                    to.clone(),
                    for_rdp,
                    Some(switch),
                    self.v.share_tx.clone(),
                );
                self.v.rdp_shares.insert(id, h);
                self.v.rdp_share_to.insert(id, to);
                let vid = self.next_id();
                let relay = self.engine.media_relay().and_then(calls::relay_from);
                let vh = video_call::spawn_sharing(
                    vid,
                    self.local_ip,
                    relay,
                    None,
                    for_video,
                    video_call::E2ee::Off,
                    self.v.video_tx.clone(),
                );
                self.v.handles.insert(vid, vh);
                self.v.hybrid_video.insert(vid, id);
                self.v.hybrid_ready.insert(
                    id,
                    HybridReady {
                        video_id: vid,
                        ..Default::default()
                    },
                );
                Vec::new()
            }
            ToWorker::AnswerControl { call, yes } => {
                if let Some(h) = self.share_of_call(call) {
                    let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(yes));
                }
                if let Some(sc) = self.v.share_control.get_mut(&call) {
                    sc.requested = false;
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                }
                Vec::new()
            }
            ToWorker::GiveControl { call, on } => {
                if let Some(h) = self.share_of_call(call) {
                    let _ = h.tx.send(rdp_share_call::ToShare::GiveControl(on));
                }
                Vec::new()
            }
            ToWorker::AutoControl { call, on } => {
                if let Some(sc) = self.v.share_control.get_mut(&call) {
                    sc.automatic = on;
                    let asked = sc.requested && on;
                    if asked {
                        sc.requested = false;
                    }
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                    if asked {
                        if let Some(h) = self.share_of_call(call) {
                            let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(true));
                        }
                    }
                }
                Vec::new()
            }
            ToWorker::RemoteControl { call, on } => {
                if let Some(h) = self.v.rdp.get(&call) {
                    let _ = h.tx.send(rdp_call::ToRdp::Control(on));
                    out.event(AppEvent::RemoteControl {
                        call,
                        state: Some(if on {
                            commscraft_ui::model::RemoteControl::Asked
                        } else {
                            commscraft_ui::model::RemoteControl::Offered
                        }),
                    });
                }
                Vec::new()
            }
            ToWorker::RemoteInput { call, input } => {
                if let Some(h) = self.v.rdp.get(&call) {
                    let _ = h.tx.send(rdp_call::ToRdp::Input(input));
                }
                Vec::new()
            }
            ToWorker::AcceptE2eeKey { session, uri } => self.engine.command(
                C::E2eeAcceptKey {
                    conversation: session,
                    sip_uri: uri,
                },
                now(),
            ),
            ToWorker::ViewMeetingScreen { session }
                if self.engine.conference_e2ee(session)
                    && !self.v.screen_source.contains_key(&session) =>
            {
                // SR-104: a window shared over RDP is not end to end; only shared screens are.
                out.notice(
                    NoticeKind::Info,
                    "This meeting is end-to-end encrypted: only screens shared as video can be viewed",
                );
                Vec::new()
            }
            ToWorker::ViewMeetingScreen { session } => {
                if self.v.sharing.contains(&session) && !self.v.screen_source.contains_key(&session)
                {
                    // A window shared over RDP, through the application sharing MCU.
                    let rid = self.next_id();
                    let h = rdp_call::spawn(
                        rid,
                        self.local_ip,
                        self.engine.own_aor().to_string(),
                        self.v.rdp_tx.clone(),
                        self.v.video_tx.clone(),
                    );
                    self.v.conf_rdp.insert(session, (rid, h));
                    self.v.conf_rdp_pending.insert(rid, session);
                } else if self.v.screen_source.contains_key(&session) {
                    // A screen shared as video: a receive-only video stream; SFrame with the
                    // meeting's screen keys when it is end to end (SR-104).
                    let vid = self.spawn_meeting_stream(
                        session,
                        None,
                        String::new(),
                        video_call::E2ee::Screen,
                    );
                    self.v.conf_screen_pending.insert(vid, session);
                } else {
                    out.notice(NoticeKind::Info, "nobody shares in this meeting right now");
                }
                Vec::new()
            }
            ToWorker::JoinMeetingVideo { session } => {
                let (aid, bwm) = self.spawn_meeting_media(session);
                self.pending_conf.insert(aid, session);
                let vid = self.spawn_meeting_video(session, bwm);
                self.v.for_audio.insert(aid, vid);
                Vec::new()
            }
            ToWorker::JoinMeetingAudio { session } => {
                let (id, _) = self.spawn_meeting_media(session);
                self.pending_conf.insert(id, session);
                Vec::new()
            }
            ToWorker::CallUser { peer } => {
                let id = self.spawn_media(Some(&peer), None);
                self.pending_out.insert(id, peer);
                Vec::new()
            }
            ToWorker::AnswerCall { id: call } => {
                self.cues.stop_ring(call);
                // SD-51: the media is ready (or being prepared) since the call rang.
                if let Some((_, local)) = self.early_ready.remove(&call) {
                    let policy = self.policy();
                    return self.engine.command(
                        C::AcceptCall {
                            call,
                            local,
                            policy,
                        },
                        t,
                    );
                }
                if let Some((&m, _)) = self.early_in.iter().find(|(_, &c)| c == call) {
                    self.early_in.remove(&m);
                    self.pending_in.insert(m, call);
                    return Vec::new();
                }
                let id = self.spawn_media(None, Some(call));
                self.pending_in.insert(id, call);
                Vec::new()
            }
            ToWorker::VideoCall { peer } => {
                let (aid, bwm) = self.spawn_media_with_video(Some(&peer), None);
                self.pending_out.insert(aid, peer);
                let vid = self.spawn_video(bwm, true, false);
                self.v.for_audio.insert(aid, vid);
                Vec::new()
            }
            ToWorker::AnswerVideo { id: call } => {
                self.cues.stop_ring(call);
                let video = self.engine.incoming_video(call);
                let (aid, bwm) = self.spawn_media_with_video(None, Some(call));
                self.pending_in.insert(aid, call);
                if video {
                    let vid = self.spawn_video(bwm, true, false);
                    self.v.for_audio.insert(aid, vid);
                } else {
                    out.notice(
                        NoticeKind::Info,
                        "the call offers no video – answered with audio",
                    );
                }
                Vec::new()
            }
            ToWorker::ShareScreen {
                to,
                conference,
                capture,
                window,
            } => {
                let vid = self.next_id();
                // Sharing in a meeting goes to its conferencing server: IPv4 relay only.
                let relay = self.relay(conference.is_some());
                // SR-104: in an end-to-end meeting the screen is SFrame with its keys.
                let e2ee = conference.is_some_and(|c| self.engine.conference_e2ee(c));
                let h = video_call::spawn_sharing(
                    vid,
                    self.local_ip,
                    relay,
                    None,
                    capture.0,
                    video_call::E2ee::when(e2ee, video_call::E2ee::Screen),
                    self.v.video_tx.clone(),
                );
                self.v.handles.insert(vid, h);
                if let Some(c) = conference.filter(|_| e2ee) {
                    self.screen_keys(vid, c);
                }
                self.v.pending_share.insert(vid, (to, conference));
                if window {
                    self.v.window_shares.insert(vid);
                }
                Vec::new()
            }
            ToWorker::SendFile { to, path } => {
                let meta = std::fs::metadata(&path);
                let mut random = [0u8; 16];
                match meta {
                    Ok(m) if m.is_file() && getrandom_fill(&mut random) => {
                        let file = commscraft_session::ft::FileInfo {
                            id: commscraft_session::ft::file_id(random),
                            name: path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| "file".into()),
                            size: m.len(),
                        };
                        let id = self.next_id();
                        out.event(AppEvent::FileOffered {
                            id,
                            peer: to.clone(),
                            name: file.name.clone(),
                            size: file.size,
                            incoming: false,
                            at: now(),
                        });
                        let h = file_call::spawn(
                            id,
                            self.local_ip,
                            self.engine.own_aor().to_string(),
                            file.clone(),
                            file_call::Role::Send(path),
                            self.files.tx.clone(),
                        );
                        self.files.handles.insert(id, h);
                        self.files.pending_send.insert(id, (to, file));
                    }
                    _ => out.notice(NoticeKind::Warning, "the file cannot be read"),
                }
                Vec::new()
            }
            ToWorker::FileDecision { id, accept } => {
                if let Some(h) = self.files.handles.get(&id) {
                    let _ = h.tx.send(if accept {
                        file_call::ToFile::Accept
                    } else {
                        file_call::ToFile::Cancel
                    });
                }
                Vec::new()
            }
            ToWorker::ViewScreen { id: call } => {
                self.cues.stop_ring(call);
                match self.v.screen_offers.remove(&call) {
                    // Only RDP offered: a shared window.
                    Some(true) => {
                        let rid = self.next_id();
                        let h = rdp_call::spawn(
                            rid,
                            self.local_ip,
                            self.engine.own_aor().to_string(),
                            self.v.rdp_tx.clone(),
                            self.v.video_tx.clone(),
                        );
                        self.v.rdp.insert(call, h);
                        self.v.pending_rdp.insert(rid, call);
                    }
                    Some(false) => {
                        let vid = self.spawn_video(None, false, false);
                        self.v.pending_screen.insert(vid, call);
                    }
                    None => return Vec::new(),
                }
                self.v.viewing.insert(call);
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                Vec::new()
            }
            ToWorker::HangUp { id } => {
                self.cues.stop_ring(id);
                self.engine.command(C::Hangup { call: id }, t)
            }
            ToWorker::Hold { id, hold } => {
                let music = self.cues.hold_music(false);
                let with_music = music.is_some();
                self.meeting_choice(id, |c| c.held = hold);
                self.to_media(id, calls::ToMedia::Hold { hold, music });
                self.to_video(id, video_call::ToVideo::Hold(hold));
                out.event(AppEvent::CallHeld { id, held: hold });
                self.engine.command(
                    C::Hold {
                        call: id,
                        hold,
                        music: with_music,
                    },
                    t,
                )
            }
            ToWorker::CallVideo { id, on: true } => {
                self.meeting_choice(id, |c| c.video_off = false);
                if self.v.of_call.contains_key(&id) {
                    // The stream is still there (video stopped before): send and receive again.
                    out.event(AppEvent::CallKind {
                        id,
                        kind: CallKind::Video,
                    });
                    out.event(AppEvent::CallVideo {
                        id,
                        state: VideoState::Window,
                    });
                    self.to_video(id, video_call::ToVideo::Hold(false));
                    self.engine.command(
                        C::AddCallVideo {
                            call: id,
                            video: None,
                        },
                        t,
                    )
                } else if self.v.pending_add.values().any(|c| *c == id) {
                    Vec::new()
                } else {
                    // Video added to a meeting's audio goes to the conferencing server too, as
                    // SFrame in an end-to-end meeting (SR-104).
                    let meeting = self
                        .conf_call
                        .iter()
                        .find(|(_, c)| **c == id)
                        .map(|(s, _)| *s);
                    let vid = match meeting {
                        Some(session) => self.spawn_meeting_video(session, None),
                        None => self.spawn_video(None, true, false),
                    };
                    self.v.pending_add.insert(vid, id);
                    out.event(AppEvent::CallVideo {
                        id,
                        state: VideoState::Starting,
                    });
                    Vec::new()
                }
            }
            ToWorker::CallVideo { id, on: false } => {
                // Audio only: the video line inactive, the camera off; the stream stays for a
                // later "add video" with the same line.
                self.meeting_choice(id, |c| c.video_off = true);
                self.to_video(id, video_call::ToVideo::Hold(true));
                out.event(AppEvent::CallKind {
                    id,
                    kind: CallKind::Audio,
                });
                out.event(AppEvent::CallVideo {
                    id,
                    state: VideoState::None,
                });
                self.engine.command(C::StopCallVideo { call: id }, t)
            }
            ToWorker::Mute { id, muted } => {
                self.meeting_choice(id, |c| c.muted = muted);
                self.to_media(id, calls::ToMedia::Mute(muted));
                out.event(AppEvent::CallMuted { id, muted });
                // In a meeting the A/V MCU is told too, so the roster shows us muted as in the
                // Windows client (modifyEndpointMedia, [MS-CONFAV]; CA-20).
                match self.conf_call.iter().find(|(_, c)| **c == id) {
                    Some((&conversation, _)) => self.engine.command(
                        C::ConferenceMute {
                            conversation,
                            mute: muted,
                        },
                        t,
                    ),
                    None => Vec::new(),
                }
            }
            ToWorker::LoadHistory => {
                match &self.photos {
                    Some(p) => p.history_list(),
                    None => out.event(AppEvent::History(Err("not signed in".into()))),
                }
                Vec::new()
            }
            ToWorker::OpenHistory { id } => {
                match (self.history_ids.get(&id), &self.photos) {
                    (Some(item), Some(p)) => p.history_body(item.clone()),
                    _ => out.event(AppEvent::HistoryText {
                        id,
                        text: Err("unknown entry".into()),
                    }),
                }
                Vec::new()
            }
            ToWorker::RateCall { id, stars } => self.engine.command(
                C::RateCall {
                    call: id,
                    stars,
                    feedback: None,
                },
                t,
            ),
            ToWorker::TransferToCall { id, target } => self.engine.command(
                C::Transfer {
                    call: id,
                    to: commscraft_session::TransferTarget::Call(target),
                },
                t,
            ),
            ToWorker::Transfer { id, peer } => self.engine.command(
                C::Transfer {
                    call: id,
                    to: commscraft_session::TransferTarget::Address(peer),
                },
                t,
            ),
            ToWorker::Search { text } => {
                self.search(&text, out);
                Vec::new()
            }
            ToWorker::JoinContent { session } if self.e2ee_content.contains_key(&session) => {
                let changes = self
                    .e2ee_content
                    .get_mut(&session)
                    .map(|c| c.replay())
                    .unwrap_or_default();
                out.event(AppEvent::ContentConnecting { session });
                self.e2ee_changes(session, changes, out);
                Vec::new()
            }
            ToWorker::JoinContent { session } => self.engine.command(
                C::ConferenceControl {
                    conversation: session,
                    action: commscraft_session::ConferenceAction::JoinContent,
                },
                t,
            ),
            ToWorker::LeaveContent { session } => {
                self.stop_content(session);
                out.event(AppEvent::ContentEnded {
                    session,
                    reason: "closed".into(),
                });
                Vec::new()
            }
            ToWorker::CreateContent { session, content }
                if self.e2ee_content.contains_key(&session) =>
            {
                let id = random_id();
                let done = match (self.e2ee_content.get_mut(&session), id) {
                    (Some(c), Some(id)) => c.create(content, id).ok(),
                    _ => None,
                };
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::Draw {
                session,
                content,
                draw,
            } if self.e2ee_content.contains_key(&session) => {
                let id = random_id();
                let done = match (self.e2ee_content.get_mut(&session), id) {
                    (Some(c), Some(id)) => c.draw(content, draw, id).ok(),
                    _ => None,
                };
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::EditNote {
                session,
                content,
                version,
                text,
            } => {
                // Only an end-to-end meeting has shared notes of its own. Refused: the view
                // keeps the user's text.
                let Some(c) = self.e2ee_content.get_mut(&session) else {
                    return Vec::new();
                };
                let done = c.edit_note(content, version, &text, &mut random_id).ok();
                if done.is_none() {
                    self.e2ee_changes(
                        session,
                        vec![commscraft_ui::content::ContentChange::NoteRefused { id: content }],
                        out,
                    );
                }
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::Present {
                session,
                title,
                slides,
                pictures,
                notes,
            } => {
                let Some(c) = self.e2ee_content.get_mut(&session) else {
                    return Vec::new();
                };
                let done =
                    random_id().and_then(|id| c.present(id, &title, slides, pictures, notes).ok());
                let Some((sent, changes, whole)) = done else {
                    out.notice(
                        NoticeKind::Warning,
                        "the presentation does not fit beside the meeting's other content",
                    );
                    return Vec::new();
                };
                if !whole {
                    out.notice(
                        NoticeKind::Warning,
                        "the meeting's content refused a part of the presentation",
                    );
                }
                self.e2ee_done(session, Some((sent, changes)), t, out)
            }
            ToWorker::PresentSlide {
                session,
                content,
                at,
            } => {
                let done = self
                    .e2ee_content
                    .get_mut(&session)
                    .and_then(|c| c.show_slide(content, at).ok());
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::Vote {
                session,
                content,
                choice,
            } if self.e2ee_content.contains_key(&session) => {
                let done = self
                    .e2ee_content
                    .get_mut(&session)
                    .and_then(|c| c.vote(content, choice).ok());
                self.e2ee_done(session, done, t, out)
            }
            ToWorker::CreateContent { session, content } => {
                use commscraft_psom::ocp::NewContent as N;
                use commscraft_ui::content::NewContent as U;
                let new = match content {
                    U::Whiteboard { title } => N::Whiteboard { title },
                    U::Poll { question, choices } => N::Poll {
                        title: question.chars().take(60).collect(),
                        question,
                        choices,
                    },
                    // A Skype for Business meeting keeps its notes in OneNote, not here.
                    U::Notes { .. } => {
                        out.event(AppEvent::Notice(
                            commscraft_ui::model::NoticeKind::Warning,
                            "shared notes are only available in end-to-end meetings".into(),
                            t,
                        ));
                        return Vec::new();
                    }
                };
                match self.content.get(&session) {
                    Some((h, _)) if self.content_ready.contains(&session) => {
                        let _ = h.tx.send(meeting_content::ToContent::Create(new));
                        Vec::new()
                    }
                    joined => {
                        let joined = joined.is_some();
                        let list = self.pending_content.entry(session).or_default();
                        if list.len() < 4 {
                            list.push(new);
                        }
                        if joined {
                            Vec::new()
                        } else {
                            self.engine.command(
                                C::ConferenceControl {
                                    conversation: session,
                                    action: commscraft_session::ConferenceAction::JoinContent,
                                },
                                t,
                            )
                        }
                    }
                }
            }
            ToWorker::Draw {
                session,
                content,
                draw,
            } => {
                if let (Some((h, _)), Some(msg)) =
                    (self.content.get(&session), draw_request(content, draw))
                {
                    let _ = h.tx.send(msg);
                }
                Vec::new()
            }
            ToWorker::Vote {
                session,
                content,
                choice,
            } => {
                if let Some((h, _)) = self.content.get(&session) {
                    let _ =
                        h.tx.send(meeting_content::ToContent::Vote { content, choice });
                }
                Vec::new()
            }
            ToWorker::Settings {
                camera,
                sounds,
                quiet_busy,
                save_history,
                audio_device,
                mic_device,
                ring_device,
                message_style,
                location,
                block_strangers,
                show_my_picture,
            } => {
                self.save_history = save_history;
                self.block_strangers = block_strangers;
                self.cues.set_device(ring_device);
                self.set_call_devices(audio_device, mic_device);
                self.v.camera = if camera.is_empty() {
                    crate::desktop::default_camera()
                } else {
                    camera
                };
                self.sounds = sounds;
                self.quiet_busy = quiet_busy;
                if !sounds {
                    self.cues.stop_all();
                }
                let mut o = self
                    .engine
                    .command(C::SetMessageStyle(message_style), now());
                o.extend(self.engine.command(C::SetUserLocation(location), now()));
                o.extend(self.engine.command(C::ShowPicture(show_my_picture), now()));
                o
            }
            ToWorker::SetLocation(l) => self.engine.command(C::SetUserLocation(l), now()),
            ToWorker::Dtmf { id, digits } => {
                for d in digits
                    .chars()
                    .filter(|c| commscraft_rtp::dtmf_event(*c).is_some())
                {
                    self.to_media(id, calls::ToMedia::Dtmf(d));
                }
                Vec::new()
            }
            ToWorker::Contacts(c) => match contact_command(self.contact_list.as_ref(), c) {
                // The list is in Exchange: the change goes there (the relationships stay SIP).
                Ok(C::EditContacts(edit)) if self.in_exchange() => {
                    match (&self.photos, self.engine.contact_list()) {
                        (Some(p), Some(l)) => {
                            p.contacts(Some((edit, l.clone(), self.ucs_ids.clone())))
                        }
                        _ => out.notice(
                            NoticeKind::Warning,
                            "the contact list in Exchange is not reachable",
                        ),
                    }
                    Vec::new()
                }
                Ok(cmd) => self.engine.command(cmd, t),
                Err(e) => {
                    out.notice(NoticeKind::Warning, format!("contact list: {e}"));
                    Vec::new()
                }
            },
            ToWorker::ExpandGroup { email } => {
                if let Some(p) = &self.photos {
                    p.expand(&email, self.services.as_deref());
                }
                Vec::new()
            }
            ToWorker::LoadRooms => {
                self.rooms_quiet = false;
                self.room_history.clear();
                self.engine.command(C::ChatRooms, t)
            }
            ToWorker::SendToRoom { room, text } => {
                self.engine.command(C::SendToRoom { room, text }, t)
            }
            ToWorker::SignOut => {
                // Messages for signed-out contacts go now rather than being lost.
                self.offline_im.queue.hurry();
                self.offline_tick(t, out);
                self.signing_out = Some(Instant::now());
                self.stop_media();
                let mut o = self.engine.command(C::LeaveRooms, t);
                o.extend(self.engine.command(C::SignOut, t));
                o
            }
        }
    }
}

/// What the interface drew, as a request to the meeting content: the annotation's properties
/// with a new LOCALID (a GUID, as the Windows client sends).
fn draw_request(
    content: i64,
    draw: commscraft_ui::content::Draw,
) -> Option<meeting_content::ToContent> {
    use commscraft_psom::annotation::{drawing_properties, text_properties, ShapeKind as K};
    use commscraft_ui::content::{Draw, ShapeKind as U};
    let local_id = || {
        let mut r = [0u8; 16];
        getrandom_fill(&mut r).then(|| commscraft_conf::guid(&r))
    };
    Some(match draw {
        Draw::Stroke {
            kind,
            points,
            color,
            width,
        } => {
            let k = match kind {
                U::Highlighter => K::Highlighter,
                U::Line => K::Line,
                _ => K::Pen,
            };
            let points = if k == K::Line {
                match (points.first(), points.last()) {
                    (Some(a), Some(b)) => vec![*a, *b],
                    _ => return None,
                }
            } else {
                points
            };
            meeting_content::ToContent::AddAnnotation {
                content,
                kind: 0,
                properties: drawing_properties(k, &points, color, width, &local_id()?)?,
            }
        }
        Draw::Text { at, text, color } => meeting_content::ToContent::AddAnnotation {
            content,
            kind: 1,
            properties: text_properties(at.0, at.1, &text, color, &local_id()?),
        },
        Draw::Erase(ids) => meeting_content::ToContent::RemoveAnnotations { content, ids },
        Draw::Clear => meeting_content::ToContent::ClearAnnotations { content },
    })
}

/// A new random ID for end-to-end meeting content (`None` if the OS gives no randomness).
fn random_id() -> Option<[u8; 16]> {
    // The ID of what is presented is all zeros: never taken for new content.
    commscraft_oidc::random::<16>()
        .ok()
        .filter(|id| *id != commscraft_meeting_content::PRESENTED)
}

/// Random bytes from the OS (false if it fails: then nothing is sent).
fn getrandom_fill(buf: &mut [u8]) -> bool {
    use commscraft_register::Random;
    match commscraft_net::OsRandom::new() {
        Ok(mut r) => {
            r.fill(buf);
            true
        }
        Err(_) => false,
    }
}
