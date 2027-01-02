//! The media threads of calls: audio, video, screen sharing (RDP both ways, video-based),
//! files, the devices, and what each thread reports back.

use super::*;

impl Session {
    pub(super) fn policy(&self) -> commscraft_sdp::Encryption {
        calls::policy(self.services.as_ref().and_then(|s| s.av_encryption))
    }

    pub(super) fn spawn_media(&mut self, peer: Option<&str>, offer_call: Option<u32>) -> u32 {
        self.spawn_media_with_video(peer, offer_call).0
    }

    /// SR-102: at a CommSCraft Core with end-to-end meetings, the stored member (or a new
    /// one) goes to the engine, which asks for a credential if needed.
    pub(super) fn e2ee_setup(&mut self, t: u64, out: &Out, more: &mut Vec<Output>) {
        if self.e2ee_announced.is_empty() {
            return;
        }
        let aor = self.engine.aor().to_string();
        let member = commscraft_client::e2ee_member::dir()
            .ok_or_else(|| "no data directory".to_string())
            .and_then(|d| {
                commscraft_client::e2ee_member::load_or_create(
                    &commscraft_client::e2ee_member::path_in(&d, &aor),
                )
            });
        match member {
            Ok(m) => more.extend(self.engine.command(
                C::E2eeSetup {
                    member: commscraft_session::Secret(m.encode()),
                    announced: self.e2ee_announced.clone(),
                },
                t,
            )),
            Err(e) => out.notice(
                NoticeKind::Info,
                format!("end-to-end encryption is not available ({e})"),
            ),
        }
    }

    /// The meeting of call `call`, if it is a meeting's audio call.
    pub(super) fn meeting_of_call(&self, call: u32) -> Option<u32> {
        self.conf_call
            .iter()
            .find(|(_, c)| **c == call)
            .map(|(conv, _)| *conv)
    }

    /// What the user set on the call `id` of a meeting, changed by `f`.
    pub(super) fn meeting_choice(&mut self, id: u32, f: impl FnOnce(&mut MeetingChoice)) {
        if let Some(conversation) = self.meeting_of_call(id) {
            f(self.meeting_choice.entry(conversation).or_default());
        }
    }

    /// The meeting's new call `call` takes what the user set on its call before (joined
    /// again): muted and held apply to its media at once, so that nothing is sent before the
    /// call is answered; the rest follows then ([`Self::meeting_call_answered`]).
    pub(super) fn carry_over(&mut self, conversation: u32, call: u32) {
        let Some(choice) = self.meeting_choice.get(&conversation).copied() else {
            return;
        };
        if choice.muted {
            self.to_media(call, calls::ToMedia::Mute(true));
        }
        if choice.held {
            self.to_media(
                call,
                calls::ToMedia::Hold {
                    hold: true,
                    music: None,
                },
            );
        }
    }

    /// A meeting's call was answered: the volumes the user set and a running recording apply
    /// to its media; a call joined again is muted and held as the old one was (the MCU and
    /// the window are told as when the user does it).
    pub(super) fn meeting_call_answered(&mut self, call: u32, out: &Out) -> Vec<Output> {
        let Some(conversation) = self.meeting_of_call(call) else {
            return Vec::new();
        };
        for (uri, ssrc) in self.audio_ssrcs.get(&conversation).into_iter().flatten() {
            if let Some(&percent) = self.volumes.get(&(conversation, uri.clone())) {
                self.to_media(
                    call,
                    calls::ToMedia::SourceVolume {
                        ssrc: *ssrc,
                        percent,
                    },
                );
            }
        }
        let mut o = Vec::new();
        if self.recorded.contains(&conversation) {
            self.to_media(call, calls::ToMedia::Record(true));
        }
        let choice = self
            .meeting_choice
            .get(&conversation)
            .copied()
            .unwrap_or_default();
        if choice.muted {
            o.extend(self.command(
                ToWorker::Mute {
                    id: call,
                    muted: true,
                },
                out,
            ));
        }
        if choice.held {
            o.extend(self.command(
                ToWorker::Hold {
                    id: call,
                    hold: true,
                },
                out,
            ));
        }
        o
    }

    /// The audio stream of a meeting: SFrame only when the meeting is end to end (SR-104),
    /// with the keys known so far.
    pub(super) fn spawn_meeting_media(
        &mut self,
        session: u32,
    ) -> (u32, Option<commscraft_call_media::BwmConfig>) {
        let e2ee = self.engine.conference_e2ee(session);
        let (id, bwm) = self.spawn_media_options(None, None, calls::CallOptions { e2ee });
        if e2ee {
            if let Some(h) = self.media.get(&id) {
                for k in self.e2ee_keys.get(&session).into_iter().flatten() {
                    let _ =
                        h.tx.send(calls::ToMedia::E2eeKey(Box::new(k.to_epoch_key())));
                }
            }
        }
        (id, bwm)
    }

    /// The audio stream of a call, and the bandwidth settings for its video stream.
    pub(super) fn spawn_media_with_video(
        &mut self,
        peer: Option<&str>,
        offer_call: Option<u32>,
    ) -> (u32, Option<commscraft_call_media::BwmConfig>) {
        self.spawn_media_options(peer, offer_call, calls::CallOptions::default())
    }

    pub(super) fn spawn_media_options(
        &mut self,
        peer: Option<&str>,
        offer_call: Option<u32>,
        options: calls::CallOptions,
    ) -> (u32, Option<commscraft_call_media::BwmConfig>) {
        let id = self.next_media;
        self.next_media = self.next_media.wrapping_add(1).max(1);
        // No peer and no call: a meeting's audio (to its A/V conferencing server).
        let relay = self.relay(peer.is_none() && offer_call.is_none());
        let enabled = self
            .services
            .as_ref()
            .and_then(|s| s.enable_bw_policy_check)
            == Some(true);
        let bwm = match offer_call {
            Some(call) => calls::bandwidth_config(
                enabled,
                self.engine.own_aor(),
                self.engine.call_peer(call),
                self.engine.incoming_offer(call),
            ),
            None => calls::bandwidth_config(enabled, self.engine.own_aor(), peer, None),
        };
        let video_bwm = calls::video_bandwidth_config(
            bwm.as_ref(),
            offer_call.and_then(|c| self.engine.incoming_offer(c).map(|(_, o)| o)),
        );
        let h = calls::spawn_with(
            id,
            self.local_ip,
            relay,
            bwm,
            self.audio_config(),
            self.media_tx.clone(),
            options,
        );
        self.media.insert(id, h);
        (id, video_bwm)
    }

    pub(super) fn next_id(&mut self) -> u32 {
        let id = self.next_media;
        self.next_media = self.next_media.wrapping_add(1).max(1);
        id
    }

    /// A video stream (function 28; without a camera for a shared screen).
    /// The media relay; for a meeting's media asked for IPv4 only (the A/V conferencing server
    /// refuses IPv6 relayed candidates; lab 2026-12-03).
    pub(super) fn relay(&self, meeting: bool) -> Option<commscraft_call_media::Relay> {
        let mut r = self.engine.media_relay().and_then(calls::relay_from)?;
        r.ipv4_only = meeting;
        Some(r)
    }

    pub(super) fn spawn_video(
        &mut self,
        bwm: Option<commscraft_call_media::BwmConfig>,
        camera: bool,
        meeting: bool,
    ) -> u32 {
        let vid = self.next_id();
        let relay = self.relay(meeting);
        let h = video_call::spawn(
            vid,
            self.local_ip,
            relay,
            bwm,
            if camera {
                self.v.camera.clone()
            } else {
                String::new()
            },
            self.v.video_tx.clone(),
        );
        self.v.handles.insert(vid, h);
        vid
    }

    /// The keys of the meeting `conversation` known so far to the video stream `vid`.
    pub(super) fn send_known_keys(&self, vid: u32, conversation: u32) {
        if let Some(h) = self.v.handles.get(&vid) {
            for k in self.e2ee_keys.get(&conversation).into_iter().flatten() {
                let _ =
                    h.tx.send(video_call::ToVideo::E2eeKey(Box::new(k.to_epoch_key())));
            }
        }
    }

    /// An end-to-end meeting's screen stream `vid`: the keys known so far now, those of later
    /// epochs as they come (SR-104).
    pub(super) fn screen_keys(&mut self, vid: u32, conversation: u32) {
        self.v.e2ee_screens.insert(vid, conversation);
        self.send_known_keys(vid, conversation);
    }

    /// The camera video of a meeting: SFrame with the keys known so far when the meeting is
    /// end to end (SR-104), never plaintext then.
    pub(super) fn spawn_meeting_video(
        &mut self,
        session: u32,
        bwm: Option<commscraft_call_media::BwmConfig>,
    ) -> u32 {
        let camera = self.v.camera.clone();
        self.spawn_meeting_stream(session, bwm, camera, video_call::E2ee::Camera)
    }

    /// A video stream of a meeting: its camera, or (no camera) viewing its shared screen. In
    /// an end-to-end meeting with the key context `context` and the keys known so far.
    pub(super) fn spawn_meeting_stream(
        &mut self,
        session: u32,
        bwm: Option<commscraft_call_media::BwmConfig>,
        camera: String,
        context: video_call::E2ee,
    ) -> u32 {
        let e2ee = self.engine.conference_e2ee(session);
        let vid = self.next_id();
        let relay = self.relay(true);
        let h = video_call::spawn_with(
            vid,
            self.local_ip,
            relay,
            bwm,
            camera,
            video_call::E2ee::when(e2ee, context),
            self.v.video_tx.clone(),
        );
        self.v.handles.insert(vid, h);
        match (e2ee, context) {
            (true, video_call::E2ee::Screen) => self.screen_keys(vid, session),
            (true, _) => self.send_known_keys(vid, session),
            _ => {}
        }
        vid
    }

    pub(super) fn to_video(&self, call: u32, m: video_call::ToVideo) {
        if let Some(h) = self
            .v
            .of_call
            .get(&call)
            .and_then(|vid| self.v.handles.get(vid))
        {
            let _ = h.tx.send(m);
        }
    }

    /// Ends the video and the RDP viewer of a call.
    pub(super) fn stop_video(&mut self, call: u32) {
        if let Some(h) = self
            .v
            .of_call
            .remove(&call)
            .and_then(|v| self.v.handles.remove(&v))
        {
            let _ = h.tx.send(video_call::ToVideo::Stop);
        }
        if let Some(h) = self.v.rdp.remove(&call) {
            let _ = h.tx.send(rdp_call::ToRdp::Stop);
        }
        if let Some(id) = self
            .v
            .rdp_share_call
            .iter()
            .find(|(_, c)| **c == call)
            .map(|(id, _)| *id)
        {
            self.v.rdp_share_call.remove(&id);
            self.v.share_control.remove(&call);
            if let Some(h) = self.v.rdp_shares.remove(&id) {
                let _ = h.tx.send(rdp_share_call::ToShare::Stop);
            }
        }
        self.v.screen_offers.remove(&call);
        self.v.viewing.remove(&call);
        self.v.hybrid_calls.remove(&call);
    }

    /// A video call goes out (or is answered) once its audio and its video stream are ready.
    pub(super) fn start_video_calls(&mut self, out: &Out) -> Vec<Output> {
        let t = now();
        let policy = self.policy();
        let both: Vec<(u32, u32)> = self
            .v
            .for_audio
            .iter()
            .filter(|(a, v)| {
                self.v.ready_audio.contains_key(a) && self.v.ready_video.contains_key(v)
            })
            .map(|(a, v)| (*a, *v))
            .collect();
        let mut o = Vec::new();
        for (aid, vid) in both {
            self.v.for_audio.remove(&aid);
            let (Some(local), Some(video)) = (
                self.v.ready_audio.remove(&aid),
                self.v.ready_video.remove(&vid),
            ) else {
                continue;
            };
            if let Some(to) = self.pending_out.remove(&aid) {
                let call = self.engine.next_call_id();
                self.media_of_call.insert(call, aid);
                self.v.of_call.insert(call, vid);
                self.outgoing.insert(call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: to.clone(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                o.extend(self.engine.command(
                    C::VideoCall {
                        to,
                        local,
                        video,
                        policy,
                    },
                    t,
                ));
            } else if let Some(conversation) = self.pending_conf.remove(&aid) {
                // The meeting with video (function 28): audio and video to the A/V MCU; its
                // video comes back as the call's video.
                let call = self.engine.next_call_id();
                self.media_of_call.insert(call, aid);
                self.v.of_call.insert(call, vid);
                self.v.conf_video.insert(conversation, (vid, None));
                self.watch_meeting_video(conversation);
                self.outgoing.insert(call);
                // The meeting's call carries its audio too: recording and volumes apply.
                self.conf_call.insert(conversation, call);
                self.carry_over(conversation, call);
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
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                self.v.slots_sent.remove(&conversation);
                self.fill_video_slots(conversation, out);
                o.extend(self.engine.command(
                    C::JoinConferenceVideo {
                        conversation,
                        local,
                        video,
                        policy,
                        language: None,
                    },
                    t,
                ));
            } else if let Some(call) = self.pending_in.remove(&aid) {
                self.media_of_call.insert(call, aid);
                self.v.of_call.insert(call, vid);
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                out.event(AppEvent::CallVideo {
                    id: call,
                    state: VideoState::Starting,
                });
                o.extend(self.engine.command(
                    C::AcceptVideoCall {
                        call,
                        local,
                        video,
                        policy,
                    },
                    t,
                ));
            } else if let Some(h) = self.v.handles.remove(&vid) {
                let _ = h.tx.send(video_call::ToVideo::Stop);
            }
        }
        o
    }

    pub(super) fn call_of_video(&self, vid: u32) -> Option<u32> {
        self.v
            .of_call
            .iter()
            .find(|(_, v)| **v == vid)
            .map(|(c, _)| *c)
    }

    pub(super) fn video_event(&mut self, e: video_call::FromVideo, out: &Out) -> Vec<Output> {
        use video_call::FromVideo as V;
        let t = now();
        match e {
            V::Ready(vid, local) if self.v.conf_screen_pending.contains_key(&vid) => {
                let Some(conversation) = self.v.conf_screen_pending.remove(&vid) else {
                    return Vec::new();
                };
                self.v.conf_screen_video.insert(conversation, vid);
                let policy = self.policy();
                self.engine.command(
                    C::ViewConferenceScreen {
                        conversation,
                        video: local,
                        policy,
                    },
                    t,
                )
            }
            V::Ready(vid, local) if self.v.pending_accept.contains_key(&vid) => {
                let Some(call) = self.v.pending_accept.remove(&vid) else {
                    return Vec::new();
                };
                self.v.of_call.insert(call, vid);
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                self.engine
                    .command(C::AcceptCallVideo { call, video: local }, t)
            }
            V::Ready(vid, local) if self.v.pending_add.contains_key(&vid) => {
                let Some(call) = self.v.pending_add.remove(&vid) else {
                    return Vec::new();
                };
                self.v.of_call.insert(call, vid);
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Video,
                });
                self.engine.command(
                    C::AddCallVideo {
                        call,
                        video: Some(local),
                    },
                    t,
                )
            }
            V::Ready(vid, local) if self.v.hybrid_video.contains_key(&vid) => {
                let Some(id) = self.v.hybrid_video.remove(&vid) else {
                    return Vec::new();
                };
                if let Some(r) = self.v.hybrid_ready.get_mut(&id) {
                    r.video = Some(local);
                }
                self.start_hybrid(id, out)
            }
            V::Ready(vid, local) if self.v.pending_share.contains_key(&vid) => {
                let Some((to, conference)) = self.v.pending_share.remove(&vid) else {
                    return Vec::new();
                };
                let window = self.v.window_shares.remove(&vid);
                // In a meeting: to its application sharing MCU (function 43, CS-01 … CS-03).
                if let Some(conversation) = conference {
                    let policy = self.policy();
                    let o = self.engine.command(
                        C::ShareConferenceScreen {
                            conversation,
                            video: local,
                            policy,
                            window,
                        },
                        t,
                    );
                    // Refused at once (lobby, already presenting): the stream ends.
                    if o.iter()
                        .any(|x| matches!(x, Output::Event(E::ConferenceShare { .. })))
                    {
                        self.v.conf_share_video.insert(conversation, vid);
                    } else if let Some(h) = self.v.handles.remove(&vid) {
                        let _ = h.tx.send(video_call::ToVideo::Stop);
                        self.v.e2ee_screens.remove(&vid);
                    }
                    return o;
                }
                let call = self.engine.next_call_id();
                self.v.of_call.insert(call, vid);
                self.v.own_shares.insert(call);
                self.outgoing.insert(call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: to.clone(),
                    incoming: false,
                    at: t,
                });
                out.event(AppEvent::CallKind {
                    id: call,
                    kind: CallKind::Sharing,
                });
                let policy = self.policy();
                self.engine.command(
                    C::ShareScreen {
                        to,
                        video: local,
                        policy,
                    },
                    t,
                )
            }
            V::Ready(vid, local) => match self.v.pending_screen.remove(&vid) {
                Some(call) => {
                    self.v.of_call.insert(call, vid);
                    let policy = self.policy();
                    self.engine.command(
                        C::AcceptScreenShare {
                            call,
                            video: local,
                            policy,
                        },
                        t,
                    )
                }
                None => {
                    self.v.ready_video.insert(vid, local);
                    self.start_video_calls(out)
                }
            },
            V::Selected(vid, local) => match self.call_of_video(vid) {
                Some(call) => self
                    .engine
                    .command(C::SetCallVideo { call, video: local }, t),
                None => Vec::new(),
            },
            V::Notice(_, n) => {
                out.notice(NoticeKind::Info, format!("video: {n}"));
                Vec::new()
            }
            // Our own camera picture for the self view.
            V::SelfFrame(id, width, height, rgba) => {
                if let Some(call) = self.call_of_video(id) {
                    out.event(AppEvent::VideoFrame {
                        call: call | commscraft_ui::model::SELF_VIEW,
                        width,
                        height,
                        rgba,
                    });
                }
                Vec::new()
            }
            // A further slot's picture (forwarding unit): into the participant's gallery tile.
            V::SlotFrame(id, slot, width, height, rgba) => {
                if let Some(call) = self.call_of_video(id) {
                    out.event(AppEvent::VideoFrame {
                        call: call | commscraft_ui::model::slot_view(slot),
                        width,
                        height,
                        rgba,
                    });
                }
                Vec::new()
            }
            // A received picture (embedded in the conversation window): video or shared window.
            V::Frame(id, width, height, rgba) => {
                let call = self
                    .call_of_video(id)
                    .or_else(|| self.v.rdp_call_of.get(&id).copied());
                if let Some(call) = call {
                    out.event(AppEvent::VideoFrame {
                        call,
                        width,
                        height,
                        rgba,
                    });
                }
                Vec::new()
            }
            // Only meetings switch sources.
            // No picture from the watched source: the next sender, if there is one.
            V::Stalled(vid) => {
                let watched = self
                    .v
                    .conf_video
                    .iter()
                    .find(|(_, (v, _))| *v == vid)
                    .map(|(c, (_, cur))| (*c, *cur));
                if let Some((conversation, current)) = watched {
                    let next = self.v.video_candidates.get(&conversation).and_then(|l| {
                        let at = l.iter().position(|m| Some(*m) == current)?;
                        l.get((at + 1) % l.len())
                            .copied()
                            .filter(|m| Some(*m) != current)
                    });
                    if let Some(msi) = next {
                        self.v.conf_video.insert(conversation, (vid, Some(msi)));
                        if let Some(h) = self.v.handles.get(&vid) {
                            let _ = h.tx.send(video_call::ToVideo::Source(msi));
                        }
                        self.fill_video_slots(conversation, out);
                    }
                }
                Vec::new()
            }
            V::PictureUpdate(vid) => match self.call_of_video(vid) {
                Some(call) => self.engine.command(C::RequestPictureUpdate { call }, t),
                None => Vec::new(),
            },
            // Our shared screen cannot go on: its call ends, as when the user stops sharing.
            V::ShareEnded(vid, why) => {
                out.notice(NoticeKind::Warning, format!("screen sharing ended: {why}"));
                match self.call_of_video(vid) {
                    Some(call) => self.engine.command(C::Hangup { call }, t),
                    None => Vec::new(),
                }
            }
            V::Failed(vid, why) => {
                self.v.handles.remove(&vid);
                self.v.ready_video.remove(&vid);
                // The video of a share with RDP beside it failed before its call.
                if let Some(id) = self.v.hybrid_video.remove(&vid) {
                    self.v.hybrid_ready.remove(&id);
                    self.v.rdp_share_to.remove(&id);
                    if let Some(h) = self.v.rdp_shares.remove(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                    }
                    out.notice(NoticeKind::Warning, format!("screen not shared: {why}"));
                    return Vec::new();
                }
                // No video stream for the other side's added video: audio only.
                if let Some(call) = self.v.pending_accept.remove(&vid) {
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                    return self.engine.command(C::DeclineCallVideo { call }, t);
                }
                if let Some(call) = self.v.pending_add.remove(&vid) {
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                    return Vec::new();
                }
                if let Some(call) = self.v.pending_screen.remove(&vid) {
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                    return self.engine.command(C::Hangup { call }, t);
                }
                if let Some(call) = self.call_of_video(vid) {
                    self.v.of_call.remove(&call);
                    out.event(AppEvent::CallVideo {
                        id: call,
                        state: VideoState::Failed(why),
                    });
                }
                Vec::new()
            }
        }
    }

    /// A file transfer thread's news: its data stream for the INVITE or the 200 OK, the final
    /// offer, control messages to send, progress and the end.
    pub(super) fn file_event(&mut self, e: file_call::FromFile, out: &Out) -> Vec<Output> {
        use file_call::FromFile as F;
        let t = now();
        match e {
            F::Ready(id, local) => {
                let policy = self.policy();
                if let Some((to, file)) = self.files.pending_send.remove(&id) {
                    let call = self.engine.next_call_id();
                    self.files.call_of.insert(id, call);
                    self.files.of_call.insert(call, id);
                    self.engine.command(
                        C::SendFile {
                            to,
                            local,
                            file,
                            policy,
                        },
                        t,
                    )
                } else if let Some(&call) = self.files.call_of.get(&id) {
                    self.engine.command(
                        C::AnswerFile {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                } else {
                    Vec::new()
                }
            }
            F::Selected(id, local) => match self.files.call_of.get(&id) {
                Some(&call) => self.engine.command(C::UpdateCall { call, local }, t),
                None => Vec::new(),
            },
            F::Control(id, message) => match self.files.call_of.get(&id) {
                Some(&call) => self.engine.command(C::SendFileControl { call, message }, t),
                None => Vec::new(),
            },
            F::Progress(id, done, _) => {
                out.event(AppEvent::FileProgress { id, done });
                Vec::new()
            }
            F::Saved(id, path) => {
                out.event(AppEvent::FileState {
                    id,
                    state: commscraft_ui::model::FileState::Saved(path.display().to_string()),
                });
                Vec::new()
            }
            F::Notice(_, n) => {
                out.notice(NoticeKind::Info, n);
                Vec::new()
            }
            F::Ended(id, why) => {
                use commscraft_ui::model::FileState as S;
                let state = match why.as_str() {
                    "sent" => S::Sent,
                    "received" => S::Saved(String::new()),
                    "cancelled" | "stopped" | "the receiver declined" | "the sender stopped" => {
                        S::Cancelled
                    }
                    _ => S::Failed(why),
                };
                out.event(AppEvent::FileState { id, state });
                self.files.handles.remove(&id);
                self.files.pending_send.remove(&id);
                match self.files.call_of.remove(&id) {
                    Some(call) => {
                        self.files.of_call.remove(&call);
                        // The sender ends the call (observed); an ended call is ignored.
                        self.engine.command(C::Hangup { call }, t)
                    }
                    None => Vec::new(),
                }
            }
        }
    }

    /// Our screen shared over RDP (function 43, side B): the call goes out once the data stream
    /// is ready; the viewer's requests and control go to the sharing bar.
    pub(super) fn share_event(&mut self, e: rdp_share_call::FromShare, out: &Out) -> Vec<Output> {
        use rdp_share_call::FromShare as S;
        let t = now();
        match e {
            S::Ready(id, local) if self.v.hybrid_ready.contains_key(&id) => {
                if let Some(r) = self.v.hybrid_ready.get_mut(&id) {
                    r.data = Some(local);
                }
                self.start_hybrid(id, out)
            }
            S::Ready(id, local) if self.v.rdp_share_conf.contains_key(&id) => {
                let Some(conversation) = self.v.rdp_share_conf.remove(&id) else {
                    return Vec::new();
                };
                let policy = self.policy();
                let o = self.engine.command(
                    C::ShareConferenceRdp {
                        conversation,
                        local,
                        policy,
                        window: self.v.window_shares.remove(&id),
                    },
                    t,
                );
                // Refused at once (the meeting takes no RDP, lobby, …): the capture stops.
                if o.iter()
                    .any(|x| matches!(x, Output::Event(E::ConferenceShare { .. })))
                {
                    self.v.conf_rdp_share.insert(conversation, id);
                } else if let Some(h) = self.v.rdp_shares.remove(&id) {
                    let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                }
                o
            }
            S::Ready(id, local) => {
                let Some(to) = self.v.rdp_share_to.remove(&id) else {
                    return Vec::new();
                };
                let call = self.engine.next_call_id();
                let policy = self.policy();
                let outputs = self.engine.command(
                    C::ShareRdp {
                        to: to.clone(),
                        local,
                        policy,
                    },
                    t,
                );
                if !outputs.iter().any(|o| matches!(o, Output::Send(_))) {
                    if let Some(h) = self.v.rdp_shares.remove(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::Stop);
                    }
                    out.notice(NoticeKind::Warning, "the screen cannot be shared now");
                    return outputs;
                }
                self.v.rdp_share_call.insert(id, call);
                self.v.share_control.insert(call, ShareControl::default());
                self.outgoing.insert(call);
                out.event(AppEvent::CallStarted {
                    id: call,
                    peer: to,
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
                outputs
            }
            S::Selected(id, local) => match self.v.rdp_share_call.get(&id) {
                Some(&call) => self.engine.command(C::UpdateCall { call, local }, t),
                None => Vec::new(),
            },
            S::Notice(_, n) => {
                out.notice(NoticeKind::Info, n);
                Vec::new()
            }
            S::ControlRequest(id) => {
                let Some(&call) = self.v.rdp_share_call.get(&id) else {
                    return Vec::new();
                };
                let sc = self.v.share_control.entry(call).or_default();
                if sc.automatic {
                    // "Give control automatically": granted without asking.
                    if let Some(h) = self.v.rdp_shares.get(&id) {
                        let _ = h.tx.send(rdp_share_call::ToShare::AnswerControl(true));
                    }
                } else {
                    sc.requested = true;
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                }
                Vec::new()
            }
            S::Control(id, on) => {
                if let Some(&call) = self.v.rdp_share_call.get(&id) {
                    let sc = self.v.share_control.entry(call).or_default();
                    sc.granted = on;
                    sc.requested = false;
                    out.event(AppEvent::ShareControl {
                        call,
                        state: Some(*sc),
                    });
                }
                Vec::new()
            }
            S::Ended(id, why) => {
                self.v.rdp_shares.remove(&id);
                // Before its call: the video beside it stops too.
                if let Some(r) = self.v.hybrid_ready.remove(&id) {
                    self.v.hybrid_video.remove(&r.video_id);
                    if let Some(h) = self.v.handles.remove(&r.video_id) {
                        let _ = h.tx.send(video_call::ToVideo::Stop);
                    }
                }
                self.v.conf_rdp_share.retain(|_, s| *s != id);
                self.v.window_shares.remove(&id);
                let pending = self.v.rdp_share_to.remove(&id).is_some()
                    | self.v.rdp_share_conf.remove(&id).is_some();
                match self.v.rdp_share_call.remove(&id) {
                    Some(call) => {
                        self.v.share_control.remove(&call);
                        out.event(AppEvent::ShareControl { call, state: None });
                        out.notice(NoticeKind::Info, format!("screen sharing {why}"));
                        self.engine.command(C::Hangup { call }, t)
                    }
                    // Before the call went out: it could not start.
                    None if pending => {
                        out.notice(NoticeKind::Warning, format!("screen not shared: {why}"));
                        Vec::new()
                    }
                    // Stopped with its call (hung up or ended by the viewer).
                    None => Vec::new(),
                }
            }
        }
    }

    /// A share as video with RDP beside it: the call goes out once both descriptions are ready.
    pub(super) fn start_hybrid(&mut self, id: u32, out: &Out) -> Vec<Output> {
        let t = now();
        let ready = self
            .v
            .hybrid_ready
            .get(&id)
            .is_some_and(|r| r.video.is_some() && r.data.is_some());
        if !ready {
            return Vec::new();
        }
        let Some(r) = self.v.hybrid_ready.remove(&id) else {
            return Vec::new();
        };
        let (Some(video), Some(local), Some(to)) =
            (r.video, r.data, self.v.rdp_share_to.remove(&id))
        else {
            return Vec::new();
        };
        let call = self.engine.next_call_id();
        let policy = self.policy();
        let outputs = self.engine.command(
            C::ShareHybrid {
                to: to.clone(),
                local,
                video,
                policy,
            },
            t,
        );
        if !outputs.iter().any(|o| matches!(o, Output::Send(_))) {
            if let Some(h) = self.v.rdp_shares.remove(&id) {
                let _ = h.tx.send(rdp_share_call::ToShare::Stop);
            }
            if let Some(h) = self.v.handles.remove(&r.video_id) {
                let _ = h.tx.send(video_call::ToVideo::Stop);
            }
            out.notice(NoticeKind::Warning, "the screen cannot be shared now");
            return outputs;
        }
        self.v.rdp_share_call.insert(id, call);
        self.v.of_call.insert(call, r.video_id);
        self.v.own_shares.insert(call);
        self.v.hybrid_calls.insert(call);
        self.v.share_control.insert(call, ShareControl::default());
        self.outgoing.insert(call);
        out.event(AppEvent::CallStarted {
            id: call,
            peer: to,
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
        outputs
    }

    /// The RDP share of a call, if our screen is shared over RDP in it.
    pub(super) fn share_of_call(&self, call: u32) -> Option<&rdp_share_call::ShareHandle> {
        self.v
            .rdp_share_call
            .iter()
            .find(|(_, c)| **c == call)
            .and_then(|(id, _)| self.v.rdp_shares.get(id))
    }

    pub(super) fn rdp_event(&mut self, e: rdp_call::FromRdp, out: &Out) -> Vec<Output> {
        use rdp_call::FromRdp as R;
        let t = now();
        match e {
            R::Ready(rid, local) if self.v.conf_rdp_pending.contains_key(&rid) => {
                let Some(conversation) = self.v.conf_rdp_pending.remove(&rid) else {
                    return Vec::new();
                };
                let policy = self.policy();
                self.engine.command(
                    C::ViewConferenceRdp {
                        conversation,
                        local,
                        policy,
                    },
                    t,
                )
            }
            R::Ready(rid, local) => match self.v.pending_rdp.remove(&rid) {
                Some(call) => {
                    self.v.rdp_call_of.insert(rid, call);
                    let policy = self.policy();
                    self.engine.command(
                        C::AcceptRdpShare {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                }
                None => Vec::new(),
            },
            R::Selected(rid, local) => match self.v.rdp_call_of.get(&rid) {
                Some(&call) => self.engine.command(C::UpdateCall { call, local }, t),
                None => Vec::new(),
            },
            R::Notice(rid, n) => {
                if let Some(&call) = self.v.rdp_call_of.get(&rid) {
                    if n.starts_with("viewing") {
                        out.event(AppEvent::CallVideo {
                            id: call,
                            state: VideoState::Window,
                        });
                        // A screen shared 1:1 over RDP: control can be asked for.
                        if self.v.rdp.contains_key(&call) {
                            out.event(AppEvent::RemoteControl {
                                call,
                                state: Some(commscraft_ui::model::RemoteControl::Offered),
                            });
                        }
                    }
                }
                out.notice(NoticeKind::Info, n);
                Vec::new()
            }
            R::Control(rid, on) => {
                if let Some(&call) = self.v.rdp_call_of.get(&rid) {
                    use commscraft_ui::model::RemoteControl as Rc;
                    out.event(AppEvent::RemoteControl {
                        call,
                        state: Some(if on { Rc::Granted } else { Rc::Offered }),
                    });
                }
                Vec::new()
            }
            R::ControlRefused(rid, reason) => {
                if let Some(&call) = self.v.rdp_call_of.get(&rid) {
                    trace_line(&format!("control refused: reason {reason:#010x}"));
                    out.event(AppEvent::RemoteControl {
                        call,
                        state: Some(commscraft_ui::model::RemoteControl::Offered),
                    });
                    out.notice(
                        NoticeKind::Info,
                        "control of the shared screen was declined – the presenter can still give you control from their sharing toolbar",
                    );
                }
                Vec::new()
            }
            R::Ended(rid, why) => {
                let call = self
                    .v
                    .pending_rdp
                    .remove(&rid)
                    .or_else(|| self.v.rdp_call_of.remove(&rid));
                match call {
                    Some(call) if self.v.rdp.remove(&call).is_some() => {
                        out.event(AppEvent::CallVideo {
                            id: call,
                            state: VideoState::Failed(why),
                        });
                        // Viewing was all the call was for.
                        self.engine.command(C::Hangup { call }, t)
                    }
                    _ => Vec::new(),
                }
            }
        }
    }

    pub(super) fn to_media(&self, call: u32, m: calls::ToMedia) {
        if let Some(h) = self
            .media_of_call
            .get(&call)
            .and_then(|id| self.media.get(id))
        {
            let _ = h.tx.send(m);
        }
    }

    pub(super) fn stop_media(&mut self) {
        for (_, h) in std::mem::take(&mut self.media) {
            let _ = h.tx.send(calls::ToMedia::Stop);
        }
        for (_, h) in std::mem::take(&mut self.v.handles) {
            let _ = h.tx.send(video_call::ToVideo::Stop);
        }
        for (_, h) in std::mem::take(&mut self.v.rdp) {
            let _ = h.tx.send(rdp_call::ToRdp::Stop);
        }
        for (_, h) in std::mem::take(&mut self.v.rdp_shares) {
            let _ = h.tx.send(rdp_share_call::ToShare::Stop);
        }
        self.v.rdp_share_to.clear();
        self.v.rdp_share_conf.clear();
        self.v.conf_rdp_share.clear();
        self.v.window_shares.clear();
        self.v.rdp_share_call.clear();
        self.v.share_control.clear();
        for (_, (h, _)) in std::mem::take(&mut self.content) {
            let _ = h.tx.send(meeting_content::ToContent::Stop);
        }
    }

    /// Asks the photo thread for the photos of the user and the contacts, once provisioning
    /// (the photo policy, the address book service) is known; the thread fetches each once.
    /// The speaker and microphone for calls; running calls switch at once (MCE-05).
    pub(super) fn set_call_devices(&mut self, audio_device: String, mic_device: String) {
        if audio_device == self.audio_device && mic_device == self.mic_device {
            return;
        }
        self.audio_device = audio_device;
        self.mic_device = mic_device;
        let cfg = self.audio_config();
        for h in self.media.values() {
            let _ = h.tx.send(calls::ToMedia::Devices {
                speaker: cfg.device.clone(),
                microphone: cfg.capture_device.clone(),
            });
        }
    }

    /// The audio device for calls: the user's choice if the adapter accepts it, else the
    /// default.
    pub(super) fn audio_config(&self) -> commscraft_audio_alsa::Config {
        let chosen = commscraft_audio_alsa::Config {
            device: if self.audio_device.is_empty() {
                "default".into()
            } else {
                self.audio_device.clone()
            },
            capture_device: self.mic_device.clone(),
            ..Default::default()
        };
        if chosen.validate().is_ok() {
            chosen
        } else {
            commscraft_audio_alsa::Config::default()
        }
    }

    /// Asks the A/V MCU for a sender's video in this meeting (CA-13): the one watched stays
    /// while it sends, else the first candidate.
    pub(super) fn watch_meeting_video(&mut self, conversation: u32) {
        let Some((vid, current)) = self.v.conf_video.get(&conversation).copied() else {
            return;
        };
        let candidates = self
            .v
            .video_candidates
            .get(&conversation)
            .cloned()
            .unwrap_or_default();
        if current.is_some_and(|c| candidates.contains(&c)) {
            return;
        }
        if let Some(&msi) = candidates.first() {
            self.v.conf_video.insert(conversation, (vid, Some(msi)));
            if let Some(h) = self.v.handles.get(&vid) {
                let _ = h.tx.send(video_call::ToVideo::Source(msi));
            }
        }
    }

    /// A forwarding unit's further slots (SR-95): the candidates other than the main video, in
    /// order, at most three; the video thread asks for them only on the unit's terms, and the
    /// gallery shows each in the participant's tile.
    pub(super) fn fill_video_slots(&mut self, conversation: u32, out: &Out) {
        let Some((vid, current)) = self.v.conf_video.get(&conversation).copied() else {
            return;
        };
        let candidates = self
            .v
            .video_candidates
            .get(&conversation)
            .cloned()
            .unwrap_or_default();
        let slots: Vec<u32> = candidates
            .into_iter()
            .filter(|m| Some(*m) != current)
            .take(3)
            .collect();
        if self.v.slots_sent.get(&conversation) == Some(&slots) {
            return;
        }
        if let Some(h) = self.v.handles.get(&vid) {
            let _ = h.tx.send(video_call::ToVideo::Slots(slots.clone()));
        }
        if let Some(call) = self.conf_call.get(&conversation).copied() {
            let uris = self.v.video_uris.get(&conversation);
            let named: Vec<(u8, String)> = slots
                .iter()
                .enumerate()
                .filter_map(|(k, m)| {
                    uris.and_then(|u| u.get(m))
                        .map(|u| ((k + 1) as u8, u.clone()))
                })
                .collect();
            out.event(AppEvent::VideoSlots { call, slots: named });
        }
        self.v.slots_sent.insert(conversation, slots);
    }

    pub(super) fn media_event(&mut self, m: calls::FromMedia, out: &Out) -> Vec<Output> {
        let t = now();
        let policy = self.policy();
        match m {
            calls::FromMedia::Ready(id, local) if self.v.for_audio.contains_key(&id) => {
                self.v.ready_audio.insert(id, local);
                self.start_video_calls(out)
            }
            calls::FromMedia::Ready(id, local) => {
                if let Some(to) = self.pending_out.remove(&id) {
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: to.clone(),
                        incoming: false,
                        at: t,
                    });
                    self.engine.command(C::Call { to, local, policy }, t)
                } else if let Some((to, boss)) = self.pending_on_behalf.remove(&id) {
                    // AE-38: as the boss's delegate (P-Session-On-Behalf-Of: the engine).
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: to.clone(),
                        incoming: false,
                        at: t,
                    });
                    out.event(AppEvent::CallFor {
                        id: call,
                        meant_for: None,
                        acting_for: Some(boss.clone()),
                    });
                    self.engine.command(
                        C::CallOnBehalf {
                            to,
                            boss,
                            local,
                            policy,
                        },
                        t,
                    )
                } else if let Some((old, to)) = self.pending_transfer.remove(&id) {
                    // The call the transfer asked for (Referred-By, Replaces: the engine).
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    out.event(AppEvent::CallStarted {
                        id: call,
                        peer: to,
                        incoming: false,
                        at: t,
                    });
                    self.engine.command(
                        C::FollowTransfer {
                            call: old,
                            local,
                            policy,
                        },
                        t,
                    )
                } else if let Some(conversation) = self.pending_conf.remove(&id) {
                    // The meeting audio: an ordinary call to the A/V MCU (CA-02).
                    let call = self.engine.next_call_id();
                    self.media_of_call.insert(call, id);
                    self.outgoing.insert(call);
                    self.conf_call.insert(conversation, call);
                    self.carry_over(conversation, call);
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
                    self.engine.command(
                        C::JoinConferenceAudio {
                            conversation,
                            local,
                            policy,
                            language: None,
                        },
                        t,
                    )
                } else if let Some(call) = self.pending_in.remove(&id) {
                    self.media_of_call.insert(call, id);
                    self.engine.command(
                        C::AcceptCall {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                } else if let Some(call) = self.early_in.remove(&id) {
                    self.media_of_call.insert(call, id);
                    self.early_ready.insert(call, (id, local.clone()));
                    self.engine.command(
                        C::EarlyAnswer {
                            call,
                            local,
                            policy,
                        },
                        t,
                    )
                } else {
                    Vec::new()
                }
            }
            calls::FromMedia::Selected(id, local) => {
                match self.media_of_call.iter().find(|(_, m)| **m == id) {
                    Some((&call, _)) => self.engine.command(C::UpdateCall { call, local }, t),
                    None => Vec::new(),
                }
            }
            calls::FromMedia::Notice(_, what) => {
                out.notice(NoticeKind::Warning, what);
                Vec::new()
            }
            calls::FromMedia::Recorded(_, path) => {
                out.notice(
                    NoticeKind::Info,
                    format!("recording saved: {}", path.display()),
                );
                Vec::new()
            }
            calls::FromMedia::Failed(id, why) => {
                out.notice(NoticeKind::Error, format!("call media failed: {why}"));
                if let Some(h) = self.media.remove(&id) {
                    let _ = h.tx.send(calls::ToMedia::Stop);
                }
                match self.media_of_call.iter().find(|(_, m)| **m == id) {
                    Some((&call, _)) => self.engine.command(C::Hangup { call }, t),
                    None => {
                        // A transfer we could not follow: the REFER gets its failure.
                        if let Some((old, _)) = self.pending_transfer.remove(&id) {
                            return self.engine.command(C::DeclineTransfer { call: old }, t);
                        }
                        self.pending_out.remove(&id);
                        self.pending_on_behalf.remove(&id);
                        self.pending_in.remove(&id);
                        self.early_in.remove(&id);
                        self.pending_conf.remove(&id);
                        self.v.ready_audio.remove(&id);
                        if let Some(h) = self
                            .v
                            .for_audio
                            .remove(&id)
                            .and_then(|vid| self.v.handles.remove(&vid))
                        {
                            let _ = h.tx.send(video_call::ToVideo::Stop);
                        }
                        Vec::new()
                    }
                }
            }
            calls::FromMedia::OwnCaption(id, text) => {
                if let Some(call) = self
                    .media_of_call
                    .iter()
                    .find(|(_, m)| **m == id)
                    .map(|(c, _)| *c)
                {
                    out.event(AppEvent::OwnCaption { id: call, text });
                }
                Vec::new()
            }
            calls::FromMedia::Caption(id, c) => {
                if let Some(call) = self
                    .media_of_call
                    .iter()
                    .find(|(_, m)| **m == id)
                    .map(|(c, _)| *c)
                {
                    out.event(match c {
                        Ok(text) => AppEvent::Caption { id: call, text },
                        Err(reason) => AppEvent::CaptionsUnavailable { id: call, reason },
                    });
                }
                Vec::new()
            }
            calls::FromMedia::Live(id, q, held) => {
                let before = self.live_received.get(&id).copied().filter(|_| !held);
                let l = commscraft_client::quality::live(&q, before);
                self.live_received.insert(id, l.received);
                if let Some(call) = self
                    .media_of_call
                    .iter()
                    .find(|(_, m)| **m == id)
                    .map(|(c, _)| *c)
                {
                    let meeting = self.conf_call.values().any(|c| *c == call);
                    out.event(AppEvent::CallQuality {
                        id: call,
                        quality: quality_of(&l, meeting),
                    });
                }
                Vec::new()
            }
            calls::FromMedia::Quality(id, q) => {
                self.live_received.remove(&id);
                // QE-01: the quality report after every call with media, as the Windows client
                // sends it (the server's monitoring uses it).
                match self.ended_media.remove(&id) {
                    Some(call) => self.engine.command(
                        C::ReportQuality {
                            call,
                            audio: Box::new(calls::audio_line(&q)),
                        },
                        t,
                    ),
                    None => Vec::new(),
                }
            }
            calls::FromMedia::PeerBye(_) | calls::FromMedia::Dtmf(..) => Vec::new(),
        }
    }
}
