//! Persistent chat rooms: joining them at sign-in and what the room service reports.

use super::*;

impl Session {
    /// Once per sign-in, where provisioning names a persistent chat pool: the rooms are listed
    /// and joined without being asked for, quietly (a server without persistent chat is not
    /// asked at all).
    pub(super) fn rooms_at_sign_in(&mut self) -> Vec<Output> {
        if self.rooms_loaded || !self.engine.has_persistent_chat() {
            return Vec::new();
        }
        self.rooms_loaded = true;
        self.rooms_quiet = true;
        self.room_history.clear();
        self.engine.command(C::ChatRooms, now())
    }

    /// Persistent chat events: the room list is joined at once, each joined room's history is
    /// asked for once.
    pub(super) fn rooms_event(&mut self, x: commscraft_xccos::Event, out: &Out) -> Vec<Output> {
        use commscraft_xccos::Event as X;
        let t = now();
        match x {
            X::ChannelServer(_) => Vec::new(),
            X::ServerInfo { name, .. } => {
                let shown = if name.trim().is_empty() {
                    "persistent chat".to_string()
                } else {
                    name
                };
                if !self.rooms_quiet {
                    out.notice(NoticeKind::Info, format!("connected to {shown}"));
                }
                Vec::new()
            }
            X::Rooms(rooms) => {
                if rooms.is_empty() && !self.rooms_quiet {
                    out.notice(NoticeKind::Info, "you are a member of no chat room");
                }
                let uris: Vec<String> = rooms.iter().map(|r| r.uri.clone()).collect();
                for r in rooms {
                    out.event(room_event(&r, false));
                }
                if uris.is_empty() {
                    Vec::new()
                } else {
                    self.engine.command(C::JoinRooms { rooms: uris }, t)
                }
            }
            X::Joined(rooms) => {
                let mut o = Vec::new();
                for r in rooms {
                    out.event(room_event(&r, true));
                    if self.room_history.len() < 200 && self.room_history.insert(r.uri.clone()) {
                        o.extend(self.engine.command(C::RoomHistory { room: r.uri }, t));
                    }
                }
                o
            }
            X::History(rooms) => {
                for r in rooms {
                    let posts = r.messages.iter().map(room_post).collect();
                    out.event(AppEvent::RoomPosts {
                        room: r.uri,
                        posts,
                        history: true,
                    });
                }
                Vec::new()
            }
            X::Message(m) => {
                out.event(AppEvent::RoomPosts {
                    room: m.room.clone(),
                    posts: vec![room_post(&m)],
                    history: false,
                });
                Vec::new()
            }
            X::Failed { command, code } => {
                out.notice(
                    NoticeKind::Warning,
                    format!("chat room command {command} failed ({code})"),
                );
                Vec::new()
            }
        }
    }
}
