//! Desktop notifications: the application hands incoming calls, invitations and new messages
//! to the desktop's notification service (`org.freedesktop.Notifications`); the interface keeps
//! its own notification window only where there is none (`CommsUi::system_notifications`).

use crate::app::{CommsUi, Win};
use crate::model::{CallState, Presence};

impl CommsUi {
    /// Message notifications are off (option), or quiet while the own status is Do Not Disturb.
    pub fn quiet_for_messages(&self) -> bool {
        !self.prefs.message_alerts
            || (self.prefs.quiet_when_dnd && self.state.me.presence == Presence::DoNotDisturb)
    }

    /// Whether the own notification window would show something: an incoming call, an
    /// invitation, or a new message not yet shown (not while messages are quiet). `hidden`:
    /// the conversation windows are hidden with the main window, so a new message in one of
    /// them counts too.
    pub fn wants_attention(&self, hidden: bool) -> bool {
        let quiet = self.quiet_for_messages();
        self.state
            .calls
            .iter()
            .any(|c| c.state == CallState::Incoming)
            || !self.state.invitations.is_empty()
            || self.state.conversations.iter().any(|c| {
                !quiet
                    && c.unread > 0
                    && (hidden || !self.windows.contains(&Win::Conv(c.key)))
                    && !self.toasts_seen.contains(&(c.key, c.messages.len()))
            })
    }
}

#[cfg(test)]
mod tests {
    use crate::app::{CommsUi, Win};
    use crate::text::Lang;

    /// What the notification window would show while the windows are hidden behind the icon:
    /// new messages count, also in a conversation whose window was open, but not once shown,
    /// and not while messages are quiet.
    #[test]
    fn new_messages_want_attention_while_hidden() {
        let mut app = CommsUi::new(Lang::En, 0);
        crate::demo::populate(&mut app.state, 0, Lang::En);
        app.state.calls.clear();
        app.state.invitations.clear();
        for c in &mut app.state.conversations {
            c.unread = 0;
        }
        assert!(!app.wants_attention(true));
        let Some(c) = app.state.conversations.first_mut() else {
            panic!("the demo has conversations");
        };
        c.unread = 1;
        let (key, len) = (c.key, c.messages.len());
        assert!(app.wants_attention(true));
        app.windows.push(Win::Conv(key));
        assert!(!app.wants_attention(false), "its window shows it");
        assert!(app.wants_attention(true), "that window is hidden too");
        app.prefs.message_alerts = false;
        assert!(!app.wants_attention(true), "messages quiet");
        app.prefs.message_alerts = true;
        app.toasts_seen.insert((key, len));
        assert!(!app.wants_attention(true), "shown already");
    }
}
