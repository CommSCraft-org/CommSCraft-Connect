//! Test commands (`--commands FILE`): one command per line, appended to a file that the client
//! follows. They trigger exactly the actions a user can take in the interface, nothing more;
//! they exist for scripted tests on the owner's lab and for screenshots.
//!
//! `view chats|contacts|calls|meetings|settings` · `contacts groups|status|relationships|new` · `later` (the setup assistant's Later button) · `chat sip:ADDRESS` · `select TEXT|group` ·
//! `search TEXT` ·
//! `send TEXT` (to the selected conversation) · `group sip:ADDRESS` · `accept [N]` (the first invitation, or invitation N from 0) ·
//! `call sip:ADDRESS` · `videocall sip:ADDRESS` · `transfer sip:ADDRESS` · `answer` · `answervideo` ·
//! `viewscreen` · `sendfile PATH` (to the selected conversation, the file the dialog would pick) · `acceptfile` · `declinefile` (the newest offered file) · `urgent on|off` · `location [TEXT]` · `style [bold] [italic] [underline] [RRGGBB]` · `options [PAGE]` · `impane on|off` (the IM pane beside a call's stage) · `share [window|control]` (the desktop's dialog still asks; `control`: over RDP) · `grant yes|no` · `givecontrol on|off` · `autocontrol on|off` (our screen shared over RDP) · `hangup` · `addvideo` · `audioonly` · `hold` · `resume` · `mute` · `unmute` ·
//! `content` · `vote CONTENT CHOICE` · `draw CONTENT pen|highlighter|line X,Y X,Y …` ·
//! `draw CONTENT text X,Y TEXT` · `draw CONTENT erase ID` · `draw CONTENT clear` (on a whiteboard) ·
//! `newboard [TITLE]` · `newpoll QUESTION | CHOICE | CHOICE …` (new meeting content) ·
//! `status available|busy|dnd|away` · `shot FILE.png [conv|call|options]` · `close` (closes the main window as its close button
//! does: into the notification area where there is one) · `quit` (signs out and closes).

use crate::{now, DesktopApp};
use commscraft_ui::app::UiIntent;
use commscraft_ui::app::Win;
use commscraft_ui::model::{AppEvent, CallState, Presence, View};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

/// Longest command line taken.
const MAX_LINE: usize = 4096;

/// Follows the file from its current end (like `tail -f`) in a thread.
pub fn follow(path: PathBuf) -> Receiver<String> {
    let (tx, rx) = mpsc::sync_channel(64);
    std::thread::spawn(move || {
        let Ok(file) = std::fs::File::open(&path) else {
            eprintln!("commands: cannot open {}", path.display());
            return;
        };
        let mut r = BufReader::new(file);
        let _ = r.seek(SeekFrom::End(0));
        let mut line = String::new();
        loop {
            line.clear();
            match r.read_line(&mut line) {
                Ok(0) => std::thread::sleep(Duration::from_millis(200)),
                Ok(_) => {
                    let l: String = line.trim().chars().take(MAX_LINE).collect();
                    if !l.is_empty() && tx.send(l).is_err() {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });
    rx
}

pub fn run(app: &mut DesktopApp, line: &str) {
    let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
    let arg = arg.trim();
    match cmd {
        "view" => {
            let v = match arg {
                "contacts" => View::Contacts,
                "calls" => View::Calls,
                "meetings" => View::Meetings,
                "settings" => View::Settings,
                "rooms" => View::Rooms,
                _ => View::Chats,
            };
            app.ui.set_view(v);
        }
        "layout" => {
            // The interface: "modern" (UI package v2) or the default window structure.
            app.ui.prefs.modern_layout = arg == "modern";
        }
        "later" => {
            // The setup assistant's Later button.
            app.ui.close_setup();
            let intents = app.ui.take_intents();
            for i in intents {
                app.handle(i);
            }
        }
        "contacts" => {
            use commscraft_ui::app::ContactsView as V;
            app.ui.set_contacts_view(match arg {
                "status" => V::Status,
                "relationships" => V::Relationships,
                "new" => V::New,
                _ => V::Groups,
            });
        }
        "chat" => {
            app.ui.chat_with(arg);
            let intents = app.ui.take_intents();
            for i in intents {
                app.handle(i);
            }
        }
        "select" => {
            // The newest conversation whose title contains the text ("group" picks groups).
            let mut list: Vec<_> = app.ui.state.conversations.iter().collect();
            list.sort_by_key(|c| std::cmp::Reverse(c.last_activity));
            let hit = list
                .iter()
                .find(|c| {
                    if arg == "group" {
                        c.is_group()
                    } else {
                        c.title.contains(arg)
                    }
                })
                .map(|c| c.key);
            if let Some(k) = hit {
                app.ui.select_conversation(k);
            }
        }
        "options" => {
            // The options window on page N (0 = general), as the gear opens it.
            app.ui.open_options(arg.trim().parse().unwrap_or(0));
        }
        "style" => {
            // `style [bold] [italic] [underline] [RRGGBB]`: the look of our messages, as the
            // options set it.
            let p = &mut app.ui.prefs;
            p.im_bold = arg.split_whitespace().any(|w| w == "bold");
            p.im_italic = arg.split_whitespace().any(|w| w == "italic");
            p.im_underline = arg.split_whitespace().any(|w| w == "underline");
            p.im_color = arg
                .split_whitespace()
                .find(|w| w.len() == 6 && w.chars().all(|c| c.is_ascii_hexdigit()))
                .and_then(|w| u32::from_str_radix(w, 16).ok())
                .map(|v| [(v >> 16) as u8, (v >> 8) as u8, v as u8]);
            app.handle(UiIntent::PrefsChanged);
        }
        "location" => {
            // `location TEXT` sets the own location (`location` alone clears it).
            app.handle(UiIntent::SetLocation(arg.to_string()));
        }
        "urgent" => {
            // The composer's "!": `urgent on|off` for the selected conversation.
            if let Some(key) = app.ui.selected_conversation() {
                let on = arg != "off";
                app.ui.set_urgent(key, on);
                app.handle(UiIntent::SetUrgent { key, urgent: on });
            }
        }
        "impane" => {
            // The chat button on a call's stage: `impane on|off`.
            if let Some(key) = app.ui.selected_conversation() {
                app.ui.set_im_pane(key, arg != "off");
            }
        }
        "sendfile" => {
            // As Present → send a file in the selected conversation, with the file the user
            // would pick in the desktop's dialog.
            let peer = app
                .ui
                .selected_conversation()
                .and_then(|k| app.ui.state.conversation(k))
                .and_then(|c| c.peer.clone());
            if let (Some(to), Some(w)) = (peer, app.worker.as_ref()) {
                let _ = w.sender().try_send(crate::session::ToWorker::SendFile {
                    to,
                    path: PathBuf::from(arg),
                });
            }
        }
        "acceptfile" | "declinefile" => {
            // The Accept or Decline button of the newest offered file.
            if let Some(f) = app
                .ui
                .state
                .files
                .iter()
                .rev()
                .find(|f| f.state == commscraft_ui::model::FileState::Offered)
            {
                let id = f.id;
                app.handle(UiIntent::FileDecision {
                    id,
                    accept: cmd == "acceptfile",
                });
            }
        }
        "share" => {
            // As Present → share the screen (or `share window`) in the selected conversation;
            // the desktop's own dialog still asks the user.
            if let Some(key) = app.ui.selected_conversation() {
                app.handle(UiIntent::ShareScreen {
                    key,
                    windows: arg == "window",
                    control: arg == "control",
                });
            }
        }
        "grant" | "givecontrol" | "autocontrol" => {
            // Our screen shared over RDP (`share control`): answer the viewer's request
            // (`grant yes|no`), give or take back control (`givecontrol on|off`), or grant
            // requests without asking (`autocontrol on|off`).
            let on = matches!(arg, "yes" | "on");
            let shared = app.ui.state.share_control.keys().next_back().copied();
            if let Some(call) = shared {
                app.handle(match cmd {
                    "grant" => UiIntent::AnswerControl { call, yes: on },
                    "givecontrol" => UiIntent::GiveControl { call, on },
                    _ => UiIntent::AutoControl { call, on },
                });
            }
        }
        "send" => {
            if let Some(key) = app.ui.selected_conversation() {
                app.ui.state.apply(AppEvent::OwnText {
                    key,
                    text: arg.to_string(),
                    at: now(),
                });
                app.handle(UiIntent::SendMessage {
                    key,
                    text: arg.to_string(),
                });
            }
        }
        "search" => app.ui.set_search(arg),
        "group" => app.handle(UiIntent::StartGroup {
            invite: vec![arg.to_string()],
        }),
        // `addcontact sip:ADDRESS [GROUP]` · `removecontact sip:ADDRESS` ·
        // `movecontact|copycontact sip:ADDRESS GROUP` · `addgroup NAME` · `delgroup NAME`
        "addcontact" | "movecontact" | "copycontact" => {
            let (uri, group) = match arg.split_once(' ') {
                Some((u, g)) => (u.to_string(), Some(g.trim().to_string())),
                None => (arg.to_string(), None),
            };
            if cmd == "addcontact" {
                let name = app.ui.state.known_name(&uri);
                app.handle(UiIntent::AddContact { uri, name, group })
            } else if let Some(group) = group {
                if cmd == "copycontact" {
                    app.handle(UiIntent::CopyContact { uri, group })
                } else {
                    app.handle(UiIntent::MoveContact { uri, group })
                }
            }
        }
        // `relation sip:ADDRESS blocked|colleagues|workgroup|family|external|auto`
        "relation" => {
            use commscraft_ui::model::Relation as R;
            let (uri, r) = arg.split_once(' ').unwrap_or((arg, ""));
            let relation = match r.trim() {
                "blocked" => Some(R::Blocked),
                "colleagues" => Some(R::Colleagues),
                "workgroup" => Some(R::Workgroup),
                "family" => Some(R::Family),
                "external" => Some(R::External),
                _ => None,
            };
            app.handle(UiIntent::SetRelation {
                uri: uri.to_string(),
                relation,
            })
        }
        "removecontact" => app.handle(UiIntent::RemoveContact {
            uri: arg.to_string(),
        }),
        "addgroup" => app.handle(UiIntent::AddGroup {
            name: arg.to_string(),
        }),
        "delgroup" => app.handle(UiIntent::DeleteGroup {
            name: arg.to_string(),
        }),
        // `conf promote|demote|remove|mute|unmute sip:ADDRESS`, `conf admit [sip:ADDRESS]`,
        // `conf deny sip:ADDRESS`, `conf lock|unlock|muteall|unmuteall` – in the selected meeting
        "conf" => {
            use commscraft_ui::model::ConfCommand as K;
            let (what, user) = arg.split_once(' ').unwrap_or((arg, ""));
            let user = user.trim().to_string();
            let command = match what {
                "promote" | "demote" => Some(K::Role {
                    user,
                    presenter: what == "promote",
                }),
                "remove" => Some(K::Remove(user)),
                "mute" | "unmute" => Some(K::MuteUser {
                    user,
                    mute: what == "mute",
                }),
                "admit" => Some(K::Admit(if user.is_empty() {
                    Vec::new()
                } else {
                    vec![user]
                })),
                "deny" => Some(K::Deny(user)),
                "lock" | "unlock" => Some(K::Lock(what == "lock")),
                "muteall" | "unmuteall" => Some(K::MuteAudience(what == "muteall")),
                "end" => Some(K::End),
                _ => None,
            };
            if let (Some(key), Some(command)) = (app.ui.selected_conversation(), command) {
                app.handle(UiIntent::ConferenceCommand { key, command })
            }
        }
        // `schedule MINUTES SUBJECT` · `cancelmeeting CONFERENCE-ID` · `meetings`
        "schedule" => {
            let (m, subject) = arg.split_once(' ').unwrap_or((arg, "Test"));
            app.handle(UiIntent::ScheduleMeeting {
                subject: subject.to_string(),
                minutes: m.parse().unwrap_or(60),
                access: commscraft_ui::model::MeetingAccess::Organisation,
                join: false,
            })
        }
        "cancelmeeting" => app.handle(UiIntent::CancelMeeting {
            conference_id: arg.trim().to_string(),
        }),
        "meetings" => app.handle(UiIntent::RefreshMeetings),
        // `meetingaudio`: join the audio of the selected meeting
        "notices" => {
            for n in &app.ui.state.notices {
                println!("notice: {}", n.text);
            }
        }
        // `history` · `openhistory N` (N-th entry, from 0)
        "history" => app.handle(UiIntent::LoadHistory),
        "openhistory" => {
            let id = match &app.ui.state.history {
                Some(Ok(l)) => l
                    .get(arg.trim().parse::<usize>().unwrap_or(0))
                    .map(|e| e.id.clone()),
                _ => None,
            };
            if let Some(id) = id {
                app.ui.state.history_open = Some((id.clone(), None));
                app.handle(UiIntent::OpenHistory { id })
            }
        }
        // `end`: end the selected conversation
        "end" => {
            if let Some(key) = app.ui.selected_conversation() {
                app.handle(UiIntent::EndConversation { key })
            }
        }
        // `meetingscreen`: view what is shared in the selected meeting
        "meetingscreen" => {
            if let Some(key) = app.ui.selected_conversation() {
                app.handle(UiIntent::ViewMeetingScreen { key })
            }
        }
        "meetingaudio" | "meetingvideo" => {
            if let Some(key) = app.ui.selected_conversation() {
                app.handle(if cmd == "meetingvideo" {
                    UiIntent::JoinMeetingVideo { key }
                } else {
                    UiIntent::JoinMeetingAudio { key }
                })
            }
        }
        // `joinlink https://…`
        "joinlink" => app.handle(UiIntent::JoinMeetingLink {
            link: arg.trim().to_string(),
        }),
        // As the notification's "Join" button: through the interface, so its audio choice
        // follows.
        "accept" => app.ui.emit(UiIntent::AcceptInvitation {
            index: arg.parse().unwrap_or(0),
        }),
        // The content of the selected meeting conversation; `vote CONTENT CHOICE` in its polls.
        "content" => {
            if let Some(key) = app.ui.selected_conversation() {
                app.handle(UiIntent::JoinContent { key })
            }
        }
        // `newboard [TITLE]`, `newpoll QUESTION | CHOICE | CHOICE …` (in the selected meeting).
        "newboard" | "newpoll" => {
            use commscraft_ui::content::NewContent;
            let content = if cmd == "newboard" {
                Some(NewContent::Whiteboard {
                    title: if arg.trim().is_empty() {
                        "Whiteboard".into()
                    } else {
                        arg.trim().into()
                    },
                })
            } else {
                let mut p = arg.split('|').map(str::trim);
                let question = p.next().unwrap_or("").to_string();
                let choices: Vec<String> =
                    p.filter(|c| !c.is_empty()).map(str::to_string).collect();
                (!question.is_empty() && choices.len() >= 2)
                    .then_some(NewContent::Poll { question, choices })
            };
            if let (Some(key), Some(content)) = (app.ui.selected_conversation(), content) {
                app.handle(UiIntent::CreateContent { key, content })
            }
        }
        "draw" => {
            use commscraft_ui::content::{Draw, ShapeKind};
            let mut w = arg.split_whitespace();
            let content = w.next().and_then(|x| x.parse::<i64>().ok());
            let what = w.next().unwrap_or("");
            let rest: Vec<&str> = w.collect();
            let point = |s: &str| {
                let (x, y) = s.split_once(',')?;
                Some((x.parse::<i32>().ok()?, y.parse::<i32>().ok()?))
            };
            let draw = match what {
                "pen" | "highlighter" | "line" => Some(Draw::Stroke {
                    kind: match what {
                        "pen" => ShapeKind::Pen,
                        "highlighter" => ShapeKind::Highlighter,
                        _ => ShapeKind::Line,
                    },
                    points: rest.iter().filter_map(|p| point(p)).collect(),
                    color: [220, 30, 30],
                    width: if what == "highlighter" { 6 } else { 2 },
                }),
                "text" => rest.first().and_then(|p| point(p)).map(|at| Draw::Text {
                    at,
                    text: rest.get(1..).unwrap_or_default().join(" "),
                    color: [30, 80, 220],
                }),
                "erase" => Some(Draw::Erase(
                    rest.iter().filter_map(|x| x.parse().ok()).collect(),
                )),
                "clear" => Some(Draw::Clear),
                _ => None,
            };
            if let (Some(key), Some(content), Some(draw)) =
                (app.ui.selected_conversation(), content, draw)
            {
                app.handle(UiIntent::Draw { key, content, draw })
            }
        }
        "vote" => {
            let mut w = arg.split_whitespace().map(|x| x.parse::<i64>().ok());
            if let (Some(key), Some(Some(content)), Some(Some(choice))) =
                (app.ui.selected_conversation(), w.next(), w.next())
            {
                app.handle(UiIntent::Vote {
                    key,
                    content,
                    choice,
                })
            }
        }
        // The transcript of the active call: asks everyone in the chat (on), ends it (off).
        "transcript" => {
            if let Some(c) = app.ui.state.active_call().cloned() {
                app.handle(UiIntent::Transcript {
                    call: c.id,
                    on: arg.trim() != "off",
                });
            }
        }
        "call" => {
            app.ui.set_view(View::Calls);
            app.handle(UiIntent::CallUser {
                peer: arg.to_string(),
            })
        }
        "videocall" => {
            app.ui.set_view(View::Calls);
            app.handle(UiIntent::VideoCall {
                peer: arg.to_string(),
            })
        }
        "transfer" => {
            if let Some(c) = app.ui.state.active_call().cloned() {
                app.handle(UiIntent::Transfer {
                    id: c.id,
                    peer: arg.to_string(),
                });
            }
        }
        "answer" | "answervideo" | "viewscreen" | "hangup" | "hold" | "resume" | "mute"
        | "unmute" | "addvideo" | "audioonly" => {
            let Some(c) = app.ui.state.active_call().cloned() else {
                eprintln!("commands: no call");
                return;
            };
            let i = match cmd {
                "answer" if c.state == CallState::Incoming => UiIntent::AnswerCall { id: c.id },
                "answer" => return,
                "answervideo" if c.state == CallState::Incoming => {
                    UiIntent::AnswerVideo { id: c.id }
                }
                "viewscreen" if c.state == CallState::Incoming => UiIntent::ViewScreen { id: c.id },
                "answervideo" | "viewscreen" => return,
                "hangup" => UiIntent::HangUp { id: c.id },
                "hold" => UiIntent::Hold {
                    id: c.id,
                    hold: true,
                },
                "resume" => UiIntent::Hold {
                    id: c.id,
                    hold: false,
                },
                "mute" => UiIntent::Mute {
                    id: c.id,
                    muted: true,
                },
                "addvideo" => UiIntent::CallVideo { id: c.id, on: true },
                "audioonly" => UiIntent::CallVideo {
                    id: c.id,
                    on: false,
                },
                _ => UiIntent::Mute {
                    id: c.id,
                    muted: false,
                },
            };
            app.handle(i);
        }
        "status" => {
            let p = match arg {
                "busy" => Presence::Busy,
                "dnd" => Presence::DoNotDisturb,
                "away" => Presence::Away,
                "brb" => Presence::BeRightBack,
                "offwork" => Presence::OffWork,
                "offline" => Presence::Offline,
                "reset" => return app.handle(UiIntent::ResetStatus),
                _ => Presence::Available,
            };
            app.handle(UiIntent::SetPresence(p));
        }
        // `idle SECONDS` (a test's idle time instead of the desktop's; `idle` alone: the desktop's)
        "idle" => app.idle_override = arg.trim().parse().ok(),
        // `note TEXT` (empty: remove the note)
        "note" => app.handle(UiIntent::SetNote(arg.trim().to_string())),
        // `typing on|off`: the typing notification in the selected conversation.
        "typing" => {
            if let Some(key) = app.ui.selected_conversation() {
                app.handle(UiIntent::Typing {
                    key,
                    typing: arg.trim() != "off",
                });
            }
        }
        // `expand ADDRESS`: the members of a distribution group (as opening it in the contact list).
        "expand" => app.handle(UiIntent::ExpandGroup {
            email: arg.trim().to_string(),
        }),
        // `card ADDRESS` or `card NAME`: the contact card of this person (a name: the first
        // contact whose display name contains it).
        "card" => {
            let uri = commscraft_ui::normalise_address(arg.trim()).or_else(|| {
                app.ui
                    .state
                    .contacts
                    .values()
                    .find(|c| c.display_name().contains(arg))
                    .map(|c| c.uri.clone())
            });
            if let Some(uri) = uri {
                app.ui.open_card(&uri);
            }
        }
        // `testspeaker` / `testmic`: the device tests of Options › Audio with the kept devices.
        "testspeaker" => app.handle(UiIntent::TestSpeaker {
            device: app.ui.prefs.audio_device.clone(),
        }),
        "testmic" => app.handle(UiIntent::TestMicrophone {
            device: app.ui.prefs.mic_device.clone(),
        }),
        // `shot FILE [conv|call|options]`: the main window, or the first window of that kind.
        "shot" => {
            let mut w = arg.split_whitespace();
            let file = w.next().unwrap_or("shot.png");
            let target = w.next().and_then(|kind| {
                app.ui.windows().iter().copied().find(|x| {
                    matches!(
                        (kind, x),
                        ("conv", Win::Conv(_))
                            | ("call", Win::Call(_))
                            | ("options", Win::Options)
                            | ("card", Win::Card)
                    )
                })
            });
            app.shots.push_back((PathBuf::from(file), false, target))
        }
        "close" => {
            if let Some(c) = &app.ctx {
                c.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
            }
        }
        "quit" => {
            app.handle(UiIntent::SignOut);
            app.close_at = Some(std::time::Instant::now());
        }
        other => eprintln!("commands: unknown command {other}"),
    }
}
