//! Interface tests through the accessibility tree (egui_kittest): no network, no GPU.

// Test helpers may fail loudly.
#![allow(clippy::expect_used)]

use commscraft_ui::app::Win;
use commscraft_ui::app::{CommsUi, UiIntent};
use commscraft_ui::demo;
use commscraft_ui::model::{AppEvent, CallKind, Capabilities, Connection, Delivery, Gate};
use commscraft_ui::text::Lang;
use egui::{FontDefinitions, FontFamily};
use egui_kittest::kittest::{NodeT, Queryable};
use egui_kittest::Harness;

const NOW: u64 = 1_779_000_000;

struct State {
    ui: CommsUi,
    intents: Vec<UiIntent>,
}

fn fonts(ctx: &egui::Context) {
    // egui's own fonts (tests only) and the bold family the application defines.
    let mut defs = FontDefinitions::default();
    let regular = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    defs.families
        .insert(FontFamily::Name(commscraft_ui::theme::BOLD.into()), regular);
    commscraft_ui::install_icons(&mut defs);
    ctx.set_fonts(defs);
}

fn harness(ui: CommsUi, size: (f32, f32)) -> Harness<'static, State> {
    Harness::builder()
        .with_size(egui::vec2(size.0, size.1))
        .with_context_setup(fonts)
        .build_ui_state(
            |ui, s: &mut State| {
                let out = s.ui.show(ui, NOW);
                if s.ui.demo {
                    for i in &out {
                        demo::handle(&mut s.ui.state, i, NOW, Lang::De);
                    }
                }
                s.intents.extend(out);
            },
            State {
                ui,
                intents: Vec::new(),
            },
        )
}

fn demo_ui(lang: Lang) -> CommsUi {
    let mut ui = CommsUi::new(lang, 3600);
    demo::start(&mut ui, NOW);
    ui
}

/// The button with this label (a heading may carry the same words).
fn button<'a>(h: &'a Harness<'static, State>, label: &'a str) -> egui_kittest::Node<'a> {
    h.query_all_by_label(label)
        .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
        .expect("a button")
}

/// The text field with this accessible label (its caption has the same label).
fn field<'a>(h: &'a Harness<'static, State>, label: &'a str) -> egui_kittest::Node<'a> {
    h.query_all_by_label(label)
        .find(|n| n.accesskit_node().role() == egui::accesskit::Role::TextInput)
        .expect("a text field")
}

#[test]
fn the_sign_in_clears_the_password() {
    let ui = CommsUi::new(Lang::En, 0);
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    // The user name is under "Advanced" (I-20: address and password first).
    h.get_by_label("Advanced").click();
    h.run();
    for (label, text) in [
        ("Sign-in address", "mara@beispiel.invalid"),
        ("User name (optional)", "mara"),
        ("Password", "geheim-123"),
    ] {
        let f = field(&h, label);
        f.focus();
        f.type_text(text);
        h.run();
    }
    h.run();
    button(&h, "Sign in").click();
    h.run();
    let sent = h
        .state()
        .intents
        .iter()
        .find_map(|i| match i {
            UiIntent::SignIn(f) => Some(f.clone()),
            _ => None,
        })
        .expect("a sign-in intent");
    assert_eq!(sent.address, "sip:mara@beispiel.invalid");
    assert_eq!(sent.password, "geheim-123");
    // The debug form never shows the password.
    assert!(!format!("{sent:?}").contains("geheim"));
    // The field is empty again; the address stays for the next attempt.
    assert_eq!(
        field(&h, "Password").accesskit_node().value(),
        Some(String::new())
    );
}

#[test]
fn a_failed_sign_in_says_why() {
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.state.apply(AppEvent::Connection(Connection::Failed(
        "no server reachable".into(),
    )));
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert!(h
        .query_by_label_contains("Anmeldung fehlgeschlagen: no server reachable")
        .is_some());
    // Still the sign-in form, no conversation view behind it.
    assert!(h.query_by_label("Kontakte").is_none());
}

#[test]
fn a_foreign_server_needs_an_explicit_yes() {
    use commscraft_ui::model::TrustQuestion;
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.state.apply(AppEvent::Connection(Connection::Connecting));
    ui.state.apply(AppEvent::TrustQuestion(TrustQuestion {
        host: "sip.hoster.invalid".into(),
        domain: "hoster.invalid".into(),
        user_domain: "beispiel.invalid".into(),
        named_by: "lyncdiscover.beispiel.invalid".into(),
        from_presence: false,
        from_provisioning: false,
        password_grant: false,
    }));
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert!(h
        .query_by_label_contains("sip.hoster.invalid gehört nicht zu Ihrer SIP-Domäne")
        .is_some());
    button(&h, "Nicht vertrauen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::AnswerTrust(false)));
    assert!(h.state().ui.state.trust_question.is_none());
}

/// The Exchange address from contacts' presence is asked about with its own text; yes trusts.
#[test]
fn an_exchange_address_from_presence_needs_an_explicit_yes() {
    use commscraft_ui::model::TrustQuestion;
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.state.apply(AppEvent::TrustQuestion(TrustQuestion {
        host: "ews.hoster.invalid".into(),
        domain: "hoster.invalid".into(),
        user_domain: "beispiel.invalid".into(),
        named_by: String::new(),
        from_presence: true,
        from_provisioning: false,
        password_grant: false,
    }));
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert!(h
        .query_by_label_contains("nennen in ihrer Präsenz den Exchange-Server ews.hoster.invalid")
        .is_some());
    button(&h, "hoster.invalid vertrauen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::AnswerTrust(true)));
    assert!(h.state().ui.state.trust_question.is_none());
}

/// A web service the own server named in its provisioning (address book, distribution lists)
/// on a host outside the SIP domain: asked about with exactly that host; yes trusts it.
#[test]
fn a_provisioned_service_outside_the_domain_needs_an_explicit_yes() {
    use commscraft_ui::model::TrustQuestion;
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.state.apply(AppEvent::TrustQuestion(TrustQuestion {
        host: "web.hoster.invalid".into(),
        domain: "web.hoster.invalid".into(),
        user_domain: "beispiel.invalid".into(),
        named_by: String::new(),
        from_presence: false,
        from_provisioning: true,
        password_grant: false,
    }));
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert!(h
        .query_by_label_contains("Ihr Anmeldeserver hat ihn nach der Anmeldung als Dienst für Adressbuch, Suche und Verteilerlisten genannt")
        .is_some());
    button(&h, "web.hoster.invalid vertrauen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::AnswerTrust(true)));
}

const BIG: (f32, f32) = (1400.0, 900.0);

/// The demo without its sample call and unread messages: no window covers the main window
/// (embedded windows lie on top of it in tests).
fn demo_quiet() -> CommsUi {
    let mut ui = demo_ui(Lang::De);
    ui.state.calls.clear();
    for c in &mut ui.state.conversations {
        c.unread = 0;
    }
    ui
}

/// Opens a conversation of the conversations tab by its title.
fn open_conversation(h: &mut Harness<'static, State>, title: &str) {
    button(h, "Unterhaltungen").click();
    h.run();
    h.get_by_label_contains(&format!("{title},")).click();
    h.run();
    h.run();
}

fn online() -> CommsUi {
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.state.apply(AppEvent::Connection(Connection::Connected));
    let mut caps = Capabilities::demo();
    caps.audio_call = Gate::Available;
    caps.video_call = Gate::Available;
    caps.transfer = Gate::Available;
    caps.hold = Gate::Available;
    ui.state.apply(AppEvent::Capabilities(caps));
    ui
}

#[test]
fn the_main_window_has_the_four_tabs_and_marks_the_demo() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    for tab in ["Kontakte", "Unterhaltungen", "Besprechungen", "Optionen"] {
        assert!(h.query_by_label(tab).is_some(), "{tab}");
    }
    // No telephony in this interface: no phone tab, no keypad for numbers.
    assert!(h.query_by_label("Telefon").is_none());
    assert!(h.query_by_label("Telefone").is_none());
    assert!(h.query_by_label_contains("DEMO").is_some());
    // (Anna is in a group and in the demo distribution list.)
    assert!(
        h.query_all_by_label_contains("Anna Weber, Beschäftigt")
            .count()
            > 0
    );
    // No alarm or situation views (out of scope).
    assert!(h.query_by_label_contains("Alarm").is_none());
    // No conversation window opens by itself.
    assert!(!h
        .state()
        .ui
        .windows()
        .iter()
        .any(|w| matches!(w, Win::Conv(_))));
}

#[test]
fn a_conversation_opens_in_its_own_window_and_enter_sends() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    let key = h.state().ui.selected_conversation().unwrap();
    assert!(h.state().ui.windows().contains(&Win::Conv(key)));
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("Hallo zusammen");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h.state().intents.contains(&UiIntent::SendMessage {
        key,
        text: "Hallo zusammen".into()
    }));
    let last = h
        .state()
        .ui
        .state
        .conversation(key)
        .unwrap()
        .messages
        .back()
        .unwrap()
        .clone();
    assert_eq!(last.delivery, Delivery::Unknown);
    // Not built: disabled, with the reason.
    for label in ["+ Datei", "Formatierung"] {
        assert!(
            h.get_by_label(label).accesskit_node().is_disabled(),
            "{label}"
        );
    }
}

#[test]
fn ringing_is_not_connected_and_the_call_has_its_window() {
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 7,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallRinging { id: 7 });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    // As in the Windows client: the call is on the stage of its conversation window.
    let key = h
        .state()
        .ui
        .state
        .conversation_with("sip:tim@beispiel.invalid")
        .expect("a conversation for the call");
    assert!(h.state().ui.windows().contains(&Win::Conv(key)));
    assert!(!h.state().ui.windows().contains(&Win::Call(7)));
    assert!(h.query_all_by_label_contains("Es klingelt").count() > 0);
    assert_eq!(h.query_all_by_label_contains("verbunden").count(), 0);
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::CallConnected { id: 7, at: NOW });
    h.run();
    assert!(h.query_all_by_label_contains("Audio verbunden").count() > 0);
    // Ended: the window goes.
    h.state_mut().ui.state.apply(AppEvent::CallEnded {
        id: 7,
        status: 0,
        at: NOW,
    });
    h.run();
    // Ended: the stage goes, the conversation stays.
    assert!(h.state().ui.windows().contains(&Win::Conv(key)));
    assert_eq!(h.query_all_by_label_contains("Audio verbunden").count(), 0);
}

#[test]
fn a_connected_call_can_be_transferred_from_its_window() {
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 3,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallConnected { id: 3, at: NOW });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    button(&h, "Anrufsteuerung").click();
    h.run();
    button(&h, "Übertragen").click();
    h.run();
    h.get_by_label("An eine Person …").click();
    h.run();
    assert!(h.query_by_label_contains("Anruf übertragen").is_some());
}

#[test]
fn the_search_finds_contacts() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    let f = field(&h, "Suchbegriff");
    f.focus();
    f.type_text("anna");
    h.run();
    assert!(h.query_all_by_label_contains("Anna Weber").count() > 0);
    assert_eq!(h.query_all_by_label_contains("Lena Vogt").count(), 0);
}

#[test]
fn the_classic_search_lists_people_as_in_the_windows_client() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    let f = field(&h, "Suchbegriff");
    f.focus();
    f.type_text("anna");
    h.run();
    // One tab, the people as contact rows; no conversations, messages or history.
    assert!(h.query_by_label("MEINE KONTAKTE").is_some());
    assert!(h.query_by_label_contains("Anna Weber, ").is_some());
    assert!(h.query_by_label_contains("Verlauf laden").is_none());
    assert!(h.query_by_label("NACHRICHTEN").is_none());
}

#[test]
fn the_classic_search_adds_the_address_book_and_says_when_nothing_matched() {
    let mut h = harness(online(), (420.0, 760.0));
    h.run();
    let f = field(&h, "Suchbegriff");
    f.focus();
    f.type_text("qxz");
    // The address book is asked once the text rests (not on every key).
    h.run();
    assert!(!h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SearchDirectory { .. })));
    for _ in 0..8 {
        std::thread::sleep(std::time::Duration::from_millis(100));
        h.run();
    }
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SearchDirectory { text } if text == "qxz")));
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::SearchResults(Vec::new()));
    h.run();
    assert!(h
        .query_by_label_contains("Keine genaue Übereinstimmung gefunden")
        .is_some());
    h.state_mut().ui.state.apply(AppEvent::SearchResults(vec![
        commscraft_ui::model::Contact::new(
            "sip:qxz@beispiel.invalid",
            "Quentin Xaver Zander",
            commscraft_ui::model::Source::Directory,
        ),
    ]));
    h.run();
    assert!(h
        .query_all_by_label_contains("Quentin Xaver Zander")
        .next()
        .is_some());
    assert!(h
        .query_by_label_contains("Keine genaue Übereinstimmung gefunden")
        .is_none());
}

#[test]
fn earlier_conversations_are_limited_to_the_person() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    h.query_all_by_label_contains("Anna Weber, ")
        .next()
        .expect("Anna's row")
        .click_secondary();
    h.run();
    h.get_by_label("Frühere Unterhaltungen suchen").click();
    h.run();
    assert!(h
        .query_by_label_contains("Frühere Unterhaltungen mit Anna Weber")
        .is_some());
    h.get_by_label("Alle anzeigen").click();
    h.run();
    assert!(h
        .query_by_label_contains("Frühere Unterhaltungen mit")
        .is_none());
}

#[test]
fn english_texts_render() {
    let mut h = harness(demo_ui(Lang::En), (420.0, 760.0));
    h.run();
    assert!(h.query_by_label("Contacts").is_some());
    assert!(h.query_by_label_contains("DEMO").is_some());
}

#[test]
fn empty_and_offline_states_have_words() {
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.state.apply(AppEvent::Connection(Connection::Connected));
    let mut h = harness(ui, (420.0, 760.0));
    h.run();
    assert!(h.query_by_label("Die Kontaktliste ist leer.").is_some());
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::Connection(Connection::Disconnected("TLS".into())));
    h.run();
    assert!(h
        .query_by_label_contains("Verbindung getrennt – TLS")
        .is_some());
    button(&h, "Neu anmelden").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::SignOut));
}

#[test]
fn double_scale_still_lays_out() {
    let mut ui = demo_ui(Lang::De);
    ui.prefs.scale = 2.0;
    let mut h = harness(ui, (840.0, 1500.0));
    h.run();
    assert!(h.query_by_label("Kontakte").is_some());
}

#[test]
fn the_status_menu_sets_the_presence() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    button(&h, "Verfügbar").click();
    h.run();
    h.query_all_by_label("Beschäftigt")
        .next()
        .expect("the menu item")
        .click();
    h.run();
    assert!(h
        .state()
        .intents
        .contains(&UiIntent::SetPresence(commscraft_ui::model::Presence::Busy)));
    // As in the Windows client the choice closes the menu.
    h.run();
    assert!(h.query_by_label("Status zurücksetzen").is_none());
}

#[test]
fn the_contact_card_shows_the_status_length_and_empty_sections() {
    let mut ui = demo_quiet();
    let uri = ui
        .state
        .contacts
        .values()
        .find(|c| c.name == "Lena Vogt")
        .map(|c| c.uri.clone())
        .unwrap_or_default();
    if let Some(c) = ui.state.contacts.get_mut(&uri) {
        c.title.clear();
        c.department.clear();
        c.company.clear();
        c.group.clear();
    }
    ui.state
        .last_active
        .insert(uri.to_ascii_lowercase(), NOW - 3600);
    ui.open_card(&uri);
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    assert!(h.query_by_label("Offline 1 Stunde").is_some());
    assert!(h
        .query_by_label("Keine Angaben zur Organisation.")
        .is_some());
    assert!(h.query_by_label("Keine Gruppen gefunden.").is_some());
}

#[test]
fn the_options_keep_changes_only_with_ok() {
    let mut h = harness(demo_ui(Lang::De), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    assert!(h.state().ui.windows().contains(&Win::Options));
    h.get_by_label("Kontaktliste").click();
    h.run();
    h.get_by_label("Nur Name (einzeilig)").click();
    h.run();
    button(&h, "Abbrechen").click();
    h.run();
    assert!(!h.state().ui.prefs.compact_contacts);
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Kontaktliste").click();
    h.run();
    h.get_by_label("Nur Name (einzeilig)").click();
    h.run();
    button(&h, "OK").click();
    h.run();
    assert!(h.state().ui.prefs.compact_contacts);
    assert!(h.state().intents.contains(&UiIntent::PrefsChanged));
    assert!(!h.state().ui.windows().contains(&Win::Options));
}

#[test]
fn a_room_has_its_tab_and_its_messages_go_to_the_room() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    button(&h, "Räume").click();
    h.run();
    assert!(h.query_by_label("Chatrooms laden").is_some());
    h.get_by_label_contains("Wissensaustausch,").click();
    h.run();
    h.run();
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("Danke");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SendToRoom { text, .. } if text == "Danke")));
    assert!(!h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::Typing { .. })));
}

#[test]
fn an_incoming_video_call_is_offered_with_video() {
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 3,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: true,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallOffersVideo { id: 3 });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    assert!(h.query_by_label_contains("ruft mit Video an").is_some());
    button(&h, "Mit Video annehmen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::AnswerVideo { id: 3 }));
}

#[test]
fn a_shared_screen_is_offered_for_viewing() {
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 4,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: true,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallKind {
        id: 4,
        kind: CallKind::Screen,
    });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    assert!(h
        .query_by_label_contains("teilt einen Bildschirm")
        .is_some());
    assert!(h.query_by_label("Annehmen").is_none());
    button(&h, "Ansehen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::ViewScreen { id: 4 }));
}

#[test]
fn meeting_content_shows_polls_with_voting() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Präsentieren").click();
    h.run();
    button(&h, "Inhalte verwalten").click();
    h.run();
    h.run();
    // In the content pane and, presented, on the stage.
    assert!(h
        .query_all_by_label_contains("Welcher Termin passt?")
        .next()
        .is_some());
    assert!(h
        .query_by_label_contains("Präsentiert von: Anna Weber")
        .is_some());
    assert!(h.query_by_label_contains("2 Anmerkungen").is_some());
    button(&h, "Mittwoch · 1").click();
    h.run();
    let key = h.state().ui.selected_conversation().unwrap();
    assert!(h.state().intents.contains(&UiIntent::Vote {
        key,
        content: 2,
        choice: 1
    }));
}

/// A whiteboard opens on the stage beside the IM; its shapes are drawn, a drag with the pen
/// asks to draw a stroke, the eraser asks to remove the shape under it.
#[test]
fn a_whiteboard_is_shown_and_drawn_on() {
    use commscraft_ui::content::{Draw, ShapeKind};
    // Large enough that the stage is not squeezed by the main window and the call's video.
    let mut h = harness(demo_quiet(), (2400.0, 1500.0));
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Präsentieren").click();
    h.run();
    button(&h, "Inhalte verwalten").click();
    h.run();
    h.run();
    assert!(h.query_by_label_contains("2 Anmerkungen").is_some());
    button(&h, "Whiteboard zeigen").click();
    h.run();
    h.run();
    for tool in [
        "Stift",
        "Textmarker",
        "Linie",
        "Text",
        "Radierer",
        "Alles löschen",
    ] {
        assert!(h.query_all_by_label(tool).next().is_some(), "{tool}");
    }
    // The canvas starts below the tool row.
    let canvas = h
        .query_by_label("Whiteboard-Zeichenfläche")
        .expect("canvas")
        .rect();
    let from = canvas.min + egui::vec2(40.0, 40.0);
    let to = from + egui::vec2(100.0, 60.0);
    h.hover_at(from);
    h.run();
    // While the button is held egui keeps repainting: single steps.
    h.drag_at(from);
    h.step();
    for i in 1..=10 {
        h.hover_at(from + (to - from) * (i as f32 / 10.0));
        h.step();
    }
    h.drop_at(to);
    h.step();
    h.run();
    let key = h.state().ui.selected_conversation().unwrap();
    let stroke = h.state().intents.iter().find_map(|i| match i {
        UiIntent::Draw {
            key: k,
            content: 1,
            draw:
                Draw::Stroke {
                    kind: ShapeKind::Pen,
                    points,
                    width: 2,
                    ..
                },
        } if *k == key => Some(points.clone()),
        _ => None,
    });
    let points =
        stroke.unwrap_or_else(|| panic!("a pen stroke: {:?} canvas {canvas:?}", h.state().intents));
    assert!(points.len() >= 3, "{points:?}");
    let (a, b) = (points[0], points[points.len() - 1]);
    assert_eq!(
        (b.0 - a.0, b.1 - a.1),
        (100, 60),
        "whiteboard units are points"
    );
    // The clear button asks to clear.
    button(&h, "Alles löschen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::Draw {
        key,
        content: 1,
        draw: Draw::Clear
    }));
}

/// The options' "Do not disturb while sharing": the state turns to Do not disturb while the own
/// screen is shared and back to what it was afterwards.
#[test]
fn do_not_disturb_while_sharing() {
    use commscraft_ui::model::{CallKind, Presence};
    let mut ui = online();
    ui.prefs.dnd_while_sharing = true;
    ui.state.apply(AppEvent::OwnPresence(Presence::Available));
    ui.state.apply(AppEvent::CallStarted {
        id: 9,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallKind {
        id: 9,
        kind: CallKind::Sharing,
    });
    ui.state.apply(AppEvent::CallConnected { id: 9, at: NOW });
    let mut h = harness(ui, BIG);
    h.run();
    assert!(h
        .state()
        .intents
        .contains(&UiIntent::SetPresence(Presence::DoNotDisturb)));
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::OwnPresence(Presence::DoNotDisturb));
    h.state_mut().ui.state.apply(AppEvent::CallEnded {
        id: 9,
        status: 0,
        at: NOW,
    });
    h.state_mut().intents.clear();
    h.run();
    assert!(h
        .state()
        .intents
        .contains(&UiIntent::SetPresence(Presence::Available)));
}

/// New meeting content from the Present menu: a whiteboard at once; a poll after its dialog
/// with a question and at least two choices.
#[test]
fn whiteboards_and_polls_are_created_from_the_present_menu() {
    use commscraft_ui::content::NewContent;
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(5);
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Präsentieren").click();
    h.run();
    button(&h, "Mehr …").click();
    h.run();
    button(&h, "Whiteboard").click();
    h.run();
    let key = h.state().ui.selected_conversation().unwrap();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::CreateContent { key: k, content: NewContent::Whiteboard { .. } } if *k == key)));
    button(&h, "Präsentieren").click();
    h.run();
    button(&h, "Mehr …").click();
    h.run();
    button(&h, "Umfrage").click();
    h.run();
    for (label, text) in [
        ("Frage", "Mittag?"),
        ("Antwort 1", "Pizza"),
        ("Antwort 2", "Pasta"),
    ] {
        field(&h, label).click();
        h.run();
        field(&h, label).type_text(text);
        h.run();
    }
    button(&h, "OK").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::CreateContent { content: NewContent::Poll { question, choices }, .. }
            if question == "Mittag?" && choices == &vec!["Pizza".to_string(), "Pasta".to_string()])),
        "{:?}", h.state().intents);
}

#[test]
fn sharing_our_own_screen_is_disabled_with_a_reason() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Präsentieren").click();
    h.run();
    assert!(h
        .get_by_label("Bildschirm freigeben")
        .accesskit_node()
        .is_disabled());
    assert!(h
        .get_by_label("Bildschirm freigeben – Steuerung möglich")
        .accesskit_node()
        .is_disabled());
}

/// A meeting whose application sharing takes a single window only ([MS-CONFAS] §3.3.5.7.3):
/// the desktop entries of the Present menu are off, the window entries stay and share a window.
#[test]
fn a_single_window_meeting_offers_windows_only() {
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    ui.state.capabilities.video_call = Gate::Available;
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(7);
    let key = c.key;
    ui.state.apply(AppEvent::SharingLimits {
        session: 7,
        window_only: true,
    });
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Präsentieren").click();
    h.run();
    for label in [
        "Bildschirm freigeben",
        "Bildschirm freigeben – Steuerung möglich",
    ] {
        assert!(
            h.get_by_label(label).accesskit_node().is_disabled(),
            "{label}"
        );
    }
    assert!(!h
        .get_by_label("Fenster freigeben – Steuerung möglich")
        .accesskit_node()
        .is_disabled());
    h.get_by_label("Fenster freigeben").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::ShareScreen { key: k, windows: true, control: false } if *k == key)));
    // The limit lifted: the desktop entries come back.
    h.state_mut().ui.state.apply(AppEvent::SharingLimits {
        session: 7,
        window_only: false,
    });
    button(&h, "Präsentieren").click();
    h.run();
    assert!(!h
        .get_by_label("Bildschirm freigeben")
        .accesskit_node()
        .is_disabled());
}

/// Our screen shared over RDP: the sharing bar gives control to the attendee, the viewer's
/// request is answered in a window of its own, and control is taken back from the bar, as in
/// the Windows client's sharing bar.
#[test]
fn control_of_our_own_screen_is_given_answered_and_taken_back() {
    use commscraft_ui::model::{CallKind, ShareControl};
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 5,
        peer: "sip:anna@b.de".into(),
        incoming: false,
        at: NOW - 60,
    });
    ui.state.apply(AppEvent::CallKind {
        id: 5,
        kind: CallKind::Sharing,
    });
    ui.state.apply(AppEvent::CallConnected {
        id: 5,
        at: NOW - 50,
    });
    ui.state.apply(AppEvent::ShareControl {
        call: 5,
        state: Some(ShareControl::default()),
    });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    let name = h.state().ui.state.name_of("sip:anna@b.de");
    // Give control from the bar's menu: the attendee.
    h.get_by_label("Steuerung geben").click();
    h.run();
    h.run();
    assert!(h
        .get_by_label("Steuerung zurücknehmen")
        .accesskit_node()
        .is_disabled());
    // The attendee in the menu (the window's title carries the name too).
    h.get_all_by_label(&name)
        .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
        .expect("the attendee in the menu")
        .click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::GiveControl { call: 5, on: true })));
    // The viewer asks: a window of its own; yes answers.
    h.state_mut().ui.state.apply(AppEvent::ShareControl {
        call: 5,
        state: Some(ShareControl {
            requested: true,
            ..ShareControl::default()
        }),
    });
    h.run();
    h.run();
    assert!(h.query_by_label_contains("möchte die Steuerung").is_some());
    h.get_by_label("Ja").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::AnswerControl { call: 5, yes: true })));
    h.run();
    assert!(h.query_by_label_contains("möchte die Steuerung").is_none());
    // In control: said in the bar; taken back from the menu.
    h.state_mut().ui.state.apply(AppEvent::ShareControl {
        call: 5,
        state: Some(ShareControl {
            granted: true,
            ..ShareControl::default()
        }),
    });
    h.run();
    assert!(h.query_by_label_contains("hat die Steuerung").is_some());
    h.get_by_label("Steuerung geben").click();
    h.run();
    h.run();
    h.get_by_label("Steuerung zurücknehmen").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::GiveControl { call: 5, on: false })));
    // The call ends: no control left.
    h.state_mut().ui.state.apply(AppEvent::CallEnded {
        id: 5,
        status: 0,
        at: NOW,
    });
    assert!(h.state().ui.state.share_control.is_empty());
}

#[test]
fn the_sign_in_needs_only_the_address_and_the_password() {
    let mut h = harness(CommsUi::new(Lang::En, 0), (420.0, 760.0));
    h.run();
    for (label, text) in [
        ("Sign-in address", "mara@beispiel.invalid"),
        ("Password", "geheim"),
    ] {
        let f = field(&h, label);
        f.focus();
        f.type_text(text);
        h.run();
    }
    button(&h, "Sign in").click();
    h.run();
    let sent = h
        .state()
        .intents
        .iter()
        .find_map(|i| match i {
            UiIntent::SignIn(f) => Some(f.clone()),
            _ => None,
        })
        .expect("a sign-in intent");
    // The user name stays empty: the adapter signs in with the address itself.
    assert_eq!(sent.user, "");
    assert_eq!(sent.server, "");
}

#[test]
fn the_stored_certificate_signs_in_without_a_password() {
    let mut h = harness(CommsUi::new(Lang::En, 0), (420.0, 760.0));
    h.run();
    let f = field(&h, "Sign-in address");
    f.focus();
    f.type_text("mara@beispiel.invalid");
    h.run();
    // Without a password and without a certificate or Kerberos: not yet.
    assert!(button(&h, "Sign in").accesskit_node().is_disabled());
    h.get_by_label("Advanced").click();
    h.run();
    h.get_by_label_contains("TLS-DSK").click();
    h.run();
    assert!(!button(&h, "Sign in").accesskit_node().is_disabled());
}

#[test]
fn appointments_and_automatic_replies_show_in_the_meetings_tab() {
    use commscraft_ui::model::{Appointment, Busy};
    let mut ui = online();
    ui.state.apply(AppEvent::Calendar {
        appointments: Some(vec![
            Appointment {
                start: NOW + 3600,
                end: NOW + 7200,
                busy: Busy::Busy,
                subject: "Planung".into(),
                location: "Raum 1".into(),
            },
            Appointment {
                start: NOW + 86_400,
                end: NOW + 90_000,
                busy: Busy::Tentative,
                subject: String::new(),
                location: String::new(),
            },
        ]),
        out_of_office: Some("Bis Montag im Urlaub".into()),
    });
    let mut h = harness(ui, (420.0, 760.0));
    h.run();
    button(&h, "Besprechungen").click();
    h.run();
    assert!(h.query_by_label_contains("Planung").is_some());
    assert!(h.query_by_label_contains("Gebucht · Raum 1").is_some());
    // A private appointment shows no subject.
    assert!(h.query_by_label_contains("Privater Termin").is_some());
    assert!(h
        .query_by_label_contains("Automatische Antworten sind an")
        .is_some());
    assert!(h.query_by_label_contains("Bis Montag im Urlaub").is_some());
}

#[test]
fn a_password_in_the_keyring_lets_the_field_stay_empty() {
    let mut ui = CommsUi::new(Lang::En, 0);
    ui.set_sign_in_address("mara@beispiel.invalid");
    ui.stored_password_for = Some("sip:mara@beispiel.invalid".into());
    let mut h = harness(ui, (420.0, 760.0));
    h.run();
    assert!(h
        .query_by_label_contains("Password kept in the keyring")
        .is_some());
    assert!(!button(&h, "Sign in").accesskit_node().is_disabled());
    // Another address: the stored password does not apply.
    let f = field(&h, "Sign-in address");
    f.focus();
    f.type_text("x");
    h.run();
    assert!(button(&h, "Sign in").accesskit_node().is_disabled());
}

#[test]
fn a_distribution_group_lists_its_members_when_open() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    h.run();
    // The group is open: its members were asked for once and are shown.
    assert!(h.state().intents.iter().any(
        |i| matches!(i, UiIntent::ExpandGroup { email } if email.starts_with("projekt-nord@"))
    ));
    // As in the Windows client: the name without a count.
    assert!(h.query_by_label("PROJEKTTEAM NORD").is_some());
    assert_eq!(
        h.state()
            .intents
            .iter()
            .filter(|i| matches!(i, UiIntent::ExpandGroup { .. }))
            .count(),
        1
    );
}

#[test]
fn a_distribution_group_has_its_menu() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    h.run();
    // A group conversation with all its members.
    h.get_by_label("PROJEKTTEAM NORD").click_secondary();
    h.run();
    h.get_by_label("Chatnachricht senden").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::StartGroup { invite } if invite.len() == 3)));
    // Taken off the contact list by its address, not its name.
    h.get_by_label("PROJEKTTEAM NORD").click_secondary();
    h.run();
    h.get_by_label("Gruppe löschen").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(
        i,
        UiIntent::RemoveDistributionGroup { email } if email.starts_with("projekt-nord@")
    )));
}

#[test]
fn a_group_conversation_takes_everyone_or_no_one() {
    use commscraft_ui::model::{AppEvent, Contact, Source};
    // Too many members to invite at once, or only part of them listed: not offered, since the
    // rest would be left out without a word.
    for (count, partial) in [(40usize, false), (3, true)] {
        let mut h = harness(demo_quiet(), (420.0, 760.0));
        h.run();
        h.run();
        let members: Vec<Contact> = (0..count)
            .map(|i| {
                Contact::new(
                    &format!("sip:m{i}@beispiel.invalid"),
                    &format!("Mitglied {i}"),
                    Source::Directory,
                )
            })
            .collect();
        h.state_mut().ui.state.apply(AppEvent::DistributionMembers {
            email: "projekt-nord@beispiel.invalid".into(),
            members: Ok(members),
            partial,
        });
        h.run();
        h.get_by_label("PROJEKTTEAM NORD").click_secondary();
        h.run();
        assert!(h
            .get_by_label("Chatnachricht senden")
            .accesskit_node()
            .is_disabled());
    }
}

#[test]
fn the_new_view_adds_a_subscriber_to_the_contacts() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    // The contacts tab counts the new people, as the Windows client does.
    assert_eq!(h.state().ui.state.subscribers.len(), 1);
    h.get_by_label("NEU").click();
    h.run();
    assert!(h
        .query_by_label_contains("Personen, die Sie als Kontakt hinzugefügt haben")
        .is_some());
    // A contact row with the status, the actions in its menu.
    h.get_by_label("Jana Koch, Verfügbar").click_secondary();
    h.run();
    h.get_by_label("Zu Kontakten hinzufügen").hover();
    h.run();
    h.get_by_label("Andere Kontakte").click();
    h.run();
    let i = &h.state().intents;
    assert!(i.iter().any(
        |i| matches!(i, UiIntent::AddContact { uri, group: None, .. }
        if uri.starts_with("sip:jana.koch@"))
    ));
    assert!(i
        .iter()
        .any(|i| matches!(i, UiIntent::AcknowledgeSubscriber { uri } if uri.starts_with("sip:jana.koch@"))));
    assert!(h.state().ui.state.subscribers.is_empty());
}

#[test]
fn a_request_from_another_domain_shows_the_address() {
    // A name on a request from outside the own domain is chosen by the other side: the row
    // shows the address next to it, so it cannot pass for a colleague.
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::NewSubscriber(commscraft_ui::model::Subscriber {
            uri: "sip:jana.koch@fremd.invalid".into(),
            name: "Jana Koch\u{202e}".into(),
            presence: commscraft_ui::model::Presence::Unknown,
        }));
    h.run();
    h.get_by_label("NEU").click();
    h.run();
    assert!(h
        .query_all_by_label_contains("Jana Koch (jana.koch@fremd.invalid)")
        .next()
        .is_some());
    // The colleague from the own domain keeps the plain name.
    assert!(h.query_by_label("Jana Koch, Verfügbar").is_some());
}

#[test]
fn a_right_click_on_the_name_opens_the_row_menu() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    h.get_by_label("NEU").click();
    h.run();
    // The name's own text, not the row: the click reaches the row beneath.
    h.get_by_label("Jana Koch").click_secondary();
    h.run();
    assert!(h.query_by_label("Anfrage löschen").is_some());
}

#[test]
fn a_request_is_cleared_or_blocked_from_its_menu() {
    for (item, blocks) in [("Anfrage löschen", false), ("Kontakt blockieren", true)] {
        let mut h = harness(demo_quiet(), (420.0, 760.0));
        h.run();
        h.get_by_label("NEU").click();
        h.run();
        h.get_by_label("Jana Koch, Verfügbar").click_secondary();
        h.run();
        h.get_by_label(item).click();
        h.run();
        let i = &h.state().intents;
        assert!(i
            .iter()
            .any(|i| matches!(i, UiIntent::AcknowledgeSubscriber { .. })));
        assert_eq!(
            i.iter().any(|i| matches!(
                i,
                UiIntent::SetRelation { uri, relation: Some(commscraft_ui::model::Relation::Blocked) }
                if uri.starts_with("sip:jana.koch@")
            )),
            blocks
        );
        assert!(!i.iter().any(|i| matches!(i, UiIntent::AddContact { .. })));
        assert!(h.state().ui.state.subscribers.is_empty());
    }
}

#[test]
fn the_note_is_published_when_the_field_is_left() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    let field = h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Was passiert heute?");
    field.click();
    h.run();
    h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Was passiert heute?")
        .type_text("Heute im Büro");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SetNote(n) if n == "Heute im Büro")));
}

#[test]
fn a_presenter_admits_from_the_lobby_and_promotes() {
    use commscraft_ui::model::{ConfCommand, ConvState, Participant};
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let p = |uri: &str, presenter, waiting, muted| Participant {
        uri: uri.into(),
        name: String::new(),
        presenter,
        waiting,
        muted,
        in_chat: true,
        video: false,
        sharing: false,
        recording: false,
        volume: None,
    };
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.participants = vec![
        p(&me, true, false, Some(false)),
        p("sip:gast@beispiel.invalid", false, true, None),
        p("sip:tim@b.de", false, false, Some(false)),
    ];
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Teilnehmer").click();
    h.run();
    assert!(h.query_by_label_contains("Im Wartebereich (1)").is_some());
    h.get_by_label("Zulassen").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::ConferenceCommand { command: ConfCommand::Admit(u), .. } if u == &vec!["sip:gast@beispiel.invalid".to_string()])));
    h.get_by_label_contains("tim@b.de").click_secondary();
    h.run();
    // As in the Windows client the menu offers a message and the contact card too.
    assert!(h.query_by_label("Chatnachricht senden").is_some());
    assert!(h.query_by_label("Visitenkarte").is_some());
    h.get_by_label("Zum Referenten machen").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::ConferenceCommand { command: ConfCommand::Role { user, presenter: true }, .. } if user == "sip:tim@b.de")));
}

#[test]
fn a_meeting_is_planned_joined_and_cancelled_from_the_meetings_tab() {
    use commscraft_ui::model::MeetingAccess;
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    button(&h, "Besprechungen").click();
    h.run();
    h.get_by_label("Neue Besprechung …").click();
    h.run();
    h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Betreff")
        .click();
    h.run();
    h.get_by_role_and_label(egui::accesskit::Role::TextInput, "Betreff")
        .type_text("Planung Q1");
    h.run();
    h.get_by_label("Nur eingeladene Personen").click();
    h.run();
    h.get_by_label("OK").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::ScheduleMeeting { subject, minutes: 60, access: MeetingAccess::Invited, join: false } if subject == "Planung Q1")));
    // A planned meeting of the demo (the server's conferences are folded below the calendar):
    // join and cancel.
    h.get_by_label_contains("Meine Besprechungen (").click();
    h.run();
    h.get_by_role_and_label(
        egui::accesskit::Role::Button,
        "Wochenabstimmung Projekt Nord",
    )
    .click();
    h.run();
    h.get_by_label("Absagen").click();
    h.run();
    assert!(h.state().intents.iter().any(
        |i| matches!(i, UiIntent::CancelMeeting { conference_id } if conference_id == "DEMO1")
    ));
}

/// The own static meeting ("my meeting room"): created once, then joined with the same link.
#[test]
fn the_own_meeting_room_is_created_and_joined() {
    use commscraft_ui::model::{AppEvent, Meeting};
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    button(&h, "Besprechungen").click();
    h.run();
    h.get_by_label("Besprechungsraum anlegen").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::CreateStaticMeeting)));
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::StaticMeeting(Some(Meeting {
            subject: String::new(),
            focus: "sip:mara@b.de;gruu;opaque=app:conf:focus:id:ROOM1".into(),
            conference_id: "ROOM1".into(),
            expires: None,
            demo: false,
            join_url: Some("https://meet.b.de/mara/ROOM1".into()),
        })));
    h.run();
    assert!(h.query_by_label("Besprechungsraum anlegen").is_none());
    h.get_by_label("Link kopieren").click();
    h.run();
    // The room's button (the one next to the link field stays off without a link).
    h.query_all_by_label("Teilnehmen")
        .find(|n| !n.accesskit_node().is_disabled())
        .expect("join")
        .click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::JoinMeeting { focus } if focus.ends_with("id:ROOM1"))));
}

#[test]
fn the_meeting_audio_is_joined_from_a_group_conversation() {
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    ui.state.capabilities.audio_call = Gate::Available;
    ui.state.capabilities.video_call = Gate::Available;
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(7);
    let key = c.key;
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Der Besprechung mit Video beitreten")
        .click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::JoinMeetingVideo { key: k } if *k == key)));
    h.get_by_label("Audio der Besprechung beitreten").click();
    h.run();
    // Asked first, as in the Windows client: the computer's audio is the preset choice.
    h.get_by_label("OK").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::JoinMeetingAudio { key: k } if *k == key)));
    // The call that comes back belongs to the meeting and is named like it.
    h.state_mut().ui.state.apply(AppEvent::CallStarted {
        id: 3,
        peer: String::new(),
        incoming: false,
        at: NOW,
    });
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::ConferenceCall { id: 3, session: 7 });
    assert_eq!(h.state().ui.state.calls[0].conference, Some(key));
}

#[test]
fn a_shared_screen_in_a_meeting_is_offered_for_viewing() {
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(9);
    let key = c.key;
    ui.state.apply(AppEvent::ConferenceSharing {
        session: 9,
        sharer: Some("Anna Weber".into()),
    });
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    assert!(h.query_by_label_contains("Anna Weber gibt frei").is_some());
    h.get_by_label("Anzeigen").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::ViewMeetingScreen { key: k } if *k == key)));
    // Sharing ends: the offer goes.
    h.state_mut().ui.state.apply(AppEvent::ConferenceSharing {
        session: 9,
        sharer: None,
    });
    h.run();
    assert!(h.query_by_label_contains("gibt frei").is_none());
}

/// A screen shared with us over RDP: control is asked for from the stage; once granted, the
/// pointer over the picture goes to the sharer; it is given back with the same button.
#[test]
fn control_of_a_shared_screen_is_asked_for_and_given_back() {
    use commscraft_ui::model::{RemoteControl, RemoteInput};
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 4,
        peer: "sip:anna@b.de".into(),
        incoming: true,
        at: NOW - 60,
    });
    ui.state.apply(AppEvent::CallConnected {
        id: 4,
        at: NOW - 50,
    });
    ui.state.apply(AppEvent::VideoFrame {
        call: 4,
        width: 160,
        height: 90,
        rgba: vec![40; 160 * 90 * 4],
    });
    ui.state.apply(AppEvent::RemoteControl {
        call: 4,
        state: Some(RemoteControl::Offered),
    });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    h.get_by_label("Steuerung anfordern").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::RemoteControl { call: 4, on: true })));
    h.state_mut().ui.state.apply(AppEvent::RemoteControl {
        call: 4,
        state: Some(RemoteControl::Granted),
    });
    h.run();
    let button = h.get_by_label("Steuerung abgeben").rect();
    let over = egui::pos2(button.center().x, button.max.y + 40.0);
    h.event(egui::Event::PointerMoved(over));
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::RemoteInput { call: 4, input } if matches!(input[0], RemoteInput::Move { .. }))));
    h.get_by_label("Steuerung abgeben").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::RemoteControl { call: 4, on: false })));
    // The call ends: no control left.
    h.state_mut().ui.state.apply(AppEvent::CallEnded {
        id: 4,
        status: 0,
        at: NOW,
    });
    assert!(h.state().ui.state.remote_control.is_empty());
}

#[test]
fn a_call_is_transferred_to_the_party_of_another_call() {
    use commscraft_ui::model::CallState;
    let mut ui = online();
    for (id, peer) in [(1, "sip:anna@b.de"), (2, "sip:tim@b.de")] {
        ui.state.apply(AppEvent::CallStarted {
            id,
            peer: peer.into(),
            incoming: false,
            at: NOW - 60,
        });
        ui.state.apply(AppEvent::CallConnected { id, at: NOW - 50 });
    }
    assert!(ui
        .state
        .calls
        .iter()
        .all(|c| matches!(c.state, CallState::Connected { .. })));
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    // Both call windows are open; the first one's transfer menu offers the other call.
    // (Embedded windows overlap in tests: the top one, drawn last, takes the click.)
    h.get_all_by_label("Anrufsteuerung").last().unwrap().click();
    h.run();
    h.get_all_by_label("Übertragen").last().unwrap().click();
    h.run();
    h.get_by_label_contains("Mit Rückfrage an").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(
        i,
        UiIntent::TransferToCall { id: 1, target: 2 }
            | UiIntent::TransferToCall { id: 2, target: 1 }
    )));
}

#[test]
fn the_conversation_history_from_exchange_is_listed_and_read() {
    use commscraft_ui::model::HistoryEntry;
    let mut h = harness(online(), (420.0, 760.0));
    h.run();
    button(&h, "Unterhaltungen").click();
    h.run();
    h.get_by_label("Laden").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::LoadHistory)));
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::History(Ok(vec![HistoryEntry {
            id: "AAMkA1=".into(),
            subject: "Hallo".into(),
            at: Some(NOW),
            with: "Erin Test".into(),
        }])));
    h.run();
    h.get_by_label_contains("Erin Test").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::OpenHistory { id } if id == "AAMkA1=")));
    h.state_mut().ui.state.apply(AppEvent::HistoryText {
        id: "AAMkA1=".into(),
        text: Ok("17:00 Alice: Hallo\n17:01 Erin: Hallo zurück".into()),
    });
    h.run();
    assert!(h.query_by_label_contains("Hallo zurück").is_some());
    h.get_by_label("Schließen").click();
    h.run();
    assert!(h.state().ui.state.history_open.is_none());
}

#[test]
fn conversations_are_tabs_of_one_window() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    // (The second one directly: embedded windows cover the list in tests.)
    let max = h
        .state()
        .ui
        .state
        .conversations
        .iter()
        .find(|c| c.title == "Max Richter")
        .unwrap()
        .key;
    h.state_mut().ui.select_conversation(max);
    h.run();
    h.run();
    // Two conversations: one window, the tab list names both.
    let tabs: Vec<_> = h
        .query_all_by_role(egui::accesskit::Role::Tab)
        .map(|n| n.accesskit_node().label().unwrap_or_default().to_string())
        .collect();
    assert!(
        tabs.iter().any(|t| t.contains("Projekt Nord")),
        "{tabs:?} {:?}",
        h.state().ui.windows()
    );
    assert!(tabs.iter().any(|t| t.contains("Max Richter")), "{tabs:?}");
    // Another tab chosen: its conversation is shown.
    h.query_all_by_role(egui::accesskit::Role::Tab)
        .find(|n| {
            n.accesskit_node()
                .label()
                .is_some_and(|l| l.contains("Projekt Nord"))
        })
        .unwrap()
        .click();
    h.run();
    let k = h
        .state()
        .ui
        .state
        .conversations
        .iter()
        .find(|c| c.title == "Projekt Nord")
        .unwrap()
        .key;
    assert_eq!(h.state().ui.selected_conversation(), Some(k));
}

#[test]
fn a_presenter_changes_the_meeting_options() {
    use commscraft_ui::model::{
        ConfCommand, ConvState, MeetingAccess, MeetingView, Participant, Presenters,
    };
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(5);
    c.participants = vec![Participant {
        uri: me,
        name: String::new(),
        presenter: true,
        waiting: false,
        muted: Some(false),
        in_chat: true,
        video: false,
        sharing: false,
        recording: false,
        volume: None,
    }];
    ui.state.apply(AppEvent::MeetingSettings {
        session: 5,
        view: MeetingView {
            access: MeetingAccess::Organisation,
            presenters: Presenters::Organisation,
            ..MeetingView::default()
        },
    });
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Teilnehmer").click();
    h.run();
    // Grouped as in the Windows client.
    assert!(h.query_by_label_contains("Referenten (1)").is_some());
    h.get_by_label("Weitere Optionen").click();
    h.run();
    h.get_by_label("Besprechungsoptionen …").click();
    h.run();
    h.get_by_label("Nur eingeladene Personen").click();
    h.get_by_label("Nur der Organisator").click();
    h.run();
    h.get_by_label("OK").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(
        i,
        UiIntent::ConferenceCommand {
            command: ConfCommand::Options {
                access: MeetingAccess::Invited,
                presenters: Presenters::Nobody,
                phone_bypass: false
            },
            ..
        }
    )));
}

#[test]
fn a_tagged_contact_becoming_available_raises_an_alert() {
    use commscraft_ui::model::Presence;
    let mut ui = demo_quiet();
    let (uri, name) = ui
        .state
        .contacts
        .values()
        .find(|c| c.presence != Presence::Available)
        .map(|c| (c.uri.clone(), c.name.clone()))
        .unwrap();
    ui.prefs.status_alerts.insert(uri.clone());
    let before = ui.state.notices.len();
    ui.apply(AppEvent::Presence {
        uri: uri.clone(),
        presence: Some(Presence::Available),
        note: String::new(),
        name: None,
    });
    assert_eq!(ui.state.notices.len(), before + 1);
    assert!(ui.state.notices.back().unwrap().text.contains(&name));
    // Already available: no second alert.
    ui.apply(AppEvent::Presence {
        uri,
        presence: Some(Presence::Available),
        note: String::new(),
        name: None,
    });
    assert_eq!(ui.state.notices.len(), before + 1);
}

#[test]
fn the_meeting_entry_info_names_link_and_organizer() {
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(6);
    ui.state.apply(AppEvent::ConferenceFocus {
        session: 6,
        focus: "sip:anna@beispiel.invalid;gruu;opaque=app:conf:focus:id:AB12".into(),
    });
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Weitere Optionen").click();
    h.run();
    h.get_by_label("Besprechungsinfos").click();
    h.run();
    assert!(h.query_by_label("Organisator").is_some());
    assert!(h
        .query_by_label_contains("opaque=app:conf:focus:id:AB12")
        .is_some());
    // Without dial-in numbers no phone section.
    assert!(h.query_by_label("Per Telefon teilnehmen").is_none());
    h.get_by_label("Schließen").click();
    h.run();
    assert!(h.query_by_label("Organisator").is_none());
}

#[test]
fn joining_the_meeting_audio_asks_how() {
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(7);
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Audio der Besprechung beitreten").click();
    h.run();
    // No "call me at" (no telephony): the computer's audio or none.
    assert!(h.query_by_label("Mich anrufen unter:").is_none());
    h.get_by_label("OK").click();
    h.run();
    assert!(
        h.state()
            .intents
            .iter()
            .any(|i| matches!(i, UiIntent::JoinMeetingAudio { .. })),
        "{:?}",
        h.state().intents
    );
}

#[test]
fn the_conversations_of_last_time_are_reopened_after_signing_in() {
    use commscraft_ui::model::{Presence, Profile};
    let mut ui = online();
    ui.prefs.reopen_conversations = true;
    ui.prefs.reopen = vec!["sip:bob@beispiel.invalid".into()];
    ui.state.apply(AppEvent::SignedIn(Profile {
        uri: "sip:alice@beispiel.invalid".into(),
        name: "Alice".into(),
        presence: Presence::Available,
        organisation: String::new(),
        note: String::new(),
    }));
    let mut h = harness(ui, BIG);
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::StartConversation { peer, .. } if peer == "sip:bob@beispiel.invalid")));
    // Closing it leaves nothing to reopen next time.
    let key = h
        .state()
        .ui
        .state
        .conversation_with("sip:bob@beispiel.invalid")
        .unwrap();
    h.state_mut()
        .ui
        .close_window(commscraft_ui::app::Win::Conv(key));
    h.run();
    assert!(h.state().ui.prefs.reopen.is_empty());
}

#[test]
fn the_audio_devices_are_tested_from_the_options() {
    let mut h = harness(demo_ui(Lang::De), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Audiogerät").click();
    h.run();
    button(&h, "Lautsprecher testen").click();
    button(&h, "Mikrofon testen").click();
    h.run();
    let intents = &h.state().intents;
    assert!(intents
        .iter()
        .any(|i| matches!(i, UiIntent::TestSpeaker { device } if device.is_empty())));
    assert!(intents
        .iter()
        .any(|i| matches!(i, UiIntent::TestMicrophone { device } if device.is_empty())));
    // While it runs, the level is shown.
    h.state_mut().ui.apply(AppEvent::MicLevel(Some(40)));
    h.run();
    assert!(h.query_by_label("Pegel").is_some());
    h.state_mut().ui.apply(AppEvent::MicLevel(None));
    h.run();
    assert!(h.query_by_label("Pegel").is_none());
}

#[test]
fn the_emoticon_picker_writes_the_code() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    open_conversation(&mut h, "Max Richter");
    h.get_by_label("Emoticons").click();
    h.run();
    h.get_by_label("Lächeln").click();
    h.run();
    let key = h
        .state()
        .ui
        .state
        .conversations
        .iter()
        .find(|c| c.title == "Max Richter")
        .unwrap()
        .key;
    assert_eq!(h.state().ui.draft(key), Some(":) "));
}

#[test]
fn the_contact_card_has_the_sections_of_the_windows_client() {
    let mut ui = demo_quiet();
    let uri = ui
        .state
        .contacts
        .values()
        .find(|c| c.name == "Max Richter")
        .map(|c| c.uri.clone())
        .unwrap();
    if let Some(c) = ui.state.contacts.get_mut(&uri) {
        c.title = "Einkauf".into();
        c.group = "Team".into();
    }
    ui.open_card(&uri);
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    for label in ["Kontakt", "Organisation", "Mitgliedschaft", "Team"] {
        assert!(h.query_by_label(label).is_some(), "{label}");
    }
    // The function under the name and in the organisation section.
    assert_eq!(h.query_all_by_label("Einkauf").count(), 2);
    button(&h, "E-Mail senden").click();
    h.run();
    assert!(h.state().intents.iter().any(
        |i| matches!(i, UiIntent::SendEmail { address } if address.starts_with("max.richter@"))
    ));
}

#[test]
fn ending_the_meeting_asks_first() {
    use commscraft_ui::model::{ConfCommand, ConvState, Participant};
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(8);
    c.participants = vec![Participant {
        uri: me,
        name: String::new(),
        presenter: true,
        waiting: false,
        muted: None,
        in_chat: true,
        video: false,
        sharing: false,
        recording: false,
        volume: None,
    }];
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Weitere Optionen").click();
    h.run();
    h.get_by_label("Besprechung beenden …").click();
    h.run();
    assert!(!h.state().intents.iter().any(|i| matches!(
        i,
        UiIntent::ConferenceCommand {
            command: ConfCommand::End,
            ..
        }
    )));
    h.get_by_label("OK").click();
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(
        i,
        UiIntent::ConferenceCommand {
            command: ConfCommand::End,
            ..
        }
    )));
}

#[test]
fn the_add_menu_has_the_entries_of_the_windows_client() {
    let mut h = harness(online(), BIG);
    h.run();
    button(&h, "Kontakt hinzufügen").click();
    h.run();
    for label in [
        "Kontakt aus meiner Organisation hinzufügen",
        "Kontakt außerhalb meiner Organisation hinzufügen",
        "Anzeigeoptionen",
    ] {
        assert!(h.query_by_label(label).is_some(), "{label}");
    }
    h.get_by_label("Anzeigeoptionen").click();
    h.run();
    h.run();
    assert!(h.state().ui.windows().contains(&Win::Options));
}

#[test]
fn a_contact_is_copied_to_another_group_and_shown_in_both() {
    let mut ui = online();
    ui.state
        .apply(AppEvent::Groups(vec!["Team".into(), "Projekt".into()]));
    let mut c = commscraft_ui::model::Contact::new(
        "sip:bob@beispiel.invalid",
        "Bob",
        commscraft_ui::model::Source::ContactList,
    );
    c.group = "Team".into();
    c.more_groups = vec!["Projekt".into()];
    ui.state.apply(AppEvent::Contacts(vec![c]));
    let mut h = harness(ui, BIG);
    h.run();
    assert_eq!(h.query_all_by_label("Bob").count(), 2);
}

#[test]
fn the_meeting_entry_info_has_no_dial_in() {
    use commscraft_ui::model::ConvState;
    let mut ui = demo_quiet();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(6);
    ui.state.apply(AppEvent::ConferenceFocus {
        session: 6,
        focus: "sip:anna@beispiel.invalid;gruu;opaque=app:conf:focus:id:AB12CD34".into(),
    });
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Weitere Optionen").click();
    h.run();
    h.get_by_label("Besprechungsinfos").click();
    h.run();
    // The meeting link and the organizer; no phone dial-in (no telephony).
    assert!(h.query_by_label("Besprechungslink").is_some());
    assert!(h.query_by_label("Per Telefon teilnehmen").is_none());
}

/// Desktop notifications: with the desktop's notification service the interface's own
/// notification window stays closed; message notifications follow the options.
#[test]
fn desktop_notifications_replace_the_own_window() {
    use commscraft_ui::model::Presence;
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 4,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: true,
        at: NOW,
    });
    ui.system_notifications = true;
    let mut h = harness(ui, BIG);
    h.run();
    assert_eq!(h.query_all_by_label_contains("ruft an").count(), 0);
    let mut ui = online();
    assert!(!ui.quiet_for_messages());
    ui.state
        .apply(AppEvent::OwnPresence(Presence::DoNotDisturb));
    assert!(ui.quiet_for_messages(), "quiet while Do Not Disturb");
    ui.prefs.quiet_when_dnd = false;
    assert!(!ui.quiet_for_messages());
    ui.prefs.message_alerts = false;
    assert!(ui.quiet_for_messages());
}

/// As in the Windows client: closing a call's conversation window ends the call.
#[test]
fn closing_the_call_window_hangs_up() {
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 9,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallConnected { id: 9, at: NOW });
    let mut h = harness(ui, BIG);
    h.run();
    let key = h
        .state()
        .ui
        .state
        .conversation_with("sip:tim@beispiel.invalid")
        .expect("a conversation for the call");
    h.state_mut().ui.close_window(Win::Conv(key));
    let intents = h.state_mut().ui.take_intents();
    assert!(intents
        .iter()
        .any(|i| matches!(i, UiIntent::HangUp { id: 9 })));
}

/// An old notice leaves the footer (it would contradict the state shown above).
#[test]
fn an_old_notice_leaves_the_footer() {
    use commscraft_ui::model::NoticeKind;
    let mut ui = online();
    ui.state.apply(AppEvent::Notice(
        NoticeKind::Info,
        "stale refusal".into(),
        NOW - 120,
    ));
    let mut h = harness(ui, BIG);
    h.run();
    assert!(h.query_by_label_contains("stale refusal").is_none());
    h.state_mut().ui.state.apply(AppEvent::Notice(
        NoticeKind::Info,
        "fresh notice".into(),
        NOW,
    ));
    h.run();
    assert!(h.query_by_label_contains("fresh notice").is_some());
}

/// Issue #243: a group's open or closed state is a preference (kept across restarts), and the
/// user's order of groups and contacts decides the list.
#[test]
fn the_contact_list_keeps_collapsed_groups_and_the_users_order() {
    let mut ui = online();
    ui.state
        .apply(AppEvent::Groups(vec!["Alpha".into(), "Beta".into()]));
    let mk = |uri: &str, name: &str, group: &str| {
        let mut c = commscraft_ui::model::Contact::new(
            uri,
            name,
            commscraft_ui::model::Source::ContactList,
        );
        c.group = group.into();
        c
    };
    ui.state.apply(AppEvent::Contacts(vec![
        mk("sip:anna@beispiel.invalid", "Anna", "Alpha"),
        mk("sip:bert@beispiel.invalid", "Bert", "Alpha"),
        mk("sip:cora@beispiel.invalid", "Cora", "Beta"),
    ]));
    // Beta before Alpha, Bert before Anna (dragged earlier).
    ui.prefs.group_order = vec!["Beta".into(), "Alpha".into()];
    ui.prefs.contact_order.insert(
        "Alpha".into(),
        vec![
            "sip:bert@beispiel.invalid".into(),
            "sip:anna@beispiel.invalid".into(),
        ],
    );
    let mut h = harness(ui, BIG);
    h.run();
    let y = |h: &Harness<'static, State>, l: &str| {
        h.query_all_by_label_contains(l)
            .map(|n| n.rect().top())
            .fold(f32::MAX, f32::min)
    };
    assert!(y(&h, "BETA") < y(&h, "ALPHA"));
    assert!(y(&h, "Bert") < y(&h, "Anna"));
    // Closing a group is kept in the preferences and saved.
    h.query_all_by_label_contains("ALPHA")
        .next()
        .unwrap()
        .click();
    h.run();
    assert!(h.state().ui.prefs.collapsed.contains("Alpha"));
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::PrefsChanged)));
    assert_eq!(h.query_all_by_label_contains("Anna").count(), 0);
}

/// The camera preview runs only while the options' video page is shown, for the chosen camera.
#[test]
fn camera_preview_only_on_the_video_page() {
    use commscraft_ui::app::Win;
    let mut ui = online();
    assert_eq!(ui.camera_preview_wanted(), None);
    ui.prefs.camera = "/dev/video2".into();
    ui.open_options(9);
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert_eq!(
        h.state().ui.camera_preview_wanted().as_deref(),
        Some("/dev/video2")
    );
    h.state_mut().ui.open_options(8);
    h.run();
    assert_eq!(h.state().ui.camera_preview_wanted(), None);
    h.state_mut().ui.open_options(9);
    h.state_mut().ui.close_window(Win::Options);
    h.run();
    assert_eq!(h.state().ui.camera_preview_wanted(), None);
}

/// Options › Call forwarding: the team call group from the contacts rings after the chosen
/// time (sent with OK); delegates are added on the server at once.
#[test]
fn the_team_call_group_and_delegates_are_kept_in_the_options() {
    use commscraft_ui::model::{CallForwarding, Contact, Source};
    let mut ui = online();
    ui.state.apply(AppEvent::Contacts(vec![
        Contact::new("sip:bert@beispiel.invalid", "Bert", Source::ContactList),
        Contact::new("sip:anna@beispiel.invalid", "Anna", Source::ContactList),
    ]));
    ui.state
        .apply(AppEvent::Forwarding(CallForwarding::default()));
    // Options › Call forwarding (page 10).
    ui.open_options(10);
    let mut h = harness(ui, (1280.0, 1000.0));
    h.run();
    // The second "Add" is the delegates' (the menu's entry is drawn last).
    // Below the window's buttons until it is scrolled into view.
    h.query_all_by_label("Hinzufügen")
        .nth(1)
        .expect("delegates")
        .scroll_to_me();
    h.run();
    h.query_all_by_label("Hinzufügen")
        .nth(1)
        .expect("delegates")
        .click();
    h.run();
    h.run();
    h.query_all_by_label("Anna").last().expect("menu").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::SetDelegate {
        uri: "sip:anna@beispiel.invalid".into(),
        add: true,
    }));
    h.query_all_by_label("Hinzufügen")
        .next()
        .expect("team")
        .click();
    h.run();
    h.run();
    h.query_all_by_label("Bert").last().expect("menu").click();
    h.run();
    h.get_by_label("Team-Anrufgruppe klingelt mit").click();
    h.run();
    button(&h, "OK").click();
    h.run();
    assert!(h
        .state()
        .intents
        .contains(&UiIntent::SetForwarding(CallForwarding {
            team: vec!["sip:bert@beispiel.invalid".into()],
            team_ring: true,
            user_seconds: Some(10),
            ..CallForwarding::default()
        })));
}

/// Options › Call forwarding: unknown before the server told it; then forwarding at once to a
/// contact (contacts only), only during the working hours, sent with OK.
/// "Only during my working hours" says so when the Exchange calendar names none: the server then
/// forwards at all times ([MS-SIPRE] §3.9.5.2.2 step 7).
#[test]
fn forwarding_by_working_hours_warns_without_working_hours() {
    use commscraft_ui::model::CallForwarding;
    let mut ui = online();
    ui.state.apply(AppEvent::Forwarding(CallForwarding {
        forward_to: Some("sip:bert@beispiel.invalid".into()),
        work_hours: true,
        ..CallForwarding::default()
    }));
    ui.state.apply(AppEvent::WorkingHoursKnown(true));
    ui.open_options(10);
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert!(h
        .query_by_label_contains("nennt keine Arbeitszeiten")
        .is_none());
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::WorkingHoursKnown(false));
    h.run();
    assert!(h
        .query_by_label_contains("nennt keine Arbeitszeiten")
        .is_some());
}

#[test]
fn call_forwarding_goes_to_contacts_only() {
    use commscraft_ui::model::{CallForwarding, Contact, Source};
    let mut ui = online();
    ui.state.apply(AppEvent::Contacts(vec![
        Contact::new("sip:bert@beispiel.invalid", "Bert", Source::ContactList),
        Contact::new("sip:anna@beispiel.invalid", "Anna", Source::ContactList),
    ]));
    // Options › Call forwarding (page 10, after the video device as in the Windows client).
    ui.open_options(10);
    let mut h = harness(ui, (1280.0, 800.0));
    h.run();
    assert!(h.query_by_label_contains("noch nicht bekannt").is_some());
    h.state_mut()
        .ui
        .close_window(commscraft_ui::app::Win::Options);
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::Forwarding(CallForwarding::default()));
    h.state_mut().ui.open_options(10);
    h.run();
    h.get_by_label("Anrufe weiterleiten an").click();
    h.run();
    h.get_by_label("Nur während meiner Arbeitszeit (Exchange-Kalender)")
        .click();
    h.run();
    button(&h, "OK").click();
    h.run();
    // The first contact by name is offered first.
    assert!(h
        .state()
        .intents
        .contains(&UiIntent::SetForwarding(CallForwarding {
            forward_to: Some("sip:anna@beispiel.invalid".into()),
            immediate: true,
            work_hours: true,
            ..CallForwarding::default()
        })));
}

#[test]
fn the_meetings_tab_shows_appointments_from_now_and_valid_conferences() {
    use commscraft_ui::model::{Appointment, Busy, Meeting};
    let mut ui = online();
    let at = |start: u64, end: u64, subject: &str| Appointment {
        start,
        end,
        busy: Busy::Busy,
        subject: subject.into(),
        location: String::new(),
    };
    ui.state.apply(AppEvent::Calendar {
        appointments: Some(vec![
            at(NOW - 7200, NOW - 3600, "Vorbei"),
            at(NOW - 600, NOW + 600, "Laeuft"),
            at(NOW + 3600, NOW + 7200, "Kommt"),
        ]),
        out_of_office: None,
    });
    let conf = |subject: &str, expires: u64| Meeting {
        subject: subject.into(),
        focus: format!("sip:x@y;gruu;opaque=app:conf:focus:id:{subject}"),
        conference_id: subject.into(),
        expires: Some(expires),
        demo: false,
        join_url: None,
    };
    ui.state.apply(AppEvent::Meetings(vec![
        conf("Abgelaufen", NOW - 86_400),
        conf("Gueltig", NOW + 86_400),
    ]));
    let mut h = harness(ui, (420.0, 760.0));
    h.run();
    button(&h, "Besprechungen").click();
    h.run();
    // From now on: what runs and what comes, not what ended.
    assert!(h.query_by_label_contains("Vorbei").is_none());
    assert!(h.query_by_label_contains("Laeuft").is_some());
    assert!(h.query_by_label_contains("Kommt").is_some());
    // The server's conferences: folded, expired ones left out.
    assert!(h.query_by_label_contains("Gueltig").is_none());
    h.get_by_label_contains("Meine Besprechungen (1)").click();
    h.run();
    assert!(h.query_all_by_label_contains("Gueltig").next().is_some());
    assert!(h.query_by_label_contains("Abgelaufen").is_none());
}

#[test]
fn an_unreachable_exchange_calendar_is_named() {
    let mut ui = online();
    ui.state.apply(AppEvent::CalendarUnavailable);
    let mut h = harness(ui, (420.0, 760.0));
    h.run();
    button(&h, "Besprechungen").click();
    h.run();
    assert!(h
        .query_by_label_contains("Exchange-Kalender nicht erreichbar")
        .is_some());
}

#[test]
fn the_call_window_shows_the_connection_quality() {
    use commscraft_ui::model::{CallQuality, QualityHint, QualityLevel};
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 4,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallConnected { id: 4, at: NOW });
    ui.state.apply(AppEvent::CallQuality {
        id: 4,
        quality: CallQuality {
            loss_in_ppm: Some(45_000),
            loss_out_ppm: Some(0),
            jitter_in_ms: Some(12),
            jitter_out_ms: Some(8),
            rtt_ms: Some(120),
            codec: "G722".into(),
            sample_rate: 16000,
            received: 900,
            concealed: 40,
            recovered: 3,
            relayed: true,
            tcp: false,
            encrypted: true,
            cipher: Some("AES-256-GCM".into()),
            key_exchange: None,
            keying: commscraft_ui::model::Keying::ThroughServer,
            level: QualityLevel::Fair,
            hints: vec![QualityHint::Loss],
        },
    });
    // A call that is not known gets no figures.
    ui.state.apply(AppEvent::CallQuality {
        id: 99,
        quality: CallQuality::default(),
    });
    assert!(!ui.state.call_quality.contains_key(&99));
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    h.get_by_label("Verbindungsqualität: Mittel").click();
    h.run();
    assert!(h
        .query_by_label_contains("Es gehen Pakete verloren")
        .is_some());
    assert!(h.query_by_label_contains("4.5 % / 0.0 %").is_some());
    assert!(h
        .query_by_label_contains("über das Relay (Edge), UDP, verschlüsselt")
        .is_some());
    // SR-96, BSI MST VK.2.5.01 b: the transform and that a meeting is protected hop by hop.
    assert!(h
        .query_by_label_contains(
            "AES-256-GCM · abschnittsweise – der Konferenzserver entschlüsselt die Medien"
        )
        .is_some());
    assert!(h.query_by_label_contains("120 ms").is_some());
    // The call ends: its figures go.
    h.state_mut().ui.state.apply(AppEvent::CallEnded {
        id: 4,
        status: 0,
        at: NOW,
    });
    h.run();
    assert!(h.state().ui.state.call_quality.is_empty());
}

#[test]
fn the_call_window_shows_the_post_quantum_key_exchange() {
    // SR-97, BSI MST VK.2.5.01 b: a direct call keyed by DTLS shows the transform, the hybrid
    // post-quantum key exchange group and that the key was agreed between the devices.
    use commscraft_ui::model::{CallQuality, Keying, QualityLevel};
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 5,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallConnected { id: 5, at: NOW });
    ui.state.apply(AppEvent::CallQuality {
        id: 5,
        quality: CallQuality {
            codec: "Opus".into(),
            sample_rate: 48000,
            encrypted: true,
            cipher: Some("AES-256-GCM".into()),
            key_exchange: Some("SecP384r1MLKEM1024".into()),
            keying: Keying::BetweenDevices,
            level: QualityLevel::Good,
            ..CallQuality::default()
        },
    });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    h.get_by_label("Verbindungsqualität: Gut").click();
    h.run();
    assert!(h
        .query_by_label_contains(
            "AES-256-GCM · SecP384r1MLKEM1024 · Schlüssel zwischen den Geräten vereinbart (DTLS)"
        )
        .is_some());
}

#[test]
fn the_voice_enhancement_is_chosen_in_the_options() {
    let mut h = harness(demo_ui(Lang::De), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Audiogerät").click();
    h.run();
    assert!(h
        .query_by_label_contains("nur auf diesem Gerät berechnet")
        .is_some());
    // Defaults: the echo cancelled, no noise suppression, no gain control.
    let p = &h.state().ui.prefs;
    assert_eq!(
        (p.echo_cancellation, p.noise_suppression, p.auto_gain),
        (true, 0, false)
    );
    // The voice options are below the device test: scrolled into view.
    h.get_by_label_contains("Lautstärke des Mikrofons")
        .scroll_to_me();
    h.run();
    h.get_by_label_contains("Echo unterdrücken").click();
    h.get_by_label_contains("Lautstärke des Mikrofons").click();
    h.run();
    h.get_by_label("Hintergrundgeräusche unterdrücken").click();
    h.run();
    h.get_by_label("Stark").click();
    h.run();
    // Applied with OK, as every option.
    button(&h, "OK").click();
    h.run();
    let p = &h.state().ui.prefs;
    assert_eq!(
        (p.echo_cancellation, p.noise_suppression, p.auto_gain),
        (false, 3, true)
    );
}

#[test]
fn the_search_finds_messages_and_the_loaded_history() {
    use commscraft_ui::model::HistoryEntry;
    // The modern layout's search covers conversations, messages and the history.
    let mut ui = online();
    ui.prefs.modern_layout = true;
    ui.state.apply(AppEvent::ConversationStarted {
        session: 6,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: true,
    });
    ui.state.apply(AppEvent::Text {
        session: 6,
        sender: Some("sip:tim@beispiel.invalid".into()),
        text: "Die Folien für die Messe sind fertig".into(),
        runs: Vec::new(),
        at: NOW,
        urgent: false,
    });
    let mut h = harness(ui, (1440.0, 900.0));
    h.run();
    let f = field(&h, "Suchbegriff");
    f.focus();
    f.type_text("messe");
    h.run();
    assert!(h
        .query_all_by_label_contains("Die Folien für die Messe sind fertig")
        .next()
        .is_some());
    // The history is not loaded yet: it is offered, not fetched on its own.
    assert!(h.query_by_label_contains("Verlauf laden").is_some());
    assert!(!h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::LoadHistory)));
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::History(Ok(vec![HistoryEntry {
            id: "h1".into(),
            subject: "Messe Hannover".into(),
            at: Some(NOW - 86_400),
            with: "Anna Weber".into(),
        }])));
    h.run();
    assert!(h
        .query_by_label_contains("Anna Weber – Messe Hannover")
        .is_some());
    // A hit opens its conversation and ends the search.
    h.get_by_role_and_label(
        egui::accesskit::Role::Button,
        &h.query_all_by_label_contains("Die Folien für die Messe")
            .find_map(|n| {
                (n.accesskit_node().role() == egui::accesskit::Role::Button)
                    .then(|| n.accesskit_node().label().unwrap_or_default())
            })
            .expect("the hit is a button"),
    )
    .click();
    h.run();
    let key = h.state().ui.state.key_of_session(6);
    assert_eq!(h.state().ui.selected_conversation(), key);
    assert!(
        h.query_by_label_contains("Verlauf laden").is_none(),
        "search ended"
    );
}

#[test]
fn the_camera_background_is_chosen_in_the_options() {
    let mut h = harness(demo_ui(Lang::De), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Videogerät").click();
    h.run();
    h.get_by_label("Durch ein Bild ersetzen").scroll_to_me();
    h.run();
    assert_eq!(h.state().ui.prefs.video_effect, 0, "as it is by default");
    h.get_by_label("Durch ein Bild ersetzen").click();
    h.run();
    assert!(h.query_by_label("Noch kein Bild gewählt").is_some());
    h.get_by_label("Bild wählen …").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::ChooseBackground)));
    // The file chooser answered: the picture goes into the open options.
    assert!(h
        .state_mut()
        .ui
        .background_chosen("/home/mara/Bilder/Büro.jpg"));
    h.run();
    assert!(h.query_by_label("Büro.jpg").is_some());
    button(&h, "OK").click();
    h.run();
    let p = &h.state().ui.prefs;
    assert_eq!(
        (p.video_effect, p.video_background.as_str()),
        (2, "/home/mara/Bilder/Büro.jpg")
    );
    assert!(
        !h.state_mut().ui.background_chosen("/x.png"),
        "options closed"
    );
}

#[test]
fn live_captions_are_switched_on_in_the_call_and_shown() {
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 5,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallConnected { id: 5, at: NOW });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    assert!(!h.state().ui.prefs.captions, "off by default");
    h.get_all_by_label("Weitere Optionen")
        .last()
        .expect("the call's More button")
        .click();
    h.run();
    h.get_by_label("Live-Untertitel (auf diesem Gerät)").click();
    h.run();
    assert!(h.state().ui.prefs.captions);
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::PrefsChanged)));
    // With captions on, the menu offers their translation.
    h.get_all_by_label("Weitere Optionen")
        .last()
        .expect("the call's More button")
        .click();
    h.run();
    h.get_by_label("Untertitel ins Englische übersetzen")
        .click();
    h.run();
    assert_eq!(h.state().ui.prefs.captions_translate, 1);
    // On, nothing said yet: the band says so.
    assert!(h.query_by_label_contains("warte auf Sprache").is_some());
    h.state_mut().ui.state.apply(AppEvent::Caption {
        id: 5,
        text: "Guten Morgen, das Budget steht.".into(),
    });
    h.run();
    assert!(h
        .query_by_label_contains("Guten Morgen, das Budget steht.")
        .is_some());
    // The model missing: said instead of captions.
    h.state_mut().ui.state.apply(AppEvent::CaptionsUnavailable {
        id: 5,
        reason: "the model files are not in /x".into(),
    });
    h.run();
    assert!(h
        .query_by_label_contains("Untertitel nicht verfügbar")
        .is_some());
    h.state_mut().ui.state.apply(AppEvent::CallEnded {
        id: 5,
        status: 0,
        at: NOW,
    });
    h.run();
    assert!(h.state().ui.state.captions.is_empty());
}

#[test]
fn the_setup_assistant_offers_and_installs_the_local_models() {
    use commscraft_ui::model::{ModelFunction, ModelInfo, ModelStatus};
    let mut ui = CommsUi::new(Lang::De, 0);
    ui.apply(AppEvent::Models(vec![ModelInfo {
        name: "whisper".into(),
        function: ModelFunction::Captions,
        size: 1_528_291_481,
        licence: "Apache-2.0".into(),
        source: "https://huggingface.co/onnx-community/whisper-small".into(),
        status: ModelStatus::Missing,
    }]));
    ui.open_setup();
    let mut h = harness(ui, BIG);
    h.run();
    // The window title and the heading in it.
    assert!(
        h.query_all_by_label_contains("CommSCraft Connect einrichten")
            .count()
            >= 1
    );
    // I-20: the assistant takes the sign-in too, and says what each feature does.
    assert!(h.query_all_by_label("Anmeldung").count() >= 1);
    assert!(
        h.query_all_by_label_contains("Funktionen auf diesem Gerät")
            .count()
            >= 1
    );
    assert!(
        h.query_all_by_label_contains("Schreibt mit, was im Anruf")
            .count()
            >= 1
    );
    // Preselected (missing), with its size; nothing is downloaded before the confirmation.
    assert!(h
        .query_by_label_contains("Live-Untertitel (1,5 GB)")
        .is_some());
    assert!(!h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::InstallModels(_))));
    h.get_by_label("Herunterladen und einrichten").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::InstallModels(n) if n == &vec!["whisper".to_string()])));
    // Progress, cancellable.
    h.state_mut().ui.apply(AppEvent::ModelStatus {
        name: "whisper".into(),
        status: ModelStatus::Downloading {
            file: "encoder_model.onnx".into(),
            done: 500_000_000,
            total: 1_528_291_481,
        },
    });
    h.run();
    assert!(h.query_by_label_contains("encoder_model.onnx").is_some());
    h.get_by_label("Abbrechen").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::CancelModels)));
    // Done: closing marks the offer as seen.
    h.state_mut().ui.apply(AppEvent::ModelStatus {
        name: "whisper".into(),
        status: ModelStatus::Current,
    });
    h.run();
    h.get_by_label("Schließen").click();
    h.run();
    assert!(!h.state().ui.setup_open());
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SetupSeen)));
}

#[test]
fn a_transcript_is_asked_for_and_its_state_shown() {
    use commscraft_ui::model::TranscriptStatus;
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 8,
        peer: "sip:tim@beispiel.invalid".into(),
        incoming: false,
        at: NOW,
    });
    ui.state.apply(AppEvent::CallConnected { id: 8, at: NOW });
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    h.get_all_by_label("Weitere Optionen")
        .last()
        .expect("the call's More button")
        .click();
    h.run();
    h.get_by_label("Mitschrift speichern (mit Zustimmung aller)")
        .click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::Transcript { call: 8, on: true })));
    // The state as the desktop client reports it, at the top of the stage.
    h.state_mut().ui.state.apply(AppEvent::Transcript {
        id: 8,
        status: TranscriptStatus::Asking(vec!["Tim Becker".into()]),
    });
    h.run();
    assert!(h
        .query_by_label_contains("warte auf Zustimmung von Tim Becker")
        .is_some());
    h.state_mut().ui.state.apply(AppEvent::Transcript {
        id: 8,
        status: TranscriptStatus::Recording,
    });
    h.run();
    assert!(h.query_by_label_contains("Mitschrift läuft").is_some());
}

/// I-19: a call with someone outside the contact list is shown with their name as soon as
/// their presence brings it – not with the address.
#[test]
fn a_caller_outside_the_contacts_gets_the_name_from_the_presence() {
    let mut ui = online();
    let peer = "sip:petra.ext@beispiel.invalid";
    ui.state.apply(AppEvent::CallStarted {
        id: 9,
        peer: peer.into(),
        incoming: false,
        at: NOW,
    });
    assert_eq!(ui.state.name_of(peer), "petra.ext@beispiel.invalid");
    ui.state.apply(AppEvent::Presence {
        uri: peer.into(),
        presence: None,
        note: String::new(),
        name: Some("Petra Extern".into()),
    });
    assert_eq!(ui.state.name_of(peer), "Petra Extern");
    // The address in another spelling finds the name too.
    assert_eq!(
        ui.state.name_of("sip:Petra.Ext@beispiel.invalid"),
        "Petra Extern"
    );
}

/// I-16: offline and away contacts show how long, as the Windows client ("Offline 24 days").
#[test]
fn offline_since_is_shown_like_the_windows_client() {
    use commscraft_ui::model::Presence;
    let de = Lang::De.texts();
    let en = Lang::En.texts();
    let now = 1_800_000_000;
    assert_eq!(
        en.presence_since(Presence::Offline, Some(now - 24 * 86_400), now),
        "Offline 24 days"
    );
    assert_eq!(
        de.presence_since(Presence::Offline, Some(now - 86_400), now),
        "Offline 1 Tag"
    );
    assert_eq!(
        de.presence_since(Presence::Away, Some(now - 20 * 60), now),
        "Abwesend 20 Minuten"
    );
    // I-26: hours spelled out, and the time also when inactive.
    assert_eq!(
        de.presence_since(Presence::Inactive, Some(now - 13 * 3600), now),
        "Inaktiv 13 Stunden"
    );
    assert_eq!(
        en.presence_since(Presence::Away, Some(now - 3 * 3600), now),
        "Away 3 hours"
    );
    // Without a time, in the future, or for other states: the status alone.
    assert_eq!(en.presence_since(Presence::Offline, None, now), "Offline");
    assert_eq!(
        en.presence_since(Presence::Offline, Some(now + 60), now),
        "Offline"
    );
    assert_eq!(
        en.presence_since(Presence::Available, Some(now - 600), now),
        "Available"
    );
}

/// I-19: a contact list that names a contact only by "sip:…" never shows "sip:", and the name
/// the presence brought survives the next contact list.
#[test]
fn a_contact_listed_by_address_keeps_the_name_from_the_presence() {
    use commscraft_ui::model::{Contact, Source};
    let mut ui = online();
    let uri = "sip:carol.x@beispiel.invalid";
    let listed = || vec![Contact::new(uri, uri, Source::ContactList)];
    ui.state.apply(AppEvent::Contacts(listed()));
    assert_eq!(
        ui.state.contacts[uri].display_name(),
        "carol.x@beispiel.invalid"
    );
    ui.state.apply(AppEvent::Presence {
        uri: uri.into(),
        presence: None,
        note: String::new(),
        name: Some("Carol Xander".into()),
    });
    assert_eq!(ui.state.contacts[uri].display_name(), "Carol Xander");
    ui.state.apply(AppEvent::Contacts(listed()));
    assert_eq!(ui.state.contacts[uri].display_name(), "Carol Xander");
}

/// I-26: the group view – "other contacts" only for contacts in no group of their own and on
/// top, the other groups alphabetically (the owner's rule, whatever order the server keeps) with
/// a distribution group by its name among them, an empty group with a note, and the note on a
/// line of its own.
#[test]
fn the_group_view_follows_the_windows_client() {
    use commscraft_ui::model::{AppEvent, Contact, Presence, Source};
    let mut ui = demo_quiet();
    ui.prefs.favorites_group = false;
    ui.prefs.away_group = false;
    ui.state.contacts.clear();
    let mut a = Contact::new("sip:anna@beispiel.invalid", "Anna Alt", Source::ContactList);
    a.group = "Zeta".into();
    a.presence = Presence::Available;
    a.note = "Bis Montag im Urlaub".into();
    let mut b = Contact::new(
        "sip:bert@beispiel.invalid",
        "Bert Bunt",
        Source::ContactList,
    );
    b.group = String::new();
    b.more_groups = vec!["Alpha".into()];
    let c = Contact::new(
        "sip:cora@beispiel.invalid",
        "Cora Chor",
        Source::ContactList,
    );
    ui.state.apply(AppEvent::Contacts(vec![a, b, c]));
    ui.state.apply(AppEvent::Groups(vec![
        "Zeta".into(),
        "Alpha".into(),
        "Leer".into(),
    ]));
    ui.state.apply(AppEvent::DistributionGroups(vec![(
        "VL Mitte".into(),
        "vl@beispiel.invalid".into(),
    )]));
    ui.state.apply(AppEvent::GroupOrder(vec![
        "Zeta".into(),
        "dg:vl@beispiel.invalid".into(),
        "Alpha".into(),
        "Leer".into(),
    ]));
    ui.state.apply(AppEvent::OutOfOffice {
        uri: "sip:anna@beispiel.invalid".into(),
        oof: true,
    });
    // A presence document without a state: offline, as the Windows client shows it.
    ui.state.apply(AppEvent::Presence {
        uri: "sip:cora@beispiel.invalid".into(),
        presence: None,
        note: String::new(),
        name: None,
    });
    assert_eq!(
        ui.state
            .contacts
            .values()
            .find(|c| c.name == "Cora Chor")
            .map(|c| c.presence),
        Some(Presence::Offline)
    );
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    // Only Cora is in no group of her own; Bert is in "Alpha" only.
    assert!(h.query_by_label("ANDERE KONTAKTE (1)").is_some());
    assert!(h.query_by_label("ALPHA (1)").is_some());
    assert!(h.query_by_label("LEER (0)").is_some());
    assert!(h
        .query_by_label("Ziehen Sie Kontakte aus einer anderen Gruppe hierher oder fügen Sie sie über die Suche hinzu.")
        .is_some());
    assert!(h.query_by_label("Bis Montag im Urlaub").is_some());
    let y = |label: &str| {
        h.query_by_label_contains(label)
            .map(|n| n.rect().min.y)
            .unwrap_or_else(|| panic!("{label}"))
    };
    // Alphabetically after "other contacts", although the server keeps Zeta first.
    assert!(y("ANDERE KONTAKTE") < y("ALPHA"));
    assert!(y("ALPHA") < y("LEER"));
    assert!(y("LEER") < y("VL MITTE"));
    assert!(y("VL MITTE") < y("ZETA"));
}

/// I-26: the people whose calls the user manages come first, with their presence; "Mobile" and
/// "Video capable" follow the status of someone signed in.
#[test]
fn people_i_manage_calls_for_and_device_suffixes() {
    use commscraft_ui::model::{AppEvent, Contact, Presence, Source};
    let mut ui = demo_quiet();
    ui.prefs.away_group = false;
    ui.state.contacts.clear();
    let mut a = Contact::new("sip:anna@beispiel.invalid", "Anna Alt", Source::ContactList);
    a.presence = Presence::Available;
    let mut b = Contact::new(
        "sip:bert@beispiel.invalid",
        "Bert Bunt",
        Source::ContactList,
    );
    b.presence = Presence::Available;
    ui.state.apply(AppEvent::Contacts(vec![a, b]));
    ui.state.apply(AppEvent::Delegators(vec![(
        "sip:chef@beispiel.invalid".into(),
        "Chefin Chor".into(),
    )]));
    ui.state.apply(AppEvent::Presence {
        uri: "sip:chef@beispiel.invalid".into(),
        presence: Some(Presence::Busy),
        note: String::new(),
        name: None,
    });
    for (uri, mobile, video) in [
        ("sip:anna@beispiel.invalid", Some(true), Some(true)),
        ("sip:bert@beispiel.invalid", Some(false), Some(true)),
    ] {
        ui.state.apply(AppEvent::DeviceInfo {
            uri: uri.into(),
            mobile,
            video,
        });
    }
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    assert!(h
        .query_by_label("PERSONEN, FÜR DIE ICH ANRUFE VERWALTE (1)")
        .is_some());
    let boss = h
        .query_by_label("Chefin Chor")
        .map(|n| n.rect().min.y)
        .expect("the boss is listed");
    assert!(h.query_by_label("ANDERE KONTAKTE (2)").is_some());
    let y = |label: &str| {
        h.query_by_label_contains(label)
            .map(|n| n.rect().min.y)
            .unwrap_or_else(|| panic!("{label}"))
    };
    assert!(y("PERSONEN, FÜR DIE ICH") < y("FAVORITEN"));
    assert!(boss < y("ANDERE KONTAKTE"));
    assert!(
        h.query_by_label_contains("– Mobil").is_some(),
        "mobile wins"
    );
    assert!(h.query_by_label_contains("– Videofähig").is_some());
}

/// AE-38: from the people whose calls the user manages, a call on their behalf: the address
/// dialog names the boss, the call goes to the chosen contact as the boss's delegate.
#[test]
fn a_delegate_calls_on_behalf_of_the_boss() {
    use commscraft_ui::model::{AppEvent, Contact, Presence, Source};
    let mut ui = demo_quiet();
    ui.state.contacts.clear();
    let mut b = Contact::new(
        "sip:bert@beispiel.invalid",
        "Bert Bunt",
        Source::ContactList,
    );
    b.presence = Presence::Available;
    ui.state.apply(AppEvent::Contacts(vec![b]));
    ui.state.apply(AppEvent::Delegators(vec![(
        "sip:chef@beispiel.invalid".into(),
        "Chefin Chor".into(),
    )]));
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    h.query_all_by_label_contains("Chefin Chor")
        .next()
        .expect("the boss's row")
        .click_secondary();
    h.run();
    h.get_by_label("Anrufen im Auftrag von Chefin Chor …")
        .click();
    h.run();
    h.run();
    h.event(egui::Event::Text("sip:bert@beispiel.invalid".into()));
    h.run();
    button(&h, "Anrufen").click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::CallOnBehalf {
        peer: "sip:bert@beispiel.invalid".into(),
        boss: "sip:chef@beispiel.invalid".into(),
    }));
}

/// RE-72 / AE-38: an incoming call meant for the boss, or from a delegate calling for someone,
/// says so in the notification.
#[test]
fn an_incoming_call_says_for_whom() {
    use commscraft_ui::model::AppEvent;
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 7,
        peer: "sip:kunde@beispiel.invalid".into(),
        incoming: true,
        at: 0,
    });
    ui.state.apply(AppEvent::CallFor {
        id: 7,
        meant_for: Some("sip:chef@beispiel.invalid".into()),
        acting_for: None,
    });
    let mut h = harness(ui, BIG);
    h.run();
    assert!(h
        .query_by_label_contains("Anruf für chef@beispiel.invalid")
        .is_some());
}

/// MCE-06: Ctrl+M mutes the running call; with push-to-talk a call starts muted, the held
/// space bar (or the desktop's global shortcut) unmutes it, released it is muted again.
#[test]
fn ctrl_m_mutes_and_push_to_talk_speaks_while_held() {
    use commscraft_ui::GlobalKey;
    let mutes = |h: &mut Harness<'static, State>| -> Vec<bool> {
        let v = h
            .state()
            .intents
            .iter()
            .filter_map(|i| match i {
                UiIntent::Mute { id: 7, muted } => Some(*muted),
                _ => None,
            })
            .collect();
        h.state_mut().intents.clear();
        v
    };
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 7,
        peer: "sip:anna@b.de".into(),
        incoming: false,
        at: NOW - 60,
    });
    ui.state.apply(AppEvent::CallConnected {
        id: 7,
        at: NOW - 50,
    });
    let mut h = harness(ui, BIG);
    h.run();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::M);
    h.run();
    assert_eq!(mutes(&mut h), vec![true]);
    h.state_mut().ui.state.apply(AppEvent::CallMuted {
        id: 7,
        muted: false,
    });
    // Push-to-talk on: the running call is muted once.
    h.state_mut().ui.prefs.push_to_talk = true;
    h.run();
    assert_eq!(mutes(&mut h), vec![true]);
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::CallMuted { id: 7, muted: true });
    h.run();
    assert!(mutes(&mut h).is_empty());
    // Space held: speaks; released: muted again.
    h.key_down(egui::Key::Space);
    h.run();
    assert_eq!(mutes(&mut h), vec![false]);
    h.state_mut().ui.state.apply(AppEvent::CallMuted {
        id: 7,
        muted: false,
    });
    h.key_up(egui::Key::Space);
    h.run();
    assert_eq!(mutes(&mut h), vec![true]);
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::CallMuted { id: 7, muted: true });
    // The desktop's global shortcut the same way, not undone by the window's own check.
    h.state_mut().ui.global_key(GlobalKey::TalkDown);
    h.run();
    h.run();
    assert_eq!(mutes(&mut h), vec![false]);
    h.state_mut().ui.state.apply(AppEvent::CallMuted {
        id: 7,
        muted: false,
    });
    h.state_mut().ui.global_key(GlobalKey::TalkUp);
    h.run();
    assert_eq!(mutes(&mut h), vec![true]);
}

/// #249 phase 2: the avatar is chosen in the options with its look; the self view in a call
/// says that the avatar goes out.
#[test]
fn the_avatar_is_chosen_in_the_options() {
    let mut h = harness(demo_ui(Lang::De), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Videogerät").click();
    h.run();
    let avatar = "Avatar statt Kamera (die Kamera bleibt aus)";
    h.get_by_label(avatar).scroll_to_me();
    h.run();
    h.get_by_label(avatar).click();
    h.run();
    h.get_by_label("Hautton 5").scroll_to_me();
    h.run();
    h.get_by_label("Hautton 5").click();
    h.get_by_label("Dutt").click();
    h.run();
    h.get_by_label("Oberteil 3").click();
    h.run();
    button(&h, "OK").click();
    h.run();
    let p = &h.state().ui.prefs;
    assert_eq!(p.video_effect, 3);
    assert_eq!(p.avatar, [4, 1, 2, 2, 0]);
}

/// MCE-06: a conversation pinned from its menu goes to the top of the list and is kept in the
/// preferences.
#[test]
fn a_pinned_conversation_stays_on_top() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    button(&h, "Unterhaltungen").click();
    h.run();
    let rows = |h: &Harness<'static, State>| -> Vec<(f32, String)> {
        let mut v: Vec<(f32, String)> = h
            .get_all_by_role(egui::accesskit::Role::Button)
            .filter_map(|n| {
                let l = n.accesskit_node().label()?;
                l.contains("ungelesen").then(|| (n.rect().min.y, l))
            })
            .collect();
        v.sort_by(|a, b| a.0.total_cmp(&b.0));
        v
    };
    let before = rows(&h);
    assert!(before.len() >= 2, "{before:?}");
    // The lowest conversation that can be pinned (a group without an address cannot).
    let mut last = String::new();
    for (_, label) in before.iter().skip(1).rev() {
        h.get_by_label(label).click_secondary();
        h.run();
        h.run();
        if h.query_by_label("Oben anheften").is_some() {
            last = label.clone();
            break;
        }
        h.key_press(egui::Key::Escape);
        h.run();
    }
    assert!(!last.is_empty(), "nothing to pin: {before:?}");
    let title = last.split(',').next().unwrap_or_default().to_string();
    h.get_by_label("Oben anheften").click();
    h.run();
    h.run();
    let after = rows(&h);
    assert!(
        after[0].1.starts_with(&format!("{title}, Angeheftet")),
        "{after:?}"
    );
    assert_eq!(h.state().ui.prefs.pinned_chats.len(), 1);
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::PrefsChanged)));
}

/// MCE-06: the command palette finds commands and people; Enter runs the chosen entry.
#[test]
fn the_command_palette_runs_what_is_typed() {
    use commscraft_ui::model::Presence;
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    h.key_press_modifiers(
        egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
        egui::Key::P,
    );
    h.run();
    h.run();
    assert!(h.query_by_label("Mein Status: Beschäftigt").is_some());
    palette_field(&h).type_text("beschäf");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SetPresence(Presence::Busy))));
    assert!(
        h.query_by_label("Mein Status: Beschäftigt").is_none(),
        "closed"
    );
    // A person: chat with them.
    h.key_press_modifiers(
        egui::Modifiers::COMMAND | egui::Modifiers::SHIFT,
        egui::Key::P,
    );
    h.run();
    h.run();
    palette_field(&h).type_text("lena");
    h.run();
    assert!(h.query_by_label("Chat mit: Lena Vogt").is_some());
    h.key_press(egui::Key::Escape);
    h.run();
    assert!(
        h.query_by_label("Chat mit: Lena Vogt").is_none(),
        "Esc closes"
    );
}

/// The command palette's field (it has the focus).
fn palette_field<'a>(h: &'a Harness<'static, State>) -> egui_kittest::Node<'a> {
    h.get_all_by_role(egui::accesskit::Role::TextInput)
        .find(|n| n.is_focused())
        .expect("the palette's field has the focus")
}

/// The demo in the modern layout (the owner's UI package v2).
fn modern_quiet() -> CommsUi {
    let mut ui = demo_quiet();
    ui.prefs.modern_layout = true;
    ui
}

#[test]
fn the_modern_layout_has_its_rail_and_no_telephony_or_alarms() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    for item in [
        "Chats",
        "Kontakte",
        "Anrufe",
        "Besprechungen",
        "Räume",
        "Optionen",
    ] {
        assert!(h.query_all_by_label(item).count() > 0, "{item}");
    }
    assert!(h.query_by_label("Telefon").is_none());
    assert!(h.query_by_label_contains("Alarm").is_none());
    // The central search and the empty main panel.
    assert!(h.query_by_label("Suchbegriff").is_some());
    assert!(h
        .query_by_label_contains("Wählen Sie links eine Unterhaltung")
        .is_some());
}

#[test]
fn in_the_modern_layout_a_conversation_opens_in_the_main_panel() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    button(&h, "Chats").click();
    h.run();
    h.get_by_label_contains("Projekt Nord,").click();
    h.run();
    h.run();
    let key = h.state().ui.selected_conversation().expect("selected");
    // Open as a conversation, but in the main panel: the same composer sends.
    assert!(h.state().ui.windows().contains(&Win::Conv(key)));
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("Hallo");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h.state().intents.contains(&UiIntent::SendMessage {
        key,
        text: "Hallo".into()
    }));
    // Closing it in its title row closes the conversation.
    button(&h, "Schließen").click();
    h.run();
    assert!(!h.state().ui.windows().contains(&Win::Conv(key)));
}

#[test]
fn the_layout_is_switched_in_the_options() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Modernes Layout").click();
    h.run();
    button(&h, "OK").click();
    h.run();
    h.run();
    assert!(h.state().ui.prefs.modern_layout);
    assert!(h.state().intents.contains(&UiIntent::PrefsChanged));
    // The options open in the main panel now, and switch back the same way.
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Fensterstruktur (Standard)").click();
    h.run();
    button(&h, "OK").click();
    h.run();
    h.run();
    assert!(!h.state().ui.prefs.modern_layout);
    assert!(h.query_by_label("Besprechungen").is_some());
}

#[test]
fn in_the_modern_layout_the_contact_card_shows_in_the_main_panel() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    button(&h, "Kontakte").click();
    h.run();
    // One click on a contact shows its card in the main panel.
    // (A row that can be dragged takes a click over two frames; the accessibility action is one.)
    h.get_by_label("IT-Support, Verfügbar").click_accesskit();
    h.run();
    h.run();
    assert_eq!(h.state().ui.view(), commscraft_ui::model::View::Contacts);
    assert!(h.state().ui.windows().contains(&Win::Card));
}

#[test]
fn the_modern_profile_menu_holds_status_location_note_and_the_main_menu() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    h.get_by_label("Menü").click_accesskit();
    h.run();
    h.run();
    for item in ["Mein Status", "Standort", "Datei", "Extras", "Hilfe"] {
        assert!(h.query_all_by_label(item).count() > 0, "{item}");
    }
}

#[test]
fn in_the_modern_layout_a_one_to_one_chat_shows_the_persons_card_beside_it() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    button(&h, "Chats").click();
    h.run();
    h.get_by_label_contains("Sarah Weber,").click();
    h.run();
    h.run();
    assert!(h.query_by_label("Seitenleiste ausblenden").is_some());
    h.get_by_label("Seitenleiste ausblenden").click();
    h.run();
    assert!(!h.state().ui.prefs.context_open);
}

/// One person in a meeting's roster.
fn member(uri: &str, name: &str, waiting: bool) -> commscraft_ui::model::Participant {
    commscraft_ui::model::Participant {
        uri: uri.into(),
        name: name.into(),
        presenter: !waiting,
        waiting,
        muted: (!waiting).then_some(false),
        in_chat: !waiting,
        video: false,
        sharing: false,
        recording: false,
        volume: None,
    }
}

/// "Projekt Nord" opened as a meeting (session 7): its key.
fn open_meeting(ui: &mut CommsUi) -> Option<commscraft_ui::model::ConvKey> {
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")?;
    c.state = commscraft_ui::model::ConvState::Open;
    c.session = Some(7);
    Some(c.key)
}

#[test]
fn the_meeting_audio_waits_until_the_lobby_lets_us_in() {
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let key = open_meeting(&mut ui).unwrap();
    let wait = |me: &str, waiting: bool| AppEvent::Participants {
        session: 7,
        participants: vec![
            member("sip:tim@beispiel.invalid", "Tim", false),
            member(me, "Ich", waiting),
        ],
    };
    ui.apply(wait(&me, true));
    ui.emit(UiIntent::JoinMeetingAudio { key });
    // The focus turns media away from the lobby: nothing is sent yet.
    assert!(!ui
        .take_intents()
        .iter()
        .any(|i| matches!(i, UiIntent::JoinMeetingAudio { .. })));
    // Let in: the audio follows by itself.
    ui.apply(wait(&me, false));
    assert!(ui
        .take_intents()
        .iter()
        .any(|i| matches!(i, UiIntent::JoinMeetingAudio { key: k } if *k == key)));
}

#[test]
fn waiting_in_the_lobby_has_its_own_stage() {
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let key = open_meeting(&mut ui).unwrap();
    ui.apply(AppEvent::Participants {
        session: 7,
        participants: vec![
            member("sip:tim@beispiel.invalid", "Tim", false),
            member(&me, "Ich", true),
        ],
    });
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    assert!(h.query_by_label("Sie warten im Wartebereich").is_some());
    h.get_by_label("Wartebereich verlassen").click();
    h.run();
    assert!(h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::EndConversation { key: k } if *k == key)));
}

#[test]
fn a_group_conversation_is_titled_by_its_size() {
    let t = Lang::De.texts();
    assert_eq!(t.conversation_title(2), "Unterhaltung (2 Teilnehmer)");
    let t = Lang::En.texts();
    assert_eq!(t.conversation_title(1), "Conversation (1 Participant)");
    assert_eq!(t.conversation_title(3), "Conversation (3 Participants)");
}

/// As the Windows client: with the meeting's audio connected and once we are let in, its content
/// is joined by itself, once.
#[test]
fn the_meeting_content_is_joined_with_the_audio() {
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let key = open_meeting(&mut ui).unwrap();
    if let Some(c) = ui.state.conversation_mut(key) {
        c.content = None;
    }
    let roster = |me: &str, waiting: bool| AppEvent::Participants {
        session: 7,
        participants: vec![
            member("sip:tim@beispiel.invalid", "Tim", false),
            member(me, "Ich", waiting),
        ],
    };
    ui.apply(roster(&me, true));
    ui.apply(AppEvent::CallStarted {
        id: 21,
        peer: String::new(),
        incoming: false,
        at: NOW,
    });
    ui.apply(AppEvent::ConferenceCall { id: 21, session: 7 });
    ui.apply(AppEvent::CallConnected { id: 21, at: NOW });
    let joins = |ui: &mut CommsUi| {
        ui.take_intents()
            .iter()
            .filter(|i| matches!(i, UiIntent::JoinContent { key: k } if *k == key))
            .count()
    };
    // Still in the lobby: nothing yet.
    assert_eq!(joins(&mut ui), 0);
    ui.apply(roster(&me, false));
    assert_eq!(joins(&mut ui), 1);
    // Not again.
    ui.apply(roster(&me, false));
    assert_eq!(joins(&mut ui), 0);
}

/// A presented poll takes the stage as in the Windows client: its choices vote, "I don't want to
/// vote" is where everybody starts.
#[test]
fn a_presented_poll_is_on_the_stage() {
    let mut ui = demo_quiet();
    let key = open_meeting(&mut ui).unwrap();
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    button(&h, "Präsentieren").click();
    h.run();
    button(&h, "Inhalte verwalten").click();
    h.run();
    h.run();
    if let Some(m) = h
        .state_mut()
        .ui
        .state
        .conversation_mut(key)
        .and_then(|c| c.content.as_mut())
    {
        m.presented = 2;
    }
    h.run();
    h.run();
    assert!(h.query_by_label("Ich möchte nicht abstimmen").is_some());
    assert!(h.query_by_label_contains("Antworten gesamt").is_some());
    h.query_all_by_label("Mittwoch")
        .find(|n| n.accesskit_node().role() == egui::accesskit::Role::RadioButton)
        .expect("a choice")
        .click();
    h.run();
    assert!(h.state().intents.contains(&UiIntent::Vote {
        key,
        content: 2,
        choice: 1
    }));
}

#[test]
fn the_conversation_history_mixes_conversations_and_calls_as_in_the_windows_client() {
    let mut ui = demo_quiet();
    if let Some(c) = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
    {
        c.unread = 2;
    }
    let mut h = harness(ui, (420.0, 760.0));
    h.run();
    button(&h, "Unterhaltungen").click();
    h.run();
    // "All": conversations and calls in one list.
    assert!(h.query_by_label_contains("Max Richter, ").is_some());
    assert!(h.query_by_label_contains("Sarah Weber, Verpasst").is_some());
    assert!(h.query_by_label_contains("IT-Support, Ausgehend").is_some());
    // "Missed": the unread conversation and the missed call, nothing else.
    h.get_by_label("VERPASST").click();
    h.run();
    assert!(h.query_by_label_contains("Projekt Nord, ").is_some());
    assert!(h.query_by_label_contains("Sarah Weber, Verpasst").is_some());
    assert!(h.query_by_label_contains("Max Richter, ").is_none());
    assert!(h.query_by_label_contains("IT-Support, Ausgehend").is_none());
}

#[test]
fn a_conversation_is_deleted_only_once_it_has_ended() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    button(&h, "Unterhaltungen").click();
    h.run();
    let open_menu = |h: &mut Harness<'static, State>| {
        h.query_all_by_label_contains("Max Richter, ")
            .next()
            .expect("Max's row")
            .click_secondary();
        h.run();
    };
    // Still open: deleting is offered but not possible.
    open_menu(&mut h);
    assert!(h.query_by_label("Unterhaltung fortsetzen").is_some());
    assert!(h
        .get_by_label("Unterhaltung löschen")
        .accesskit_node()
        .is_disabled());
    // Ended (the menu still open): it leaves the list, only from this client (no intent).
    for c in &mut h.state_mut().ui.state.conversations {
        if c.title == "Max Richter" {
            c.state = commscraft_ui::model::ConvState::Ended;
        }
    }
    h.state_mut().intents.clear();
    h.run();
    assert!(!h
        .get_by_label("Unterhaltung löschen")
        .accesskit_node()
        .is_disabled());
    h.get_by_label("Unterhaltung löschen").click();
    h.run();
    assert!(!h
        .state()
        .ui
        .state
        .conversations
        .iter()
        .any(|c| c.title == "Max Richter"));
    assert!(h.state().intents.is_empty());
}

#[test]
fn a_meeting_with_a_running_call_is_not_deleted() {
    use commscraft_ui::model::{CallState, ConvState};
    let mut ui = demo_ui(Lang::De);
    let key = ui
        .state
        .conversations
        .iter()
        .find(|c| c.title == "Projekt Nord")
        .map(|c| c.key)
        .expect("group");
    for c in &mut ui.state.conversations {
        if c.key == key {
            c.state = ConvState::Ended;
        }
    }
    let call = ui.state.calls.first_mut().expect("a demo call");
    call.conference = Some(key);
    call.state = CallState::Connected { since: 0 };
    assert!(!ui.state.deletable(key));
    assert!(!ui.state.delete_conversation(key));
    if let Some(call) = ui.state.calls.first_mut() {
        call.state = CallState::Ended { status: 0 };
    }
    assert!(ui.state.deletable(key));
    assert!(ui.state.delete_conversation(key));
    assert!(ui.state.conversation(key).is_none());
}

#[test]
fn a_signed_out_contact_still_gets_the_messages_as_missed_messages() {
    use commscraft_ui::model::{Contact, Presence, Source};
    let mut ui = online();
    let mut caps = Capabilities::demo();
    caps.offline_im = Gate::Available;
    ui.state.apply(AppEvent::Capabilities(caps));
    let mut c = Contact::new("sip:bob@beispiel.invalid", "Bob", Source::ContactList);
    c.presence = Presence::Offline;
    ui.state.apply(AppEvent::Contacts(vec![c]));
    ui.chat_with("sip:bob@beispiel.invalid");
    let key = ui.selected_conversation().unwrap();
    ui.open_window(Win::Conv(key));
    let mut h = harness(ui, BIG);
    h.run();
    h.run();
    // As in the Windows client: the notice above the typing area.
    assert!(h
        .query_by_label_contains(
            "ist offline, erhält Ihre Chatnachrichten aber als verpasste Nachrichten"
        )
        .is_some());
    // Refused as signed out: the conversation still takes messages, they wait for the mail.
    h.state_mut().ui.state.apply(AppEvent::OwnText {
        key,
        text: "hallo".into(),
        at: 1,
    });
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::OfflineQueued { key });
    h.run();
    assert!(h
        .query_by_label_contains("Wird als verpasste Nachricht zugestellt")
        .is_some());
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("noch was");
    h.run();
    h.key_press(egui::Key::Enter);
    h.run();
    assert!(h.state().intents.contains(&UiIntent::SendMessage {
        key,
        text: "noch was".into()
    }));
    h.state_mut().ui.state.apply(AppEvent::OfflineSent {
        peer: "sip:bob@beispiel.invalid".into(),
        ok: false,
    });
    h.run();
    assert!(h
        .query_by_label_contains("Nicht als verpasste Nachricht zugestellt")
        .is_some());
}

/// "title" in the modern layout made a live conversation with this session: its key.
fn live(ui: &mut CommsUi, title: &str, session: u32) -> commscraft_ui::model::ConvKey {
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == title)
        .expect("a demo conversation");
    c.state = commscraft_ui::model::ConvState::Open;
    c.session = Some(session);
    c.key
}

/// A message from the other side of a live conversation.
fn text_in(h: &mut Harness<'static, State>, session: u32, text: &str) {
    h.state_mut().ui.state.apply(AppEvent::Text {
        session,
        sender: None,
        text: text.into(),
        runs: Vec::new(),
        at: NOW,
        urgent: false,
    });
    h.run();
    h.run();
}

/// Opens a conversation from the modern layout's chat list.
fn open_modern(h: &mut Harness<'static, State>, title: &str) {
    button(h, "Chats").click();
    h.run();
    h.get_by_label_contains(&format!("{title},")).click();
    h.run();
    h.run();
}

#[test]
fn in_the_modern_layout_drafts_stay_with_their_conversation() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    open_modern(&mut h, "Sarah Weber");
    let sarah = h.state().ui.selected_conversation().expect("selected");
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("Entwurf für Sarah");
    h.run();
    open_modern(&mut h, "Projekt Nord");
    let nord = h.state().ui.selected_conversation().expect("selected");
    assert_ne!(sarah, nord);
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("Notiz");
    h.run();
    open_modern(&mut h, "Sarah Weber");
    assert_eq!(h.state().ui.draft(sarah), Some("Entwurf für Sarah"));
    assert_eq!(h.state().ui.draft(nord), Some("Notiz"));
    assert_eq!(
        h.get_by_label("Nachricht verfassen")
            .accesskit_node()
            .value(),
        Some("Entwurf für Sarah".to_string())
    );
    // A lost connection keeps the drafts (in this session only) and sends nothing.
    h.state_mut()
        .ui
        .state
        .apply(AppEvent::Connection(Connection::Connecting));
    h.run();
    assert_eq!(h.state().ui.draft(sarah), Some("Entwurf für Sarah"));
    assert!(!h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SendMessage { .. })));
}

#[test]
fn in_the_modern_layout_a_message_elsewhere_never_switches_the_conversation() {
    let mut ui = modern_quiet();
    let nord = live(&mut ui, "Projekt Nord", 9);
    let mut h = harness(ui, (1440.0, 900.0));
    h.run();
    open_modern(&mut h, "Sarah Weber");
    let sarah = h.state().ui.selected_conversation().expect("selected");
    let composer = h.get_by_label("Nachricht verfassen");
    composer.focus();
    composer.type_text("Moment");
    h.run();
    text_in(&mut h, 9, "Neue Zahlen sind da");
    // The open conversation, its draft and the typing focus stay; the other one counts.
    assert_eq!(h.state().ui.selected_conversation(), Some(sarah));
    assert!(h.get_by_label("Nachricht verfassen").is_focused());
    assert_eq!(h.state().ui.draft(sarah), Some("Moment"));
    let count = |h: &Harness<'static, State>, k| {
        h.state()
            .ui
            .state
            .conversation(k)
            .map(|c| c.unread)
            .expect("conversation")
    };
    assert_eq!(count(&h, nord), 1);
    assert_eq!(h.state().ui.state.unread_total(), 1);
    // Opening it clears its count.
    open_modern(&mut h, "Projekt Nord");
    assert_eq!(count(&h, nord), 0);
    assert_eq!(h.state().ui.state.unread_total(), 0);
}

#[test]
fn in_the_modern_layout_a_message_in_the_open_conversation_is_not_counted() {
    let mut ui = modern_quiet();
    let sarah = live(&mut ui, "Sarah Weber", 8);
    let mut h = harness(ui, (1440.0, 900.0));
    h.run();
    open_modern(&mut h, "Sarah Weber");
    assert_eq!(h.state().ui.selected_conversation(), Some(sarah));
    text_in(&mut h, 8, "Bin gleich da");
    assert!(h.query_all_by_label_contains("Bin gleich da").count() > 0);
    assert_eq!(h.state().ui.state.unread_total(), 0);
}

#[test]
fn in_the_modern_layout_escape_leaves_the_search_for_the_open_conversation() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    open_modern(&mut h, "Sarah Weber");
    let sarah = h.state().ui.selected_conversation().expect("selected");
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::K);
    h.run();
    h.run();
    assert!(h.get_by_label("Suchbegriff").is_focused());
    h.get_by_label("Suchbegriff").type_text("ti");
    h.run();
    // Enter in the search sends nothing.
    h.key_press(egui::Key::Enter);
    h.run();
    h.key_press(egui::Key::Escape);
    h.run();
    h.run();
    assert_eq!(
        field(&h, "Suchbegriff").accesskit_node().value(),
        Some(String::new())
    );
    assert_eq!(h.state().ui.selected_conversation(), Some(sarah));
    assert!(h.get_by_label("Nachricht verfassen").is_focused());
    assert!(!h
        .state()
        .intents
        .iter()
        .any(|i| matches!(i, UiIntent::SendMessage { .. })));
}

#[test]
fn fields_without_a_caption_have_names_in_the_interface_language() {
    // Screen readers announce these names; no internal words like "search" or "composer".
    for (lang, search, composer) in [
        (Lang::De, "Suchbegriff", "Nachricht verfassen"),
        (Lang::En, "Search term", "Compose message"),
    ] {
        let mut ui = demo_ui(lang);
        ui.state.calls.clear();
        ui.prefs.modern_layout = true;
        let mut h = harness(ui, (1440.0, 900.0));
        h.run();
        assert!(h.query_by_label(search).is_some(), "{search}");
        open_modern(&mut h, "Sarah Weber");
        assert!(h.query_by_label(composer).is_some(), "{composer}");
        for internal in ["search", "composer", "group name"] {
            assert!(h.query_by_label(internal).is_none(), "{internal}");
        }
    }
}

#[test]
fn the_keyboard_focus_is_visible_on_a_contact_row() {
    // Tab from the search field reaches the first contact list button and then the contact rows;
    // the focused row is outlined (a screen reader announces it, the eye needs the ring).
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    let f = field(&h, "Suchbegriff");
    f.focus();
    h.run();
    // A text field shows its cursor, not a ring.
    assert!(commscraft_ui::widgets::focus_ring_rect(&h.ctx).is_none());
    let row = "Anna Weber, Beschäftigt";
    tab_to(&mut h, "FAVORITEN");
    press(&mut h, egui::Key::ArrowDown);
    press(&mut h, egui::Key::ArrowDown);
    let node = h
        .query_all_by_label(row)
        .find(|n| n.is_focused())
        .expect("the arrows reach the contact row");
    let ring = commscraft_ui::widgets::focus_ring_rect(&h.ctx).expect("a focus ring");
    let bounds = node.rect();
    assert!(
        ring.contains(bounds.center()),
        "ring {ring:?} around {bounds:?}"
    );
}

/// Presses a key and lets the interface settle.
fn press(h: &mut Harness<'static, State>, key: egui::Key) {
    h.key_press(key);
    h.run();
}

/// The label of the focused element.
fn focused(h: &Harness<'static, State>) -> Option<String> {
    h.query_all_by_label_contains("")
        .find(|n| n.is_focused())
        .and_then(|n| n.accesskit_node().label())
}

/// Tabs from the search field until `label` has the focus (at most 10 Tabs).
fn tab_to(h: &mut Harness<'static, State>, label: &str) {
    field(h, "Suchbegriff").focus();
    h.run();
    for _ in 0..10 {
        press(h, egui::Key::Tab);
        if focused(h).as_deref() == Some(label) {
            return;
        }
    }
    assert_eq!(focused(h).as_deref(), Some(label), "Tab reaches it");
}

#[test]
fn a_list_is_one_tab_stop_and_the_arrow_keys_move_inside_it() {
    // As in the Windows client: Tab enters the contact list once, the arrows go along its rows
    // (group headers and contacts), Home and End to its ends, the next Tab leaves the list.
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    tab_to(&mut h, "FAVORITEN");
    press(&mut h, egui::Key::ArrowDown);
    assert_eq!(focused(&h).as_deref(), Some("PROJEKTTEAM NORD"));
    press(&mut h, egui::Key::ArrowDown);
    assert_eq!(focused(&h).as_deref(), Some("Anna Weber, Beschäftigt"));
    press(&mut h, egui::Key::ArrowUp);
    assert_eq!(focused(&h).as_deref(), Some("PROJEKTTEAM NORD"));
    // Tim Lange is the last contact of the last group.
    press(&mut h, egui::Key::End);
    assert_eq!(focused(&h).as_deref(), Some("Tim Lange, Im Gespräch"));
    press(&mut h, egui::Key::Home);
    assert_eq!(focused(&h).as_deref(), Some("FAVORITEN"));
    // One Tab leaves the whole list.
    press(&mut h, egui::Key::Tab);
    let after = focused(&h).unwrap_or_default();
    for inside in [
        "PROJEKTTEAM NORD",
        "SERVICE",
        "TEAMKONTAKTE",
        "Anna Weber, Beschäftigt",
    ] {
        assert_ne!(after, inside);
    }
    assert!(
        !after.is_empty(),
        "the focus left the list for the next element"
    );
}

#[test]
fn a_list_keeps_its_row_when_tab_leaves_and_comes_back() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    tab_to(&mut h, "FAVORITEN");
    press(&mut h, egui::Key::ArrowDown);
    press(&mut h, egui::Key::ArrowDown);
    assert_eq!(focused(&h).as_deref(), Some("Anna Weber, Beschäftigt"));
    press(&mut h, egui::Key::Tab);
    h.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::Tab);
    h.run();
    assert_eq!(focused(&h).as_deref(), Some("Anna Weber, Beschäftigt"));
}

#[test]
fn left_closes_and_right_opens_the_focused_group() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    let closed = |h: &Harness<'static, State>| h.state().ui.prefs.collapsed.contains("Favoriten");
    tab_to(&mut h, "FAVORITEN");
    assert!(!closed(&h));
    press(&mut h, egui::Key::ArrowLeft);
    assert!(closed(&h), "Left closes the favourites");
    assert_eq!(focused(&h).as_deref(), Some("FAVORITEN"));
    // Left again keeps them closed; Right opens them.
    press(&mut h, egui::Key::ArrowLeft);
    assert!(closed(&h));
    press(&mut h, egui::Key::ArrowRight);
    assert!(!closed(&h), "Right opens the favourites again");
}

#[test]
fn f6_moves_between_the_regions_of_the_main_window() {
    // F6: search → contact list → personal note → status → tabs → search; Shift+F6 back.
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    field(&h, "Suchbegriff").focus();
    h.run();
    press(&mut h, egui::Key::F6);
    assert_eq!(focused(&h).as_deref(), Some("FAVORITEN"));
    press(&mut h, egui::Key::F6);
    assert_eq!(focused(&h).as_deref(), Some("Was passiert heute?"));
    press(&mut h, egui::Key::F6);
    assert_eq!(focused(&h).as_deref(), Some("Verfügbar"));
    press(&mut h, egui::Key::F6);
    assert_eq!(focused(&h).as_deref(), Some("Kontakte"));
    press(&mut h, egui::Key::F6);
    assert_eq!(focused(&h).as_deref(), Some("Suchbegriff"));
    h.key_press_modifiers(egui::Modifiers::SHIFT, egui::Key::F6);
    h.run();
    assert_eq!(focused(&h).as_deref(), Some("Kontakte"));
}

#[test]
fn the_rail_keeps_its_names_for_the_screen_reader_in_every_mode() {
    for mode in [
        commscraft_ui::app::RailLabels::Icons,
        commscraft_ui::app::RailLabels::IconsText,
        commscraft_ui::app::RailLabels::Text,
    ] {
        let mut ui = modern_quiet();
        ui.prefs.rail_labels = mode;
        let mut h = harness(ui, (1440.0, 900.0));
        h.run();
        button(&h, "Chats").click();
        h.run();
        assert_eq!(h.state().ui.view(), commscraft_ui::model::View::Chats);
    }
}

#[test]
fn the_dark_theme_is_used_when_chosen_or_when_the_desktop_is_dark() {
    let mut ui = demo_quiet();
    ui.prefs.theme = commscraft_ui::theme::Choice::Dark;
    let mut h = harness(ui, BIG);
    h.run();
    assert!(commscraft_ui::theme::is_dark(&h.state().ui.palette()));
    assert!(h.ctx.global_style().visuals.dark_mode);
    h.state_mut().ui.prefs.theme = commscraft_ui::theme::Choice::Light;
    h.run();
    assert!(!commscraft_ui::theme::is_dark(&h.state().ui.palette()));
    // "As the system": the desktop's preference as the app read it from the portal.
    h.state_mut().ui.prefs.theme = commscraft_ui::theme::Choice::System;
    h.state_mut().ui.desktop_dark = Some(true);
    h.run();
    assert!(commscraft_ui::theme::is_dark(&h.state().ui.palette()));
    h.state_mut().ui.desktop_dark = Some(false);
    h.run();
    assert!(!commscraft_ui::theme::is_dark(&h.state().ui.palette()));
}

#[test]
fn ctrl_f_searches_the_open_conversation_and_escape_closes() {
    let mut h = harness(modern_quiet(), (1440.0, 900.0));
    h.run();
    open_modern(&mut h, "Sarah Weber");
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::F);
    h.run();
    h.run();
    assert_eq!(
        focused(&h).as_deref(),
        Some("In dieser Unterhaltung suchen")
    );
    let key = h.state().ui.selected_conversation().expect("selected");
    let word = h
        .state()
        .ui
        .state
        .conversation(key)
        .and_then(|c| c.messages.iter().find(|m| m.text.len() > 3))
        .map(|m| m.text.chars().take(4).collect::<String>())
        .expect("a demo message");
    field(&h, "In dieser Unterhaltung suchen").type_text(&word);
    h.run();
    h.run();
    assert!(h.query_by_label_contains(" von ").is_some(), "n of m shown");
    field(&h, "In dieser Unterhaltung suchen").type_text("§§kein Treffer§§");
    h.run();
    assert!(h.query_by_label("Keine Treffer").is_some());
    press(&mut h, egui::Key::Escape);
    h.run();
    assert!(h.query_by_label("In dieser Unterhaltung suchen").is_none());
}

#[test]
fn the_options_show_a_diagnostics_overview() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    // The last area may lie below the list's visible part: chosen by keyboard.
    h.get_by_label("Diagnose").focus();
    h.run();
    press(&mut h, egui::Key::Enter);
    h.run();
    assert!(h.query_by_label("Verbindung und Anmeldung").is_some());
    assert!(h.query_by_label("Kameras").is_some());
    assert!(h.query_all_by_label("Demo – kein Server").count() >= 1);
}

#[test]
fn compact_lists_make_the_rows_lower() {
    let height = |dense: bool| {
        let mut ui = modern_quiet();
        ui.prefs.dense_lists = dense;
        let mut h = harness(ui, (1440.0, 900.0));
        h.run();
        button(&h, "Chats").click();
        h.run();
        h.get_by_label_contains("Sarah Weber,").rect().height()
    };
    assert!(height(true) < height(false));
}

#[test]
fn switching_to_the_modern_layout_widens_a_small_window() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    h.state_mut().ui.prefs.modern_layout = true;
    h.step();
    let asked = h
        .output()
        .viewport_output
        .values()
        .flat_map(|v| v.commands.iter())
        .any(|c| matches!(c, egui::ViewportCommand::InnerSize(s) if s.x >= 1200.0));
    assert!(asked, "the window is asked to grow");
}

#[test]
fn the_options_switch_to_the_modern_layout_widens_the_window() {
    let mut h = harness(demo_quiet(), (420.0, 760.0));
    h.run();
    button(&h, "Optionen").click();
    h.run();
    h.run();
    h.get_by_label("Modernes Layout").click();
    h.run();
    button(&h, "OK").click();
    let mut asked = false;
    for _ in 0..4 {
        h.step();
        asked |= h
            .output()
            .viewport_output
            .values()
            .flat_map(|v| v.commands.iter())
            .any(|c| matches!(c, egui::ViewportCommand::InnerSize(s) if s.x >= 1200.0));
    }
    assert!(h.state().ui.prefs.modern_layout);
    assert!(asked, "the window is asked to grow");
}

#[test]
fn the_contact_menu_has_the_windows_order_and_schedules_a_meeting() {
    let mut h = harness(demo_quiet(), BIG);
    h.run();
    if let Some(row) = h.query_all_by_label_contains("Max Richter,").next() {
        row.click_secondary();
    }
    h.run();
    // Reaching the person first, the card last – as in the Windows client.
    let y = |h: &Harness<'static, State>, l: &str| {
        h.query_all_by_label(l)
            .find(|n| n.accesskit_node().role() == egui::accesskit::Role::Button)
            .map(|n| n.rect().top())
            .unwrap_or(f32::MAX)
    };
    let im = y(&h, "Chatnachricht senden");
    let email = y(&h, "E-Mail senden");
    let meeting = y(&h, "Besprechung planen");
    let copy = y(&h, "Kopieren");
    let card = y(&h, "Visitenkarte");
    assert!(im < email && email < meeting && meeting < copy && copy < card);
    button(&h, "Besprechung planen").click();
    h.run();
    h.run();
    assert_eq!(h.state().ui.view(), commscraft_ui::model::View::Meetings);
    assert_eq!(
        field(&h, "Betreff").accesskit_node().value(),
        Some("Besprechung mit Max Richter".into())
    );
}

#[test]
fn the_meeting_more_menu_has_the_windows_order() {
    use commscraft_ui::model::{ConvState, Participant};
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.session = Some(8);
    c.focus = Some("sip:mara.klein@beispiel.invalid;gruu;opaque=app:conf:focus:id:T".into());
    c.participants = vec![Participant {
        uri: me,
        name: String::new(),
        presenter: true,
        waiting: false,
        muted: None,
        in_chat: true,
        video: false,
        sharing: false,
        recording: false,
        volume: None,
    }];
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Weitere Optionen").click();
    h.run();
    // As the Windows client: recordings, text size, font, high priority; then the meeting's
    // entry info, options and ending; ours after them; help at the end.
    let y = |l: &str| {
        h.query_all_by_label_contains(l)
            .map(|n| n.rect().top())
            .next()
            .unwrap_or(f32::MAX)
    };
    let order = [
        y("Aufzeichnungen verwalten"),
        y("hoher Priorität"),
        y("Besprechungsinfos"),
        y("Besprechungsoptionen"),
        y("Besprechung beenden"),
        y("Als Favorit merken"),
        y("Hilfe"),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "order: {order:?}");
}

#[test]
fn an_attendee_has_the_participant_menu_too_and_pins_a_tile() {
    let mut ui = demo_quiet();
    let focus = ui.state.meetings[0].focus.clone();
    let join = UiIntent::JoinMeeting { focus };
    for e in demo::meeting_events(&ui.state, &join, 1_779_000_000, Lang::De) {
        ui.apply(e);
    }
    let key = ui
        .state
        .conversations
        .iter()
        .find(|c| c.title == "Wochenabstimmung Projekt Nord")
        .map(|c| c.key)
        .unwrap();
    let audio = UiIntent::JoinMeetingAudio { key };
    for e in demo::meeting_events(&ui.state, &audio, 1_779_000_000, Lang::De) {
        ui.apply(e);
    }
    // We take part as an attendee.
    let me = ui.state.me.uri.clone();
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.key == key)
        .unwrap();
    for p in c.participants.iter_mut().filter(|p| p.uri == me) {
        p.presenter = false;
    }
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Wochenabstimmung Projekt Nord");
    h.get_by_label("Teilnehmer").click();
    h.run();
    h.get_by_label("Tim Lange").click_secondary();
    h.run();
    // As the Windows client: an attendee gets the menu without the presenter's commands.
    assert!(h.query_by_label("Aus der Besprechung entfernen").is_none());
    assert!(h.query_by_label("Chatnachricht senden").is_some());
    assert!(h.query_by_label("Visitenkarte").is_some());
    h.get_by_label("In der Galerie anheften").click();
    h.run();
    h.get_by_label("Tim Lange").click_secondary();
    h.run();
    assert!(h.query_by_label("Aus der Galerie lösen").is_some());
}

/// A participant forwarded by a CommSCraft Core's forwarding unit has a volume of its own in
/// the participant menu (for the listener only); one mixed by the MCU, and we ourselves, not.
#[test]
fn a_forwarded_participant_has_a_volume_for_me() {
    use commscraft_ui::model::{ConvState, Participant};
    let mut ui = demo_quiet();
    let me = ui.state.me.uri.clone();
    let p = |uri: &str, volume| Participant {
        uri: uri.into(),
        name: String::new(),
        presenter: false,
        waiting: false,
        muted: Some(false),
        in_chat: true,
        video: false,
        sharing: false,
        recording: false,
        volume,
    };
    let c = ui
        .state
        .conversations
        .iter_mut()
        .find(|c| c.title == "Projekt Nord")
        .unwrap();
    c.state = ConvState::Open;
    c.participants = vec![
        p(&me, Some(100)),
        p("sip:tim@b.de", Some(100)),
        p("sip:jana@b.de", None),
    ];
    let mut h = harness(ui, BIG);
    h.run();
    open_conversation(&mut h, "Projekt Nord");
    h.get_by_label("Teilnehmer").click();
    h.run();
    h.get_by_label_contains("jana@b.de").click_secondary();
    h.run();
    assert!(
        h.query_by_label_contains("Lautstärke für mich").is_none(),
        "mixed"
    );
    h.key_press(egui::Key::Escape);
    h.run();
    h.get_by_label_contains("tim@b.de").click_secondary();
    h.run();
    let slider = h.get_by_role(egui::accesskit::Role::Slider);
    slider.focus();
    h.run();
    h.key_press(egui::Key::ArrowRight);
    h.run();
    assert!(h.state().intents.iter().any(|i| matches!(i,
        UiIntent::ParticipantVolume { user, percent, .. } if user == "sip:tim@b.de" && *percent > 100)));
}

/// SR-95: a meeting call at a forwarding unit names whose video each further slot shows; slot
/// pictures are kept under the call's slot view, a slot that shows someone else drops its old
/// picture, slots outside 1–3 and unknown calls are ignored, the call's end clears them all.
#[test]
fn video_slots_follow_their_participants() {
    use commscraft_ui::model::slot_view;
    let mut ui = online();
    ui.state.apply(AppEvent::CallStarted {
        id: 4,
        peer: String::new(),
        incoming: false,
        at: NOW - 60,
    });
    ui.state.apply(AppEvent::VideoSlots {
        call: 4,
        slots: vec![(1, "sip:tim@b.de".into()), (9, "sip:x@b.de".into())],
    });
    ui.state.apply(AppEvent::VideoSlots {
        call: 77,
        slots: vec![(1, "sip:tim@b.de".into())],
    });
    assert_eq!(
        ui.state.video_slots.get(&4),
        Some(&vec![(1, "sip:tim@b.de".to_string())])
    );
    assert!(!ui.state.video_slots.contains_key(&77));
    let frame = |call| AppEvent::VideoFrame {
        call,
        width: 16,
        height: 9,
        rgba: vec![80; 16 * 9 * 4],
    };
    ui.state.apply(frame(4 | slot_view(1)));
    ui.state.apply(frame(77 | slot_view(1)));
    assert!(ui.state.video.contains_key(&(4 | slot_view(1))));
    assert!(!ui.state.video.contains_key(&(77 | slot_view(1))));
    let mut h = harness(ui, BIG);
    h.run();
    let ui = &mut h.state_mut().ui;
    ui.state.apply(AppEvent::VideoSlots {
        call: 4,
        slots: vec![(1, "sip:jana@b.de".into())],
    });
    assert!(
        !ui.state.video.contains_key(&(4 | slot_view(1))),
        "old picture dropped"
    );
    ui.state.apply(frame(4 | slot_view(1)));
    ui.state.apply(AppEvent::CallEnded {
        id: 4,
        status: 200,
        at: NOW,
    });
    assert!(ui.state.video.is_empty() && ui.state.video_slots.is_empty());
}
