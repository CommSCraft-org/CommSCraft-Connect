//! The interface texts in German and English (chosen from the system language at start).

use crate::model::{Connection, Presence, Reason};

/// The interface language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    /// German.
    De,
    /// English.
    En,
}

impl Lang {
    /// From a POSIX locale value (`de_DE.UTF-8` → German); English otherwise.
    pub fn from_locale(v: &str) -> Self {
        if v.to_ascii_lowercase().starts_with("de") {
            Lang::De
        } else {
            Lang::En
        }
    }

    /// The texts in this language.
    pub fn texts(self) -> &'static Texts {
        match self {
            Lang::De => &DE,
            Lang::En => &EN,
        }
    }
}

macro_rules! texts {
    ($($name:ident: $de:expr, $en:expr;)*) => {
        /// All fixed texts of the interface; each field's doc is its English text.
        // The docs are the interface texts verbatim, so a web address in one stays as it is shown.
        #[allow(rustdoc::bare_urls)]
        pub struct Texts {
            $(#[doc = $en] pub $name: &'static str,)*
            /// The keyboard shortcuts, one per line.
            pub shortcut_lines: &'static [&'static str],
            lang: Lang,
        }
        /// The German texts.
        pub static DE: Texts = Texts { $($name: $de,)* shortcut_lines: SHORTCUTS_DE, lang: Lang::De };
        /// The English texts.
        pub static EN: Texts = Texts { $($name: $en,)* shortcut_lines: SHORTCUTS_EN, lang: Lang::En };
    };
}

const SHORTCUTS_DE: &[&str] = &[
    "Strg+K  Suche",
    "Strg+N  Neue Unterhaltung",
    "Strg+1 … 4  Chats, Kontakte, Anrufe, Meetings",
    "Enter  Senden · Umschalt+Enter  Zeilenumbruch",
    "Strg+Umschalt+P  Befehlspalette",
    "Strg+M  Anruf stumm/laut · Leertaste halten  Push-to-Talk (wenn eingeschaltet)",
    "Esc  Dialog oder Suche schließen",
    "Tab / Pfeiltasten  Fokus bewegen",
];
const SHORTCUTS_EN: &[&str] = &[
    "Ctrl+K  Search",
    "Ctrl+N  New conversation",
    "Ctrl+1 … 4  Chats, contacts, calls, meetings",
    "Enter  Send · Shift+Enter  New line",
    "Ctrl+Shift+P  Command palette",
    "Ctrl+M  Mute or unmute the call · Hold space  Push-to-talk (when on)",
    "Esc  Close dialog or search",
    "Tab / arrow keys  Move focus",
];

texts! {
    tagline: "PROFESSIONELLE KOMMUNIKATION", "PROFESSIONAL COMMUNICATION";
    search_hint: "Personen, Chats und Kontakte suchen", "Search people, chats and contacts";
    search_shortcut: "Strg K", "Ctrl K";
    // Names screen readers announce for fields without a visible caption.
    field_search: "Suchbegriff", "Search term";
    field_composer: "Nachricht verfassen", "Compose message";
    field_group_name: "Gruppenname", "Group name";
    profile_menu: "Status und Abmelden", "Status and sign-out";
    my_status: "Mein Status", "My status";
    calls_view: "Anrufe", "Calls";
    rail_chats: "Chats", "Chats";
    modern_empty: "Wählen Sie links eine Unterhaltung oder einen Kontakt.", "Choose a conversation or a contact on the left.";
    new_conversation: "Neue Unterhaltung", "New conversation";
    opt_layout: "Oberfläche", "Interface";
    opt_layout_windows: "Fensterstruktur (Standard)", "Window structure (default)";
    opt_layout_modern: "Modernes Layout", "Modern layout";
    opt_layout_body: "Das Moderne Layout zeigt alles in einem Fenster: links die Bereiche, daneben die Liste, in der Mitte die Unterhaltung, rechts die Visitenkarte. Alle Funktionen sind in beiden Oberflächen erreichbar.", "The modern layout shows everything in one window: the views on the left, the list next to them, the conversation in the middle, the contact card on the right. Every function is reachable in both interfaces.";
    sign_out: "Abmelden", "Sign out";
    chats: "Chats", "Chats";
    contacts: "Kontakte", "Contacts";
    calls: "Anrufe", "Calls";
    meetings: "Meetings", "Meetings";
    settings: "Einstellungen", "Settings";
    mono_chats: "CH", "CH";
    mono_contacts: "KO", "CO";
    mono_calls: "AN", "CA";
    mono_meetings: "ME", "ME";
    mono_settings: "EI", "SE";
    hide_context: "Seitenleiste ausblenden", "Hide side panel";
    show_context: "Seitenleiste einblenden", "Show side panel";
    show_context_setting: "Rechte Seitenleiste anzeigen", "Show the right side panel";
    status_demo: "DEMO · Keine Verbindung zu einem echten Server", "DEMO · Not connected to a real server";
    status_connected: "Verbunden (TLS, angemeldet)", "Connected (TLS, signed in)";
    status_degraded: "Eingeschränkt", "Degraded";
    status_connecting: "Verbindung wird aufgebaut …", "Connecting …";
    status_disconnected: "Verbindung getrennt", "Disconnected";
    status_reconnecting: "Verbindung wird wiederhergestellt …", "Reconnecting …";
    status_failed: "Anmeldung fehlgeschlagen", "Sign-in failed";
    status_signed_out: "Nicht angemeldet", "Not signed in";
    messages_title: "Nachrichten", "Messages";
    new_chat_tip: "Neue Unterhaltung (Strg+N)", "New conversation (Ctrl+N)";
    filter_all: "Alle", "All";
    filter_unread: "Ungelesen", "Unread";
    filter_groups: "Gruppen", "Groups";
    filter_rooms: "Räume", "Rooms";
    add: "Hinzufügen", "Add";
    appear_away: "Als abwesend anzeigen", "Appear away";
    appear_offline: "Als offline anzeigen", "Appear offline";
    meeting_link_hint: "Besprechungslink (https://…)", "Meeting link (https://…)";
    new_meeting_dots: "Neue Besprechung …", "New meeting …";
    new_meeting: "Neue Besprechung", "New meeting";
    schedule_meeting_with: "Besprechung planen", "Schedule a meeting";
    select_primary_device: "Primäres Gerät auswählen", "Select your primary device";
    change_meeting: "Besprechung ändern", "Change meeting";
    change_dots: "Ändern …", "Change …";
    cancel_meeting: "Absagen", "Cancel meeting";
    copy_link: "Link kopieren", "Copy link";
    meeting_subject: "Betreff", "Subject";
    meeting_lifetime: "Nutzbar für", "Usable for";
    meeting_access: "Wer muss nicht im Wartebereich warten?", "Who doesn't have to wait in the lobby?";
    access_invited: "Nur eingeladene Personen", "Only people I invite";
    access_organisation: "Personen aus meiner Organisation", "People from my organisation";
    access_anyone: "Jeder, auch anonyme Personen mit dem Link", "Anyone, also anonymous people with the link";
    lobby: "Im Wartebereich", "In the lobby";
    lobby_wait_title: "Sie warten im Wartebereich", "You are waiting in the lobby";
    lobby_wait_text: "Ein Teilnehmer der Besprechung lässt Sie gleich ein.", "Someone in the meeting will let you in shortly.";
    lobby_leave: "Wartebereich verlassen", "Leave the lobby";
    admit: "Zulassen", "Admit";
    deny: "Ablehnen", "Deny";
    admit_all: "Alle zulassen", "Admit all";
    muted_mark: "stumm", "muted";
    make_presenter: "Zum Referenten machen", "Make a presenter";
    make_attendee: "Zum Teilnehmer machen", "Make an attendee";
    mute_user: "Stummschalten", "Mute";
    unmute_user: "Stummschaltung aufheben", "Unmute";
    participant_volume: "Lautstärke für mich", "Volume for me";
    remove_from_meeting: "Aus der Besprechung entfernen", "Remove from the meeting";
    mute_audience: "Publikum stummschalten", "Mute the audience";
    unmute_audience: "Stummschaltung des Publikums aufheben", "Unmute the audience";
    lock_meeting: "Besprechung sperren", "Lock the meeting";
    unlock_meeting: "Besprechung entsperren", "Unlock the meeting";
    add_contact_dots: "Kontakt hinzufügen …", "Add a contact …";
    new_group_dots: "Neue Gruppe …", "New group …";
    new_group: "Neue Gruppe", "New group";
    rename_group: "Gruppe umbenennen", "Rename group";
    delete_group: "Gruppe löschen", "Delete group";
    delete_group_not_empty: "Nur eine leere Gruppe kann gelöscht werden.", "Only an empty group can be deleted.";
    move_to_group: "In Gruppe verschieben", "Move to group";
    remove_contact: "Aus Kontaktliste entfernen", "Remove from contacts";
    add_to_contacts: "Zu Kontakten hinzufügen", "Add to contacts";
    relationship: "Beziehung", "Relationship";
    rel_family: "Freunde und Familie", "Friends and family";
    rel_workgroup: "Arbeitsgruppe", "Workgroup";
    rel_colleagues: "Kollegen", "Colleagues";
    rel_external: "Externe Kontakte", "External contacts";
    rel_blocked: "Blockiert", "Blocked";
    rel_auto: "Automatisch (Vorgabe des Servers)", "Automatic (server's default)";
    rel_family_about: "Sieht alle Kontaktdaten außer Besprechungsdetails", "Sees all contact information except meeting details";
    rel_workgroup_about: "Sieht alle Kontaktdaten außer privaten Rufnummern, auch Besprechungsdetails; erreicht mich auch bei „Nicht stören“", "Sees all contact information except private numbers, including meeting details; reaches me even when Do Not Disturb";
    rel_colleagues_about: "Sieht Status, Notiz, Titel und geschäftliche Rufnummern", "Sees status, note, title and work numbers";
    rel_external_about: "Sieht Namen, Titel, Firma, E-Mail und Status", "Sees name, title, company, e-mail and status";
    rel_blocked_about: "Sieht nur Namen und E-Mail-Adresse und erreicht mich nicht", "Sees only name and e-mail address and can't reach me";
    rel_auto_about: "Die Beziehung ergibt sich aus Kontaktliste und Organisation", "The relationship follows from the contact list and the organisation";
    send_email: "E-Mail senden", "Send an e-mail message";
    copy: "Kopieren", "Copy";
    find_previous: "Frühere Unterhaltungen suchen", "Find previous conversations";
    status_alert: "Für Statusänderungsbenachrichtigungen markieren", "Tag for status change alerts";
    rel_none: "Niemand hat diese Beziehung.", "No one is in this access level.";
    status_group_online: "Online", "Online";
    status_group_away: "Abwesend", "Away";
    status_group_unknown: "Unbekannt", "Unknown";
    status_group_unavailable: "Nicht verfügbar", "Unavailable";
    status_none_online: "Niemand ist online.", "No one is online.";
    status_none_away: "Niemand ist abwesend.", "No one is away.";
    status_none_unknown: "Bei niemandem ist der Status unbekannt.", "No one's status is unknown.";
    status_none_unavailable: "Niemand ist nicht verfügbar.", "No one is unavailable.";
    no_new_subscribers: "Niemand Neues hat Sie hinzugefügt.", "Nobody new has added you.";
    new_about: "Hier stehen Personen, die Sie als Kontakt hinzugefügt haben. Fügen Sie sie Ihrer Kontaktliste hinzu, damit sie Sie erreichen und sehen, wann Sie da sind.", "People who added you as a contact are listed here. Add them to your contacts so they can reach you and see when you are around.";
    clear_request: "Anfrage löschen", "Clear request";
    block_contact: "Kontakt blockieren", "Block contact";
    distribution_group: "Verteilerliste", "Distribution list";
    dg_im_too_many: "Nur für Verteilerlisten bis 32 Mitglieder", "Only for distribution lists of up to 32 members";
    dg_im_not_loaded: "Die Mitgliederliste ist noch nicht vollständig geladen.", "The member list is not fully loaded yet.";
    dg_remove: "Gruppe löschen", "Delete group";
    dg_loading: "Mitglieder werden aus dem Adressbuch geholt …", "Getting the members from the address book …";
    dg_failed: "Mitglieder nicht verfügbar", "Members not available";
    dg_empty: "Keine Mitglieder.", "No members.";
    dg_partial: "Der Server zeigt nur einen Teil der Mitglieder.", "The server shows only part of the members.";
    calendar_title: "Kalender", "Calendar";
    quality_title: "Verbindungsqualität", "Connection quality";
    quality_good: "Gut", "Good";
    quality_fair: "Mittel", "Fair";
    quality_poor: "Schlecht", "Poor";
    quality_loss: "Paketverlust (empfangen / gesendet)", "Packet loss (received / sent)";
    quality_jitter: "Laufzeitschwankung (empfangen / gesendet)", "Jitter (received / sent)";
    quality_rtt: "Umlaufzeit", "Round trip";
    quality_codec: "Codec", "Codec";
    quality_path: "Weg", "Path";
    quality_direct: "direkt", "direct";
    quality_relay: "über das Relay (Edge)", "through the relay (Edge)";
    quality_encrypted: "verschlüsselt", "encrypted";
    quality_unencrypted: "unverschlüsselt", "not encrypted";
    quality_protection: "Schutz", "Protection";
    keying_server: "abschnittsweise – der Konferenzserver entschlüsselt die Medien", "hop by hop – the conference server decrypts the media";
    keying_signalled: "Schlüssel über die Signalisierung der Server (TLS)", "key carried by the servers' signalling (TLS)";
    keying_devices: "Schlüssel zwischen den Geräten vereinbart (DTLS)", "key agreed between the devices (DTLS)";
    quality_packets: "Pakete empfangen / überbrückt / wiederhergestellt", "Packets received / concealed / recovered";
    quality_local: "Nur auf diesem Gerät gemessen, nichts wird übertragen.", "Measured on this device only; nothing is sent anywhere.";
    hint_loss: "Es gehen Pakete verloren – die Sprache kann abgehackt klingen.", "Packets are being lost – speech may sound choppy.";
    hint_jitter: "Pakete kommen ungleichmäßig an – die Sprache kann stocken.", "Packets arrive unevenly – speech may stutter.";
    hint_delay: "Lange Verzögerung – man redet leicht durcheinander.", "Long delay – you may talk over each other.";
    hint_no_audio: "Von der Gegenseite kommt gerade nichts an.", "Nothing is arriving from the other side right now.";
    hint_tcp_relay: "Die Medien laufen über TCP zum Relay (UDP gesperrt) – mehr Verzögerung möglich.", "Media goes over TCP to the relay (UDP blocked) – more delay possible.";
    hint_unencrypted: "Die Medien sind nicht verschlüsselt.", "The media is not encrypted.";
    calendar_empty: "Keine weiteren Termine in den nächsten Tagen.", "No further appointments in the next days.";
    calendar_unavailable: "Exchange-Kalender nicht erreichbar – ein neuer Versuch folgt.", "Exchange calendar not reachable – trying again.";
    tomorrow: "Morgen", "Tomorrow";
    private_appointment: "Privater Termin", "Private appointment";
    busy_free: "Frei", "Free";
    busy_tentative: "Mit Vorbehalt", "Tentative";
    busy_busy: "Gebucht", "Busy";
    busy_oof: "Abwesend", "Out of office";
    now_running: "Läuft gerade", "In progress";
    oof_on: "Automatische Antworten sind an", "Automatic replies are on";
    oof_no_text: "Ohne Antworttext.", "Without a reply text.";
    about: "Über CommSCraft Connect", "About CommSCraft Connect";
    about_body: "Freier Linux-Client für Skype for Business Server, aus offenen Spezifikationen gebaut. Lizenz und Quellen: siehe Projektseite.", "Free Linux client for Skype for Business Server, built from open specifications. Licence and sources: see the project page.";
    add_contact: "Kontakt hinzufügen", "Add contact";
    add_contact_unavailable: "Kontakt hinzufügen – in dieser Oberfläche noch nicht", "Add contact – not in this interface yet";
    always_on_top: "Immer im Vordergrund", "Always on top";
    audio_device_settings: "Audiogerät einstellen", "Audio device settings";
    audio_device_short: "Audio", "Audio";
    change_status: "Status ändern", "Change status";
    close_alert: "Hinweis schließen", "Close notice";
    close_window: "Fenster schließen", "Close window";
    company: "Firma", "Company";
    contact_card: "Visitenkarte", "Contact card";
    contacts_groups: "Gruppen", "Groups";
    contacts_new: "Neu", "New";
    contacts_relationships: "Beziehungen", "Relationships";
    contacts_status: "Status", "Status";
    contacts_view_unavailable: "Diese Ansicht gibt es in dieser Oberfläche noch nicht.", "This view is not in this interface yet.";
    department: "Abteilung", "Department";
    dial_pad: "Tastenfeld", "Keypad";
    filter_calls: "Anrufe", "Calls";
    find_someone: "Jemanden suchen", "Find someone";
    ignore: "Ignorieren", "Ignore";
    incoming_call: "ruft an", "is calling";
    incoming_video_call: "ruft mit Video an", "is calling with video";
    invites_to_meeting: "lädt Sie zu einer Besprechung ein", "invites you to a meeting";
    main_menu: "Menü", "Menu";
    menu_file: "Datei", "File";
    menu_help: "Hilfe", "Help";
    menu_tools: "Extras", "Tools";
    more_options: "Weitere Optionen", "More options";
    no_conversations_yet: "Hier erscheinen Ihre letzten Unterhaltungen.", "Your recent conversations appear here.";
    note_hint: "Was passiert heute?", "What's happening today?";
    note_label: "Persönliche Notiz", "Personal note";
    notifications: "Benachrichtigungen", "Notifications";
    opt_im_font: "Schrift meiner Nachrichten", "Font of my messages";
    opt_im_bold: "Fett", "Bold";
    opt_im_italic: "Kursiv", "Italic";
    opt_im_underline: "Unterstrichen", "Underlined";
    opt_im_color: "Farbe", "Colour";
    opt_im_color_default: "Standardfarbe", "Default colour";
    opt_im_font_tip: "Gesprächspartner, deren Programm formatierte Nachrichten annimmt, sehen Ihre Nachrichten so; die anderen bekommen reinen Text.", "People whose program takes formatted messages see your messages like this; the others get plain text.";
    ok: "OK", "OK";
    open: "Öffnen", "Open";
    options: "Optionen", "Options";
    options_title: "Optionen", "Options";
    opt_account: "Konto", "Account";
    opt_alerts: "Benachrichtigungen", "Alerts";
    opt_alerts_dnd: "Bei „Nicht stören“", "When Do Not Disturb";
    opt_alerts_general: "Allgemein", "General";
    opt_alerts_strangers: "Personen außerhalb der Kontaktliste", "People outside the contact list";
    opt_app_window: "Anwendungsfenster", "Application window";
    opt_audio: "Audiogerät", "Audio device";
    opt_audio_device: "Gerät für Anrufe", "Device for calls";
    opt_speaker: "Lautsprecher", "Speaker";
    opt_microphone: "Mikrofon", "Microphone";
    opt_ringer: "Klingeln", "Ringer";
    audio_next_call: "Die Auswahl gilt nur für CommSCraft Connect, auch sofort im laufenden Anruf (Lautsprecher und Mikrofon); die Standardgeräte des Systems bleiben unverändert.", "The choice applies to CommSCraft Connect only, at once also in a running call (speaker and microphone); the system's default devices stay as they are.";
    audio_default: "Standardgerät des Systems", "The system's default device";
    opt_audio_levels: "Geräte testen", "Test the devices";
    opt_voice: "Sprachverbesserung", "Voice enhancement";
    setup_title: "CommSCraft Connect einrichten", "Set up CommSCraft Connect";
    setup_intro: "Anmelden und Zusatzfunktionen wählen.", "Sign in and choose extra features.";
    setup_sign_in: "Anmeldung", "Sign-in";
    setup_signed_in: "Angemeldet als", "Signed in as";
    setup_features: "Funktionen auf diesem Gerät", "Features on this device";
    setup_local: "Läuft nur auf diesem Gerät – nichts geht an einen Dienst. Der Download wird geprüft.", "Runs on this device only – nothing goes to a service. The download is checked.";
    setup_captions_desc: "Schreibt mit, was im Anruf gesprochen wird – in vielen Sprachen. Grundlage für die Mitschrift.", "Writes out what is said in a call – in many languages. The basis of the transcript.";
    setup_translation_de_en_desc: "Zeigt deutsche Untertitel zusätzlich auf Englisch.", "Shows German captions in English as well.";
    setup_translation_en_de_desc: "Zeigt englische Untertitel zusätzlich auf Deutsch.", "Shows English captions in German as well.";
    setup_details: "Details", "Details";
    setup_captions: "Live-Untertitel", "Live captions";
    setup_translation_de_en: "Untertitel übersetzen: Deutsch nach Englisch", "Translate captions: German to English";
    setup_translation_en_de: "Untertitel übersetzen: Englisch nach Deutsch", "Translate captions: English to German";
    captions_translate_off: "Untertitel nicht übersetzen", "Do not translate captions";
    captions_translate_en: "Untertitel ins Englische übersetzen", "Translate captions into English";
    captions_translate_de: "Untertitel ins Deutsche übersetzen", "Translate captions into German";
    setup_install: "Herunterladen und einrichten", "Download and set up";
    setup_later: "Später", "Later";
    setup_close: "Schließen", "Close";
    setup_cancel: "Abbrechen", "Cancel";
    setup_remove: "Entfernen", "Remove";
    setup_missing: "nicht eingerichtet", "not set up";
    setup_outdated: "Update verfügbar", "update available";
    setup_current: "eingerichtet", "set up";
    setup_failed: "fehlgeschlagen", "failed";
    setup_source: "Quelle", "Source";
    setup_licence: "Lizenz", "Licence";
    setup_later_hint: "Später jederzeit in den Optionen, Seite Audiogerät, unter „Lokale Modelle“.", "Later at any time in the options, page Audio device, under \"Local models\".";
    opt_models: "Lokale Modelle", "Local models";
    opt_models_manage: "Einrichtungsassistent öffnen …", "Open the setup assistant …";
    captions_toggle: "Live-Untertitel (auf diesem Gerät)", "Live captions (on this device)";
    transcript_toggle: "Mitschrift speichern (mit Zustimmung aller)", "Save a transcript (with everyone's consent)";
    transcript_asking: "Mitschrift: warte auf Zustimmung von", "Transcript: waiting for the consent of";
    transcript_recording: "Mitschrift läuft (alle haben zugestimmt)", "Transcript running (everyone agreed)";
    transcript_paused: "Mitschrift pausiert – Zustimmung fehlt von", "Transcript paused – consent missing from";
    transcript_declined: "Mitschrift abgelehnt von", "Transcript declined by";
    transcript_stopped: "Mitschrift beendet und verworfen von", "Transcript ended and discarded by";
    transcript_saved: "Mitschrift gespeichert:", "Transcript saved:";
    transcript_failed: "Mitschrift fehlgeschlagen:", "Transcript failed:";
    captions_on: "Untertitel an", "Captions on";
    captions_waiting: "Untertitel an – warte auf Sprache …", "Captions on – waiting for speech …";
    captions_unavailable: "Untertitel nicht verfügbar", "Captions not available";
    opt_background: "Hintergrund", "Background";
    opt_background_off: "Wie er ist", "As it is";
    opt_background_blur: "Weichzeichnen", "Blur";
    opt_background_replace: "Durch ein Bild ersetzen", "Replace with a picture";
    opt_avatar: "Avatar statt Kamera (die Kamera bleibt aus)", "Avatar instead of the camera (the camera stays off)";
    opt_avatar_skin: "Hautton", "Skin";
    opt_avatar_hair: "Haarfarbe", "Hair colour";
    opt_avatar_style: "Frisur", "Hair style";
    opt_avatar_shirt: "Oberteil", "Top";
    opt_avatar_backdrop: "Hintergrund", "Background";
    opt_avatar_short: "Kurz", "Short";
    opt_avatar_long: "Lang", "Long";
    opt_avatar_bun: "Dutt", "Bun";
    opt_avatar_bald: "Ohne", "None";
    opt_avatar_body: "Gezeichnet auf diesem Gerät und als normales Video gesendet; der Mund bewegt sich mit Ihrer Stimme (nie, wenn stummgeschaltet). Im Anruf steht „Avatar“ an Ihrem eigenen Bild.", "Drawn on this device and sent as ordinary video; the mouth moves with your voice (never while muted). In a call, \"Avatar\" is shown at your own picture.";
    avatar_sent: "Avatar", "Avatar";
    opt_background_choose: "Bild wählen …", "Choose a picture …";
    opt_background_none: "Noch kein Bild gewählt", "No picture chosen yet";
    opt_background_body: "Wird nur auf diesem Gerät berechnet; die Vorschau zeigt, was gesendet wird. Schlägt der Effekt fehl, wird kein Kamerabild gesendet.", "Computed on this device only; the preview shows what is sent. If the effect fails, no camera picture is sent.";
    opt_echo: "Echo unterdrücken (wenn ohne Headset gesprochen wird)", "Cancel the echo (when talking without a headset)";
    opt_noise: "Hintergrundgeräusche unterdrücken", "Suppress background noise";
    opt_noise_off: "Aus", "Off";
    opt_noise_low: "Leicht", "Low";
    opt_noise_moderate: "Mittel", "Moderate";
    opt_noise_high: "Stark", "High";
    opt_gain: "Lautstärke des Mikrofons automatisch angleichen", "Adjust the microphone level automatically";
    opt_keys: "Tastenkürzel", "Shortcuts";
    opt_push_to_talk: "Push-to-Talk: im Anruf stumm, sprechen nur bei gedrückter Leertaste", "Push-to-talk: muted in a call, speak only while the space bar is held";
    opt_global_shortcuts: "Auch außerhalb des Fensters (Tastenkürzel des Desktops)", "Also outside the window (the desktop's shortcuts)";
    opt_global_shortcuts_win: "Auch außerhalb des Fensters (Strg+Umschalt+M, Strg+Umschalt+Leertaste)", "Also outside the window (Ctrl+Shift+M, Ctrl+Shift+Space)";
    opt_keys_body: "Strg+M schaltet den Anruf stumm oder wieder laut. Die Tastenkürzel des Desktops (vorgeschlagen Strg+Umschalt+M und Strg+Umschalt+Leertaste) bestätigt und ändert man im Dialog des Desktops; nicht jeder Desktop bietet sie an.", "Ctrl+M mutes or unmutes the call. The desktop's shortcuts (proposed Ctrl+Shift+M and Ctrl+Shift+Space) are confirmed and changed in the desktop's own dialog; not every desktop offers them.";
    opt_keys_body_win: "Strg+M schaltet den Anruf stumm oder wieder laut. Außerhalb des Fensters gelten Strg+Umschalt+M (stumm/laut) und Strg+Umschalt+Leertaste (Push-to-Talk, halten); hält ein anderes Programm eines davon schon, bleibt es bei diesem.", "Ctrl+M mutes or unmutes the call. Outside the window, Ctrl+Shift+M (mute or unmute) and Ctrl+Shift+Space (push-to-talk, hold) count; one that another program holds already stays with it.";
    key_mute: "CommSCraft Connect: Anruf stumm/laut", "CommSCraft Connect: mute or unmute the call";
    cmd_hint: "Befehl oder Person suchen …", "Find a command or a person …";
    cmd_none: "Nichts gefunden", "Nothing found";
    cmd_keys: "Enter ausführen · Pfeiltasten wählen · Esc schließen", "Enter runs · arrow keys choose · Esc closes";
    cmd_chat: "Chat mit", "Chat with";
    cmd_push_to_talk: "Push-to-Talk", "Push-to-talk";
    cmd_on: "einschalten", "on";
    cmd_off: "ausschalten", "off";
    pin_chat: "Oben anheften", "Pin to the top";
    opt_data_saver: "Sparmodus für schwache Verbindungen: kleineres Video mit 15 Bildern/s in beide Richtungen", "Data saver for weak connections: smaller video at 15 frames/s both ways";
    opt_data_saver_body: "Ändert nur, was CommSCraft Connect selbst sendet und erbittet; das eigene Video folgt sofort, das empfangene ab dem nächsten Video.", "Changes only what CommSCraft Connect itself sends and asks for; the own video follows at once, the received one from the next video on.";
    cmd_data_saver: "Sparmodus", "Data saver";
    opt_improve: "Bild verbessern", "Improve the picture";
    opt_framing: "Automatischer Bildausschnitt (Sie bleiben in der Bildmitte)", "Automatic framing (you stay in the middle of the picture)";
    opt_light: "Lichtkorrektur (ein dunkles Bild wird aufgehellt)", "Light correction (a dark picture is brightened)";
    opt_improve_body: "Wird nur auf diesem Gerät berechnet; die Vorschau zeigt das Ergebnis.", "Computed on this device only; the preview shows the result.";
    unpin_chat: "Nicht mehr anheften", "Unpin";
    pinned: "Angeheftet", "Pinned";
    key_talk: "CommSCraft Connect: Push-to-Talk (halten)", "CommSCraft Connect: push-to-talk (hold)";
    opt_voice_body: "Wird nur auf diesem Gerät berechnet und gilt sofort, auch im laufenden Anruf.", "Computed on this device only; applies at once, also in a running call.";
    opt_autostart: "Beim Anmelden am Computer starten", "Start when I log on to the computer";
    opt_away_group: "Abwesende, Offline- und unbekannte Kontakte gesondert gruppieren", "Group away, offline and unknown contacts separately";
    opt_block_strangers: "Einladungen von Unbekannten blockieren", "Block invitations from unknown people";
    opt_by_availability: "Nach Verfügbarkeit", "By availability";
    opt_by_name: "Nach Name", "By name";
    opt_camera: "Kamera für Videoanrufe", "Camera for video calls";
    camera_none: "Es wurde keine Kamera gefunden.", "No camera was found.";
    camera_preview: "Vorschau der Kamera", "Camera preview";
    opt_camera_body: "Die Vorschau läuft nur, solange diese Seite offen ist. Im Anruf wird die Kamera erst geöffnet, wenn ein Videostrom ausgehandelt ist; die Auswahl gilt ab dem nächsten Videoanruf.", "The preview runs only while this page is open. In a call the camera is opened only once a video stream is negotiated; the choice applies from the next video call.";
    opt_contacts: "Kontaktliste", "Contact list";
    opt_contacts_display: "Kontakte anzeigen mit", "Show contacts with";
    opt_contacts_order: "Reihenfolge", "Order";
    opt_contacts_show: "Gruppen", "Groups";
    opt_conversation_window: "Gesprächsfenster", "Conversation windows";
    opt_dnd_sharing: "„Nicht stören“ während einer Freigabe", "Do Not Disturb while sharing";
    opt_emoticons: "Emoticons anzeigen", "Show emoticons";
    opt_exchange: "Exchange", "Exchange";
    opt_exchange_body: "Termine, Abwesenheitsnotiz und das Speichern von Unterhaltungen nutzen Exchange.", "Appointments, the out-of-office note and saving conversations use Exchange.";
    opt_favorites_group: "Gruppe „Favoriten“ zeigen", "Show the Favourites group";
    opt_files: "Dateispeicherung", "File saving";
    opt_general: "Allgemein", "General";
    opt_im: "Chat", "IM";
    opt_language: "Sprache", "Language";
    opt_location: "Standort", "Location";
    opt_logging: "Protokollierung", "Logging";
    opt_logging_body: "Ein SIP-Kurzprotokoll (nur Methode/Status und CSeq) gibt es mit der Umgebungsvariablen COMMSCRAFT_VERBOSE=1.", "A short SIP trace (method/status and CSeq only) is available with COMMSCRAFT_VERBOSE=1.";
    opt_meeting_audio: "Beim Beitritt zu einer Besprechung:", "When joining a meeting:";
    opt_meeting_participants: "Beim Beitritt die Teilnehmerliste zeigen", "Show the participant list when joining";
    opt_meetings: "Besprechungen", "Meetings";
    opt_message_alerts: "Hinweis bei neuen Nachrichten in nicht geöffneten Unterhaltungen", "Notify about new messages in conversations that are not open";
    opt_one_line: "Nur Name (einzeilig)", "Name only (one line)";
    opt_personal: "Persönlich", "Personal";
    opt_picture: "Mein Bild", "My picture";
    opt_pictures: "Bilder", "Pictures";
    opt_play_sounds: "Töne abspielen (Klingeln, Hinweistöne)", "Play sounds (ringing, alerts)";
    opt_quiet_busy: "Bei „Beschäftigt“ nur das Nötigste", "Keep sounds to a minimum when Busy";
    opt_quiet_dnd: "Keine Hinweise bei neuen Nachrichten", "No notifications for new messages";
    opt_recording: "Aufzeichnung", "Recording";
    opt_reopen_conversations: "Unterhaltungen beim Anmelden wieder öffnen", "Reopen conversations when signing in";
    opt_show_my_picture: "Mein Bild zeigen", "Show my picture";
    opt_hide_my_picture: "Mein Bild nicht zeigen", "Do not show my picture";
    opt_picture_body: "Das Bild selbst kommt aus dem Verzeichnis oder aus Exchange; hier wird nur festgelegt, ob andere es sehen.", "The picture itself comes from the directory or Exchange; this only sets whether others see it.";
    opt_block_strangers_body: "Unterhaltungen von Personen außerhalb der eigenen Domäne, die nicht in der Kontaktliste stehen, werden abgelehnt.", "Conversations from people outside the own domain who are not in the contact list are declined.";
    opt_files_body: "Empfangene Dateien speichert CommSCraft Connect im Download-Ordner, im Unterordner „CommSCraft-Connect“. Eine vorhandene Datei wird nie überschrieben: Die neue bekommt einen freien Namen.", "CommSCraft Connect saves received files in the download folder, in the subfolder “CommSCraft-Connect”. An existing file is never overwritten: the new one gets a free name.";
    opt_recording_body: "Aufzeichnungen von Besprechungen werden im Ordner „Videos/CommSCraft-Connect“ gespeichert.", "Meeting recordings are saved in the folder “Videos/CommSCraft-Connect”.";
    opt_meeting_audio_ask: "Fragen, wie ich beitreten möchte", "Ask me how to join";
    opt_show_pictures: "Bilder von Kontakten zeigen", "Show pictures of contacts";
    opt_sounds: "Töne", "Sounds";
    opt_sounds_body: "Klingeln, Hinweistöne und Wartemusik können zusätzlich mit COMMSCRAFT_RING, COMMSCRAFT_NOTIFY und COMMSCRAFT_HOLD_MUSIC durch eigene Dateien ersetzt werden.", "Ringing, alert sounds and music on hold can also be replaced by own files with COMMSCRAFT_RING, COMMSCRAFT_NOTIFY and COMMSCRAFT_HOLD_MUSIC.";
    opt_spelling: "Rechtschreibung beim Tippen prüfen", "Check spelling as I type";
    opt_close_to_tray: "Beim Schließen im Infobereich weiterlaufen", "Keep running in the notification area when closed";
    opt_auto_sign_in: "Beim Start automatisch anmelden (Kennwort im Schlüsselbund)", "Sign in automatically at the start (password in the keyring)";
    tray_open: "CommSCraft Connect öffnen", "Open CommSCraft Connect";
    tray_mute: "Benachrichtigungen aus", "Turn off notifications";
    tray_quit: "CommSCraft Connect beenden", "Quit CommSCraft Connect";
    spelling_no_suggestion: "Keine Vorschläge", "No suggestions";
    opt_status: "Status", "Status";
    opt_status_body: "Die Leerlaufzeit kommt vom Desktop (GNOME oder KDE); ohne sie bleibt der Status, wie Sie ihn wählen. 0 Minuten schaltet den Schritt ab.", "The idle time comes from the desktop (GNOME or KDE); without it the status stays as you choose it. 0 minutes turns the step off.";
    opt_save_history: "IM-Unterhaltungen im Exchange-Ordner „Unterhaltungsverlauf“ speichern", "Save IM conversations in the Exchange Conversation History folder";
    opt_inactive_after: "Als inaktiv anzeigen nach", "Show me as inactive after";
    opt_away_after: "Als abwesend anzeigen nach weiteren", "Show me as away after a further";
    opt_text_size: "Schriftgröße im Chat", "Chat text size";
    opt_two_lines: "Name und Status (zweizeilig)", "Name and status (two lines)";
    opt_video: "Videogerät", "Video device";
    opt_openh264: "H.264-Video (OpenH264 von Cisco)", "H.264 video (OpenH264 from Cisco)";
    opt_openh264_body: "Für Videoanrufe mit Skype for Business sendet CommSCraft H.264. Im AppImage kommt der Codec von Cisco: CommSCraft lädt ihn auf Wunsch direkt von Cisco (Cisco trägt so die Patentlizenz), prüft ihn (SHA-256) und nutzt ihn ab dem nächsten Start. Lizenz: https://www.openh264.org/BINARY_LICENSE.txt", "For video calls with Skype for Business CommSCraft sends H.264. In the AppImage the codec comes from Cisco: on request CommSCraft downloads it straight from Cisco (so Cisco's patent licence covers it), checks it (SHA-256) and uses it from the next start. Licence: https://www.openh264.org/BINARY_LICENSE.txt";
    openh264_install: "Von Cisco herunterladen", "Download from Cisco";
    openh264_missing: "Nicht heruntergeladen: Video wird empfangen, aber kein H.264 gesendet.", "Not downloaded: video is received, but no H.264 is sent.";
    openh264_downloading: "Wird heruntergeladen …", "Downloading …";
    openh264_installed: "Heruntergeladen und geprüft – nach einem Neustart von CommSCraft aktiv.", "Downloaded and checked – active after CommSCraft restarts.";
    openh264_active: "Aktiv.", "Active.";
    openh264_failed: "Herunterladen fehlgeschlagen", "Download failed";
    opt_forwarding: "Anrufweiterleitung", "Call forwarding";
    fwd_unknown: "Die Weiterleitung des Servers ist noch nicht bekannt (nach der Anmeldung verfügbar).", "The server's call forwarding is not known yet (available after signing in).";
    fwd_off: "Anrufweiterleitung aus", "Call forwarding off";
    fwd_immediate: "Anrufe weiterleiten an", "Forward my calls to";
    fwd_simring: "Gleichzeitig klingeln", "Simultaneously ring";
    fwd_unanswered: "Unbeantwortete Anrufe weiterleiten an", "Unanswered calls go to";
    fwd_nobody: "Niemanden", "Nobody";
    fwd_after: "nach Sekunden", "after seconds";
    fwd_applies: "Diese Einstellungen gelten", "These settings apply";
    fwd_always: "Immer", "All the time";
    fwd_work_hours: "Nur während meiner Arbeitszeit (Exchange-Kalender)", "Only during my working hours (Exchange calendar)";
    fwd_no_work_hours: "Ihr Exchange-Kalender nennt keine Arbeitszeiten – so gilt die Weiterleitung immer. Arbeitszeiten in Outlook oder Outlook im Web festlegen.", "Your Exchange calendar names no working hours – so forwarding applies at all times. Set working hours in Outlook or Outlook on the web.";
    fwd_contacts_only: "Weitergeleitet wird nur an Skype for Business-Kontakte, nicht an Rufnummern.", "Calls are forwarded to Skype for Business contacts only, not to phone numbers.";
    phone_label: "Telefon", "Phone";
    poll_new: "Umfrage erstellen", "Create a poll";
    present: "Präsentieren", "Present";
    quit: "Beenden", "Quit";
    reset_status: "Status automatisch", "Automatic status";
    send_im: "Chatnachricht senden", "Send a message";
    share_desktop: "Bildschirm freigeben", "Share my screen";
    share_window: "Fenster freigeben", "Share a window";
    share_with_control: "Bildschirm freigeben – Steuerung möglich", "Share my screen – control possible";
    share_window_with_control: "Fenster freigeben – Steuerung möglich", "Share a window – control possible";
    share_window_only: "In dieser Besprechung kann nur ein einzelnes Fenster freigegeben werden", "Only a single window can be shared in this meeting";
    file_send: "Datei senden …", "Send a file …";
    file_choose: "Datei zum Senden wählen", "Choose a file to send";
    file_offered: "möchte Ihnen eine Datei senden", "wants to send you a file";
    file_accept: "Annehmen", "Accept";
    file_decline: "Ablehnen", "Decline";
    file_cancel: "Abbrechen", "Cancel";
    file_waiting: "Warten auf die Gegenseite …", "Waiting for the other side …";
    file_saved: "Gespeichert", "Saved";
    file_sent: "Gesendet", "Sent";
    file_cancelled: "Abgebrochen", "Cancelled";
    file_failed: "Fehler bei der Übertragung", "Transfer failed";
    file_open_folder: "Ordner öffnen", "Open folder";
    file_not_sent: "Datei nicht gesendet", "File not sent";
    status_away: "Abwesend", "Away";
    status_away_offline: "Abwesend und offline", "Away and offline";
    status_busy: "Beschäftigt", "Busy";
    status_offline: "Offline oder unbekannt", "Offline or unknown";
    status_online: "Verfügbar", "Available";
    tab_contacts: "Kontakte", "Contacts";
    tab_conversations: "Unterhaltungen", "Conversations";
    tab_meetings: "Besprechungen", "Meetings";
    version: "Version", "Version";
    video_device_settings: "Videogerät einstellen", "Video device settings";
    view_history: "Unterhaltungen anzeigen", "Show conversations";
    whiteboard_new: "Whiteboard öffnen", "Open a whiteboard";
    load_rooms: "Chatrooms laden", "Load chat rooms";
    load_rooms_tip: "Verbindet mit dem Persistent-Chat-Server, listet die eigenen Räume und tritt ihnen bei", "Connects to the persistent chat server, lists your rooms and joins them";
    no_rooms: "Noch keine Chatrooms geladen.", "No chat rooms loaded yet.";
    chat_room: "Chatroom", "Chat room";
    room_joining: "Beitritt läuft …", "Joining …";
    filter_online: "Online", "Online";
    filter_favorites: "Favoriten", "Favourites";
    filter_missed: "Verpasst", "Missed";
    favorites: "Favoriten", "Favourites";
    recent_conversations: "Letzte Unterhaltungen", "Recent conversations";
    no_conversations: "Noch keine Unterhaltungen. Mit + oder Strg+N eine beginnen.", "No conversations yet. Start one with + or Ctrl+N.";
    no_conversations_filter: "Keine Unterhaltung passt zum Filter.", "No conversation matches the filter.";
    typing_short: "schreibt …", "typing …";
    conversation_failed: "Unterhaltung nicht zustande gekommen", "Conversation could not be opened";
    conversation_ended: "Die Unterhaltung ist beendet.", "The conversation has ended.";
    conversation_closed_hint: "Die Unterhaltung ist beendet – neu beginnen über Kontakte oder +", "The conversation has ended – start again from contacts or +";
    opening: "Wird geöffnet …", "Opening …";
    you: "Sie", "You";
    yesterday: "Gestern", "Yesterday";
    today: "Heute", "Today";
    favorite: "Als Favorit merken", "Add to favourites";
    unfavorite: "Aus Favoriten entfernen", "Remove from favourites";
    end_conversation: "Unterhaltung beenden", "End conversation";
    select_conversation: "Keine Unterhaltung ausgewählt", "No conversation selected";
    select_conversation_hint: "Links eine Unterhaltung wählen oder über Kontakte einen Chat beginnen.", "Pick a conversation on the left or start a chat from contacts.";
    group_chat: "Gruppenchat", "Group chat";
    search_in_chat: "Im Chat suchen", "Search in chat";
    call: "Anrufen", "Call";
    sending: "Wird gesendet", "Sending";
    delivered: "Zugestellt", "Delivered";
    not_delivered: "Nicht zugestellt", "Not delivered";
    not_delivered_to: "Nicht zugestellt an", "Not delivered to";
    delivery_unknown: "Zustellung unbekannt", "Delivery unknown";
    offline_queued: "Wird als verpasste Nachricht zugestellt", "Will be delivered as a missed message";
    offline_emailed: "Als verpasste Nachricht zugestellt (Exchange)", "Delivered as a missed message (Exchange)";
    offline_failed: "Nicht als verpasste Nachricht zugestellt", "Not delivered as a missed message";
    offline_hint: "ist offline, erhält Ihre Chatnachrichten aber als verpasste Nachrichten.", "is offline, but will still get your IMs as missed messages.";
    demo_content_title: "Demo-Inhalt", "Demo content";
    demo_content: "Diese Nachrichten sind erfundene Beispieldaten. Nichts wird gesendet oder empfangen.", "These messages are made-up sample data. Nothing is sent or received.";
    no_messages: "Noch keine Nachrichten.", "No messages yet.";
    attach: "+ Datei", "+ File";
    formatting: "Formatierung", "Formatting";
    send: "Senden", "Send";
    send_tip: "Enter sendet, Umschalt+Enter fügt eine Zeile ein", "Enter sends, Shift+Enter adds a line";
    invite: "Einladen", "Invite";
    details: "Details", "Details";
    group_info: "Gruppeninformationen", "Group information";
    contact_info: "Kontaktinformationen", "Contact information";
    members_roles: "Mitglieder und Rollen", "Members and roles";
    no_roster: "Die Teilnehmerliste ist noch nicht eingetroffen.", "The participant list has not arrived yet.";
    presenter: "Referent", "Presenter";
    function: "Funktion", "Role";
    availability: "Verfügbarkeit", "Availability";
    files: "Dateien", "Files";
    history_title: "Verlauf", "History";
    history_body: "Nachrichten bleiben nur bis zum Abmelden in diesem Fenster; es gibt kein lokales Archiv und keine Volltextsuche.", "Messages stay in this window until sign-out only; there is no local archive and no full-text search.";
    delivery_title: "Zustellung", "Delivery";
    delivery_body: "„Zugestellt“ heißt: der Server oder die Gegenstelle hat die Nachricht angenommen. Gelesen ist damit nicht bestätigt.", "“Delivered” means the server or peer accepted the message. It does not confirm that it was read.";
    invite_title: "In die Gruppe einladen", "Invite to the group";
    transfer_title: "Anruf übertragen", "Transfer the call";
    new_chat_title: "Neue Unterhaltung", "New conversation";
    new_chat_body: "SIP-Adresse eingeben oder einen Kontakt wählen.", "Enter a SIP address or pick a contact.";
    address_hint: "name@firma.example", "name@company.example";
    cancel: "Abbrechen", "Cancel";
    start_chat: "Chat starten", "Start chat";
    start_group: "Als Gruppe starten", "Start as group";
    start_group_tip: "Eine Gruppenunterhaltung (Ad-hoc-Konferenz) öffnen und die Person einladen", "Open a group conversation (ad-hoc conference) and invite the person";
    contacts_sub: "Personen und Verfügbarkeit", "People and availability";
    other_contacts: "Andere Kontakte", "Other contacts";
    delegators: "Personen, für die ich Anrufe verwalte", "People I manage calls for";
    call_on_behalf: "Anrufen im Auftrag von", "Call on behalf of";
    call_on_behalf_title: "Anruf im Auftrag", "Call on behalf";
    call_meant_for: "Anruf für", "Call for";
    call_acting_for: "im Auftrag von", "on behalf of";
    fwd_team: "Team-Anrufgruppe", "Team call group";
    fwd_delegates: "Stellvertretungen", "Delegates";
    fwd_add: "Hinzufügen", "Add";
    fwd_remove: "Entfernen", "Remove";
    fwd_none_ring: "Niemand klingelt mit", "Nobody else rings";
    fwd_team_ring: "Team-Anrufgruppe klingelt mit", "My team call group rings too";
    fwd_delegate_ring: "Stellvertretungen klingeln mit", "My delegates ring too";
    fwd_only_delegates: "Nur meine Stellvertretungen klingeln (nicht ich)", "Only my delegates ring (not me)";
    fwd_ring_after: "nach Sekunden", "after seconds";
    fwd_delegates_now: "Stellvertretungen werden sofort auf dem Server geändert.", "Delegates are changed on the server at once.";
    status_mobile: "Mobil", "Mobile";
    status_video: "Videofähig", "Video capable";
    group_empty_hint: "Ziehen Sie Kontakte aus einer anderen Gruppe hierher oder fügen Sie sie über die Suche hinzu.", "Drag contacts here from another group or add them through the search.";
    no_contacts: "Die Kontaktliste ist leer.", "The contact list is empty.";
    contacts_offline: "Ohne Verbindung sind keine Kontakte verfügbar.", "Without a connection no contacts are available.";
    no_contacts_filter: "Kein Kontakt passt zum Filter.", "No contact matches the filter.";
    source_contact_list: "Kontaktliste", "Contact list";
    source_address_book: "Adressbuch", "Address book";
    source_directory: "Adressbuch", "Address book";
    source_demo: "Demonstrationsdaten", "Demonstration data";
    select_contact: "Kein Kontakt ausgewählt", "No contact selected";
    select_contact_hint: "Links einen Kontakt wählen. Doppelklick startet einen Chat.", "Pick a contact on the left. A double click starts a chat.";
    audio_call: "Audioanruf", "Audio call";
    contact_overview: "Kontaktübersicht", "Contact overview";
    status: "Status", "Status";
    sip_address: "SIP-Adresse", "SIP address";
    phone: "Telefon", "Phone";
    origin: "Herkunft", "Source";
    presence_hint: "Präsenzmeldungen sind Momentaufnahmen. Ein grüner Status ist kein Zustell- oder Lesebeleg.", "Presence is a snapshot. A green status does not prove delivery or reading.";
    organisation: "Organisation", "Organisation";
    not_known: "Nicht bekannt", "Not known";
    reachability: "Erreichbarkeit", "Reachability";
    reachability_body: "Chat und Audioanruf laufen über die angemeldete Sitzung; ob die Person sie annimmt, zeigt erst die Antwort.", "Chat and audio calls go through the signed-in session; whether the person answers shows only in the reply.";
    availability_body: "Live-Präsenz nur, wenn eine gültige Servermeldung vorliegt.", "Live presence only when a valid server notification arrived.";
    note: "Hinweis", "Note";
    demo_person: "Demo-Person und Demo-Daten; keine echte Verbindung.", "Demo person and demo data; no real connection.";
    calls_sub: "Gespräche und Verlauf", "Calls and history";
    active_call: "Aktives Gespräch", "Active call";
    recent_calls: "Letzte Gespräche", "Recent calls";
    no_calls: "Noch keine Anrufe in dieser Sitzung.", "No calls in this session yet.";
    incoming: "Eingehend", "Incoming";
    outgoing: "Ausgehend", "Outgoing";
    missed: "Verpasst", "Missed";
    status_code: "Status", "status";
    call_back_tip: "Doppelklick ruft zurück", "Double click to call back";
    call_dialing: "Wird gewählt …", "Dialling …";
    call_ringing: "Es klingelt …", "Ringing …";
    call_incoming: "Eingehender Anruf", "Incoming call";
    call_on_hold: "Gehalten", "On hold";
    call_connected: "Audio verbunden", "Audio connected";
    call_connected_video: "Audio und Video verbunden", "Audio and video connected";
    call_connected_screen: "Freigabe verbunden", "Sharing connected";
    call_ended: "Beendet", "Ended";
    no_active_call: "Kein laufender Anruf", "No call in progress";
    no_active_call_hint: "Anrufe beginnen über Kontakte oder den Chat-Kopf.", "Start calls from contacts or the chat header.";
    demo_call: "Demo – kein echter Anruf, kein Ton", "Demo – no real call, no sound";
    answer: "Annehmen", "Answer";
    decline: "Ablehnen", "Decline";
    mono_mute: "MI", "MI";
    mono_hold: "HA", "HO";
    mono_video: "VI", "VI";
    mono_transfer: "ÜB", "TR";
    mute: "Stummschalten", "Mute";
    unmute: "Ton an", "Unmute";
    hold: "Halten", "Hold";
    resume: "Fortsetzen", "Resume";
    video: "Video", "Video";
    transfer: "Übertragen", "Transfer";
    hang_up: "Anruf beenden", "End call";
    stop_viewing: "Ansehen beenden", "Stop viewing";
    stop_presenting: "Präsentation beenden", "Stop presenting";
    call_presenting: "Sie präsentieren", "You are presenting";
    share_failed: "Bildschirm nicht freigegeben", "Screen not shared";
    give_control: "Steuerung geben", "Give control";
    take_back_control: "Steuerung zurücknehmen", "Take back control";
    give_control_automatically: "Steuerung automatisch geben", "Give control automatically";
    control_attendees: "Teilnehmer", "Attendees";
    in_control: "hat die Steuerung", "is in control";
    control_request_title: "Steuerungsanfrage", "Request for control";
    share_confirm_title: "Was möchten Sie freigeben?", "What do you want to share?";
    share_confirm: "Alle Monitore werden als ein Bild gezeigt: Die anderen sehen alles, was darauf zu sehen ist, bis Sie die Freigabe beenden.", "Every monitor is shown as one picture: the others see everything on them until you stop sharing.";
    share_confirm_monitor: "Dieser Monitor wird gezeigt: Die anderen sehen alles, was darauf zu sehen ist, bis Sie die Freigabe beenden.", "This monitor is shown: the others see everything on it until you stop sharing.";
    share_confirm_window: "Nur dieses Fenster wird gezeigt, auch wenn andere Fenster es verdecken; minimiert bleibt sein letztes Bild stehen. Wird es geschlossen, endet die Freigabe.", "Only this window is shown, even when other windows cover it; minimised, its last picture stays. Closing it ends the share.";
    share_confirm_to: "Sichtbar für:", "Shown to:";
    share_confirm_yes: "Freigeben", "Share";
    share_pick_desktop: "Gesamter Desktop (alle Monitore)", "The whole desktop (every monitor)";
    share_pick_monitors: "Monitore", "Monitors";
    share_pick_monitor: "Monitor", "Monitor";
    share_pick_main: "Hauptmonitor", "main monitor";
    share_pick_windows: "Fenster", "Windows";
    share_pick_none: "Kein Fenster eines anderen Programms ist gerade zu sehen. Wählen Sie oben, was Sie freigeben möchten.", "No window of another program is shown right now. Pick above what you want to share.";
    share_confirm_no: "Abbrechen", "Cancel";
    control_request: "möchte die Steuerung über Ihren Bildschirm (Maus und Tastatur).", "asks for control of your screen (mouse and keyboard).";
    control_yes: "Ja", "Yes";
    control_no: "Nein", "No";
    call_hint_title: "Hinweis zum Anrufstatus", "About the call status";
    call_hint: "„Verbunden“ erscheint erst, wenn die Sitzung die Antwort der Gegenstelle gemeldet hat; Wählen und Klingeln werden getrennt angezeigt.", "“Connected” appears only once the session reported the peer's answer; dialling and ringing are shown separately.";
    call_hint_demo: "Anrufstatus, Timer, Halten und Stummschalten sind hier Demo-Daten; es wird nichts gewählt.", "Call state, timer, hold and mute are demo data here; nothing is dialled.";
    call_details: "Gesprächsdetails", "Call details";
    call_kind: "Gesprächsart", "Call type";
    call_kind_audio: "Audio · 1:1", "Audio · 1:1";
    call_kind_conference: "Audio · Konferenz", "Audio · conference";
    call_kind_video: "Audio und Video · 1:1", "Audio and video · 1:1";
    call_kind_screen: "Bildschirmfreigabe ansehen", "Viewing a shared screen";
    answer_video: "Mit Video annehmen", "Answer with video";
    video_call: "Videoanruf", "Video call";
    screen_offered: "teilt einen Bildschirm", "shares a screen";
    view_screen: "Ansehen", "View";
    video_starting: "Video wird verbunden …", "Connecting video …";
    video_window: "Das Bild erscheint in einem eigenen, abgeschotteten Fenster.", "The picture appears in a separate, sandboxed window.";
    video_failed: "Video beendet", "Video ended";
    participants: "Teilnehmer", "Participants";
    connection_state: "Verbindungsstatus", "Connection state";
    audio_devices: "Audiogeräte", "Audio devices";
    audio_devices_body: "Lautsprecher, Mikrofon und Klingeln: das Standardgerät des Systems oder ein Gerät unter dem Namen, den der Desktop zeigt.", "Speaker, microphone and ringer: the system's default device or a device by the name the desktop shows.";
    privacy: "Datenschutz", "Privacy";
    privacy_body: "Signalisierung über TLS, Medien über SRTP. Das ist keine Ende-zu-Ende-Verschlüsselung.", "Signalling over TLS, media over SRTP. This is not end-to-end encryption.";
    meetings_sub: "Besprechungen und Einladungen", "Meetings and invitations";
    refresh: "Aktualisieren", "Refresh";
    invitations: "Einladungen", "Invitations";
    invited_by: "Eingeladen von", "Invited by";
    join: "Teilnehmen", "Join";
    my_meetings: "Meine Besprechungen", "My meetings";
    my_meeting_room: "Mein Besprechungsraum", "My meeting room";
    meeting_room_hint: "Immer derselbe Link – für regelmäßige Treffen", "Always the same link – for regular meetings";
    create_meeting_room: "Besprechungsraum anlegen", "Create meeting room";
    remote_ask: "Steuerung anfordern", "Request control";
    remote_asked: "Steuerung angefordert …", "Control requested …";
    remote_give_back: "Steuerung abgeben", "Give control back";
    remote_hint: "Sie steuern – ins Bild klicken, um zu tippen", "You are in control – click the picture to type";
    no_meetings: "Keine Besprechungen bekannt.", "No meetings known.";
    untitled_meeting: "Besprechung ohne Titel", "Untitled meeting";
    valid_until: "Gültig bis", "Valid until";
    demo_meeting: "Demo-Besprechung – keine echte Konferenz", "Demo meeting – no real conference";
    conference_id: "Konferenz-ID", "Conference ID";
    meetings_title: "Besprechungen", "Meetings";
    meetings_hint: "Eine Besprechung links wählen oder mit „Jetzt besprechen“ eine Gruppe öffnen.", "Pick a meeting on the left or open a group with “Meet now”.";
    meet_now: "Jetzt besprechen", "Meet now";
    untitled_conferences: "Konferenzen ohne Betreff (aus Gruppenunterhaltungen) werden nicht aufgeführt.", "conferences without a subject (from group conversations) are not listed.";
    history_exchange: "Unterhaltungsverlauf (Exchange)", "Conversation history (Exchange)";
    load: "Laden", "Load";
    loading: "Wird geladen …", "Loading …";
    close: "Schließen", "Close";
    history_failed: "Verlauf nicht gelesen", "History not read";
    history_empty: "Der Ordner „Unterhaltungsverlauf“ ist leer.", "The Conversation History folder is empty.";
    call_connected_line: "Anruf verbunden.", "Call connected.";
    meeting_entry_info: "Besprechungsinfos", "Meeting entry info";
    meeting_link_label: "Besprechungslink", "Meeting link";
    organizer: "Organisator", "Organizer";
    copy_all_info: "Alle Infos kopieren", "Copy all info";
    join_meeting_audio_title: "Besprechungsaudio", "Join meeting audio";
    audio_computer: "Computer-Audio verwenden (Audio und Video)", "Use the computer's audio (audio and video)";
    audio_none: "Nicht mit Audio teilnehmen", "Don't join audio";
    dont_ask_again: "Nicht mehr fragen", "Don't ask again";
    test_speaker: "Lautsprecher testen", "Test the speaker";
    test_microphone: "Mikrofon testen", "Test the microphone";
    mic_level: "Pegel", "Level";
    audio_test_body: "Der Lautsprecher spielt einen kurzen Ton; das Mikrofon zeigt fünf Sekunden lang seinen Pegel. Es wird nichts aufgezeichnet oder gesendet.", "The speaker plays a short tone; the microphone shows its level for five seconds. Nothing is recorded or sent.";
    emoticons: "Emoticons", "Emoticons";
    card_contact: "Kontakt", "Contact";
    card_state: "Status", "Status";
    card_im: "Chat", "IM";
    card_organisation: "Organisation", "Organization";
    card_no_organisation: "Keine Angaben zur Organisation.", "No organization details.";
    card_membership: "Mitgliedschaft", "Membership";
    card_no_groups: "Keine Gruppen gefunden.", "No groups found.";
    card_group: "Gruppe", "Group";
    end_meeting: "Besprechung beenden", "End meeting";
    start_recording: "Aufzeichnung starten", "Start recording";
    stop_recording: "Aufzeichnung beenden", "Stop recording";
    recording_tip: "Zeichnet den Ton der Besprechung auf diesem Computer auf (Ordner Videos/CommSCraft-Connect); die anderen Teilnehmer sehen, dass Sie aufzeichnen.", "Records the meeting's audio on this computer (folder Videos/CommSCraft-Connect); the other participants see that you record.";
    being_recorded: "Wird aufgezeichnet", "Being recorded";
    end_meeting_dots: "Besprechung beenden …", "End meeting …";
    end_meeting_question: "Damit endet die Besprechung für alle Teilnehmer. Fortfahren?", "This ends the meeting for all participants. Continue?";
    add_in_organisation: "Kontakt aus meiner Organisation hinzufügen", "Add a contact in my organization";
    add_outside_organisation: "Kontakt außerhalb meiner Organisation hinzufügen", "Add a contact not in my organization";
    add_by_address: "Per Adresse …", "By address …";
    display_options: "Anzeigeoptionen", "Display options";
    copy_to_group: "Kontakt kopieren nach", "Copy contact to";
    presenters: "Referenten", "Presenters";
    attendees: "Teilnehmer", "Attendees";
    sharing_mark: "gibt frei", "sharing";
    video_mark: "Video", "video";
    audio_mark: "Audio", "audio";
    im_mark: "Chat", "IM";
    meeting_options: "Besprechungsoptionen", "Meeting options";
    meeting_options_dots: "Besprechungsoptionen …", "Meeting options …";
    announce_entries: "Ankündigen, wenn Personen beitreten oder gehen", "Announce when people enter or leave";
    who_presents: "Wer ist Referent?", "Who's a presenter?";
    presenters_organizer: "Nur der Organisator", "Organizer only";
    presenters_everyone: "Jeder (ohne Einschränkungen)", "Anyone (no restrictions)";
    unread_upper: "UNGELESEN", "UNREAD";
    close_tab: "Reiter schließen", "Close tab";
    close_tabs_question: "Möchten Sie alle Reiter oder den aktuellen Reiter schließen?", "Do you want to close all tabs or the current tab?";
    close_all_tabs: "Alle Reiter schließen", "Close all tabs";
    close_current_tab: "Aktuellen Reiter schließen", "Close current tab";
    always_close_all_tabs: "Immer alle Reiter schließen", "Always close all tabs";
    opt_tabbed: "Reiter-Unterhaltungen aktivieren", "Enable tabbed conversations";
    im_pane: "Chatbereich", "IM pane";
    conversation_heading: "UNTERHALTUNG", "CONVERSATION";
    notices_title: "Hinweise", "Notices";
    add_video: "Video hinzufügen", "Add video";
    stop_video: "Video beenden (nur Audio)", "End video (audio only)";
    invite_more: "Weitere Personen einladen", "Invite more people";
    participant_actions: "Teilnehmeraktionen", "Participant actions";
    high_priority: "Nachricht mit hoher Priorität", "High priority message";
    insert_link: "Link einfügen", "Insert link";
    set_location: "Ort festlegen", "Set your location";
    clear_location: "Ort entfernen", "Clear location";
    show_location: "Meinen Ort anderen anzeigen", "Show others my location";
    insert: "Einfügen", "Insert";
    link_invalid: "Nur Adressen mit http:// oder https://", "Only http:// or https:// addresses";
    alone_in_meeting: "Sieht so aus, als wären Sie allein in der Besprechung.", "Looks like you're the only one in the meeting.";
    manage_recordings: "Aufzeichnungen verwalten", "Manage recordings";
    im_text_size: "Textgröße im Chat", "IM text display size";
    size_small: "Klein", "Small";
    size_medium: "Mittel", "Medium";
    size_large: "Groß", "Large";
    change_font_dots: "Schriftart ändern …", "Change font …";
    no_notices: "Keine Hinweise", "No notices";
    call_controls: "Anrufsteuerung", "Call controls";
    transfer_to_person: "An eine Person …", "To a person …";
    transfer_to_call: "Mit Rückfrage an", "Consulted, to";
    rate_call_question: "Wie war die Qualität des Anrufs mit", "How was the quality of the call with";
    stars: "von 5", "of 5";
    not_now: "Nicht jetzt", "Not now";
    shares_screen: "gibt frei", "is sharing";
    view_shared: "Anzeigen", "View";
    e2ee_on: "🔒 Ende-zu-Ende verschlüsselt", "🔒 End-to-end encrypted";
    e2ee_joining: "Ende-zu-Ende-Verschlüsselung wird eingerichtet …", "Setting up end-to-end encryption …";
    e2ee_full: "Nicht Ende-zu-Ende verschlüsselt: Ende-zu-Ende-Besprechungen haben höchstens 32 Teilnehmer", "Not end-to-end encrypted: end-to-end meetings take at most 32 participants";
    e2ee_failed: "Ende-zu-Ende-Verschlüsselung ist für diese Besprechung nicht möglich", "End-to-end encryption is not possible for this meeting";
    e2ee_numbers: "Sicherheitsnummern", "Safety numbers";
    e2ee_numbers_tip: "Vergleichen Sie die Nummer mit der Person, etwa am Telefon: Stimmt sie überein, hört niemand sonst mit.", "Compare the number with the person, for example by phone: if it matches, nobody else is listening.";
    e2ee_changed: "Schlüssel geändert – Nummer erneut vergleichen", "Key changed – compare the number again";
    e2ee_accept: "Neuen Schlüssel annehmen", "Accept the new key";
    join_meeting_video: "Der Besprechung mit Video beitreten", "Join the meeting with video";
    join_meeting_audio: "Audio der Besprechung beitreten", "Join the meeting audio";
    meet_now_tip: "Öffnet eine Gruppenunterhaltung, in die Personen eingeladen werden können", "Opens a group conversation people can be invited to";
    meeting_content_title: "Inhalte in Besprechungen", "Meeting content";
    meeting_content_body: "Whiteboards, Folien und Umfragen einer Besprechung stehen in deren Gruppenunterhaltung unter Details → Besprechungsinhalte. Video und Bildschirmfreigaben innerhalb von Besprechungen bietet zurzeit nur das Kommandozeilenwerkzeug.", "Whiteboards, slides and polls of a meeting are in its group conversation under details → meeting content. Video and shared screens inside meetings are offered only by the command-line tool for now.";
    meeting_details: "Besprechungsdetails", "Meeting details";
    meeting_audio: "Audio", "Audio";
    meeting_audio_body: "Konferenzaudio läuft über die angemeldete Sitzung.", "Conference audio runs through the signed-in session.";
    meeting_sharing: "Freigaben", "Sharing";
    meeting_sharing_body: "Bildschirme, die jemand direkt mit Ihnen teilt, zeigt diese Oberfläche; Freigaben innerhalb einer Besprechung noch nicht.", "Screens someone shares with you directly are shown here; sharing inside a meeting not yet.";
    persistent_chat: "Persistent Chat", "Persistent chat";
    search_results: "Suche", "Search";
    search_my_contacts: "Meine Kontakte", "My contacts";
    search_no_match: "Keine genaue Übereinstimmung gefunden. Versuchen Sie, die Suche einzugrenzen.", "No exact match found. Try narrowing the search.";
    previous_with: "Frühere Unterhaltungen mit", "Earlier conversations with";
    previous_all: "Alle anzeigen", "Show all";
    continue_conversation: "Unterhaltung fortsetzen", "Continue conversation";
    delete_conversation: "Unterhaltung löschen", "Delete conversation";
    delete_conversation_tip: "Nur aus dieser Liste; ein Verlauf in Exchange bleibt erhalten.", "Only from this list; a history kept in Exchange stays.";
    delete_conversation_busy: "Erst wenn die Unterhaltung beendet ist und kein Anruf darin läuft", "Only once the conversation has ended and no call runs in it";
    search_scope: "Durchsucht Kontakte, Unterhaltungen dieser Sitzung (Titel und Nachrichten), den geladenen Exchange-Verlauf und – wenn verfügbar – das Adressbuch des Servers.", "Searches contacts, this session's conversations (titles and messages), the loaded Exchange history and – when available – the server's address book.";
    search_messages: "Nachrichten", "Messages";
    search_history: "Verlauf (Exchange)", "History (Exchange)";
    search_history_load: "Verlauf laden, um ihn mit zu durchsuchen", "Load the history to search it too";
    me_label: "Ich", "Me";
    conversations: "Unterhaltungen", "Conversations";
    nothing_found: "Nichts gefunden.", "Nothing found.";
    search_more_letters: "Ab drei Zeichen wird das Adressbuch durchsucht.", "The address book is searched from three characters on.";
    no_message_search: "Gesucht wird nur in dem, was schon auf diesem Gerät ist; dafür wird nichts vom Server geholt.", "Only what is already on this device is searched; nothing is fetched from the server for it.";
    display: "Darstellung", "Display";
    high_contrast: "Hoher Kontrast", "High contrast";
    opt_theme: "Farbschema", "Colour scheme";
    opt_diagnostics: "Diagnose", "Diagnostics";
    diag_intro: "Jeder Teil wird für sich bewertet – nur nach dem, was CommSCraft Connect tatsächlich beobachtet hat. Von hier wird nichts gesendet, abgerufen oder verändert.", "Each part is judged on its own – only by what CommSCraft Connect has actually observed. Nothing is sent, fetched or changed from here.";
    diag_ok: "In Ordnung", "OK";
    diag_checking: "Wird geprüft", "Checking";
    diag_degraded: "Eingeschränkt", "Degraded";
    diag_disturbed: "Gestört", "Disturbed";
    diag_unavailable: "Nicht verfügbar", "Not available";
    diag_not_checked: "Nicht geprüft", "Not checked";
    diag_cause_unknown: "Ursache unbekannt", "Cause unknown";
    diag_signed_in: "Angemeldet", "Signed in";
    diag_signed_out: "Nicht angemeldet – nichts geprüft", "Not signed in – nothing checked";
    diag_connecting: "Anmeldung läuft", "Signing in";
    diag_demo: "Demo – kein Server", "Demo – no server";
    diag_offered: "Vom Server angeboten", "Offered by the server";
    diag_no_device: "Kein Gerät gefunden", "No device found";
    diag_connection: "Verbindung und Anmeldung", "Connection and sign-in";
    diag_presence: "Anwesenheit", "Presence";
    diag_chat: "Chat", "Chat";
    diag_directory: "Adressbuchsuche", "Address book search";
    diag_calls: "Anrufe", "Calls";
    diag_video: "Video", "Video";
    diag_meetings: "Besprechungen", "Meetings";
    diag_meeting_content: "Besprechungsinhalte", "Meeting content";
    diag_rooms: "Chatrooms", "Chat rooms";
    diag_history: "Verlauf (Exchange)", "History (Exchange)";
    diag_offline_im: "Offline-Nachrichten", "Offline messages";
    diag_files: "Dateiübertragung", "File transfer";
    diag_speakers: "Lautsprecher", "Speakers";
    diag_microphones: "Mikrofone", "Microphones";
    diag_cameras: "Kameras", "Cameras";
    find_in_chat: "In dieser Unterhaltung suchen", "Search this conversation";
    find_hit_previous: "Vorheriger", "Previous";
    find_hit_next: "Nächster", "Next";
    find_close: "Suche schließen", "Close search";
    find_none: "Keine Treffer", "No matches";
    opt_theme_light: "Hell", "Light";
    opt_theme_dark: "Dunkel", "Dark";
    opt_theme_system: "Wie das System", "As the system";
    opt_rail: "Bereichsleiste (Modernes Layout)", "View rail (modern layout)";
    opt_rail_icons: "Nur Symbole", "Icons only";
    opt_rail_icons_text: "Symbole und Namen", "Icons and names";
    opt_rail_text: "Nur Namen", "Names only";
    opt_dense_lists: "Kompakte Listen (Unterhaltungen, Anrufe, Besprechungen)", "Compact lists (conversations, calls, meetings)";
    opt_reset_columns: "Spaltenbreiten zurücksetzen", "Reset column widths";
    scale: "Skalierung", "Scale";
    account: "Konto", "Account";
    shortcuts: "Tastenkürzel", "Keyboard shortcuts";
    capabilities_title: "Funktionen und ihr Stand", "Functions and their state";
    capabilities_body: "Was diese Oberfläche jetzt anbietet. „Vorschau“ ist nur Gestaltung mit Demo-Daten und hat keine Wirkung.", "What this interface offers now. “Preview” is design with demo data only and has no effect.";
    gate_available: "Verfügbar", "Available";
    gate_preview: "Vorschau", "Preview";
    gate_unavailable: "Nicht verfügbar", "Unavailable";
    cap_chat: "Einzelchat", "One-to-one chat";
    cap_group_chat: "Gruppenchat (Ad-hoc-Konferenz)", "Group chat (ad-hoc conference)";
    cap_presence: "Präsenz", "Presence";
    cap_directory: "Adressbuchsuche", "Address book search";
    cap_audio: "Audioanruf", "Audio call";
    cap_hold: "Halten", "Hold";
    cap_transfer: "Übertragen", "Transfer";
    cap_video: "Videoanruf", "Video call";
    cap_meetings: "Besprechungen", "Meetings";
    cap_files: "Dateiübertragung", "File transfer";
    cap_rich_text: "Formatierter Text", "Formatted text";
    cap_persistent_chat: "Persistent Chat (Räume)", "Persistent chat (rooms)";
    cap_meeting_content: "Besprechungsinhalte", "Meeting content";
    content_title: "Besprechungsinhalte", "Meeting content";
    content_show: "Inhalte anzeigen", "Show content";
    content_manage: "Inhalte verwalten", "Manage content";
    hide_stage: "Bühne ausblenden", "Hide stage";
    pin_to_gallery: "In der Galerie anheften", "Pin to gallery";
    unpin_from_gallery: "Aus der Galerie lösen", "Unpin from gallery";
    show_stage: "Bühne anzeigen", "Show stage";
    content_more: "Mehr …", "More …";
    content_start_what: "Was möchten Sie starten?", "What would you like to start?";
    content_start_board: "Whiteboard", "Whiteboard";
    content_start_poll: "Umfrage", "Poll";
    content_start_notes: "Gemeinsame Notizen", "Shared notes";
    content_start_presentation: "Präsentation (ODP)", "Presentation (ODP)";
    slides_show: "Präsentation zeigen", "Show the presentation";
    slides_previous: "Vorherige Folie", "Previous slide";
    slides_next: "Nächste Folie", "Next slide";
    slides_slide: "Folie", "Slide";
    slides_of: "von", "of";
    slides_private: "Selbst blättern", "Browse on my own";
    slides_follow: "Zur gezeigten Folie", "Back to the slide shown";
    slides_loading: "Folie wird geladen …", "Slide loading …";
    slides_notes: "Ihre Notizen", "Your notes";
    slides_hint: "Die Pfeile zeigen die Folie allen; „Selbst blättern“ nur Ihnen.", "The arrows show the slide to everybody; “Browse on my own” only to you.";
    presentation_choose: "Präsentation wählen (OpenDocument, .odp)", "Choose a presentation (OpenDocument, .odp)";
    presentation_not_shared: "Präsentation nicht geteilt", "Presentation not shared";
    presentation_left_out: "Nicht darstellbare Elemente ausgelassen", "Elements that cannot be shown were left out";
    presentation_pages_left_out: "Folien über die Höchstzahl hinaus ausgelassen", "Slides beyond the most a presentation shows were left out";
    notes_show: "Notizen zeigen", "Show the notes";
    notes_apply: "Übernehmen", "Apply";
    notes_discard: "Verwerfen", "Discard";
    notes_changed: "Inzwischen haben andere die Notizen geändert. Beim Übernehmen bleiben ihre Änderungen an anderen Absätzen erhalten; an demselben Absatz gilt Ihre.", "Others changed the notes meanwhile. Applying keeps their changes to other paragraphs; in the same paragraph yours counts.";
    notes_too_long: "Eine Zeile ist länger als 16 KiB oder es sind mehr als 4096 Zeilen – so lässt sich das nicht übernehmen.", "A line is longer than 16 KiB, or there are more than 4096 lines – this cannot be applied.";
    notes_hint: "Jeder Absatz (jede Zeile) wird einzeln abgeglichen: Mehrere können gleichzeitig an verschiedenen Absätzen schreiben.", "Each paragraph (each line) is merged on its own: several people can write in different paragraphs at the same time.";
    content_show_tip: "Verbindet mit dem Webkonferenz-Server dieser Besprechung: Whiteboards, Folien, Umfragen", "Connects to this meeting's web conferencing server: whiteboards, slides, polls";
    content_connecting: "Verbindung wird aufgebaut …", "Connecting …";
    content_none: "Keine Inhalte in dieser Besprechung.", "No content in this meeting.";
    content_ended: "Verbindung beendet", "Connection ended";
    content_presented: "wird präsentiert", "presented";
    content_presenter: "Präsentiert von", "Presented by";
    content_whiteboard: "Whiteboard", "Whiteboard";
    content_slides: "Folien", "Slides";
    content_poll: "Umfrage", "Poll";
    content_notes: "Notizen", "Notes";
    content_file: "Datei", "File";
    content_other: "Inhalt", "Content";
    content_annotations: "Anmerkungen", "annotations";
    content_annotation: "Anmerkung", "annotation";
    content_slide_count: "Folien", "slides";
    content_poll_open: "Abstimmung offen", "Voting open";
    content_poll_closed: "Abstimmung geschlossen", "Voting closed";
    content_your_vote: "Ihre Stimme", "Your vote";
    poll_no_vote: "Ich möchte nicht abstimmen", "I don't want to vote";
    poll_responses: "Antworten gesamt", "Total responses";
    content_not_drawn: "Folien werden hier noch nicht gezeigt; angezeigt werden Titel, Stand und Anzahl.", "Slides are not shown here yet; titles, position and counts are shown.";
    board_show: "Whiteboard zeigen", "Show the whiteboard";
    board_pen: "Stift", "Pen";
    board_highlighter: "Textmarker", "Highlighter";
    board_line: "Linie", "Line";
    board_text: "Text", "Text";
    board_eraser: "Radierer", "Eraser";
    board_clear: "Alles löschen", "Clear all";
    board_close: "Schließen", "Close";
    board_canvas: "Whiteboard-Zeichenfläche", "Whiteboard canvas";
    poll_question: "Frage", "Question";
    poll_choices: "Antworten", "Choices";
    poll_choice: "Antwort", "Choice";
    poll_add_choice: "Antwort hinzufügen", "Add a choice";
    content_leave: "Inhalte schließen", "Close content";
    cap_history_search: "Suche im Verlauf", "History search";
    cap_read_receipts: "Lesebestätigung", "Read receipts";
    security_title: "Sicherheit", "Security";
    security_body: "Verbindungen nur mit gültigem TLS-Zertifikat, kein unverschlüsselter Rückfall. Gesichert heißt nicht Ende-zu-Ende-verschlüsselt. Chats werden nicht auf dem Datenträger gespeichert.", "Connections only with a valid TLS certificate, no unencrypted fallback. Secured does not mean end-to-end encrypted. Chats are not stored on disk.";
    preview_hint: "Vorschau mit Demo-Daten – ohne Wirkung", "Preview with demo data – no effect";
    sign_in_title: "Anmelden", "Sign in";
    sign_in_body: "Bei Skype for Business Server Ihrer Organisation.", "To your organisation's Skype for Business Server.";
    sign_in_address: "Anmeldeadresse", "Sign-in address";
    sign_in_user: "Benutzername (optional)", "User name (optional)";
    sign_in_user_hint: "leer: wie die Anmeldeadresse", "empty: as the sign-in address";
    sign_in_domain: "Windows-Domäne (optional)", "Windows domain (optional)";
    sign_in_domain_hint: "z. B. FIRMA", "e.g. COMPANY";
    sign_in_password: "Kennwort", "Password";
    sign_in_server: "Server (optional)", "Server (optional)";
    sign_in_server_hint: "host:port – leer: automatisch suchen", "host:port – empty: find automatically";
    sign_in: "Anmelden", "Sign in";
    sign_in_again: "Neu anmelden", "Sign in again";
    sign_in_tls_dsk: "Mit Benutzerzertifikat (TLS-DSK)", "With a user certificate (TLS-DSK)";
    sign_in_compression: "SIP-Kompression", "SIP compression";
    sign_in_browser: "Im Browser anmelden (Organisationskonto)", "Sign in in the browser (organization account)";
    sign_in_browser_tip: "Für einen CommSCraft-Core-Server mit Identitätsanbieter: Die Anmeldung läuft im Browser beim Anbieter Ihrer Organisation, CommSCraft Connect sieht Ihr Kennwort nie.", "For a CommSCraft Core with an identity provider: you sign in in the browser at your organization's provider; CommSCraft Connect never sees your password.";
    sign_in_compression_tip: "Bittet den Server, die Signalisierung zu komprimieren (für langsame Verbindungen). Lehnt er ab, geht es unkomprimiert weiter.", "Asks the server to compress the signalling (for slow links). If it declines, the connection goes on uncompressed.";
    sign_in_tls_dsk_tip: "Holt beim ersten Mal ein Zertifikat beim Zertifikatsdienst des Servers (mit dem Kennwort) und meldet sich danach damit an – ohne Kennwort, solange es gültig ist.", "Gets a certificate from the server's certificate service the first time (with the password) and signs in with it afterwards – without a password while it is valid.";
    trust_title: "Server außerhalb Ihrer Domäne", "Server outside your domain";
    trust_service_address_book: "Dienst für Adressbuch, Suche und Verteilerlisten", "the service for the address book, search and distribution lists";
    trust_no: "Nicht vertrauen", "Do not trust";
    grant_title: "Kennwort für Kontaktfotos senden?", "Send your password for contact photos?";
    grant_yes: "Kennwort senden", "Send password";
    grant_no: "Nicht senden", "Do not send";
    sign_in_kerberos: "Kerberos versuchen (Windows-Domäne)", "Try Kerberos (Windows domain)";
    sign_in_kerberos_tip: "Nutzt ein vorhandenes Kerberos-Ticket des Systems, sonst das Kennwort; NTLM bleibt der Rückfall.", "Uses the system's Kerberos ticket if there is one, else the password; NTLM stays the fallback.";
    signing_in: "Anmeldung läuft …", "Signing in …";
    start_demo: "Demo ansehen", "View demo";
    start_demo_tip: "Oberfläche mit erfundenen Daten, ohne Server", "The interface with made-up data, without a server";
    sign_in_advanced: "Erweitert", "Advanced";
    sign_in_remember: "Kennwort im Schlüsselbund merken", "Remember the password in the keyring";
    sign_in_remember_tip: "Legt das Kennwort nach erfolgreicher Anmeldung im Schlüsselbund des Systems ab (Secret Service). Löschen: Optionen → Persönlich.", "Keeps the password in the system's keyring (Secret Service) after a successful sign-in. Remove it: Options → Personal.";
    sign_in_password_stored: "Kennwort im Schlüsselbund gespeichert – das Feld darf leer bleiben.", "Password kept in the keyring – the field may stay empty.";
    opt_keyring: "Schlüsselbund", "Keyring";
    opt_forget_password: "Gespeicherte Anmeldedaten löschen", "Remove the stored sign-in data";
    opt_no_password_stored: "Keine Anmeldedaten im Schlüsselbund gespeichert.", "No sign-in data kept in the keyring.";
    opt_forgotten: "Gespeicherte Anmeldedaten gelöscht; auch spätere Erneuerungen dieser Sitzung werden nicht mehr gespeichert. Beim Anbieter bleibt die Anmeldung bis zur Abmeldung oder ihrem Ablauf gültig.", "Stored sign-in data removed; later renewals of this session are not stored either. At the provider the sign-in stays valid until you sign out or it expires.";
    opt_forget_failed: "Die gespeicherten Anmeldedaten konnten nicht gelöscht werden", "The stored sign-in data could not be removed";
    sign_in_kept: "Anmeldung im Schlüsselbund gespeichert.", "Sign-in kept in the keyring.";
    sign_in_note: "Das Kennwort wird nur gespeichert, wenn Sie es merken lassen – im Schlüsselbund des Systems. Zertifikate werden immer geprüft.", "The password is stored only when you ask for it – in the system's keyring. Certificates are always checked.";
}

impl Texts {
    /// The texts' language.
    pub fn lang(&self) -> Lang {
        self.lang
    }

    /// The status as the Windows client shows it with its duration: "Offline 24 Tage",
    /// "Abwesend 20 Min." – for offline and away contacts whose `lastActive` is known (I-16).
    pub fn presence_since(&self, p: Presence, since: Option<u64>, now: u64) -> String {
        let name = self.presence(p);
        let Some(since) = since.filter(|s| *s <= now) else {
            return name.to_string();
        };
        // With the time also when inactive, as the Windows client shows it (I-26).
        if !matches!(
            p,
            Presence::Offline | Presence::Away | Presence::OffWork | Presence::Inactive
        ) {
            return name.to_string();
        }
        let secs = now - since;
        let de = self.lang == Lang::De;
        let (n, unit) = if secs >= 86_400 {
            let n = secs / 86_400;
            (
                n,
                if de {
                    if n == 1 {
                        "Tag"
                    } else {
                        "Tage"
                    }
                } else if n == 1 {
                    "day"
                } else {
                    "days"
                },
            )
        } else if secs >= 3600 {
            let n = secs / 3600;
            (
                n,
                if de {
                    if n == 1 {
                        "Stunde"
                    } else {
                        "Stunden"
                    }
                } else if n == 1 {
                    "hour"
                } else {
                    "hours"
                },
            )
        } else {
            let n = (secs / 60).max(1);
            (
                n,
                if de {
                    if n == 1 {
                        "Minute"
                    } else {
                        "Minuten"
                    }
                } else if n == 1 {
                    "min"
                } else {
                    "mins"
                },
            )
        };
        format!("{name} {n} {unit}")
    }

    /// A presence state's name.
    pub fn presence(&self, p: Presence) -> &'static str {
        let de = self.lang == Lang::De;
        match p {
            Presence::Available => {
                if de {
                    "Verfügbar"
                } else {
                    "Available"
                }
            }
            Presence::Busy => {
                if de {
                    "Beschäftigt"
                } else {
                    "Busy"
                }
            }
            Presence::InACall => {
                if de {
                    "Im Gespräch"
                } else {
                    "In a call"
                }
            }
            Presence::DoNotDisturb => {
                if de {
                    "Nicht stören"
                } else {
                    "Do not disturb"
                }
            }
            Presence::BeRightBack => {
                if de {
                    "Bin gleich zurück"
                } else {
                    "Be right back"
                }
            }
            Presence::Away => {
                if de {
                    "Abwesend"
                } else {
                    "Away"
                }
            }
            Presence::Inactive => {
                if de {
                    "Inaktiv"
                } else {
                    "Inactive"
                }
            }
            Presence::OffWork => {
                if de {
                    "Außer Haus"
                } else {
                    "Off work"
                }
            }
            Presence::Offline => "Offline",
            Presence::Unknown => {
                if de {
                    "Status unbekannt"
                } else {
                    "Status unknown"
                }
            }
        }
    }

    /// Why a function is unavailable, as text.
    pub fn reason(&self, r: Reason) -> &'static str {
        let de = self.lang == Lang::De;
        match r {
            Reason::NotConnected => {
                if de {
                    "Nicht verfügbar: keine Verbindung zum Server."
                } else {
                    "Unavailable: not connected to the server."
                }
            }
            Reason::NotImplemented => {
                if de {
                    "Im aktuellen Stand nicht implementiert."
                } else {
                    "Not implemented at this stage."
                }
            }
            Reason::NotSpecified => {
                if de {
                    "Nicht öffentlich spezifiziert; ohne Beleg wird es nicht nachgebaut."
                } else {
                    "Not publicly specified; it is not rebuilt without evidence."
                }
            }
            Reason::CliOnly => {
                if de {
                    "In dieser Oberfläche noch nicht verfügbar; das Kommandozeilenwerkzeug bietet es an."
                } else {
                    "Not in this interface yet; the command-line tool offers it."
                }
            }
            Reason::ServerDisabled => {
                if de {
                    "Vom Server für dieses Konto nicht freigegeben."
                } else {
                    "Not enabled by the server for this account."
                }
            }
            Reason::NoDevice => {
                if de {
                    "Kein passendes Gerät gefunden."
                } else {
                    "No suitable device found."
                }
            }
            Reason::DemoOnly => {
                if de {
                    "In der Demo nicht vorgeführt."
                } else {
                    "Not shown in the demo."
                }
            }
        }
    }

    /// The connection state in a word or two (`demo`: the offline demo).
    pub fn connection_short(&self, c: &Connection, demo: bool) -> &'static str {
        let de = self.lang == Lang::De;
        if demo {
            return if de { "Offline-Demo" } else { "Offline demo" };
        }
        match c {
            Connection::Connected => {
                if de {
                    "Angemeldet"
                } else {
                    "Signed in"
                }
            }
            Connection::Degraded(_) => {
                if de {
                    "Eingeschränkt"
                } else {
                    "Degraded"
                }
            }
            Connection::Connecting => {
                if de {
                    "Verbinde …"
                } else {
                    "Connecting …"
                }
            }
            Connection::Disconnected(_) => {
                if de {
                    "Getrennt"
                } else {
                    "Disconnected"
                }
            }
            Connection::Reconnecting { .. } => {
                if de {
                    "Verbinde neu …"
                } else {
                    "Reconnecting …"
                }
            }
            Connection::Failed(_) => {
                if de {
                    "Fehler"
                } else {
                    "Failed"
                }
            }
            Connection::SignedOut | Connection::Demo => {
                if de {
                    "Nicht angemeldet"
                } else {
                    "Signed out"
                }
            }
        }
    }

    /// A call direction's name.
    pub fn call_direction(&self, d: crate::model::CallDirection) -> &'static str {
        use crate::model::CallDirection as D;
        match (self.lang(), d) {
            (Lang::De, D::Incoming) => "Eingehend",
            (Lang::De, D::Outgoing) => "Ausgehend",
            (Lang::De, D::Missed) => "Verpasst",
            (_, D::Incoming) => "Incoming",
            (_, D::Outgoing) => "Outgoing",
            (_, D::Missed) => "Missed",
        }
    }

    /// "1 member", "`n` members".
    pub fn members_count(&self, n: usize) -> String {
        match (self.lang, n) {
            (Lang::De, 1) => "1 Mitglied".into(),
            (Lang::De, n) => format!("{n} Mitglieder"),
            (Lang::En, 1) => "1 member".into(),
            (Lang::En, n) => format!("{n} members"),
        }
    }

    /// "2 Teilnehmer" in a conversation's head and on a call's stage (the Windows client's word).
    pub fn participants_count(&self, n: usize) -> String {
        match (self.lang, n) {
            (Lang::De, n) => format!("{n} Teilnehmer"),
            (Lang::En, 1) => "1 participant".into(),
            (Lang::En, n) => format!("{n} participants"),
        }
    }

    /// A group conversation's window title: "Unterhaltung (2 Teilnehmer)", as the Windows client.
    pub fn conversation_title(&self, n: usize) -> String {
        match (self.lang, n) {
            (Lang::De, n) => format!("Unterhaltung ({n} Teilnehmer)"),
            (Lang::En, 1) => "Conversation (1 Participant)".into(),
            (Lang::En, n) => format!("Conversation ({n} Participants)"),
        }
    }

    /// "and `n` more".
    pub fn more_members(&self, n: usize) -> String {
        match self.lang {
            Lang::De => format!("und {n} weitere"),
            Lang::En => format!("and {n} more"),
        }
    }

    /// The subject a meeting scheduled from a contact's menu starts with.
    pub fn meeting_with(&self, name: &str) -> String {
        match self.lang {
            Lang::De => format!("Besprechung mit {name}"),
            Lang::En => format!("Meeting with {name}"),
        }
    }

    /// "Retry in n s" (the diagnostics' reconnecting line).
    pub fn diag_retry_in(&self, secs: u64) -> String {
        match self.lang {
            Lang::De => format!("neuer Versuch in {secs} s"),
            Lang::En => format!("next try in {secs} s"),
        }
    }

    /// The number of devices found.
    pub fn diag_devices(&self, n: usize) -> String {
        match self.lang {
            Lang::De if n == 1 => "1 Gerät gefunden".to_string(),
            Lang::De => format!("{n} Geräte gefunden"),
            Lang::En if n == 1 => "1 device found".to_string(),
            Lang::En => format!("{n} devices found"),
        }
    }

    /// The position among the hits of the search in a conversation ("2 of 5").
    pub fn find_count(&self, n: usize, of: usize) -> String {
        match self.lang {
            Lang::De => format!("{n} von {of}"),
            Lang::En => format!("{n} of {of}"),
        }
    }

    /// "`n` unread".
    pub fn unread_count(&self, n: usize) -> String {
        match self.lang {
            Lang::De => format!("{n} ungelesen"),
            Lang::En => format!("{n} unread"),
        }
    }

    /// "Call ended. N minutes", as the Windows client writes it into the conversation.
    pub fn call_ended_line(&self, minutes: u64) -> String {
        match (self.lang, minutes) {
            (Lang::De, 1) => "Anruf beendet. 1 Minute".into(),
            (Lang::De, m) => format!("Anruf beendet. {m} Minuten"),
            (Lang::En, 1) => "Call ended. 1 minute".into(),
            (Lang::En, m) => format!("Call ended. {m} minutes"),
        }
    }

    /// The status change alert of a tagged contact.
    pub fn now_available(&self, who: &str) -> String {
        match self.lang {
            Lang::De => format!("{who} ist jetzt verfügbar."),
            Lang::En => format!("{who} is now available."),
        }
    }

    /// "`who` is typing …".
    pub fn is_typing(&self, who: &str) -> String {
        match self.lang {
            Lang::De => format!("{who} schreibt …"),
            Lang::En => format!("{who} is typing …"),
        }
    }

    /// The trust question for a server `host` outside the user's domain, named by `named_by`.
    pub fn trust_body(
        &self,
        host: &str,
        user_domain: &str,
        named_by: &str,
        domain: &str,
    ) -> String {
        match self.lang {
            Lang::De => format!("Der Server {host} gehört nicht zu Ihrer SIP-Domäne {user_domain}. Er wurde von {named_by} über eine geprüfte HTTPS-Verbindung genannt. Wenn Sie {domain} vertrauen, geht Ihre Anmeldung (und das Kennwort) an genau diesen Server; die Entscheidung wird gespeichert."),
            Lang::En => format!("The server {host} is not in your SIP domain {user_domain}. It was named by {named_by} over a verified HTTPS connection. If you trust {domain}, your sign-in (and password) goes to exactly this server; the decision is remembered."),
        }
    }

    /// The trust question for a web service the own sign-in server named in its provisioning.
    pub fn trust_body_provisioning(&self, host: &str, user_domain: &str, service: &str) -> String {
        match self.lang {
            Lang::De => format!("Der Server {host} gehört nicht zu Ihrer SIP-Domäne {user_domain}. Ihr Anmeldeserver hat ihn nach der Anmeldung als {service} genannt. Wenn Sie ihm vertrauen, geht Ihre Anmeldung (und das Kennwort) an genau diesen Server; die Entscheidung wird gespeichert. Ohne Ihre Zustimmung bleibt dieser Dienst aus."),
            Lang::En => format!("The server {host} is not in your SIP domain {user_domain}. Your sign-in server named it after the sign-in as {service}. If you trust it, your sign-in (and password) goes to exactly this server; the decision is remembered. Without your consent this service stays off."),
        }
    }

    /// The trust question for an Exchange address that contacts published in their presence.
    /// The connection's state while reconnecting: the next attempt and why it was lost.
    pub fn reconnecting_status(&self, why: &str, in_secs: u64) -> String {
        match self.lang {
            Lang::De => format!(
                "{} (nächster Versuch in {in_secs} s) – {why}",
                self.status_reconnecting
            ),
            Lang::En => format!(
                "{} (next attempt in {in_secs} s) – {why}",
                self.status_reconnecting
            ),
        }
    }

    /// The trust question for an Exchange server named in contacts' presence.
    pub fn trust_body_presence(&self, host: &str, user_domain: &str, domain: &str) -> String {
        match self.lang {
            Lang::De => format!("Ihre Kontakte nennen in ihrer Präsenz den Exchange-Server {host} für Fotos. Er gehört nicht zu Ihrer SIP-Domäne {user_domain}. Wenn Sie {domain} vertrauen, geht Ihre Windows-Anmeldung an genau diesen Server, um Fotos, Kalender und Verlauf zu holen; die Entscheidung wird gespeichert."),
            Lang::En => format!("Your contacts name the Exchange server {host} for photos in their presence. It is not in your SIP domain {user_domain}. If you trust {domain}, your Windows sign-in goes to exactly this server to get photos, calendar and history; the decision is remembered."),
        }
    }

    /// The question about the UCWA password grant (issue #350).
    pub fn grant_body(&self, host: &str) -> String {
        match self.lang {
            Lang::De => format!("Die Windows-Anmeldung beim Tokendienst {host} ist fehlgeschlagen. Kontaktfotos lassen sich dort auch mit Ihrem Kennwort holen; dafür geht Ihr Kennwort (über die geprüfte HTTPS-Verbindung) an genau diesen Server. Die Zustimmung wird für dieses Konto gespeichert; ohne sie gibt es diese Fotos nicht."),
            Lang::En => format!("The Windows sign-in at the token service {host} failed. Contact photos can be fetched there with your password too; for that your password goes (over the verified HTTPS connection) to exactly this server. A yes is remembered for this account; without it these photos are not shown."),
        }
    }

    /// "Trust `domain`".
    pub fn trust_yes(&self, domain: &str) -> String {
        match self.lang {
            Lang::De => format!("{domain} vertrauen"),
            Lang::En => format!("Trust {domain}"),
        }
    }

    /// "Write to `who` …".
    pub fn write_to(&self, who: &str) -> String {
        match self.lang {
            Lang::De => format!("Nachricht an {who} schreiben …"),
            Lang::En => format!("Write to {who} …"),
        }
    }
}
