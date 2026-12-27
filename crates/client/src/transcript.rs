//! The transcript of a call's live captions (owner decisions of 2026-12-01): only with the
//! consent of all participants. Asking is a chat message into the call's conversation; every
//! other participant answers "ja TAG"/"yes TAG" (TAG: the request's random tag, so an ordinary
//! "ja" or an answer to an earlier request is no consent; issue #481) or "nein"/"no"; the
//! transcript runs only while all
//! present participants agreed; someone joining later pauses it until they agree; "nein" before
//! the start ends the request, "stopp"/"stop" from any participant ends the transcript and
//! discards what was written. The captions of all speakers – the others and the own microphone – go with
//! time and speaker to a text file in `Documents/CommSCraft-Connect`.
//!
//! [`Consent`] is the state machine (no I/O); [`Writer`] the file.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The request posted into the chat (German and English: the others may use either). Agreeing
/// takes the request's tag (issue #481); declining and stopping need the word alone.
pub fn request_text(me: &str, tag: &str) -> String {
    format!(
        "{me} möchte eine Mitschrift dieses Gesprächs anlegen (die Live-Untertitel aller Sprecher, nur auf dem eigenen Gerät gespeichert). Zum Zustimmen bitte „ja {tag}“ schreiben, zum Ablehnen „nein“; „stopp“ beendet sie jederzeit. / {me} would like to keep a transcript of this conversation (the live captions of all speakers, stored on their own device only). To agree please reply \"yes {tag}\", to decline \"no\"; \"stop\" ends it at any time."
    )
}

/// In a meeting the consent is asked with a poll (owner request of 2026-12-03, I-23): its
/// question and choices (German and English), and a short note into the chat. The question
/// starts with [`poll_marker`], so only this request's poll is taken for the answer (issue #381).
pub fn poll_question(me: &str, tag: &str) -> String {
    format!("{}: Darf {me} dieses Meeting mitschreiben? / Transcript: may {me} keep a transcript of this meeting?", poll_marker(tag))
}

/// The start of a request's poll question: the word and the request's random tag.
pub fn poll_marker(tag: &str) -> String {
    format!("Mitschrift [{tag}]")
}

/// A new random tag for a request (8 hex digits): in the poll's question and in every chat
/// consent (issues #381, #481); `None` when the system has no randomness, then nothing is asked.
pub fn request_tag() -> Option<String> {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).ok()?;
    Some(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Whether a poll's question (as the server reports it) is the one asked with `tag`: it starts
/// with the marker, spacing aside.
pub fn is_our_poll(question: &str, tag: &str) -> bool {
    let squeeze = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    squeeze(question).starts_with(&poll_marker(tag))
}

/// The poll's choices.
pub fn poll_choices() -> Vec<String> {
    vec!["Ja / Yes".into(), "Nein / No".into()]
}

/// The chat note asking everyone to vote (`me`: the requester).
pub fn poll_note(me: &str) -> String {
    format!(
        "{me} möchte eine Mitschrift anlegen – bitte in der Umfrage abstimmen; sie beginnt erst, wenn alle mit Ja gestimmt haben. / {me} would like to keep a transcript – please vote in the poll; it starts only when everyone voted yes."
    )
}

/// Who declined or stopped when it was the poll (no name: polls count votes only).
pub const BY_POLL: &str = "Umfrage / poll";

/// Said when everyone agreed.
pub fn started_text() -> &'static str {
    "Alle haben zugestimmt: die Mitschrift läuft. / Everyone agreed: the transcript is running."
}

/// Said when the transcript ended.
pub fn ended_text() -> &'static str {
    "Die Mitschrift ist beendet. / The transcript has ended."
}

/// Said when the transcript was ended and deleted.
pub fn discarded_text() -> &'static str {
    "Die Mitschrift wurde beendet und verworfen. / The transcript was ended and discarded."
}

/// Said instead of [`discarded_text`] when the file could not be deleted (issue #384).
pub fn discard_failed_text() -> &'static str {
    "Die Mitschrift wurde beendet, konnte aber nicht gelöscht werden; die Datei wird von Hand gelöscht. / The transcript was ended but could not be deleted; the file will be deleted by hand."
}

/// Said when writing failed and the transcript ended (issue #385).
pub fn failed_text() -> &'static str {
    "Die Mitschrift wurde wegen eines Schreibfehlers beendet. / The transcript ended because it could not be written."
}

/// The most a transcript file grows to (issue #385): far more than a day of captions; past it
/// the transcript ends.
pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// What an answer in the chat means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Agreed.
    Yes,
    /// Declined.
    No,
    /// Stop the transcript and discard it.
    Stop,
}

/// The answer in a chat message to the request with `tag` (case and punctuation ignored). Only
/// the words the request asks for count, no "ok" or single letters (issue #383). Agreeing is
/// the word and the tag and nothing else ("ja 1a2b3c4d"): an ordinary "ja" in the conversation,
/// or one meant for an earlier request, is no consent (issue #481). Declining and stopping are
/// the word alone or with the tag – withdrawing stays easy.
pub fn answer(text: &str, tag: &str) -> Option<Answer> {
    let words: Vec<String> = text
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase()
        })
        .filter(|w| !w.is_empty())
        .take(3)
        .collect();
    let (word, tagged) = match words.as_slice() {
        [w] => (w, false),
        [w, t] if !tag.is_empty() && t.eq_ignore_ascii_case(tag) => (w, true),
        _ => return None,
    };
    match word.as_str() {
        "ja" | "yes" if tagged => Some(Answer::Yes),
        "nein" | "no" => Some(Answer::No),
        "stopp" | "stop" => Some(Answer::Stop),
        _ => None,
    }
}

/// Whether a participant's address names one person: `user@host`, host a DNS name, not the
/// anonymous identity (RFC 3323 §4.1.1.3). Others – a phone number, an empty or anonymous
/// entry – can never agree, and while one is present no transcript starts or resumes, since
/// neither the chat nor a poll's count can show that they agreed (issue #481).
pub fn identified(uri: &str) -> bool {
    let n = norm(uri);
    let Some((user, host)) = n.split_once('@') else {
        return false;
    };
    !user.is_empty()
        && !host.is_empty()
        && !host.contains('@')
        && host != "anonymous.invalid"
        && user != "anonymous"
        && !n.chars().any(|c| c.is_whitespace() || c.is_control())
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
}

/// Where the consent stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// Waiting for answers: who has not agreed yet.
    Asking {
        /// Who has not agreed.
        missing: BTreeSet<String>,
    },
    /// Everyone present agreed: writing.
    Recording,
    /// Someone present has not agreed (joined later).
    Paused {
        /// Who has not agreed.
        missing: BTreeSet<String>,
    },
    /// Over: declined, stopped (discard) or ended by us.
    Declined {
        /// Who declined.
        by: String,
    },
    /// Someone stopped it.
    Stopped {
        /// Who stopped it.
        by: String,
    },
    /// We ended it.
    Ended,
}

/// The consent of a call's participants to one request (its tag).
#[derive(Debug, Clone)]
pub struct Consent {
    tag: String,
    present: BTreeSet<String>,
    /// Everybody present at some time since the request (they may have voted).
    ever: BTreeSet<String>,
    agreed: BTreeSet<String>,
    state: State,
}

/// What a change means for the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Start (or resume) writing.
    Start,
    /// Stop writing for now (someone has not agreed).
    Pause,
    /// Over; `discard`: delete what was written.
    End {
        /// Delete what was written.
        discard: bool,
    },
}

fn norm(uri: &str) -> String {
    uri.trim().trim_start_matches("sip:").to_ascii_lowercase()
}

impl Consent {
    /// Asks the `others` (the participants but us) with the request's `tag` ([`request_tag`]).
    pub fn new<'a>(tag: &str, others: impl IntoIterator<Item = &'a str>) -> Self {
        let present: BTreeSet<String> = others.into_iter().map(norm).collect();
        let state = State::Asking {
            missing: present.clone(),
        };
        Consent {
            tag: tag.to_ascii_lowercase(),
            ever: present.clone(),
            present,
            agreed: BTreeSet::new(),
            state,
        }
    }

    /// The request's tag (the chat request and its answers carry it).
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Where the consent stands.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Whether the transcript is being written.
    pub fn recording(&self) -> bool {
        self.state == State::Recording
    }

    /// Whether the transcript is over.
    pub fn over(&self) -> bool {
        matches!(
            self.state,
            State::Declined { .. } | State::Stopped { .. } | State::Ended
        )
    }

    fn missing(&self) -> BTreeSet<String> {
        self.present.difference(&self.agreed).cloned().collect()
    }

    /// Re-evaluates after a change of answers or participants. An unidentified participant is
    /// never in `agreed`, so it stays missing and nothing starts or resumes ([`identified`]).
    fn settle(&mut self) -> Option<Change> {
        if self.over() {
            return None;
        }
        let missing = self.missing();
        let was_recording = self.recording();
        let started = !matches!(self.state, State::Asking { .. });
        if missing.is_empty() && !self.present.is_empty() {
            self.state = State::Recording;
            (!was_recording).then_some(Change::Start)
        } else if started {
            self.state = State::Paused { missing };
            was_recording.then_some(Change::Pause)
        } else {
            self.state = State::Asking { missing };
            None
        }
    }

    /// A chat message from `from` (the sender the server reported; the caller passes none it
    /// has to guess). Declining and stopping count from everybody who took part since the
    /// request, agreeing from those present and identified (issues #386, #481).
    pub fn on_message(&mut self, from: &str, text: &str) -> Option<Change> {
        if self.over() || !identified(from) {
            return None;
        }
        let from = norm(from);
        let answer = answer(text, &self.tag)?;
        if answer != Answer::Yes && !self.ever.contains(&from) {
            return None;
        }
        match answer {
            Answer::Stop => {
                self.state = State::Stopped { by: from };
                Some(Change::End { discard: true })
            }
            Answer::No if matches!(self.state, State::Asking { .. }) => {
                self.state = State::Declined { by: from };
                Some(Change::End { discard: true })
            }
            // "No" once it runs: as stop (the person withdraws).
            Answer::No => {
                self.state = State::Stopped { by: from };
                Some(Change::End { discard: true })
            }
            Answer::Yes if self.present.contains(&from) => {
                self.agreed.insert(from);
                self.settle()
            }
            Answer::Yes => None,
        }
    }

    /// The poll's counts (I-23): any "no" ends it. A poll counts votes, not people (issue #380):
    /// it runs only once there are at least as many "yes" votes – our own not counted, `own_yes`
    /// – as people were present at any time since the request. Someone who voted and left still
    /// counts, so a present person who has not voted is never covered by their vote; a later
    /// joiner needs one more "yes". Someone who left without voting keeps it from starting: then
    /// the request has to be asked again. Votes stand for people only when every participant is
    /// identified: the poll covers identified participants only, so an unidentified one keeps
    /// it from starting (issue #481).
    pub fn on_poll(&mut self, yes: usize, no: usize, own_yes: bool) -> Option<Change> {
        if self.over() {
            return None;
        }
        if no > 0 {
            self.state = if matches!(self.state, State::Asking { .. }) {
                State::Declined { by: BY_POLL.into() }
            } else {
                State::Stopped { by: BY_POLL.into() }
            };
            return Some(Change::End { discard: true });
        }
        let yes = yes.saturating_sub(usize::from(own_yes));
        if yes >= self.ever.len() {
            let covered: Vec<String> = self
                .present
                .iter()
                .filter(|p| identified(p))
                .cloned()
                .collect();
            self.agreed.extend(covered);
        }
        self.settle()
    }

    /// The participants but us, as they are now.
    pub fn on_participants<'a>(
        &mut self,
        others: impl IntoIterator<Item = &'a str>,
    ) -> Option<Change> {
        self.present = others.into_iter().map(norm).collect();
        self.ever.extend(self.present.iter().cloned());
        self.settle()
    }

    /// We end it (switched off, call over): what was written stays.
    pub fn end(&mut self) -> Option<Change> {
        if self.over() {
            return None;
        }
        self.state = State::Ended;
        Some(Change::End { discard: false })
    }
}

/// `$XDG_DOCUMENTS_DIR/CommSCraft-Connect` (from `user-dirs.dirs`) or `~/Documents/CommSCraft-Connect`;
/// `COMMSCRAFT_TRANSCRIPT_DIR` for lab tests.
pub fn folder() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("COMMSCRAFT_TRANSCRIPT_DIR") {
        return Some(PathBuf::from(d));
    }
    let home = crate::xdg::home()?;
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let docs = std::fs::read_to_string(config.join("user-dirs.dirs"))
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("XDG_DOCUMENTS_DIR="))
                .map(|v| {
                    v.trim_matches('"')
                        .replace("$HOME", &home.to_string_lossy())
                })
        })
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home.join("Documents"));
    Some(crate::xdg::subfolder(&docs))
}

/// The transcript file of one call.
pub struct Writer {
    /// The file.
    pub path: PathBuf,
    file: std::fs::File,
    written: u64,
}

/// "2026-12-01 14:05" style local time from Unix seconds and an offset.
fn stamp(at: u64, offset_s: i64, with_date: bool) -> String {
    let t = at as i64 + offset_s;
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    let (h, m, s) = (secs / 3600, secs % 3600 / 60, secs % 60);
    if !with_date {
        return format!("{h:02}:{m:02}:{s:02}");
    }
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{m:02}")
}

/// A file name part from a title: letters, digits, "-" and "_" only.
fn safe(title: &str) -> String {
    let s: String = title
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(60)
        .collect();
    s.trim_matches('-').to_string()
}

impl Writer {
    /// Opens a new transcript in `dir` for a call with `title` started at `at`. A folder made
    /// here is private on Unix (0700; on Windows it has the access list of the folder above,
    /// as a folder the user picked keeps its own); the file is always private (0600, on
    /// Windows the protected access list), new and never followed through a symbolic link
    /// (issue #379).
    pub fn create(dir: &Path, title: &str, at: u64, offset_s: i64) -> std::io::Result<Self> {
        crate::private_file::make_dirs(dir)?;
        let when = stamp(at, offset_s, true).replace([' ', ':'], "-");
        let base = format!("Mitschrift-{when}-{}", safe(title));
        let mut path = dir.join(format!("{base}.txt"));
        let mut n = 2;
        while path.exists() {
            path = dir.join(format!("{base}-{n}.txt"));
            n += 1;
        }
        let mut file = crate::private_file::create_new(&path)?;
        let head = format!(
            "Mitschrift (Live-Untertitel, auf diesem Gerät erzeugt) – {title} – {}\n\n",
            stamp(at, offset_s, true)
        );
        file.write_all(head.as_bytes())?;
        Ok(Writer {
            path,
            file,
            written: head.len() as u64,
        })
    }

    /// One caption line.
    pub fn line(
        &mut self,
        at: u64,
        offset_s: i64,
        speaker: &str,
        text: &str,
    ) -> std::io::Result<()> {
        let clean = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
                .trim()
                .to_string()
        };
        let line = format!(
            "[{}] {}: {}\n",
            stamp(at, offset_s, false),
            clean(speaker),
            clean(text)
        );
        let after = self.written.saturating_add(line.len() as u64);
        if after > MAX_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "the transcript reached its size limit",
            ));
        }
        self.file.write_all(line.as_bytes())?;
        self.written = after;
        self.file.flush()
    }

    /// Ends the file; `discard` deletes it.
    pub fn finish(self, discard: bool) -> std::io::Result<Option<PathBuf>> {
        drop(self.file);
        if discard {
            std::fs::remove_file(&self.path)?;
            Ok(None)
        } else {
            Ok(Some(self.path))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The request tag of the tests.
    pub(super) const T: &str = "1a2b3c4d";

    #[test]
    fn answers() {
        assert_eq!(answer(" Ja 1a2b3c4d! ", T), Some(Answer::Yes));
        assert_eq!(answer("yes 1A2B3C4D.", T), Some(Answer::Yes));
        assert_eq!(answer("Nein", T), Some(Answer::No));
        assert_eq!(answer("nein 1a2b3c4d", T), Some(Answer::No));
        assert_eq!(answer("STOPP", T), Some(Answer::Stop));
        assert_eq!(
            answer("ja, aber nur kurz", T),
            None,
            "only the word alone counts"
        );
        assert_eq!(answer("Hallo", T), None);
        // Ordinary replies are no consent (issue #383).
        for w in ["ok", "OK!", "j", "y", "n", "einverstanden"] {
            assert_eq!(answer(w, T), None, "{w}");
        }
    }

    /// Issue #481: agreeing needs this request's tag – an ordinary "ja", an answer with another
    /// request's tag or with more words is no consent; declining and stopping need no tag.
    #[test]
    fn agreeing_is_bound_to_the_request() {
        for w in [
            "ja",
            "Yes!",
            "ja 00000000",
            "yes 1a2b3c4d bitte",
            "1a2b3c4d",
            "ja1a2b3c4d",
        ] {
            assert_eq!(answer(w, T), None, "{w}");
        }
        assert_eq!(answer("stop 00000000", T), None, "a wrong tag is no answer");
        assert_eq!(answer("ja", ""), None, "no tag, no consent");
        let mut c = Consent::new(T, ["sip:anna@b.invalid"]);
        assert_eq!(c.on_message("sip:anna@b.invalid", "ja"), None);
        assert_eq!(c.on_message("sip:anna@b.invalid", "yes 99999999"), None);
        assert!(!c.recording());
        // A new request has a new tag: the answer to the earlier one does not carry over.
        let mut d = Consent::new("99999999", ["sip:anna@b.invalid"]);
        assert_eq!(c.tag(), T);
        assert_eq!(d.on_message("sip:anna@b.invalid", "ja 1a2b3c4d"), None);
        assert_eq!(
            d.on_message("sip:anna@b.invalid", "ja 99999999"),
            Some(Change::Start)
        );
        // Withdrawal stays easy: "nein" alone stops the running transcript.
        assert_eq!(
            d.on_message("sip:anna@b.invalid", "nein"),
            Some(Change::End { discard: true })
        );
    }

    /// Issue #481: someone without an identity (a phone number, an empty or anonymous entry)
    /// can neither agree nor be covered, so nothing starts or resumes while they are present;
    /// once they leave the others' consent counts again.
    #[test]
    fn incomplete_participants_keep_it_from_starting() {
        assert!(identified("sip:Anna@b.invalid"));
        for u in [
            "",
            "tel:+4930123456",
            "sip:+4930123456",
            "sip:anonymous@anonymous.invalid",
            "sip:anonymous@b.invalid",
            "sip:@b.invalid",
            "sip:a@",
            "sip:a b@c.invalid",
            "sip:a@b@c.invalid",
            "sip:a@b.invalid;x",
        ] {
            assert!(!identified(u), "{u:?}");
        }
        let mut c = Consent::new(T, ["sip:anna@b.invalid", "tel:+4930123456"]);
        assert_eq!(c.on_message("sip:anna@b.invalid", "ja 1a2b3c4d"), None);
        assert_eq!(c.on_message("tel:+4930123456", "ja 1a2b3c4d"), None);
        assert!(
            matches!(c.state(), State::Asking { missing } if missing.contains("tel:+4930123456"))
        );
        // The poll does not cover them either, however many votes it has.
        assert_eq!(c.on_poll(9, 0, false), None);
        assert!(!c.recording());
        assert_eq!(
            c.on_participants(["sip:anna@b.invalid"]),
            Some(Change::Start)
        );
        // An anonymous participant joining pauses it; two of them are not one person.
        assert_eq!(
            c.on_participants(["sip:anna@b.invalid", "sip:anonymous@anonymous.invalid"]),
            Some(Change::Pause)
        );
        assert_eq!(
            c.on_message("sip:anonymous@anonymous.invalid", "ja 1a2b3c4d"),
            None
        );
        assert_eq!(c.on_poll(9, 0, false), None);
        assert!(!c.recording());
        // An empty entry likewise.
        let mut d = Consent::new(T, ["sip:anna@b.invalid", ""]);
        assert_eq!(d.on_message("sip:anna@b.invalid", "ja 1a2b3c4d"), None);
        assert_eq!(d.on_message("", "ja 1a2b3c4d"), None);
        assert!(!d.recording());
    }

    /// Only someone who took part may decline or stop (issue #386).
    #[test]
    fn only_participants_stop() {
        let mut c = Consent::new(T, ["sip:anna@b.invalid"]);
        assert_eq!(c.on_message("sip:eve@b.invalid", "stopp"), None);
        assert_eq!(c.on_message("sip:eve@b.invalid", "nein"), None);
        assert!(!c.over());
        assert_eq!(
            c.on_message("sip:anna@b.invalid", "ja 1a2b3c4d"),
            Some(Change::Start)
        );
        // Lena joins and leaves again: she may still withdraw.
        c.on_participants(["sip:anna@b.invalid", "sip:lena@b.invalid"]);
        c.on_message("sip:lena@b.invalid", "ja 1a2b3c4d");
        c.on_participants(["sip:anna@b.invalid"]);
        assert_eq!(
            c.on_message("sip:lena@b.invalid", "stop"),
            Some(Change::End { discard: true })
        );
    }

    /// Only the poll of this request is ours (issue #381).
    #[test]
    fn the_poll_is_found_by_its_tag() {
        let tag = request_tag().unwrap();
        assert_eq!(tag.len(), 8);
        let q = poll_question("Anna", &tag);
        assert!(is_our_poll(&q, &tag));
        assert!(is_our_poll(&q.replace(' ', "  "), &tag));
        assert!(!is_our_poll("Mitschrift: wer schreibt?", &tag));
        assert!(!is_our_poll(&poll_question("Anna", "00000000"), &tag));
    }

    /// All must agree; a later joiner pauses; "stopp" ends and discards.
    #[test]
    fn consent_of_all() {
        let mut c = Consent::new(T, ["sip:Anna@b.invalid", "sip:tim@b.invalid"]);
        assert_eq!(c.on_message("sip:anna@b.invalid", "ja 1a2b3c4d"), None);
        assert!(matches!(c.state(), State::Asking { missing } if missing.len() == 1));
        // Someone not asked agreeing does not count.
        assert_eq!(c.on_message("sip:eve@b.invalid", "ja 1a2b3c4d"), None);
        assert_eq!(
            c.on_message("sip:tim@b.invalid", "yes 1a2b3c4d"),
            Some(Change::Start)
        );
        assert!(c.recording());
        // Lena joins: paused until she agrees.
        assert_eq!(
            c.on_participants([
                "sip:anna@b.invalid",
                "sip:tim@b.invalid",
                "sip:lena@b.invalid"
            ]),
            Some(Change::Pause)
        );
        assert!(
            matches!(c.state(), State::Paused { missing } if missing.contains("lena@b.invalid"))
        );
        assert_eq!(
            c.on_message("sip:lena@b.invalid", "Ja 1a2b3c4d"),
            Some(Change::Start)
        );
        // Lena leaves: still recording.
        assert_eq!(
            c.on_participants(["sip:anna@b.invalid", "sip:tim@b.invalid"]),
            None
        );
        assert!(c.recording());
        assert_eq!(
            c.on_message("sip:tim@b.invalid", "stopp"),
            Some(Change::End { discard: true })
        );
        assert!(matches!(c.state(), State::Stopped { by } if by == "tim@b.invalid"));
        assert_eq!(
            c.on_message("sip:tim@b.invalid", "ja 1a2b3c4d"),
            None,
            "over"
        );
    }

    #[test]
    fn declined_and_ended() {
        let mut c = Consent::new(T, ["sip:anna@b.invalid"]);
        assert_eq!(
            c.on_message("sip:anna@b.invalid", "nein"),
            Some(Change::End { discard: true })
        );
        assert!(c.over());
        let mut c = Consent::new(T, ["sip:anna@b.invalid"]);
        c.on_message("sip:anna@b.invalid", "ja 1a2b3c4d");
        assert_eq!(c.end(), Some(Change::End { discard: false }));
        assert_eq!(c.end(), None);
    }

    #[cfg(unix)]
    #[test]
    fn writer() {
        let dir = std::env::temp_dir().join(format!("cc-transcript-{}", std::process::id()));
        // 2026-12-01 13:05:09 UTC, shown at UTC+1.
        let at = 1_796_130_309;
        let mut w = Writer::create(&dir, "Anna Weber / Budget", at, 3600).unwrap();
        assert!(w
            .path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("Mitschrift-2026-12-01-14-05-Anna-Weber---Budget"));
        w.line(at, 3600, "Anna Weber", "Guten Morgen\nzusammen")
            .unwrap();
        w.line(at + 5, 3600, "ich", "Morgen!").unwrap();
        let path = w.finish(false).unwrap().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("[14:05:09] Anna Weber: Guten Morgen zusammen"));
        assert!(text.contains("[14:05:14] ich: Morgen!"));
        // Private file in a private folder (issue #379).
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir), 0o700);
        let w2 = Writer::create(&dir, "Anna Weber / Budget", at, 3600).unwrap();
        assert!(w2.path.to_string_lossy().ends_with("-2.txt"));
        assert_eq!(w2.finish(true).unwrap(), None);
        // The size limit ends writing (issue #385).
        let mut w3 = Writer::create(&dir, "Limit", at, 0).unwrap();
        w3.written = MAX_BYTES - 10;
        let e = w3.line(at, 0, "Anna", "zu lang für den Rest").unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::StorageFull);
        let _ = w3.finish(true);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod poll_tests {
    use super::tests::T;
    use super::*;

    /// I-23: the poll decides – all yes starts, one no ends, a later joiner pauses until one
    /// more yes comes.
    #[test]
    fn the_poll_decides_the_consent() {
        let mut c = Consent::new(T, ["sip:a@x", "sip:b@x"]);
        assert_eq!(c.on_poll(1, 0, false), None);
        assert!(matches!(c.state(), State::Asking { .. }));
        assert_eq!(c.on_poll(2, 0, false), Some(Change::Start));
        assert!(c.recording());
        assert_eq!(
            c.on_participants(["sip:a@x", "sip:b@x", "sip:c@x"]),
            Some(Change::Pause)
        );
        assert_eq!(c.on_poll(3, 0, false), Some(Change::Start));
        assert_eq!(c.on_poll(3, 1, false), Some(Change::End { discard: true }));
        assert_eq!(c.state(), &State::Stopped { by: BY_POLL.into() });
        // A no before the start declines.
        let mut d = Consent::new(T, ["sip:a@x"]);
        assert_eq!(d.on_poll(0, 1, false), Some(Change::End { discard: true }));
        assert!(matches!(d.state(), State::Declined { .. }));
        assert_eq!(d.on_poll(5, 0, false), None);
    }

    /// Issue #380: a vote of someone who left does not stand for someone who has not voted, and
    /// our own vote does not count.
    #[test]
    fn votes_are_not_people() {
        let mut c = Consent::new(T, ["sip:a@x", "sip:b@x"]);
        // a votes yes, then leaves; b has not voted.
        assert_eq!(c.on_poll(1, 0, false), None);
        assert_eq!(c.on_participants(["sip:b@x"]), None);
        assert_eq!(c.on_poll(1, 0, false), None);
        assert!(!c.recording());
        // Our own yes is no one else's.
        assert_eq!(c.on_poll(2, 0, true), None);
        assert_eq!(c.on_poll(2, 0, false), Some(Change::Start));
    }
}
