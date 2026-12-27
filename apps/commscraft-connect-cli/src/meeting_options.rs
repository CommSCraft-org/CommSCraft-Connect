//! The words of `/meeting` options: admission, who presents, and their names.

pub(crate) const MEETING_OPTIONS: &str = "OPTIONS: open|closed|anonymous, promote none|company|everyone, locked, presenter sip:URI, attendee sip:URI";

/// Meeting options before the subject of /schedule and /changemeeting (PV-15): admission policy,
/// automatic promotion, locked, invitees with role. The first
/// word that is no option starts the subject; a malformed option or an empty subject is `None`.
pub(crate) fn meeting_words(
    words: &[&str],
) -> Option<(
    commscraft_conf::schedule::Admission,
    commscraft_conf::schedule::Extras,
    String,
)> {
    use commscraft_conf::schedule::{Admission, Extras};
    let mut admission = Admission::OpenAuthenticated;
    let mut x = Extras::default();
    let mut i = 0;
    loop {
        match (words.get(i).copied(), words.get(i + 1).copied()) {
            (Some(w @ ("open" | "closed" | "anonymous")), _) => {
                admission = Admission::parse(&admission_word(w))?;
                i += 1;
            }
            (Some("promote"), Some(p)) => {
                x.autopromote = Some(promote_value(p)?);
                i += 2;
            }
            (Some("locked"), _) => {
                x.locked = Some(true);
                i += 1;
            }
            (Some(r @ ("presenter" | "attendee")), Some(u)) if u.starts_with("sip:") => {
                x.users.push((u.to_string(), r == "presenter"));
                i += 2;
            }
            (Some("promote" | "phone" | "presenter" | "attendee"), _) => return None,
            _ => break,
        }
    }
    let subject = words.get(i..)?.join(" ");
    (!subject.is_empty()).then_some((admission, x, subject))
}

/// `open`/`closed`/`anonymous` as admission policy names (CB-42).
pub(crate) fn admission_word(w: &str) -> String {
    match w {
        "open" => "openAuthenticated".into(),
        "closed" => "closedAuthenticated".into(),
        other => other.into(),
    }
}

/// Automatic promotion by name (CB-42, [MS-CONFBAS] §2.2.2.3).
pub(crate) fn promote_value(w: &str) -> Option<u32> {
    match w {
        "none" => Some(0),
        "company" => Some(commscraft_conf::AUTOPROMOTE_COMPANY),
        "everyone" => Some(commscraft_conf::AUTOPROMOTE_EVERYONE),
        _ => None,
    }
}

pub(crate) fn promote_name(v: u32) -> &'static str {
    if v & commscraft_conf::AUTOPROMOTE_EVERYONE != 0 {
        "everyone"
    } else if v & commscraft_conf::AUTOPROMOTE_COMPANY != 0 {
        "people from the company"
    } else {
        "nobody"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PV-15: options before the subject; the first other word starts the subject.
    #[test]
    fn meeting_option_words() {
        use commscraft_conf::schedule::Admission;
        let w: Vec<&str> = "closed promote company locked presenter sip:bob@contoso.com attendee sip:carol@contoso.com Plan for open questions".split(' ').collect();
        let (a, x, subject) = meeting_words(&w).unwrap();
        assert_eq!(a, Admission::ClosedAuthenticated);
        assert_eq!(x.autopromote, Some(commscraft_conf::AUTOPROMOTE_COMPANY));
        assert_eq!(x.locked, Some(true));
        assert_eq!(x.users.len(), 2);
        assert_eq!(subject, "Plan for open questions");
        assert!(meeting_words(&["promote", "boss", "Plan"]).is_none());
        assert!(meeting_words(&["presenter", "bob", "Plan"]).is_none());
        assert!(meeting_words(&["open"]).is_none());
        assert_eq!(
            meeting_words(&["Plan"]).unwrap().0,
            Admission::OpenAuthenticated
        );
    }
}
