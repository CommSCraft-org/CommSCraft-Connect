//! Exchange: contacts through UCS, the calendar and the EWS calls behind them.

use super::*;

/// `/contact add|remove|move …`: a change of the list; an entry's other values stay as they are.
/// An operation on the contact list in Exchange (EX-04) at the user's EWS URL, with NTLM.
pub(crate) fn ucs_call(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    settings: &commscraft_ews::UserSettings,
    op: &commscraft_ews::ucs::UcsOp,
    verbose: bool,
) -> Result<String, String> {
    let body = commscraft_ews::ucs::ucs_request(op).map_err(|e| format!("{e:?}"))?;
    let action = op.soap_action();
    ews_call(
        engine,
        tls,
        trust,
        settings,
        (op.name(), &action),
        &body,
        verbose,
    )
}

/// The contact list from Exchange (shared `client::exchange::contact_list`).
pub(crate) fn exchange_contact_list(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    settings: &commscraft_ews::UserSettings,
    verbose: bool,
) -> Result<(ContactList, UcsIds), String> {
    use commscraft_ews::ucs::{parse_im_item_list, UcsOp};
    let text = ucs_call(engine, tls, trust, settings, &UcsOp::GetList, verbose)?;
    let l = parse_im_item_list(&text).map_err(|e| format!("{e:?}"))?;
    Ok(commscraft_client::exchange::contact_list_of(&l))
}

/// Function 16: the calendar state to publish – free/busy blocks, the ongoing meeting and the
/// working hours from GetUserAvailability, the automatic replies from GetUserOofSettings
/// (O-EX-1/O-EX-2, OB-13/OB-14). One of the two may fail; then its part stays empty. What the
/// server's calendar settings disable is neither read nor published (an empty calendar removes
/// earlier publications).
pub(crate) fn exchange_calendar(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    settings: &commscraft_ews::UserSettings,
    policy: &commscraft_provisioning::CalendarPolicy,
    verbose: bool,
) -> Result<commscraft_presence::calendar::Calendar, String> {
    use commscraft_ews::calendar as cal;
    let mailbox = engine.aor().trim_start_matches("sip:").to_ascii_lowercase();
    let t = now();
    let (start, end) = cal::window(t);
    let availability = if policy.disable_calendar {
        None
    } else {
        let request =
            cal::availability_request(&mailbox, start, end).map_err(|e| format!("{e:?}"))?;
        Some(
            ews_call(
                engine,
                tls,
                trust,
                settings,
                ("GetUserAvailability", cal::GET_USER_AVAILABILITY_ACTION),
                &request,
                verbose,
            )
            .and_then(|x| cal::parse_availability(&x, start).map_err(|e| format!("{e:?}"))),
        )
    };
    let oof = if policy.disable_oof_note {
        None
    } else {
        let request = cal::oof_request(&mailbox).map_err(|e| format!("{e:?}"))?;
        Some(
            ews_call(
                engine,
                tls,
                trust,
                settings,
                ("GetUserOofSettings", cal::GET_USER_OOF_SETTINGS_ACTION),
                &request,
                verbose,
            )
            .and_then(|x| cal::parse_oof(&x).map_err(|e| format!("{e:?}"))),
        )
    };
    if let (Some(Err(a)), Some(Err(o))) = (&availability, &oof) {
        return Err(format!("{a}; {o}"));
    }
    let availability = match availability {
        Some(Err(e)) => {
            println!("* free/busy not read from Exchange: {e}");
            None
        }
        a => a.and_then(Result::ok),
    };
    let oof = match oof {
        Some(Err(e)) => {
            println!("* automatic replies not read from Exchange: {e}");
            None
        }
        o => o.and_then(Result::ok),
    };
    let c = commscraft_client::exchange::presence_calendar(
        &mailbox,
        availability.as_ref(),
        oof.as_ref(),
        policy,
        t,
    );
    if verbose {
        if let Some(a) = &availability {
            println!(
                "  calendar: {} blocks, {} events{}",
                a.slots.len(),
                a.events.len(),
                if c.meeting.is_some() {
                    ", in a meeting now"
                } else {
                    ""
                }
            );
        }
    }
    Ok(c)
}

/// One EWS operation `(name, soapAction)` at the user's EWS URL, with NTLM; the answer's text
/// (a SOAP fault comes with 500).
fn ews_call(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    settings: &commscraft_ews::UserSettings,
    (name, action): (&str, &str),
    body: &str,
    verbose: bool,
) -> Result<String, String> {
    let aor = engine.aor().to_string();
    let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| engine.http_ntlm(n, c, now(), cert);
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    commscraft_client::exchange::ews_call(
        tls,
        trust,
        &aor,
        settings,
        (name, action),
        body,
        &user_agent(),
        &mut ntlm,
        &mut log,
    )
}

/// Function 49: a participant of a conversation for its history entry – a SIP address without
/// parameters (not a conference focus) becomes a recipient once.
pub(crate) fn transcript_participant(
    t: &mut commscraft_ews::history::Conversation,
    uri: &str,
    name: Option<&str>,
) {
    let Some(address) = uri.strip_prefix("sip:").filter(|a| !a.contains(';')) else {
        return;
    };
    t.add_participant(commscraft_ews::history::Participant {
        name: name
            .filter(|n| !n.is_empty())
            .unwrap_or(address)
            .to_string(),
        address: address.to_string(),
    });
}

/// Function 49: saves a finished conversation (shared `client::exchange::save_conversation`).
pub(crate) fn save_conversation(
    engine: &mut commscraft_session::Engine<OsRandom>,
    tls: &TlsClient,
    trust: &Trust,
    settings: &commscraft_ews::UserSettings,
    t: &commscraft_ews::history::Conversation,
    verbose: bool,
) -> Result<(), String> {
    let aor = engine.aor().to_string();
    let mut ntlm = |n: &[u8], c: &[u8], cert: Option<&[u8]>| engine.http_ntlm(n, c, now(), cert);
    let mut log = |l: &str| {
        if verbose {
            println!("{l}");
        }
    };
    commscraft_client::exchange::save_conversation(
        tls,
        trust,
        &aor,
        settings,
        t,
        &user_agent(),
        &mut ntlm,
        &mut log,
    )
}
