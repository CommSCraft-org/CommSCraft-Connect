//! The one-shot actions of the command line: IM, presence queries and publications, and contact
//! list edits.

use super::*;

/// `im`: a 1:1 IM session (OCS-UC09): INVITE, ACK, MESSAGE, show answers and typing for
/// `--wait` seconds, BYE. Plain text only.
pub(crate) fn im_actions(
    s: &mut Session,
    reg: &mut Registrar<OsRandom>,
    a: &Args,
    local_ip: std::net::IpAddr,
) -> Result<(), String> {
    let to = commscraft_presence::checked_sip_uri(
        a.to.as_deref().ok_or("im needs --to sip:user@domain")?,
    )
    .map_err(|_| "--to is not a usable SIP URI")?;
    let text = a.text.clone().ok_or("im needs --text")?;
    let mut invite = s.request("INVITE", &to);
    commscraft_im::invite_body(&mut invite, local_ip, false);
    reg.sign_request(&mut invite)
        .map_err(|e| format!("{e:?}"))?;
    println!("inviting {to} ...");
    let answer = s.transact_within(reg, &invite, 60)?;
    if answer.status_code() != Some(200) {
        let ack = commscraft_im::ack_for_failure(&invite, &answer);
        s.send_signed(reg, ack)?;
        println!(
            "the session was not accepted: {}",
            answer.status_code().unwrap_or(0)
        );
        return Ok(());
    }
    let mut dialog =
        Dialog::from_response(&invite, &answer).map_err(|e| format!("no usable dialog: {e:?}"))?;
    let invite_cseq = invite.cseq().ok().flatten().map_or(1, |c| c.number);
    let mut ack = commscraft_im::ack_for_2xx(&dialog, invite_cseq);
    s.complete(&mut ack);
    s.send_signed(reg, ack)?;
    if let Err(e) = commscraft_im::check_sdp(&answer.body) {
        println!("the peer answered with an unusable session description ({e:?}); ending");
    } else {
        let mut m = commscraft_im::message(&mut dialog, &text).map_err(|e| format!("{e:?}"))?;
        s.complete(&mut m);
        reg.sign_request(&mut m).map_err(|e| format!("{e:?}"))?;
        let r = s.transact(reg, &m)?;
        println!(
            "message: {}",
            if r.status_code() == Some(200) {
                "delivered".to_string()
            } else {
                format!("answer {}", r.status_code().unwrap_or(0))
            }
        );
        let until = now() + a.wait;
        while now() < until {
            let Some(req) = s.next_peer_request(reg, &dialog, until.saturating_sub(now()))? else {
                break;
            };
            let (incoming, answer) = commscraft_im::handle_request(&req);
            s.send_signed(reg, answer)?;
            match incoming {
                commscraft_im::Incoming::Text(t) => println!("{to}: {t}"),
                commscraft_im::Incoming::Formatted(spans) => {
                    println!(
                        "{to}: {}",
                        commscraft_im::printable(&commscraft_im::html::plain(&spans))
                    )
                }
                commscraft_im::Incoming::Typing(true) => println!("({to} is typing)"),
                commscraft_im::Incoming::Typing(false) => {}
                commscraft_im::Incoming::Bye => {
                    println!("{to} ended the conversation");
                    return Ok(());
                }
                commscraft_im::Incoming::Refused(code) => {
                    if s.verbose {
                        eprintln!(
                            "refused a {} with {code}",
                            req.method().unwrap_or("request")
                        );
                    }
                }
            }
        }
    }
    let mut bye = dialog.request("BYE");
    s.complete(&mut bye);
    reg.sign_request(&mut bye).map_err(|e| format!("{e:?}"))?;
    match s.transact(reg, &bye) {
        Ok(r) => println!("conversation ended ({})", r.status_code().unwrap_or(0)),
        Err(e) => eprintln!("ending the conversation: {e}"),
    }
    Ok(())
}

/// One one-time presence query (PR-17). `target` is the Request-URI: the own AOR or a pool
/// GRUU for a batch, the contact itself for a single SUBSCRIBE (`single`, To = contact).
fn query_presence(
    s: &mut Session,
    reg: &mut Registrar<OsRandom>,
    a: &Args,
    target: &str,
    uris: &[String],
    single: bool,
) -> Result<
    (
        Vec<commscraft_presence::ResourceState>,
        Vec<commscraft_presence::ContactPresence>,
    ),
    String,
> {
    use commscraft_presence as pres;
    let to = if single {
        target.to_string()
    } else {
        a.aor.clone()
    };
    let mut req = s.request("SUBSCRIBE", &to);
    if !single {
        // A pool GRUU (checked when parsed) as Request-URI, To stays the own AOR (§3.4.5.1.3.1).
        if let commscraft_sip_msg::StartLine::Request { uri, .. } = &mut req.start {
            *uri = target.to_string();
        }
        pres::batch_headers(&mut req, true);
    } else {
        pres::single_headers(&mut req, true);
    }
    let mut id = [0u8; 4];
    s.rng.fill(&mut id);
    req.body = pres::batch_body(
        &a.aor,
        uris,
        u32::from_be_bytes(id) & 0x7fff_ffff,
        false,
        &[],
    )
    .map_err(|e| format!("{e:?}"))?
    .into_bytes();
    reg.sign_request(&mut req).map_err(|e| format!("{e:?}"))?;
    let answer = s.transact(reg, &req)?;
    if answer.status_code() != Some(200) {
        println!(
            "presence query to {target}: answer {}",
            answer.status_code().unwrap_or(0)
        );
        return Ok((Vec::new(), Vec::new()));
    }
    if answer.body.is_empty() {
        println!("presence query to {target}: no document");
        return Ok((Vec::new(), Vec::new()));
    }
    match pres::parse_batch(&answer) {
        Ok(r) => Ok(r),
        Err(e) => {
            println!("presence query to {target}: unusable answer ({e:?})");
            Ok((Vec::new(), Vec::new()))
        }
    }
}

/// `presence`: contact list, presence of the contacts, optionally the own state (M2).
pub(crate) fn presence_actions(
    s: &mut Session,
    reg: &mut Registrar<OsRandom>,
    a: &Args,
) -> Result<(), String> {
    use commscraft_presence as pres;
    // Contact list (SIP-07): a real subscription, as in MS-PRES §4.14 and MS-SIP §3.7 – the
    // list comes piggybacked in the 200 OK or in the first NOTIFY; afterwards the subscription is
    // ended again (in-dialog SUBSCRIBE with Expires: 0, RFC 3265 §3.3.4).
    let mut req = s.request("SUBSCRIBE", &a.aor.clone());
    pres::contacts_headers(&mut req, false);
    reg.sign_request(&mut req).map_err(|e| format!("{e:?}"))?;
    let answer = s.transact(reg, &req)?;
    let mut document = None;
    let mut dialog = None;
    if answer.status_code() == Some(200) {
        if !answer.body.is_empty() {
            document = Some(answer.body.clone());
        }
        match Dialog::from_response(&req, &answer) {
            Ok(d) => dialog = Some(d),
            Err(e) => println!("contact list: no usable dialog ({e:?})"),
        }
    } else {
        println!("contact list: answer {}", answer.status_code().unwrap_or(0));
    }
    if let Some(d) = &dialog {
        if document.is_none() {
            if let Some(notify) = s.wait_peer_request(reg, d, 10)? {
                if !notify.body.is_empty() {
                    document = Some(notify.body.clone());
                }
            }
        }
    }
    if let Some(mut d) = dialog {
        let mut end = d.request("SUBSCRIBE");
        let via = s.via();
        end.headers.insert(
            0,
            commscraft_sip_msg::Header {
                name: "Via".into(),
                value: via,
            },
        );
        end.push_header("Max-Forwards", "70");
        end.push_header("Contact", &format!("<{}>", s.gruu));
        end.push_header("User-Agent", &user_agent());
        end.push_header("Event", "vnd-microsoft-roaming-contacts");
        end.push_header("Expires", "0");
        reg.sign_request(&mut end).map_err(|e| format!("{e:?}"))?;
        match s.transact(reg, &end) {
            Ok(r) => {
                if s.verbose {
                    eprintln!(
                        "contact list subscription ended ({})",
                        r.status_code().unwrap_or(0)
                    );
                }
            }
            Err(e) => eprintln!("ending the contact list subscription: {e}"),
        }
        // A final NOTIFY (subscription-state: terminated) may follow; it is answered if it comes.
        let _ = s.wait_peer_request(reg, &d, 2)?;
    }
    let list = match document {
        Some(body) => {
            let body = std::str::from_utf8(&body).map_err(|_| "contact list is not UTF-8")?;
            pres::parse_contact_list(body).map_err(|e| format!("contact list: {e:?}"))?
        }
        None => {
            println!("contact list: no document received");
            pres::ContactList::default()
        }
    };
    println!(
        "contact list: {} contacts in {} groups{}",
        list.contacts.len(),
        list.groups.len(),
        list.ucs_mode
            .as_deref()
            .map(|m| format!(" (unified contact store: {m})"))
            .unwrap_or_default()
    );
    if !list.skipped.is_empty() {
        println!(
            "  skipped {} entries with unusable URIs",
            list.skipped.len()
        );
    }

    // Presence of the contacts (PR-14, PR-17): one-time batch queries of at most MAX_BATCH to the
    // own AOR; contacts the server answers with "resubscribe" are asked again at the pool named
    // in poolFqdn (batch) or, without poolFqdn, one by one (§3.4.5.1.3.1, p. 102; §4.6).
    let uris: Vec<String> = list
        .contacts
        .iter()
        .map(|c| c.uri.clone())
        .take(a.max_contacts)
        .collect();
    let mut results: Vec<pres::ContactPresence> = Vec::new();
    let mut open_states: Vec<pres::ResourceState> = Vec::new();
    for chunk in uris.chunks(pres::MAX_BATCH) {
        let (states, contacts) = query_presence(s, reg, a, &a.aor.clone(), chunk, false)?;
        results.extend(contacts);
        open_states.extend(states.into_iter().filter(|st| st.state != "active"));
    }
    let mut pools: Vec<(String, Vec<String>)> = Vec::new();
    let mut singles: Vec<String> = Vec::new();
    let mut remaining: Vec<pres::ResourceState> = Vec::new();
    for st in open_states {
        if st.state != "resubscribe" {
            remaining.push(st);
            continue;
        }
        let Ok(uri) = pres::checked_sip_uri(&st.uri) else {
            continue;
        };
        match &st.pool_fqdn {
            Some(pool) => match pools.iter_mut().find(|(p, _)| p == pool) {
                Some((_, v)) => v.push(uri),
                None => pools.push((pool.clone(), vec![uri])),
            },
            None => singles.push(uri),
        }
    }
    for (pool, members) in &pools {
        if s.verbose {
            eprintln!("asking pool {pool} for {} contacts", members.len());
        }
        for chunk in members.chunks(pres::MAX_BATCH) {
            let (states, contacts) = query_presence(s, reg, a, pool, chunk, false)?;
            results.extend(contacts);
            remaining.extend(states.into_iter().filter(|st| st.state != "active"));
        }
    }
    for uri in &singles {
        let (states, contacts) = query_presence(s, reg, a, uri, std::slice::from_ref(uri), true)?;
        results.extend(contacts);
        remaining.extend(states.into_iter().filter(|st| st.state != "active"));
    }
    for c in &results {
        let name = list
            .contacts
            .iter()
            .find(|x| x.uri.eq_ignore_ascii_case(&c.uri))
            .map(|x| x.name.clone())
            .filter(|n| !n.is_empty())
            .or_else(|| c.display_name.clone())
            .unwrap_or_default();
        println!(
            "  {:<14} {:<40} {}{}",
            format!("{:?}", c.class()),
            c.uri,
            name,
            c.note
                .as_deref()
                .map(|n| format!("  \"{n}\""))
                .unwrap_or_default()
        );
    }
    for st in &remaining {
        println!(
            "  {:<14} {:<40} ({})",
            st.state,
            st.uri,
            st.reason.as_deref().unwrap_or("")
        );
    }

    // Own state (PR-11), only on request and scoped to this endpoint (PR-02).
    if let Some(status) = a.set_status {
        let endpoint = reg.instance().to_string();
        let mut versions = [0u32, 0u32];
        for attempt in 0..2 {
            let mut req = s.request("SERVICE", &a.aor.clone());
            req.push_header("Content-Type", "application/msrtc-category-publish+xml");
            req.body = pres::publish_state_body(&a.aor, status, versions, Some(&endpoint))
                .map_err(|e| format!("{e:?}"))?
                .into_bytes();
            reg.sign_request(&mut req).map_err(|e| format!("{e:?}"))?;
            let answer = s.transact(reg, &req)?;
            match answer.status_code() {
                Some(200) => {
                    println!("own state set to {status:?} (until this client signs out)");
                    break;
                }
                // PR-05: version conflict, retry once with the server's versions.
                Some(409) if attempt == 0 => {
                    let body = std::str::from_utf8(&answer.body).unwrap_or("");
                    let conflicts = pres::parse_fault(body).map_err(|e| format!("409: {e:?}"))?;
                    for c in conflicts {
                        if let Some(v) = versions.get_mut((c.index as usize).saturating_sub(1)) {
                            *v = c.cur_version;
                        }
                    }
                }
                other => {
                    println!("publishing the state failed: {}", other.unwrap_or(0));
                    break;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn contact_command(arg: &str, list: Option<&ContactList>) -> Option<ContactEdit> {
    let (action, rest) = arg.trim().split_once(' ')?;
    let (uri, rest) = match rest.trim().split_once(' ') {
        Some((u, r)) => (u, r.trim()),
        None => (rest.trim(), ""),
    };
    if !uri.starts_with("sip:") {
        return None;
    }
    let known = list.and_then(|l| l.contacts.iter().find(|c| c.uri == uri));
    match action {
        "add" => Some(ContactEdit::Set {
            uri: uri.into(),
            name: if rest.is_empty() {
                known.map(|c| c.name.clone()).unwrap_or_default()
            } else {
                rest.into()
            },
            groups: known.map(|c| c.groups.clone()).unwrap_or_default(),
            subscribed: known.is_none_or(|c| c.subscribed),
        }),
        "remove" if rest.is_empty() => Some(ContactEdit::Delete { uri: uri.into() }),
        "move" => {
            let known = known?;
            let groups = rest
                .split_whitespace()
                .map(|g| g.parse().ok())
                .collect::<Option<Vec<u32>>>()
                .filter(|g| !g.is_empty())?;
            Some(ContactEdit::Set {
                uri: uri.into(),
                name: known.name.clone(),
                groups,
                subscribed: known.subscribed,
            })
        }
        _ => None,
    }
}

/// `/contactgroup add|rename|remove …`.
pub(crate) fn contact_group_command(arg: &str) -> Option<ContactEdit> {
    let (action, rest) = arg.trim().split_once(' ')?;
    let rest = rest.trim();
    match action {
        "add" => Some(ContactEdit::AddGroup { name: rest.into() }),
        "rename" => {
            let (id, name) = rest.split_once(' ')?;
            Some(ContactEdit::RenameGroup {
                id: id.parse().ok()?,
                name: name.trim().into(),
            })
        }
        "remove" => Some(ContactEdit::DeleteGroup {
            id: rest.parse().ok()?,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Function 11: the changes of the list as Exchange operations, with the identifiers behind
    /// the group numbers and addresses.
    #[test]
    fn ucs_operations() {
        use commscraft_ews::ucs::{ItemId, UcsOp};
        let id = |s: &str| ItemId {
            id: s.into(),
            change_key: None,
        };
        let list = ContactList {
            groups: vec![
                commscraft_presence::Group {
                    id: 1,
                    name: "Other Contacts".into(),
                    external: String::new(),
                },
                commscraft_presence::Group {
                    id: 2,
                    name: "Team".into(),
                    external: String::new(),
                },
            ],
            contacts: vec![commscraft_presence::Contact {
                uri: "sip:bob@contoso.com".into(),
                name: "Bob".into(),
                groups: vec![1],
                subscribed: true,
                extension: false,
            }],
            ..Default::default()
        };
        let ids = UcsIds {
            groups: vec![(1, id("G1")), (2, id("G2"))],
            contacts: vec![("sip:bob@contoso.com".into(), id("P1"))],
        };
        let ops = |arg: &str| ucs_ops(&contact_command(arg, Some(&list)).unwrap(), &list, &ids);
        assert_eq!(
            ops("move sip:bob@contoso.com 2").unwrap(),
            [
                UcsOp::AddContactToGroup {
                    contact: id("P1"),
                    group: id("G2")
                },
                UcsOp::RemoveContactFromGroup {
                    contact: id("P1"),
                    group: id("G1")
                }
            ]
        );
        assert_eq!(
            ops("add sip:carol@contoso.com Carol").unwrap(),
            [UcsOp::AddNewContact {
                im_address: "sip:carol@contoso.com".into(),
                name: Some("Carol".into()),
                group: None
            }]
        );
        assert_eq!(
            ops("remove sip:bob@contoso.com").unwrap(),
            [UcsOp::RemoveContact { contact: id("P1") }]
        );
        assert!(ops("remove sip:carol@contoso.com").is_err());
        assert!(ops("move sip:bob@contoso.com 9").is_err());
        let group = |arg: &str| ucs_ops(&contact_group_command(arg).unwrap(), &list, &ids);
        assert_eq!(
            group("rename 2 Core").unwrap(),
            [UcsOp::RenameGroup {
                group: id("G2"),
                name: "Core".into()
            }]
        );
        assert_eq!(
            group("remove 1").unwrap(),
            [UcsOp::RemoveGroup { group: id("G1") }]
        );
    }
}
