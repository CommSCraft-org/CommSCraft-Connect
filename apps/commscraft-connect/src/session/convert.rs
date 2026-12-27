//! Translations between the engine's terms and the interface's: servers, presence, contacts,
//! meetings, appointments, quality, rooms and directory hits. Pure functions, tested in the
//! parent module.

use super::*;

/// `host:port` (port 5061 when missing), host checked as a DNS name.
pub fn parse_server(v: &str) -> Option<(String, u16)> {
    let v = v.trim();
    let (host, port) = match v.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (v, 5061),
    };
    let host = commscraft_url::dns_host(host)?;
    (port != 0).then_some((host, port))
}

/// The capabilities once signed in: what the desktop interface offers through the session;
/// persistent chat only when provisioning named a chat pool.
pub fn online_capabilities(rooms: bool) -> Capabilities {
    let none = Gate::Unavailable(Reason::NotImplemented);
    Capabilities {
        chat: Gate::Available,
        group_chat: Gate::Available,
        presence: Gate::Available,
        directory_search: Gate::Available,
        audio_call: Gate::Available,
        hold: Gate::Available,
        transfer: Gate::Available,
        video_call: Gate::Available,
        meetings: Gate::Available,
        file_transfer: Gate::Available,
        rich_text: none.clone(),
        meeting_content: Gate::Available,
        persistent_chat: if rooms {
            Gate::Available
        } else {
            Gate::Unavailable(Reason::ServerDisabled)
        },
        history_search: none.clone(),
        read_receipts: none,
        // Set from the policy once it is known (`Session::capabilities`).
        offline_im: Gate::Unavailable(Reason::ServerDisabled),
    }
}

/// The interface presence for an availability number and activity token. Within the away
/// class, 12000–14999 is *be right back* (the server's own value 12500 for it, [MS-PRES]
/// §3.7.5.5 table, p. 114 of v20180427) and the token `off-work` is *off work*.
pub fn presence_of(availability: u32, activity: Option<&str>) -> Presence {
    use pres::Availability as A;
    let in_call = activity.is_some_and(|a| a == "on-the-phone" || a == "in-a-conference");
    let class = A::from_number(availability);
    match class {
        A::Away if activity == Some("off-work") => Presence::OffWork,
        A::Away if (12000..15000).contains(&availability) => Presence::BeRightBack,
        A::Online => Presence::Available,
        A::Idle => Presence::Inactive,
        A::Busy | A::BusyIdle if in_call => Presence::InACall,
        A::Busy | A::BusyIdle => Presence::Busy,
        A::DoNotDisturb => Presence::DoNotDisturb,
        A::Away => Presence::Away,
        A::Offline => Presence::Offline,
        A::Unknown => Presence::Unknown,
    }
}

pub(super) fn user_status(p: Presence) -> Option<pres::UserStatus> {
    Some(match p {
        Presence::Available => pres::UserStatus::Online,
        Presence::Busy | Presence::InACall => pres::UserStatus::Busy,
        Presence::DoNotDisturb => pres::UserStatus::DoNotDisturb,
        Presence::BeRightBack => pres::UserStatus::BeRightBack,
        Presence::OffWork => pres::UserStatus::OffWork,
        Presence::Away | Presence::Inactive => pres::UserStatus::Away,
        // Issue #225: appear offline.
        Presence::Offline => pres::UserStatus::AppearOffline,
        Presence::Unknown => return None,
    })
}

/// The contact list as interface contacts (group name from the first group).
pub fn contacts_of(l: &pres::ContactList) -> Vec<Contact> {
    let pinned: BTreeSet<u32> = l
        .groups
        .iter()
        .filter(|g| pres::group_extension(&g.external) == pres::GroupExtension::Pinned)
        .map(|g| g.id)
        .collect();
    let groups: BTreeMap<u32, &str> = l
        .groups
        .iter()
        .filter(|g| pres::group_extension(&g.external) == pres::GroupExtension::Plain)
        .map(|g| (g.id, g.name.as_str()))
        .collect();
    l.contacts
        .iter()
        .map(|c| {
            let mut k = Contact::new(&c.uri, &c.name, Source::ContactList);
            k.pinned = c.groups.iter().any(|g| pinned.contains(g));
            // "~" is the default group ("other contacts", shown without a name).
            let names: Vec<String> = c
                .groups
                .iter()
                .filter_map(|g| groups.get(g))
                .map(|n| {
                    if *n == "~" {
                        String::new()
                    } else {
                        n.to_string()
                    }
                })
                .collect();
            k.group = names.first().cloned().unwrap_or_default();
            k.more_groups = names.into_iter().skip(1).take(64).collect();
            k
        })
        .collect()
}

/// The distribution groups of the contact list: name and mail address (interop, see
/// `presence::group_extension`).
pub fn distribution_groups_of(l: &pres::ContactList) -> Vec<(String, String)> {
    l.groups
        .iter()
        .filter_map(|g| match pres::group_extension(&g.external) {
            pres::GroupExtension::Distribution { email } => Some((g.name.clone(), email)),
            _ => None,
        })
        .collect()
}

/// Members of a distribution group as interface contacts (those with a SIP address).
pub fn members_of(x: &commscraft_dlx::Expansion) -> Vec<Contact> {
    x.users
        .iter()
        .filter_map(|m| {
            let uri = m.sip_uri.as_deref()?;
            Some(Contact::new(
                uri,
                m.display_name.as_deref().unwrap_or(""),
                Source::Directory,
            ))
        })
        .collect()
}

pub(super) fn meeting_of(m: &commscraft_conf::schedule::Meeting) -> Option<Meeting> {
    Some(Meeting {
        subject: m.subject.clone().unwrap_or_default(),
        focus: m.focus.clone()?,
        conference_id: m.conference_id.clone(),
        expires: m
            .expiry
            .as_deref()
            .and_then(commscraft_xml::parse_xs_datetime),
        demo: false,
        join_url: m.join_url.clone(),
    })
}

/// Function 49: a participant of a conversation for its history entry – a SIP address without
/// parameters (not a conference focus) becomes a recipient once.
pub(super) fn history_participant(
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

/// Meetings whose details are asked for after a listing (design; the listing itself names at
/// most `MAX_MEETINGS`).
pub(super) const MEETING_DETAILS: usize = commscraft_conf::schedule::MAX_MEETINGS;

/// A meeting's details for the list (the focus may be missing in a getConference answer).
pub(super) fn meeting_of_details(m: &commscraft_conf::schedule::Meeting) -> Option<Meeting> {
    Some(Meeting {
        subject: m.subject.clone().unwrap_or_default(),
        focus: m.focus.clone().unwrap_or_default(),
        conference_id: m.conference_id.clone(),
        expires: m
            .expiry
            .as_deref()
            .and_then(commscraft_xml::parse_xs_datetime),
        demo: false,
        join_url: m.join_url.clone(),
    })
}

/// The admission policy for the interface's choice ([MS-CONFPRO] admission-policy, PV-09).
pub(super) fn admission_of(
    a: commscraft_ui::model::MeetingAccess,
) -> commscraft_conf::schedule::Admission {
    use commscraft_conf::schedule::Admission as A;
    use commscraft_ui::model::MeetingAccess as M;
    match a {
        M::Invited => A::ClosedAuthenticated,
        M::Organisation => A::OpenAuthenticated,
        M::Anyone => A::Anonymous,
    }
}

/// People of the organisation become presenters on joining (as the ad-hoc conferences do).
pub(super) fn meeting_extras() -> commscraft_conf::schedule::Extras {
    commscraft_conf::schedule::Extras {
        autopromote: Some(commscraft_conf::AUTOPROMOTE_COMPANY),
        ..Default::default()
    }
}

/// Is this the IM MCU of a conference (a group conversation) rather than a person?
pub(super) fn is_conference_uri(uri: &str) -> bool {
    uri.contains("opaque=app:conf")
}

/// Offline IM goes only to a contact of the user's own SIP domain who is signed out (480,
/// [RFC 3261] §21.4.18: temporarily unavailable). Other domains are left out on purpose – there
/// the mail would be a plain one (documented) and leave the organisation.
pub(super) fn offline_im_peer(own_aor: &str, peer: &str, status: u16) -> bool {
    let domain = |a: &str| a.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase());
    status == 480
        && peer.starts_with("sip:")
        && !is_conference_uri(peer)
        && domain(own_aor).is_some()
        && domain(own_aor) == domain(peer)
}

/// A contact list change asked for by the interface.
#[derive(Debug)]
pub enum ContactChange {
    Add {
        uri: String,
        name: String,
        group: Option<String>,
    },
    Remove {
        uri: String,
    },
    Move {
        uri: String,
        group: String,
    },
    /// Into a further group, keeping the others ([MS-SIP] §2.2.4.2: a contact's groups are a
    /// list).
    Copy {
        uri: String,
        group: String,
    },
    AddGroup {
        name: String,
    },
    RenameGroup {
        name: String,
        to: String,
    },
    DeleteGroup {
        name: String,
    },
    RemoveDistribution {
        email: String,
    },
    Relation {
        uri: String,
        relation: Option<commscraft_ui::model::Relation>,
    },
    Acknowledge {
        uri: String,
    },
}

/// The engine's change for an interface change, with the group IDs of the last contact list.
pub fn contact_command(l: Option<&pres::ContactList>, c: ContactChange) -> Result<C, String> {
    use commscraft_ui::model::Relation as R;
    let plain = |name: &str| {
        l.and_then(|l| {
            l.groups
                .iter()
                .find(|g| {
                    g.name == name
                        && pres::group_extension(&g.external) == pres::GroupExtension::Plain
                })
                .map(|g| g.id)
        })
    };
    let default_group = || {
        l.and_then(|l| l.groups.iter().find(|g| g.name == "~").or(l.groups.first()))
            .map_or(1, |g| g.id)
    };
    Ok(match c {
        ContactChange::Add { uri, name, group } => C::EditContacts(pres::ContactEdit::Set {
            uri,
            name,
            groups: vec![group
                .as_deref()
                .and_then(plain)
                .unwrap_or_else(default_group)],
            subscribed: true,
        }),
        ContactChange::Remove { uri } => C::EditContacts(pres::ContactEdit::Delete { uri }),
        ContactChange::Move { uri, group } => {
            let l = l.ok_or("the contact list is not loaded yet")?;
            let c = l
                .contacts
                .iter()
                .find(|c| c.uri == uri)
                .ok_or("not in the contact list")?;
            let target = plain(&group).ok_or("no such group")?;
            // The favourites (and other special groups) stay; the plain groups are replaced.
            let mut groups: Vec<u32> = c
                .groups
                .iter()
                .copied()
                .filter(|g| {
                    l.groups.iter().any(|x| {
                        x.id == *g
                            && pres::group_extension(&x.external) != pres::GroupExtension::Plain
                    })
                })
                .collect();
            groups.push(target);
            C::EditContacts(pres::ContactEdit::Set {
                uri,
                name: c.name.clone(),
                groups,
                subscribed: c.subscribed,
            })
        }
        ContactChange::Copy { uri, group } => {
            let l = l.ok_or("the contact list is not loaded yet")?;
            let c = l
                .contacts
                .iter()
                .find(|c| c.uri == uri)
                .ok_or("not in the contact list")?;
            let target = plain(&group).ok_or("no such group")?;
            let mut groups = c.groups.clone();
            if !groups.contains(&target) {
                groups.push(target);
            }
            C::EditContacts(pres::ContactEdit::Set {
                uri,
                name: c.name.clone(),
                groups,
                subscribed: c.subscribed,
            })
        }
        ContactChange::AddGroup { name } => C::EditContacts(pres::ContactEdit::AddGroup { name }),
        ContactChange::RenameGroup { name, to } => {
            C::EditContacts(pres::ContactEdit::RenameGroup {
                id: plain(&name).ok_or("no such group")?,
                name: to,
            })
        }
        ContactChange::DeleteGroup { name } => C::EditContacts(pres::ContactEdit::DeleteGroup {
            id: plain(&name).ok_or("no such group")?,
        }),
        // Only the group that is this distribution group: matched by its address, so a plain
        // group of the same name is never touched.
        ContactChange::RemoveDistribution { email } => {
            let id = l
                .and_then(|l| {
                    l.groups
                        .iter()
                        .find(|g| {
                            matches!(pres::group_extension(&g.external),
                                pres::GroupExtension::Distribution { email: e }
                                if e.eq_ignore_ascii_case(&email))
                        })
                        .map(|g| g.id)
                })
                .ok_or("no such distribution group")?;
            C::EditContacts(pres::ContactEdit::DeleteGroup { id })
        }
        ContactChange::Relation { uri, relation } => C::SetRelationship {
            uri,
            relationship: relation.map(|r| match r {
                R::External => pres::Relationship::External,
                R::Colleagues => pres::Relationship::Colleagues,
                R::Workgroup => pres::Relationship::Workgroup,
                R::Family => pres::Relationship::Family,
                R::Blocked => pres::Relationship::Blocked,
            }),
        },
        ContactChange::Acknowledge { uri } => C::AcknowledgeSubscriber { uri },
    })
}

/// The slide number of a slide location (`<PptLocation><SlideNumber>…`, [MS-PSOM] §3.1.4.1.11,
/// p. 41) as "slide N", else the text cut short.
pub fn slide_of(location: &str) -> String {
    let number = location
        .split_once("SlideNumber>")
        .and_then(|(_, rest)| rest.split_once('<'))
        .map(|(n, _)| n.trim())
        .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    match number {
        Some(n) => format!("slide {n}"),
        None => location.chars().take(60).collect(),
    }
}

/// An appointment for the interface (subject and location only where the event is not private).
pub fn appointment_of(e: &commscraft_ews::calendar::CalendarEvent) -> Appointment {
    use commscraft_ews::calendar::FreeBusy as F;
    Appointment {
        start: e.start,
        end: e.end,
        busy: match e.busy {
            F::Free | F::NoData => Busy::Free,
            F::Tentative => Busy::Tentative,
            F::Busy => Busy::Busy,
            F::Oof => Busy::OutOfOffice,
        },
        subject: e.subject.clone().unwrap_or_default(),
        location: e.location.clone().unwrap_or_default(),
    }
}

/// One line of the trace (`COMMSCRAFT_VERBOSE`).
/// The running call's figures for the interface (MCE-03).
pub(super) fn quality_of(
    l: &commscraft_client::quality::Live,
    meeting: bool,
) -> commscraft_ui::model::CallQuality {
    use commscraft_client::quality::{Hint as H, Level as L};
    use commscraft_ui::model::{QualityHint as QH, QualityLevel as QL};
    commscraft_ui::model::CallQuality {
        loss_in_ppm: l.loss_in_ppm,
        loss_out_ppm: l.loss_out_ppm,
        jitter_in_ms: l.jitter_in_ms,
        jitter_out_ms: l.jitter_out_ms,
        rtt_ms: l.rtt_ms,
        codec: l.codec.to_string(),
        sample_rate: l.sample_rate,
        received: l.received,
        concealed: l.concealed,
        recovered: l.recovered,
        relayed: l.relayed,
        tcp: l.tcp,
        encrypted: l.encrypted,
        cipher: l.cipher.map(str::to_string),
        key_exchange: l.key_exchange.map(str::to_string),
        keying: match (meeting, l.dtls_srtp) {
            (true, _) => commscraft_ui::model::Keying::ThroughServer,
            (false, true) => commscraft_ui::model::Keying::BetweenDevices,
            (false, false) => commscraft_ui::model::Keying::Signalled,
        },
        level: match l.level {
            L::Good => QL::Good,
            L::Fair => QL::Fair,
            L::Poor => QL::Poor,
        },
        hints: l
            .hints
            .iter()
            .map(|h| match h {
                H::Loss => QH::Loss,
                H::Jitter => QH::Jitter,
                H::Delay => QH::Delay,
                H::NoAudio => QH::NoAudio,
                H::TcpRelay => QH::TcpRelay,
                H::Unencrypted => QH::Unencrypted,
            })
            .collect(),
    }
}

/// A room of the chat server as an interface event.
pub fn room_event(r: &commscraft_xccos::Room, joined: bool) -> AppEvent {
    AppEvent::Room {
        uri: r.uri.clone(),
        name: r.name.clone(),
        topic: if r.topic.is_empty() {
            r.description.clone()
        } else {
            r.topic.clone()
        },
        participants: r.participants.clone(),
        joined,
    }
}

/// A room message for the interface; the time is the server's (xs:dateTime), else now.
pub fn room_post(m: &commscraft_xccos::ChatMessage) -> RoomPost {
    RoomPost {
        author: m.author.clone(),
        name: m.author_name.clone(),
        text: m.text.clone(),
        at: commscraft_xml::parse_xs_datetime(&m.time).unwrap_or_else(now),
        chat_id: m.chat_id,
        ours: m.ours,
    }
}

/// Directory entries with a SIP address as interface contacts.
pub fn directory_contacts(found: &[commscraft_dlx::Entry]) -> Vec<Contact> {
    found
        .iter()
        .filter_map(|e| {
            let uri = e.sip_uri.as_deref()?;
            let mut c = Contact::new(
                uri,
                e.display_name.as_deref().unwrap_or(""),
                Source::Directory,
            );
            c.title = e.title.clone().unwrap_or_default();
            c.department = e.department.clone().unwrap_or_default();
            c.company = e.company.clone().unwrap_or_default();
            c.phone = e.phone.clone().unwrap_or_default();
            Some(c)
        })
        .collect()
}

/// Offline address book hits as contacts (only those with a SIP address).
pub fn address_book_contacts(found: &[commscraft_abs::book::Entry]) -> Vec<Contact> {
    found
        .iter()
        .filter_map(|e| {
            let sip = e.sip.as_deref()?;
            let uri = if sip.starts_with("sip:") {
                sip.to_string()
            } else {
                format!("sip:{sip}")
            };
            let mut c = Contact::new(
                &uri,
                e.display_name.as_deref().unwrap_or(""),
                Source::AddressBook,
            );
            c.title = e.title.clone().unwrap_or_default();
            c.company = e.company.clone().unwrap_or_default();
            c.department = e.office.clone().unwrap_or_default();
            c.phone = e.phones.first().cloned().unwrap_or_default();
            Some(c)
        })
        .collect()
}

/// The interface's view of a meeting's end-to-end encryption.
pub(super) fn e2ee_view(state: commscraft_session::E2eeState) -> commscraft_ui::model::MeetingE2ee {
    use commscraft_session::E2eeState as S;
    use commscraft_ui::model::{E2eeMemberView, MeetingE2ee as V};
    match state {
        S::Joining => V::Joining,
        S::Encrypted { members, .. } => V::Encrypted {
            members: members
                .into_iter()
                .map(|m| E2eeMemberView {
                    uri: m.sip_uri,
                    safety_number: m.safety_number,
                    key_changed: m.key_changed,
                })
                .collect(),
        },
        S::Full => V::Full,
        S::Failed => V::Failed,
    }
}
