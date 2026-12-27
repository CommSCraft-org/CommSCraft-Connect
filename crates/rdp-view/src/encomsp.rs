//! The multiparty virtual channel `encomsp` ([MS-RDPEMC] v20240423): the participant list and
//! the control level, so a viewer can ask the sharer for control.
//!
//! Only what a participant needs is decoded: Participant-Created (§2.2.4.1, p. 17),
//! Participant-Removed (§2.2.4.2, p. 18), the Change Participant Control Level Response
//! (§2.2.4.4, p. 20) and the graphics stream pause and resume (§2.2.5); the application and
//! window lists (§2.2.3) are skipped by their length. Encoded is the Change Participant Control
//! Level PDU (§2.2.4.3, p. 19). For the sharing manager's side (our own share, crate
//! `rdp-share`) the request is decoded too, and Participant-Created, the response and the
//! graphics stream pause and resume encoded.
//!
//! Security by design: every PDU is checked against its header length (§3.1.5.1) and against
//! the channel payload; a name holds at most 1 024 characters (§2.2.2, p. 12); a PDU too short
//! for its fields is an error and ends the session (§3.2.5.2.1, "SHOULD be terminated"); octets
//! after the fields are ignored (reserved for extensions, §3.2.5.1.1).

/// ODTYPE_PARTICIPANT_REMOVED ([MS-RDPEMC] §2.2.1, p. 12).
const PARTICIPANT_REMOVED: u16 = 0x0007;
/// ODTYPE_FILTER_STATE_UPDATED (§2.2.1, p. 11).
const FILTER_STATE_UPDATED: u16 = 0x0001;
/// ODTYPE_PARTICIPANT_CREATED.
const PARTICIPANT_CREATED: u16 = 0x0008;
/// ODTYPE_PARTICIPANT_CTRL_CHANGED (the request a participant sends).
const PARTICIPANT_CTRL_CHANGE: u16 = 0x0009;
/// ODTYPE_GRAPHICS_STREAM_PAUSED.
const GRAPHICS_STREAM_PAUSED: u16 = 0x000A;
/// ODTYPE_GRAPHICS_STREAM_RESUMED.
const GRAPHICS_STREAM_RESUMED: u16 = 0x000B;
/// ODTYPE_PARTICIPANT_CTRL_CHANGE_RESPONSE.
const PARTICIPANT_CTRL_CHANGE_RESPONSE: u16 = 0x000D;

/// The participant may view ([MS-RDPEMC] §2.2.4.1 Flags).
pub const MAY_VIEW: u16 = 0x0001;
/// The participant may interact (has control).
pub const MAY_INTERACT: u16 = 0x0002;
/// The PDU is about the participant that receives it.
pub const IS_PARTICIPANT: u16 = 0x0004;

/// REQUEST_VIEW ([MS-RDPEMC] §2.2.4.3 Flags).
pub const REQUEST_VIEW: u16 = 0x0001;
/// REQUEST_INTERACT.
pub const REQUEST_INTERACT: u16 = 0x0002;
/// The participant asks that its permission requests be allowed (§2.2.4.3, p. 19).
pub const ALLOW_CONTROL_REQUESTS: u16 = 0x0008;

/// The common header: Type and Length (§2.2.1).
const HEADER: usize = 4;
/// Most characters of a UNICODE_STRING (§2.2.2).
const MAX_CHARS: usize = 1024;

/// A decoded PDU of the channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// A participant receives the shared desktop, or its control level changed (§2.2.4.1).
    ParticipantCreated {
        /// The participant's ID.
        id: u32,
        /// Its group ID.
        group: u32,
        /// Its flags (control level).
        flags: u16,
        /// Its friendly name.
        name: String,
    },
    /// A participant left (§2.2.4.2).
    ParticipantRemoved {
        /// The participant's ID.
        id: u32,
        /// The disconnection type.
        kind: u32,
        /// The disconnection code.
        code: u32,
    },
    /// The answer to a control level request (§2.2.4.4).
    ControlResponse {
        /// The control level granted (0: refused).
        flags: u16,
        /// The participant's ID.
        id: u32,
        /// The reason code.
        reason: u32,
    },
    /// A participant asks for a control level (§2.2.4.3; received by the sharing manager).
    ControlChange {
        /// The control level asked for.
        flags: u16,
        /// The participant's ID.
        id: u32,
        /// Four octets after the fields, 0 when absent: a meeting's MCU sends them (observed in
        /// the lab; not in §2.2.4.3) and they go back in the response's last four octets.
        tag: u32,
    },
    /// The sharer paused the graphics stream (§2.2.5.1).
    GraphicsPaused,
    /// The graphics stream runs again (§2.2.5.2).
    GraphicsResumed,
}

/// Why a payload was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The header's length does not fit (smaller than the header or beyond the payload).
    Length,
    /// A PDU is too short for its fields.
    Short(u16),
    /// A name is longer than 1 024 characters.
    Name,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

/// A UNICODE_STRING at `at` (§2.2.2): the characters before the first null.
fn name_at(b: &[u8], at: usize, ty: u16) -> Result<String, Error> {
    let count = usize::from(u16_at(b, at).ok_or(Error::Short(ty))?);
    if count > MAX_CHARS {
        return Err(Error::Name);
    }
    let start = at + 2;
    let raw = b
        .get(start..start.saturating_add(count * 2))
        .ok_or(Error::Short(ty))?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&u| u != 0)
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

/// The PDUs of one channel payload (several may follow each other, §2.2.1); unknown and
/// unused types are skipped by their length.
pub fn decode(payload: &[u8]) -> Result<Vec<Pdu>, Error> {
    let mut out = Vec::new();
    let mut rest = payload;
    while !rest.is_empty() {
        let ty = u16_at(rest, 0).ok_or(Error::Length)?;
        let len = usize::from(u16_at(rest, 2).ok_or(Error::Length)?);
        if len < HEADER || len > rest.len() {
            return Err(Error::Length);
        }
        let (pdu, next) = rest.split_at(len);
        rest = next;
        let short = Error::Short(ty);
        match ty {
            PARTICIPANT_CREATED => out.push(Pdu::ParticipantCreated {
                id: u32_at(pdu, 4).ok_or(short.clone())?,
                group: u32_at(pdu, 8).ok_or(short.clone())?,
                flags: u16_at(pdu, 12).ok_or(short)?,
                name: name_at(pdu, 14, ty)?,
            }),
            PARTICIPANT_REMOVED => out.push(Pdu::ParticipantRemoved {
                id: u32_at(pdu, 4).ok_or(short.clone())?,
                kind: u32_at(pdu, 8).ok_or(short.clone())?,
                code: u32_at(pdu, 12).ok_or(short)?,
            }),
            PARTICIPANT_CTRL_CHANGE => out.push(Pdu::ControlChange {
                flags: u16_at(pdu, 4).ok_or(short.clone())?,
                id: u32_at(pdu, 6).ok_or(short)?,
                tag: u32_at(pdu, 10).unwrap_or(0),
            }),
            PARTICIPANT_CTRL_CHANGE_RESPONSE => out.push(Pdu::ControlResponse {
                flags: u16_at(pdu, 4).ok_or(short.clone())?,
                id: u32_at(pdu, 6).ok_or(short.clone())?,
                reason: u32_at(pdu, 10).ok_or(short)?,
            }),
            GRAPHICS_STREAM_PAUSED => out.push(Pdu::GraphicsPaused),
            GRAPHICS_STREAM_RESUMED => out.push(Pdu::GraphicsResumed),
            _ => {}
        }
    }
    Ok(out)
}

/// The Change Participant Control Level PDU (§2.2.4.3): `flags` from [`REQUEST_VIEW`] and
/// [`REQUEST_INTERACT`], for the participant `id` (our own, from Participant-Created with
/// [`IS_PARTICIPANT`]).
pub fn control_change(flags: u16, id: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(10);
    b.extend_from_slice(&PARTICIPANT_CTRL_CHANGE.to_le_bytes());
    b.extend_from_slice(&10u16.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    b
}

/// The Change Participant Control Level PDU as the sharing manager sends it to a meeting's MCU:
/// the participant's new level, four zero octets after the fields (14 octets, as the MCU relays
/// the Windows sharer's PDUs; observed in the lab).
pub fn control_level(flags: u16, id: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(14);
    b.extend_from_slice(&PARTICIPANT_CTRL_CHANGE.to_le_bytes());
    b.extend_from_slice(&14u16.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&[0; 4]);
    b
}

/// The Participant-Created PDU (§2.2.4.1, p. 17) the sharing manager sends: `flags` from
/// [`MAY_VIEW`], [`MAY_INTERACT`] and [`IS_PARTICIPANT`]; the name (the participant's SIP URI,
/// MS-RTASPF §3.1) is cut to 1 024 characters (§2.2.2) and sent without a terminating null.
pub fn participant_created(id: u32, group: u32, flags: u16, name: &str) -> Vec<u8> {
    let units: Vec<u16> = name.encode_utf16().take(MAX_CHARS).collect();
    // 16 + 2 × 1 024 fits in a u16.
    let len = u16::try_from(16 + units.len() * 2).unwrap_or(u16::MAX);
    let count = u16::try_from(units.len()).unwrap_or(0);
    let mut b = Vec::with_capacity(usize::from(len));
    b.extend_from_slice(&PARTICIPANT_CREATED.to_le_bytes());
    b.extend_from_slice(&len.to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&group.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&count.to_le_bytes());
    for u in units {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

/// The Graphics Stream-Paused or -Resumed PDU of the sharing manager: the common header alone
/// ([MS-RDPEMC] v20240423 §2.2.5.1, §2.2.5.2, p. 20).
pub fn graphics_stream(paused: bool) -> Vec<u8> {
    let kind = if paused {
        GRAPHICS_STREAM_PAUSED
    } else {
        GRAPHICS_STREAM_RESUMED
    };
    let mut b = Vec::with_capacity(HEADER);
    b.extend_from_slice(&kind.to_le_bytes());
    b.extend_from_slice(&4u16.to_le_bytes());
    b
}

/// The Change Participant Control Level Response PDU (§2.2.4.4, p. 20): the granted flags
/// (as in the request, §4.1.9; 0 when refused), the participant and the reason code, then four
/// zero octets as the Windows sharer sends them (18 octets in all, observed in the lab; the
/// Windows viewer ended the session on the 14 octets of the fields alone, and octets after the
/// fields are reserved, §3.2.5.1.1).
pub fn control_response(flags: u16, id: u32, reason: u32) -> Vec<u8> {
    control_response_tagged(flags, id, reason, 0)
}

/// The response with the request's `tag` as its last four octets (see [`Pdu::ControlChange`]).
pub fn control_response_tagged(flags: u16, id: u32, reason: u32, tag: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(18);
    b.extend_from_slice(&PARTICIPANT_CTRL_CHANGE_RESPONSE.to_le_bytes());
    b.extend_from_slice(&18u16.to_le_bytes());
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&reason.to_le_bytes());
    b.extend_from_slice(&tag.to_le_bytes());
    b
}

/// The Filter-Updated PDU (§2.2.3.1, p. 13): `enabled` sets FILTER_ENABLED; off, the whole
/// desktop is shared (§3.2.5.1.3).
pub fn filter_updated(enabled: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER + 1);
    b.extend_from_slice(&FILTER_STATE_UPDATED.to_le_bytes());
    b.extend_from_slice(&5u16.to_le_bytes());
    b.push(u8::from(enabled));
    b
}

/// What the participant knows about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Own {
    /// Our participant ID (from the first Participant-Created with [`IS_PARTICIPANT`]).
    pub id: Option<u32>,
    /// Our flags ([`MAY_VIEW`], [`MAY_INTERACT`]).
    pub flags: u16,
}

impl Own {
    /// Takes a PDU; true when our control level changed. Our entry is recognised by
    /// [`IS_PARTICIPANT`] (§3.2.5.2.1); once our ID is known, later Participant-Created PDUs for
    /// it count as well, because the sharer may resend our entry without that flag (observed in
    /// interop, inference: the flag marks the first announcement only).
    pub fn take(&mut self, pdu: &Pdu) -> bool {
        match pdu {
            Pdu::ParticipantCreated { id, flags, .. }
                if flags & IS_PARTICIPANT != 0 || Some(*id) == self.id =>
            {
                let before = self.may_interact();
                self.id = Some(*id);
                self.flags = flags & (MAY_VIEW | MAY_INTERACT);
                before != self.may_interact()
            }
            Pdu::ParticipantRemoved { id, .. } if Some(*id) == self.id => {
                let before = self.may_interact();
                self.flags = 0;
                before
            }
            _ => false,
        }
    }

    /// Whether we may interact (have control).
    pub fn may_interact(&self) -> bool {
        self.flags & MAY_INTERACT != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn created(id: u32, flags: u16, name: &str) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let len = 16 + units.len() * 2;
        let mut b = Vec::new();
        b.extend_from_slice(&PARTICIPANT_CREATED.to_le_bytes());
        b.extend_from_slice(&(len as u16).to_le_bytes());
        b.extend_from_slice(&id.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    }

    /// Two PDUs in one payload (§2.2.1): our own entry and the sharer's; an unknown type is
    /// skipped by its length.
    #[test]
    fn participants_are_read_and_our_own_entry_is_kept() {
        let mut b = created(7, MAY_VIEW | IS_PARTICIPANT, "sip:mara@beispiel.invalid");
        b.extend_from_slice(&[0x01, 0x00, 0x08, 0x00, 1, 0, 0, 0]);
        b.extend(created(
            1,
            MAY_VIEW | MAY_INTERACT,
            "sip:tim@beispiel.invalid",
        ));
        let pdus = decode(&b).unwrap();
        assert_eq!(pdus.len(), 2);
        assert_eq!(
            pdus[0],
            Pdu::ParticipantCreated {
                id: 7,
                group: 0,
                flags: MAY_VIEW | IS_PARTICIPANT,
                name: "sip:mara@beispiel.invalid".into()
            }
        );
        let mut own = Own::default();
        assert!(!pdus.iter().any(|p| own.take(p)));
        assert_eq!(own.id, Some(7));
        assert!(!own.may_interact());
        // Control granted: the sharer sends our entry again with MAY_INTERACT (§2.2.4.1).
        let granted = decode(&created(7, MAY_VIEW | MAY_INTERACT | IS_PARTICIPANT, "")).unwrap();
        assert!(own.take(&granted[0]));
        assert!(own.may_interact());
    }

    /// The request (§2.2.4.3) and the answer (§2.2.4.4), byte for byte.
    #[test]
    fn the_control_request_and_its_answer() {
        assert_eq!(
            control_change(REQUEST_VIEW | REQUEST_INTERACT, 7),
            [0x09, 0x00, 0x0A, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00]
        );
        let answer = [
            0x0D, 0x00, 0x0E, 0x00, 0x03, 0x00, 0x07, 0x00, 0x00, 0x00, 0x05, 0x00, 0x07, 0x80,
        ];
        assert_eq!(
            decode(&answer).unwrap(),
            vec![Pdu::ControlResponse {
                flags: 3,
                id: 7,
                reason: 0x8007_0005
            }]
        );
    }

    /// What the sharing manager sends in a meeting, and the MCU's request with its tag.
    #[test]
    fn meeting_pdus_and_the_tagged_request() {
        // MS-RDPEMC §4.1.1: filter off.
        assert_eq!(filter_updated(false), [0x01, 0x00, 0x05, 0x00, 0x00]);
        assert_eq!(
            control_level(0x000A, 0xA000_0001),
            [0x09, 0x00, 0x0E, 0x00, 0x0A, 0x00, 0x01, 0x00, 0x00, 0xA0, 0, 0, 0, 0]
        );
        let ask = [
            0x09, 0x00, 0x0E, 0x00, 0x0A, 0x00, 0x01, 0x00, 0x00, 0xA0, 0x70, 0xE5, 0xC8, 0x20,
        ];
        assert_eq!(
            decode(&ask).unwrap(),
            vec![Pdu::ControlChange {
                flags: 0x000A,
                id: 0xA000_0001,
                tag: 0x20C8_E570
            }]
        );
        let answer = control_response_tagged(0x000A, 0xA000_0001, 0, 0x20C8_E570);
        assert_eq!(answer.len(), 18);
        assert_eq!(&answer[14..], &[0x70, 0xE5, 0xC8, 0x20]);
    }

    /// Hostile lengths and names are refused (§3.1.5.1, §2.2.2).
    #[test]
    fn our_entry_is_followed_by_id_without_the_participant_flag() {
        let mut own = Own::default();
        let parse = |b: &[u8]| decode(b).unwrap().remove(0);
        assert!(!own.take(&parse(&created(1, MAY_VIEW | MAY_INTERACT, "andere"))));
        assert_eq!(own.id, None);
        assert!(!own.take(&parse(&created(1, MAY_VIEW | IS_PARTICIPANT, "wir"))));
        assert!(own.take(&parse(&created(1, MAY_VIEW | MAY_INTERACT, "wir"))));
        assert!(own.may_interact());
        assert!(!own.take(&parse(&created(2, MAY_VIEW, "andere"))));
        assert!(own.may_interact());
        assert!(own.take(&parse(&created(1, 0, "wir"))));
        assert!(!own.may_interact());
    }

    /// The sharing manager's PDUs read back with the participant's decoder; the request a
    /// viewer sends is decoded for the sharing manager.
    #[test]
    fn the_sharing_managers_pdus_round_trip() {
        let mut b =
            participant_created(3, 9, MAY_VIEW | IS_PARTICIPANT, "sip:mara@beispiel.invalid");
        b.extend(control_response(REQUEST_VIEW | REQUEST_INTERACT, 3, 0));
        b.extend(control_change(REQUEST_VIEW | REQUEST_INTERACT, 3));
        assert_eq!(
            decode(&b).unwrap(),
            vec![
                Pdu::ParticipantCreated {
                    id: 3,
                    group: 9,
                    flags: MAY_VIEW | IS_PARTICIPANT,
                    name: "sip:mara@beispiel.invalid".into(),
                },
                Pdu::ControlResponse {
                    flags: REQUEST_VIEW | REQUEST_INTERACT,
                    id: 3,
                    reason: 0,
                },
                Pdu::ControlChange {
                    flags: REQUEST_VIEW | REQUEST_INTERACT,
                    id: 3,
                    tag: 0,
                },
            ]
        );
        // The response as the Windows sharer sends it: 18 octets, the last four zero.
        assert_eq!(
            control_response(0x000A, 1, 0),
            [0x0D, 0x00, 0x12, 0x00, 0x0A, 0x00, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let long = "x".repeat(5000);
        let Pdu::ParticipantCreated { name, .. } = decode(&participant_created(1, 0, 0, &long))
            .unwrap()
            .remove(0)
        else {
            panic!("participant")
        };
        assert_eq!(name.len(), 1024);
    }

    #[test]
    fn broken_payloads_are_refused() {
        assert_eq!(decode(&[0x08, 0x00, 0x03, 0x00]), Err(Error::Length));
        assert_eq!(decode(&[0x08, 0x00, 0x40, 0x00, 0, 0]), Err(Error::Length));
        assert_eq!(
            decode(&[0x08, 0x00, 0x08, 0x00, 1, 0, 0, 0]),
            Err(Error::Short(PARTICIPANT_CREATED))
        );
        let mut long = created(1, MAY_VIEW, "");
        long[14..16].copy_from_slice(&1025u16.to_le_bytes());
        assert_eq!(decode(&long), Err(Error::Name));
        // The name is cut at its first null; octets after the fields are ignored.
        let mut b = created(2, MAY_VIEW, "ab\0cd");
        b.extend_from_slice(&[9, 9]);
        let len = b.len() as u16;
        b[2..4].copy_from_slice(&len.to_le_bytes());
        assert!(matches!(&decode(&b).unwrap()[0],
            Pdu::ParticipantCreated { name, .. } if name == "ab"));
    }
}
