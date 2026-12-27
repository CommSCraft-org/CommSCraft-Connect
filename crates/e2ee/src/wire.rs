//! The messages between CommSCraft Connect and the CommSCraft Core (our own format, inference:
//! RFC 9420 §16.3 leaves the delivery service to the application).
//!
//! Two exchanges, both over the client's authenticated SIP connection:
//!
//! - **credential** (SIP SERVICE to the client's own URI, content type
//!   [`CREDENTIAL_REQUEST_TYPE`]): the client sends its composite public key with a proof that
//!   it holds the private key; the Core answers with a member credential for the authenticated
//!   SIP URI ([`commscraft_mls_suite::credential`]);
//! - **delivery** (SIP INFO in the focus dialog of a conference, content type [`DS_TYPE`]):
//!   KeyPackages, commits and welcomes ([`DsMessage`]).
//!
//! Encoding: one kind byte, then the fields in order, integers big-endian, byte strings and URIs
//! with a 4-byte length; nothing may follow the last field, and every length is bounded.

use commscraft_mls_suite::{credential, hybrid_sig};

use crate::Error;

/// Content type of a credential request.
pub const CREDENTIAL_REQUEST_TYPE: &str = "application/vnd.commscraft.e2ee-credential-request";
/// Content type of a credential response.
pub const CREDENTIAL_RESPONSE_TYPE: &str = "application/vnd.commscraft.e2ee-credential";
/// Content type of a delivery-service message.
pub const DS_TYPE: &str = "application/vnd.commscraft.mls";
/// The largest delivery-service message: below the 1 MiB SIP message bound of the stack, with
/// room for the SIP headers.
pub const MAX_DS_MESSAGE: usize = 960 * 1024;
/// The largest message made of parts ([`DsMessage::Part`]): a welcome grows by about
/// 17 KB a member with the post-quantum suite, about 1.7 MB at [`crate::MAX_MEMBERS`]; a
/// commit that adds many at once carries their KeyPackages (about 23 KB each) besides.
pub const MAX_ASSEMBLED: usize = 4 * 1024 * 1024;
/// The data of one part: a part with its fields stays within [`MAX_DS_MESSAGE`].
pub const PART_DATA: usize = MAX_DS_MESSAGE - 64;
/// The kind octet of a part: no message has it.
pub const PART_KIND: u8 = 15;
/// A part's fields before its data.
const PART_HEADER: usize = 1 + 8 + 2 + 4;
/// Parts of one message at most.
pub const MAX_PARTS: usize = MAX_ASSEMBLED.div_ceil(PART_DATA);
/// The longest URI in a message.
pub const MAX_URI: usize = 256;
/// URIs one message may name: more than a group has members ([`crate::MAX_MEMBERS`]), as
/// the service offers all waiting joins and leaves at once.
pub const MAX_URIS: usize = 128;
/// The context of the proof of possession in a credential request.
pub const PROOF_CONTEXT: &[u8] = b"CommSCraft credential request v1";

struct Writer(Vec<u8>);

impl Writer {
    fn new(kind: u8) -> Self {
        Self(vec![kind])
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(&(b.len() as u32).to_be_bytes());
        self.0.extend_from_slice(b);
    }
    fn uris(&mut self, uris: &[String]) {
        self.0.extend_from_slice(&(uris.len() as u32).to_be_bytes());
        for u in uris {
            self.bytes(u.as_bytes());
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (h, r) = self.0.split_at_checked(n).ok_or(Error::Malformed)?;
        self.0 = r;
        Ok(h)
    }
    fn u32(&mut self) -> Result<usize, Error> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        usize::try_from(u32::from_be_bytes(a)).map_err(|_| Error::Malformed)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        self.take(1)?.first().copied().ok_or(Error::Malformed)
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(a))
    }
    fn bytes(&mut self, max: usize) -> Result<Vec<u8>, Error> {
        let n = self.u32()?;
        if n > max {
            return Err(Error::Malformed);
        }
        Ok(self.take(n)?.to_vec())
    }
    fn uri(&mut self) -> Result<String, Error> {
        let b = self.bytes(MAX_URI)?;
        let s = String::from_utf8(b).map_err(|_| Error::Malformed)?;
        if !s.starts_with("sip:") || s.bytes().any(|c| c <= b' ' || c == 0x7f) {
            return Err(Error::Malformed);
        }
        Ok(s)
    }
    fn uris(&mut self) -> Result<Vec<String>, Error> {
        let n = self.u32()?;
        if n > MAX_URIS {
            return Err(Error::Malformed);
        }
        (0..n).map(|_| self.uri()).collect()
    }
    fn end(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

/// A credential request: the composite public key and the proof of possession, a composite
/// signature with that key over the SIP URI and the key, context [`PROOF_CONTEXT`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialRequest {
    /// The composite public key.
    pub member_key: Vec<u8>,
    /// The proof of possession.
    pub proof: Vec<u8>,
}

fn proof_message(sip_uri: &str, member_key: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(sip_uri.len() + member_key.len() + 4);
    m.extend_from_slice(&(sip_uri.len() as u32).to_be_bytes());
    m.extend_from_slice(sip_uri.as_bytes());
    m.extend_from_slice(member_key);
    m
}

impl CredentialRequest {
    /// The request of the member with key pair `(secret, public)` for `sip_uri`.
    pub fn new(sip_uri: &str, secret: &[u8], public: &[u8]) -> Result<Self, Error> {
        let proof = hybrid_sig::sign(secret, &proof_message(sip_uri, public), PROOF_CONTEXT)
            .map_err(|_| Error::Crypto)?;
        Ok(Self {
            member_key: public.to_vec(),
            proof,
        })
    }

    /// Checks the proof for the SIP URI the Core authenticated (the Core side).
    pub fn verify(&self, sip_uri: &str) -> Result<(), Error> {
        hybrid_sig::verify(
            &self.member_key,
            &proof_message(sip_uri, &self.member_key),
            &self.proof,
            PROOF_CONTEXT,
        )
        .map_err(|_| Error::Proof)
    }

    /// The wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(1);
        w.bytes(&self.member_key);
        w.bytes(&self.proof);
        w.0
    }

    /// Reads the wire form.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(data);
        if r.take(1)? != [1] {
            return Err(Error::Malformed);
        }
        let member_key = r.bytes(hybrid_sig::PUBLIC_KEY_LEN)?;
        let proof = r.bytes(hybrid_sig::SIGNATURE_MAX_LEN)?;
        r.end()?;
        Ok(Self { member_key, proof })
    }
}

/// Core keys a credential response carries, at most (the current key and those of a rotation).
pub const MAX_CORE_KEYS: usize = 4;

/// The answer to a credential request: the member's credential and the Core keys members
/// trust now (the signing key first). A client takes the keys only if their fingerprints are
/// announced in `/.well-known/commscraft`, fetched over verified HTTPS from the SIP domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialResponse {
    /// The member's credential.
    pub credential: Vec<u8>,
    /// The Core keys, the signing key first.
    pub core_keys: Vec<Vec<u8>>,
}

impl CredentialResponse {
    /// The wire form.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new(1);
        w.bytes(&self.credential);
        w.0.extend_from_slice(&(self.core_keys.len() as u32).to_be_bytes());
        for k in &self.core_keys {
            w.bytes(k);
        }
        w.0
    }

    /// Reads the wire form.
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(data);
        if r.take(1)? != [1] {
            return Err(Error::Malformed);
        }
        let credential = r.bytes(credential::MAX_LEN)?;
        let n = r.u32()?;
        if n == 0 || n > MAX_CORE_KEYS {
            return Err(Error::Malformed);
        }
        let core_keys = (0..n)
            .map(|_| r.bytes(hybrid_sig::PUBLIC_KEY_LEN))
            .collect::<Result<Vec<_>, _>>()?;
        r.end()?;
        Ok(Self {
            credential,
            core_keys,
        })
    }

    /// The client's check of the answer for its own `sip_uri` and `member_key`: every Core key
    /// has an announced fingerprint, the credential is signed by one of them, valid at `now`,
    /// and names this URI and key. Returns the credential and the keys to trust.
    pub fn accept(
        self,
        announced: &[[u8; credential::FINGERPRINT_LEN]],
        sip_uri: &str,
        member_key: &[u8],
        now: u64,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), Error> {
        if self
            .core_keys
            .iter()
            .any(|k| !announced.contains(&credential::fingerprint(k)))
        {
            return Err(Error::Proof);
        }
        let c = credential::MemberCredential::decode(&self.credential).map_err(|_| Error::Proof)?;
        let signer = self
            .core_keys
            .iter()
            .find(|k| credential::fingerprint(k) == c.issuer)
            .ok_or(Error::Proof)?;
        c.verify(&self.credential, signer, now)
            .map_err(|_| Error::Proof)?;
        if !c.sip_uri.eq_ignore_ascii_case(sip_uri) || c.member_key != member_key {
            return Err(Error::Proof);
        }
        Ok((self.credential, self.core_keys))
    }
}

/// A message of the delivery service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsMessage {
    /// Client → Core: join the conference's group with this KeyPackage.
    Join {
        /// The KeyPackage.
        key_package: Vec<u8>,
    },
    /// Core → client (reply to `Join`): no group yet, create it and be its committer.
    Create,
    /// Core → client (reply to `Join`): wait for a welcome.
    Wait,
    /// Core → client (reply to `Join`): the group has [`crate::MAX_MEMBERS`] members.
    Full,
    /// Core → committer: add these members with their KeyPackages.
    Add {
        /// Their SIP URIs.
        members: Vec<String>,
        /// Their KeyPackages, in the same order.
        key_packages: Vec<Vec<u8>>,
    },
    /// Core → committer: remove these members.
    Remove {
        /// Their SIP URIs.
        members: Vec<String>,
    },
    /// Core → client: you are the committer now (the previous one left).
    Committer,
    /// Client → Core: a commit on `epoch`, adding and removing the named members, with the
    /// welcome for the added ones. Core → members: the commit to apply (no welcome).
    Commit {
        /// The epoch the commit is on.
        epoch: u64,
        /// The MLS commit.
        commit: Vec<u8>,
        /// The members added.
        added: Vec<String>,
        /// The members removed.
        removed: Vec<String>,
        /// The welcome for the added members (empty towards the members).
        welcome: Vec<u8>,
    },
    /// Core → committer (reply to `Commit`): accepted, the group is now at `epoch`.
    Accepted {
        /// See above.
        epoch: u64,
    },
    /// Core → client (reply to `Commit`): refused, another commit made the group's epoch
    /// `epoch`; wait for it.
    Stale {
        /// See above.
        epoch: u64,
    },
    /// Core → added member: the welcome.
    Welcome {
        /// The MLS Welcome.
        welcome: Vec<u8>,
    },
    /// Client → Core (after `Create`): the group exists at `epoch`.
    Created {
        /// See above.
        epoch: u64,
    },
    /// Client → Core: an MLS application message (RFC 9420 §6.3.1, a PrivateMessage) of
    /// `epoch` for the members named in `to` (all others when empty) – the meeting's content.
    /// Core → member: the message as it came. The service never reads it; who sent it the
    /// receiver learns from MLS (§6.3.2), not from the service.
    Application {
        /// See above.
        epoch: u64,
        /// See above.
        to: Vec<String>,
        /// The MLS PrivateMessage.
        message: Vec<u8>,
    },
    /// Core → member (reply to `Application`): `message` was not sent, the group is at
    /// `epoch`; send it again once there.
    Later {
        /// See above.
        epoch: u64,
        /// See above.
        message: Vec<u8>,
    },
}

impl DsMessage {
    /// The wire form.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Join { key_package } => {
                let mut w = Writer::new(1);
                w.bytes(key_package);
                w.0
            }
            Self::Create => vec![2],
            Self::Wait => vec![3],
            Self::Full => vec![4],
            Self::Add {
                members,
                key_packages,
            } => {
                let mut w = Writer::new(5);
                w.uris(members);
                w.0.extend_from_slice(&(key_packages.len() as u32).to_be_bytes());
                for k in key_packages {
                    w.bytes(k);
                }
                w.0
            }
            Self::Remove { members } => {
                let mut w = Writer::new(6);
                w.uris(members);
                w.0
            }
            Self::Committer => vec![7],
            Self::Commit {
                epoch,
                commit,
                added,
                removed,
                welcome,
            } => {
                let mut w = Writer::new(8);
                w.u64(*epoch);
                w.bytes(commit);
                w.uris(added);
                w.uris(removed);
                w.bytes(welcome);
                w.0
            }
            Self::Accepted { epoch } => {
                let mut w = Writer::new(9);
                w.u64(*epoch);
                w.0
            }
            Self::Stale { epoch } => {
                let mut w = Writer::new(10);
                w.u64(*epoch);
                w.0
            }
            Self::Welcome { welcome } => {
                let mut w = Writer::new(11);
                w.bytes(welcome);
                w.0
            }
            Self::Created { epoch } => {
                let mut w = Writer::new(12);
                w.u64(*epoch);
                w.0
            }
            Self::Application { epoch, to, message } => {
                let mut w = Writer::new(13);
                w.u64(*epoch);
                w.uris(to);
                w.bytes(message);
                w.0
            }
            Self::Later { epoch, message } => {
                let mut w = Writer::new(14);
                w.u64(*epoch);
                w.bytes(message);
                w.0
            }
        }
    }

    /// The message as it goes on the wire: itself when it fits one SIP message, else its parts
    /// under `id` (which the sender does not repeat soon); `None` above [`MAX_ASSEMBLED`].
    ///
    /// A part (our own framing, inference: SIP INFO bodies are the package's, RFC 6086 §4.2):
    /// kind [`PART_KIND`], `id` (8 octets), index and count (one each), the length (4) and that
    /// much of the encoded message, cut at [`PART_DATA`]; parts of one message come in any
    /// order. A part is no message, so a message can never be made of parts of parts.
    pub fn encode_parts(&self, id: u64) -> Option<Vec<Vec<u8>>> {
        let body = self.encode();
        if body.len() <= MAX_DS_MESSAGE {
            return Some(vec![body]);
        }
        if body.len() > MAX_ASSEMBLED {
            return None;
        }
        let count = u8::try_from(body.len().div_ceil(PART_DATA)).ok()?;
        let parts = body
            .chunks(PART_DATA)
            .zip(0u8..)
            .map(|(data, index)| {
                let mut p = Vec::with_capacity(PART_HEADER + data.len());
                p.push(PART_KIND);
                p.extend_from_slice(&id.to_be_bytes());
                p.extend_from_slice(&[index, count]);
                p.extend_from_slice(&(data.len() as u32).to_be_bytes());
                p.extend_from_slice(data);
                p
            })
            .collect();
        Some(parts)
    }

    /// One SIP message's body, at most [`MAX_DS_MESSAGE`].
    pub fn decode(data: &[u8]) -> Result<Self, Error> {
        if data.len() > MAX_DS_MESSAGE {
            return Err(Error::TooLarge);
        }
        Self::decode_within(data, MAX_DS_MESSAGE)
    }

    /// A message whose byte strings are `max` octets at most.
    fn decode_within(data: &[u8], max: usize) -> Result<Self, Error> {
        let mut r = Reader(data);
        let kind = r.u8()?;
        let m = match kind {
            1 => Self::Join {
                key_package: r.bytes(max)?,
            },
            2 => Self::Create,
            3 => Self::Wait,
            4 => Self::Full,
            5 => {
                let members = r.uris()?;
                let n = r.u32()?;
                if n != members.len() {
                    return Err(Error::Malformed);
                }
                let key_packages = (0..n).map(|_| r.bytes(max)).collect::<Result<_, _>>()?;
                Self::Add {
                    members,
                    key_packages,
                }
            }
            6 => Self::Remove { members: r.uris()? },
            7 => Self::Committer,
            8 => Self::Commit {
                epoch: r.u64()?,
                commit: r.bytes(max)?,
                added: r.uris()?,
                removed: r.uris()?,
                welcome: r.bytes(max)?,
            },
            9 => Self::Accepted { epoch: r.u64()? },
            10 => Self::Stale { epoch: r.u64()? },
            11 => Self::Welcome {
                welcome: r.bytes(max)?,
            },
            12 => Self::Created { epoch: r.u64()? },
            13 => Self::Application {
                epoch: r.u64()?,
                to: r.uris()?,
                message: r.bytes(max)?,
            },
            14 => Self::Later {
                epoch: r.u64()?,
                message: r.bytes(max)?,
            },

            _ => return Err(Error::Malformed),
        };
        r.end()?;
        Ok(m)
    }
}

/// Puts a peer's parts together again: one message at a time (a part of another `id` or
/// count drops the one begun), at most [`MAX_PARTS`] parts of [`PART_DATA`] and
/// [`MAX_ASSEMBLED`] octets in all (SR-108 in the client, SRV-SR-62 on the Core).
#[derive(Debug, Default)]
pub struct Assembler {
    id: u64,
    count: u8,
    parts: std::collections::BTreeMap<u8, Vec<u8>>,
}

impl Assembler {
    /// One SIP message's body: a whole message as it is, a part kept – and the message once
    /// all its parts are in.
    pub fn receive(&mut self, body: &[u8]) -> Result<Option<DsMessage>, Error> {
        if body.first() != Some(&PART_KIND) {
            return DsMessage::decode(body).map(Some);
        }
        if body.len() > MAX_DS_MESSAGE {
            return Err(Error::TooLarge);
        }
        let mut r = Reader(body);
        r.u8()?;
        let (id, index, count) = (r.u64()?, r.u8()?, r.u8()?);
        let n = r.u32()?;
        let data = r.take(n)?;
        r.end()?;
        if !(2..=MAX_PARTS).contains(&usize::from(count))
            || index >= count
            || data.is_empty()
            || data.len() > PART_DATA
        {
            return Err(Error::Malformed);
        }
        if (id, count) != (self.id, self.count) {
            *self = Self {
                id,
                count,
                ..Self::default()
            };
        }
        self.parts.insert(index, data.to_vec());
        if self.parts.len() < usize::from(count) {
            return Ok(None);
        }
        let parts = std::mem::take(&mut self.parts);
        *self = Self::default();
        let octets: usize = parts.values().map(Vec::len).sum();
        if octets > MAX_ASSEMBLED {
            return Err(Error::TooLarge);
        }
        let mut whole = Vec::with_capacity(octets);
        for p in parts.values() {
            whole.extend_from_slice(p);
        }
        DsMessage::decode_within(&whole, MAX_ASSEMBLED).map(Some)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn all() -> Vec<DsMessage> {
        let u = |s: &str| s.to_owned();
        vec![
            DsMessage::Join {
                key_package: vec![1, 2, 3],
            },
            DsMessage::Create,
            DsMessage::Wait,
            DsMessage::Full,
            DsMessage::Add {
                members: vec![u("sip:bob@example.com"), u("sip:carol@example.com")],
                key_packages: vec![vec![4], vec![5, 6]],
            },
            DsMessage::Remove {
                members: vec![u("sip:bob@example.com")],
            },
            DsMessage::Committer,
            DsMessage::Commit {
                epoch: 7,
                commit: vec![9; 40],
                added: vec![u("sip:carol@example.com")],
                removed: vec![],
                welcome: vec![8; 3],
            },
            DsMessage::Accepted { epoch: 8 },
            DsMessage::Stale { epoch: 9 },
            DsMessage::Welcome { welcome: vec![1] },
            DsMessage::Created { epoch: 0 },
            DsMessage::Application {
                epoch: 4,
                to: vec![u("sip:b@example.com")],
                message: vec![5, 6],
            },
            DsMessage::Application {
                epoch: 4,
                to: vec![],
                message: vec![],
            },
            DsMessage::Later {
                epoch: 5,
                message: vec![5, 6],
            },
        ]
    }

    fn welcome(n: usize) -> DsMessage {
        DsMessage::Welcome {
            welcome: (0..n).map(|i| i as u8).collect(),
        }
    }

    #[test]
    fn large_messages_go_in_parts_and_come_together() {
        // One that fits goes whole.
        let small = welcome(10);
        assert_eq!(small.encode_parts(1), Some(vec![small.encode()]));
        let mut a = Assembler::default();
        assert_eq!(a.receive(&small.encode()), Ok(Some(small.clone())));
        // The largest in parts, in any order, a whole message between them.
        let big = welcome(MAX_ASSEMBLED - 5);
        let mut parts = big.encode_parts(7).unwrap();
        assert_eq!(parts.len(), MAX_PARTS);
        assert!(parts.iter().all(|p| p.len() <= MAX_DS_MESSAGE));
        parts.reverse();
        let last = parts.pop().unwrap();
        for p in &parts {
            assert_eq!(a.receive(p), Ok(None));
        }
        assert_eq!(a.receive(&small.encode()), Ok(Some(small.clone())));
        assert_eq!(a.receive(&last), Ok(Some(big.clone())));
        // Above the bound: not sent.
        assert_eq!(welcome(MAX_ASSEMBLED).encode_parts(1), None);
        // A part of another message drops the one begun; a part again replaces itself.
        let two = welcome(MAX_DS_MESSAGE + 10).encode_parts(8).unwrap();
        let three = welcome(2 * MAX_DS_MESSAGE).encode_parts(9).unwrap();
        assert_eq!(a.receive(&three[0]), Ok(None));
        assert_eq!(a.receive(&two[0]), Ok(None));
        assert_eq!(a.receive(&two[0]), Ok(None));
        assert_eq!(a.receive(&three[1]), Ok(None));
        assert_eq!(a.receive(&three[2]), Ok(None));
        assert_eq!(a.receive(&three[0]), Ok(Some(welcome(2 * MAX_DS_MESSAGE))));
    }

    #[test]
    fn hostile_parts_are_refused() {
        let part = |index: u8, count: u8, data: Vec<u8>| {
            let mut p = vec![PART_KIND];
            p.extend_from_slice(&1u64.to_be_bytes());
            p.extend_from_slice(&[index, count]);
            p.extend_from_slice(&(data.len() as u32).to_be_bytes());
            p.extend_from_slice(&data);
            p
        };
        let mut a = Assembler::default();
        // One part only, past its count, empty, too many parts, a part too long.
        assert!(a.receive(&part(0, 1, vec![1])).is_err());
        assert!(a.receive(&part(2, 2, vec![1])).is_err());
        assert!(a.receive(&part(0, 2, vec![])).is_err());
        assert!(a.receive(&part(0, MAX_PARTS as u8 + 1, vec![1])).is_err());
        assert!(a.receive(&part(0, 2, vec![1; PART_DATA + 1])).is_err());
        // Parts that make a part, or nothing whole.
        let inner = part(0, 2, vec![1]);
        let mut cut = inner.chunks(inner.len() / 2 + 1);
        assert_eq!(
            a.receive(&part(0, 2, cut.next().unwrap().to_vec())),
            Ok(None)
        );
        assert!(a
            .receive(&part(1, 2, cut.next().unwrap().to_vec()))
            .is_err());
        assert_eq!(a.receive(&part(0, 2, vec![99])), Ok(None));
        assert!(a.receive(&part(1, 2, vec![1])).is_err());
        // More octets than a message may have: refused, and what was begun dropped.
        let mut a = Assembler::default();
        let full = |index: u8| part(index, MAX_PARTS as u8, vec![0; PART_DATA]);
        for i in 0..MAX_PARTS as u8 - 1 {
            assert_eq!(a.receive(&full(i)), Ok(None));
        }
        assert_eq!(a.receive(&full(MAX_PARTS as u8 - 1)), Err(Error::TooLarge));
        assert_eq!(a.parts.len(), 0);
        // A part cut short or with more after it.
        let p = part(0, 2, vec![1, 2]);
        assert!(a.receive(&p[..p.len() - 1]).is_err());
        assert!(a.receive(&[p.as_slice(), &[0]].concat()).is_err());
    }

    #[test]
    fn messages_round_trip() {
        for m in all() {
            assert_eq!(DsMessage::decode(&m.encode()).unwrap(), m);
        }
    }

    #[test]
    fn hostile_messages_are_refused() {
        for m in all() {
            let e = m.encode();
            for cut in 0..e.len() {
                if let Ok(d) = DsMessage::decode(&e[..cut]) {
                    panic!("truncation {cut} of {m:?} decoded as {d:?}");
                }
            }
            let mut long = e.clone();
            long.push(0);
            assert!(DsMessage::decode(&long).is_err());
        }
        assert!(DsMessage::decode(&[0]).is_err());
        assert!(DsMessage::decode(&[13]).is_err());
        assert_eq!(
            DsMessage::decode(&vec![2; MAX_DS_MESSAGE + 1]),
            Err(Error::TooLarge)
        );
        // A URI that is not sip:, one with a space, too many.
        let bad = |uri: &str| {
            let mut w = Writer::new(6);
            w.uris(&[uri.to_owned()]);
            DsMessage::decode(&w.0)
        };
        assert!(bad("tel:+1").is_err());
        assert!(bad("sip:a b@example.com").is_err());
        assert!(bad(&format!("sip:{}", "a".repeat(MAX_URI))).is_err());
        let mut w = Writer::new(6);
        w.uris(&vec!["sip:a@b".to_owned(); MAX_URIS + 1]);
        assert!(DsMessage::decode(&w.0).is_err());
        // A length past the end, members and KeyPackages out of step.
        assert!(DsMessage::decode(&[1, 0, 0, 0, 9, 1]).is_err());
        let mut w = Writer::new(5);
        w.uris(&["sip:a@b".to_owned()]);
        w.0.extend_from_slice(&0u32.to_be_bytes());
        assert!(DsMessage::decode(&w.0).is_err());
    }

    #[test]
    fn the_proof_of_possession_binds_uri_and_key() {
        let (sk, pk) = hybrid_sig::generate().unwrap();
        let req = CredentialRequest::new("sip:alice@example.com", &sk, &pk).unwrap();
        let req = CredentialRequest::decode(&req.encode()).unwrap();
        req.verify("sip:alice@example.com").unwrap();
        assert_eq!(req.verify("sip:mallory@example.com"), Err(Error::Proof));
        let (_, other) = hybrid_sig::generate().unwrap();
        let swapped = CredentialRequest {
            member_key: other,
            proof: req.proof.clone(),
        };
        assert_eq!(swapped.verify("sip:alice@example.com"), Err(Error::Proof));
        let e = req.encode();
        for cut in [0, 1, 5, e.len() - 1] {
            assert!(CredentialRequest::decode(&e[..cut]).is_err());
        }
        let mut long = e;
        long.push(0);
        assert!(CredentialRequest::decode(&long).is_err());
    }
}
