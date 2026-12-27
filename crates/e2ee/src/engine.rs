//! The client side of an end-to-end encrypted conference: the member's MLS group (RFC 9420) and
//! the SFrame keys of each epoch (RFC 9605 §5.2), driven by the delivery service's messages.
//!
//! Sans I/O: [`Engine::handle`] takes a message from the CommSCraft Core's focus and returns the
//! messages to send back. Each new epoch's SFrame key is queued for the media path
//! ([`Engine::take_keys`], [`crate::media::MediaKeys`]); [`Engine::encrypt`] and
//! [`Engine::decrypt`] use the same keys in-process.

use commscraft_mls_suite::credential::MemberCredential;
use commscraft_sframe::mls::{EXPORTER_CONTEXT, EXPORTER_LABEL, EXPORTER_LEN};
use mls_rs::client_builder::MlsConfig;
use mls_rs::group::ContentType;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::Credential;
use mls_rs::mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs::{Client, Group, MlsMessage, MlsMessageDescription};

pub use crate::media::Stream;
use crate::media::{EpochKey, MediaKeys};
use crate::wire::DsMessage;
use crate::Error;

/// A member of the group as the client shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The member's leaf index.
    pub index: u32,
    /// Its SIP URI.
    pub sip_uri: String,
    /// Its signature key.
    pub key: Vec<u8>,
}

struct Pending {
    added: Vec<String>,
    removed: Vec<String>,
}

/// An own application message: (its key, epoch, to, data).
type Sent = (SentKey, u64, Vec<String>, Vec<u8>);

/// What finds an own message again in a [`DsMessage::Later`] that echoes it: its length and
/// last octets (the AEAD tag and what comes before it), not the whole ciphertext. A message
/// the service forges to match one only sends that data again to whom it was for.
type SentKey = (usize, [u8; 32]);

fn sent_key(message: &[u8]) -> SentKey {
    let mut tail = [0u8; 32];
    let n = message.len().min(32);
    if let (Some(t), Some(m)) = (
        tail.get_mut(..n),
        message.get(message.len().saturating_sub(n)..),
    ) {
        t.copy_from_slice(m);
    }
    (message.len(), tail)
}

/// One member's state in one conference.
pub struct Engine<C: MlsConfig> {
    client: Client<C>,
    sip_uri: String,
    group: Option<Group<C>>,
    media: MediaKeys,
    /// Keys of new epochs, not yet taken by the media path (bounded: at most the last few).
    keys: Vec<EpochKey>,
    committer: bool,
    pending: Option<Pending>,
    adds: Vec<(String, Vec<u8>)>,
    removes: Vec<String>,
    /// Application data that arrived: (MLS-authenticated sender, data), the oldest first.
    content: std::collections::VecDeque<(String, Vec<u8>)>,
    /// Own application messages recently sent: (key, epoch, to, data), for a
    /// [`DsMessage::Later`] that names one.
    sent: std::collections::VecDeque<Sent>,
    /// Own data the service refused, to send once this member is at `epoch`: (epoch, to, data).
    waiting: Vec<(u64, Vec<String>, Vec<u8>)>,
    /// Members this committer added since the last [`Engine::take_joined`].
    joined: Vec<String>,
    /// Application messages dropped (did not decode or decrypt, or no content).
    dropped: u64,
    /// Own application data lost (refused and no longer kept, or refused on its own epoch).
    lost: u64,
    /// Content that decrypted but is not padded as this version pads (a member running an
    /// older version), since last taken.
    unpadded: u64,
    /// The member whose commit added this one (GroupInfo.signer of its Welcome, RFC 9420 §12.4.3).
    welcomer: Option<String>,
    /// The service's messages that come in parts (SR-108).
    parts: crate::wire::Assembler,
}

/// Application data kept for the caller, and own data kept for sending again (bounded).
const MAX_CONTENT: usize = 256;
/// Above the session's retries of refused content (64), so a Later after them finds its data.
const MAX_SENT: usize = 128;

/// Members one commit adds at most: their KeyPackages (about 23 KB each) and a welcome of
/// [`crate::MAX_MEMBERS`] (about 1.7 MB) stay well within [`crate::wire::MAX_ASSEMBLED`].
pub const MAX_COMMIT_ADDS: usize = 32;

/// The largest padded application data: below [`crate::wire::MAX_DS_MESSAGE`] with room for
/// the MLS framing, the member's signature and the delivery service's recipients.
pub const MAX_PADDED: usize = 920 * 1024;
/// The authenticated data of padded application data (RFC 9420 §6.3.1: authenticated, not
/// encrypted): data without it – of a member that does not pad – is dropped.
const PADDED_AAD: &[u8] = b"commscraft-padded-1";

/// The group's rules: the defaults, without MLS's own padding (the application data is padded
/// to its buckets before, [`MAX_PADDED`]; a further step would cross the transport's bound).
pub fn mls_rules() -> mls_rs::mls_rules::DefaultMlsRules {
    use mls_rs::client_builder::PaddingMode;
    use mls_rs::mls_rules::{DefaultMlsRules, EncryptionOptions};
    DefaultMlsRules::new().with_encryption_options(EncryptionOptions::new(false, PaddingMode::None))
}

/// The padded size of `len` octets of application data: the next power of two (at least
/// 1 KiB), the largest bucket [`MAX_PADDED`] (RFC 9420 §15.1: within the transport's bound).
fn padded_size(len: usize) -> Option<usize> {
    let need = len.checked_add(1).filter(|n| *n <= MAX_PADDED)?;
    Some(commscraft_sframe::pad::bucket(need).min(MAX_PADDED))
}

impl<C: MlsConfig> std::fmt::Debug for Engine<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("sip_uri", &self.sip_uri)
            .field("epoch", &self.epoch())
            .field("committer", &self.committer)
            .finish_non_exhaustive()
    }
}

fn mls<T, E>(r: Result<T, E>) -> Result<T, Error> {
    r.map_err(|_| Error::Mls)
}

fn uri_of(credential: &Credential) -> Option<String> {
    match credential {
        Credential::Custom(c) => MemberCredential::decode(&c.data).ok().map(|c| c.sip_uri),
        _ => None,
    }
}

impl<C: MlsConfig> Engine<C> {
    /// A member signed in as `sip_uri` with an `mls-rs` client of the CommSCraft suite and the
    /// Core's identity provider.
    pub fn new(client: Client<C>, sip_uri: &str) -> Result<Self, Error> {
        Ok(Self {
            client,
            sip_uri: sip_uri.to_owned(),
            group: None,
            media: MediaKeys::new().map_err(Error::SFrame)?,
            keys: Vec::new(),
            committer: false,
            pending: None,
            adds: Vec::new(),
            removes: Vec::new(),
            content: std::collections::VecDeque::new(),
            sent: std::collections::VecDeque::new(),
            waiting: Vec::new(),
            joined: Vec::new(),
            dropped: 0,
            lost: 0,
            unpadded: 0,
            welcomer: None,
            parts: crate::wire::Assembler::default(),
        })
    }

    /// The first message: join with a fresh KeyPackage.
    pub fn join(&mut self) -> Result<DsMessage, Error> {
        let kp = mls(self.client.generate_key_package_message(
            Default::default(),
            Default::default(),
            None,
        ))?;
        Ok(DsMessage::Join {
            key_package: mls(kp.mls_encode_to_vec())?,
        })
    }

    /// The group's epoch, once this member is in it.
    pub fn epoch(&self) -> Option<u64> {
        self.group.as_ref().map(Group::current_epoch)
    }

    /// Whether this member commits joins and leaves.
    pub fn is_committer(&self) -> bool {
        self.committer
    }

    /// The members of the current epoch.
    pub fn members(&self) -> Vec<Member> {
        let Some(g) = &self.group else {
            return Vec::new();
        };
        g.roster()
            .members_iter()
            .filter_map(|m| {
                Some(Member {
                    index: m.index,
                    sip_uri: uri_of(&m.signing_identity.credential)?,
                    key: m.signing_identity.signature_key.as_bytes().to_vec(),
                })
            })
            .collect()
    }

    /// The address of the member at a leaf, as its credential names it.
    fn uri_at(&self, index: u32) -> Option<String> {
        let m = self.group.as_ref()?.member_at_index(index)?;
        uri_of(&m.signing_identity.credential)
    }

    /// Feeds the current epoch's exporter secret into SFrame.
    fn key(&mut self) -> Result<(), Error> {
        let Some(g) = &self.group else {
            return Err(Error::State);
        };
        let base = mls(g.export_secret(EXPORTER_LABEL, EXPORTER_CONTEXT, EXPORTER_LEN))?;
        let leaves = g
            .roster()
            .members_iter()
            .map(|m| m.index + 1)
            .max()
            .ok_or(Error::State)?;
        let key = EpochKey {
            epoch: g.current_epoch(),
            base_key: zeroize::Zeroizing::new(base.as_bytes().to_vec()),
            group_size: leaves,
            own_index: g.current_member_index(),
        };
        self.media.add(&key).map_err(Error::SFrame)?;
        if self.keys.len() >= 2 {
            self.keys.remove(0);
        }
        self.keys.push(key);
        Ok(())
    }

    /// The SFrame keys of the epochs reached since the last call, oldest first (at most two).
    pub fn take_keys(&mut self) -> Vec<EpochKey> {
        std::mem::take(&mut self.keys)
    }

    /// Handles a message from the delivery service; returns the messages to send to it.
    pub fn handle(&mut self, message: DsMessage) -> Result<Vec<DsMessage>, Error> {
        match message {
            DsMessage::Create => {
                if self.group.is_some() {
                    return Err(Error::State);
                }
                let group = mls(mls(self.client.group_builder())?.build())?;
                let epoch = group.current_epoch();
                self.group = Some(group);
                self.committer = true;
                self.key()?;
                Ok(vec![DsMessage::Created { epoch }])
            }
            DsMessage::Wait | DsMessage::Full => Ok(vec![]),
            DsMessage::Welcome { welcome } => {
                if self.group.is_some() {
                    return Err(Error::State);
                }
                let msg = mls(MlsMessage::mls_decode(&mut &*welcome))?;
                let (group, info) = mls(self.client.join_group(None, &msg, None))?;
                self.group = Some(group);
                // The committer that added this member: the one whose snapshot of the content
                // counts (the GroupInfo of the Welcome is signed by it, RFC 9420 §12.4.3).
                self.welcomer = self.uri_at(info.sender);
                self.key()?;
                Ok(vec![])
            }
            DsMessage::Committer => {
                self.committer = true;
                self.commit_queued()
            }
            DsMessage::Add {
                members,
                key_packages,
            } => {
                for (m, kp) in members.into_iter().zip(key_packages) {
                    self.adds.retain(|(u, _)| *u != m);
                    self.adds.push((m, kp));
                }
                self.commit_queued()
            }
            DsMessage::Remove { members } => {
                for m in members {
                    if m != self.sip_uri && !self.removes.contains(&m) {
                        self.removes.push(m);
                    }
                }
                self.commit_queued()
            }
            DsMessage::Accepted { .. } => {
                let g = self.group.as_mut().ok_or(Error::State)?;
                mls(g.apply_pending_commit())?;
                if let Some(p) = self.pending.take() {
                    self.joined.extend(p.added);
                }
                self.key()?;
                let mut out = self.send_waiting()?;
                out.extend(self.commit_queued()?);
                Ok(out)
            }
            DsMessage::Stale { epoch } => {
                let g = self.group.as_mut().ok_or(Error::State)?;
                g.clear_pending_commit();
                if let Some(p) = self.pending.take() {
                    // Joins and leaves of a refused commit are asked for again.
                    for r in p.removed {
                        if !self.removes.contains(&r) {
                            self.removes.push(r);
                        }
                    }
                    let _ = p.added;
                }
                if g.current_epoch() >= epoch {
                    return self.commit_queued();
                }
                Ok(vec![])
            }
            DsMessage::Commit { commit, .. } => {
                let g = self.group.as_mut().ok_or(Error::State)?;
                if self.pending.take().is_some() {
                    g.clear_pending_commit();
                }
                let msg = mls(MlsMessage::mls_decode(&mut &*commit))?;
                match mls(g.process_incoming_message(msg))? {
                    ReceivedMessage::Commit(_) => {}
                    _ => return Err(Error::Mls),
                }
                self.key()?;
                if self.members().iter().all(|m| m.sip_uri != self.sip_uri) {
                    // Removed: the group is over for this member.
                    self.group = None;
                    self.committer = false;
                    self.waiting.clear();
                    return Ok(vec![]);
                }
                let mut out = self.send_waiting()?;
                out.extend(self.commit_queued()?);
                Ok(out)
            }
            DsMessage::Application { message, .. } => {
                // Content travels as PrivateMessage of the application content type only
                // (RFC 9420 §6; §6.3.1: the content type is authenticated with the ciphertext);
                // anything else – a commit or proposal in disguise – is not processed, so no
                // member can move the group or end it this way. Before a group: dropped too.
                let msg = MlsMessage::mls_decode(&mut &*message).ok().filter(|m| {
                    matches!(
                        m.description(),
                        MlsMessageDescription::PrivateProtocolMessage {
                            content_type: ContentType::Application,
                            ..
                        }
                    )
                });
                let (Some(msg), Some(g)) = (msg, self.group.as_mut()) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return Ok(vec![]);
                };
                // Content that does not decrypt (another epoch, altered on the way) is dropped
                // and counted: it changes no group state, and the meeting's media go on.
                let Ok(received) = g.process_incoming_message(msg) else {
                    self.dropped = self.dropped.saturating_add(1);
                    return Ok(vec![]);
                };
                let ReceivedMessage::ApplicationMessage(m) = received else {
                    self.dropped = self.dropped.saturating_add(1);
                    return Ok(vec![]);
                };
                // Only padded data, at one of the padded sizes, with its marker.
                let data = (m.authenticated_data == PADDED_AAD
                    && padded_size(m.data().len().saturating_sub(1)) == Some(m.data().len()))
                .then(|| commscraft_sframe::pad::unpad(m.data()))
                .flatten();
                let Some(data) = data else {
                    self.dropped = self.dropped.saturating_add(1);
                    self.unpadded = self.unpadded.saturating_add(1);
                    return Ok(vec![]);
                };
                // The sender as MLS authenticated it: its leaf's credential (RFC 9420 §6.3.2).
                let sender = self.uri_at(m.sender_index).ok_or(Error::Mls)?;
                if self.content.len() >= MAX_CONTENT {
                    self.content.pop_front();
                }
                self.content.push_back((sender, data.to_vec()));
                Ok(vec![])
            }
            DsMessage::Later { epoch, message } => {
                // Sent on an epoch the group has left: again, on the current one – now, or
                // once the commit that gets this member there is in.
                // Refused on the epoch it was sent on: this member is no longer one at the
                // service, and sending it again would only be refused again.
                let key = sent_key(&message);
                let found = self
                    .sent
                    .iter()
                    .position(|(k, ..)| *k == key)
                    .and_then(|i| self.sent.remove(i));
                match found {
                    Some((_, sent, to, data)) if sent != epoch && self.waiting.len() < MAX_SENT => {
                        self.waiting.push((epoch, to, data));
                    }
                    _ => self.lost = self.lost.saturating_add(1),
                }
                self.send_waiting()
            }
            DsMessage::Join { .. } | DsMessage::Created { .. } => Err(Error::State),
        }
    }

    /// Application data for the members named in `to` (all when empty): encrypted for the
    /// group's current epoch, kept for a [`DsMessage::Later`].
    pub fn send(&mut self, data: &[u8], to: Vec<String>) -> Result<DsMessage, Error> {
        let g = self.group.as_mut().ok_or(Error::State)?;
        let epoch = g.current_epoch();
        // Padded inside the encryption, so the server sees only the size's order of magnitude
        // (RFC 9420 §15.1); MLS's own padding is off, the size is ours alone.
        let padded = padded_size(data.len())
            .and_then(|size| commscraft_sframe::pad::pad(data, size))
            .ok_or(Error::TooLarge)?;
        let message = mls(
            mls(g.encrypt_application_message(&padded, PADDED_AAD.to_vec()))?.mls_encode_to_vec(),
        )?;
        if self.sent.len() >= MAX_SENT {
            self.sent.pop_front();
        }
        self.sent
            .push_back((sent_key(&message), epoch, to.clone(), data.to_vec()));
        Ok(DsMessage::Application { epoch, to, message })
    }

    /// The refused data whose epoch this member has reached, sent again.
    fn send_waiting(&mut self) -> Result<Vec<DsMessage>, Error> {
        let Some(now) = self.epoch() else {
            return Ok(vec![]);
        };
        let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|(e, _, _)| *e <= now);
        self.waiting = later;
        due.into_iter()
            .map(|(_, to, data)| self.send(&data, to))
            .collect()
    }

    /// Application data that arrived, with its MLS-authenticated sender, the oldest first.
    pub fn take_content(&mut self) -> Vec<(String, Vec<u8>)> {
        self.content.drain(..).collect()
    }

    /// Application messages dropped so far (did not decode or decrypt, or no content).
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Own application data lost (refused and not sent again) since the last call.
    pub fn take_lost(&mut self) -> u64 {
        std::mem::take(&mut self.lost)
    }

    /// Content from members that do not pad as this version does, since last taken.
    pub fn take_unpadded(&mut self) -> u64 {
        std::mem::take(&mut self.unpadded)
    }

    /// The member whose commit added this one, if it joined by a Welcome.
    pub fn welcomer(&self) -> Option<&str> {
        self.welcomer.as_deref()
    }

    /// Members this member added as committer since the last call (for the board's snapshot).
    pub fn take_joined(&mut self) -> Vec<String> {
        std::mem::take(&mut self.joined)
    }

    /// As committer, commits the queued joins and leaves (one commit at a time).
    fn commit_queued(&mut self) -> Result<Vec<DsMessage>, Error> {
        if !self.committer || self.pending.is_some() {
            return Ok(vec![]);
        }
        let members = self.members();
        let Some(g) = self.group.as_mut() else {
            return Ok(vec![]);
        };
        // Removals of members in the group; joins of participants not in it.
        let removes: Vec<(String, u32)> = std::mem::take(&mut self.removes)
            .into_iter()
            .filter_map(|r| {
                members
                    .iter()
                    .find(|m| m.sip_uri == r)
                    .map(|m| (r, m.index))
            })
            .collect();
        let mut adds: Vec<(String, MlsMessage)> = Vec::new();
        // At most MAX_COMMIT_ADDS a commit, so commit and welcome stay within what goes in
        // parts; the others wait for the next one.
        let rest = self.adds.split_off(self.adds.len().min(MAX_COMMIT_ADDS));
        for (u, kp) in std::mem::replace(&mut self.adds, rest) {
            if members.iter().any(|m| m.sip_uri == u) {
                continue;
            }
            if let Ok(m) = MlsMessage::mls_decode(&mut &*kp) {
                adds.push((u, m));
            }
        }
        if removes.is_empty() && adds.is_empty() {
            return Ok(vec![]);
        }
        let epoch = g.current_epoch();
        // A KeyPackage the group refuses (credential, suite) is dropped, the rest go ahead: each
        // is tried in a commit that is built and thrown away.
        let mut good: Vec<(String, MlsMessage)> = Vec::new();
        for (u, kp) in adds {
            let mut b = g.commit_builder();
            for (_, k) in &good {
                b = mls(b.add_member(k.clone()))?;
            }
            let ok = b.add_member(kp.clone()).and_then(|b| b.build()).is_ok();
            g.clear_pending_commit();
            if ok {
                good.push((u, kp));
            }
        }
        let mut b = g.commit_builder();
        for (_, k) in &good {
            b = mls(b.add_member(k.clone()))?;
        }
        for (_, index) in &removes {
            b = mls(b.remove_member(*index))?;
        }
        if good.is_empty() && removes.is_empty() {
            return Ok(vec![]);
        }
        let out = mls(b.build())?;
        let welcome = match out.welcome_messages.first() {
            Some(w) => mls(w.mls_encode_to_vec())?,
            None => Vec::new(),
        };
        let added: Vec<String> = good.into_iter().map(|(u, _)| u).collect();
        let removed: Vec<String> = removes.into_iter().map(|(u, _)| u).collect();
        self.pending = Some(Pending {
            added: added.clone(),
            removed: removed.clone(),
        });
        Ok(vec![DsMessage::Commit {
            epoch,
            commit: mls(out.commit_message.mls_encode_to_vec())?,
            added,
            removed,
            welcome,
        }])
    }

    /// Encrypts one media frame of `stream` for the group.
    pub fn encrypt(&mut self, stream: Stream, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.media.encrypt(stream, frame).map_err(Error::SFrame)
    }

    /// Decrypts one SFrame ciphertext of `stream` from another member.
    pub fn decrypt(&mut self, stream: Stream, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.media
            .decrypt(stream, ciphertext)
            .map_err(Error::SFrame)
    }
}

/// One member's conference, without the `mls-rs` configuration type (for the session).
pub trait Conference: std::fmt::Debug + Send {
    /// See [`Engine::join`].
    fn join(&mut self) -> Result<DsMessage, Error>;
    /// One SIP message's body from the service: the message, once all its parts are in.
    fn assemble(&mut self, body: &[u8]) -> Result<Option<DsMessage>, Error>;
    /// See [`Engine::handle`].
    fn handle(&mut self, message: DsMessage) -> Result<Vec<DsMessage>, Error>;
    /// See [`Engine::epoch`].
    fn epoch(&self) -> Option<u64>;
    /// See [`Engine::is_committer`].
    fn is_committer(&self) -> bool;
    /// See [`Engine::members`].
    fn members(&self) -> Vec<Member>;
    /// See [`Engine::take_keys`].
    fn take_keys(&mut self) -> Vec<EpochKey>;
    /// See [`Engine::send`].
    fn send(&mut self, data: &[u8], to: Vec<String>) -> Result<DsMessage, Error>;
    /// See [`Engine::take_content`].
    fn take_content(&mut self) -> Vec<(String, Vec<u8>)>;
    /// See [`Engine::take_joined`].
    fn take_joined(&mut self) -> Vec<String>;
    /// See [`Engine::take_lost`].
    fn take_lost(&mut self) -> u64;
    /// See [`Engine::take_unpadded`].
    fn take_unpadded(&mut self) -> u64;
    /// See [`Engine::welcomer`].
    fn welcomer(&self) -> Option<&str>;
}

impl<C: MlsConfig + Send> Conference for Engine<C>
where
    Group<C>: Send,
{
    fn join(&mut self) -> Result<DsMessage, Error> {
        Engine::join(self)
    }
    fn assemble(&mut self, body: &[u8]) -> Result<Option<DsMessage>, Error> {
        self.parts.receive(body)
    }
    fn handle(&mut self, message: DsMessage) -> Result<Vec<DsMessage>, Error> {
        Engine::handle(self, message)
    }
    fn epoch(&self) -> Option<u64> {
        Engine::epoch(self)
    }
    fn is_committer(&self) -> bool {
        Engine::is_committer(self)
    }
    fn members(&self) -> Vec<Member> {
        Engine::members(self)
    }
    fn take_keys(&mut self) -> Vec<EpochKey> {
        Engine::take_keys(self)
    }
    fn send(&mut self, data: &[u8], to: Vec<String>) -> Result<DsMessage, Error> {
        Engine::send(self, data, to)
    }
    fn take_content(&mut self) -> Vec<(String, Vec<u8>)> {
        Engine::take_content(self)
    }
    fn take_joined(&mut self) -> Vec<String> {
        Engine::take_joined(self)
    }
    fn take_lost(&mut self) -> u64 {
        Engine::take_lost(self)
    }
    fn take_unpadded(&mut self) -> u64 {
        Engine::take_unpadded(self)
    }
    fn welcomer(&self) -> Option<&str> {
        Engine::welcomer(self)
    }
}

/// The conference of the stored `member`, signed in as `sip_uri`: its credential and key, the
/// Core keys it trusts. Refused without a credential valid now for this URI.
pub fn conference(
    member: &crate::store::Member,
    sip_uri: &str,
    now: u64,
) -> Result<Box<dyn Conference>, Error> {
    use commscraft_mls_suite::credential::{signing_identity, CoreIdentityProvider};
    use commscraft_mls_suite::provider::{SuiteCryptoProvider, CIPHER_SUITE};
    if !member.credential_valid(sip_uri, now, now) {
        return Err(Error::Proof);
    }
    let provider = CoreIdentityProvider::new(member.core_keys.iter().map(Vec::as_slice))
        .map_err(|_| Error::Proof)?;
    let client = Client::builder()
        .mls_rules(mls_rules())
        .identity_provider(provider)
        .crypto_provider(SuiteCryptoProvider)
        .signing_identity(
            signing_identity(member.credential.clone(), member.public.clone()),
            member.secret.to_vec().into(),
            CIPHER_SUITE,
        )
        .build();
    Ok(Box::new(Engine::new(client, sip_uri)?))
}
