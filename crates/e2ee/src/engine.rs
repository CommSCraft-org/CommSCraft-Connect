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
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::Credential;
use mls_rs::mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs::{Client, Group, MlsMessage};

pub use crate::media::Stream;
use crate::media::{EpochKey, MediaKeys};
use crate::wire::DsMessage;
use crate::Error;

/// A member of the group as the client shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub index: u32,
    pub sip_uri: String,
    pub key: Vec<u8>,
}

struct Pending {
    added: Vec<String>,
    removed: Vec<String>,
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
                let (group, _) = mls(self.client.join_group(None, &msg, None))?;
                self.group = Some(group);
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
                self.pending = None;
                self.key()?;
                self.commit_queued()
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
                    return Ok(vec![]);
                }
                self.commit_queued()
            }
            DsMessage::Join { .. } | DsMessage::Created { .. } => Err(Error::State),
        }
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
        for (u, kp) in std::mem::take(&mut self.adds) {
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
    fn join(&mut self) -> Result<DsMessage, Error>;
    fn handle(&mut self, message: DsMessage) -> Result<Vec<DsMessage>, Error>;
    fn epoch(&self) -> Option<u64>;
    fn is_committer(&self) -> bool;
    fn members(&self) -> Vec<Member>;
    fn take_keys(&mut self) -> Vec<EpochKey>;
}

impl<C: MlsConfig + Send> Conference for Engine<C>
where
    Group<C>: Send,
{
    fn join(&mut self) -> Result<DsMessage, Error> {
        Engine::join(self)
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
