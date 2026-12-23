//! A conference end to end in one process: the Core's delivery service and several clients
//! with Core credentials, messages routed as the focus would.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::{BTreeMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

use commscraft_e2ee::ds::Ds;
use commscraft_e2ee::engine::{Engine, Stream};
use commscraft_e2ee::wire::DsMessage;
use commscraft_mls_suite::credential::{issue, signing_identity, CoreIdentityProvider};
use commscraft_mls_suite::hybrid_sig;
use commscraft_mls_suite::provider::{SuiteCryptoProvider, CIPHER_SUITE};
use mls_rs::client_builder::MlsConfig;
use mls_rs::Client;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Core {
    sk: Vec<u8>,
    pk: Vec<u8>,
}

fn client(core: &Core, signer: &Core, uri: &str) -> Client<impl MlsConfig> {
    let (secret, public) = hybrid_sig::generate().unwrap();
    let cred = issue(
        &signer.sk,
        &signer.pk,
        uri,
        &public,
        now() - 60,
        now() + 3600,
    )
    .unwrap();
    Client::builder()
        .identity_provider(CoreIdentityProvider::new([&core.pk[..]]).unwrap())
        .crypto_provider(SuiteCryptoProvider)
        .signing_identity(
            signing_identity(cred, public),
            secret.to_vec().into(),
            CIPHER_SUITE,
        )
        .build()
}

/// The focus: routes client messages to the delivery service and its answers back.
struct Focus<C: MlsConfig> {
    ds: Ds,
    clients: BTreeMap<String, Engine<C>>,
    /// Messages towards the service, by sender.
    up: VecDeque<(String, DsMessage)>,
    /// Messages towards clients.
    down: VecDeque<(String, DsMessage)>,
}

impl<C: MlsConfig> Focus<C> {
    fn new() -> Self {
        Self {
            ds: Ds::new(),
            clients: BTreeMap::new(),
            up: VecDeque::new(),
            down: VecDeque::new(),
        }
    }

    fn enter(&mut self, uri: &str, client: Client<C>) {
        let mut e = Engine::new(client, uri).unwrap();
        let join = e.join().unwrap();
        self.clients.insert(uri.to_owned(), e);
        self.up.push_back((uri.to_owned(), join));
        self.run();
    }

    fn leave(&mut self, uri: &str) {
        self.clients.remove(uri);
        for o in self.ds.leave(uri) {
            self.down.push_back((o.to, o.message));
        }
        self.run();
    }

    fn run(&mut self) {
        for _ in 0..10_000 {
            if let Some((from, m)) = self.up.pop_front() {
                // Through the wire format, as over SIP.
                let m = DsMessage::decode(&m.encode()).unwrap();
                let (reply, outs) = match m {
                    DsMessage::Join { key_package } => self.ds.join(&from, key_package),
                    DsMessage::Created { epoch } => {
                        let outs = self.ds.created(&from, epoch);
                        for o in outs {
                            self.down.push_back((o.to, o.message));
                        }
                        continue;
                    }
                    DsMessage::Commit {
                        epoch,
                        commit,
                        added,
                        removed,
                        welcome,
                    } => self
                        .ds
                        .commit(&from, epoch, commit, added, removed, welcome),
                    other => panic!("not for the service: {other:?}"),
                };
                self.down.push_back((from, reply));
                for o in outs {
                    self.down.push_back((o.to, o.message));
                }
            } else if let Some((to, m)) = self.down.pop_front() {
                let m = DsMessage::decode(&m.encode()).unwrap();
                let Some(e) = self.clients.get_mut(&to) else {
                    continue;
                };
                for reply in e.handle(m).unwrap() {
                    self.up.push_back((to.clone(), reply));
                }
            } else {
                return;
            }
        }
        panic!("the conference does not settle");
    }

    fn engine(&mut self, uri: &str) -> &mut Engine<C> {
        self.clients.get_mut(uri).unwrap()
    }

    /// `from` sends a frame; every other client in the group reads it.
    fn talk(&mut self, from: &str, text: &[u8]) -> Vec<u8> {
        let ct = self.engine(from).encrypt(Stream::Audio, text).unwrap();
        let others: Vec<String> = self
            .clients
            .keys()
            .filter(|k| *k != from)
            .cloned()
            .collect();
        for o in others {
            assert_eq!(
                self.engine(&o).decrypt(Stream::Audio, &ct).unwrap(),
                text,
                "{o}"
            );
        }
        ct
    }
}

fn uri(n: &str) -> String {
    format!("sip:{n}@example.com")
}

#[test]
fn members_join_talk_and_leave() {
    let (sk, pk) = hybrid_sig::generate().unwrap();
    let core = Core {
        sk: sk.to_vec(),
        pk,
    };
    let mut f = Focus::new();
    let (a, b, c, d) = (uri("alice"), uri("bob"), uri("carol"), uri("dave"));
    f.enter(&a, client(&core, &core, &a));
    assert!(f.engine(&a).is_committer());
    f.enter(&b, client(&core, &core, &b));
    f.enter(&c, client(&core, &core, &c));
    assert_eq!(f.ds.members(), [a.clone(), b.clone(), c.clone()]);
    let epoch = f.engine(&a).epoch().unwrap();
    for x in [&b, &c] {
        assert_eq!(f.engine(x).epoch(), Some(epoch));
        assert_eq!(f.engine(x).members().len(), 3);
    }
    f.talk(&a, b"from alice");
    f.talk(&b, b"from bob");
    // Video goes under its own KID and does not decrypt as audio.
    let v = f.engine(&c).encrypt(Stream::Video, b"frame").unwrap();
    assert_eq!(f.engine(&a).decrypt(Stream::Video, &v).unwrap(), b"frame");
    assert!(f.engine(&b).decrypt(Stream::Audio, &v).is_err());

    // Carol leaves: she is removed, and the next epoch is closed to her.
    let mut carol = f.clients.remove(&c).unwrap();
    for o in f.ds.leave(&c) {
        f.down.push_back((o.to, o.message));
    }
    f.run();
    assert_eq!(f.engine(&a).members().len(), 2);
    let after = f.talk(&a, b"without carol");
    assert!(carol.decrypt(Stream::Audio, &after).is_err());

    // The committer leaves: bob takes over and adds dave.
    f.leave(&a);
    assert!(f.engine(&b).is_committer());
    assert_eq!(f.engine(&b).members().len(), 1);
    f.enter(&d, client(&core, &core, &d));
    assert_eq!(f.engine(&d).members().len(), 2);
    f.talk(&d, b"hello bob");
    f.talk(&b, b"hello dave");
}

#[test]
fn a_member_the_core_does_not_vouch_for_stays_out() {
    let (sk, pk) = hybrid_sig::generate().unwrap();
    let core = Core {
        sk: sk.to_vec(),
        pk,
    };
    let (rsk, rpk) = hybrid_sig::generate().unwrap();
    let rogue = Core {
        sk: rsk.to_vec(),
        pk: rpk,
    };
    let mut f = Focus::new();
    let (a, m, b) = (uri("alice"), uri("mallory"), uri("bob"));
    f.enter(&a, client(&core, &core, &a));
    f.enter(&m, client(&core, &rogue, &m));
    f.enter(&b, client(&core, &core, &b));
    assert_eq!(f.engine(&a).members().len(), 2);
    assert_eq!(f.engine(&m).epoch(), None);
    let ct = f.engine(&a).encrypt(Stream::Audio, b"secret").unwrap();
    assert_eq!(f.engine(&b).decrypt(Stream::Audio, &ct).unwrap(), b"secret");
    assert!(f.engine(&m).decrypt(Stream::Audio, &ct).is_err());
}

#[test]
fn a_stale_commit_is_retried() {
    let (sk, pk) = hybrid_sig::generate().unwrap();
    let core = Core {
        sk: sk.to_vec(),
        pk,
    };
    let mut f = Focus::new();
    let (a, b, c) = (uri("alice"), uri("bob"), uri("carol"));
    f.enter(&a, client(&core, &core, &a));
    f.enter(&b, client(&core, &core, &b));
    // Bob also commits (an update) on the same epoch before alice's next commit lands.
    let epoch = f.engine(&a).epoch().unwrap();
    f.engine(&b).handle(DsMessage::Committer).unwrap();
    let mut e = Engine::new(client(&core, &core, &c), &c).unwrap();
    let join = e.join().unwrap();
    f.clients.insert(c.clone(), e);
    let DsMessage::Join { key_package } = join else {
        panic!()
    };
    // Both get carol's join; alice's commit reaches the service first.
    let to_a = f
        .engine(&a)
        .handle(DsMessage::Add {
            members: vec![c.clone()],
            key_packages: vec![key_package.clone()],
        })
        .unwrap();
    let to_b = f
        .engine(&b)
        .handle(DsMessage::Add {
            members: vec![c.clone()],
            key_packages: vec![key_package.clone()],
        })
        .unwrap();
    f.ds.join(&c, key_package);
    for m in to_a {
        f.up.push_back((a.clone(), m));
    }
    for m in to_b {
        f.up.push_back((b.clone(), m));
    }
    f.run();
    assert_eq!(f.engine(&a).epoch(), Some(epoch + 1));
    assert_eq!(f.engine(&b).epoch(), Some(epoch + 1));
    assert_eq!(f.engine(&c).epoch(), Some(epoch + 1));
    f.talk(&c, b"in");
}

/// The path the apps take: the Core issues, the member stores, the session runs the
/// conference, the media path gets the keys of each epoch.
#[test]
fn stored_members_meet_with_issued_credentials() {
    use commscraft_e2ee::engine::conference;
    use commscraft_e2ee::media::MediaKeys;
    use commscraft_e2ee::service::{CoreKey, Issuer};
    use commscraft_e2ee::store::Member;
    use commscraft_e2ee::wire::{CredentialRequest, CredentialResponse};

    let issuer = Issuer::new(CoreKey::from_root(&[4; 32]).unwrap(), vec![]).unwrap();
    let announced = issuer.fingerprints();
    let member = |u: &str| {
        let mut m = Member::generate().unwrap();
        let req = CredentialRequest::new(u, &m.secret, &m.public).unwrap();
        let resp = issuer.issue(u, &req.encode(), now()).unwrap();
        let resp = CredentialResponse::decode(&resp.encode()).unwrap();
        (m.credential, m.core_keys) = resp.accept(&announced, u, &m.public, now()).unwrap();
        Member::decode(&m.encode()).unwrap()
    };
    let (a, b) = (uri("alice"), uri("bob"));
    let (ma, mb) = (member(&a), member(&b));
    assert!(conference(&ma, &b, now()).is_err());
    let mut ca = conference(&ma, &a, now()).unwrap();
    let mut cb = conference(&mb, &b, now()).unwrap();
    let mut ds = Ds::new();
    let DsMessage::Join { key_package } = ca.join().unwrap() else {
        panic!()
    };
    let (reply, _) = ds.join(&a, key_package);
    let up = ca.handle(reply).unwrap();
    let DsMessage::Created { epoch } = up[0].clone() else {
        panic!()
    };
    ds.created(&a, epoch);
    let DsMessage::Join { key_package } = cb.join().unwrap() else {
        panic!()
    };
    let (_, outs) = ds.join(&b, key_package);
    let mut queue: VecDeque<(String, DsMessage)> =
        outs.into_iter().map(|o| (o.to, o.message)).collect();
    while let Some((to, m)) = queue.pop_front() {
        let c = if to == a { &mut ca } else { &mut cb };
        for r in c.handle(m).unwrap() {
            if let DsMessage::Commit {
                epoch,
                commit,
                added,
                removed,
                welcome,
            } = r
            {
                let (reply, outs) = ds.commit(&to, epoch, commit, added, removed, welcome);
                queue.push_back((to.clone(), reply));
                queue.extend(outs.into_iter().map(|o| (o.to, o.message)));
            }
        }
    }
    assert_eq!(ca.epoch(), cb.epoch());
    assert_eq!(cb.members().len(), 2);
    let (mut ka, mut kb) = (MediaKeys::new().unwrap(), MediaKeys::new().unwrap());
    for k in ca.take_keys() {
        ka.add(&k).unwrap();
    }
    for k in cb.take_keys() {
        kb.add(&k).unwrap();
    }
    let ct = ka.encrypt(Stream::Audio, b"hi").unwrap();
    assert_eq!(kb.decrypt(Stream::Audio, &ct).unwrap(), b"hi");
}
