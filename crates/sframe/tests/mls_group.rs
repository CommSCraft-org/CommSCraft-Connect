//! SFrame keyed by a real MLS group of the CommSCraft Connect suite (RFC 9605 §5.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use commscraft_mls_suite::provider::{SuiteCryptoProvider, CIPHER_SUITE};
use commscraft_sframe::mls::{MlsSframe, EXPORTER_CONTEXT, EXPORTER_LABEL, EXPORTER_LEN};
use commscraft_sframe::Error;
use mls_rs::client_builder::MlsConfig;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::{CipherSuiteProvider, Client, CryptoProvider, Group};

fn client(name: &str) -> Client<impl MlsConfig> {
    let crypto = SuiteCryptoProvider;
    let suite = crypto.cipher_suite_provider(CIPHER_SUITE).unwrap();
    let (secret, public) = suite.signature_key_generate().unwrap();
    let credential = BasicCredential::new(name.as_bytes().to_vec());
    let identity = SigningIdentity::new(credential.into_credential(), public);
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .signing_identity(identity, secret, CIPHER_SUITE)
        .build()
}

/// Feeds the group's current epoch into the member's SFrame keys.
fn key<C: MlsConfig>(group: &Group<C>, sframe: &mut MlsSframe) {
    let base = group
        .export_secret(EXPORTER_LABEL, EXPORTER_CONTEXT, EXPORTER_LEN)
        .unwrap();
    let leaves = group
        .roster()
        .members_iter()
        .map(|m| m.index + 1)
        .max()
        .unwrap();
    sframe
        .add_epoch(
            group.current_epoch(),
            base.as_bytes(),
            leaves,
            group.current_member_index(),
        )
        .unwrap();
}

#[test]
fn a_conference_group_keys_sframe() {
    let (alice, bob, carol) = (client("alice"), client("bob"), client("carol"));
    let mut alice_group = alice.group_builder().unwrap().build().unwrap();
    let bob_kp = bob
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap();
    let carol_kp = carol
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap();
    let commit = alice_group
        .commit_builder()
        .add_member(bob_kp)
        .unwrap()
        .add_member(carol_kp)
        .unwrap()
        .build()
        .unwrap();
    alice_group.apply_pending_commit().unwrap();
    let welcome = &commit.welcome_messages[0];
    let (mut bob_group, _) = bob.join_group(None, welcome, None).unwrap();
    let (carol_group, _) = carol.join_group(None, welcome, None).unwrap();

    let (mut a, mut b, mut c) = (
        MlsSframe::new(4).unwrap(),
        MlsSframe::new(4).unwrap(),
        MlsSframe::new(4).unwrap(),
    );
    key(&alice_group, &mut a);
    key(&bob_group, &mut b);
    key(&carol_group, &mut c);

    let audio = a.encrypt(0, b"rtp header", b"opus frame").unwrap();
    assert_eq!(b.decrypt(b"rtp header", &audio).unwrap(), b"opus frame");
    assert_eq!(c.decrypt(b"rtp header", &audio).unwrap(), b"opus frame");
    let video = b.encrypt(1, b"", b"av1 frame").unwrap();
    assert_eq!(a.decrypt(b"", &video).unwrap(), b"av1 frame");
    assert_eq!(c.decrypt(b"", &video).unwrap(), b"av1 frame");
    assert_eq!(c.decrypt(b"other header", &audio), Err(Error::Replay));
    let fresh = a.encrypt(0, b"rtp header", b"next").unwrap();
    assert_eq!(c.decrypt(b"other header", &fresh), Err(Error::Decrypt));

    // Carol leaves: the next epoch's frames are closed to her.
    let commit = alice_group
        .commit_builder()
        .remove_member(carol_group.current_member_index())
        .unwrap()
        .build()
        .unwrap();
    alice_group.apply_pending_commit().unwrap();
    bob_group
        .process_incoming_message(commit.commit_message)
        .unwrap();
    key(&alice_group, &mut a);
    key(&bob_group, &mut b);
    let after = a.encrypt(0, b"", b"without carol").unwrap();
    assert_eq!(b.decrypt(b"", &after).unwrap(), b"without carol");
    assert!(c.decrypt(b"", &after).is_err());
}
