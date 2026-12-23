//! A conference group of three CommSCraft Connect clients with the suite, through `mls-rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use commscraft_mls_suite::provider::{SuiteCryptoProvider, CIPHER_SUITE};
use mls_rs::client_builder::MlsConfig;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider, MlsMessage};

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

fn application_data(msg: ReceivedMessage) -> Vec<u8> {
    match msg {
        ReceivedMessage::ApplicationMessage(m) => m.data().to_vec(),
        other => panic!("not an application message: {other:?}"),
    }
}

#[test]
fn three_members_share_a_group_with_the_suite() {
    let (alice, bob, carol) = (client("alice"), client("bob"), client("carol"));
    let mut alice_group = alice.group_builder().unwrap().build().unwrap();
    assert_eq!(alice_group.cipher_suite(), CIPHER_SUITE);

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
    let (mut carol_group, _) = carol.join_group(None, welcome, None).unwrap();

    // All members derive the same epoch secret export.
    let a = alice_group.export_secret(b"sframe", b"", 32).unwrap();
    assert_eq!(a, bob_group.export_secret(b"sframe", b"", 32).unwrap());
    assert_eq!(a, carol_group.export_secret(b"sframe", b"", 32).unwrap());

    let msg = alice_group
        .encrypt_application_message(b"hello", Default::default())
        .unwrap();
    let bytes = msg.mls_encode_to_vec().unwrap();
    let copy = MlsMessage::mls_decode(&mut &*bytes).unwrap();
    assert_eq!(
        application_data(bob_group.process_incoming_message(msg).unwrap()),
        b"hello"
    );
    assert_eq!(
        application_data(carol_group.process_incoming_message(copy).unwrap()),
        b"hello"
    );

    // A changed byte anywhere in a private message is refused.
    let msg = bob_group
        .encrypt_application_message(b"secret", Default::default())
        .unwrap();
    let mut bytes = msg.mls_encode_to_vec().unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = MlsMessage::mls_decode(&mut &*bytes).unwrap();
    assert!(alice_group.process_incoming_message(tampered).is_err());

    // Removing a member changes the epoch secret for the rest.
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
    let b = alice_group.export_secret(b"sframe", b"", 32).unwrap();
    assert_eq!(b, bob_group.export_secret(b"sframe", b"", 32).unwrap());
    assert_ne!(a, b);
}

#[test]
fn only_the_suite_is_offered() {
    let crypto = SuiteCryptoProvider;
    assert_eq!(crypto.supported_cipher_suites(), vec![CIPHER_SUITE]);
    for other in CipherSuite::all() {
        assert!(crypto.cipher_suite_provider(other).is_none());
    }
}
