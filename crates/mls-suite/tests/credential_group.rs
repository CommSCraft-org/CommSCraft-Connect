//! A conference group whose members carry CommSCraft Core credentials.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::time::{SystemTime, UNIX_EPOCH};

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

fn client(core_sk: &[u8], core_pk: &[u8], trusted: &[u8], uri: &str) -> Client<impl MlsConfig> {
    let (secret, public) = hybrid_sig::generate().unwrap();
    let cred = issue(core_sk, core_pk, uri, &public, now() - 60, now() + 3600).unwrap();
    Client::builder()
        .identity_provider(CoreIdentityProvider::new([trusted]).unwrap())
        .crypto_provider(SuiteCryptoProvider)
        .signing_identity(
            signing_identity(cred, public),
            secret.to_vec().into(),
            CIPHER_SUITE,
        )
        .build()
}

#[test]
fn only_members_the_core_vouches_for_join() {
    let (core_sk, core_pk) = hybrid_sig::generate().unwrap();
    let (rogue_sk, rogue_pk) = hybrid_sig::generate().unwrap();
    let alice = client(&core_sk, &core_pk, &core_pk, "sip:alice@example.com");
    let bob = client(&core_sk, &core_pk, &core_pk, "sip:bob@example.com");
    // Mallory's credential comes from another key than the trusted Core's.
    let mallory = client(&rogue_sk, &rogue_pk, &core_pk, "sip:carol@example.com");

    let mut group = alice.group_builder().unwrap().build().unwrap();
    let bob_kp = bob
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap();
    let commit = group
        .commit_builder()
        .add_member(bob_kp)
        .unwrap()
        .build()
        .unwrap();
    group.apply_pending_commit().unwrap();
    let (bob_group, _) = bob
        .join_group(None, &commit.welcome_messages[0], None)
        .unwrap();
    let roster: Vec<_> = bob_group.roster().members_iter().collect();
    assert_eq!(roster.len(), 2);

    let mallory_kp = mallory
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap();
    let refused = group
        .commit_builder()
        .add_member(mallory_kp)
        .and_then(|b| b.build());
    assert!(refused.is_err());

    // The same URI with a credential of the trusted Core joins.
    let carol = client(&core_sk, &core_pk, &core_pk, "sip:carol@example.com");
    let carol_kp = carol
        .generate_key_package_message(Default::default(), Default::default(), None)
        .unwrap();
    group
        .commit_builder()
        .add_member(carol_kp)
        .unwrap()
        .build()
        .unwrap();
    group.apply_pending_commit().unwrap();
    assert_eq!(group.roster().members_iter().count(), 3);
}
