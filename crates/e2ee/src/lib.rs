//! End-to-end encrypted conferences of CommSCraft Connect at a CommSCraft Core.
//!
//! - [`wire`]: the messages between client and Core (credential request, delivery service);
//! - [`ds`]: the Core's delivery service for one conference, sans I/O;
//! - [`engine`]: the client's MLS group and SFrame keys, sans I/O;
//! - [`media`]: SFrame on the media path, fed with the keys of each epoch;
//! - [`service`]: the Core's answer to a credential request;
//! - [`store`]: what a member keeps between sessions.
//!
//! The MLS suite and the member credentials are in `commscraft-mls-suite`, SFrame in
//! `commscraft-sframe`. Evidence: `docs/protocol/evidence/41-e2ee-mls-sframe.md`.

pub mod ds;
pub mod engine;
pub mod media;
pub mod service;
pub mod store;
pub mod wire;

/// Members of an end-to-end encrypted conference at most. Measured with the post-quantum suite:
/// a welcome grows by about 18 KB per member (about 915 KB at 50), and the delivery runs over
/// SIP messages of at most 1 MiB; at 32 members it stays near 600 KB.
pub const MAX_MEMBERS: usize = 32;

/// Errors of the end-to-end layer. They carry no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A message that does not decode.
    Malformed,
    /// A message above [`wire::MAX_DS_MESSAGE`].
    TooLarge,
    /// A credential request whose proof of possession does not verify.
    Proof,
    /// Signing failed.
    Crypto,
    /// The MLS library refused an operation or a message.
    Mls,
    /// A message that does not fit the member's state.
    State,
    /// SFrame refused a frame or a key.
    SFrame(commscraft_sframe::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed end-to-end message"),
            Self::TooLarge => f.write_str("end-to-end message too large"),
            Self::Proof => f.write_str("proof of key possession does not verify"),
            Self::Crypto => f.write_str("signing failed"),
            Self::Mls => f.write_str("MLS refused the operation"),
            Self::State => f.write_str("end-to-end message out of order"),
            Self::SFrame(e) => write!(f, "SFrame: {e}"),
        }
    }
}

impl std::error::Error for Error {}
