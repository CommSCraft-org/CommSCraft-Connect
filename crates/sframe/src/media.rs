//! SFrame on the media path of an end-to-end encrypted conference, apart from the MLS group:
//! the MLS group hands out an [`EpochKey`] per epoch (`commscraft-e2ee`), and the media path
//! keeps its own [`MediaKeys`] (RFC 9605 §5.2).
//!
//! Each stream has its own KID context and is bound as SFrame metadata, so no two streams of a
//! member share a key and nonce (draft-ietf-avtcore-rtp-sframe-03 §9.5). Only the current and
//! the previous epoch are kept: frames sent just before a commit still decrypt, and the keys of
//! older epochs are gone (inference after RFC 9420 §14: forked or previous states deleted
//! promptly).

use crate::mls::MlsSframe;
use zeroize::Zeroizing;

use crate::Error;

/// Low epoch bits in the KID: 16 epochs could be in flight; two are kept.
pub const EPOCH_BITS: u32 = 4;

/// A media stream of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Audio = 0,
    Video = 1,
    Screen = 2,
}

/// The SFrame base key of one epoch for this member.
#[derive(Clone)]
pub struct EpochKey {
    pub epoch: u64,
    pub base_key: Zeroizing<Vec<u8>>,
    /// Leaves of the ratchet tree.
    pub group_size: u32,
    pub own_index: u32,
}

impl std::fmt::Debug for EpochKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochKey")
            .field("epoch", &self.epoch)
            .field("group_size", &self.group_size)
            .field("own_index", &self.own_index)
            .finish_non_exhaustive()
    }
}

/// The SFrame keys of the media path.
pub struct MediaKeys {
    sframe: MlsSframe,
}

impl std::fmt::Debug for MediaKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaKeys")
            .field("epoch", &self.sframe.current_epoch())
            .finish_non_exhaustive()
    }
}

impl MediaKeys {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            sframe: MlsSframe::new(EPOCH_BITS)?,
        })
    }

    /// Takes the keys of a new epoch, which this member then encrypts with; drops all but the
    /// previous one.
    pub fn add(&mut self, key: &EpochKey) -> Result<(), Error> {
        self.sframe
            .add_epoch(key.epoch, &key.base_key, key.group_size, key.own_index)?;
        for old in key.epoch.saturating_sub(1 << EPOCH_BITS)..key.epoch.saturating_sub(1) {
            self.sframe.remove_epoch(old);
        }
        Ok(())
    }

    /// The epoch frames are encrypted in.
    pub fn epoch(&self) -> Option<u64> {
        self.sframe.current_epoch()
    }

    /// Encrypts one media frame of `stream`.
    pub fn encrypt(&mut self, stream: Stream, frame: &[u8]) -> Result<Vec<u8>, Error> {
        self.sframe.encrypt(stream as u64, &[stream as u8], frame)
    }

    /// Decrypts one SFrame ciphertext of `stream` from another member.
    pub fn decrypt(&mut self, stream: Stream, ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        self.sframe.decrypt(&[stream as u8], ciphertext)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn key(epoch: u64, index: u32) -> EpochKey {
        EpochKey {
            epoch,
            base_key: Zeroizing::new(vec![epoch as u8; 32]),
            group_size: 2,
            own_index: index,
        }
    }

    #[test]
    fn only_the_current_and_previous_epoch_decrypt() {
        let (mut a, mut b) = (MediaKeys::new().unwrap(), MediaKeys::new().unwrap());
        a.add(&key(1, 0)).unwrap();
        b.add(&key(1, 1)).unwrap();
        let e1 = a.encrypt(Stream::Audio, b"one").unwrap();
        let late = a.encrypt(Stream::Audio, b"late").unwrap();
        assert_eq!(b.decrypt(Stream::Audio, &e1).unwrap(), b"one");
        a.add(&key(2, 0)).unwrap();
        b.add(&key(2, 1)).unwrap();
        // A frame of the previous epoch still decrypts, a replay does not.
        assert_eq!(b.decrypt(Stream::Audio, &late).unwrap(), b"late");
        assert!(b.decrypt(Stream::Audio, &late).is_err());
        let stale = a.encrypt(Stream::Video, b"old").unwrap();
        b.add(&key(3, 1)).unwrap();
        // Epoch 2 is still the previous one; epoch 1 is gone.
        assert_eq!(b.decrypt(Stream::Video, &stale).unwrap(), b"old");
        b.add(&key(4, 1)).unwrap();
        let mut one = MediaKeys::new().unwrap();
        one.add(&key(1, 0)).unwrap();
        let gone = one.encrypt(Stream::Video, b"gone").unwrap();
        assert!(b.decrypt(Stream::Video, &gone).is_err());
        // Streams do not mix.
        a.add(&key(4, 0)).unwrap();
        let v = a.encrypt(Stream::Screen, b"s").unwrap();
        assert!(b.decrypt(Stream::Video, &v).is_err());
        assert_eq!(b.decrypt(Stream::Screen, &v).unwrap(), b"s");
        assert_eq!(b.epoch(), Some(4));
    }
}
