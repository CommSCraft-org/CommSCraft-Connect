//! SFrame keys from MLS (RFC 9605 §5.2).
//!
//! Per epoch, every member exports `base_key = MLS-Exporter("SFrame 1.0 Base Key", "", Nk)`.
//! The KID is `(context << (S + E)) + (sender_index << E) + (epoch % (1 << E))`: E low bits of the
//! epoch, S bits for the member index (the smallest S with `group_size <= 1 << S`), the rest a
//! context the sender chooses. Since `derive_key_salt` takes the KID, each member's frames use
//! keys and salts of their own, so no two members ever share a (key, nonce) pair (§9.1).

use std::collections::HashMap;

use zeroize::Zeroizing;

use crate::{Context, Error, Header, NK};

/// The exporter label of §5.2.
pub const EXPORTER_LABEL: &[u8] = b"SFrame 1.0 Base Key";
/// The exporter context of §5.2 (empty).
pub const EXPORTER_CONTEXT: &[u8] = b"";
/// The exporter length: AEAD.Nk.
pub const EXPORTER_LEN: usize = NK;
/// Keys one epoch holds for other senders at most; more KIDs are refused, so frames with
/// invented KIDs cannot fill memory.
pub const MAX_KEYS_PER_EPOCH: usize = 4096;

/// S of §5.2: the smallest value with `group_size <= 1 << S`.
pub fn sender_bits(group_size: u32) -> u32 {
    match group_size {
        0 | 1 => 0,
        n => 32 - (n - 1).leading_zeros(),
    }
}

/// The KID of §5.2, Figure 8.
pub fn kid(
    context: u64,
    sender_index: u32,
    epoch: u64,
    s_bits: u32,
    e_bits: u32,
) -> Result<u64, Error> {
    let shift = s_bits
        .checked_add(e_bits)
        .filter(|b| *b <= 64)
        .ok_or(Error::Layout)?;
    if u64::from(sender_index).checked_shr(s_bits).unwrap_or(0) != 0 {
        return Err(Error::Layout);
    }
    let low = epoch & mask(e_bits);
    let context = if shift == 64 {
        if context != 0 {
            return Err(Error::Layout);
        }
        0
    } else {
        if context.checked_shr(64 - shift).unwrap_or(0) != 0 {
            return Err(Error::Layout);
        }
        context << shift
    };
    let index = u64::from(sender_index).checked_shl(e_bits).unwrap_or(0);
    Ok(context | index | low)
}

fn mask(bits: u32) -> u64 {
    1u64.checked_shl(bits).map_or(u64::MAX, |v| v - 1)
}

struct Epoch {
    epoch: u64,
    base_key: Zeroizing<Vec<u8>>,
    s_bits: u32,
    group_size: u32,
    own_index: u32,
    own: Context,
    others: Context,
}

/// The SFrame keys of one member of an MLS group.
pub struct MlsSframe {
    e_bits: u32,
    epochs: HashMap<u64, Epoch>,
    current: Option<u64>,
}

impl std::fmt::Debug for MlsSframe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlsSframe")
            .field("e_bits", &self.e_bits)
            .field("epochs", &self.epochs.len())
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

impl MlsSframe {
    /// A member keeping the low `e_bits` (1–16) of the epoch in the KID, so up to `1 << e_bits`
    /// epochs can be active (§5.2).
    pub fn new(e_bits: u32) -> Result<Self, Error> {
        if !(1..=16).contains(&e_bits) {
            return Err(Error::Layout);
        }
        Ok(Self {
            e_bits,
            epochs: HashMap::new(),
            current: None,
        })
    }

    /// Adds the keys of a new epoch: `base_key` from the MLS exporter ([`EXPORTER_LABEL`]),
    /// `group_size` the number of leaves of the ratchet tree (every member index is below it)
    /// and `own_index` this member's leaf index. An older epoch with the same low E bits is
    /// removed (§5.2, MUST). The new epoch becomes the one this member encrypts with.
    pub fn add_epoch(
        &mut self,
        epoch: u64,
        base_key: &[u8],
        group_size: u32,
        own_index: u32,
    ) -> Result<(), Error> {
        if base_key.len() != EXPORTER_LEN {
            return Err(Error::BaseKey);
        }
        if self.current.is_some_and(|c| epoch <= c) {
            return Err(Error::Epoch);
        }
        if own_index >= group_size {
            return Err(Error::Layout);
        }
        let s_bits = sender_bits(group_size);
        kid(0, own_index, epoch, s_bits, self.e_bits)?;
        self.epochs.insert(
            epoch & mask(self.e_bits),
            Epoch {
                epoch,
                base_key: Zeroizing::new(base_key.to_vec()),
                s_bits,
                group_size,
                own_index,
                own: Context::new(),
                others: Context::new(),
            },
        );
        self.current = Some(epoch);
        Ok(())
    }

    /// Removes the keys of `epoch`; true if they were present.
    pub fn remove_epoch(&mut self, epoch: u64) -> bool {
        let low = epoch & mask(self.e_bits);
        if self.epochs.get(&low).is_some_and(|e| e.epoch == epoch) {
            self.epochs.remove(&low);
            if self.current == Some(epoch) {
                self.current = None;
            }
            return true;
        }
        false
    }

    /// The epoch this member encrypts with.
    pub fn current_epoch(&self) -> Option<u64> {
        self.current
    }

    /// The KID this member sends with in the current epoch under `context`.
    pub fn own_kid(&self, context: u64) -> Result<u64, Error> {
        let e = self.current_state()?;
        kid(context, e.own_index, e.epoch, e.s_bits, self.e_bits)
    }

    fn current_state(&self) -> Result<&Epoch, Error> {
        self.current
            .and_then(|c| self.epochs.get(&(c & mask(self.e_bits))))
            .ok_or(Error::UnknownKey(0))
    }

    /// Encrypts a frame in the current epoch under this member's KID for `context`.
    pub fn encrypt(
        &mut self,
        context: u64,
        metadata: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let kid = self.own_kid(context)?;
        let low = kid & mask(self.e_bits);
        let e = self.epochs.get_mut(&low).ok_or(Error::UnknownKey(kid))?;
        if !e.own.has_key(kid) {
            e.own.add_encrypt_key(kid, &e.base_key)?;
        }
        e.own.encrypt(kid, metadata, plaintext)
    }

    /// Decrypts a frame of another member. Frames under this member's own index are refused:
    /// its keys are for encryption only (§4.4.1).
    pub fn decrypt(&mut self, metadata: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let (header, _) = Header::parse(ciphertext)?;
        let low = header.kid & mask(self.e_bits);
        let e = self
            .epochs
            .get_mut(&low)
            .ok_or(Error::UnknownKey(header.kid))?;
        let index = header.kid.checked_shr(self.e_bits).unwrap_or(0) & mask(e.s_bits);
        if index == u64::from(e.own_index) {
            return Err(Error::KeyRole);
        }
        if index >= u64::from(e.group_size) {
            return Err(Error::UnknownKey(header.kid));
        }
        if e.others.has_key(header.kid) {
            return e.others.decrypt(metadata, ciphertext);
        }
        if e.others.len() >= MAX_KEYS_PER_EPOCH {
            return Err(Error::Layout);
        }
        e.others
            .decrypt_with_new_key(&e.base_key, metadata, ciphertext)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn the_published_kid_example_is_met() {
        // RFC 9605 §5.2, Figure 9: E = 4, S = 6.
        let k = |ctx, idx, ep| kid(ctx, idx, ep, 6, 4).unwrap();
        assert_eq!(k(0, 3, 14), 0x3e);
        assert_eq!(k(0, 7, 14), 0x7e);
        assert_eq!(k(0, 20, 14), 0x14e);
        assert_eq!(k(0, 3, 15), 0x3f);
        assert_eq!(k(0, 5, 15), 0x5f);
        assert_eq!(k(2, 2, 16), 0x820);
        assert_eq!(k(3, 2, 16), 0xc20);
        assert_eq!(k(0, 33, 17), 0x211);
        assert_eq!(k(0, 51, 17), 0x331);
        assert_eq!(sender_bits(64), 6);
        assert_eq!(sender_bits(33), 6);
        assert_eq!(sender_bits(32), 5);
        assert_eq!(sender_bits(2), 1);
        assert_eq!(sender_bits(1), 0);
    }

    #[test]
    fn the_layout_refuses_what_does_not_fit() {
        assert_eq!(kid(0, 64, 0, 6, 4), Err(Error::Layout));
        assert_eq!(kid(1 << 54, 0, 0, 6, 4), Err(Error::Layout));
        assert_eq!(kid((1 << 54) - 1, 0, 0, 6, 4).unwrap() >> 10, (1 << 54) - 1);
        assert_eq!(kid(1, 0, 0, 32, 32), Err(Error::Layout));
        assert_eq!(kid(0, 0, 0, 40, 30), Err(Error::Layout));
        assert!(MlsSframe::new(0).is_err());
        assert!(MlsSframe::new(17).is_err());
        let mut m = MlsSframe::new(4).unwrap();
        assert_eq!(m.add_epoch(1, &[1; 16], 4, 0), Err(Error::BaseKey));
        assert_eq!(m.add_epoch(1, &[1; 32], 4, 4), Err(Error::Layout));
        m.add_epoch(5, &[1; 32], 4, 0).unwrap();
        assert_eq!(m.add_epoch(5, &[1; 32], 4, 0), Err(Error::Epoch));
        assert_eq!(m.add_epoch(4, &[1; 32], 4, 0), Err(Error::Epoch));
    }

    fn members(epoch: u64, key: &[u8; 32], n: u32) -> Vec<MlsSframe> {
        (0..n)
            .map(|i| {
                let mut m = MlsSframe::new(2).unwrap();
                m.add_epoch(epoch, key, n, i).unwrap();
                m
            })
            .collect()
    }

    #[test]
    fn members_read_each_other_but_not_themselves() {
        let mut g = members(7, &[9; 32], 3);
        let from_0 = g[0].encrypt(0, b"rtp", b"frame of 0").unwrap();
        let from_2 = g[2].encrypt(1, b"rtp", b"frame of 2").unwrap();
        assert_eq!(Header::parse(&from_0).unwrap().0.kid, 0b00_11);
        assert_eq!(
            Header::parse(&from_2).unwrap().0.kid,
            (1 << 4) | (2 << 2) | 0b11
        );
        assert_eq!(g[1].decrypt(b"rtp", &from_0).unwrap(), b"frame of 0");
        assert_eq!(g[1].decrypt(b"rtp", &from_2).unwrap(), b"frame of 2");
        assert_eq!(g[0].decrypt(b"rtp", &from_2).unwrap(), b"frame of 2");
        assert_eq!(g[0].decrypt(b"rtp", &from_0), Err(Error::KeyRole));
        assert_eq!(g[1].decrypt(b"rtp", &from_0), Err(Error::Replay));
        // Two members never produce the same nonce under one key: their keys differ by KID.
        let a = g[0].encrypt(0, b"", b"x").unwrap();
        let b = g[1].encrypt(0, b"", b"x").unwrap();
        assert_ne!(a[1..], b[1..]);
    }

    #[test]
    fn a_new_epoch_replaces_the_one_with_the_same_low_bits() {
        let mut tx = MlsSframe::new(1).unwrap();
        let mut rx = MlsSframe::new(1).unwrap();
        tx.add_epoch(2, &[1; 32], 2, 0).unwrap();
        rx.add_epoch(2, &[1; 32], 2, 1).unwrap();
        let old = tx.encrypt(0, b"", b"epoch 2").unwrap();
        tx.add_epoch(3, &[2; 32], 2, 0).unwrap();
        rx.add_epoch(3, &[2; 32], 2, 1).unwrap();
        let mid = tx.encrypt(0, b"", b"epoch 3").unwrap();
        // Epochs 2 and 3 are both active (E = 1).
        assert_eq!(rx.decrypt(b"", &old).unwrap(), b"epoch 2");
        assert_eq!(rx.decrypt(b"", &mid).unwrap(), b"epoch 3");
        let late = {
            let mut t = MlsSframe::new(1).unwrap();
            t.add_epoch(2, &[1; 32], 2, 0).unwrap();
            t.encrypt(0, b"", b"late").unwrap();
            t.encrypt(0, b"", b"late 2").unwrap()
        };
        tx.add_epoch(4, &[3; 32], 2, 0).unwrap();
        rx.add_epoch(4, &[3; 32], 2, 1).unwrap();
        // Epoch 4 took the slot of epoch 2: its frames no longer authenticate.
        assert_eq!(rx.decrypt(b"", &late), Err(Error::Decrypt));
        assert_eq!(rx.decrypt(b"", &mid).unwrap_err(), Error::Replay);
        assert_eq!(
            rx.decrypt(b"", &tx.encrypt(0, b"", b"e4").unwrap())
                .unwrap(),
            b"e4"
        );
        assert!(rx.remove_epoch(3));
        assert!(!rx.remove_epoch(3));
        assert_eq!(rx.current_epoch(), Some(4));
    }

    #[test]
    fn invented_kids_leave_nothing_behind() {
        let mut g = members(0, &[5; 32], 3);
        let frame = g[0].encrypt(0, b"", b"real").unwrap();
        let (_, len) = Header::parse(&frame).unwrap();
        for context in 1..50u64 {
            let mut forged = Vec::new();
            Header {
                kid: kid(context, 0, 0, 2, 2).unwrap(),
                ctr: 0,
            }
            .encode(&mut forged);
            forged.extend_from_slice(&frame[len..]);
            assert_eq!(g[1].decrypt(b"", &forged), Err(Error::Decrypt));
        }
        // An index outside the group is unknown.
        let mut forged = Vec::new();
        let outside = kid(0, 3, 0, 2, 2).unwrap();
        Header {
            kid: outside,
            ctr: 0,
        }
        .encode(&mut forged);
        forged.extend_from_slice(&frame[len..]);
        assert_eq!(g[1].decrypt(b"", &forged), Err(Error::UnknownKey(outside)));
        assert_eq!(g[1].decrypt(b"", &frame).unwrap(), b"real");
        assert_eq!(
            g[1].epochs.values().map(|e| e.others.len()).sum::<usize>(),
            1
        );
    }
}
