//! The two blocks a shared drop needs (`SPEC.md` §2.7, n3xu5-rs `docs/design/SNEAKERNET-DROPS.md` §4): **postage**, a small proof of work
//! that a full drop keeps bundles by, and the **delivery tag**, a hash whose preimage the recipient later releases so that every holder can
//! let a delivered bundle go. Both are optional, both are BPv7 extension blocks of types from the private range (RFC 9171 §9.1), and both
//! are refused whole when malformed. Neither says anything about who sent the bundle or who it is for.

use std::fmt;

use sha2::{Digest, Sha256};

/// The block type of postage: from the range RFC 9171 §9.1 leaves for private use, away from its start, where other programs have theirs
/// (dtn7-go 192 to 195, ION 192 to 197). It was 192 until 12-26, and dtn7-go refused a bundle over it.
pub const POSTAGE_BLOCK: u64 = 231;
/// The block type of the delivery tag: the next of that range (193 until 12-26).
pub const TAG_BLOCK: u64 = 232;
/// The most postage [`crate::Bundle::stamp`] makes: about 4 billion hashes, minutes on a laptop. A drop asks 20 or so (a second on a phone).
pub const MAX_STAMP: u8 = 32;

/// What postage hashes begin with, so a stamp is never a hash of anything else.
const POSTAGE_LABEL: &[u8] = b"sneakernet postage v1\0";
/// What a delivery tag's hash begins with.
const TAG_LABEL: &[u8] = b"sneakernet delivery tag v1\0";

/// The hash a delivery tag is of: 16 bytes, the first of `SHA-256("sneakernet delivery tag v1" || 0x00 || r)`, where `r` is the 32-byte
/// secret the sender puts inside the envelope. Releasing `r` (as an empty file named by its hex in a drop's `tags/`) lets every holder that
/// sees it find the bundle and let it go.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeliveryTag([u8; 16]);

impl DeliveryTag {
    /// The tag of the secret `r`.
    pub fn of(released: &[u8; 32]) -> DeliveryTag {
        let hash = Sha256::new().chain_update(TAG_LABEL).chain_update(released).finalize();
        let mut tag = [0_u8; 16];
        tag.copy_from_slice(&hash[..16]);
        DeliveryTag(tag)
    }

    /// A tag from its 16 bytes, as a bundle carries it.
    pub fn from_bytes(bytes: [u8; 16]) -> DeliveryTag {
        DeliveryTag(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Whether `released` is this tag's secret. Not secret itself: a tag and its preimage are both public once released.
    pub fn released_by(&self, released: &[u8; 32]) -> bool {
        DeliveryTag::of(released) == *self
    }
}

/// Shows that there is a tag, not which: a log of a drop mustn't list the tags it saw.
impl fmt::Debug for DeliveryTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeliveryTag(..)")
    }
}

/// What a stamp is made over: every field of the bundle a carrier can't change without making another bundle, and not the ones that change
/// on the way (the hop count, the age). So a stamp can't be moved to a copy with another sequence number, another lifetime, another mailbox
/// or another tag (found in writing SN-10: over the payload and the day alone, one stamped bundle sent again with new sequence numbers would
/// be many stamped bundles, each with a name of its own on a drop).
pub(crate) fn stamped(service: &str, created_ms: u64, sequence: u64, lifetime_ms: u64, tag: Option<&DeliveryTag>, payload: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(POSTAGE_LABEL);
    // The service is at most 26 letters, or "~drop"; its length goes first all the same, so no two fields can run into each other.
    hash.update((service.len() as u64).to_be_bytes());
    hash.update(service.as_bytes());
    hash.update(created_ms.to_be_bytes());
    hash.update(sequence.to_be_bytes());
    hash.update(lifetime_ms.to_be_bytes());
    match tag {
        Some(tag) => {
            hash.update([1]);
            hash.update(tag.0);
        }
        None => hash.update([0]),
    }
    hash.update(Sha256::digest(payload));
    hash.finalize().into()
}

/// How much postage `nonce` pays on `stamped`: the leading zero bits of `SHA-256(stamped || nonce)`, the nonce as 8 bytes, big-endian.
pub(crate) fn worth(stamped: &[u8; 32], nonce: u64) -> u8 {
    let hash = Sha256::new().chain_update(stamped).chain_update(nonce.to_be_bytes()).finalize();
    let mut bits = 0_u8;
    for byte in hash {
        // At most 8 a byte and 32 bytes: 256 doesn't fit a u8, but a hash of all zeros is not going to be found.
        let zeros = byte.leading_zeros() as u8;
        bits = bits.saturating_add(zeros);
        if zeros < 8 {
            break;
        }
    }
    bits
}

/// A nonce worth at least `bits` on `stamped`, starting from `from`; `None` if none is found in `2^(bits+16)` tries (a chance of about
/// `e^-65536`: it means the hash is broken, or `bits` is beyond [`MAX_STAMP`]).
pub(crate) fn find(stamped: &[u8; 32], bits: u8, from: u64) -> Option<u64> {
    let tries = 1_u64.checked_shl(u32::from(bits).saturating_add(16)).unwrap_or(u64::MAX);
    (0..tries).map(|i| from.wrapping_add(i)).find(|nonce| worth(stamped, *nonce) >= bits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worth_counts_leading_zero_bits() {
        let stamped = [7_u8; 32];
        // Whatever the nonce, the count is the hash's own leading zeros.
        for nonce in 0..2000 {
            let hash = Sha256::new().chain_update(stamped).chain_update(u64::to_be_bytes(nonce)).finalize();
            let expected = hash.iter().position(|b| *b != 0).map_or(256, |i| i * 8 + hash[i].leading_zeros() as usize);
            assert_eq!(usize::from(worth(&stamped, nonce)), expected);
        }
    }

    /// The vector of `SPEC.md` §2.7, for anyone writing a stamp checker (a handheld): the bundle of §2.6 with the tag of 32 zero bytes.
    /// The values were computed apart from this code, from the SPEC's layout, with Python's hashlib.
    #[test]
    fn the_spec_vector() {
        let tag = DeliveryTag::of(&[0; 32]);
        let stamped = stamped("aaaqeayeaudaocajbifqydiob4", 9846 * 86_400_000, 0x0123_4567_89ab_cdef, 2_592_000_000, Some(&tag), b"hello");
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(hex(tag.as_bytes()), "815cdd6af1b88ae021f3156e94eb830e");
        assert_eq!(hex(&stamped), "c5acc8f67e33cd7770c27fb9abb2a5eca8b70cebbf4d2581767cb9a4021c8703");
        let first = find(&stamped, 8, 0);
        assert_eq!(first, Some(10));
        let first = first.unwrap_or_default();
        assert_eq!((first, worth(&stamped, first)), (10, 8));
    }

    #[test]
    fn a_tag_is_released_only_by_its_own_secret() {
        let r = [9_u8; 32];
        let tag = DeliveryTag::of(&r);
        assert!(tag.released_by(&r));
        assert!(!tag.released_by(&[8_u8; 32]));
        assert_eq!(format!("{tag:?}"), "DeliveryTag(..)");
    }
}
