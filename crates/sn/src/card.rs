//! The contact card (`.sncard`) and the safety number (`SPEC.md` §6).

use std::fmt;
use std::str::FromStr as _;

use ciborium::Value;
use sha2::{Digest as _, Sha256};
use sneakernet_bundle::Mailbox;
use sneakernet_seal::{KeysFault, Recipients};

use crate::names::good_self_name;

/// The most bytes of a card that is read.
pub const MAX_CARD: usize = 64 * 1024;

/// What a card says: who they call themselves, the mailbox they gave out for this contact, and their binary transferable public key.
#[derive(Clone, PartialEq, Eq)]
pub struct Card {
    pub name: String,
    pub mailbox: Mailbox,
    pub key: Vec<u8>,
}

/// Shows the mailbox and name never: they say who and where.
impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Card").finish_non_exhaustive()
    }
}

/// Why a card wasn't read, in a sentence that follows "That card".
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardFault {
    TooBig,
    NotACard,
    Trailing,
    BadName,
    BadMailbox,
    BlindMailbox,
    NotCanonical,
    BadKey(KeysFault),
    /// More than one key in the card.
    ManyKeys,
}

impl fmt::Display for CardFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CardFault::TooBig => write!(f, "is larger than a card can be ({} KiB).", MAX_CARD / 1024),
            CardFault::NotACard => f.write_str("isn't a Sneakernet card: it doesn't hold the four things a card holds, in order."),
            CardFault::Trailing => f.write_str("has more bytes after the card itself, so it was changed or made wrong."),
            CardFault::BadName => {
                f.write_str("gives a name that isn't allowed: it must be 1 to 64 printable characters, with nothing that hides or reorders text.")
            }
            CardFault::BadMailbox => f.write_str("gives a mailbox that isn't one: a mailbox is dtn://sn/ and 26 letters."),
            CardFault::BlindMailbox => f.write_str("gives the shared drop as a mailbox. A card must give a mailbox of its own."),
            CardFault::NotCanonical => f.write_str("isn't written the one way a card is written, so it was changed or made by another program."),
            CardFault::BadKey(fault) => write!(f, "holds a key that can't be used: it {fault}."),
            CardFault::ManyKeys => f.write_str("holds more than one key. A card holds exactly one."),
        }
    }
}

impl Card {
    /// The card as bytes: one CBOR map of `v` (1), `name`, `mailbox` and `key`, in that order, written one way only.
    pub fn encode(&self) -> Vec<u8> {
        let text = |s: &str| Value::Text(s.to_owned());
        let map = Value::Map(vec![
            (text("v"), Value::Integer(1.into())),
            (text("name"), text(&self.name)),
            (text("mailbox"), text(&self.mailbox.to_string())),
            (text("key"), Value::Bytes(self.key.clone())),
        ]);
        let mut out = Vec::new();
        // Writing to a vector fails only if the value can't be written, which none of these can.
        let _ = ciborium::into_writer(&map, &mut out);
        out
    }

    /// Reads a card, refusing anything that isn't exactly what [`Card::encode`] writes, a name or mailbox outside its rule, or a key that
    /// can't be read as a public key.
    pub fn decode(bytes: &[u8]) -> Result<Card, CardFault> {
        if bytes.len() > MAX_CARD {
            return Err(CardFault::TooBig);
        }
        let mut reader = bytes;
        let value: Value = ciborium::from_reader(&mut reader).map_err(|_| CardFault::NotACard)?;
        let Value::Map(entries) = value else { return Err(CardFault::NotACard) };
        if !reader.is_empty() {
            return Err(CardFault::Trailing);
        }
        let [(Value::Text(k0), v0), (Value::Text(k1), name), (Value::Text(k2), mailbox), (Value::Text(k3), key)] = entries.as_slice() else {
            return Err(CardFault::NotACard);
        };
        if (k0.as_str(), k1.as_str(), k2.as_str(), k3.as_str()) != ("v", "name", "mailbox", "key") || *v0 != Value::Integer(1.into()) {
            return Err(CardFault::NotACard);
        }
        let (Value::Text(name), Value::Text(mailbox), Value::Bytes(key)) = (name, mailbox, key) else { return Err(CardFault::NotACard) };
        if !good_self_name(name) {
            return Err(CardFault::BadName);
        }
        let mailbox = Mailbox::from_str(mailbox).map_err(|_| CardFault::BadMailbox)?;
        if mailbox.is_blind() {
            return Err(CardFault::BlindMailbox);
        }
        let card = Card { name: name.clone(), mailbox, key: key.clone() };
        if card.encode() != bytes {
            return Err(CardFault::NotCanonical);
        }
        match Recipients::parse_binary(&card.key) {
            Ok(keys) if keys.keys().len() == 1 => Ok(card),
            Ok(_) => Err(CardFault::ManyKeys),
            Err(fault) => Err(CardFault::BadKey(fault)),
        }
    }

    /// The fingerprint of the card's key, in hexadecimal; `None` if the key can't be read (never for a card that [`Card::decode`] gave).
    pub fn fingerprint(&self) -> Option<String> {
        Recipients::parse_binary(&self.key).ok()?.keys().first().map(|k| k.fingerprint().to_owned())
    }
}

/// Hexadecimal text to bytes, upper or lower case; `None` if it isn't whole hexadecimal.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let high = char::from(*pair.first()?).to_digit(16)?;
            let low = char::from(*pair.get(1)?).to_digit(16)?;
            u8::try_from(high * 16 + low).ok()
        })
        .collect()
}

/// A fingerprint in capitals, in groups of four, so that it can be read aloud.
pub fn grouped(fingerprint: &str) -> String {
    let upper = fingerprint.to_ascii_uppercase();
    upper.as_bytes().chunks(4).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ")
}

/// One person's half of the safety number: their fingerprint bytes and the mailbox text they gave out, each with its length in front.
fn pair(fingerprint: &[u8], mailbox: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [fingerprint, mailbox.as_bytes()] {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// The safety number of two people: SHA-256 over the two pairs (fingerprint bytes, then mailbox text), the pairs sorted bytewise so that both
/// compute the same, shown as 6 groups of 5 digits. Each group is 5 bytes of the hash as a big-endian integer modulo 100000.
pub fn safety_number(mine: (&[u8], &str), theirs: (&[u8], &str)) -> String {
    let (a, b) = (pair(mine.0, mine.1), pair(theirs.0, theirs.1));
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hash = Sha256::new();
    hash.update(&first);
    hash.update(&second);
    let digest = hash.finalize();
    digest
        .chunks(5)
        .take(6)
        .map(|group| format!("{:05}", group.iter().fold(0_u64, |n, b| n * 256 + u64::from(*b)) % 100_000))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        assert_eq!(unhex("00ffAb"), Some(vec![0, 255, 171]));
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(grouped("abcdef012"), "ABCD EF01 2");
    }

    #[test]
    fn safety_number_is_symmetric_and_sensitive() {
        let (a, b) = ([1_u8; 20], [2_u8; 20]);
        let x = safety_number((&a, "dtn://sn/aaa"), (&b, "dtn://sn/bbb"));
        assert_eq!(x, safety_number((&b, "dtn://sn/bbb"), (&a, "dtn://sn/aaa")));
        assert_eq!(x.split(' ').count(), 6);
        assert!(x.split(' ').all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit())));
        assert_ne!(x, safety_number((&a, "dtn://sn/aaa"), (&b, "dtn://sn/bbc")));
        assert_ne!(x, safety_number((&a, "dtn://sn/aab"), (&b, "dtn://sn/bbb")));
        assert_ne!(x, safety_number((&[3_u8; 20], "dtn://sn/aaa"), (&b, "dtn://sn/bbb")));
    }

    #[test]
    fn safety_number_pairs_cannot_be_shifted() {
        // Moving a byte from the end of a fingerprint to the start of a mailbox must change the number.
        let x = safety_number((&[1, 2, 3], "ab"), (&[9], "z"));
        let y = safety_number((&[1, 2], "3ab"), (&[9], "z"));
        assert_ne!(x, y);
    }
}
