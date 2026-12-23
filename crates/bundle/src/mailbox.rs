use std::fmt;
use std::str::FromStr;

use sha2::{Digest, Sha256};

use crate::refused::Refused;

const PREFIX: &str = "dtn://sn/";
const BLIND_TEXT: &str = "dtn://sn/~drop";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// How a mailbox key is written, before its 52 letters.
const KEY_PREFIX: &str = "snkey:";
/// What a mailbox key's hash begins with, so it is never the hash of anything else.
const KEY_LABEL: &[u8] = b"sneakernet mailbox key v1\0";

/// Where a bundle is addressed: a random 128-bit mailbox, or the group endpoint every reader watches (blind bundles).
///
/// Written `dtn://sn/` and 26 lowercase base32 letters (RFC 4648, no padding), or `dtn://sn/~drop`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mailbox {
    /// A mailbox made for one contact.
    Token([u8; 16]),
    /// The group endpoint `dtn://sn/~drop`.
    Blind,
}

impl Mailbox {
    /// The group endpoint of blind bundles.
    pub const BLIND: Mailbox = Mailbox::Blind;

    /// A new mailbox from the system's random numbers.
    pub fn random() -> Result<Mailbox, Refused> {
        let mut token = [0_u8; 16];
        getrandom::fill(&mut token).map_err(|_| Refused::NoRandomness)?;
        Ok(Mailbox::Token(token))
    }

    /// A mailbox from its 16 bytes.
    pub fn from_bytes(bytes: [u8; 16]) -> Mailbox {
        Mailbox::Token(bytes)
    }

    /// Whether this is the group endpoint.
    pub fn is_blind(&self) -> bool {
        matches!(self, Mailbox::Blind)
    }

    /// The service part of the address, after `dtn://sn/`.
    pub(crate) fn service(&self) -> String {
        match self {
            Mailbox::Blind => "~drop".to_owned(),
            Mailbox::Token(token) => encode(token),
        }
    }

    /// Reads the service part of an address, after `dtn://sn/`.
    pub(crate) fn from_service(service: &str) -> Option<Mailbox> {
        if service == "~drop" { Some(Mailbox::Blind) } else { decode::<16>(service).map(Mailbox::Token) }
    }
}

/// The secret a mailbox is made from (SPEC §2.1): 32 random bytes, and the mailbox is the first 16 bytes of
/// `SHA-256("sneakernet mailbox key v1\0" || key)`. Whoever holds the key can show a node that a mailbox is theirs (a node takes the key,
/// works out the mailbox and registers that) without the mailbox itself, which every bundle to it shows, being enough.
///
/// Written `snkey:` and 52 lowercase base32 letters. Not a key for anything else: it opens nothing and signs nothing.
#[derive(Clone, PartialEq, Eq)]
pub struct MailboxKey([u8; 32]);

impl MailboxKey {
    /// A new key from the system's random numbers.
    pub fn random() -> Result<MailboxKey, Refused> {
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).map_err(|_| Refused::NoRandomness)?;
        Ok(MailboxKey(key))
    }

    /// A key from its 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> MailboxKey {
        MailboxKey(bytes)
    }

    /// The mailbox this key makes.
    pub fn mailbox(&self) -> Mailbox {
        let hash = Sha256::new().chain_update(KEY_LABEL).chain_update(self.0).finalize();
        let mut token = [0_u8; 16];
        token.copy_from_slice(&hash[..16]);
        Mailbox::Token(token)
    }
}

impl fmt::Display for MailboxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{KEY_PREFIX}{}", encode(&self.0))
    }
}

/// Never printed by `{:?}`: it is a secret, if a small one.
impl fmt::Debug for MailboxKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MailboxKey(..)")
    }
}

impl FromStr for MailboxKey {
    type Err = Refused;

    /// `snkey:` and 52 letters, in its one spelling.
    fn from_str(text: &str) -> Result<MailboxKey, Refused> {
        text.strip_prefix(KEY_PREFIX).and_then(decode::<32>).map(MailboxKey).ok_or(Refused::BadDestination)
    }
}

impl fmt::Display for Mailbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}{}", self.service())
    }
}

impl FromStr for Mailbox {
    type Err = Refused;

    fn from_str(text: &str) -> Result<Mailbox, Refused> {
        if text == BLIND_TEXT {
            return Ok(Mailbox::Blind);
        }
        text.strip_prefix(PREFIX).and_then(Mailbox::from_service).ok_or(Refused::BadDestination)
    }
}

fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut buffer, mut bits) = (0_u32, 0_u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(letter((buffer >> bits) & 31));
        }
    }
    if bits > 0 {
        // The last letter carries what is left and zero padding (16 bytes: 3 bits and 2; 32 bytes: 1 bit and 4).
        out.push(letter((buffer << (5 - bits)) & 31));
    }
    out
}

fn letter(value: u32) -> char {
    ALPHABET.get(value as usize).map_or('a', |&b| char::from(b))
}

/// Strict: exactly as many letters as `N` bytes need (26 for 16, 52 for 32), of the alphabet, and the padding bits zero, so each has
/// one spelling.
fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != (N * 8).div_ceil(5) {
        return None;
    }
    let mut out = [0_u8; N];
    let (mut buffer, mut bits, mut at) = (0_u32, 0_u32, 0_usize);
    for c in text.bytes() {
        let value = ALPHABET.iter().position(|&a| a == c)? as u32;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(at)? = ((buffer >> bits) & 0xff) as u8;
            at += 1;
        }
    }
    // 26 letters hold 130 bits: 16 bytes and 2 bits left over; 52 hold 260: 32 bytes and 4. What is left over must be zero.
    (at == N && buffer & ((1 << bits) - 1) == 0).then_some(out)
}
