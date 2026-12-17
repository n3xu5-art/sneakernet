use std::fmt;
use std::str::FromStr;

use crate::refused::Refused;

const PREFIX: &str = "dtn://sn/";
const BLIND_TEXT: &str = "dtn://sn/~drop";
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Characters in the base32 form of 16 bytes, without padding.
const LETTERS: usize = 26;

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
        if service == "~drop" { Some(Mailbox::Blind) } else { decode(service).map(Mailbox::Token) }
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

fn encode(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(LETTERS);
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
        // The last letter carries 3 bits and 2 bits of zero padding.
        out.push(letter((buffer << (5 - bits)) & 31));
    }
    out
}

fn letter(value: u32) -> char {
    ALPHABET.get(value as usize).map_or('a', |&b| char::from(b))
}

/// Strict: exactly 26 letters of the alphabet, and the two padding bits zero, so each mailbox has one spelling.
fn decode(text: &str) -> Option<[u8; 16]> {
    if text.len() != LETTERS {
        return None;
    }
    let mut out = [0_u8; 16];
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
    // 26 letters hold 130 bits: 16 bytes and 2 bits left over, which must be zero.
    (at == 16 && buffer & ((1 << bits) - 1) == 0).then_some(out)
}
