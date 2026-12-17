//! The Sneakernet QR and paper bearer (SN-2a, `SPEC.md` §7): a bundle or a contact card as a stream of QR codes, or as printed pages, and back.
//!
//! A message is sent as Uniform Resources (Blockchain Commons BCR-2020-005, by the `ur` crate): the file is cut into fragments, and the
//! parts that follow the first few are fountain parts, so a camera that misses some of them still finishes. Each part is a line of text,
//! `ur:sn-bundle/3-7/` and then the fragment in Bytewords (BCR-2020-012), and each line is a QR code ([`qr`]) or a spot on a printed page
//! ([`paper`]). Whoever cannot scan a code can type the words under it ([`typed`]).
//!
//! The message is the file's bytes, as they are, at most [`MAX_MESSAGE`] long. Nothing here is cryptography, and nothing here looks inside the
//! message: the bundle's own checks are made by whoever receives the whole message.
//!
//! This crate reads text and images from strangers, so none of it may panic: an input that can't be used is a [`Fault`], said in a plain
//! sentence that no part of the message is in.
#![forbid(unsafe_code)]

pub mod paper;
mod parts;
pub mod qr;
pub mod typed;

use std::fmt;

pub use parts::{DEFAULT_FRAGMENT, Decoder, Encoder, MAX_FRAGMENT, MAX_MESSAGE, MAX_PART, MAX_SEQ_LEN, MIN_FRAGMENT, Outcome, Progress};

/// What a message is. The UR type is lowercase, as BCR-2020-005 has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    /// A Sneakernet bundle (`.bundle`).
    Bundle,
    /// A contact card (`.sncard`).
    Card,
}

impl Kind {
    /// The UR type: `sn-bundle` or `sn-card`.
    pub const fn ur_type(self) -> &'static str {
        match self {
            Kind::Bundle => "sn-bundle",
            Kind::Card => "sn-card",
        }
    }

    /// The kind that a UR type names, in any case.
    pub fn from_ur_type(name: &str) -> Option<Kind> {
        [Kind::Bundle, Kind::Card].into_iter().find(|k| k.ur_type().eq_ignore_ascii_case(name))
    }

    /// What it is called in a sentence.
    pub const fn noun(self) -> &'static str {
        match self {
            Kind::Bundle => "bundle",
            Kind::Card => "contact card",
        }
    }
}

/// Why something couldn't be done, in a plain sentence. None of them holds a byte of the message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    /// An empty message.
    #[error("There is nothing to send: the file is empty.")]
    Empty,
    /// A message over the cap.
    #[error("That is too big for codes or paper: a message is at most 64 KiB. Use a stick instead.")]
    TooBig,
    /// A fragment size outside what a code can carry readably.
    #[error("A fragment must be between {MIN_FRAGMENT} and {MAX_FRAGMENT} bytes.")]
    FragmentSize,
    /// Text that is not a Sneakernet part at all.
    #[error("That is not a Sneakernet part: it should start with ur:sn-bundle/ or ur:sn-card/ and the numbers of the part.")]
    NotAPart,
    /// A part that is not in the multi-part form.
    #[error("That part is not in the form ur:<type>/<number>-<count>/<words>.")]
    BadIndices,
    /// A part that claims more fragments than the cap allows.
    #[error("That part says the message has more pieces than a message may have, so it was refused.")]
    TooManyFragments,
    /// A part longer than any part made here.
    #[error("That part is longer than any part made here, so it was refused.")]
    TooLong,
    /// A part of another kind than the ones before it.
    #[error("That part belongs to a {other} but the parts before it belong to a {first}. Read one message at a time.")]
    OtherKind {
        /// What the parts so far are.
        first: &'static str,
        /// What this one is.
        other: &'static str,
    },
    /// A part of another message of the same kind.
    #[error("That part belongs to a different message than the parts before it. Read one message at a time.")]
    OtherMessage,
    /// A part that has been changed or misread.
    #[error("That part doesn't check out: a word or a letter is wrong, missing or extra.")]
    Damaged,
    /// More parts than any honest sender would need.
    #[error("There are far more different parts than this message needs, so they can't all be of one message. Read one message at a time.")]
    TooManyParts,
    /// A typed word that is not in the Bytewords list.
    #[error("word {number}, '{word}', isn't a Bytewords word.")]
    BadWord {
        /// Counting from 1, in the part.
        number: usize,
        /// The word as typed, cut short.
        word: String,
    },
    /// A typed part with no words after its prefix.
    #[error("That part has no words after its numbers.")]
    NoWords,
    /// A picture that can't be used.
    #[error("{0}")]
    Image(String),
    /// A code that can't be drawn.
    #[error("That part can't be made into a code.")]
    Draw,
    /// Nothing to put on paper.
    #[error("There are no parts to put on paper.")]
    NoParts,
}

impl Fault {
    /// Whether the part was fine in itself but belongs to another message than the ones before it.
    pub fn is_mix(&self) -> bool {
        matches!(self, Fault::OtherKind { .. } | Fault::OtherMessage | Fault::TooManyParts)
    }
}

/// A short, printable piece of text for a sentence: at most `most` characters, anything unprintable as `?`.
pub(crate) fn shown(text: &str, most: usize) -> String {
    let mut out: String = text.chars().take(most).map(|c| if c.is_control() { '?' } else { c }).collect();
    if text.chars().count() > most {
        out.push_str("...");
    }
    out
}

impl fmt::Display for Progress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.total == 0 { f.write_str("no parts yet") } else { write!(f, "{} of {} pieces", self.resolved, self.total) }
    }
}
