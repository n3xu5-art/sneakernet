//! The parts: a message cut into Uniform Resource parts, and parts put back together (`SPEC.md` §7.1).

use std::collections::HashSet;

use crate::{Fault, Kind, shown};

/// The most a message may hold: 64 KiB (SNEAKERNET.md §4), the cap of a radio bearer.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// The fragment size when none is asked for: small enough that a code stays readable on a phone screen.
pub const DEFAULT_FRAGMENT: usize = 200;
/// The smallest fragment an encoder makes. With the message cap, it bounds how many pieces a message can have.
pub const MIN_FRAGMENT: usize = 16;
/// The largest fragment an encoder makes: a part with it stays under [`MAX_PART`].
pub const MAX_FRAGMENT: usize = 400;
/// The longest part, as text, that a decoder reads: 1 KiB.
pub const MAX_PART: usize = 1024;
/// The most pieces a message may have: the message cap divided by the smallest fragment.
pub const MAX_SEQ_LEN: usize = MAX_MESSAGE / MIN_FRAGMENT;

/// Makes the parts of one message: first the pure ones, then fountain parts without end.
pub struct Encoder {
    kind: Kind,
    message: Vec<u8>,
    fragment: usize,
    inner: ur::Encoder<'static>,
}

fn make(kind: Kind, message: &[u8], fragment: usize) -> Result<ur::Encoder<'static>, Fault> {
    if message.is_empty() {
        return Err(Fault::Empty);
    }
    if message.len() > MAX_MESSAGE {
        return Err(Fault::TooBig);
    }
    if !(MIN_FRAGMENT..=MAX_FRAGMENT).contains(&fragment) {
        return Err(Fault::FragmentSize);
    }
    ur::Encoder::new(message, fragment, kind.ur_type()).map_err(|_| Fault::Draw)
}

impl Encoder {
    /// A message of `kind`, cut into fragments of at most `fragment` bytes ([`DEFAULT_FRAGMENT`] is a good size).
    pub fn new(kind: Kind, bytes: &[u8], fragment: usize) -> Result<Encoder, Fault> {
        Ok(Encoder { kind, message: bytes.to_vec(), fragment, inner: make(kind, bytes, fragment)? })
    }

    /// What the message is.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// How many pieces the message is cut into: the number of pure parts.
    pub fn sequence_len(&self) -> usize {
        self.inner.fragment_count()
    }

    /// The next part, as `ur:` text: the pure ones first, then fountain parts without end.
    pub fn next_part(&mut self) -> Result<String, Fault> {
        self.inner.next_part().map_err(|_| Fault::Draw)
    }

    /// Just the pure parts, the first [`sequence_len`](Encoder::sequence_len) of them, which is what paper needs. This does not move
    /// [`next_part`](Encoder::next_part).
    pub fn pure_parts(&self) -> Result<Vec<String>, Fault> {
        let mut fresh = make(self.kind, &self.message, self.fragment)?;
        (0..fresh.fragment_count()).map(|_| fresh.next_part().map_err(|_| Fault::Draw)).collect()
    }
}

impl Iterator for Encoder {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        self.next_part().ok()
    }
}

/// How far a decoder is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    /// Pieces of the message known so far.
    pub resolved: usize,
    /// Pieces the message has; 0 before the first part.
    pub total: usize,
    /// Different parts accepted so far.
    pub received: usize,
}

impl Progress {
    /// About how many more parts are needed: the pieces still unknown. (A fountain part can finish more than one piece, or not, so
    /// this is a guide.)
    pub fn about_more(&self) -> usize {
        self.total.saturating_sub(self.resolved)
    }
}

/// What a decoder has when asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The whole message.
    Whole {
        /// What it is.
        kind: Kind,
        /// Its bytes, as they were sent.
        bytes: Vec<u8>,
    },
    /// Not yet.
    Partial(Progress),
}

/// Puts parts back together. Parts come in any order, twice if they like.
#[derive(Default)]
pub struct Decoder {
    inner: ur::Decoder,
    kind: Option<Kind>,
    total: usize,
    seen: HashSet<usize>,
}

/// What the part's text says before its words: its kind, its number and how many pieces there are.
fn read_prefix(text: &str) -> Result<(Kind, usize, usize), Fault> {
    let lower = text.to_ascii_lowercase();
    let rest = lower.strip_prefix("ur:").ok_or(Fault::NotAPart)?;
    let mut fields = rest.split('/');
    let (Some(ur_type), Some(indices), Some(_words), None) = (fields.next(), fields.next(), fields.next(), fields.next()) else {
        return Err(Fault::BadIndices);
    };
    let kind = Kind::from_ur_type(ur_type).ok_or(Fault::NotAPart)?;
    let (number, count) = indices.split_once('-').ok_or(Fault::BadIndices)?;
    let number: usize = number.parse().map_err(|_| Fault::BadIndices)?;
    let count: usize = count.parse().map_err(|_| Fault::BadIndices)?;
    if number == 0 || count == 0 {
        return Err(Fault::BadIndices);
    }
    if count > MAX_SEQ_LEN {
        return Err(Fault::TooManyFragments);
    }
    Ok((kind, number, count))
}

impl Decoder {
    /// A decoder that has seen nothing.
    pub fn new() -> Decoder {
        Decoder::default()
    }

    /// What the parts so far are, once there is one.
    pub fn kind(&self) -> Option<Kind> {
        self.kind
    }

    /// Takes one part, as `ur:` text in the minimal form a code holds, in any case. A part of another kind or of another message than the
    /// first one is refused, and changes nothing.
    pub fn receive(&mut self, text: &str) -> Result<(), Fault> {
        let text = text.trim();
        if text.len() > MAX_PART {
            return Err(Fault::TooLong);
        }
        let (kind, number, count) = read_prefix(text)?;
        if let Some(first) = self.kind {
            if first != kind {
                return Err(Fault::OtherKind { first: first.noun(), other: kind.noun() });
            }
            if count != self.total {
                return Err(Fault::OtherMessage);
            }
        }
        // Distinct parts held are bounded, so a stream of parts that never finish can't fill memory.
        if self.seen.len() > count.saturating_mul(8).saturating_add(16) && !self.seen.contains(&number) {
            return Err(Fault::TooManyParts);
        }
        self.inner.receive(text).map_err(|e| match e {
            ur::ur::Error::Fountain(ur::fountain::Error::InconsistentPart) => Fault::OtherMessage,
            ur::ur::Error::UnexpectedType => Fault::NotAPart,
            ur::ur::Error::InvalidIndices | ur::ur::Error::NotMultiPart => Fault::BadIndices,
            _ => Fault::Damaged,
        })?;
        self.kind = Some(kind);
        self.total = count;
        self.seen.insert(number);
        Ok(())
    }

    /// How far along it is.
    pub fn progress(&self) -> Progress {
        Progress { resolved: self.inner.resolved_fragment_count().unwrap_or(0), total: self.total, received: self.seen.len() }
    }

    /// The whole message if every piece is known, and how far along it is if not.
    pub fn message(&self) -> Result<Outcome, Fault> {
        let Some(kind) = self.kind else { return Ok(Outcome::Partial(self.progress())) };
        if !self.inner.complete() {
            return Ok(Outcome::Partial(self.progress()));
        }
        match self.inner.message() {
            Ok(Some(bytes)) if bytes.len() <= MAX_MESSAGE => Ok(Outcome::Whole { kind, bytes }),
            Ok(Some(_)) => Err(Fault::TooBig),
            Ok(None) => Ok(Outcome::Partial(self.progress())),
            Err(_) => Err(Fault::Damaged),
        }
    }

    /// How a part is said in a sentence about it: its number out of the count, with no words.
    pub fn label(text: &str) -> String {
        match read_prefix(text.trim()) {
            Ok((kind, number, count)) => format!("{} part {number} of {count}", kind.noun()),
            Err(_) => format!("\"{}\"", shown(text.trim(), 24)),
        }
    }
}
