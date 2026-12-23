//! The Sneakernet bundle: a strict profile of a BPv7 bundle (RFC 9171) for things carried by hand.
//!
//! `docs/design/SNEAKERNET.md` §3 in n3xu5-rs gives the reasons and `SPEC.md` here says what is built. In short, a
//! bundle names no sender, asks for no reports, may not be fragmented, goes to a random **mailbox** (or to the one
//! group endpoint every reader watches), carries a day instead of a clock time, a hop count of 16 and exactly one
//! payload. [`Bundle::decode`] refuses everything else, whole, with a [`Refused`] that names the rule.
//!
//! Nothing here encrypts: the payload is whatever the caller hands in (in practice, an envelope that is already sealed).
//! No error holds a byte of the payload.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]

mod blocks;
mod bundle;
mod mailbox;
mod refused;

pub use blocks::{DeliveryTag, MAX_STAMP, POSTAGE_BLOCK, TAG_BLOCK};
pub use bundle::{Bundle, DEFAULT_LIFETIME, FOLDER_CAP, HOP_LIMIT, MAX_LIFETIME, RADIO_CAP};
pub use mailbox::{Mailbox, MailboxKey};
pub use refused::Refused;
