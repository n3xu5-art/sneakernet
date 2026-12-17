//! The hex example of `SPEC.md` §2.6, produced here: a dated bundle to the mailbox of the bytes 0 to 15, made on 2026-12-16 with
//! sequence number 0x0123456789abcdef, a 30-day lifetime and the 5-byte payload "hello".
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bp7::dtntime::CreationTimestamp;
use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, FOLDER_CAP, Mailbox};

/// Days from 2000-01-01 to 2026-12-16.
const DAYS: u64 = 9_846;

const EXAMPLE: &str = "9f890704028201781f2f2f736e2f6161617165617965617564616f63616a626966717964696f6234820100820100821b000000c6115668001b0123456789abcdef1a9a7ec80044937c0b2f850a0200004382100085010100004568656c6c6fff";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn example() -> Vec<u8> {
    let mailbox = Mailbox::from_bytes(core::array::from_fn(|i| i as u8));
    let bytes = Bundle::new(&mailbox, b"hello".to_vec(), DEFAULT_LIFETIME, true).unwrap().encode();
    let mut bundle = bp7::Bundle::try_from(bytes.as_slice()).unwrap();
    bundle.primary.creation_timestamp = CreationTimestamp::with_time_and_seq(DAYS * 86_400_000, 0x0123_4567_89ab_cdef);
    bundle.to_cbor()
}

#[test]
fn the_example_in_the_spec_is_what_is_built() {
    let bytes = example();
    assert_eq!(hex(&bytes), EXAMPLE);
    let bundle = Bundle::decode(&bytes, FOLDER_CAP).unwrap();
    assert_eq!(bundle.created_day(), Some(DAYS));
    assert_eq!(bundle.payload(), b"hello");
}
