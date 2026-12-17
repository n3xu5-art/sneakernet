//! `decode` takes bytes from strangers: whatever they are, it answers and never panics, never allocates beyond the cap, and what it
//! accepts is written again exactly as it was read.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use sneakernet_bundle::{Bundle, FOLDER_CAP, Mailbox, RADIO_CAP};

fn valid(mailbox: [u8; 16], blind: bool, payload: Vec<u8>, days: u64, dated: bool) -> Vec<u8> {
    let to = if blind { Mailbox::BLIND } else { Mailbox::from_bytes(mailbox) };
    Bundle::new(&to, payload, Duration::from_secs(days * 86_400), dated).unwrap().encode()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = Bundle::decode(&bytes, FOLDER_CAP);
        let _ = Bundle::decode(&bytes, RADIO_CAP);
    }

    #[test]
    fn arbitrary_bytes_that_start_like_a_bundle_never_panic(tail in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let mut bytes = vec![0x9f];
        bytes.extend(tail);
        let _ = Bundle::decode(&bytes, FOLDER_CAP);
    }

    #[test]
    fn mutated_bundles_never_panic(
        mailbox in any::<[u8; 16]>(),
        blind in any::<bool>(),
        payload in proptest::collection::vec(any::<u8>(), 0..300),
        days in 0_u64..=365,
        dated in any::<bool>(),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0_u8..3), 1..6),
    ) {
        let mut bytes = valid(mailbox, blind, payload, days, dated);
        for (at, value, kind) in edits {
            if bytes.is_empty() {
                break;
            }
            let at = at.index(bytes.len());
            match kind {
                0 => bytes[at] = value,
                1 => bytes.insert(at, value),
                _ => { bytes.remove(at); }
            }
        }
        if let Ok(bundle) = Bundle::decode(&bytes, FOLDER_CAP) {
            // Whatever is accepted is exactly what this format writes.
            prop_assert_eq!(bundle.encode(), bytes);
        }
    }

    #[test]
    fn truncated_bundles_never_panic_and_are_refused(
        payload in proptest::collection::vec(any::<u8>(), 0..300),
        dated in any::<bool>(),
        cut in any::<prop::sample::Index>(),
    ) {
        let bytes = valid([3; 16], false, payload, 30, dated);
        let short = &bytes[..cut.index(bytes.len())];
        prop_assert!(Bundle::decode(short, FOLDER_CAP).is_err());
    }

    #[test]
    fn valid_bundles_always_round_trip(
        mailbox in any::<[u8; 16]>(),
        blind in any::<bool>(),
        payload in proptest::collection::vec(any::<u8>(), 0..2000),
        days in 0_u64..=365,
        dated in any::<bool>(),
    ) {
        let bytes = valid(mailbox, blind, payload.clone(), days, dated);
        let bundle = Bundle::decode(&bytes, FOLDER_CAP).unwrap();
        prop_assert_eq!(bundle.payload(), payload.as_slice());
        prop_assert_eq!(bundle.encode(), bytes);
    }

    #[test]
    fn mailbox_text_round_trips(bytes in any::<[u8; 16]>()) {
        let mailbox = Mailbox::from_bytes(bytes);
        prop_assert_eq!(mailbox.to_string().parse::<Mailbox>().unwrap(), mailbox);
    }

    #[test]
    fn mailbox_parsing_never_panics(text in "\\PC{0,60}") {
        let _ = text.parse::<Mailbox>();
    }
}
