#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, FOLDER_CAP, MAX_LIFETIME, Mailbox, MailboxKey, RADIO_CAP, Refused};

#[test]
fn a_dated_bundle_round_trips() {
    let to = Mailbox::random().unwrap();
    let bundle = Bundle::new(&to, b"a sealed envelope".to_vec(), DEFAULT_LIFETIME, true).unwrap();
    let back = Bundle::decode(&bundle.encode(), FOLDER_CAP).unwrap();
    assert_eq!(back, bundle);
    assert_eq!(back.destination(), &to);
    assert_eq!(back.payload(), b"a sealed envelope");
    assert_eq!(back.lifetime(), DEFAULT_LIFETIME);
    // Any clock since 2000 gives a day number above zero.
    assert!(back.created_day().is_some_and(|day| day > 9_000));
}

#[test]
fn an_undated_bundle_round_trips() {
    let bundle = Bundle::new(&Mailbox::random().unwrap(), vec![1, 2, 3], Duration::from_secs(3600), false).unwrap();
    let back = Bundle::decode(&bundle.encode(), FOLDER_CAP).unwrap();
    assert_eq!(back, bundle);
    assert_eq!(back.created_day(), None);
}

#[test]
fn a_blind_bundle_round_trips() {
    let bundle = Bundle::new(&Mailbox::BLIND, vec![9; 100], MAX_LIFETIME, true).unwrap();
    let back = Bundle::decode(&bundle.encode(), FOLDER_CAP).unwrap();
    assert!(back.destination().is_blind());
    assert_eq!(back.destination().to_string(), "dtn://sn/~drop");
}

#[test]
fn an_empty_payload_round_trips() {
    let bundle = Bundle::new(&Mailbox::BLIND, Vec::new(), DEFAULT_LIFETIME, true).unwrap();
    assert_eq!(Bundle::decode(&bundle.encode(), FOLDER_CAP).unwrap(), bundle);
}

#[test]
fn a_large_payload_round_trips() {
    let payload = vec![0xa5; 1 << 20];
    let bundle = Bundle::new(&Mailbox::random().unwrap(), payload.clone(), DEFAULT_LIFETIME, true).unwrap();
    let bytes = bundle.encode();
    assert_eq!(Bundle::decode(&bytes, FOLDER_CAP).unwrap().payload(), payload.as_slice());
    // Over a radio's cap, though a bundle on a folder.
    assert_eq!(Bundle::decode(&bytes, RADIO_CAP).unwrap_err(), Refused::TooBig);
}

#[test]
fn bundles_are_written_as_an_indefinite_length_array() {
    let bytes = Bundle::new(&Mailbox::BLIND, vec![1], DEFAULT_LIFETIME, true).unwrap().encode();
    assert_eq!(bytes.first(), Some(&0x9f));
    assert_eq!(bytes.last(), Some(&0xff));
}

#[test]
fn two_bundles_of_the_same_things_differ() {
    // The sequence number is random, so a carrier can't tell that two bundles say the same.
    let to = Mailbox::BLIND;
    let a = Bundle::new(&to, vec![1], DEFAULT_LIFETIME, true).unwrap().encode();
    let b = Bundle::new(&to, vec![1], DEFAULT_LIFETIME, true).unwrap().encode();
    assert_ne!(a, b);
}

#[test]
fn a_new_sequence_number_fits_32_bits() {
    // NASA's ION cuts a longer one short, and then it is another bundle. Longer ones are still read: see spec_example.rs.
    for dated in [true, false] {
        for _ in 0..32 {
            let bytes = Bundle::new(&Mailbox::BLIND, vec![1], DEFAULT_LIFETIME, dated).unwrap().encode();
            let sequence = bp7::Bundle::try_from(bytes.as_slice()).unwrap().primary.creation_timestamp.seqno();
            assert!(u32::try_from(sequence).is_ok(), "{sequence:#x}");
        }
    }
}

#[test]
fn mailboxes_are_written_in_one_way() {
    let mailbox = Mailbox::random().unwrap();
    let text = mailbox.to_string();
    assert!(text.starts_with("dtn://sn/"));
    let letters = text.strip_prefix("dtn://sn/").unwrap();
    assert_eq!(letters.len(), 26);
    assert!(letters.bytes().all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c)));
    assert_eq!(text.parse::<Mailbox>().unwrap(), mailbox);
}

#[test]
fn the_blind_mailbox_has_its_name() {
    assert_eq!(Mailbox::BLIND.to_string(), "dtn://sn/~drop");
    assert_eq!("dtn://sn/~drop".parse::<Mailbox>().unwrap(), Mailbox::BLIND);
}

#[test]
fn known_mailbox_text() {
    // RFC 4648 §10's vectors cover whole groups; this one is the 16 bytes 0..15.
    let bytes: [u8; 16] = core::array::from_fn(|i| i as u8);
    let mailbox = Mailbox::from_bytes(bytes);
    assert_eq!(mailbox.to_string(), "dtn://sn/aaaqeayeaudaocajbifqydiob4");
    assert_eq!("dtn://sn/aaaqeayeaudaocajbifqydiob4".parse::<Mailbox>().unwrap(), mailbox);
}

#[test]
fn badly_written_mailboxes_are_refused() {
    for text in [
        "",
        "dtn://sn/",
        "dtn://sn/aaaqeayeaudaocajbifqydiob",   // 25 letters
        "dtn://sn/aaaqeayeaudaocajbifqydiob44", // 27 letters
        "dtn://sn/AAAQEAYEAUDAOCAJBIFQYDIOB4",  // capitals
        "dtn://sn/aaaqeayeaudaocajbifqydiob1",  // not in the alphabet
        "dtn://sn/aaaqeayeaudaocajbifqydiob5",  // padding bits set: another spelling of a mailbox
        "dtn://sn/aaaqeayeaudaocajbifqydiob4=", // padding
        "dtn://other/aaaqeayeaudaocajbifqydiob4",
        "dtn://sn/~Drop",
        " dtn://sn/~drop",
        "dtn://sn/~drop ",
    ] {
        assert_eq!(text.parse::<Mailbox>().unwrap_err(), Refused::BadDestination, "{text:?}");
    }
}

#[test]
fn a_mailbox_key_makes_its_mailbox_as_spec_2_1_says() {
    // SPEC §2.1's example, worked independently (Python's hashlib and base64).
    let key = MailboxKey::from_bytes(std::array::from_fn(|i| u8::try_from(i).unwrap()));
    assert_eq!(key.to_string(), "snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq");
    assert_eq!(key.mailbox().to_string(), "dtn://sn/lwyxzwwkg2h7axudj7oqpwc3v4");
    assert_eq!(key.to_string().parse::<MailboxKey>().unwrap(), key);
    assert_eq!(format!("{key:?}"), "MailboxKey(..)", "never printed by Debug");
    let fresh = MailboxKey::random().unwrap();
    assert_ne!(fresh, MailboxKey::random().unwrap());
    assert!(!fresh.mailbox().is_blind());
}

#[test]
fn a_mailbox_key_has_one_spelling() {
    let good = "snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq";
    for bad in [
        "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq",        // no prefix
        "snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp",   // a letter short
        "snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypqa", // a letter long
        "snkey:AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ",  // capitals
        "snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypr",  // a padding bit set
        "snkey:aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dyp1",  // not in the alphabet
        "dtn://sn/lwyxzwwkg2h7axudj7oqpwc3v4",                         // a mailbox is not its key
    ] {
        assert!(bad.parse::<MailboxKey>().is_err(), "{bad}");
    }
    assert!(good.parse::<MailboxKey>().is_ok());
}
