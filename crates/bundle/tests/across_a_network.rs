//! `SPEC.md` §2.8: a bundle that ordinary Bundle Protocol nodes passed on is read as the one its sender wrote, and nothing the network put on
//! it is kept. The nodes here do what RFC 9171 §5.4 lets a forwarding node do, with bp7's own types.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use bp7::canonical::{
    BUNDLE_AGE_BLOCK, CanonicalBlock, CanonicalData, HOP_COUNT_BLOCK, PAYLOAD_BLOCK, new_bundle_age_block, new_canonical_block,
    new_previous_node_block,
};
use bp7::crc::{CRC_16, CRC_32, CrcBlock as _};
use bp7::eid::EndpointID;
use bp7::flags::BlockControlFlags;
use proptest::prelude::*;
use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, DeliveryTag, FOLDER_CAP, HOP_LIMIT, Mailbox, RADIO_CAP, Refused, TAG_BLOCK};

/// A bundle as its sender writes it, with both drop blocks or neither.
fn made(dated: bool, drop_blocks: bool) -> Vec<u8> {
    let mut bundle = Bundle::new(&Mailbox::from_bytes([7; 16]), b"hello".to_vec(), DEFAULT_LIFETIME, dated).unwrap();
    if drop_blocks {
        bundle = bundle.with_tag(Some(DeliveryTag::of(&[9; 32]))).unwrap();
        bundle.stamp(4).unwrap();
    }
    bundle.encode()
}

/// What a network does to a bundle: `change`, then its checksums worked out again.
fn crossed(bytes: &[u8], change: impl FnOnce(&mut bp7::Bundle)) -> Vec<u8> {
    let mut bundle = bp7::Bundle::try_from(bytes).unwrap();
    change(&mut bundle);
    bundle.to_cbor()
}

fn of(bundle: &mut bp7::Bundle, kind: u64) -> &mut CanonicalBlock {
    bundle.canonicals.iter_mut().find(|b| b.block_type == kind).unwrap()
}

/// One hop through a node called `name`: it counts itself, takes off the last node's name, puts on its own and ages the bundle.
fn hop(bundle: &mut bp7::Bundle, name: &str, ms: u64) {
    of(bundle, HOP_COUNT_BLOCK).hop_count_increase();
    bundle.canonicals.retain(|b| b.block_type != 6);
    bundle.add_canonical_block(new_previous_node_block(0, BlockControlFlags::empty(), EndpointID::try_from(name).unwrap()));
    if let Some(age) = bundle.canonicals.iter_mut().find(|b| b.block_type == BUNDLE_AGE_BLOCK) {
        let before = u64::try_from(age.bundle_age_get().unwrap()).unwrap();
        age.set_data(CanonicalData::BundleAge(before + ms));
    } else {
        bundle.add_canonical_block(new_bundle_age_block(0, BlockControlFlags::empty(), ms));
    }
}

fn refused(bytes: &[u8]) -> Refused {
    Bundle::from_network(bytes, FOLDER_CAP).unwrap_err()
}

#[test]
fn what_a_network_does_is_undone() {
    for (dated, drop_blocks) in [(true, false), (true, true), (false, false), (false, true)] {
        let sent = made(dated, drop_blocks);
        let arrived = crossed(&sent, |b| {
            for name in ["dtn://relay-one/", "ipn:20.0", "dtn://relay-three/"] {
                hop(b, name, 60_000);
            }
            b.set_crc(CRC_32);
        });
        assert_ne!(arrived, sent);
        assert!(Bundle::decode(&arrived, FOLDER_CAP).is_err(), "a stick's reader takes nothing a node changed");
        assert_eq!(Bundle::from_network(&arrived, FOLDER_CAP).unwrap().encode(), sent);
    }
}

#[test]
fn a_bundle_no_node_touched_is_itself() {
    for sent in [made(true, true), made(false, false)] {
        assert_eq!(Bundle::from_network(&sent, FOLDER_CAP), Bundle::decode(&sent, FOLDER_CAP));
    }
}

#[test]
fn blocks_the_network_added_are_dropped_unread() {
    let sent = made(true, true);
    let arrived = crossed(&sent, |b| {
        // A node's own block, with "discard me if you can't process me"; an integrity block (type 11), a name that is no name, and one whose
        // number is already taken.
        b.canonicals.insert(0, new_canonical_block(200, 90, 0x10, CanonicalData::Unknown(vec![0xff; 300])));
        b.canonicals.insert(0, new_canonical_block(11, 91, 0, CanonicalData::Unknown(b"not even CBOR".to_vec())));
        b.canonicals.insert(0, new_canonical_block(6, 92, 0x04, CanonicalData::Unknown(vec![0xff])));
        b.canonicals.insert(0, new_canonical_block(77, 2, 0, CanonicalData::Unknown(Vec::new())));
    });
    assert_eq!(Bundle::from_network(&arrived, FOLDER_CAP).unwrap().encode(), sent);
}

#[test]
fn other_programs_own_blocks_are_not_taken_for_ours() {
    // dtn7-go and ION both write blocks of types 192 and 193, with CBOR of their own in them. Ours had those numbers once.
    let sent = made(true, true);
    let arrived = crossed(&sent, |b| {
        b.canonicals.insert(0, new_canonical_block(192, 90, 0, CanonicalData::Unknown(vec![0x05])));
        b.canonicals.insert(0, new_canonical_block(193, 91, 0, CanonicalData::Unknown(vec![0x83, 0, 1, 2])));
    });
    assert_eq!(Bundle::from_network(&arrived, FOLDER_CAP).unwrap().encode(), sent);
}

#[test]
fn a_block_the_bundle_depends_on_is_not_dropped() {
    // "Delete the bundle if you can't process this block", and a block that says something here is still encrypted.
    for (kind, flags) in [(200, 0x04), (200, 0x14), (12, 0), (12, 0x01)] {
        let arrived = crossed(&made(true, false), |b| b.canonicals.insert(0, new_canonical_block(kind, 90, flags, CanonicalData::Unknown(vec![1]))));
        assert_eq!(refused(&arrived), Refused::OtherBlock, "type {kind}, flags {flags:#x}");
    }
}

#[test]
fn checksums_and_flags_and_numbers_and_order_are_the_networks_to_choose() {
    let sent = made(false, true);
    for crc in [CRC_16, CRC_32] {
        let arrived = crossed(&sent, |b| {
            for (i, block) in b.canonicals.iter_mut().enumerate() {
                block.set_crc_type(crc);
                block.block_control_flags = 0x11;
                if block.block_type != PAYLOAD_BLOCK {
                    block.block_number = 40 + i as u64;
                }
            }
            b.canonicals.reverse();
        });
        assert_eq!(Bundle::from_network(&arrived, FOLDER_CAP).unwrap().encode(), sent);
    }
}

#[test]
fn a_checksum_that_is_wrong_is_refused() {
    let mut arrived = crossed(&made(true, false), |b| b.canonicals.last_mut().unwrap().set_crc_type(CRC_32));
    let at = arrived.len() - 2;
    arrived[at] ^= 1;
    assert_eq!(refused(&arrived), Refused::Malformed);
    // On a block that would be dropped too: something damaged it on the way.
    let mut arrived = crossed(&made(true, false), |b| {
        let mut own = new_canonical_block(200, 90, 0, CanonicalData::Unknown(vec![0x55; 4]));
        own.set_crc_type(CRC_16);
        b.canonicals.insert(0, own);
    });
    let at = arrived.windows(4).position(|w| w == [0x55; 4]).unwrap();
    arrived[at] ^= 1;
    assert_eq!(refused(&arrived), Refused::Malformed);
}

#[test]
fn the_hop_limit_still_ends_a_trip() {
    let after = |limit, count| crossed(&made(true, false), |b| of(b, HOP_COUNT_BLOCK).set_data(CanonicalData::HopCount(limit, count)));
    assert!(Bundle::from_network(&after(HOP_LIMIT, HOP_LIMIT), FOLDER_CAP).is_ok());
    assert_eq!(refused(&after(HOP_LIMIT, HOP_LIMIT + 1)), Refused::HopsExceeded);
    // The limit isn't the network's to change.
    assert_eq!(refused(&after(HOP_LIMIT + 1, 3)), Refused::HopLimit);
    assert_eq!(refused(&crossed(&made(true, false), |b| b.canonicals.retain(|b| b.block_type != HOP_COUNT_BLOCK))), Refused::NoHopCount);
}

#[test]
fn an_undated_bundle_expires_by_its_age() {
    let lifetime = u64::try_from(DEFAULT_LIFETIME.as_millis()).unwrap();
    let aged = |ms| crossed(&made(false, false), |b| of(b, BUNDLE_AGE_BLOCK).set_data(CanonicalData::BundleAge(ms)));
    assert!(Bundle::from_network(&aged(lifetime), FOLDER_CAP).is_ok());
    assert_eq!(refused(&aged(lifetime + 1)), Refused::Expired);
    assert_eq!(refused(&crossed(&made(false, false), |b| b.canonicals.retain(|b| b.block_type != BUNDLE_AGE_BLOCK))), Refused::NoAge);
}

#[test]
fn what_the_sender_wrote_is_still_the_senders() {
    let sent = made(true, true);
    type Change = fn(&mut bp7::Bundle);
    let cases: [(Change, Refused); 7] = [
        (|b| b.primary.source = EndpointID::with_dtn("//someone/inbox").unwrap(), Refused::HasSource),
        (|b| b.primary.report_to = EndpointID::with_dtn("//someone/inbox").unwrap(), Refused::HasReportTo),
        (|b| b.primary.bundle_control_flags = 0, Refused::MayFragment),
        (|b| b.primary.lifetime = Duration::from_secs(366 * 86_400), Refused::LifetimeTooLong),
        (|b| b.primary.destination = EndpointID::with_dtn("//relay/in").unwrap(), Refused::BadDestination),
        (|b| of(b, TAG_BLOCK).set_data(CanonicalData::Unknown(vec![0; 15])), Refused::BadTag),
        (|b| b.canonicals.retain(|b| b.block_type != PAYLOAD_BLOCK), Refused::NoPayload),
    ];
    for (change, why) in cases {
        assert_eq!(refused(&crossed(&sent, change)), why);
    }
    // The same first block, its first number written longer than it needs, and the whole in an array that says its length.
    let longer = [&sent[..2], &[0x18, 7], &sent[3..]].concat();
    assert_eq!(refused(&longer), Refused::NotCanonical);
    let counted = [&[0x85], &sent[1..sent.len() - 1]].concat();
    assert_eq!(refused(&counted), Refused::NotCanonical);
    // Damage to the first block, where writing it again would hide it.
    let mut damaged = sent;
    let at = damaged.windows(5).position(|w| w == b"//sn/").unwrap() + 8;
    damaged[at] = if damaged[at] == b'a' { b'b' } else { b'a' };
    assert_eq!(refused(&damaged), Refused::PrimaryCrcWrong);
}

#[test]
fn the_size_is_judged_as_it_arrived() {
    let arrived = crossed(&made(true, false), |b| hop(b, "dtn://relay/", 1));
    assert_eq!(Bundle::from_network(&arrived, arrived.len() - 1).unwrap_err(), Refused::TooBig);
    assert_eq!(Bundle::from_network(&[0xff; 100], 99).unwrap_err(), Refused::TooBig);
    assert_eq!(Bundle::from_network(&[0xff; 100], 100).unwrap_err(), Refused::NotABundle);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn any_trip_gives_back_the_senders_bytes(
        payload in proptest::collection::vec(any::<u8>(), 0..300),
        dated in any::<bool>(),
        drop_blocks in any::<bool>(),
        trip in proptest::collection::vec((0_u64..100_000, 191_u64..230, proptest::collection::vec(any::<u8>(), 0..40), 0_u8..3), 1..=16),
    ) {
        let mut bundle = Bundle::new(&Mailbox::BLIND, payload, DEFAULT_LIFETIME, dated).unwrap();
        if drop_blocks {
            bundle = bundle.with_tag(Some(DeliveryTag::of(&[1; 32]))).unwrap();
            bundle.stamp(2).unwrap();
        }
        let sent = bundle.encode();
        let arrived = crossed(&sent, |b| for (ms, kind, data, crc) in trip {
            hop(b, "dtn://relay/", ms);
            b.add_canonical_block(new_canonical_block(kind + 1, 0, 0, CanonicalData::Unknown(data)));
            b.set_crc(CRC_32);
            for block in &mut b.canonicals {
                block.set_crc_type(crc);
            }
        });
        prop_assert_eq!(Bundle::from_network(&arrived, FOLDER_CAP).unwrap().encode(), sent);
    }

    #[test]
    fn damage_never_panics_and_what_is_taken_is_a_bundle(
        dated in any::<bool>(),
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0_u8..3), 1..6),
    ) {
        let mut bytes = crossed(&made(dated, true), |b| hop(b, "dtn://relay/", 5));
        for (at, value, kind) in edits {
            let at = at.index(bytes.len());
            match kind {
                0 => bytes[at] = value,
                1 => bytes.insert(at, value),
                _ => { bytes.remove(at); }
            }
        }
        if let Ok(bundle) = Bundle::from_network(&bytes, RADIO_CAP) {
            prop_assert_eq!(Bundle::decode(&bundle.encode(), RADIO_CAP), Ok(bundle));
        }
    }
}
