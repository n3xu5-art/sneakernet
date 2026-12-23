//! Each rule of `SPEC.md` §2, by the name of the `Refused` it ends in. Bad bundles are built with bp7 directly, then written with its
//! encoder (which recalculates the CRCs), so each one breaks exactly one rule.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use bp7::canonical::{CanonicalData, new_bundle_age_block, new_hop_count_block, new_payload_block, new_previous_node_block};
use bp7::crc::{CRC_16, CRC_NO, CrcBlock as _};
use bp7::dtntime::CreationTimestamp;
use bp7::eid::EndpointID;
use bp7::flags::{BlockControlFlags, BundleControlFlags};
use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, FOLDER_CAP, MAX_LIFETIME, Mailbox, Refused};

const DAY_MS: u64 = 86_400_000;

fn mailbox() -> Mailbox {
    Mailbox::from_bytes([7; 16])
}

fn dated() -> Vec<u8> {
    Bundle::new(&mailbox(), b"hello".to_vec(), DEFAULT_LIFETIME, true).unwrap().encode()
}

fn undated() -> Vec<u8> {
    Bundle::new(&mailbox(), b"hello".to_vec(), DEFAULT_LIFETIME, false).unwrap().encode()
}

/// Reads good bytes into bp7's bundle, lets `change` break one rule, and writes it again with correct CRCs.
fn broken(good: Vec<u8>, change: impl FnOnce(&mut bp7::Bundle)) -> Vec<u8> {
    let mut bundle = bp7::Bundle::try_from(good.as_slice()).unwrap();
    change(&mut bundle);
    bundle.to_cbor()
}

fn refused(bytes: &[u8]) -> Refused {
    Bundle::decode(bytes, FOLDER_CAP).unwrap_err()
}

#[test]
fn good_bundles_are_accepted() {
    assert!(Bundle::decode(&dated(), FOLDER_CAP).is_ok());
    assert!(Bundle::decode(&undated(), FOLDER_CAP).is_ok());
}

#[test]
fn too_big() {
    let bytes = dated();
    assert_eq!(Bundle::decode(&bytes, bytes.len() - 1).unwrap_err(), Refused::TooBig);
    assert!(Bundle::decode(&bytes, bytes.len()).is_ok());
}

#[test]
fn too_big_is_judged_before_parsing() {
    // Not a bundle either, but the size is what is said.
    assert_eq!(Bundle::decode(&[0xff; 100], 99).unwrap_err(), Refused::TooBig);
    assert_eq!(Bundle::decode(&[0xff; 100], 100).unwrap_err(), Refused::NotABundle);
}

#[test]
fn not_a_bundle() {
    assert_eq!(refused(b"hello"), Refused::NotABundle);
    assert_eq!(refused(&[]), Refused::NotABundle);
    let mut trailing = dated();
    trailing.push(0);
    assert_eq!(refused(&trailing), Refused::NotABundle);
}

#[test]
fn has_source() {
    let bytes = broken(dated(), |b| b.primary.source = EndpointID::with_dtn("//someone/inbox").unwrap());
    assert_eq!(refused(&bytes), Refused::HasSource);
}

#[test]
fn has_report_to() {
    let bytes = broken(dated(), |b| b.primary.report_to = EndpointID::with_dtn("//someone/inbox").unwrap());
    assert_eq!(refused(&bytes), Refused::HasReportTo);
}

#[test]
fn is_fragment() {
    let bytes = broken(dated(), |b| {
        b.primary.bundle_control_flags |= BundleControlFlags::BUNDLE_IS_FRAGMENT.bits();
        b.primary.total_data_length = 100;
    });
    assert_eq!(refused(&bytes), Refused::IsFragment);
}

#[test]
fn may_fragment() {
    let bytes = broken(dated(), |b| b.primary.bundle_control_flags = 0);
    assert_eq!(refused(&bytes), Refused::MayFragment);
}

#[test]
fn status_report_requested() {
    for flag in [
        BundleControlFlags::BUNDLE_STATUS_REQUEST_RECEPTION,
        BundleControlFlags::BUNDLE_STATUS_REQUEST_FORWARD,
        BundleControlFlags::BUNDLE_STATUS_REQUEST_DELIVERY,
        BundleControlFlags::BUNDLE_STATUS_REQUEST_DELETION,
        BundleControlFlags::BUNDLE_REQUEST_STATUS_TIME,
        BundleControlFlags::BUNDLE_REQUEST_USER_APPLICATION_ACK,
    ] {
        let bytes = broken(dated(), |b| b.primary.bundle_control_flags |= flag.bits());
        assert_eq!(refused(&bytes), Refused::StatusReportRequested, "{:#x}", flag.bits());
    }
}

#[test]
fn unexpected_flags() {
    for flag in [BundleControlFlags::BUNDLE_ADMINISTRATIVE_RECORD_PAYLOAD.bits(), 0x08, 0x1000] {
        let bytes = broken(dated(), |b| b.primary.bundle_control_flags |= flag);
        assert_eq!(refused(&bytes), Refused::UnexpectedFlags, "{flag:#x}");
    }
}

#[test]
fn no_primary_crc() {
    for crc in [CRC_NO, CRC_16] {
        let bytes = broken(dated(), |b| b.primary.set_crc_type(crc));
        assert_eq!(refused(&bytes), Refused::NoPrimaryCrc, "{crc}");
    }
}

#[test]
fn primary_crc_wrong() {
    let mut bytes = dated();
    let bundle = bp7::Bundle::try_from(bytes.as_slice()).unwrap();
    // The array's opening byte, then the primary block, which ends with its 4-byte CRC.
    let primary_end = 1 + bp7::bundle::Block::to_cbor(&bundle.primary).len();
    bytes[primary_end - 1] ^= 1;
    assert_eq!(refused(&bytes), Refused::PrimaryCrcWrong);
}

#[test]
fn bad_destination() {
    for destination in ["//elsewhere/abc", "//sn/tooshort", "//sn/", "//sn/~other", "//sn/ABCDEFGHIJKLMNOPQRSTUVWXYZ"] {
        let bytes = broken(dated(), |b| b.primary.destination = EndpointID::with_dtn(destination).unwrap());
        assert_eq!(refused(&bytes), Refused::BadDestination, "{destination}");
    }
    let bytes = broken(dated(), |b| b.primary.destination = EndpointID::none());
    assert_eq!(refused(&bytes), Refused::BadDestination);
    let bytes = broken(dated(), |b| b.primary.destination = EndpointID::with_ipn(23, 42).unwrap());
    assert_eq!(refused(&bytes), Refused::BadDestination);
}

#[test]
fn created_not_on_day() {
    for time in [1, DAY_MS - 1, DAY_MS + 1, 5 * DAY_MS + 3_600_000] {
        let bytes = broken(dated(), |b| b.primary.creation_timestamp = CreationTimestamp::with_time_and_seq(time, 9));
        assert_eq!(refused(&bytes), Refused::CreatedNotOnDay, "{time}");
    }
}

#[test]
fn no_age() {
    let bytes = broken(dated(), |b| b.primary.creation_timestamp = CreationTimestamp::with_time_and_seq(0, 9));
    assert_eq!(refused(&bytes), Refused::NoAge);
}

#[test]
fn age_with_date() {
    let bytes = broken(dated(), |b| b.canonicals.insert(0, new_bundle_age_block(3, BlockControlFlags::empty(), 0)));
    assert_eq!(refused(&bytes), Refused::AgeWithDate);
}

#[test]
fn many_ages() {
    let bytes = broken(undated(), |b| b.canonicals.insert(0, new_bundle_age_block(4, BlockControlFlags::empty(), 0)));
    assert_eq!(refused(&bytes), Refused::ManyAges);
}

#[test]
fn lifetime_too_long() {
    let bytes = broken(dated(), |b| b.primary.lifetime = MAX_LIFETIME + Duration::from_millis(1));
    assert_eq!(refused(&bytes), Refused::LifetimeTooLong);
    assert_eq!(Bundle::new(&mailbox(), Vec::new(), MAX_LIFETIME + Duration::from_secs(1), true).unwrap_err(), Refused::LifetimeTooLong);
    // A year exactly is allowed.
    let bytes = broken(dated(), |b| b.primary.lifetime = MAX_LIFETIME);
    assert!(Bundle::decode(&bytes, FOLDER_CAP).is_ok());
}

#[test]
fn no_hop_count() {
    let bytes = broken(dated(), |b| b.canonicals.retain(|c| c.block_type != bp7::canonical::HOP_COUNT_BLOCK));
    assert_eq!(refused(&bytes), Refused::NoHopCount);
}

#[test]
fn many_hop_counts() {
    let bytes = broken(dated(), |b| b.canonicals.insert(0, new_hop_count_block(5, BlockControlFlags::empty(), 16)));
    assert_eq!(refused(&bytes), Refused::ManyHopCounts);
}

#[test]
fn hop_limit() {
    for limit in [1, 15, 17, 255] {
        let bytes = broken(dated(), |b| {
            for c in &mut b.canonicals {
                if c.block_type == bp7::canonical::HOP_COUNT_BLOCK {
                    c.set_data(CanonicalData::HopCount(limit, 0));
                }
            }
        });
        assert_eq!(refused(&bytes), Refused::HopLimit, "{limit}");
    }
}

#[test]
fn hops_exceeded() {
    let bytes = broken(dated(), |b| {
        for c in &mut b.canonicals {
            if c.block_type == bp7::canonical::HOP_COUNT_BLOCK {
                c.set_data(CanonicalData::HopCount(16, 17));
            }
        }
    });
    assert_eq!(refused(&bytes), Refused::HopsExceeded);
}

#[test]
fn no_payload() {
    let bytes = broken(dated(), |b| b.canonicals.retain(|c| c.block_type != bp7::canonical::PAYLOAD_BLOCK));
    assert_eq!(refused(&bytes), Refused::NoPayload);
}

#[test]
fn many_payloads() {
    let bytes = broken(dated(), |b| {
        let mut second = new_payload_block(BlockControlFlags::empty(), b"again".to_vec());
        second.block_number = 4;
        b.canonicals.insert(0, second);
    });
    assert_eq!(refused(&bytes), Refused::ManyPayloads);
}

#[test]
fn other_block() {
    let bytes = broken(dated(), |b| {
        b.canonicals.insert(0, new_previous_node_block(6, BlockControlFlags::empty(), EndpointID::with_dtn("//someone/").unwrap()));
    });
    assert_eq!(refused(&bytes), Refused::OtherBlock);
    // A block of a type nobody knows is another block too.
    let bytes = broken(dated(), |b| {
        let mut block = new_payload_block(BlockControlFlags::empty(), b"x".to_vec());
        block.block_type = 200; // 192 and 193 are the drop blocks (SN-10)
        block.block_number = 7;
        b.canonicals.insert(0, block);
    });
    assert_eq!(refused(&bytes), Refused::OtherBlock);
}

#[test]
fn payload_not_last() {
    let bytes = broken(dated(), |b| b.canonicals.reverse());
    assert_eq!(refused(&bytes), Refused::PayloadNotLast);
}

#[test]
fn malformed() {
    // Two blocks with one number is against RFC 9171, and nothing else here.
    let bytes = broken(dated(), |b| {
        for c in &mut b.canonicals {
            if c.block_type == bp7::canonical::HOP_COUNT_BLOCK {
                c.block_number = 1;
            }
        }
    });
    assert_eq!(refused(&bytes), Refused::Malformed);
}

#[test]
fn not_canonical() {
    // A block flag RFC 9171 allows, but that this format never writes.
    let bytes = broken(dated(), |b| {
        for c in &mut b.canonicals {
            if c.block_type == bp7::canonical::HOP_COUNT_BLOCK {
                c.block_control_flags = BlockControlFlags::BLOCK_REMOVE.bits();
            }
        }
    });
    assert_eq!(refused(&bytes), Refused::NotCanonical);
    // The same bundle with a CRC-16 on the payload block.
    let bytes = broken(dated(), |b| {
        for c in &mut b.canonicals {
            c.set_crc_type(CRC_16);
        }
    });
    assert_eq!(refused(&bytes), Refused::NotCanonical);
}

#[test]
fn new_refuses_a_payload_no_folder_holds() {
    assert_eq!(Bundle::new(&mailbox(), vec![0; FOLDER_CAP], DEFAULT_LIFETIME, true).unwrap_err(), Refused::TooBig);
}

#[test]
fn no_message_holds_the_payload() {
    // Whatever the refusal, its sentence says nothing of the bundle's bytes.
    let secret = b"correct horse battery staple".to_vec();
    let bytes = broken(Bundle::new(&mailbox(), secret.clone(), DEFAULT_LIFETIME, true).unwrap().encode(), |b| b.primary.bundle_control_flags = 0);
    let err = refused(&bytes);
    assert!(!format!("{err} {err:?}").contains("horse"));
}
