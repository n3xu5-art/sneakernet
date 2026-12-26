//! The drop blocks (`SPEC.md` §2.7, SN-10): postage and the delivery tag. Each is optional, each reads back exactly, and each is refused
//! whole when malformed, twice, or moved to a bundle it wasn't made for.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use bp7::canonical::{CanonicalData, new_canonical_block};
use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, DeliveryTag, FOLDER_CAP, MAX_STAMP, Mailbox, POSTAGE_BLOCK, Refused, TAG_BLOCK};

fn bundle(dated: bool) -> Bundle {
    Bundle::new(&Mailbox::from_bytes([7; 16]), b"hello".to_vec(), DEFAULT_LIFETIME, dated).unwrap()
}

fn tag() -> DeliveryTag {
    DeliveryTag::of(&[3; 32])
}

/// A tagged bundle stamped with 8 bits: quick to make, and sure to be worth at least 8.
fn stamped_and_tagged(dated: bool) -> Bundle {
    let mut bundle = bundle(dated).with_tag(Some(tag())).unwrap();
    bundle.stamp(8).unwrap();
    bundle
}

/// Reads good bytes into bp7's bundle, lets `change` alter it, and writes it again (CRCs recalculated).
fn changed(good: Vec<u8>, change: impl FnOnce(&mut bp7::Bundle)) -> Vec<u8> {
    let mut bundle = bp7::Bundle::try_from(good.as_slice()).unwrap();
    change(&mut bundle);
    bundle.to_cbor()
}

fn refused(bytes: &[u8]) -> Refused {
    Bundle::decode(bytes, FOLDER_CAP).unwrap_err()
}

fn block_of(bundle: &bp7::Bundle, block_type: u64) -> usize {
    bundle.canonicals.iter().position(|b| b.block_type == block_type).unwrap()
}

#[test]
fn a_bundle_without_them_has_no_postage_and_no_tag() {
    let read = Bundle::decode(&bundle(true).encode(), FOLDER_CAP).unwrap();
    assert_eq!(read.postage(), 0);
    assert!(read.tag().is_none());
}

#[test]
fn a_stamped_and_tagged_bundle_reads_back_whole() {
    for dated in [true, false] {
        let made = stamped_and_tagged(dated);
        assert!(made.postage() >= 8);
        let read = Bundle::decode(&made.encode(), FOLDER_CAP).unwrap();
        assert_eq!(read, made);
        assert_eq!(read.postage(), made.postage());
        assert_eq!(read.tag(), Some(&tag()));
        assert!(read.tag().unwrap().released_by(&[3; 32]));
    }
}

#[test]
fn each_block_may_come_alone() {
    let tagged = bundle(true).with_tag(Some(tag())).unwrap();
    assert_eq!(Bundle::decode(&tagged.encode(), FOLDER_CAP).unwrap(), tagged);
    let mut stamped = bundle(true);
    stamped.stamp(4).unwrap();
    assert!(stamped.tag().is_none());
    assert_eq!(Bundle::decode(&stamped.encode(), FOLDER_CAP).unwrap(), stamped);
}

#[test]
fn the_blocks_are_written_in_one_order_with_their_own_numbers() {
    let bytes = stamped_and_tagged(false).encode();
    let parsed = bp7::Bundle::try_from(bytes.as_slice()).unwrap();
    let order: Vec<(u64, u64)> = parsed.canonicals.iter().map(|b| (b.block_type, b.block_number)).collect();
    assert_eq!(order, [(7, 3), (10, 2), (POSTAGE_BLOCK, 4), (TAG_BLOCK, 5), (1, 1)]);
    // Swapped, the bundle is still valid BPv7 but not written the one way.
    let swapped = changed(bytes, |b| b.canonicals.swap(2, 3));
    assert_eq!(refused(&swapped), Refused::NotCanonical);
}

#[test]
fn tagging_takes_the_stamp_away_and_stamping_asks_a_sensible_worth() {
    let made = stamped_and_tagged(true);
    let retagged = made.with_tag(Some(DeliveryTag::of(&[4; 32]))).unwrap();
    assert_eq!(retagged.postage(), 0);
    let mut b = bundle(true);
    assert_eq!(b.stamp(0), Err(Refused::NotStamped));
    assert_eq!(b.stamp(MAX_STAMP + 1), Err(Refused::NotStamped));
    assert_eq!(b.postage(), 0);
}

#[test]
fn a_stamp_moved_to_another_bundle_pays_nothing_there() {
    let mut made = stamped_and_tagged(true);
    made.stamp(16).unwrap();
    let bytes = made.encode();
    let nonce = {
        let parsed = bp7::Bundle::try_from(bytes.as_slice()).unwrap();
        let CanonicalData::Unknown(data) = parsed.canonicals[block_of(&parsed, POSTAGE_BLOCK)].data().clone() else { panic!() };
        data
    };
    // Each change is one a flooder would make to turn one paid bundle into many: a new sequence number, another lifetime, another mailbox,
    // another day, another tag, another payload. Over each, the old nonce is (nearly always) worth too little; it must never be worth what it was by design, so
    // it is judged here on the claim the stamp made: at least 16 bits. A nonce has a 1 in 65,536 chance of that by luck (at 8 bits it was 1 in 256, and two in one run failed CI), so each change
    // is tried with a few values and must lose the stamp on most of them.
    let mut kept = 0;
    let mut tries = 0;
    for i in 1..=8_u64 {
        let variants = [
            changed(bytes.clone(), |b| {
                b.primary.creation_timestamp = bp7::dtntime::CreationTimestamp::with_time_and_seq(
                    b.primary.creation_timestamp.dtntime(),
                    b.primary.creation_timestamp.seqno() ^ i,
                )
            }),
            changed(bytes.clone(), |b| b.primary.lifetime = Duration::from_secs(86_400 * (i + 1))),
            changed(bytes.clone(), |b| {
                let other = Mailbox::from_bytes([i as u8 + 20; 16]).to_string();
                b.primary.destination = bp7::eid::EndpointID::with_dtn(other.trim_start_matches("dtn:")).unwrap();
            }),
            changed(bytes.clone(), |b| {
                let at = b.primary.creation_timestamp.dtntime() + i * 86_400_000;
                b.primary.creation_timestamp = bp7::dtntime::CreationTimestamp::with_time_and_seq(at, b.primary.creation_timestamp.seqno());
            }),
            changed(bytes.clone(), |b| {
                let at = block_of(b, TAG_BLOCK);
                b.canonicals[at].set_data(CanonicalData::Unknown(DeliveryTag::of(&[i as u8 + 10; 32]).as_bytes().to_vec()));
            }),
            changed(bytes.clone(), |b| {
                let at = block_of(b, 1);
                b.canonicals[at].set_data(CanonicalData::Data(format!("hello {i}").into_bytes()));
            }),
        ];
        for variant in variants {
            tries += 1;
            match Bundle::decode(&variant, FOLDER_CAP) {
                Ok(read) if read.postage() >= 16 => kept += 1,
                Ok(_) | Err(Refused::BadPostage) => {}
                Err(other) => panic!("refused as {other:?}"),
            }
        }
    }
    assert!(kept <= 1, "{kept} of {tries} moved stamps kept their worth");
    assert_eq!(nonce.len(), 8);
}

#[test]
fn malformed_or_repeated_blocks_are_refused() {
    let good = stamped_and_tagged(true).encode();
    let short_postage = changed(good.clone(), |b| {
        let at = block_of(b, POSTAGE_BLOCK);
        b.canonicals[at].set_data(CanonicalData::Unknown(vec![0; 7]));
    });
    assert_eq!(refused(&short_postage), Refused::BadPostage);
    let long_tag = changed(good.clone(), |b| {
        let at = block_of(b, TAG_BLOCK);
        b.canonicals[at].set_data(CanonicalData::Unknown(vec![0; 17]));
    });
    assert_eq!(refused(&long_tag), Refused::BadTag);
    let two_tags = changed(good.clone(), |b| {
        let at = block_of(b, TAG_BLOCK);
        b.canonicals.insert(at, new_canonical_block(TAG_BLOCK, 6, 0, CanonicalData::Unknown(vec![1; 16])));
    });
    assert_eq!(refused(&two_tags), Refused::ManyTags);
    let two_stamps = changed(good, |b| {
        let at = block_of(b, POSTAGE_BLOCK);
        b.canonicals.insert(at, new_canonical_block(POSTAGE_BLOCK, 6, 0, CanonicalData::Unknown(vec![1; 8])));
    });
    assert_eq!(refused(&two_stamps), Refused::ManyPostages);
}

#[test]
fn a_stamp_that_pays_nothing_is_refused() {
    // Find a nonce worth 0 on this bundle (half of all nonces are) and put it in place of the real one.
    let made = stamped_and_tagged(true);
    let bytes = made.encode();
    let worthless = (0_u64..64)
        .map(|n| {
            changed(bytes.clone(), |b| {
                let at = block_of(b, POSTAGE_BLOCK);
                b.canonicals[at].set_data(CanonicalData::Unknown(n.to_be_bytes().to_vec()));
            })
        })
        .find(|v| Bundle::decode(v, FOLDER_CAP).is_err())
        .unwrap();
    assert_eq!(refused(&worthless), Refused::BadPostage);
}

#[test]
fn a_block_with_flags_is_not_the_one_way() {
    let good = stamped_and_tagged(true).encode();
    let flagged = changed(good, |b| {
        let at = block_of(b, TAG_BLOCK);
        b.canonicals[at].block_control_flags = 0x10;
    });
    assert_eq!(refused(&flagged), Refused::NotCanonical);
}
