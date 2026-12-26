use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bp7::bundle::Block as _;
use bp7::canonical::{BUNDLE_AGE_BLOCK, CanonicalData, HOP_COUNT_BLOCK, PAYLOAD_BLOCK, PREVIOUS_NODE_BLOCK};
use bp7::crc::{CRC_32, CrcBlock as _, CrcValue};
use bp7::dtntime::CreationTimestamp;
use bp7::eid::{DtnAddress, EndpointID};
use bp7::flags::{BlockControlFlags, BundleControlFlags};
use bp7::primary::PrimaryBlock;

use crate::blocks::{self, DeliveryTag, MAX_STAMP, POSTAGE_BLOCK, TAG_BLOCK};
use crate::mailbox::Mailbox;
use crate::refused::Refused;

/// The most bytes of one bundle on a folder, the internet and overlays: the 16 MiB of one message.
pub const FOLDER_CAP: usize = 16 * 1024 * 1024;
/// The most bytes of one bundle on a radio.
pub const RADIO_CAP: usize = 64 * 1024;
/// How long a bundle lives when nobody says.
pub const DEFAULT_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The longest a bundle may live.
pub const MAX_LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);
/// The hop limit of every bundle.
pub const HOP_LIMIT: u8 = 16;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Milliseconds from the Unix epoch to the DTN epoch (2000-01-01T00:00:00Z).
const DTN_EPOCH_UNIX_MS: u64 = 946_684_800_000;
/// Block numbers: the payload is always 1 (RFC 9171 §4.3.1); ours put the hop count at 2 and the age at 3.
const HOP_COUNT_NUMBER: u64 = 2;
const AGE_NUMBER: u64 = 3;
/// The drop blocks' numbers (SN-10): postage at 4, the delivery tag at 5.
const POSTAGE_NUMBER: u64 = 4;
const TAG_NUMBER: u64 = 5;
/// How every bundle starts (RFC 9171 §4.1).
const INDEFINITE_ARRAY: u8 = 0x9f;
/// BPSec's block that says others are encrypted (RFC 9172 §3.8). bp7 names it only with its `bpsec` feature.
const CONFIDENTIALITY_BLOCK: u64 = 12;
/// The one bundle flag: must not be fragmented.
const ONLY_FLAG: u64 = BundleControlFlags::BUNDLE_MUST_NOT_FRAGMENTED.bits();

/// A Sneakernet bundle (`SPEC.md` §2). Whatever is built here, or read by [`Bundle::decode`], obeys every rule of the format.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    destination: Mailbox,
    payload: Vec<u8>,
    lifetime: Duration,
    /// Midnight UTC of the day it was made, in milliseconds of DTN time; `None` when the bundle carries no date.
    day_ms: Option<u64>,
    sequence: u64,
    /// The delivery tag, if the sender gave one (`SPEC.md` §2.7).
    tag: Option<DeliveryTag>,
    /// The postage nonce and what it is worth, in bits, if the bundle is stamped (`SPEC.md` §2.7).
    postage: Option<(u64, u8)>,
}

impl Bundle {
    /// A new bundle to `dest`. With `dated` the bundle carries the day it was made (not the time); without, it carries
    /// no date and only an age block, which a person may choose because offline clocks are often wrong.
    ///
    /// Refused when the lifetime is over a year or the payload could never fit a folder.
    pub fn new(dest: &Mailbox, payload: Vec<u8>, lifetime: Duration, dated: bool) -> Result<Bundle, Refused> {
        if lifetime > MAX_LIFETIME {
            return Err(Refused::LifetimeTooLong);
        }
        if payload.len() >= FOLDER_CAP {
            return Err(Refused::TooBig);
        }
        // 32 bits, though a reader takes 64: NASA's ION keeps no more, and passes a longer number on cut short (SPEC §2.1).
        let mut sequence = [0_u8; 4];
        getrandom::fill(&mut sequence).map_err(|_| Refused::NoRandomness)?;
        // A clock before 2000 is no clock: such a bundle is left undated.
        let day_ms = dated.then(today).flatten();
        let bundle =
            Bundle { destination: *dest, payload, lifetime, day_ms, sequence: u64::from(u32::from_be_bytes(sequence)), tag: None, postage: None };
        // The cap is on the whole bundle, as `decode` checks it, not only on the payload.
        if bundle.encode().len() > FOLDER_CAP {
            return Err(Refused::TooBig);
        }
        Ok(bundle)
    }

    /// The bundle with delivery tag `tag` (`SPEC.md` §2.7), or with none. A stamp is made over the tag, so any stamp it had is gone: stamp
    /// after tagging. Refused only if the bundle would no longer fit a folder.
    pub fn with_tag(mut self, tag: Option<DeliveryTag>) -> Result<Bundle, Refused> {
        self.tag = tag;
        self.postage = None;
        if self.encode().len() > FOLDER_CAP {
            return Err(Refused::TooBig);
        }
        Ok(self)
    }

    /// Stamps the bundle with postage worth at least `bits` (1 to [`MAX_STAMP`]): about `2^bits` hashes, each of 40 bytes. Any stamp it had is
    /// replaced. Refused as `NotStamped` for `bits` out of that range (or if no nonce is found, which means the hash is broken), and as
    /// `TooBig` if the bundle would no longer fit a folder.
    pub fn stamp(&mut self, bits: u8) -> Result<(), Refused> {
        if bits == 0 || bits > MAX_STAMP {
            return Err(Refused::NotStamped);
        }
        let mut from = [0_u8; 8];
        getrandom::fill(&mut from).map_err(|_| Refused::NoRandomness)?;
        let stamped = self.stamped();
        let nonce = blocks::find(&stamped, bits, u64::from_be_bytes(from)).ok_or(Refused::NotStamped)?;
        let before = self.postage.replace((nonce, blocks::worth(&stamped, nonce)));
        if self.encode().len() > FOLDER_CAP {
            self.postage = before;
            return Err(Refused::TooBig);
        }
        Ok(())
    }

    /// What a stamp on this bundle is made over.
    fn stamped(&self) -> [u8; 32] {
        let lifetime_ms = u64::try_from(self.lifetime.as_millis()).unwrap_or(u64::MAX);
        blocks::stamped(&self.destination.service(), self.day_ms.unwrap_or(0), self.sequence, lifetime_ms, self.tag.as_ref(), &self.payload)
    }

    /// The bundle as bytes: BPv7's indefinite-length array of a primary block with CRC-32C and the blocks of `SPEC.md` §2.
    pub fn encode(&self) -> Vec<u8> {
        let mut primary = PrimaryBlock::new();
        primary.bundle_control_flags = ONLY_FLAG;
        primary.destination = EndpointID::Dtn(DTN_SCHEME, DtnAddress::new("sn", &self.destination.service()));
        primary.creation_timestamp = CreationTimestamp::with_time_and_seq(self.day_ms.unwrap_or(0), self.sequence);
        primary.lifetime = self.lifetime;
        primary.set_crc_type(CRC_32);

        let mut blocks = Vec::with_capacity(5);
        if self.day_ms.is_none() {
            blocks.push(bp7::canonical::new_bundle_age_block(AGE_NUMBER, BlockControlFlags::empty(), 0));
        }
        blocks.push(bp7::canonical::new_hop_count_block(HOP_COUNT_NUMBER, BlockControlFlags::empty(), HOP_LIMIT));
        if let Some((nonce, _)) = self.postage {
            blocks.push(unknown_block(POSTAGE_BLOCK, POSTAGE_NUMBER, nonce.to_be_bytes().to_vec()));
        }
        if let Some(tag) = &self.tag {
            blocks.push(unknown_block(TAG_BLOCK, TAG_NUMBER, tag.as_bytes().to_vec()));
        }
        blocks.push(bp7::canonical::new_payload_block(BlockControlFlags::empty(), self.payload.clone()));
        bp7::Bundle::new(primary, blocks).to_cbor()
    }

    /// Reads a bundle, refusing whole anything that breaks a rule of `SPEC.md` §2.
    ///
    /// `cap` is the most bytes the bearer allows ([`FOLDER_CAP`], [`RADIO_CAP`]); it is checked **before** anything is parsed.
    pub fn decode(bytes: &[u8], cap: usize) -> Result<Bundle, Refused> {
        if bytes.len() > cap {
            return Err(Refused::TooBig);
        }
        let mut parsed = bp7::Bundle::try_from(bytes).map_err(|_| Refused::NotABundle)?;
        let primary = &parsed.primary;

        let flags = primary.bundle_control_flags;
        if flags & BundleControlFlags::BUNDLE_IS_FRAGMENT.bits() != 0 {
            return Err(Refused::IsFragment);
        }
        if primary.source != EndpointID::none() {
            return Err(Refused::HasSource);
        }
        if primary.report_to != EndpointID::none() {
            return Err(Refused::HasReportTo);
        }
        if flags & BundleControlFlags::BUNDLE_MUST_NOT_FRAGMENTED.bits() == 0 {
            return Err(Refused::MayFragment);
        }
        if flags & STATUS_REPORT_FLAGS != 0 {
            return Err(Refused::StatusReportRequested);
        }
        if flags != ONLY_FLAG {
            return Err(Refused::UnexpectedFlags);
        }
        if !matches!(primary.crc, CrcValue::Crc32(_)) {
            return Err(Refused::NoPrimaryCrc);
        }
        if !primary.check_crc() {
            return Err(Refused::PrimaryCrcWrong);
        }
        let destination = mailbox_of(&primary.destination).ok_or(Refused::BadDestination)?;
        let stamp = primary.creation_timestamp.dtntime();
        if stamp % DAY_MS != 0 {
            return Err(Refused::CreatedNotOnDay);
        }
        if primary.lifetime > MAX_LIFETIME {
            return Err(Refused::LifetimeTooLong);
        }

        let (mut ages, mut hops, mut payloads) = (0_usize, 0_usize, 0_usize);
        let (mut nonces, mut tags) = (Vec::new(), Vec::new());
        for block in &parsed.canonicals {
            match block.block_type {
                BUNDLE_AGE_BLOCK => ages += 1,
                HOP_COUNT_BLOCK => hops += 1,
                PAYLOAD_BLOCK => payloads += 1,
                POSTAGE_BLOCK => nonces.push(unknown_data(block).and_then(|d| <[u8; 8]>::try_from(d).ok()).map(u64::from_be_bytes)),
                TAG_BLOCK => tags.push(unknown_data(block).and_then(|d| <[u8; 16]>::try_from(d).ok()).map(DeliveryTag::from_bytes)),
                _ => return Err(Refused::OtherBlock),
            }
        }
        match ages {
            0 if stamp == 0 => return Err(Refused::NoAge),
            1 if stamp != 0 => return Err(Refused::AgeWithDate),
            0 | 1 => {}
            _ => return Err(Refused::ManyAges),
        }
        match hops {
            0 => return Err(Refused::NoHopCount),
            1 => {}
            _ => return Err(Refused::ManyHopCounts),
        }
        match payloads {
            0 => return Err(Refused::NoPayload),
            1 => {}
            _ => return Err(Refused::ManyPayloads),
        }
        for block in parsed.canonicals.iter().filter(|b| b.block_type == HOP_COUNT_BLOCK) {
            match block.hop_count_get() {
                Some((HOP_LIMIT, count)) if count > HOP_LIMIT => return Err(Refused::HopsExceeded),
                Some((HOP_LIMIT, _)) => {}
                _ => return Err(Refused::HopLimit),
            }
        }
        let tag = match tags.as_slice() {
            [] => None,
            [Some(tag)] => Some(*tag),
            [None] => return Err(Refused::BadTag),
            _ => return Err(Refused::ManyTags),
        };
        let nonce = match nonces.as_slice() {
            [] => None,
            [Some(nonce)] => Some(*nonce),
            [None] => return Err(Refused::BadPostage),
            _ => return Err(Refused::ManyPostages),
        };
        if parsed.canonicals.last().map(|b| b.block_type) != Some(PAYLOAD_BLOCK) {
            return Err(Refused::PayloadNotLast);
        }
        if parsed.validate().is_err() || !parsed.crc_valid() {
            return Err(Refused::Malformed);
        }

        let day_ms = (stamp != 0).then_some(stamp);
        let payload = parsed.payload().cloned().ok_or(Refused::NoPayload)?;
        let mut bundle = Bundle {
            destination,
            payload,
            lifetime: parsed.primary.lifetime,
            day_ms,
            sequence: parsed.primary.creation_timestamp.seqno(),
            tag,
            postage: None,
        };
        if let Some(nonce) = nonce {
            // A stamp that pays nothing would be a second way to have none.
            let worth = blocks::worth(&bundle.stamped(), nonce);
            if worth == 0 {
                return Err(Refused::BadPostage);
            }
            bundle.postage = Some((nonce, worth));
        }
        // One way to write each bundle: what would be written again must be what was read.
        if bundle.encode() != bytes {
            return Err(Refused::NotCanonical);
        }
        Ok(bundle)
    }

    /// Reads a bundle that crossed a Bundle Protocol network, and gives back the one its sender wrote (`SPEC.md` §2.8).
    ///
    /// A node on the way may count its hop, raise the age and add blocks of its own (RFC 9171 §4.4, §5.4). All of that is undone, never kept,
    /// and what is left must be a bundle [`Bundle::decode`] takes: its bytes, and so its name in a folder, are the ones it set out with.
    /// For bytes that came from a node only. What comes by stick, paper or QR was touched by no node, and `decode` is what reads it.
    pub fn from_network(bytes: &[u8], cap: usize) -> Result<Bundle, Refused> {
        if bytes.len() > cap {
            return Err(Refused::TooBig);
        }
        let mut parsed = bp7::Bundle::try_from(bytes).map_err(|_| Refused::NotABundle)?;
        // Judged here, because writing the bundle again would mend a checksum that was wrong, or a first block written another way: no node may
        // change a byte of that one (RFC 9171 §4.3.1).
        if !parsed.primary.check_crc() {
            return Err(Refused::PrimaryCrcWrong);
        }
        if bytes.first() != Some(&INDEFINITE_ARRAY) || !bytes.get(1..).is_some_and(|rest| rest.starts_with(&parsed.primary.to_cbor())) {
            return Err(Refused::NotCanonical);
        }
        if parsed.canonicals.iter().any(|block| !block.check_crc()) {
            return Err(Refused::Malformed);
        }
        let dated = parsed.primary.creation_timestamp.dtntime() != 0;
        let lifetime = parsed.primary.lifetime.as_millis();
        let mut kept = Vec::with_capacity(5);
        for mut block in std::mem::take(&mut parsed.canonicals) {
            let number = match block.block_type {
                BUNDLE_AGE_BLOCK if !dated => {
                    if block.bundle_age_get().is_some_and(|age| age > lifetime) {
                        return Err(Refused::Expired);
                    }
                    block.bundle_age_update(0);
                    AGE_NUMBER
                }
                HOP_COUNT_BLOCK => {
                    // A count over the limit is left as it is, for `decode` to refuse.
                    if let Some((limit, count)) = block.hop_count_get()
                        && count <= limit
                    {
                        block.set_data(CanonicalData::HopCount(limit, 0));
                    }
                    HOP_COUNT_NUMBER
                }
                POSTAGE_BLOCK => POSTAGE_NUMBER,
                TAG_BLOCK => TAG_NUMBER,
                PAYLOAD_BLOCK => block.block_number,
                // The network's own, dropped unread; but not if it says the bundle means nothing without it (RFC 9171 §5.6, step 4), or
                // that part of the bundle is still encrypted for the network (RFC 9172 §3.8).
                BUNDLE_AGE_BLOCK | PREVIOUS_NODE_BLOCK => continue,
                CONFIDENTIALITY_BLOCK => return Err(Refused::OtherBlock),
                _ if block.block_control_flags & BlockControlFlags::BLOCK_DELETE_BUNDLE.bits() != 0 => return Err(Refused::OtherBlock),
                _ => continue,
            };
            block.block_number = number;
            block.block_control_flags = 0;
            block.crc = CrcValue::CrcNo;
            kept.push(block);
        }
        // The order they are written in: the age, the hop count, postage, the tag, the payload.
        kept.sort_by_key(|block| match block.block_type {
            BUNDLE_AGE_BLOCK => 0,
            PAYLOAD_BLOCK => u64::MAX,
            other => other,
        });
        parsed.canonicals = kept;
        Bundle::decode(&parsed.to_cbor(), cap)
    }

    /// Where the bundle is addressed.
    pub fn destination(&self) -> &Mailbox {
        &self.destination
    }

    /// The payload block: in practice, a sealed envelope.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// How long the bundle lives from the day it was made.
    pub fn lifetime(&self) -> Duration {
        self.lifetime
    }

    /// The day it was made, as whole days since 2000-01-01 UTC; `None` for a bundle with no date.
    pub fn created_day(&self) -> Option<u64> {
        self.day_ms.map(|ms| ms / DAY_MS)
    }

    /// The postage paid, in bits: 0 for a bundle with no stamp. A drop that is full keeps the bundles with the most postage per byte.
    pub fn postage(&self) -> u8 {
        self.postage.map_or(0, |(_, worth)| worth)
    }

    /// The delivery tag, if it has one.
    pub fn tag(&self) -> Option<&DeliveryTag> {
        self.tag.as_ref()
    }
}

/// A block of a type bp7 doesn't know, with flags 0 and no CRC, as every block here has.
fn unknown_block(block_type: u64, number: u64, data: Vec<u8>) -> bp7::canonical::CanonicalBlock {
    bp7::canonical::new_canonical_block(block_type, number, 0, bp7::canonical::CanonicalData::Unknown(data))
}

/// The bytes of a block of a type bp7 doesn't know; `None` if bp7 read it as something else.
fn unknown_data(block: &bp7::canonical::CanonicalBlock) -> Option<Vec<u8>> {
    match block.data() {
        bp7::canonical::CanonicalData::Unknown(data) => Some(data.clone()),
        _ => None,
    }
}

/// The bundle flags that ask for a status report: of reception, forwarding, delivery or deletion, with times or an application ack.
const STATUS_REPORT_FLAGS: u64 = BundleControlFlags::BUNDLE_STATUS_REQUEST_RECEPTION.bits()
    | BundleControlFlags::BUNDLE_STATUS_REQUEST_FORWARD.bits()
    | BundleControlFlags::BUNDLE_STATUS_REQUEST_DELIVERY.bits()
    | BundleControlFlags::BUNDLE_STATUS_REQUEST_DELETION.bits()
    | BundleControlFlags::BUNDLE_REQUEST_STATUS_TIME.bits()
    | BundleControlFlags::BUNDLE_REQUEST_USER_APPLICATION_ACK.bits();

/// bp7 keeps the `dtn` scheme code (1, RFC 9171 §4.2.5.1.1) private.
const DTN_SCHEME: u8 = 1;

fn mailbox_of(eid: &EndpointID) -> Option<Mailbox> {
    match eid {
        EndpointID::Dtn(DTN_SCHEME, address) if address.node_name() == "sn" => Mailbox::from_service(address.service_name()?),
        _ => None,
    }
}

/// Midnight UTC today in milliseconds of DTN time; `None` if the clock is before 2000 or can't be read.
fn today() -> Option<u64> {
    let unix_ms = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
    let dtn_ms = unix_ms.checked_sub(DTN_EPOCH_UNIX_MS)?;
    let day = dtn_ms - dtn_ms % DAY_MS;
    (day != 0).then_some(day)
}
