use thiserror::Error;

/// Why a bundle was refused. One variant for each rule of `SPEC.md` §2; the text of each is a plain sentence.
///
/// None of them holds any of the bundle's bytes.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum Refused {
    /// More bytes than the bearer allows; judged before anything is parsed.
    #[error("The bundle is larger than this link allows.")]
    TooBig,
    /// The bytes aren't a BPv7 bundle at all.
    #[error("The bytes are not a bundle.")]
    NotABundle,
    /// It crossed a network and has no date, and its age is over its lifetime.
    #[error("The bundle's lifetime ran out on the way.")]
    Expired,
    /// The bundle names a sender.
    #[error("The bundle names a sender; it must have none.")]
    HasSource,
    /// The bundle asks for reports to be sent somewhere.
    #[error("The bundle names a report-to address; it must have none.")]
    HasReportTo,
    /// The bundle is a fragment.
    #[error("The bundle is a fragment; bundles are never fragmented.")]
    IsFragment,
    /// The must-not-fragment flag is missing.
    #[error("The bundle may be fragmented; it must say it must not be.")]
    MayFragment,
    /// The bundle asks for a status report.
    #[error("The bundle asks for status reports; it must ask for none.")]
    StatusReportRequested,
    /// Some other bundle flag is set.
    #[error("The bundle sets flags that are not part of the format.")]
    UnexpectedFlags,
    /// The primary block has no CRC-32C.
    #[error("The first block does not have a CRC-32C checksum.")]
    NoPrimaryCrc,
    /// The primary block's CRC-32C doesn't match.
    #[error("The first block's checksum is wrong.")]
    PrimaryCrcWrong,
    /// The destination is neither a mailbox nor the group endpoint.
    #[error("The destination is not a mailbox.")]
    BadDestination,
    /// A creation time that isn't midnight UTC.
    #[error("The creation time is not a whole day.")]
    CreatedNotOnDay,
    /// A zero creation time without an age block.
    #[error("The bundle has no date and no age block.")]
    NoAge,
    /// A dated bundle that also has an age block.
    #[error("The bundle has a date and also an age block.")]
    AgeWithDate,
    /// More than one age block.
    #[error("The bundle has more than one age block.")]
    ManyAges,
    /// A lifetime over a year.
    #[error("The lifetime is longer than a year.")]
    LifetimeTooLong,
    /// No hop count block.
    #[error("The bundle has no hop count.")]
    NoHopCount,
    /// More than one hop count block.
    #[error("The bundle has more than one hop count.")]
    ManyHopCounts,
    /// The hop count's limit isn't 16, or can't be read.
    #[error("The hop count's limit is not 16.")]
    HopLimit,
    /// More hops than the limit.
    #[error("The bundle has been passed on more times than its limit.")]
    HopsExceeded,
    /// No payload block.
    #[error("The bundle has no payload.")]
    NoPayload,
    /// More than one payload block.
    #[error("The bundle has more than one payload.")]
    ManyPayloads,
    /// A postage block that isn't 8 bytes, or whose stamp pays nothing.
    #[error("The bundle's postage is not a stamp.")]
    BadPostage,
    /// More than one postage block.
    #[error("The bundle has more than one postage stamp.")]
    ManyPostages,
    /// A delivery tag that isn't 16 bytes.
    #[error("The bundle's delivery tag is not 16 bytes.")]
    BadTag,
    /// More than one delivery tag.
    #[error("The bundle has more than one delivery tag.")]
    ManyTags,
    /// A block other than payload, hop count, age, postage or delivery tag.
    #[error("The bundle has a block that is not part of the format.")]
    OtherBlock,
    /// The payload isn't the last block.
    #[error("The payload is not the last block.")]
    PayloadNotLast,
    /// RFC 9171 itself finds the bundle invalid.
    #[error("The bundle breaks the rules of the Bundle Protocol.")]
    Malformed,
    /// Valid, but not written the one way this format writes it.
    #[error("The bundle is not written the one way this format allows.")]
    NotCanonical,
    /// [`Bundle::stamp`](crate::Bundle::stamp) was asked for no postage or more than [`MAX_STAMP`](crate::MAX_STAMP) bits, or found no stamp.
    #[error("No stamp of that worth was made.")]
    NotStamped,
    /// The system gave no random numbers.
    #[error("The system could not give random numbers.")]
    NoRandomness,
}
