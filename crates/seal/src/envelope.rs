//! The envelope (the `secret` feature; SNEAKERNET §5.2): what a bundle's payload is. One OpenPGP message (RFC 9580), binary:
//!
//! 1. **The inner part**, one CBOR map, written one way only: `v` (1), `app` (what it is for, like `note`), `id` (16 random bytes, for the
//!    reader's seen-set), `to` (the fingerprint of every key it is sealed to, the sender's own among them), `reply` (a mailbox, if one is
//!    offered), `re` (the `id` it answers, if any), `body`, and `pad`.
//! 2. **Signed** (a binary signature) by the sender's primary key, then **encrypted** to every recipient and to the sender (so a sent copy
//!    reads back), with AES-256 in integrity-protected data version 1, which GnuPG reads. **No key ID is written** (the wildcard of RFC
//!    9580 §5.1, what `gpg --throw-keyids` does), and **there are always [`MAX_TO`] session-key packets**, in random order, the ones nobody
//!    holds made to throwaway keys of the same kind, so a carrier can tell neither whose keys open it nor how many. For that, every key
//!    it is sealed to must encrypt with Curve25519, the kind made here and by GnuPG by default; a key of another kind (RSA, NIST curves)
//!    would show in its packet, so it is refused. Nothing is compressed and no file is named.
//! 3. **Padded**, inside the signature and the encryption, so the whole message is exactly one of [`STEPS`] long.
//!
//! **Why `to` is inside** (found in designing SN-1b): a signature made before the encryption says who wrote the text, not to whom. Without
//! it, Bob could seal what Alice sent him to Carol, and Carol would see "from Alice". The reader checks that the key that opened it, and
//! the key that signed it, are named.
//!
//! **Opening** ([`open`]) checks, in this order, and says which failed: the size; that one of the reader's keys opens it whole; that it
//! carries exactly one binary signature, made with SHA-256 or stronger, not expired, by exactly one contact whose key may sign (a subkey
//! only with its back-signature, so nobody can claim another's key as theirs: found in the review of SN-1b); the inner part; that it names
//! the key that opened it and the signer; that its `id` is not one the reader has seen; that its `app` is one the reader knows. Nothing of
//! what it says is given unless all pass.
//!
//! **Three tiers, one envelope** (SN-10, `SPEC.md` §4.6; [`seal_for`], [`Tier`]): **public**, signed and not encrypted, carrying the
//! signer's key so a reader who hasn't met them can check it; **circle**, sealed to a circle's key ([`Circle`]: one every member holds, or
//! one made from a [`HandedSecret`] handed over in person) exactly as a private envelope is, so a carrier can't tell the two apart; and
//! **private**, as above. `to` keeps a letter in its tier: a public one names its signer alone, a sealed one the key that opens it. A
//! private envelope to one other person may carry its bundle's delivery tag's secret ([`Header::tag`]), which only its recipient is given
//! to release ([`Opened::release`]).
//!
//! **Limits, said here:** whether a key had expired is judged at the time its signature claims, which the signer sets, so the holder of an
//! expired key can date a signature back; a revocation counts whatever the date. A signature proves who signed to anyone the reader shows
//! it to: the interface says so. The keys are not post-quantum (SNEAKERNET §6). Every call into rPGP is guarded, so a panic there is an
//! error here.

use std::fmt;
use std::io::Read as _;

use ciborium::Value;
use pgp::composed::{KeyType, Message, MessageBuilder, SignedKeyDetails, SignedPublicKey, SignedPublicSubKey, SignedSecretKey};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::ecdh::{Curve25519Legacy, SecretKey as EcdhSecret};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{PubKeyInner, PublicSubkey};
use pgp::packet::{Signature, SignatureType};
use pgp::types::{KeyDetails as _, Password};
use pgp::types::{KeyVersion, PlainSecretParams, PublicParams, SecretParams, Timestamp};
use rand08::RngCore as _;
use rand08::rngs::OsRng;
use rand08::seq::SliceRandom as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::secret::{Secret, SecretError, read_secret};
use crate::{Part, Recipient, Recipients, Unusable, guard};

/// The lengths a whole envelope is padded to, in bytes: doubling from 1 KiB to 1 MiB, then each MiB to 15 MiB. The last is the largest that
/// is sealed, so that a bundle of it fits a folder's 16 MiB. A radio carries envelopes of 32 KiB or less (a bundle adds its blocks).
pub const STEPS: [usize; 25] = [
    1 << 10,
    1 << 11,
    1 << 12,
    1 << 13,
    1 << 14,
    1 << 15,
    1 << 16,
    1 << 17,
    1 << 18,
    1 << 19,
    1 << 20,
    2 << 20,
    3 << 20,
    4 << 20,
    5 << 20,
    6 << 20,
    7 << 20,
    8 << 20,
    9 << 20,
    10 << 20,
    11 << 20,
    12 << 20,
    13 << 20,
    14 << 20,
    15 << 20,
];
/// The largest envelope, sealed or opened.
pub const MAX_ENVELOPE: usize = 15 << 20;
/// The most characters of an `app`, and of a `reply`.
pub const MAX_APP: usize = 64;
pub const MAX_REPLY: usize = 64;
/// The most keys an envelope is sealed to, the sender's own included.
pub const MAX_TO: usize = crate::MAX_KEYS + 1;
/// What a message may say once opened: it may have been compressed, by GnuPG, so it can say more than it is long.
const MAX_OPENED: u64 = 16 << 20;
/// The most bytes of the signer's public key a public or circle envelope carries: a key made here is under 1 KiB, and every reader reads it
/// (64 KiB until the review of SN-10).
pub const MAX_SIGNER_KEY: usize = 8 << 10;
/// The most subkeys a carried key may have: it is read, every binding checked, before anyone knows who sent it.
const MAX_CARRIED_SUBKEYS: usize = 4;
/// What the hash that makes a circle's key from a handed-over secret begins with.
const HANDED_LABEL: &[u8] = b"sneakernet circle secret v1\0";
/// When every key made from a handed-over secret says it was made: fixed, so one secret always makes the same key, and the same
/// fingerprint, which each session key is wrapped with (RFC 9580 §5.5.5.6).
const HANDED_CREATED: u32 = 0;
/// How many times sealing tries to land exactly on a step: the signature's length varies by a byte or two.
const TRIES: usize = 8;

/// A key that opens and signs, unlocked whole: a [`Secret`] and its passphrase, which is held only as long as this is.
pub struct Key {
    secret: Secret,
    passphrase: Zeroizing<String>,
    /// Its public part, judged as a recipient is, for the sender's own copy.
    public: Recipient,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key").field("fingerprint", &self.secret.fingerprint).finish_non_exhaustive()
    }
}

impl Key {
    /// Reads an armoured secret key and checks that `passphrase` unlocks all of it ([`read_secret`]).
    pub fn unlock(armoured: &str, passphrase: &str) -> Result<Key, SecretError> {
        let secret = read_secret(armoured, passphrase)?;
        let public = guard(|| {
            let bytes = pgp::ser::Serialize::to_bytes(&SignedPublicKey::from(secret.key.clone())).ok()?;
            let keys = craft_openpgp::PublicKey::parse(&bytes).ok()?;
            keys.first().and_then(Recipient::of)
        })
        .flatten()
        .ok_or(SecretError::Unreadable)?;
        Ok(Key { secret, passphrase: Zeroizing::new(passphrase.to_owned()), public })
    }

    /// The primary key's fingerprint, in hexadecimal.
    pub fn fingerprint(&self) -> &str {
        &self.secret.fingerprint
    }

    fn password(&self) -> Password {
        Password::from(self.passphrase.as_str())
    }
}

/// What an envelope says about itself, inside the encryption.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// What it is for: 1 to [`MAX_APP`] characters, a lowercase letter then lowercase letters, digits, `.` and `-`.
    pub app: String,
    pub id: [u8; 16],
    /// A mailbox the sender reads replies at: up to [`MAX_REPLY`] printable ASCII characters.
    pub reply: Option<String>,
    /// The `id` this answers.
    pub answers: Option<[u8; 16]>,
    /// The secret of the bundle's delivery tag (`SPEC.md` §2.7), which the recipient's device releases once it has opened it: only on a
    /// private envelope to one other person. In what [`open`] gives back this is always `None`, and [`Opened::release`] holds it when that
    /// reader should release it.
    pub tag: Option<[u8; 32]>,
}

/// Shows its kind only: a reply address says who the sender is.
impl fmt::Debug for Header {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header").field("app", &self.app).finish_non_exhaustive()
    }
}

impl Header {
    /// A header for `app`, with a new random `id`; `None` if `app` isn't a name [`Header::app`] allows.
    pub fn new(app: &str) -> Option<Header> {
        let mut id = [0_u8; 16];
        OsRng.fill_bytes(&mut id);
        good_app(app).then(|| Header { app: app.to_owned(), id, reply: None, answers: None, tag: None })
    }
}

fn good_app(app: &str) -> bool {
    let mut chars = app.chars();
    app.len() <= MAX_APP
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-')
}

fn good_reply(reply: &str) -> bool {
    !reply.is_empty() && reply.len() <= MAX_REPLY && reply.bytes().all(|b| b.is_ascii_graphic())
}

/// Who may read an envelope: the three tiers (`SPEC.md` §4.6; n3xu5-rs `docs/design/SNEAKERNET-DROPS.md` §3.5), all in the one envelope.
#[derive(Clone, Copy, Debug)]
pub enum Tier<'a> {
    /// Everyone: signed, not encrypted, padded like the rest. The signer's public key goes inside, so a reader who hasn't met them can still
    /// check who wrote it.
    Public,
    /// A circle: sealed to its key, which every member holds, and to the sender. A carrier can't tell it from a private envelope.
    Circle(&'a Circle),
    /// People: sealed to each of their keys and to the sender.
    Private(&'a Recipients),
}

/// A circle's key (SNEAKERNET-DROPS §3.5): one OpenPGP key whose secret part every member holds, handed on by introduction, or a key made
/// from a [`HandedSecret`] handed over in person. Either way it encrypts with Curve25519, so its session-key packet looks like every other.
/// Its secret is held unlocked, so trying it on a bundle costs no passphrase derivation per session-key packet (found in the review of
/// SN-10); rPGP wipes it when it goes.
pub struct Circle {
    /// The key, every secret part unlocked.
    secret: SignedSecretKey,
    /// What a session-key packet to it is made to.
    part: CirclePart,
    /// Its fingerprint, in hexadecimal and as bytes.
    fingerprint: String,
    fingerprint_bytes: Vec<u8>,
}

#[allow(clippy::large_enum_variant, reason = "a recipient and a subkey of a few hundred bytes each; a reader holds a few circles")]
enum CirclePart {
    /// A key handed on: judged as a recipient is.
    Key(Recipient),
    /// A key made from a handed secret.
    Handed(PublicSubkey),
}

impl fmt::Debug for Circle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Circle").field("fingerprint", &self.fingerprint).finish_non_exhaustive()
    }
}

impl Circle {
    /// A circle whose key is `key`, an OpenPGP key whose secret part its members were handed. `None` only if rPGP fails.
    pub fn of_key(key: Key) -> Option<Circle> {
        let fingerprint_bytes = guard(|| key.public.key.fingerprint().as_bytes().to_vec())?;
        let password = key.password();
        let secret = guard(|| {
            let mut secret = key.secret.key.clone();
            secret.primary_key.remove_password(&password).ok()?;
            for sub in &mut secret.secret_subkeys {
                sub.key.remove_password(&password).ok()?;
            }
            Some(secret)
        })
        .flatten()?;
        Some(Circle { secret, part: CirclePart::Key(key.public.clone()), fingerprint: key.fingerprint().to_owned(), fingerprint_bytes })
    }

    /// The circle of a secret handed over in person. The same secret always makes the same key. `None` only if rPGP fails.
    pub fn handed(secret: &HandedSecret) -> Option<Circle> {
        let (secret, public) = handed_key(secret)?;
        let fingerprint_bytes = guard(|| public.fingerprint().as_bytes().to_vec())?;
        Some(Circle { secret, part: CirclePart::Handed(public), fingerprint: crate::secret::hex(&fingerprint_bytes), fingerprint_bytes })
    }

    /// The circle key's fingerprint, in hexadecimal.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// What its session-key packet is made to, at `now`.
    fn target(&self, now: i64) -> Result<Target<'_>, SendFault> {
        match &self.part {
            CirclePart::Key(public) => target(public, now),
            CirclePart::Handed(public) => Ok(Target::Sub(public)),
        }
    }

    /// Opens `message` with the circle's key, if it was sealed to it.
    fn decrypt<'m>(&self, message: Message<'m>) -> Option<Message<'m>> {
        message.decrypt(&Password::empty(), &self.secret).ok()
    }
}

/// The secret a circle's key is made from when it is handed over in person, by QR or NFC (SNEAKERNET-DROPS §3.5, the "link"): 32 random
/// bytes. Whoever holds it reads the circle, so it is shown only to be handed over, and wiped when it goes. **Never make one from a
/// passphrase or anything a person chose:** nothing stretches it, and a letter sealed to its key lets anyone holding one test guesses
/// offline (found in the review of SN-10).
pub struct HandedSecret(Zeroizing<[u8; 32]>);

impl fmt::Debug for HandedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HandedSecret(..)")
    }
}

impl HandedSecret {
    /// A new secret from the system's random numbers.
    pub fn new() -> HandedSecret {
        let mut secret = Zeroizing::new([0_u8; 32]);
        OsRng.fill_bytes(secret.as_mut());
        HandedSecret(secret)
    }

    /// A secret from its 32 bytes, as it was handed over: 32 random bytes from [`HandedSecret::new`], never from a passphrase. The caller
    /// wipes its own copy.
    pub fn from_bytes(bytes: [u8; 32]) -> HandedSecret {
        HandedSecret(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Default for HandedSecret {
    fn default() -> Self {
        HandedSecret::new()
    }
}

/// The key a handed-over secret makes: a version 4 Curve25519 key for encrypting (ECDH, as version 4 keys made here and by GnuPG have),
/// whose secret scalar is `SHA-256("sneakernet circle secret v1" || 0x00 || secret)`, clamped as X25519 clamps (RFC 7748 §5), made at
/// [`HANDED_CREATED`]. The secret is uniformly random and 256 bits, so one hash with a label of its own is the whole derivation.
fn handed_key(secret: &HandedSecret) -> Option<(SignedSecretKey, PublicSubkey)> {
    guard(|| {
        let mut hash = Sha256::new();
        hash.update(HANDED_LABEL);
        hash.update(secret.0.as_ref());
        let mut scalar = Zeroizing::new([0_u8; 32]);
        hash.finalize_into((&mut *scalar).into());
        scalar[0] &= 248;
        scalar[31] &= 127;
        scalar[31] |= 64;
        // rPGP reads a Curve25519 secret in reverse (its MPI is big-endian, X25519's scalar little-endian), so it is handed over reversed.
        let reversed: Zeroizing<Vec<u8>> = Zeroizing::new(scalar.iter().rev().copied().collect());
        let ecdh = EcdhSecret::Curve25519Legacy(Curve25519Legacy::try_from_bytes_rev(&reversed).ok()?);
        let params = PublicParams::ECDH((&ecdh).try_into().ok()?);
        let inner = PubKeyInner::new(KeyVersion::V4, PublicKeyAlgorithm::ECDH, Timestamp::from_secs(HANDED_CREATED), None, params).ok()?;
        let public = PublicSubkey::from_inner(inner.clone()).ok()?;
        let primary =
            pgp::packet::SecretKey::new(pgp::packet::PublicKey::from_inner(inner).ok()?, SecretParams::Plain(PlainSecretParams::ECDH(ecdh))).ok()?;
        let secret = SignedSecretKey::new(primary, SignedKeyDetails::new(vec![], vec![], vec![], vec![]), vec![], vec![]);
        Some((secret, public))
    })
    .flatten()
}

/// Why an envelope wasn't sealed. Nothing of the body is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendFault {
    /// No one to send to, or more than [`MAX_KEYS`](crate::MAX_KEYS).
    Recipients,
    /// A recipient's key, or the sender's own, can't be encrypted to now: which, and why.
    Unusable { fingerprint: String, why: Unusable },
    /// A key that doesn't encrypt with Curve25519, whose packet would show among the others.
    KeyKind { fingerprint: String },
    /// The header names an `app` or a `reply` it may not.
    Header,
    /// A circle whose key is the sender's own key.
    OwnCircle,
    /// The sender's key is too large, or has too many subkeys, to be carried in a public or circle letter.
    SignerKey,
    /// A delivery tag on anything but a private envelope to one other person: a circle or the public would release it at the first reader.
    Tag,
    /// It would be larger than [`MAX_ENVELOPE`].
    TooBig,
    /// The cryptography failed.
    Failed,
}

impl fmt::Display for SendFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendFault::Recipients => write!(f, "An envelope goes to between one and {} people.", crate::MAX_KEYS),
            SendFault::Unusable { fingerprint, why } => write!(f, "The key {fingerprint} can't be sealed to: {why}."),
            SendFault::KeyKind { fingerprint } => write!(
                f,
                "The key {fingerprint} isn't a Curve25519 key, so a carrier could tell it is among those this is sealed to. Ask for a new key made by Sneakernet or by GnuPG's defaults."
            ),
            SendFault::Header => f.write_str("What the envelope says it is for, or where to reply, isn't allowed."),
            SendFault::SignerKey => write!(
                f,
                "Your key is too large to go inside a public or circle letter (at most {} KiB and {MAX_CARRIED_SUBKEYS} subkeys). Make a new key for Sneakernet, or take old subkeys off this one.",
                MAX_SIGNER_KEY >> 10
            ),
            SendFault::OwnCircle => f.write_str("A circle's key can't be your own key: make the circle a key of its own."),
            SendFault::Tag => {
                f.write_str("A delivery tag goes only on a letter to one other person: never on a public or circle one, which more than one reads.")
            }
            SendFault::TooBig => write!(f, "That is more than one envelope holds ({} MiB).", MAX_ENVELOPE >> 20),
            SendFault::Failed => f.write_str("The envelope couldn't be sealed."),
        }
    }
}

impl std::error::Error for SendFault {}

/// Seals `body` with `header`, signed by `from`, to everyone in `to` and to `from` itself: [`seal_for`] with [`Tier::Private`].
pub fn seal(body: &[u8], header: &Header, from: &Key, to: &Recipients, now: i64) -> Result<Vec<u8>, SendFault> {
    seal_for(body, header, from, Tier::Private(to), now)
}

/// Seals `body` with `header`, signed by `from`, for `tier`: to the public (signed only), to a circle's key and `from`, or to people's keys
/// and `from`. Every key sealed to must be usable at `now`: a person is never left out without being told. A delivery tag
/// ([`Header::tag`]) goes only on a private envelope to one other person.
pub fn seal_for(body: &[u8], header: &Header, from: &Key, tier: Tier<'_>, now: i64) -> Result<Vec<u8>, SendFault> {
    if !good_app(&header.app) || header.reply.as_deref().is_some_and(|r| !good_reply(r)) {
        return Err(SendFault::Header);
    }
    let own = || guard(|| from.public.key.fingerprint().as_bytes().to_vec()).ok_or(SendFault::Failed);
    // What each session-key packet is made to, the fingerprints the inner part names, and the signer's key when it goes inside.
    let (mut parts, fingerprints, signer_key): (Vec<Target<'_>>, Vec<Vec<u8>>, Option<Vec<u8>>) = match tier {
        Tier::Private(to) => {
            if to.keys().is_empty() || to.keys().len() > crate::MAX_KEYS {
                return Err(SendFault::Recipients);
            }
            if header.tag.is_some() && to.keys().iter().filter(|k| k.fingerprint != from.public.fingerprint).count() != 1 {
                return Err(SendFault::Tag);
            }
            let mut keys: Vec<&Recipient> = to.keys().iter().collect();
            if !keys.iter().any(|k| k.fingerprint == from.public.fingerprint) {
                keys.push(&from.public);
            }
            let parts = keys.iter().map(|key| target(key, now)).collect::<Result<Vec<_>, _>>()?;
            let fingerprints =
                keys.iter().map(|k| guard(|| k.key.fingerprint().as_bytes().to_vec()).ok_or(SendFault::Failed)).collect::<Result<_, _>>()?;
            (parts, fingerprints, None)
        }
        Tier::Circle(circle) => {
            if header.tag.is_some() {
                return Err(SendFault::Tag);
            }
            // A circle's key that is the sender's own would make a letter whose inner part is a public one's: refused, so it can't be
            // published as public (found in the review of SN-10).
            if circle.fingerprint_bytes == own()? {
                return Err(SendFault::OwnCircle);
            }
            // The member's own key is sealed to as well, so their sent copy reads back like any other.
            let parts = vec![circle.target(now)?, target(&from.public, now)?];
            let fingerprints = vec![circle.fingerprint_bytes.clone(), own()?];
            (parts, fingerprints, Some(from.public.to_bytes().ok_or(SendFault::Failed)?))
        }
        Tier::Public => {
            if header.tag.is_some() {
                return Err(SendFault::Tag);
            }
            (Vec::new(), vec![own()?], Some(from.public.to_bytes().ok_or(SendFault::Failed)?))
        }
    };
    // What every reader would refuse to read is refused here, with its own words (found in the second review of SN-10).
    if signer_key.as_ref().is_some_and(|k| !carriable(k)) {
        return Err(SendFault::SignerKey);
    }
    let encrypted = !parts.is_empty();
    if encrypted {
        // The packets nobody holds: throwaway keys of the same kind, so every packet looks alike and there are always MAX_TO.
        while parts.len() < MAX_TO {
            parts.push(Target::Decoy(Box::new(decoy().ok_or(SendFault::Failed)?)));
        }
        parts.shuffle(&mut OsRng);
    }
    // The signing key unlocked once for all the tries, not once a try (found in the review): this copy lives only while sealing.
    let signing = guard(|| {
        let mut primary = from.secret.key.primary_key.clone();
        primary.remove_password(&from.password()).ok().map(|()| primary)
    })
    .flatten()
    .ok_or(SendFault::Failed)?;

    let build = |pad: usize, chunk: u32| -> Result<Vec<u8>, SendFault> {
        let inner = inner(header, &fingerprints, signer_key.as_deref(), body, Some(pad)).ok_or(SendFault::Failed)?;
        guard(|| {
            let mut message = MessageBuilder::from_bytes("", inner);
            message.partial_chunk_size(chunk).ok()?;
            if !encrypted {
                message.sign(&signing, Password::empty(), HashAlgorithm::Sha256);
                return message.to_vec(OsRng).ok();
            }
            let mut message = message.seipd_v1(OsRng, SymmetricKeyAlgorithm::AES256);
            for part in &parts {
                let done = match part {
                    Target::Sub(sub) => message.encrypt_to_key_anonymous(OsRng, *sub).is_ok(),
                    Target::Primary(primary) => message.encrypt_to_key_anonymous(OsRng, *primary).is_ok(),
                    Target::Decoy(decoy) => message.encrypt_to_key_anonymous(OsRng, decoy.as_ref()).is_ok(),
                };
                if !done {
                    return None;
                }
            }
            message.sign(&signing, Password::empty(), HashAlgorithm::Sha256);
            message.to_vec(OsRng).ok()
        })
        .flatten()
        .ok_or(SendFault::Failed)
    };

    // The length isn't monotonic in `pad`: where a packet's length header grows by a byte, one more byte of pad adds two, so some lengths
    // can't be reached with one chunk size (found in the review of SN-1b). So: step close, then try every pad near; if none fits, another
    // chunk size moves the headers; if none of those fits, the next step. Each is bounded.
    let first = build(0, CHUNKS[0])?;
    let mut target = step(first.len()).ok_or(SendFault::TooBig)?;
    let mut first = Some(first);
    for _ in 0..2 {
        for chunk in CHUNKS {
            let made = match first.take() {
                Some(made) if chunk == CHUNKS[0] => made,
                _ => build(0, chunk)?,
            };
            let (mut pad, mut made) = (0_usize, made);
            for _ in 0..TRIES {
                if made.len() == target {
                    return Ok(made);
                }
                let next = if made.len() < target { pad.saturating_add(target - made.len()) } else { pad.saturating_sub(made.len() - target) };
                if next == pad {
                    break;
                }
                pad = next;
                made = build(pad, chunk)?;
            }
            for near in pad.saturating_sub(NEAR)..=pad.saturating_add(NEAR) {
                let made = build(near, chunk)?;
                if made.len() == target {
                    return Ok(made);
                }
            }
        }
        // It fits, so past the last step this is a padding that missed, not a body too big.
        target = step(target + 1).ok_or(SendFault::Failed)?;
    }
    Err(SendFault::Failed)
}

/// The partial-packet chunk sizes tried, in order (powers of two from 512, RFC 9580 §4.2.1.4); the first is rPGP's own.
const CHUNKS: [u32; 4] = [pgp::composed::DEFAULT_PARTIAL_CHUNK_SIZE, 512, 2048, 8192];

/// How far either side of where stepping landed every pad is tried.
const NEAR: usize = 32;

/// Whether [`seal`] could seal to every key in `to` at `now`, without sealing anything: the same refusals, in the same words, for a
/// program that wants to say so before a person relies on a key (found in reviewing SN-1c, which made a throwaway key to find out).
pub fn sealable(to: &Recipients, now: i64) -> Result<(), SendFault> {
    if to.keys().is_empty() || to.keys().len() > crate::MAX_KEYS {
        return Err(SendFault::Recipients);
    }
    to.keys().iter().try_for_each(|key| target(key, now).map(drop))
}

/// The part of `key` a session-key packet is made to at `now`, if it is usable and of the one kind.
fn target(key: &Recipient, now: i64) -> Result<Target<'_>, SendFault> {
    let (part, _) = key.part(now).map_err(|why| SendFault::Unusable { fingerprint: key.fingerprint.clone(), why })?;
    let target = match part {
        Part::Subkey(sub) => Target::Sub(&sub.key),
        Part::Primary => Target::Primary(&key.key.primary_key),
    };
    if !target.curve25519() {
        return Err(SendFault::KeyKind { fingerprint: key.fingerprint.clone() });
    }
    Ok(target)
}

/// What one session-key packet is made to.
enum Target<'a> {
    Sub(&'a PublicSubkey),
    Primary(&'a pgp::packet::PublicKey),
    Decoy(Box<PublicSubkey>),
}

impl Target<'_> {
    /// Whether it encrypts with Curve25519 as version 4 keys do (ECDH, RFC 9580 §5.5.5.6), whose packets all look alike.
    fn curve25519(&self) -> bool {
        let (algorithm, params) = match self {
            Target::Sub(k) => (k.algorithm(), k.public_params()),
            Target::Primary(k) => (k.algorithm(), k.public_params()),
            Target::Decoy(k) => (k.algorithm(), k.public_params()),
        };
        algorithm == PublicKeyAlgorithm::ECDH && matches!(params, PublicParams::ECDH(p) if p.curve() == ECCCurve::Curve25519Legacy)
    }
}

/// A throwaway Curve25519 key whose secret is dropped at once: its packet opens for nobody.
fn decoy() -> Option<PublicSubkey> {
    guard(|| {
        let (params, _secret) = KeyType::ECDH(ECCCurve::Curve25519Legacy).generate(OsRng).ok()?;
        let inner = PubKeyInner::new(KeyVersion::V4, PublicKeyAlgorithm::ECDH, Timestamp::now(), None, params).ok()?;
        PublicSubkey::from_inner(inner).ok()
    })
    .flatten()
}

/// The step a message of `len` bytes is padded to.
fn step(len: usize) -> Option<usize> {
    STEPS.into_iter().find(|s| *s >= len)
}

/// The inner part, as CBOR. `pad` is left out when `None` (what another program, like GnuPG, may write).
fn inner(header: &Header, to: &[Vec<u8>], signer_key: Option<&[u8]>, body: &[u8], pad: Option<usize>) -> Option<Vec<u8>> {
    let text = |s: &str| Value::Text(s.to_owned());
    let mut map = vec![
        (text("v"), Value::Integer(1.into())),
        (text("app"), text(&header.app)),
        (text("id"), Value::Bytes(header.id.to_vec())),
        (text("to"), Value::Array(to.iter().map(|f| Value::Bytes(f.clone())).collect())),
    ];
    if let Some(reply) = &header.reply {
        map.push((text("reply"), text(reply)));
    }
    if let Some(answers) = header.answers {
        map.push((text("re"), Value::Bytes(answers.to_vec())));
    }
    if let Some(tag) = header.tag {
        map.push((text("tag"), Value::Bytes(tag.to_vec())));
    }
    if let Some(key) = signer_key {
        map.push((text("key"), Value::Bytes(key.to_vec())));
    }
    map.push((text("body"), Value::Bytes(body.to_vec())));
    if let Some(pad) = pad {
        map.push((text("pad"), Value::Bytes(vec![0; pad])));
    }
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(map), &mut out).ok()?;
    Some(out)
}

/// The inner part read back: its header, the fingerprints it names, the signer's key if it carries one, and its body. `None` for anything but exactly what [`inner`] writes,
/// byte for byte: each field once, in its order, of its kind, within its limits, no fingerprint twice, the shortest encodings, and nothing
/// after it. The signature already covers these bytes; this keeps one way to write each envelope (as the bundle does).
fn read_inner(bytes: &[u8]) -> Option<Inner> {
    guard(|| read_inner_unguarded(bytes)).flatten()
}

/// An inner part read back: its header, the fingerprints in `to`, the signer's key if it carries one, and its body.
type Inner = (Header, Vec<Vec<u8>>, Option<Vec<u8>>, Vec<u8>);

fn read_inner_unguarded(bytes: &[u8]) -> Option<Inner> {
    let mut reader = bytes;
    let value: Value = ciborium::from_reader(&mut reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let Value::Map(entries) = value else { return None };
    let (mut version, mut app, mut id, mut to, mut reply, mut answers, mut body, mut pad) = (None, None, None, None, None, None, None, None);
    let (mut tag, mut signer_key) = (None, None);
    let id16 = |v: Value| match v {
        Value::Bytes(b) => <[u8; 16]>::try_from(b).ok(),
        _ => None,
    };
    for (key, value) in entries {
        let Value::Text(key) = key else { return None };
        let fresh = match key.as_str() {
            "v" => version.replace(value).is_none(),
            "app" => app.replace(value).is_none(),
            "id" => id.replace(value).is_none(),
            "to" => to.replace(value).is_none(),
            "reply" => reply.replace(value).is_none(),
            "re" => answers.replace(value).is_none(),
            "tag" => tag.replace(value).is_none(),
            "key" => signer_key.replace(value).is_none(),
            "body" => body.replace(value).is_none(),
            "pad" => pad.replace(value).is_none(),
            _ => false,
        };
        if !fresh {
            return None;
        }
    }
    if version? != Value::Integer(1.into()) {
        return None;
    }
    let Value::Text(app) = app? else { return None };
    if !good_app(&app) {
        return None;
    }
    let id = id16(id?)?;
    let Value::Array(to) = to? else { return None };
    if to.is_empty() || to.len() > MAX_TO {
        return None;
    }
    let to = to
        .into_iter()
        .map(|f| match f {
            Value::Bytes(b) if b.len() == 20 || b.len() == 32 => Some(b),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    if to.iter().enumerate().any(|(i, f)| to.iter().take(i).any(|before| before == f)) {
        return None;
    }
    let reply = match reply {
        None => None,
        Some(Value::Text(r)) if good_reply(&r) => Some(r),
        Some(_) => return None,
    };
    let answers = match answers {
        None => None,
        Some(v) => Some(id16(v)?),
    };
    let tag = match tag {
        None => None,
        Some(Value::Bytes(t)) => Some(<[u8; 32]>::try_from(t).ok()?),
        Some(_) => return None,
    };
    let key = match signer_key {
        None => None,
        Some(Value::Bytes(k)) if !k.is_empty() && k.len() <= MAX_SIGNER_KEY => Some(k),
        Some(_) => return None,
    };
    let Value::Bytes(body) = body? else { return None };
    let pad = match pad {
        None => None,
        Some(Value::Bytes(p)) if p.iter().all(|b| *b == 0) => Some(p.len()),
        Some(_) => return None,
    };
    let header = Header { app, id, reply, answers, tag };
    // One way to write it: what would be written again must be what was read.
    if inner(&header, &to, key.as_deref(), &body, pad)? != bytes {
        return None;
    }
    Some((header, to, key, body))
}

/// An envelope opened: what it is, who signed it and when, how it was opened, and what it says.
#[derive(Clone, PartialEq, Eq)]
pub struct Opened {
    /// Its header; [`Header::tag`] is always `None` here (see [`Opened::release`]).
    pub header: Header,
    /// The signer's primary key fingerprint, in hexadecimal, as [`Recipient::fingerprint`] has it.
    pub from: String,
    /// Whether the signer is one of the reader's contacts. Only a public or circle envelope can come from someone the reader hasn't met: it
    /// carries the signer's key, and the reader must be shown "not met" with the fingerprint, never a name from that key.
    pub met: bool,
    /// When it was signed, in seconds since 1970, by the sender's clock.
    pub signed_at: i64,
    /// How it opened: which tier it was sealed for, and with which key.
    pub via: Via,
    /// The delivery tag's secret, when this reader should release it (`SPEC.md` §2.7): a private envelope that carried one, opened by its
    /// recipient, not by the sender reading their own copy. Release it at a later stop, never at the drop it was opened at.
    pub release: Option<[u8; 32]>,
    pub body: Vec<u8>,
}

/// How an envelope opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
    /// It was public: signed, not encrypted.
    Public,
    /// A circle's key opened it: the circle's fingerprint ([`Circle::fingerprint`]).
    Circle(String),
    /// One of the reader's own keys opened it: that key's fingerprint ([`Key::fingerprint`]).
    Key(String),
}

/// Shows who sent it and what kind it is, never what it says: a log or a test's message mustn't carry a letter.
impl fmt::Debug for Opened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opened")
            .field("app", &self.header.app)
            .field("from", &self.from)
            .field("met", &self.met)
            .field("via", &self.via)
            .field("body", &self.body.len())
            .finish_non_exhaustive()
    }
}

/// Why an envelope wasn't opened, in the order [`open`] checks. Nothing of what it said is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    TooBig,
    /// None of the reader's keys opens it whole: it is for someone else, or was changed on the way (rPGP checks its integrity as it
    /// decrypts, so the two can't be told apart).
    NotForYou,
    /// It opened but isn't whole, or isn't an envelope: changed on the way, or made wrong.
    Damaged,
    /// It carries no signature, more than one, or one that isn't binary, made with SHA-256 or stronger, and unexpired.
    NotSigned,
    /// No contact's key made its signature, or more than one contact's could have.
    UnknownSigner,
    /// The contact's key that made it may not sign: revoked, expired when it signed, not for signing, or a subkey that doesn't sign back.
    SignerUnusable,
    /// Its inner part isn't one this reads.
    BadInner,
    /// It doesn't name the key that opened it, or the key that signed it: someone sealed another's signed letter to you.
    NotAddressedToYou,
    /// Its `id` has been seen before: a copy, or an old one sent again.
    Seen,
    /// Its `app` isn't one the reader knows.
    UnknownApp,
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refused::TooBig => "It is larger than any envelope.",
            Refused::NotForYou => "None of your keys opens it: it is for someone else, or it was changed on the way.",
            Refused::Damaged => "It isn't whole: it was changed on the way, or made wrong.",
            Refused::NotSigned => "It isn't signed in the one way Sneakernet accepts, so who sent it can't be known.",
            Refused::UnknownSigner => "It wasn't signed by exactly one of your contacts.",
            Refused::SignerUnusable => "The key that signed it may not sign: it was revoked, had expired, or isn't meant for signing.",
            Refused::BadInner => "What is inside isn't a Sneakernet envelope this program reads.",
            Refused::NotAddressedToYou => "It doesn't name you: someone sealed a letter written to another person to you.",
            Refused::Seen => "You have opened this one before: this is a copy, or it was sent again.",
            Refused::UnknownApp => "It is for something this program doesn't do.",
        })
    }
}

impl std::error::Error for Refused {}

/// Opens an envelope: a public one as it is, a sealed one with whichever of `keys` (the reader's own) or `circles` it was sealed to, and checks
/// it as the module says. `seen` answers whether an `id` was opened before; the caller records the `id` of what this gives back. `apps` are
/// the kinds the caller knows. `now` judges a signature's own expiry.
///
/// A private envelope must be signed by a contact. A public or circle one may be signed by someone the reader hasn't met: it carries the
/// signer's key, which is checked as a contact's would be, and [`Opened::met`] says which. If that key is a contact's, the contact's copy
/// judges it (it may know of a revocation).
pub fn open(
    bytes: &[u8],
    keys: &[Key],
    circles: &[Circle],
    contacts: &Recipients,
    apps: &[&str],
    seen: &dyn Fn(&[u8; 16]) -> bool,
    now: i64,
) -> Result<Opened, Refused> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Refused::TooBig);
    }
    let parse = || guard(|| Message::from_bytes(bytes).ok()).flatten();
    // Few session keys, so a hostile one can't make every key be unlocked thousands of times (found in reviewing the move to craft-libs).
    let sealed = |message: &Message<'_>| crate::secret::few_session_keys(message);
    let Some(first) = parse() else { return Err(Refused::NotForYou) };
    let encrypted = matches!(first, Message::Encrypted { .. });
    let opened: Option<(Via, Vec<u8>, Message<'_>)> = if !encrypted {
        Some((Via::Public, Vec::new(), first))
    } else {
        drop(first);
        let own = keys.iter().find_map(|key| {
            let message = guard(|| parse().filter(sealed).and_then(|m| m.decrypt(&key.password(), &key.secret.key).ok())).flatten()?;
            let fingerprint = guard(|| key.secret.key.fingerprint().as_bytes().to_vec())?;
            Some((Via::Key(key.fingerprint().to_owned()), fingerprint, message))
        });
        own.or_else(|| {
            circles.iter().find_map(|circle| {
                let message = guard(|| parse().filter(sealed).and_then(|m| circle.decrypt(m))).flatten()?;
                Some((Via::Circle(circle.fingerprint.clone()), circle.fingerprint_bytes.clone(), message))
            })
        })
    };
    let Some((via, opener, message)) = opened else { return Err(Refused::NotForYou) };
    let strangers = !matches!(via, Via::Key(_));

    // Read it whole (which checks its integrity), then judge its one signature: by a contact's key, or, where a stranger may sign, by the key
    // it carries.
    let read = guard(move || -> Result<ReadWhole, Refused> {
        let mut message = if message.is_compressed() { message.decompress().map_err(|_| Refused::Damaged)? } else { message };
        let mut data = Vec::new();
        (&mut message).take(MAX_OPENED + 1).read_to_end(&mut data).map_err(|_| Refused::Damaged)?;
        if data.len() as u64 > MAX_OPENED {
            return Err(Refused::TooBig);
        }
        let Message::Signed { reader, .. } = &message else { return Err(Refused::NotSigned) };
        if reader.num_signatures() != 1 {
            return Err(Refused::NotSigned);
        }
        let signature = reader.signature(0).cloned().ok_or(Refused::NotSigned)?;
        // Binary only: a text signature hashes line ends as one, so one signature would cover several inner parts (found in the review).
        let created = signature.created().map(|t| i64::from(t.as_secs()));
        let expired = match (created, signature.signature_expiration_time()) {
            (Some(at), Some(d)) if d.as_secs() > 0 => now >= at.saturating_add(i64::from(d.as_secs())),
            _ => false,
        };
        let strong = matches!(
            signature.hash_alg(),
            Some(HashAlgorithm::Sha256 | HashAlgorithm::Sha384 | HashAlgorithm::Sha512 | HashAlgorithm::Sha3_256 | HashAlgorithm::Sha3_512)
        );
        if signature.typ() != Some(SignatureType::Binary) || created.is_none() || expired || !strong {
            return Err(Refused::NotSigned);
        }
        // The carried key is read once, and only if it is small and has few parts (found in the review of SN-10).
        let carried = carried_key(&data);
        // A contact's key that made it but may not sign doesn't hide a stranger's letter: a contact who claimed a stranger's signing key as
        // theirs could otherwise get it refused (found in the review of SN-10). A carried key that is a contact's is still refused.
        let judged = match signer(&message, &signature, contacts) {
            Judged::Nobody | Judged::Unusable if strangers => stranger(&message, &signature, carried.as_ref(), contacts),
            judged => judged.map(true),
        };
        let carried_fingerprint =
            carried.map(|c| c.as_ref().and_then(|r| r.keys().first()).and_then(|k| guard(|| k.key.fingerprint().as_bytes().to_vec())));
        Ok((data, signature, judged, carried_fingerprint))
    })
    .ok_or(Refused::Damaged)??;
    let (data, signature, judged, carried_fingerprint) = read;
    let (from, from_fingerprint, met) = judged?;

    let (mut header, to, signer_key, body) = read_inner(&data).ok_or(Refused::BadInner)?;
    // A public or circle letter carries its signer's key; wherever a key is carried it is the signer's (a sender reading their own copy of a
    // circle letter opens it with their own key). A delivery tag goes only on a private letter, which carries no key.
    match &signer_key {
        None if !matches!(via, Via::Key(_)) => return Err(Refused::BadInner),
        Some(_) if carried_fingerprint.as_ref().is_none_or(|f| f.as_ref() != Some(&from_fingerprint)) => return Err(Refused::BadInner),
        _ => {}
    }
    if header.tag.is_some() && (signer_key.is_some() || !matches!(via, Via::Key(_))) {
        return Err(Refused::BadInner);
    }
    // A public envelope names its signer alone; a sealed one names the key that opened it, and the signer.
    let addressed = match via {
        Via::Public => to == [from_fingerprint.clone()],
        // A circle's key is never its sender's own (`seal_for` refuses it): such a letter's inner part would be a public one's.
        Via::Circle(_) => opener != from_fingerprint && to.contains(&opener) && to.contains(&from_fingerprint),
        Via::Key(_) => to.contains(&opener) && to.contains(&from_fingerprint),
    };
    if !addressed {
        return Err(Refused::NotAddressedToYou);
    }
    if seen(&header.id) {
        return Err(Refused::Seen);
    }
    if !apps.contains(&header.app.as_str()) {
        return Err(Refused::UnknownApp);
    }
    let release = header.tag.take().filter(|_| opener != from_fingerprint);
    let signed_at = signature.created().map_or(0, |t| i64::from(t.as_secs()));
    Ok(Opened { header, from, met, signed_at, via, release, body })
}

/// What a message read whole gives: what it said, its signature, and who made it and whether they are a contact (or why no one is believed).
type ReadWhole = (Vec<u8>, Signature, Result<(String, Vec<u8>, bool), Refused>, Option<Option<Vec<u8>>>);

/// What [`signer`] found among a set of keys.
enum Judged {
    /// Exactly one key that may sign made it: its fingerprint, in hexadecimal and as bytes.
    One(String, Vec<u8>),
    /// A key made it, but none that may sign then.
    Unusable,
    /// Two keys that may sign could have made it.
    Two,
    /// None of the keys made it.
    Nobody,
}

impl Judged {
    /// The signer, with whether they are a contact, or why no one is believed.
    fn map(self, met: bool) -> Result<(String, Vec<u8>, bool), Refused> {
        match self {
            Judged::One(hex, bytes) => Ok((hex, bytes, met)),
            Judged::Unusable => Err(Refused::SignerUnusable),
            Judged::Two | Judged::Nobody => Err(Refused::UnknownSigner),
        }
    }
}

/// The key an inner part carries: `None` if it carries none (or can't be read), `Some(None)` if the key can't be read as exactly one public
/// key of at most [`MAX_CARRIED_SUBKEYS`] subkeys. The subkeys are counted from the packets' headers before anything is parsed.
fn carried_key(data: &[u8]) -> Option<Option<Recipients>> {
    let (_, _, key, _) = read_inner(data)?;
    let key = key?;
    Some(carriable(&key).then(|| Recipients::parse_binary(&key).ok().filter(|r| r.keys().len() == 1)).flatten())
}

/// Whether a key may be carried in a public or circle letter: at most [`MAX_SIGNER_KEY`] bytes and [`MAX_CARRIED_SUBKEYS`] subkeys,
/// counted from the packets' headers without parsing. The same rule for the sealer and every reader.
fn carriable(key: &[u8]) -> bool {
    key.len() <= MAX_SIGNER_KEY
        && crate::packet_tags(key).is_some_and(|t| t.iter().filter(|t| **t == crate::PUBLIC_SUBKEY).count() <= MAX_CARRIED_SUBKEYS)
}

/// The signer of a public or circle envelope that no contact's key may have made: the key it carries, judged as a contact's would be. If
/// that key is a contact's (by its fingerprint), it isn't believed: the reader's own copy may know of a revocation the carried one leaves
/// out. An inner part that carries no readable key has no signer to judge.
fn stranger(
    message: &Message<'_>,
    signature: &Signature,
    carried: Option<&Option<Recipients>>,
    contacts: &Recipients,
) -> Result<(String, Vec<u8>, bool), Refused> {
    let Some(Some(carried)) = carried else { return Err(Refused::BadInner) };
    let [one] = carried.keys() else { return Err(Refused::BadInner) };
    if contacts.keys().iter().any(|c| c.fingerprint == one.fingerprint) {
        return Err(Refused::SignerUnusable);
    }
    signer(message, signature, carried).map(false)
}

/// The one key of `contacts` that made `signature` over `message` (read whole). A key counts only if it may sign then: a primary key whose
/// newest self-signature says it signs, or a subkey bound for signing that signs back that it belongs (RFC 9580 §5.2.1), unrevoked, unexpired
/// at the signature's time. Someone who binds another's key to theirs can't sign back with it, so their claim never counts, and can't get the
/// real signer refused either; if two keys could both count, no one is believed.
fn signer(message: &Message<'_>, signature: &Signature, contacts: &Recipients) -> Judged {
    let at = signature.created().map_or(i64::MAX, |t| i64::from(t.as_secs()));
    let (mut verified, mut counted) = (false, None);
    for contact in contacts.keys() {
        let by_primary = message.verify(&contact.key).is_ok();
        let by_sub: Vec<&SignedPublicSubKey> = contact.key.public_subkeys.iter().filter(|sub| message.verify(*sub).is_ok()).collect();
        if !by_primary && by_sub.is_empty() {
            continue;
        }
        verified = true;
        let key_ok = !contact.revoked && !contact.expires.is_some_and(|end| at >= end) && at >= contact.created;
        let may = key_ok && ((by_primary && primary_may_sign(&contact.key, at)) || by_sub.iter().any(|sub| subkey_may_sign(&contact.key, sub, at)));
        if may {
            if counted.is_some() {
                return Judged::Two;
            }
            counted = Some(contact);
        }
    }
    match counted {
        Some(contact) => Judged::One(contact.fingerprint.clone(), contact.key.fingerprint().as_bytes().to_vec()),
        None if verified => Judged::Unusable,
        None => Judged::Nobody,
    }
}

/// Whether the primary key's self-signature for `at` (on itself or a User ID) says it signs: the newest made by then, or, since craft-openpgp
/// keeps only the newest of each and a key's signatures are refreshed (a new expiry, say), the newest there is (found in the second review
/// of SN-1b: else a refresh would refuse every older letter). A key whose self-signature says nothing of what it is for isn't believed to
/// sign: keys made here and by GnuPG always say.
fn primary_may_sign(key: &SignedPublicKey, at: i64) -> bool {
    let certifications = key.details.users.iter().flat_map(|u| &u.signatures).filter(|s| s.typ() != Some(SignatureType::CertRevocation));
    let all: Vec<&Signature> = key.details.direct_signatures.iter().chain(certifications).collect();
    let then = all.iter().filter(|s| crate::created(s) <= at).max_by_key(|s| crate::created(s));
    then.or_else(|| all.iter().max_by_key(|s| crate::created(s))).is_some_and(|s| s.key_flags().sign())
}

/// Whether a subkey was bound for signing by `key` and signs back that it belongs to it, isn't revoked, and was valid at `at`. craft-openpgp
/// checked the binding itself; the back-signature is checked here, since craft-openpgp keeps such a subkey and its finding is its own.
fn subkey_may_sign(key: &SignedPublicKey, sub: &SignedPublicSubKey, at: i64) -> bool {
    if sub.signatures.iter().any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)) {
        return false;
    }
    let made = i64::from(sub.key.created_at().as_secs());
    sub.signatures.iter().any(|s| {
        s.typ() == Some(SignatureType::SubkeyBinding)
            && s.key_flags().sign()
            && made <= at
            && crate::ends(s, made).is_none_or(|end| at < end)
            && s.embedded_signature().is_some_and(|back| back.verify_primary_key_binding(&sub.key, &key.primary_key).is_ok())
    })
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
