//! The envelope (the `secret` feature; SNEAKERNET §5.2): what a bundle's payload is. One OpenPGP message (RFC 9580), binary:
//!
//! 1. **The inner part**, one CBOR map: `v` (1), `app` (what it is for, like `note`), `id` (16 random bytes, for the reader's seen-set),
//!    `to` (the fingerprint of every key it is sealed to, the sender's own among them), `reply` (a mailbox, if one is offered), `re` (the
//!    `id` it answers, if any), `body`, and `pad`.
//! 2. **Signed** by the sender's primary key, then **encrypted** to every recipient and to the sender (so a sent copy reads back), with
//!    AES-256 in integrity-protected data version 1, which GnuPG reads; **no key ID is written** (the wildcard of RFC 9580 §5.1, what
//!    `gpg --throw-keyids` does), so a carrier can't tell whose keys open it. Nothing is compressed and no file is named.
//! 3. **Padded**, inside the signature and the encryption, so the whole message is exactly one of [`STEPS`] long: its size says little,
//!    and nothing of how many it was sealed to.
//!
//! **Why `to` is inside** (found in designing SN-1b): a signature made before the encryption says who wrote the text, not to whom. Without
//! it, Bob could seal what Alice sent him to Carol, and Carol would see "from Alice". The reader checks that the key that opened it is
//! named.
//!
//! **Opening** ([`open`]) checks, in this order, and says which failed: the size; that one of the reader's keys opens it whole; that it
//! carries exactly one signature, made by a contact whose key may sign; the inner part; that it is addressed to the key that opened it; that
//! its `id` is not one the reader has seen; that its `app` is one the reader knows. Nothing of what it says is given unless all pass.
//!
//! The keys are not post-quantum (SNEAKERNET §6). A signature proves who signed to anyone the reader shows it to: the interface says so.
//! Every call into rPGP is guarded, so a panic there is an error here.

use std::fmt;
use std::io::Read as _;

use ciborium::Value;
use pgp::composed::{Message, MessageBuilder, SignedPublicKey, SignedPublicSubKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::packet::{Signature, SignatureType};
use pgp::types::{KeyDetails as _, Password};
use rand08::RngCore as _;
use rand08::rngs::OsRng;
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
/// How many times sealing tries to land exactly on a step: the signature's length varies by a byte or two.
const TRIES: usize = 32;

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
        .ok_or_else(|| SecretError("That key's public part can't be used to seal to.".to_owned()))?;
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// What it is for: 1 to [`MAX_APP`] characters, a lowercase letter then lowercase letters, digits, `.` and `-`.
    pub app: String,
    pub id: [u8; 16],
    /// A mailbox the sender reads replies at: up to [`MAX_REPLY`] printable ASCII characters.
    pub reply: Option<String>,
    /// The `id` this answers.
    pub answers: Option<[u8; 16]>,
}

impl Header {
    /// A header for `app`, with a new random `id`; `None` if `app` isn't a name [`Header::app`] allows.
    pub fn new(app: &str) -> Option<Header> {
        let mut id = [0_u8; 16];
        OsRng.fill_bytes(&mut id);
        good_app(app).then(|| Header { app: app.to_owned(), id, reply: None, answers: None })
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

/// Why an envelope wasn't sealed. Nothing of the body is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SendFault {
    /// No one to send to, or more than [`MAX_KEYS`](crate::MAX_KEYS).
    Recipients,
    /// A recipient's key, or the sender's own, can't be encrypted to now: which, and why.
    Unusable { fingerprint: String, why: Unusable },
    /// The header names an `app` or a `reply` it may not.
    Header,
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
            SendFault::Header => f.write_str("What the envelope says it is for, or where to reply, isn't allowed."),
            SendFault::TooBig => write!(f, "That is more than one envelope holds ({} MiB).", MAX_ENVELOPE >> 20),
            SendFault::Failed => f.write_str("The envelope couldn't be sealed."),
        }
    }
}

impl std::error::Error for SendFault {}

/// Seals `body` with `header`, signed by `from`, to everyone in `to` and to `from` itself. Every key in `to` must be usable at `now`: a
/// person is never left out without being told.
pub fn seal(body: &[u8], header: &Header, from: &Key, to: &Recipients, now: i64) -> Result<Vec<u8>, SendFault> {
    if to.keys().is_empty() || to.keys().len() > crate::MAX_KEYS {
        return Err(SendFault::Recipients);
    }
    if !good_app(&header.app) || header.reply.as_deref().is_some_and(|r| !good_reply(r)) {
        return Err(SendFault::Header);
    }
    let mut keys: Vec<&Recipient> = to.keys().iter().collect();
    if !keys.iter().any(|k| k.fingerprint == from.public.fingerprint) {
        keys.push(&from.public);
    }
    let mut parts = Vec::with_capacity(keys.len());
    for key in &keys {
        let (part, _) = key.part(now).map_err(|why| SendFault::Unusable { fingerprint: key.fingerprint.clone(), why })?;
        parts.push((*key, part));
    }
    let fingerprints: Vec<Vec<u8>> = keys.iter().map(|k| k.key.fingerprint().as_bytes().to_vec()).collect();

    let build = |pad: usize| -> Result<Vec<u8>, SendFault> {
        let inner = inner(header, &fingerprints, body, pad).ok_or(SendFault::Failed)?;
        guard(|| {
            let mut message = MessageBuilder::from_bytes("", inner).seipd_v1(OsRng, SymmetricKeyAlgorithm::AES256);
            for (key, part) in &parts {
                let done = match part {
                    Part::Subkey(sub) => message.encrypt_to_key_anonymous(OsRng, sub).is_ok(),
                    Part::Primary => message.encrypt_to_key_anonymous(OsRng, &key.key.primary_key).is_ok(),
                };
                if !done {
                    return None;
                }
            }
            message.sign(&from.secret.key.primary_key, from.password(), HashAlgorithm::Sha256);
            message.to_vec(OsRng).ok()
        })
        .flatten()
        .ok_or(SendFault::Failed)
    };

    let first = build(0)?;
    let mut target = step(first.len()).ok_or(SendFault::TooBig)?;
    let mut pad = 0_usize;
    let mut made = first;
    for _ in 0..TRIES {
        match made.len().cmp(&target) {
            std::cmp::Ordering::Equal => return Ok(made),
            std::cmp::Ordering::Less => pad = pad.saturating_add(target - made.len()),
            std::cmp::Ordering::Greater if pad == 0 => target = step(target + 1).ok_or(SendFault::TooBig)?,
            std::cmp::Ordering::Greater => pad = pad.saturating_sub(made.len() - target),
        }
        made = build(pad)?;
    }
    Err(SendFault::Failed)
}

/// The step a message of `len` bytes is padded to.
fn step(len: usize) -> Option<usize> {
    STEPS.into_iter().find(|s| *s >= len)
}

/// The inner part, as CBOR.
fn inner(header: &Header, to: &[Vec<u8>], body: &[u8], pad: usize) -> Option<Vec<u8>> {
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
    map.push((text("body"), Value::Bytes(body.to_vec())));
    map.push((text("pad"), Value::Bytes(vec![0; pad])));
    let mut out = Vec::new();
    ciborium::into_writer(&Value::Map(map), &mut out).ok()?;
    Some(out)
}

/// The inner part read back: its header, the fingerprints it names, and its body. `None` for anything but exactly what [`inner`] writes:
/// each field once, of its kind, within its limits, and nothing after it. `pad` may be left out (GnuPG writes none).
fn read_inner(bytes: &[u8]) -> Option<(Header, Vec<Vec<u8>>, Vec<u8>)> {
    let mut reader = bytes;
    let value: Value = ciborium::from_reader(&mut reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let Value::Map(entries) = value else { return None };
    let (mut version, mut app, mut id, mut to, mut reply, mut answers, mut body, mut pad) = (None, None, None, None, None, None, None, None);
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
    let reply = match reply {
        None => None,
        Some(Value::Text(r)) if good_reply(&r) => Some(r),
        Some(_) => return None,
    };
    let answers = match answers {
        None => None,
        Some(v) => Some(id16(v)?),
    };
    let Value::Bytes(body) = body? else { return None };
    match pad {
        None => {}
        Some(Value::Bytes(p)) if p.iter().all(|b| *b == 0) => {}
        Some(_) => return None,
    }
    Some((Header { app, id, reply, answers }, to, body))
}

/// An envelope opened: what it is, who signed it and when, and what it says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub header: Header,
    /// The signer's primary key fingerprint, in hexadecimal, as [`Recipient::fingerprint`] has it.
    pub from: String,
    /// When it was signed, in seconds since 1970, by the sender's clock.
    pub signed_at: i64,
    pub body: Vec<u8>,
}

/// Why an envelope wasn't opened, in the order [`open`] checks. Nothing of what it said is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    TooBig,
    /// None of the reader's keys opens it: it is for someone else.
    NotForYou,
    /// It opened but isn't whole, or isn't an envelope: changed on the way, or made wrong.
    Damaged,
    /// It carries no signature, or more than one.
    NotSigned,
    /// No contact's key made its signature.
    UnknownSigner,
    /// The contact's key that made it was revoked, or had expired when it signed.
    SignerUnusable,
    /// Its inner part isn't one this reads.
    BadInner,
    /// It doesn't name the key that opened it: someone sealed another's signed letter to you.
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
            Refused::NotForYou => "None of your keys opens it: it is for someone else.",
            Refused::Damaged => "It isn't whole: it was changed on the way, or made wrong.",
            Refused::NotSigned => "It isn't signed once, so who sent it can't be known.",
            Refused::UnknownSigner => "It was signed by someone who isn't one of your contacts.",
            Refused::SignerUnusable => "The key that signed it was revoked, or had expired when it signed.",
            Refused::BadInner => "What is inside isn't a Sneakernet envelope this program reads.",
            Refused::NotAddressedToYou => "It doesn't name you: someone sealed a letter written to another person to you.",
            Refused::Seen => "You have opened this one before: this is a copy, or it was sent again.",
            Refused::UnknownApp => "It is for something this program doesn't do.",
        })
    }
}

impl std::error::Error for Refused {}

/// Opens an envelope with whichever of `keys` it was sealed to, and checks it as the module says. `seen` answers whether an `id` was opened
/// before; the caller records the `id` of what this gives back. `apps` are the kinds the caller knows.
pub fn open(bytes: &[u8], keys: &[Key], contacts: &Recipients, apps: &[&str], seen: &dyn Fn(&[u8; 16]) -> bool) -> Result<Opened, Refused> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Refused::TooBig);
    }
    let mut opened = None;
    for key in keys {
        let decrypted = guard(|| {
            let message = Message::from_bytes(bytes).ok()?;
            if !message.is_encrypted() {
                return None;
            }
            message.decrypt(&key.password(), &key.secret.key).ok()
        })
        .flatten();
        if let Some(message) = decrypted {
            opened = Some((key, message));
            break;
        }
    }
    let Some((key, message)) = opened else { return Err(Refused::NotForYou) };

    // Read it whole (which checks its integrity), then judge its one signature.
    let read = guard(move || -> Result<(Vec<u8>, Signature, Option<String>), Refused> {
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
        if !matches!(signature.typ(), Some(SignatureType::Binary | SignatureType::Text)) || signature.created().is_none() {
            return Err(Refused::NotSigned);
        }
        let signer = signer(&message, &signature, contacts)?;
        Ok((data, signature, signer))
    })
    .ok_or(Refused::Damaged)??;
    let (data, signature, signer) = read;
    let from = signer.ok_or(Refused::UnknownSigner)?;

    let (header, to, body) = read_inner(&data).ok_or(Refused::BadInner)?;
    let mine = guard(|| key.secret.key.fingerprint().as_bytes().to_vec()).ok_or(Refused::Damaged)?;
    if !to.contains(&mine) {
        return Err(Refused::NotAddressedToYou);
    }
    if seen(&header.id) {
        return Err(Refused::Seen);
    }
    if !apps.contains(&header.app.as_str()) {
        return Err(Refused::UnknownApp);
    }
    let signed_at = signature.created().map_or(0, |t| i64::from(t.as_secs()));
    Ok(Opened { header, from, signed_at, body })
}

/// The contact whose key made `signature` over `message`, read whole: `Ok(None)` when none did; [`Refused::SignerUnusable`] when the one
/// that did may not sign then.
fn signer(message: &Message<'_>, signature: &Signature, contacts: &Recipients) -> Result<Option<String>, Refused> {
    let at = signature.created().map_or(i64::MAX, |t| i64::from(t.as_secs()));
    for contact in contacts.keys() {
        if message.verify(&contact.key).is_ok() {
            return if contact.revoked || contact.expires.is_some_and(|end| at >= end) || at < contact.created {
                Err(Refused::SignerUnusable)
            } else {
                Ok(Some(contact.fingerprint.clone()))
            };
        }
        for sub in &contact.key.public_subkeys {
            if message.verify(sub).is_ok() {
                return if contact.revoked || contact.expires.is_some_and(|end| at >= end) || !may_sign(sub, at) {
                    Err(Refused::SignerUnusable)
                } else {
                    Ok(Some(contact.fingerprint.clone()))
                };
            }
        }
    }
    Ok(None)
}

/// Whether a subkey was bound for signing, isn't revoked, and was valid at `at`.
fn may_sign(sub: &SignedPublicSubKey, at: i64) -> bool {
    if sub.signatures.iter().any(|s| s.typ() == Some(SignatureType::SubkeyRevocation)) {
        return false;
    }
    let made = i64::from(sub.key.created_at().as_secs());
    sub.signatures.iter().any(|s| {
        s.typ() == Some(SignatureType::SubkeyBinding) && s.key_flags().sign() && made <= at && crate::ends(s, made).is_none_or(|end| at < end)
    })
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
