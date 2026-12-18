//! Secret keys (the `secret` feature): making one, reading one back and unlocking all of it, and opening what was sealed to it.
//!
//! Moved from WebCraft's `crates/offline` (`make_key`, `read_secret`, `open`, `import_key`, `public_of`, at WebCraft `4d7084f`), so that the
//! sidecar and Sneakernet hold keys one way (SNEAKERNET §7). What is said there holds here:
//!
//! - **Keys** ([`make_key`]): version 4, Ed25519 to certify and sign, with a Curve25519 subkey to encrypt to, each part protected with the
//!   passphrase (AES-256 with an iterated and salted SHA-256, which GnuPG 2.4 reads). **Not post-quantum** (SNEAKERNET §6).
//! - **Opening** ([`open`]): what was sealed to a key, and what GnuPG wrote, which it compresses.
//!
//! Every call into rPGP is guarded, so a panic there is an error here.

use std::io::BufReader;

use pgp::composed::{
    ArmorOptions, Deserializable, EncryptionCaps, KeyType, Message, SecretKeyParamsBuilder, SignedPublicKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use pgp::types::CompressionAlgorithm;
use pgp::types::{KeyDetails, KeyVersion, Password};
use rand08::rngs::OsRng;

use crate::guard;

/// The fewest characters of a passphrase.
pub const MIN_PASSPHRASE: usize = 12;
/// The most bytes of a message opened, and of what it says once opened: a message can say far more than it is long, when it is compressed.
const MAX_MESSAGE: usize = 8 * 1024 * 1024;
const MAX_OPENED: u64 = 16 * 1024 * 1024;
/// How much room is made up front for what a message says, so growing the buffer rarely leaves a copy behind.
const ROOM: u64 = 1024 * 1024 + 1;

/// A key made here: its secret part, armoured and passphrase-protected, its public part, and its fingerprint.
pub struct Made {
    pub secret: String,
    pub public: String,
    pub fingerprint: String,
}

impl std::fmt::Debug for Made {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Made").field("fingerprint", &self.fingerprint).finish_non_exhaustive()
    }
}

/// Why something couldn't be done, in words that follow nothing. It never holds a passphrase, a User ID or anything a message said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretError(pub String);

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SecretError {}

fn fail<T>(why: impl Into<String>) -> Result<T, SecretError> {
    Err(SecretError(why.into()))
}

/// Makes a key named `label` (what the person calls it: no address is asked for), protected with `passphrase`.
pub fn make_key(label: &str, passphrase: &str) -> Result<Made, SecretError> {
    if passphrase.chars().count() < MIN_PASSPHRASE {
        return fail(format!("A passphrase needs at least {MIN_PASSPHRASE} characters. Several words you'll remember are best."));
    }
    let label: String = label.chars().filter(|c| !c.is_control()).take(100).collect();
    if label.trim().is_empty() {
        return fail("The key needs a name, like \"Letters 2027\".");
    }
    let made = guard(|| {
        let mut sub = SubkeyParamsBuilder::default();
        sub.version(KeyVersion::V4).key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy)).can_sign(false).can_encrypt(EncryptionCaps::All);
        let mut params = SecretKeyParamsBuilder::default();
        params.version(KeyVersion::V4).key_type(KeyType::Ed25519Legacy).can_certify(true).can_sign(true).primary_user_id(label);
        // What a sender should use, which GnuPG warns of when it isn't said: AES first, SHA-2, and compression it reads.
        params
            .preferred_symmetric_algorithms([SymmetricKeyAlgorithm::AES256, SymmetricKeyAlgorithm::AES128].into_iter().collect())
            .preferred_hash_algorithms([HashAlgorithm::Sha512, HashAlgorithm::Sha256].into_iter().collect())
            .preferred_compression_algorithms([CompressionAlgorithm::ZLIB, CompressionAlgorithm::ZIP].into_iter().collect());
        params.subkeys(vec![sub.build().ok()?]);
        let mut key = params.build().ok()?.generate(OsRng).ok()?;
        let password = Password::from(passphrase);
        key.primary_key.set_password(OsRng, &password).ok()?;
        for s in &mut key.secret_subkeys {
            s.key.set_password(OsRng, &password).ok()?;
        }
        let public = SignedPublicKey::from(key.clone());
        Some(Made {
            secret: key.to_armored_string(ArmorOptions::default()).ok()?,
            public: public.to_armored_string(ArmorOptions::default()).ok()?,
            fingerprint: hex(public.fingerprint().as_bytes()),
        })
    })
    .flatten();
    made.ok_or_else(|| SecretError("The key couldn't be made.".to_owned()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// A secret key read back and known to unlock whole.
pub struct Secret {
    pub(crate) key: SignedSecretKey,
    pub fingerprint: String,
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Secret").field("fingerprint", &self.fingerprint).finish_non_exhaustive()
    }
}

/// Reads an armoured secret key (one made here, or one GnuPG exported) and checks that `passphrase` unlocks **every** part of it, so that a
/// spare is known to work before it is put away. craft-openpgp reads it first: exactly one key, every secret part protected by a passphrase
/// that isn't empty, and no part of it RSA.
pub fn read_secret(armoured: &str, passphrase: &str) -> Result<Secret, SecretError> {
    let info = guard(|| craft_openpgp::secret::read(armoured.as_bytes())).and_then(Result::ok);
    let Some(info) = info else { return fail("That isn't one secret key that can be read: a file of several, or of a public key, isn't.") };
    if !info.protected {
        return fail("That key isn't protected by a passphrase, all of it. Protect it first: gpg --edit-key, then passwd.");
    }
    // craft-openpgp never runs an RSA private-key operation (rPGP's RSA isn't safe against timing, RUSTSEC-2023-0071), and neither does this:
    // a key with an RSA part is refused before anything is unlocked.
    if info.any_rsa {
        return fail(
            "That key has an RSA part, which isn't used here. Make a key here, or one with GnuPG's default kind: gpg --quick-gen-key \"Name\" future-default.",
        );
    }
    let key = guard(|| SignedSecretKey::from_armor_single(BufReader::new(armoured.as_bytes())).ok().map(|(k, _)| k))
        .flatten()
        .ok_or_else(|| SecretError("That isn't a secret key that can be read.".to_owned()))?;
    let password = Password::from(passphrase);
    let unlocks = guard(|| {
        key.primary_key.unlock(&password, |_, _| Ok(())).is_ok_and(|r| r.is_ok())
            && key.secret_subkeys.iter().all(|s| s.key.unlock(&password, |_, _| Ok(())).is_ok_and(|r| r.is_ok()))
    })
    .unwrap_or(false);
    if !unlocks {
        return fail("The passphrase doesn't unlock all of that key.");
    }
    let fingerprint = hex(key.fingerprint().as_bytes());
    Ok(Secret { key, fingerprint })
}

/// Opens a sealed message with `secret`, whichever of its parts it was sealed to, and gives what it says.
pub fn open(secret: &Secret, passphrase: &str, sealed: &[u8]) -> Result<String, SecretError> {
    opened(&secret.key, &Password::from(passphrase), sealed, MAX_OPENED)
}

/// A key with its passphrase taken off every part, held only in memory, to open many messages with one unlocking ([`Secret::unlock`]):
/// deriving the key from the passphrase takes a moment, and over hundreds of messages, minutes. rPGP wipes its secret parameters when it is
/// let go, **best effort**: the key is moved on its way here, and a move can leave a copy on the stack that nothing wipes (found in reviewing
/// SN-3a). The primary key, the signing key, is unlocked too, so the passphrase is
/// known to unlock every part; it is held only as long as this is. From WebCraft's `crates/offline` (WC-37c `open_tips`), moved here so the sidecar keeps no key code of its own.
pub struct Unlocked {
    key: SignedSecretKey,
    fingerprint: String,
}

impl std::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Unlocked").field("fingerprint", &self.fingerprint).finish_non_exhaustive()
    }
}

impl Secret {
    /// The key unlocked by `passphrase`, every part of it; refused unless the passphrase unlocks all of it.
    pub fn unlock(&self, passphrase: &str) -> Result<Unlocked, SecretError> {
        let unlocked = guard(|| {
            let password = Password::from(passphrase);
            let mut key = self.key.clone();
            key.primary_key.remove_password(&password).ok()?;
            for sub in &mut key.secret_subkeys {
                sub.key.remove_password(&password).ok()?;
            }
            Some(key)
        })
        .flatten();
        match unlocked {
            Some(key) => Ok(Unlocked { key, fingerprint: self.fingerprint.clone() }),
            None => fail("The passphrase doesn't unlock all of that key."),
        }
    }
}

impl Unlocked {
    /// The key's fingerprint, in 40 hex digits.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Opens a sealed message as [`open`] does, to at most `most` bytes of what it says (and never more than [`open`] would): a caller that
    /// knows what it expects, such as a tip from a form, gives a smaller bound, so a message made to fill memory is refused.
    pub fn open(&self, sealed: &[u8], most: u64) -> Result<String, SecretError> {
        opened(&self.key, &Password::empty(), sealed, most.min(MAX_OPENED))
    }
}

/// Opens `sealed` with `key`, to at most `most` bytes of text. What it reads goes into a buffer wiped when it is let go, made large enough
/// up front (to a mebibyte) that growing it rarely leaves a copy behind; rPGP's own buffers are not wiped, so wiping is best effort.
fn opened(key: &SignedSecretKey, password: &Password, sealed: &[u8], most: u64) -> Result<String, SecretError> {
    if sealed.len() > MAX_MESSAGE {
        return fail("That message is too large to open here.");
    }
    let opened = guard(|| {
        let (message, _) = Message::from_armor(BufReader::new(sealed)).ok()?;
        let message = message.decrypt(password, key).ok()?;
        let message = if message.is_compressed() { message.decompress().ok()? } else { message };
        let room = usize::try_from(most.saturating_add(1).min(ROOM)).unwrap_or(0);
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(room));
        std::io::Read::read_to_end(&mut std::io::Read::take(message, most.saturating_add(1)), &mut bytes).ok()?;
        if bytes.len() as u64 > most {
            return Some(Err(()));
        }
        Some(String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| zeroize::Zeroize::zeroize(&mut e.into_bytes())))
    })
    .flatten();
    match opened {
        Some(Ok(text)) => Ok(text),
        Some(Err(())) => fail("That message says more than can be shown here, or isn't text."),
        None => fail("This key can't open that message: it was sealed to other keys, or it was changed."),
    }
}

/// Reads an exported secret key that `passphrase` unlocks all of, and gives it as a [`Made`]: its secret part as it will be kept (armoured
/// again from what was read, so nothing that came with it but the key is kept), its public part and its fingerprint.
pub fn import_key(armoured: &str, passphrase: &str) -> Result<Made, SecretError> {
    let secret = read_secret(armoured, passphrase)?;
    let made = (|| {
        let armoured = guard(|| secret.key.to_armored_string(ArmorOptions::default()).ok()).flatten()?;
        let public = public_of(&secret)?;
        Some(Made { secret: armoured, public, fingerprint: secret.fingerprint.clone() })
    })();
    made.ok_or_else(|| SecretError("That key couldn't be read whole.".to_owned()))
}

/// The armoured public part of a key held here.
pub fn public_of(secret: &Secret) -> Option<String> {
    guard(|| SignedPublicKey::from(secret.key.clone()).to_armored_string(ArmorOptions::default()).ok()).flatten()
}
