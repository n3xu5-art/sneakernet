#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unreachable)]

use std::sync::OnceLock;

use pgp::composed::{Esk, Message, MessageBuilder};
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::sym::SymmetricKeyAlgorithm;
use proptest::prelude::*;
use rand08::rngs::OsRng;

use super::*;
use crate::secret::{Made, make_key};

const PASS: &str = "correct horse battery staple";
const APPS: &[&str] = &["note", "files"];

struct Person {
    made: Made,
    key: Key,
}

fn person(name: &str) -> Person {
    let made = make_key(name, PASS).unwrap();
    let key = Key::unlock(&made.secret, PASS).unwrap();
    Person { made, key }
}

/// Three people, made once: keys are slow to protect.
fn people() -> &'static (Person, Person, Person) {
    static PEOPLE: OnceLock<(Person, Person, Person)> = OnceLock::new();
    PEOPLE.get_or_init(|| (person("Alice"), person("Bob"), person("Carol")))
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn keys_of(people: &[&Person]) -> Recipients {
    let text: String = people.iter().map(|p| p.made.public.clone()).collect::<Vec<_>>().join("\n");
    Recipients::parse(text.as_bytes()).unwrap()
}

fn never(_: &[u8; 16]) -> bool {
    false
}

fn note() -> Header {
    Header::new("note").unwrap()
}

#[test]
fn a_letter_opens_for_its_recipient_and_says_who_sent_it() {
    let (alice, bob, _) = people();
    let mut header = note();
    header.reply = Some("dtn://sn/abcdefghijklmnopqrstuvwxyz".to_owned());
    header.answers = Some([7; 16]);
    let sealed = seal(b"meet at the library", &header, &alice.key, &keys_of(&[bob]), now()).unwrap();
    let opened = open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!(opened.body, b"meet at the library");
    assert_eq!(opened.header, header);
    assert_eq!(opened.from, keys_of(&[alice]).keys()[0].fingerprint());
    assert!((opened.signed_at - now()).abs() < 120);
}

#[test]
fn the_sender_can_read_their_own_copy() {
    let (alice, bob, _) = people();
    let sealed = seal(b"sent", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    let opened = open(&sealed, std::slice::from_ref(&alice.key), &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!(opened.body, b"sent");
}

#[test]
fn every_envelope_is_exactly_a_step_long_whatever_it_holds_or_whoever_it_is_for() {
    let (alice, bob, carol) = people();
    for size in [0_usize, 1, 500, 900, 1500, 3000, 5000, 40_000, 70_000] {
        let body = vec![b'x'; size];
        let one = seal(&body, &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
        let two = seal(&body, &note(), &alice.key, &keys_of(&[bob, carol]), now()).unwrap();
        assert!(STEPS.contains(&one.len()), "{size}: {}", one.len());
        assert!(STEPS.contains(&two.len()), "{size}: {}", two.len());
    }
}

#[test]
fn how_many_it_is_for_doesnt_change_its_size_even_at_a_step() {
    // Always MAX_TO session-key packets, so the edge of a step falls at the same body size whoever it is for. Swept across the first edge,
    // byte by byte, which also finds a padding search that misses (about 1 seal in 150 did before the review of SN-1b).
    let (alice, bob, carol) = people();
    let edge =
        (0..2000_usize).step_by(64).find(|n| seal(&vec![1; *n], &note(), &alice.key, &keys_of(&[bob]), now()).unwrap().len() > STEPS[0]).unwrap();
    for size in edge.saturating_sub(96)..edge + 32 {
        let body = vec![1; size];
        let one = seal(&body, &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
        let two = seal(&body, &note(), &alice.key, &keys_of(&[bob, carol]), now()).unwrap();
        assert!(STEPS.contains(&one.len()), "{size}: {}", one.len());
        assert_eq!(one.len(), two.len(), "{size}");
    }
}

#[test]
fn no_key_id_is_written() {
    let (alice, bob, carol) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob, carol]), now()).unwrap();
    let message = Message::from_bytes(&sealed[..]).unwrap();
    let Message::Encrypted { esk, .. } = &message else { panic!("not encrypted") };
    // Bob, Carol, Alice's own copy and six nobody holds, each the same kind and length.
    assert_eq!(esk.len(), MAX_TO);
    let mut lengths = Vec::new();
    for e in esk {
        let Esk::PublicKeyEncryptedSessionKey(p) = e else { panic!("not a public-key session key") };
        assert!(p.id().unwrap().is_wildcard());
        let mut bytes = Vec::new();
        pgp::ser::Serialize::to_writer(p, &mut bytes).unwrap();
        lengths.push(bytes.len());
    }
    assert!(lengths.iter().all(|l| *l == lengths[0]), "{lengths:?}");
}

#[test]
fn someone_else_cant_open_it() {
    let (alice, bob, carol) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&carol.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotForYou));
}

#[test]
fn a_changed_byte_is_refused() {
    let (alice, bob, _) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    for at in [sealed.len() - 5, sealed.len() / 2, sealed.len() - 40] {
        let mut changed = sealed.clone();
        changed[at] ^= 0x40;
        let got = open(&changed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now());
        assert!(matches!(got, Err(Refused::Damaged | Refused::NotForYou)), "{at}: {got:?}");
    }
}

#[test]
fn a_stranger_signed_it() {
    let (alice, bob, carol) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[carol]), APPS, &never, now()), Err(Refused::UnknownSigner));
}

#[test]
fn seen_before_and_unknown_kinds_are_refused() {
    let (alice, bob, _) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &|_| true, now()), Err(Refused::Seen));
    let other = seal(b"x", &Header::new("chess").unwrap(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&other, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::UnknownApp));
}

/// Signed by `by`, encrypted to `to` (named by their keys), with `inner` as it is: what someone other than this module could write.
fn hand_made(inner_bytes: Vec<u8>, by: Option<&Key>, to: &Recipients) -> Vec<u8> {
    let mut message = MessageBuilder::from_bytes("", inner_bytes).seipd_v1(OsRng, SymmetricKeyAlgorithm::AES256);
    for key in to.keys() {
        let Ok((part, _)) = key.part(now()) else { panic!("usable") };
        match part {
            Part::Subkey(sub) => message.encrypt_to_key_anonymous(OsRng, sub).unwrap(),
            Part::Primary => message.encrypt_to_key_anonymous(OsRng, &key.key.primary_key).unwrap(),
        };
    }
    if let Some(by) = by {
        message.sign(&by.secret.key.primary_key, by.password(), HashAlgorithm::Sha256);
    }
    message.to_vec(OsRng).unwrap()
}

#[test]
fn one_with_more_session_keys_than_are_tried_is_refused_without_trying_them() {
    let (alice, bob, _) = people();
    // Anonymous session keys all fit Bob's key, so each would cost an unlocking: more than are tried is not for anyone.
    let to = keys_of(&[bob]);
    let Ok((Part::Subkey(sub), _)) = to.keys()[0].part(now()) else { panic!("a subkey") };
    let mut message = MessageBuilder::from_bytes("", b"x".to_vec()).seipd_v1(OsRng, SymmetricKeyAlgorithm::AES256);
    for _ in 0..crate::secret::MAX_SESSION_KEYS + 1 {
        message.encrypt_to_key_anonymous(OsRng, sub).unwrap();
    }
    let many = message.to_vec(OsRng).unwrap();
    assert_eq!(open(&many, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotForYou));
}

fn fingerprint(p: &Person) -> Vec<u8> {
    keys_of(&[p]).keys()[0].key.fingerprint().as_bytes().to_vec()
}

#[test]
fn a_letter_to_someone_else_sealed_again_to_you_is_refused() {
    // Bob opens Alice's letter to him and seals what she signed to Carol, so that it reads "from Alice".
    let (alice, bob, carol) = people();
    let inner_bytes = inner(&note(), &[fingerprint(alice), fingerprint(bob)], None, b"for Bob only", None).unwrap();
    let forwarded = hand_made(inner_bytes, Some(&alice.key), &keys_of(&[carol]));
    assert_eq!(open(&forwarded, std::slice::from_ref(&carol.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
}

#[test]
fn an_unsigned_one_is_refused() {
    let (_, bob, _) = people();
    let inner_bytes = inner(&note(), &[fingerprint(bob)], None, b"anonymous", None).unwrap();
    let unsigned = hand_made(inner_bytes, None, &keys_of(&[bob]));
    assert_eq!(open(&unsigned, std::slice::from_ref(&bob.key), &[], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::NotSigned));
}

#[test]
fn an_inner_part_that_isnt_exactly_ours_is_refused() {
    let (alice, bob, _) = people();
    let good = inner(&note(), &[fingerprint(bob)], None, b"x", None).unwrap();
    let mut extra = good.clone();
    extra.push(0); // something after the map
    let mut with_unknown = Vec::new();
    let mut entries = match ciborium::from_reader::<Value, _>(&good[..]).unwrap() {
        Value::Map(m) => m,
        _ => unreachable!(),
    };
    entries.push((Value::Text("secret".into()), Value::Bool(true)));
    ciborium::into_writer(&Value::Map(entries), &mut with_unknown).unwrap();
    for bad in [extra, with_unknown, b"not cbor".to_vec()] {
        let sealed = hand_made(bad, Some(&alice.key), &keys_of(&[bob]));
        assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::BadInner));
    }
}

#[test]
fn sealing_refuses_what_it_cant_do() {
    let (alice, bob, _) = people();
    assert_eq!(seal(b"x", &Header { app: "Note!".into(), ..note() }, &alice.key, &keys_of(&[bob]), now()), Err(SendFault::Header));
    assert_eq!(seal(&vec![0; MAX_ENVELOPE], &note(), &alice.key, &keys_of(&[bob]), now()), Err(SendFault::TooBig));
    assert!(Header::new("").is_none() && Header::new("9lives").is_none() && Header::new(&"a".repeat(65)).is_none());
}

#[test]
fn nothing_too_large_is_read() {
    let (alice, bob, _) = people();
    assert_eq!(open(&vec![0; MAX_ENVELOPE + 1], std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::TooBig));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn reading_an_inner_part_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = read_inner(&bytes);
    }

    #[test]
    fn opening_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let (alice, bob, _) = people();
        let _ = open(&bytes, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now());
    }
}

/// GnuPG opens an envelope and finds Alice's signature good; what GnuPG signs and encrypts with hidden recipients (and compresses) opens here;
/// and a key GnuPG revoked is refused as a signer. In CI it must be there (WC-35a's rule: no merge on a skipped trial).
#[test]
fn gnupg_reads_envelopes_and_envelopes_read_gnupg() {
    use std::process::Command;
    let home = std::env::temp_dir().join(format!("sneakernet-gpg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(home.join("gpg-agent.conf"), "default-cache-ttl 0\nmax-cache-ttl 0\n").unwrap();
    let gpg = |args: &[&str]| {
        Command::new("gpg")
            .env("GNUPGHOME", &home)
            .args(["--batch", "--yes", "--pinentry-mode", "loopback", "--passphrase", PASS, "--trust-model", "always", "--status-fd", "2"])
            .args(args)
            .output()
    };
    match gpg(&["--version"]) {
        Ok(out) if out.status.success() => {}
        _ if std::env::var_os("CI").is_some() && cfg!(target_os = "linux") => panic!("GnuPG has to be there in CI"),
        _ => {
            eprintln!("skipped: GnuPG isn't installed");
            return;
        }
    }
    let path = |name: &str| home.join(name).display().to_string();
    let (alice, bob, _) = people();
    std::fs::write(home.join("bob.sec"), &bob.made.secret).unwrap();
    std::fs::write(home.join("alice.pub"), &alice.made.public).unwrap();
    assert!(gpg(&["--import", &path("bob.sec")]).unwrap().status.success());
    assert!(gpg(&["--import", &path("alice.pub")]).unwrap().status.success());

    // Ours, opened by GnuPG holding Bob's secret key alone, so it can only be his session key that opened it (found in the review). GnuPG
    // has to try each packet, since no key ID is written.
    let sealed = seal(b"to Bob, from Alice", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    std::fs::write(home.join("ours.gpg"), &sealed).unwrap();
    let out = gpg(&["--decrypt", "-o", &path("ours.out"), &path("ours.gpg")]).unwrap();
    let status = String::from_utf8_lossy(&out.stderr);
    // GnuPG exits with an error after it has tried its key on a packet that doesn't fit (here, Alice's own copy and the six nobody holds),
    // even when another then opens it, so what it says is judged, not how it exits: opened, the integrity check good, Alice's signature good.
    for line in ["[GNUPG:] DECRYPTION_OKAY", "[GNUPG:] GOODMDC", "[GNUPG:] GOODSIG", "[GNUPG:] VALIDSIG"] {
        assert!(status.contains(line), "{line} missing: {status}");
    }
    assert!(!status.contains("[GNUPG:] BADSIG") && !status.contains("[GNUPG:] DECRYPTION_FAILED"), "{status}");
    let (_, _, _, body) = read_inner(&std::fs::read(home.join("ours.out")).unwrap()).unwrap();
    assert_eq!(body, b"to Bob, from Alice");

    // GnuPG's, with hidden recipients and its compression, opened here. Now GnuPG needs Alice's secret key, to sign as her.
    std::fs::write(home.join("alice.sec"), &alice.made.secret).unwrap();
    assert!(gpg(&["--import", &path("alice.sec")]).unwrap().status.success());
    let inner_bytes = inner(&note(), &[fingerprint(alice), fingerprint(bob)], None, b"from GnuPG", None).unwrap();
    std::fs::write(home.join("inner"), inner_bytes).unwrap();
    let out = gpg(&[
        "--throw-keyids",
        "--sign",
        "--encrypt",
        "-u",
        &alice.made.fingerprint,
        "-r",
        &bob.made.fingerprint,
        "-o",
        &path("theirs.gpg"),
        &path("inner"),
    ])
    .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let theirs = std::fs::read(home.join("theirs.gpg")).unwrap();
    let opened = open(&theirs, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!(opened.body, b"from GnuPG");

    // Dave's key is made by GnuPG (Ed25519, as `--quick-gen-key` makes by default), which also writes a revocation for it. His letter
    // opens while Bob knows his key; once Bob has the revocation, the same letter is refused as signed by a key that may not sign.
    let out = gpg(&["--quick-gen-key", "Dave", "ed25519", "sign", "never"]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let status = String::from_utf8_lossy(&out.stderr).into_owned();
    let dave = status.lines().find_map(|l| l.strip_prefix("[GNUPG:] KEY_CREATED P ")).expect("a new key").to_owned();
    assert!(gpg(&["--quick-add-key", &dave, "cv25519", "encr", "never"]).unwrap().status.success());
    let dave_public = gpg(&["--armor", "--export", &dave]).unwrap().stdout;
    let dave_bytes: Vec<u8> = (0..dave.len()).step_by(2).map(|i| u8::from_str_radix(&dave[i..i + 2], 16).unwrap()).collect();
    std::fs::write(home.join("inner"), inner(&note(), &[dave_bytes, fingerprint(bob)], None, b"from GnuPG", None).unwrap()).unwrap();
    let out =
        gpg(&["--throw-keyids", "--sign", "--encrypt", "-u", &dave, "-r", &bob.made.fingerprint, "-o", &path("dave.gpg"), &path("inner")]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let from_dave = std::fs::read(home.join("dave.gpg")).unwrap();
    let opened = open(&from_dave, std::slice::from_ref(&bob.key), &[], &Recipients::parse(&dave_public).unwrap(), APPS, &never, now()).unwrap();
    assert_eq!(opened.body, b"from GnuPG");
    assert_eq!(opened.from, dave);
    // Signed with a signing subkey of Dave's, which GnuPG binds with a back-signature: still from Dave.
    let out = gpg(&["--quick-add-key", &dave, "ed25519", "sign", "never"]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let listing = String::from_utf8_lossy(&gpg(&["--with-colons", "--list-keys", &dave]).unwrap().stdout).into_owned();
    let signing_sub = listing
        .lines()
        .collect::<Vec<_>>()
        .windows(2)
        .filter(|w| w[0].starts_with("sub:") && w[0].split(':').nth(11).is_some_and(|caps| caps.contains('s')))
        .find_map(|w| w[1].strip_prefix("fpr:").map(|f| f.trim_matches(':').to_owned()))
        .expect("a signing subkey");
    let by_sub = format!("{signing_sub}!");
    let out =
        gpg(&["--throw-keyids", "--sign", "--encrypt", "-u", &by_sub, "-r", &bob.made.fingerprint, "-o", &path("dave-sub.gpg"), &path("inner")])
            .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let with_sub = Recipients::parse(&gpg(&["--armor", "--export", &dave]).unwrap().stdout).unwrap();
    let opened =
        open(&std::fs::read(home.join("dave-sub.gpg")).unwrap(), std::slice::from_ref(&bob.key), &[], &with_sub, APPS, &never, now()).unwrap();
    assert_eq!(opened.from, dave);
    // A key that encrypts on a NIST curve (GnuPG makes one when asked) would show among the session keys, so sealing to it is refused.
    let out = gpg(&["--quick-gen-key", "Erin", "nistp256", "sign", "never"]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let erin_fpr =
        String::from_utf8_lossy(&out.stderr).lines().find_map(|l| l.strip_prefix("[GNUPG:] KEY_CREATED P ")).expect("a new key").to_owned();
    assert!(gpg(&["--quick-add-key", &erin_fpr, "nistp256", "encr", "never"]).unwrap().status.success());
    let erin = Recipients::parse(&gpg(&["--armor", "--export", "Erin"]).unwrap().stdout).unwrap();
    assert!(matches!(seal(b"x", &note(), &alice.key, &erin, now()), Err(SendFault::KeyKind { .. })));
    // GnuPG keeps the revocation with a colon before its first line, so that it isn't imported by mistake.
    let revocation =
        std::fs::read_to_string(home.join("openpgp-revocs.d").join(format!("{dave}.rev"))).unwrap().replacen(":-----BEGIN", "-----BEGIN", 1);
    std::fs::write(home.join("dave.rev"), revocation).unwrap();
    assert!(gpg(&["--import", &path("dave.rev")]).unwrap().status.success());
    let revoked = Recipients::parse(&gpg(&["--armor", "--export", &dave]).unwrap().stdout).unwrap();
    assert_eq!(open(&from_dave, std::slice::from_ref(&bob.key), &[], &revoked, APPS, &never, now()), Err(Refused::SignerUnusable));
    let _ = Command::new("gpgconf").env("GNUPGHOME", &home).args(["--kill", "all"]).output();
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn nobody_can_take_credit_for_another_persons_letters() {
    // Found in the review of SN-1b: Mallory binds Alice's primary key to his own key as a signing subkey. He can't make it sign back that
    // it belongs to him, so his claim never counts: with both as Bob's contacts it is from Alice; with Mallory alone, from nobody usable.
    use pgp::composed::{ArmorOptions, SignedPublicKey, SignedPublicSubKey};
    use pgp::packet::{KeyFlags, PubKeyInner, PublicSubkey, SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::Timestamp;
    let (alice, bob, _) = people();
    let mallory = person("Mallory");
    let alice_primary = keys_of(&[alice]).keys()[0].key.primary_key.clone();
    let claimed = PublicSubkey::from_inner(
        PubKeyInner::new(alice_primary.version(), alice_primary.algorithm(), alice_primary.created_at(), None, alice_primary.public_params().clone())
            .unwrap(),
    )
    .unwrap();
    let his = &mallory.key.secret.key.primary_key;
    let mut config = SignatureConfig::v4(SignatureType::SubkeyBinding, his.algorithm(), HashAlgorithm::Sha256);
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(his.fingerprint())).unwrap(),
    ];
    let binding = config.sign_subkey_binding(his, &his.public_key(), &mallory.key.password(), &claimed).unwrap();
    let mut public = SignedPublicKey::from(mallory.key.secret.key.clone());
    public.public_subkeys.push(SignedPublicSubKey::new(claimed, vec![binding]));
    let mallory_public = public.to_armored_string(ArmorOptions::default()).unwrap();

    let sealed = seal(b"from Alice, really", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    for both in [format!("{mallory_public}\n{}", alice.made.public), format!("{}\n{mallory_public}", alice.made.public)] {
        let contacts = Recipients::parse(both.as_bytes()).unwrap();
        assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &contacts, APPS, &never, now()).unwrap().from, alice.made.fingerprint);
    }
    let only_mallory = Recipients::parse(mallory_public.as_bytes()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &only_mallory, APPS, &never, now()), Err(Refused::SignerUnusable));
}

#[test]
fn a_text_signature_is_refused() {
    // Found in the review: a text signature treats line ends as one, so it would cover more than one inner part.
    let (alice, bob, _) = people();
    let inner_bytes = inner(&note(), &[fingerprint(alice), fingerprint(bob)], None, b"x", None).unwrap();
    let mut message = MessageBuilder::from_bytes("", inner_bytes).seipd_v1(OsRng, SymmetricKeyAlgorithm::AES256);
    let bobs = keys_of(&[bob]);
    let Ok((Part::Subkey(sub), _)) = bobs.keys()[0].part(now()) else { panic!("a subkey") };
    message.encrypt_to_key_anonymous(OsRng, sub).unwrap();
    message.sign_text();
    message.sign(&alice.key.secret.key.primary_key, alice.key.password(), HashAlgorithm::Sha256);
    let sealed = message.to_vec(OsRng).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotSigned));
}

#[test]
fn the_inner_part_has_one_way_to_be_written() {
    let (alice, bob, _) = people();
    let good = inner(&note(), &[fingerprint(alice), fingerprint(bob)], None, b"x", Some(3)).unwrap();
    assert!(read_inner(&good).is_some());
    // The same map with `v` written long (0x18 0x01 for 1): ciborium reads it, the envelope doesn't.
    let at = good.windows(2).position(|w| w == [0x61, b'v']).unwrap() + 2;
    let mut long = good[..at].to_vec();
    long.extend([0x18, 0x01]);
    long.extend(&good[at + 1..]);
    long[0] = good[0];
    assert!(read_inner(&long).is_none());
    // A fingerprint twice.
    assert!(read_inner(&inner(&note(), &[fingerprint(bob), fingerprint(bob)], None, b"x", None).unwrap()).is_none());
}

#[test]
fn a_letter_must_name_its_signer() {
    let (alice, bob, _) = people();
    let inner_bytes = inner(&note(), &[fingerprint(bob)], None, b"x", None).unwrap();
    let sealed = hand_made(inner_bytes, Some(&alice.key), &keys_of(&[bob]));
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
}

#[test]
fn a_refreshed_key_still_opens_older_letters() {
    // Found in the second review of SN-1b: Alice's key gets a newer self-signature (as an expiry change does) after she wrote; Bob
    // imports the refreshed key, and her older letter still opens.
    use pgp::composed::{ArmorOptions, SignedPublicKey};
    use pgp::packet::{KeyFlags, SignatureConfig, Subpacket, SubpacketData};
    use pgp::types::{Tag, Timestamp};
    let (alice, bob, _) = people();
    let sealed = seal(b"old letter", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let secret = &alice.key.secret.key;
    let mut public = SignedPublicKey::from(secret.clone());
    let user = public.details.users[0].id.clone();
    let mut config = SignatureConfig::v4(SignatureType::CertPositive, secret.primary_key.algorithm(), HashAlgorithm::Sha256);
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    flags.set_certify(true);
    config.hashed_subpackets = vec![
        Subpacket::regular(SubpacketData::SignatureCreationTime(Timestamp::now())).unwrap(),
        Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap(),
        Subpacket::regular(SubpacketData::IssuerFingerprint(secret.primary_key.fingerprint())).unwrap(),
    ];
    let refresh =
        config.sign_certification(&secret.primary_key, &secret.primary_key.public_key(), &alice.key.password(), Tag::UserId, &user).unwrap();
    public.details.users[0].signatures.push(refresh);
    let refreshed = Recipients::parse(public.to_armored_string(ArmorOptions::default()).unwrap().as_bytes()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &refreshed, APPS, &never, now()).unwrap().from, alice.made.fingerprint);
}

#[path = "tier_tests.rs"]
mod tiers;
