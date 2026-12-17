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
    let opened = open(&sealed, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never).unwrap();
    assert_eq!(opened.body, b"meet at the library");
    assert_eq!(opened.header, header);
    assert_eq!(opened.from, keys_of(&[alice]).keys()[0].fingerprint());
    assert!((opened.signed_at - now()).abs() < 120);
}

#[test]
fn the_sender_can_read_their_own_copy() {
    let (alice, bob, _) = people();
    let sealed = seal(b"sent", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    let opened = open(&sealed, std::slice::from_ref(&alice.key), &keys_of(&[alice]), APPS, &never).unwrap();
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
    // The same body to one person or to two is the same size, unless the extra key pushes it over a step.
    let body = vec![b'x'; 300];
    let one = seal(&body, &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    let two = seal(&body, &note(), &alice.key, &keys_of(&[bob, carol]), now()).unwrap();
    assert_eq!(one.len(), two.len());
}

#[test]
fn no_key_id_is_written() {
    let (alice, bob, carol) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob, carol]), now()).unwrap();
    let message = Message::from_bytes(&sealed[..]).unwrap();
    let Message::Encrypted { esk, .. } = &message else { panic!("not encrypted") };
    assert_eq!(esk.len(), 3, "Bob, Carol and Alice's own copy");
    for e in esk {
        let Esk::PublicKeyEncryptedSessionKey(p) = e else { panic!("not a public-key session key") };
        assert!(p.id().unwrap().is_wildcard());
    }
}

#[test]
fn someone_else_cant_open_it() {
    let (alice, bob, carol) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&carol.key), &keys_of(&[alice]), APPS, &never), Err(Refused::NotForYou));
}

#[test]
fn a_changed_byte_is_refused() {
    let (alice, bob, _) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    for at in [sealed.len() - 5, sealed.len() / 2, sealed.len() - 40] {
        let mut changed = sealed.clone();
        changed[at] ^= 0x40;
        let got = open(&changed, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never);
        assert!(matches!(got, Err(Refused::Damaged | Refused::NotForYou)), "{at}: {got:?}");
    }
}

#[test]
fn a_stranger_signed_it() {
    let (alice, bob, carol) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &keys_of(&[carol]), APPS, &never), Err(Refused::UnknownSigner));
}

#[test]
fn seen_before_and_unknown_kinds_are_refused() {
    let (alice, bob, _) = people();
    let sealed = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &|_| true), Err(Refused::Seen));
    let other = seal(b"x", &Header::new("chess").unwrap(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(open(&other, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never), Err(Refused::UnknownApp));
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

fn fingerprint(p: &Person) -> Vec<u8> {
    keys_of(&[p]).keys()[0].key.fingerprint().as_bytes().to_vec()
}

#[test]
fn a_letter_to_someone_else_sealed_again_to_you_is_refused() {
    // Bob opens Alice's letter to him and seals what she signed to Carol, so that it reads "from Alice".
    let (alice, bob, carol) = people();
    let inner_bytes = inner(&note(), &[fingerprint(alice), fingerprint(bob)], b"for Bob only", 0).unwrap();
    let forwarded = hand_made(inner_bytes, Some(&alice.key), &keys_of(&[carol]));
    assert_eq!(open(&forwarded, std::slice::from_ref(&carol.key), &keys_of(&[alice]), APPS, &never), Err(Refused::NotAddressedToYou));
}

#[test]
fn an_unsigned_one_is_refused() {
    let (_, bob, _) = people();
    let inner_bytes = inner(&note(), &[fingerprint(bob)], b"anonymous", 0).unwrap();
    let unsigned = hand_made(inner_bytes, None, &keys_of(&[bob]));
    assert_eq!(open(&unsigned, std::slice::from_ref(&bob.key), &keys_of(&[bob]), APPS, &never), Err(Refused::NotSigned));
}

#[test]
fn an_inner_part_that_isnt_exactly_ours_is_refused() {
    let (alice, bob, _) = people();
    let good = inner(&note(), &[fingerprint(bob)], b"x", 0).unwrap();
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
        assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never), Err(Refused::BadInner));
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
    assert_eq!(open(&vec![0; MAX_ENVELOPE + 1], std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never), Err(Refused::TooBig));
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
        let _ = open(&bytes, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never);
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
    std::fs::write(home.join("alice.sec"), &alice.made.secret).unwrap();
    assert!(gpg(&["--import", &path("bob.sec")]).unwrap().status.success());
    assert!(gpg(&["--import", &path("alice.sec")]).unwrap().status.success());

    // Ours, opened by GnuPG, which has to try every secret key since no key ID is written.
    let sealed = seal(b"to Bob, from Alice", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    std::fs::write(home.join("ours.gpg"), &sealed).unwrap();
    let out = gpg(&["--decrypt", "-o", &path("ours.out"), &path("ours.gpg")]).unwrap();
    let status = String::from_utf8_lossy(&out.stderr);
    // GnuPG exits with an error after it has tried a key that doesn't fit a hidden recipient, even when another key then opens it, so what
    // it says is judged, not how it exits: opened, the integrity check good, and Alice's signature good.
    for line in ["[GNUPG:] DECRYPTION_OKAY", "[GNUPG:] GOODMDC", "[GNUPG:] GOODSIG", "[GNUPG:] VALIDSIG"] {
        assert!(status.contains(line), "{line} missing: {status}");
    }
    assert!(!status.contains("[GNUPG:] BADSIG") && !status.contains("[GNUPG:] DECRYPTION_FAILED"), "{status}");
    let (_, _, body) = read_inner(&std::fs::read(home.join("ours.out")).unwrap()).unwrap();
    assert_eq!(body, b"to Bob, from Alice");

    // GnuPG's, with hidden recipients and its compression, opened here.
    let inner_bytes = inner(&note(), &[fingerprint(bob)], b"from GnuPG", 0).unwrap();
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
    let opened = open(&theirs, std::slice::from_ref(&bob.key), &keys_of(&[alice]), APPS, &never).unwrap();
    assert_eq!(opened.body, b"from GnuPG");

    // Dave's key is made by GnuPG (Ed25519, as `--quick-gen-key` makes by default), which also writes a revocation for it. His letter
    // opens while Bob knows his key; once Bob has the revocation, the same letter is refused as signed by a key that may not sign.
    let out = gpg(&["--quick-gen-key", "Dave", "ed25519", "sign", "never"]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let status = String::from_utf8_lossy(&out.stderr).into_owned();
    let dave = status.lines().find_map(|l| l.strip_prefix("[GNUPG:] KEY_CREATED P ")).expect("a new key").to_owned();
    assert!(gpg(&["--quick-add-key", &dave, "cv25519", "encr", "never"]).unwrap().status.success());
    let dave_public = gpg(&["--armor", "--export", &dave]).unwrap().stdout;
    let out =
        gpg(&["--throw-keyids", "--sign", "--encrypt", "-u", &dave, "-r", &bob.made.fingerprint, "-o", &path("dave.gpg"), &path("inner")]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let from_dave = std::fs::read(home.join("dave.gpg")).unwrap();
    let opened = open(&from_dave, std::slice::from_ref(&bob.key), &Recipients::parse(&dave_public).unwrap(), APPS, &never).unwrap();
    assert_eq!(opened.body, b"from GnuPG");
    // GnuPG keeps the revocation with a colon before its first line, so that it isn't imported by mistake.
    let revocation =
        std::fs::read_to_string(home.join("openpgp-revocs.d").join(format!("{dave}.rev"))).unwrap().replacen(":-----BEGIN", "-----BEGIN", 1);
    std::fs::write(home.join("dave.rev"), revocation).unwrap();
    assert!(gpg(&["--import", &path("dave.rev")]).unwrap().status.success());
    let revoked = Recipients::parse(&gpg(&["--armor", "--export", &dave]).unwrap().stdout).unwrap();
    assert_eq!(open(&from_dave, std::slice::from_ref(&bob.key), &revoked, APPS, &never), Err(Refused::SignerUnusable));
    let _ = Command::new("gpgconf").env("GNUPGHOME", &home).args(["--kill", "all"]).output();
    let _ = std::fs::remove_dir_all(&home);
}
