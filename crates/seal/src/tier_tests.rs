//! The three tiers (SN-10, `SPEC.md` §4.6) and the delivery tag's secret: public, circle (by a key, or by a secret handed over in person)
//! and private, all one envelope. A child of the envelope's tests, for their people and helpers.

use super::*;

/// The circle's own key, made once like the people.
fn circle_person() -> &'static Person {
    static CIRCLE: OnceLock<Person> = OnceLock::new();
    CIRCLE.get_or_init(|| person("The garden circle"))
}

/// A member's copy of the circle's key, unlocked from what they were handed.
fn circle_by_key() -> Circle {
    Circle::of_key(Key::unlock(&circle_person().made.secret, PASS).unwrap()).unwrap()
}

fn handed(byte: u8) -> Circle {
    Circle::handed(&HandedSecret::from_bytes([byte; 32])).unwrap()
}

/// The session-key packets of `sealed`, each written out: how many, and each one's length.
fn packet_lengths(sealed: &[u8]) -> Vec<usize> {
    let message = Message::from_bytes(sealed).unwrap();
    let Message::Encrypted { esk, .. } = &message else { panic!("not encrypted") };
    esk.iter()
        .map(|e| {
            let Esk::PublicKeyEncryptedSessionKey(p) = e else { panic!("not a public-key session key") };
            assert!(p.id().unwrap().is_wildcard());
            let mut bytes = Vec::new();
            pgp::ser::Serialize::to_writer(p, &mut bytes).unwrap();
            bytes.len()
        })
        .collect()
}

/// Signed by `by`, not encrypted, with `inner` as it is.
fn hand_made_public(inner_bytes: Vec<u8>, by: &Key) -> Vec<u8> {
    let mut message = MessageBuilder::from_bytes("", inner_bytes);
    message.sign(&by.secret.key.primary_key, by.password(), HashAlgorithm::Sha256);
    message.to_vec(OsRng).unwrap()
}

fn key_bytes(p: &Person) -> Vec<u8> {
    p.key.public.to_bytes().unwrap()
}

#[test]
fn a_public_one_opens_for_anyone_and_says_whether_its_signer_is_met() {
    let (alice, bob, carol) = people();
    let sealed = seal_for(b"the well on Elm St is clean", &note(), &alice.key, Tier::Public, now()).unwrap();
    assert!(STEPS.contains(&sealed.len()), "{}", sealed.len());
    assert!(!matches!(Message::from_bytes(&sealed[..]).unwrap(), Message::Encrypted { .. }));
    // A reader with no keys at all, who has met Alice.
    let met = open(&sealed, &[], &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!((met.body.as_slice(), met.met, &met.via), (&b"the well on Elm St is clean"[..], true, &Via::Public));
    assert_eq!(met.from, keys_of(&[alice]).keys()[0].fingerprint());
    // One who hasn't: the key inside says who signed, and that they weren't met.
    let stranger = open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[carol]), APPS, &never, now()).unwrap();
    assert!(!stranger.met);
    assert_eq!(stranger.from, met.from);
    assert_eq!(stranger.release, None);
}

#[test]
fn every_tier_is_exactly_a_step_long() {
    let (alice, bob, _) = people();
    let circle = handed(1);
    for size in [0_usize, 700, 1500, 5000, 70_000] {
        let body = vec![b'x'; size];
        for tier in [Tier::Public, Tier::Circle(&circle), Tier::Private(&keys_of(&[bob]))] {
            let sealed = seal_for(&body, &note(), &alice.key, tier, now()).unwrap();
            assert!(STEPS.contains(&sealed.len()), "{size} {tier:?}: {}", sealed.len());
        }
    }
}

#[test]
fn a_circle_letter_opens_for_its_members_and_looks_like_any_letter() {
    let (alice, bob, carol) = people();
    let circle = circle_by_key();
    let sealed = seal_for(b"seeds on Saturday", &note(), &alice.key, Tier::Circle(&circle), now()).unwrap();
    // Bob is a member: his copy of the circle key opens it, though he hasn't met Alice.
    let opened = open(&sealed, std::slice::from_ref(&bob.key), &[circle_by_key()], &keys_of(&[carol]), APPS, &never, now()).unwrap();
    assert_eq!(opened.body, b"seeds on Saturday");
    assert_eq!(opened.via, Via::Circle(circle.fingerprint().to_owned()));
    assert!(!opened.met);
    // Carol isn't: her own key doesn't open it.
    assert_eq!(open(&sealed, std::slice::from_ref(&carol.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotForYou));
    // Alice's own copy reads back through her own key.
    let own = open(&sealed, std::slice::from_ref(&alice.key), &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert!(own.met);
    // Nine packets, each as long as a private letter's: a carrier can't tell a letter from a newsletter.
    let private = seal(b"seeds on Saturday", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    let (circle_packets, private_packets) = (packet_lengths(&sealed), packet_lengths(&private));
    assert_eq!(circle_packets.len(), MAX_TO);
    assert_eq!(circle_packets, private_packets);
    assert_eq!(sealed.len(), private.len());
}

#[test]
fn a_secret_handed_over_in_person_makes_the_same_circle_every_time() {
    let (alice, bob, _) = people();
    let (made, again, other) = (handed(7), handed(7), handed(8));
    assert_eq!(made.fingerprint(), again.fingerprint());
    assert_ne!(made.fingerprint(), other.fingerprint());
    let sealed = seal_for(b"the gate code is 4471", &note(), &alice.key, Tier::Circle(&made), now()).unwrap();
    let opened = open(&sealed, &[], std::slice::from_ref(&again), &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!(opened.body, b"the gate code is 4471");
    assert_eq!(opened.via, Via::Circle(made.fingerprint().to_owned()));
    assert!(opened.met);
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[other], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotForYou));
    let private = seal(b"x", &note(), &alice.key, &keys_of(&[bob]), now()).unwrap();
    assert_eq!(packet_lengths(&sealed), packet_lengths(&private));
    // A new secret is random, and its debug output shows nothing of it.
    let fresh = HandedSecret::new();
    assert_ne!(fresh.as_bytes(), HandedSecret::new().as_bytes());
    assert_eq!(format!("{fresh:?}"), "HandedSecret(..)");
}

#[test]
fn a_letter_cant_move_between_tiers() {
    let (alice, bob, carol) = people();
    let circle = circle_by_key();
    let circle_fp = circle_person().key.public.key.fingerprint().as_bytes().to_vec();
    // A circle letter Bob opened, signed by Alice, sealed again to Carol alone: it names the circle, not her.
    let circle_inner = inner(&note(), &[circle_fp, fingerprint(alice)], Some(&key_bytes(alice)), b"members only", None).unwrap();
    let resealed = hand_made(circle_inner.clone(), Some(&alice.key), &keys_of(&[carol]));
    assert_eq!(open(&resealed, std::slice::from_ref(&carol.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
    // The same, published: a public letter names its signer alone.
    let published = hand_made_public(circle_inner, &alice.key);
    assert_eq!(open(&published, &[], &[], &keys_of(&[carol]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
    // A private letter to Bob as one really is (no key carried), published: refused for carrying no key.
    let real = inner(&note(), &[fingerprint(bob), fingerprint(alice)], None, b"for Bob only", None).unwrap();
    assert_eq!(open(&hand_made_public(real, &alice.key), &[], &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::BadInner));
    // One that also carried a key, published: it names Bob, so it isn't public.
    let letter = inner(&note(), &[fingerprint(bob), fingerprint(alice)], Some(&key_bytes(alice)), b"for Bob only", None).unwrap();
    assert_eq!(open(&hand_made_public(letter, &alice.key), &[], &[], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
    // A public letter sealed to a circle: it doesn't name the circle.
    let public = inner(&note(), &[fingerprint(alice)], Some(&key_bytes(alice)), b"hello all", None).unwrap();
    let to_circle = hand_made(public, Some(&alice.key), &keys_of(&[circle_person()]));
    assert_eq!(open(&to_circle, &[], &[circle], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
}

#[test]
fn the_signers_key_is_inside_exactly_when_a_stranger_may_sign_and_is_the_signers() {
    let (alice, bob, carol) = people();
    // Public without the key: refused, even by a reader who has met the signer.
    let bare = inner(&note(), &[fingerprint(alice)], None, b"x", None).unwrap();
    assert_eq!(open(&hand_made_public(bare, &alice.key), &[], &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::BadInner));
    // Public carrying someone else's key: Carol signs and carries Alice's key. A reader who has met neither can't believe anyone; one who
    // has met Carol finds the key isn't hers.
    let claimed = inner(&note(), &[fingerprint(carol)], Some(&key_bytes(alice)), b"x", None).unwrap();
    let forged = hand_made_public(claimed, &carol.key);
    assert_eq!(open(&forged, &[], &[], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::UnknownSigner));
    assert_eq!(open(&forged, &[], &[], &keys_of(&[carol]), APPS, &never, now()), Err(Refused::BadInner));
    // Opened by a person's own key (a member's own copy of a circle letter), the key carried changes nothing: the signer must be a contact,
    // and the key must be theirs.
    let own_copy = inner(&note(), &[fingerprint(bob), fingerprint(alice)], Some(&key_bytes(alice)), b"x", None).unwrap();
    let sealed = hand_made(own_copy, Some(&alice.key), &keys_of(&[bob]));
    assert!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()).is_ok());
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[carol]), APPS, &never, now()), Err(Refused::UnknownSigner));
    let wrong_key = inner(&note(), &[fingerprint(bob), fingerprint(alice)], Some(&key_bytes(carol)), b"x", None).unwrap();
    let sealed = hand_made(wrong_key, Some(&alice.key), &keys_of(&[bob]));
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::BadInner));
    // A tag beside a carried key is refused even on a letter opened with one's own key.
    let mut header = note();
    header.tag = Some([1; 32]);
    let both = inner(&header, &[fingerprint(bob), fingerprint(alice)], Some(&key_bytes(alice)), b"x", None).unwrap();
    let sealed = hand_made(both, Some(&alice.key), &keys_of(&[bob]));
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::BadInner));
}

#[test]
fn a_delivery_tag_is_released_only_by_its_one_recipient() {
    let (alice, bob, carol) = people();
    let mut header = note();
    header.tag = Some([5; 32]);
    let sealed = seal(b"parcel at the post", &header, &alice.key, &keys_of(&[bob]), now()).unwrap();
    let opened = open(&sealed, std::slice::from_ref(&bob.key), &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!(opened.release, Some([5; 32]));
    assert_eq!(opened.header.tag, None);
    // Alice reading her own copy doesn't release it: the bundle isn't delivered.
    let own = open(&sealed, std::slice::from_ref(&alice.key), &[], &keys_of(&[alice]), APPS, &never, now()).unwrap();
    assert_eq!(own.release, None);
    // More than one reader would release it at the first: refused for two people, a circle and the public.
    let circle = handed(3);
    for tier in [Tier::Private(&keys_of(&[bob, carol])), Tier::Circle(&circle), Tier::Public] {
        assert_eq!(seal_for(b"x", &header, &alice.key, tier, now()), Err(SendFault::Tag), "{tier:?}");
    }
    // Sealed to Bob and to Alice by name, it is still to one other person.
    assert!(seal(b"x", &header, &alice.key, &keys_of(&[bob, alice]), now()).is_ok());
    // A circle letter carrying one, made by hand, is refused.
    let circle_fp = circle_person().key.public.key.fingerprint().as_bytes().to_vec();
    let tagged = inner(&header, &[circle_fp, fingerprint(alice)], Some(&key_bytes(alice)), b"x", None).unwrap();
    let sealed = hand_made(tagged, Some(&alice.key), &keys_of(&[circle_person()]));
    assert_eq!(open(&sealed, &[], &[circle_by_key()], &keys_of(&[alice]), APPS, &never, now()), Err(Refused::BadInner));
}

#[test]
fn a_tag_or_key_of_the_wrong_shape_is_not_read() {
    let (alice, _, _) = people();
    // The fields' own rules: a tag of 32 bytes, a key of 1 to MAX_SIGNER_KEY bytes.
    let text = |s: &str| ciborium::Value::Text(s.to_owned());
    let with = |field: &str, value: ciborium::Value| {
        let map = vec![
            (text("v"), ciborium::Value::Integer(1.into())),
            (text("app"), text("note")),
            (text("id"), ciborium::Value::Bytes(vec![0; 16])),
            (text("to"), ciborium::Value::Array(vec![ciborium::Value::Bytes(fingerprint(alice))])),
            (text(field), value),
            (text("body"), ciborium::Value::Bytes(vec![])),
        ];
        let mut out = Vec::new();
        ciborium::into_writer(&ciborium::Value::Map(map), &mut out).unwrap();
        out
    };
    assert!(read_inner(&with("tag", ciborium::Value::Bytes(vec![1; 32]))).is_some());
    assert!(read_inner(&with("tag", ciborium::Value::Bytes(vec![1; 31]))).is_none());
    assert!(read_inner(&with("tag", text("x"))).is_none());
    assert!(read_inner(&with("key", ciborium::Value::Bytes(vec![1; 8]))).is_some());
    assert!(read_inner(&with("key", ciborium::Value::Bytes(vec![]))).is_none());
    assert!(read_inner(&with("key", ciborium::Value::Bytes(vec![1; MAX_SIGNER_KEY + 1]))).is_none());
}

/// GnuPG checks what `seal_for` writes for the public, and a public letter GnuPG signs (compressed, as it does) opens here. Skipped where
/// GnuPG isn't installed, except in CI on Linux.
#[test]
fn gnupg_reads_public_letters_and_public_letters_read_gnupg() {
    use std::process::Command;
    let home = std::env::temp_dir().join(format!("sneakernet-gpg-public-{}", std::process::id()));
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
    std::fs::write(home.join("alice.sec"), &alice.made.secret).unwrap();
    assert!(gpg(&["--import", &path("alice.sec")]).unwrap().status.success());

    let ours = seal_for(b"open to all", &note(), &alice.key, Tier::Public, now()).unwrap();
    std::fs::write(home.join("ours.gpg"), &ours).unwrap();
    let out = gpg(&["--decrypt", "-o", &path("ours.out"), &path("ours.gpg")]).unwrap();
    let status = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{status}");
    for line in ["[GNUPG:] GOODSIG", "[GNUPG:] VALIDSIG"] {
        assert!(status.contains(line), "{line} missing: {status}");
    }
    let (_, _, _, body) = read_inner(&std::fs::read(home.join("ours.out")).unwrap()).unwrap();
    assert_eq!(body, b"open to all");

    let theirs_inner = inner(&note(), &[fingerprint(alice)], Some(&key_bytes(alice)), b"signed by GnuPG", None).unwrap();
    std::fs::write(home.join("theirs.in"), theirs_inner).unwrap();
    let out = gpg(&["--sign", "--digest-algo", "SHA256", "-o", &path("theirs.gpg"), &path("theirs.in")]).unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let theirs = std::fs::read(home.join("theirs.gpg")).unwrap();
    let opened = open(&theirs, &[], &[], &keys_of(&[bob]), APPS, &never, now()).unwrap();
    assert_eq!((opened.body.as_slice(), opened.met, opened.via), (&b"signed by GnuPG"[..], false, Via::Public));
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_circle_key_is_never_the_senders_own() {
    let (alice, bob, _) = people();
    // Sealed by `seal_for`: refused, since the inner part would be a public letter's.
    let own = Circle::of_key(Key::unlock(&alice.made.secret, PASS).unwrap()).unwrap();
    assert_eq!(seal_for(b"x", &note(), &alice.key, Tier::Circle(&own), now()), Err(SendFault::OwnCircle));
    // Made by hand, sealed to Alice's key as a circle: a member holding it as a circle refuses it.
    let inner_bytes = inner(&note(), &[fingerprint(alice)], Some(&key_bytes(alice)), b"x", None).unwrap();
    let sealed = hand_made(inner_bytes, Some(&alice.key), &keys_of(&[alice]));
    assert_eq!(open(&sealed, std::slice::from_ref(&bob.key), &[own], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::NotAddressedToYou));
}

#[test]
fn more_negative_cases() {
    let (alice, bob, _) = people();
    // A tag on a letter only to oneself: no one else to deliver to.
    let mut header = note();
    header.tag = Some([2; 32]);
    assert_eq!(seal(b"x", &header, &alice.key, &keys_of(&[alice]), now()), Err(SendFault::Tag));
    // A public letter carrying a secret key: no signer is read from it.
    let secret_inner = inner(&note(), &[fingerprint(alice)], Some(alice.made.secret.as_bytes()), b"x", None).unwrap();
    assert_eq!(open(&hand_made_public(secret_inner, &alice.key), &[], &[], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::BadInner));
    // A carried key over the size limit isn't read as an inner part at all.
    let big = inner(&note(), &[fingerprint(alice)], Some(&vec![0x99; MAX_SIGNER_KEY + 1]), b"x", None).unwrap();
    assert_eq!(open(&hand_made_public(big, &alice.key), &[], &[], &keys_of(&[bob]), APPS, &never, now()), Err(Refused::BadInner));
}

/// The key a handed secret makes, pinned: an rPGP upgrade that read the scalar another way, or chose other KDF parameters, would strand
/// every circle made by link (found in the review of SN-10). The public point is also checked against X25519 itself.
#[test]
fn a_handed_secret_makes_a_known_key() {
    let circle = handed(0x42);
    let CirclePart::Handed(public) = &circle.part else { panic!("handed") };
    let PublicParams::ECDH(pgp::types::EcdhPublicParams::Curve25519Legacy { p, hash, alg_sym, .. }) = public.public_params() else { panic!("ecdh") };
    let mut scalar: [u8; 32] = Sha256::new().chain_update(HANDED_LABEL).chain_update([0x42; 32]).finalize().into();
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    let expected = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(scalar));
    assert_eq!(p.as_bytes(), expected.as_bytes());
    assert_eq!((*hash, *alg_sym), (HashAlgorithm::Sha256, SymmetricKeyAlgorithm::AES128));
    assert_eq!(circle.fingerprint(), KNOWN_FINGERPRINT);
}

/// The fingerprint of the key the secret of 32 bytes of 0x42 makes (version 4, made at time 0).
const KNOWN_FINGERPRINT: &str = "1F02148E885FA55E04D5316C68762CAB4273E829";

#[test]
fn a_key_too_big_to_carry_is_refused_by_the_same_rule_on_both_sides() {
    let (alice, _, _) = people();
    assert!(carriable(&key_bytes(alice)));
    // A key with more subkeys than are carried: the counting is from packet headers, so a run of subkey packets after a key shows it.
    let mut many = key_bytes(alice);
    let subkey = {
        // A copy of a subkey packet of Alice's key, appended again and again (not a valid key; the count alone refuses it).
        let tags_at = packets_of(&many);
        let (start, end) = tags_at.into_iter().find(|(tag, _, _)| *tag == crate::PUBLIC_SUBKEY).map(|(_, s, e)| (s, e)).unwrap();
        many[start..end].to_vec()
    };
    for _ in 0..MAX_CARRIED_SUBKEYS {
        many.extend_from_slice(&subkey);
    }
    assert!(!carriable(&many));
    assert!(!carriable(&vec![0; MAX_SIGNER_KEY + 1]));
}

/// Each packet of `bytes` (new-format headers with one-, two- or five-byte lengths, as rPGP writes keys): its tag, start and end.
fn packets_of(bytes: &[u8]) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let tag = bytes[at] & 0x3f;
        let (len, head) = match bytes[at + 1] {
            l @ 0..=191 => (usize::from(l), 2),
            l @ 192..=223 => (((usize::from(l) - 192) << 8) + usize::from(bytes[at + 2]) + 192, 3),
            _ => (u32::from_be_bytes(bytes[at + 2..at + 6].try_into().unwrap()) as usize, 6),
        };
        out.push((tag, at, at + head + len));
        at += head + len;
    }
    out
}
