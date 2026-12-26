//! `sn` run as a program, between stores in one process tree. Passphrases here are made-up strings; no test prints one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(unix)]

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ciborium::Value;
use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, Mailbox, MailboxKey};
use sneakernet_cli::card::{Card, CardFault, MAX_CARD};
use sneakernet_seal::Recipients;
use sneakernet_seal::envelope::{self, Header, Key};
use tempfile::TempDir;

const PASS_A: &str = "alice's made-up test passphrase";
const PASS_B: &str = "bob's made-up test passphrase!";
const PASS_C: &str = "carol's made-up test passphrase";

struct Out {
    status: i32,
    text: String,
}

/// One person: a store, a passphrase file, and a folder to work in.
struct Person {
    name: &'static str,
    home: PathBuf,
    pass_file: PathBuf,
    pass: &'static str,
    work: PathBuf,
}

struct World {
    _dir: TempDir,
    root: PathBuf,
}

impl World {
    fn new() -> World {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        World { _dir: dir, root }
    }

    fn person(&self, name: &'static str, pass: &'static str) -> Person {
        let work = self.root.join(format!("{name}-work"));
        fs::create_dir_all(&work).unwrap();
        let pass_file = self.root.join(format!("{name}.pass"));
        fs::write(&pass_file, format!("{pass}\n")).unwrap();
        Person { name, home: self.root.join(format!("{name}-home")), pass_file, pass, work }
    }
}

impl Person {
    fn run(&self, args: &[&str], stdin: &str) -> Out {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sn"))
            .args(args)
            .env("SN_HOME", &self.home)
            .current_dir(&self.work)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        // No passphrase is ever said, to anyone.
        for secret in [PASS_A, PASS_B, PASS_C] {
            assert!(!text.contains(secret), "a passphrase was printed");
        }
        Out { status: output.status.code().unwrap(), text }
    }

    fn ok(&self, args: &[&str]) -> String {
        let out = self.run(args, "");
        assert_eq!(out.status, 0, "{args:?} said: {}", out.text);
        out.text
    }

    fn pass(&self) -> &str {
        self.pass_file.to_str().unwrap()
    }

    fn id_new(&self) {
        self.ok(&["id", "new", self.name, "--passphrase-file", self.pass()]);
    }

    fn card_path(&self, contact: &str) -> PathBuf {
        self.work.join(format!("{}-for-{contact}.sncard", self.name))
    }

    fn card(&self, contact: &str) -> PathBuf {
        self.ok(&["card", contact]);
        self.card_path(contact)
    }

    fn add(&self, contact: &str, card: &Path) -> Out {
        self.run(&["contact", "add", contact, card.to_str().unwrap(), "--yes"], "")
    }

    fn send(&self, to: &[&str], stick: &Path, files: &[&Path]) -> Out {
        let mut args = vec!["send"];
        for t in to {
            args.extend(["--to", t]);
        }
        args.extend(["--on", stick.to_str().unwrap(), "--passphrase-file", self.pass()]);
        args.extend(files.iter().map(|f| f.to_str().unwrap()));
        self.run(&args, "")
    }

    fn send_drop(&self, to: &[&str], stick: &Path, files: &[&Path]) -> Out {
        let mut args = vec!["send", "--drop"];
        for t in to {
            args.extend(["--to", t]);
        }
        args.extend(["--on", stick.to_str().unwrap(), "--passphrase-file", self.pass()]);
        args.extend(files.iter().map(|f| f.to_str().unwrap()));
        self.run(&args, "")
    }

    fn take(&self, stick: &Path, extra: &[&str]) -> Out {
        let mut args = vec!["take", stick.to_str().unwrap(), "--passphrase-file", self.pass()];
        args.extend(extra);
        self.run(&args, "")
    }

    /// The files of every `received/` folder, by name.
    fn received(&self) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let Ok(days) = fs::read_dir(self.home.join("received")) else { return out };
        let mut days: Vec<_> = days.map(|e| e.unwrap().path()).collect();
        days.sort();
        for dir in days {
            let mut files: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
            files.sort();
            for f in files {
                out.push((f.file_name().unwrap().to_string_lossy().into_owned(), fs::read(&f).unwrap()));
            }
        }
        out
    }
}

fn safety_line(text: &str) -> String {
    text.lines().find(|l| l.starts_with("Safety number: ")).unwrap().to_owned()
}

/// Alice and Bob, with keys, who have traded cards.
fn pair(world: &World) -> (Person, Person) {
    let (a, b) = (world.person("alice", PASS_A), world.person("bob", PASS_B));
    a.id_new();
    b.id_new();
    let (ca, cb) = (a.card("bob"), b.card("alice"));
    let (shown_a, shown_b) = (a.add("bob", &cb), b.add("alice", &ca));
    assert_eq!((shown_a.status, shown_b.status), (0, 0), "{}{}", shown_a.text, shown_b.text);
    (a, b)
}

fn bundles(stick: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = fs::read_dir(stick.join("bundles")).map(|d| d.map(|e| e.unwrap().path()).collect()).unwrap_or_default();
    v.sort();
    v
}

#[test]
fn the_whole_way_between_two_people() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let (one, two) = (alice.work.join("note.txt"), alice.work.join("picture.bin"));
    fs::write(&one, "a few words that are not secret to the test").unwrap();
    let big: Vec<u8> = (0..70_000_u32).map(|i| (i % 251) as u8).collect();
    fs::write(&two, &big).unwrap();

    let sent = alice.send(&["bob"], &stick, &[&one, &two]);
    assert_eq!(sent.status, 0, "{}", sent.text);
    assert!(sent.text.contains("Put 1 bundle on the stick"), "{}", sent.text);
    assert!(sent.text.contains("proves"), "the first send says what a signature proves: {}", sent.text);
    assert_eq!(bundles(&stick).len(), 1);
    let again = alice.send(&["bob"], &stick, &[&one]);
    assert!(!again.text.contains("proves"), "it is said once: {}", again.text);

    let taken = bob.take(&stick, &[]);
    assert_eq!(taken.status, 0, "{}", taken.text);
    assert!(!taken.text.contains("note.txt") && !taken.text.contains("a few words"), "neither a name nor content is said: {}", taken.text);
    assert!(!sent.text.contains("note.txt") && !sent.text.contains("a few words"));
    let received = bob.received();
    assert_eq!(received.len(), 3);
    assert!(received.contains(&("note.txt".to_owned(), fs::read(&one).unwrap())));
    assert!(received.contains(&("picture.bin".to_owned(), big)));
    assert!(bundles(&stick).is_empty(), "what was taken left the stick");

    // Bob replies, and Alice takes it.
    let reply = bob.work.join("reply.txt");
    fs::write(&reply, "thank you").unwrap();
    assert_eq!(bob.send(&["alice"], &stick, &[&reply]).status, 0);
    let got = alice.take(&stick, &[]);
    assert_eq!(got.status, 0, "{}", got.text);
    assert_eq!(alice.received(), vec![("reply.txt".to_owned(), b"thank you".to_vec())]);
}

#[test]
fn one_envelope_for_each_person_and_nobody_learns_of_the_others() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let carol = world.person("carol", PASS_C);
    carol.id_new();
    let (ac, ca) = (alice.card("carol"), carol.card("alice"));
    assert_eq!(alice.add("carol", &ca).status, 0);
    assert_eq!(carol.add("alice", &ac).status, 0);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "for two").unwrap();
    let sent = alice.send(&["bob", "carol"], &stick, &[&f]);
    assert_eq!(sent.status, 0, "{}", sent.text);
    assert!(sent.text.contains("Put 2 bundles"), "{}", sent.text);
    let blobs: Vec<Vec<u8>> = bundles(&stick).iter().map(|p| fs::read(p).unwrap()).collect();
    assert_eq!(blobs.len(), 2);
    assert_ne!(blobs[0], blobs[1]);
    let b = bob.take(&stick, &["--keep"]);
    assert!(b.text.contains("1 bundle for other people was left on the stick"), "{}", b.text);
    assert_eq!(bob.received().len(), 1);
    assert_eq!(bundles(&stick).len(), 2, "--keep leaves them all");
    let c = carol.take(&stick, &[]);
    assert_eq!(c.status, 0, "{}", c.text);
    assert_eq!(carol.received().len(), 1);
    assert_eq!(bundles(&stick).len(), 1, "only Carol's own was removed");
}

#[test]
fn a_copy_put_back_is_refused_as_seen_and_a_stranger_gets_nothing() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "once").unwrap();
    assert_eq!(alice.send(&["bob"], &stick, &[&f]).status, 0);
    let path = bundles(&stick).remove(0);
    let copy = fs::read(&path).unwrap();
    let name = path.file_name().unwrap().to_owned();
    assert_eq!(bob.take(&stick, &["--keep"]).status, 0);
    assert_eq!(bob.received().len(), 1);

    // Taken once; the same bundle again is a copy.
    let second = bob.take(&stick, &["--keep"]);
    assert_eq!(second.status, 1, "{}", second.text);
    assert!(second.text.contains("opened this one before"), "{}", second.text);
    assert!(second.text.contains(name.to_str().unwrap()), "it names the file: {}", second.text);
    fs::remove_file(&path).unwrap();
    fs::write(&path, &copy).unwrap();
    let third = bob.take(&stick, &[]);
    assert_eq!(third.status, 1);
    assert_eq!(bob.received().len(), 1, "nothing was taken twice");
    assert!(path.exists(), "a refused bundle stays");

    // Someone with a key and no cards gets nothing, and the bundle stays.
    let carol = world.person("carol", PASS_C);
    carol.id_new();
    let c = carol.take(&stick, &[]);
    assert_eq!(c.status, 0, "{}", c.text);
    assert!(c.text.contains("for other people"), "{}", c.text);
    assert!(carol.received().is_empty());
    assert!(path.exists());
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// `sent` as an ordinary node hands it over (RFC 9171 §5.4): one hop counted, `[16, 0]` now `[16, 1]`, and a block that names the node put
/// before the others. Written byte by byte, so that no Bundle Protocol library of ours has a say.
fn passed_on(sent: &[u8]) -> Vec<u8> {
    let hops = [0x85, 0x0a, 0x02, 0x00, 0x00, 0x43, 0x82, 0x10, 0x00];
    let at = sent.windows(hops.len()).position(|w| w == hops).unwrap();
    let node = b"\x85\x06\x09\x00\x00\x4c\x82\x01\x69//relay1/";
    [&sent[..at], node, &hops[..8], &[1], &sent[at + hops.len()..]].concat()
}

#[test]
fn a_bundle_that_crossed_a_network_is_received_and_taken() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let (sticks, drop) = (world.root.join("stick"), world.root.join("drop"));
    let f = alice.work.join("note.txt");
    fs::write(&f, "by way of someone's relay").unwrap();
    assert_eq!(alice.send(&["bob"], &sticks, &[&f]).status, 0);
    let sent = bundles(&sticks).remove(0);

    let arrived = world.root.join("from-the-node.bin");
    let bytes = passed_on(&fs::read(&sent).unwrap());
    fs::write(&arrived, &bytes).unwrap();
    assert!(Bundle::decode(&bytes, 1 << 20).is_err(), "it isn't a folder's bundle any more");
    let receive = ["receive", arrived.to_str().unwrap(), "--into", drop.to_str().unwrap()];
    let said = bob.ok(&receive);
    assert!(said.contains("Put 1 bundle"), "{said}");
    // The very file Alice sent, name and all, and nothing of the trip.
    assert_eq!(bundles(&drop).remove(0).file_name(), sent.file_name());
    assert_eq!(fs::read(bundles(&drop).remove(0)).unwrap(), fs::read(&sent).unwrap());
    let again = bob.ok(&receive);
    assert!(again.contains("already in that folder") && again.contains("Put 0 bundles"), "{again}");

    let junk = world.root.join("junk");
    fs::write(&junk, "not a bundle").unwrap();
    let out = bob.run(&["receive", junk.to_str().unwrap(), "/nowhere/at-all", "--into", drop.to_str().unwrap()], "");
    assert_eq!(out.status, 1);
    assert!(
        out.text.contains("junk: refused. The bytes are not a bundle.") && out.text.contains("at-all: refused. There is no such file."),
        "{}",
        out.text
    );

    assert_eq!(bob.take(&drop, &[]).status, 0);
    assert_eq!(bob.received(), vec![("note.txt".to_owned(), fs::read(&f).unwrap())]);
}

#[test]
fn a_drop_bundle_is_blind_and_only_its_person_opens_it() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let f = alice.work.join("note.txt");
    fs::write(&f, "left in a drop for one person").unwrap();

    let sent = alice.send_drop(&["bob"], &stick, &[&f]);
    assert_eq!(sent.status, 0, "{}", sent.text);
    assert!(sent.text.contains("Put 1 bundle on the stick"), "{}", sent.text);
    assert!(sent.text.contains("shared drop") && sent.text.contains("only the person"), "{}", sent.text);
    assert!(!sent.text.contains("bob"), "the contact's name is not said: {}", sent.text);
    let path = bundles(&stick).remove(0);
    let bytes = fs::read(&path).unwrap();
    let bundle = Bundle::decode(&bytes, 1 << 20).unwrap();
    assert!(bundle.destination().is_blind(), "its destination is the shared drop");

    // Bob's mailbox, which a mailbox bundle for him would carry, is nowhere in the file.
    let mailboxes = fs::read_to_string(bob.home.join("mailboxes")).unwrap();
    let theirs: Mailbox = mailboxes.split_whitespace().next().unwrap().parse().unwrap();
    assert!(!contains(&bytes, theirs.to_string().as_bytes()), "the mailbox in words is on the stick");
    assert!(!contains(&bytes, theirs.to_string().trim_start_matches("dtn://sn/").as_bytes()), "the mailbox's letters are on the stick");

    let taken = bob.take(&stick, &[]);
    assert_eq!(taken.status, 0, "{}", taken.text);
    assert_eq!(bob.received(), vec![("note.txt".to_owned(), fs::read(&f).unwrap())]);
    assert!(bundles(&stick).is_empty(), "what was taken left the stick");
}

#[test]
fn others_pass_over_a_drop_bundle_with_exit_0_and_it_stays() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let f = alice.work.join("note.txt");
    fs::write(&f, "not for carol").unwrap();
    assert_eq!(alice.send_drop(&["bob"], &stick, &[&f]).status, 0);
    let path = bundles(&stick).remove(0);

    // Carol with no contacts.
    let carol = world.person("carol", PASS_C);
    carol.id_new();
    let c = carol.take(&stick, &[]);
    assert_eq!(c.status, 0, "{}", c.text);
    assert!(c.text.contains("for other people") && !c.text.contains("refused"), "{}", c.text);
    assert!(carol.received().is_empty() && path.exists());

    // Carol with Alice as a contact.
    let (ac, ca) = (alice.card("carol"), carol.card("alice"));
    assert_eq!(alice.add("carol", &ca).status, 0);
    assert_eq!(carol.add("alice", &ac).status, 0);
    let c = carol.take(&stick, &[]);
    assert_eq!(c.status, 0, "{}", c.text);
    assert!(c.text.contains("for other people") && !c.text.contains("refused"), "{}", c.text);
    assert!(carol.received().is_empty() && path.exists());

    // Bob can still take it.
    assert_eq!(bob.take(&stick, &[]).status, 0);
    assert_eq!(bob.received().len(), 1);
    assert!(!path.exists());
}

#[test]
fn a_drop_to_two_people_makes_two_bundles_each_opened_by_its_own_person() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let carol = world.person("carol", PASS_C);
    carol.id_new();
    let (ac, ca) = (alice.card("carol"), carol.card("alice"));
    assert_eq!(alice.add("carol", &ca).status, 0);
    assert_eq!(carol.add("alice", &ac).status, 0);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "for two").unwrap();
    let sent = alice.send_drop(&["bob", "carol"], &stick, &[&f]);
    assert_eq!(sent.status, 0, "{}", sent.text);
    assert!(sent.text.contains("Put 2 bundles"), "{}", sent.text);
    for p in bundles(&stick) {
        assert!(Bundle::decode(&fs::read(p).unwrap(), 1 << 20).unwrap().destination().is_blind());
    }
    let b = bob.take(&stick, &[]);
    assert_eq!(b.status, 0, "{}", b.text);
    assert!(b.text.contains("1 bundle for other people was left on the stick"), "{}", b.text);
    assert_eq!(bob.received().len(), 1);
    assert_eq!(bundles(&stick).len(), 1, "only Bob's own was removed");
    let c = carol.take(&stick, &[]);
    assert_eq!(c.status, 0, "{}", c.text);
    assert_eq!(carol.received().len(), 1);
    assert!(bundles(&stick).is_empty());
}

#[test]
fn a_copy_of_a_drop_bundle_is_refused_as_seen() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "once").unwrap();
    assert_eq!(alice.send_drop(&["bob"], &stick, &[&f]).status, 0);
    let path = bundles(&stick).remove(0);
    let copy = fs::read(&path).unwrap();
    assert_eq!(bob.take(&stick, &[]).status, 0);
    fs::write(&path, &copy).unwrap();
    let second = bob.take(&stick, &[]);
    assert_eq!(second.status, 1, "{}", second.text);
    assert!(second.text.contains("opened this one before"), "{}", second.text);
    assert_eq!(bob.received().len(), 1, "nothing was taken twice");
    assert!(path.exists(), "a refused bundle stays");
}

#[test]
fn a_drop_bundle_that_opens_from_someone_who_isnt_a_contact_is_refused() {
    let world = World::new();
    let (alice, bob) = (world.person("alice", PASS_A), world.person("bob", PASS_B));
    let carol = world.person("carol", PASS_C);
    for p in [&alice, &bob, &carol] {
        p.id_new();
    }
    // Alice knows Bob, but Bob knows only Carol.
    alice.card("bob");
    let for_alice = bob.card("alice");
    assert_eq!(alice.add("bob", &for_alice).status, 0);
    bob.card("carol");
    let for_bob = carol.card("bob");
    assert_eq!(bob.add("carol", &for_bob).status, 0);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "from a stranger").unwrap();
    assert_eq!(alice.send_drop(&["bob"], &stick, &[&f]).status, 0);
    let taken = bob.take(&stick, &[]);
    assert_eq!(taken.status, 1, "{}", taken.text);
    assert!(taken.text.contains("refused"), "{}", taken.text);
    assert!(bob.received().is_empty());
    assert_eq!(bundles(&stick).len(), 1, "a refused bundle stays");
}

#[test]
fn the_safety_number_is_the_same_on_both_sides_and_changes_with_a_key_or_a_mailbox() {
    let world = World::new();
    let (alice, bob) = (world.person("alice", PASS_A), world.person("bob", PASS_B));
    alice.id_new();
    bob.id_new();
    let (ca, cb) = (alice.card("bob"), bob.card("alice"));
    let line_a = safety_line(&alice.add("bob", &cb).text);
    let line_b = safety_line(&bob.run(&["contact", "add", "alice", ca.to_str().unwrap()], "no\n").text);
    assert_eq!(line_a, line_b);

    // Bob looks at cards that were changed on the way, and says no to each, so none is saved.
    let peek = |card: &Path| bob.run(&["contact", "add", "alice", card.to_str().unwrap()], "no\n");
    let mut card = Card::decode(&fs::read(&ca).unwrap()).unwrap();
    card.mailbox = Mailbox::random().unwrap();
    let swapped = bob.work.join("swapped.sncard");
    fs::write(&swapped, card.encode()).unwrap();
    let seen = peek(&swapped);
    assert_ne!(safety_line(&seen.text), line_a, "a swapped mailbox changes the number");

    let mallory = world.person("mallory", "mallory's made-up passphrase!!");
    mallory.id_new();
    let cm = mallory.card("bob");
    let mut forged = Card::decode(&fs::read(&ca).unwrap()).unwrap();
    forged.key = Card::decode(&fs::read(&cm).unwrap()).unwrap().key;
    let forged_path = bob.work.join("forged.sncard");
    fs::write(&forged_path, forged.encode()).unwrap();
    let seen = peek(&forged_path);
    assert_ne!(safety_line(&seen.text), line_a, "a swapped key changes the number");
    assert_eq!(safety_line(&peek(&ca).text), line_a, "the real card still gives the same number");
}

#[test]
fn contact_add_asks_and_only_yes_saves() {
    let world = World::new();
    let (alice, bob) = (world.person("alice", PASS_A), world.person("bob", PASS_B));
    alice.id_new();
    bob.id_new();
    let (_ca, cb) = (alice.card("bob"), bob.card("alice"));
    let args = ["contact", "add", "bob", cb.to_str().unwrap()];
    let no = alice.run(&args, "no\n");
    assert_eq!(no.status, 1, "{}", no.text);
    assert!(no.text.contains("Is the same number on both screens? (yes or no)"));
    assert!(no.text.contains("Not yet post-quantum."));
    assert!(alice.ok(&["contacts"]).contains("no contacts"));
    let nothing = alice.run(&args, "");
    assert_eq!(nothing.status, 1, "an empty answer is no");
    let yes = alice.run(&args, "yes\n");
    assert_eq!(yes.status, 0, "{}", yes.text);
    let list = alice.ok(&["contacts"]);
    assert!(list.contains("bob") && list.contains("Not yet post-quantum."), "{list}");
}

#[test]
fn a_contact_cant_be_added_without_ones_own_card_for_them() {
    let world = World::new();
    let (alice, bob) = (world.person("alice", PASS_A), world.person("bob", PASS_B));
    alice.id_new();
    bob.id_new();
    let cb = bob.card("alice");
    let out = alice.add("bob", &cb);
    assert_eq!(out.status, 1);
    assert!(out.text.contains("Make your card for them first: sn card bob"), "{}", out.text);
    // Nor your own card, nor a bad name, nor without a key.
    let me = alice.card("bob");
    assert!(alice.add("bob", &me).text.contains("your own key"));
    let nobody = world.person("nobody", PASS_C);
    assert!(nobody.run(&["card", "bob"], "").text.contains("sn id new"));
}

#[test]
fn a_second_card_for_the_same_contact_makes_a_new_mailbox() {
    let world = World::new();
    let alice = world.person("alice", PASS_A);
    alice.id_new();
    let first = alice.card("bob");
    let first_card = Card::decode(&fs::read(&first).unwrap()).unwrap();
    let again = alice.run(&["card", "bob"], "");
    assert_eq!(again.status, 1, "an existing card is never overwritten: {}", again.text);
    fs::rename(&first, alice.work.join("old.sncard")).unwrap();
    let second = alice.run(&["card", "bob"], "");
    assert_eq!(second.status, 0, "{}", second.text);
    assert!(second.text.contains("old one still works") || second.text.contains("mailbox on the old card still works"), "{}", second.text);
    let second_card = Card::decode(&fs::read(alice.card_path("bob")).unwrap()).unwrap();
    assert_ne!(first_card.mailbox, second_card.mailbox);
    let lines = fs::read_to_string(alice.home.join("mailboxes")).unwrap();
    assert_eq!(lines.lines().count(), 2);
    // Each card's mailbox is made from a key kept beside it, with no contact name, so a node can be shown it is hers (SPEC §2.1).
    let keys: Vec<MailboxKey> = fs::read_to_string(alice.home.join("mailbox-keys")).unwrap().lines().map(|l| l.parse().unwrap()).collect();
    assert_eq!(keys.iter().map(MailboxKey::mailbox).collect::<Vec<_>>(), vec![first_card.mailbox, second_card.mailbox]);
}

/// Seals a body of files to Bob as Alice, with hostile names, and puts it on a stick.
fn forge(alice: &Person, bob: &Person, stick: &Path, files: &[(&str, &[u8])]) {
    let key = Key::unlock(&fs::read_to_string(alice.home.join("me.key")).unwrap(), alice.pass).unwrap();
    let card = Card::decode(&fs::read(alice.home.join("contacts/bob.sncard")).unwrap()).unwrap();
    let to = Recipients::parse_binary(&card.key).unwrap();
    let text = |s: &str| Value::Text(s.to_owned());
    let list = files.iter().map(|(n, d)| Value::Map(vec![(text("name"), text(n)), (text("data"), Value::Bytes(d.to_vec()))])).collect();
    let mut body = Vec::new();
    ciborium::into_writer(&Value::Array(list), &mut body).unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
    let sealed = envelope::seal(&body, &Header::new("files").unwrap(), &key, &to, now).unwrap();
    let bundle = Bundle::new(&card.mailbox, sealed, DEFAULT_LIFETIME, true).unwrap();
    sneakernet_folder::put(stick, &bundle).unwrap();
    let _ = bob;
}

#[test]
fn received_names_are_cleaned_and_never_overwrite() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    forge(
        &alice,
        &bob,
        &stick,
        &[
            ("../x", b"1"),
            (".hidden", b"2"),
            ("a\u{1}b\u{7}c.txt", b"3"),
            ("same.txt", b"4"),
            ("same.txt", b"5"),
            ("..\\..\\win.txt", b"6"),
            ("/etc/passwd", b"7"),
            ("..", b"8"),
        ],
    );
    let out = bob.take(&stick, &[]);
    assert_eq!(out.status, 0, "{}", out.text);
    let mut names: Vec<String> = bob.received().into_iter().map(|(n, _)| n).collect();
    names.sort();
    assert_eq!(names, ["abc.txt", "file", "hidden", "passwd", "same (2).txt", "same.txt", "win.txt", "x"]);
    let both: Vec<_> = bob.received().into_iter().filter(|(n, _)| n.starts_with("same")).collect();
    assert_eq!(both.len(), 2);
    // Nothing was written outside the received folder.
    assert!(!world.root.join("x").exists() && !bob.home.join("x").exists() && !bob.home.join("received/x").exists());
}

#[test]
fn what_is_kept_is_private_and_a_key_is_made_once() {
    use std::os::unix::fs::PermissionsExt as _;
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "x").unwrap();
    alice.send(&["bob"], &stick, &[&f]);
    bob.take(&stick, &[]);
    for p in [&alice, &bob] {
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&p.home), 0o700);
        assert_eq!(mode(&p.home.join("me.key")), 0o600);
        assert_eq!(mode(&p.home.join("contacts")), 0o700);
        assert_eq!(mode(&p.home.join("mailboxes")), 0o600);
        assert_eq!(mode(&p.home.join("mailbox-keys")), 0o600);
        let other = if p.name == "alice" { "bob" } else { "alice" };
        assert_eq!(mode(&p.home.join(format!("contacts/{other}.sncard"))), 0o600);
    }
    assert_eq!(fs::metadata(bob.home.join("seen")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(bob.home.join("received")).unwrap().permissions().mode() & 0o777, 0o700);
    let again = alice.run(&["id", "new", "alice", "--passphrase-file", alice.pass()], "");
    assert_eq!(again.status, 1);
    assert!(again.text.contains("already have a key"));
    assert!(fs::read_dir(&alice.home).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().ends_with(".tmp")), "no temporary file is left");
}

#[test]
fn refusals_say_what_to_do_and_usage_mistakes_are_2() {
    let world = World::new();
    let alice = world.person("alice", PASS_A);
    // A passphrase that is too short.
    let short = world.root.join("short.pass");
    fs::write(&short, "short\n").unwrap();
    let out = alice.run(&["id", "new", "alice", "--passphrase-file", short.to_str().unwrap()], "");
    assert_eq!(out.status, 1);
    assert!(out.text.contains("at least"), "{}", out.text);
    assert!(!alice.home.join("me.key").exists());
    alice.id_new();
    // A wrong passphrase.
    let wrong = world.person("wrong", PASS_C);
    let (stick, f) = (world.root.join("stick"), alice.work.join("x"));
    fs::write(&f, "x").unwrap();
    let bad = alice.run(&["send", "--to", "bob", "--on", stick.to_str().unwrap(), "--passphrase-file", wrong.pass(), f.to_str().unwrap()], "");
    assert_eq!(bad.status, 1);
    assert!(bad.text.contains("no contact called bob"), "{}", bad.text);
    assert_eq!(alice.run(&["frobnicate"], "").status, 2);
    assert_eq!(alice.run(&["card"], "").status, 2);
    assert_eq!(alice.run(&["send", "--on", "x", "f"], "").status, 2);
    assert_eq!(alice.run(&["card", "Bad Name"], "").status, 1);
    assert_eq!(alice.run(&["--version"], "").status, 0);
}

#[test]
fn a_wrong_passphrase_opens_nothing_and_sends_nothing() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let stick = world.root.join("stick");
    let f = alice.work.join("x.txt");
    fs::write(&f, "x").unwrap();
    let wrong = world.root.join("wrong.pass");
    fs::write(&wrong, "this is not alice's passphrase\n").unwrap();
    let out =
        alice.run(&["send", "--to", "bob", "--on", stick.to_str().unwrap(), "--passphrase-file", wrong.to_str().unwrap(), f.to_str().unwrap()], "");
    assert_eq!(out.status, 1);
    assert!(out.text.contains("doesn't unlock"), "{}", out.text);
    assert!(bundles(&stick).is_empty());
    assert_eq!(alice.send(&["bob"], &stick, &[&f]).status, 0);
    let out = bob.run(&["take", stick.to_str().unwrap(), "--passphrase-file", wrong.to_str().unwrap()], "");
    assert_eq!(out.status, 1);
    assert_eq!(bundles(&stick).len(), 1);
}

#[test]
fn cards_round_trip_and_every_refusal_is_one() {
    let world = World::new();
    let alice = world.person("alice", PASS_A);
    alice.id_new();
    let path = alice.card("bob");
    let bytes = fs::read(&path).unwrap();
    let card = Card::decode(&bytes).unwrap();
    assert_eq!(card.name, "alice");
    assert_eq!(card.encode(), bytes, "one way to write it");

    let with = |f: &dyn Fn(&mut Card)| {
        let mut c = card.clone();
        f(&mut c);
        Card::decode(&c.encode())
    };
    assert_eq!(with(&|c| c.name = String::new()), Err(CardFault::BadName));
    assert_eq!(with(&|c| c.name = "a".repeat(65)), Err(CardFault::BadName));
    assert_eq!(with(&|c| c.name = "line\nbreak".to_owned()), Err(CardFault::BadName));
    assert_eq!(with(&|c| c.name = "x\u{202e}y".to_owned()), Err(CardFault::BadName));
    assert_eq!(with(&|c| c.mailbox = Mailbox::BLIND), Err(CardFault::BlindMailbox));
    assert!(matches!(with(&|c| c.key = vec![1, 2, 3]), Err(CardFault::BadKey(_))));
    assert!(matches!(with(&|c| c.key = Vec::new()), Err(CardFault::BadKey(_))));
    assert_eq!(with(&|c| c.key = vec![0; MAX_CARD]), Err(CardFault::TooBig));

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(Card::decode(&trailing), Err(CardFault::Trailing));
    // The same map written with an indefinite length is valid CBOR, and still not the card.
    let mut indefinite = bytes.clone();
    assert_eq!(indefinite[0], 0xa4);
    indefinite[0] = 0xbf;
    indefinite.push(0xff);
    assert_eq!(Card::decode(&indefinite), Err(CardFault::NotCanonical));
    assert_eq!(Card::decode(&bytes[..bytes.len() - 1]), Err(CardFault::NotACard));
    assert_eq!(Card::decode(b""), Err(CardFault::NotACard));

    let value = |entries: Vec<(&str, Value)>| {
        let mut out = Vec::new();
        ciborium::into_writer(&Value::Map(entries.into_iter().map(|(k, v)| (Value::Text(k.to_owned()), v)).collect()), &mut out).unwrap();
        out
    };
    let (name, mailbox, key) = (Value::Text("alice".to_owned()), Value::Text(card.mailbox.to_string()), Value::Bytes(card.key.clone()));
    let v1 = || Value::Integer(1.into());
    assert!(Card::decode(&value(vec![("v", v1()), ("name", name.clone()), ("mailbox", mailbox.clone()), ("key", key.clone())])).is_ok());
    assert_eq!(
        Card::decode(&value(vec![("v", Value::Integer(2.into())), ("name", name.clone()), ("mailbox", mailbox.clone()), ("key", key.clone())])),
        Err(CardFault::NotACard)
    );
    assert_eq!(
        Card::decode(&value(vec![("name", name.clone()), ("v", v1()), ("mailbox", mailbox.clone()), ("key", key.clone())])),
        Err(CardFault::NotACard)
    );
    assert_eq!(
        Card::decode(&value(vec![("v", v1()), ("name", name.clone()), ("mailbox", mailbox.clone()), ("key", key.clone()), ("extra", v1())])),
        Err(CardFault::NotACard)
    );
    assert_eq!(
        Card::decode(&value(vec![("v", v1()), ("name", name.clone()), ("mailbox", Value::Text("dtn://sn/short".to_owned())), ("key", key.clone())])),
        Err(CardFault::BadMailbox)
    );
    assert_eq!(
        Card::decode(&value(vec![("v", v1()), ("name", Value::Bytes(vec![1])), ("mailbox", mailbox), ("key", key)])),
        Err(CardFault::NotACard)
    );
}

#[test]
fn a_bad_card_file_is_refused_in_words() {
    let world = World::new();
    let alice = world.person("alice", PASS_A);
    alice.id_new();
    alice.card("bob");
    let junk = alice.work.join("junk.sncard");
    fs::write(&junk, b"not a card at all").unwrap();
    let out = alice.add("bob", &junk);
    assert_eq!(out.status, 1);
    assert!(out.text.contains("isn't a Sneakernet card"), "{}", out.text);
    let big = alice.work.join("big.sncard");
    fs::write(&big, vec![0_u8; MAX_CARD + 5]).unwrap();
    assert!(alice.add("bob", &big).text.contains("larger than a card"));
    assert!(alice.add("bob", &alice.work.join("missing.sncard")).text.contains("There is no file"));
    assert!(alice.ok(&["contacts"]).contains("no contacts"));
}

#[test]
fn a_key_that_cant_be_sealed_to_is_refused_in_the_seal_crates_words() {
    // An RSA key can't be among nine alike packets. Made here with rPGP, never kept.
    use pgp::composed::{ArmorOptions, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder};
    use pgp::types::KeyVersion;
    let mut sub = SubkeyParamsBuilder::default();
    sub.version(KeyVersion::V4).key_type(KeyType::Rsa(2048)).can_sign(false).can_encrypt(EncryptionCaps::All);
    let mut params = SecretKeyParamsBuilder::default();
    params.version(KeyVersion::V4).key_type(KeyType::Ed25519Legacy).can_certify(true).can_sign(true).primary_user_id("rsa one".to_owned());
    params.subkeys(vec![sub.build().unwrap()]);
    let key = params.build().unwrap().generate(rand08::rngs::OsRng).unwrap();
    let armoured = SignedPublicKey::from(key).to_armored_string(ArmorOptions::default()).unwrap();
    let binary = Recipients::parse(armoured.as_bytes()).unwrap().keys()[0].to_bytes().unwrap();

    let world = World::new();
    let alice = world.person("alice", PASS_A);
    alice.id_new();
    alice.card("bob");
    let mailbox = Mailbox::random().unwrap();
    let card = Card { name: "rsa".to_owned(), mailbox, key: binary };
    let path = alice.work.join("rsa.sncard");
    fs::write(&path, card.encode()).unwrap();
    let out = alice.add("bob", &path);
    assert_eq!(out.status, 1, "{}", out.text);
    assert!(out.text.contains("Curve25519"), "{}", out.text);
    assert!(alice.ok(&["contacts"]).contains("no contacts"));
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// `sn qr` (SN-2a): a bundle or a card as QR codes and paper, and back.

fn pngs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    v.sort();
    v
}

/// Alice sends Bob a small file onto a stick; returns the stick's one bundle.
fn small_bundle(world: &World, alice: &Person, text: &str) -> PathBuf {
    let stick = world.root.join(format!("stick-{}", alice.work.read_dir().unwrap().count()));
    let f = alice.work.join(format!("note-{}.txt", text.len()));
    fs::write(&f, text).unwrap();
    let sent = alice.send(&["bob"], &stick, &[&f]);
    assert_eq!(sent.status, 0, "{}", sent.text);
    bundles(&stick).remove(0)
}

#[test]
fn a_bundle_goes_by_qr_pictures_and_comes_out_the_other_end() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let bundle = small_bundle(&world, &alice, "some words that are made up for the test");
    let set = world.root.join("set");
    let written = alice.run(&["qr", "write", bundle.to_str().unwrap(), set.to_str().unwrap()], "");
    assert_eq!(written.status, 0, "{}", written.text);
    assert!(written.text.contains("frames") && written.text.contains("pages"), "{}", written.text);
    let frames = pngs(&set.join("frames"));
    assert!(frames.len() >= 2 && frames.len().is_multiple_of(2), "the pure parts and as many again: {}", frames.len());
    assert_eq!(frames[0].file_name().unwrap(), "0001.png");
    assert!(set.join("pages.pdf").metadata().unwrap().len() > 1000 && fs::read(set.join("pages.pdf")).unwrap().starts_with(b"%PDF-1.4"));
    let words = fs::read_to_string(set.join("pages.txt")).unwrap();
    assert!(words.starts_with("ur:sn-bundle/1-"), "{}", &words[..40.min(words.len())]);
    // A folder with something in it is not written into.
    let again = alice.run(&["qr", "write", bundle.to_str().unwrap(), set.to_str().unwrap()], "");
    assert_eq!(again.status, 1);
    assert!(again.text.contains("isn't empty"), "{}", again.text);

    // Bob reads the pictures into a folder, and takes from it.
    let drop = world.root.join("bobs-drop");
    let read = bob.run(&["qr", "read", set.join("frames").to_str().unwrap(), "--into", drop.to_str().unwrap()], "");
    assert_eq!(read.status, 0, "{}", read.text);
    assert!(read.text.contains("sn take"), "it says what to do next: {}", read.text);
    assert_eq!(bundles(&drop).len(), 1);
    assert_eq!(fs::read(&bundles(&drop)[0]).unwrap(), fs::read(&bundle).unwrap(), "the bundle came out as it went in");
    assert_eq!(bob.take(&drop, &[]).status, 0);
    assert_eq!(bob.received().len(), 1);
    // The same again puts nothing twice.
    let twice = bob.run(&["qr", "read", set.join("frames").to_str().unwrap(), "--into", drop.to_str().unwrap()], "");
    assert_eq!(twice.status, 0, "{}", twice.text);
}

#[test]
fn a_bundle_goes_by_typed_words_too() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    let bundle = small_bundle(&world, &alice, "typed in by hand, in this made-up test");
    let set = world.root.join("set");
    assert_eq!(alice.run(&["qr", "write", bundle.to_str().unwrap(), set.to_str().unwrap()], "").status, 0);
    // The words, in the wrong case with extra spaces, as someone typing might leave them.
    let typed = world.root.join("typed.txt");
    let sloppy = fs::read_to_string(set.join("pages.txt")).unwrap().to_uppercase().replace(' ', "  ");
    fs::write(&typed, sloppy).unwrap();
    let drop = world.root.join("bobs-drop");
    let read = bob.run(&["qr", "read", "--typed", typed.to_str().unwrap(), "--into", drop.to_str().unwrap()], "");
    assert_eq!(read.status, 0, "{}", read.text);
    assert_eq!(fs::read(&bundles(&drop)[0]).unwrap(), fs::read(&bundle).unwrap());
    assert_eq!(bob.take(&drop, &[]).status, 0);
    assert_eq!(bob.received().len(), 1);

    // One wrong word is refused by name.
    let words = fs::read_to_string(set.join("pages.txt")).unwrap();
    let mut tokens: Vec<&str> = words.split(' ').collect();
    tokens[12] = "abcd";
    fs::write(&typed, tokens.join(" ")).unwrap();
    let bad = bob.run(&["qr", "read", "--typed", typed.to_str().unwrap(), "--into", world.root.join("elsewhere").to_str().unwrap()], "");
    assert_eq!(bad.status, 1);
    assert!(bad.text.contains("word 12, 'abcd', isn't a Bytewords word"), "{}", bad.text);
    assert!(!world.root.join("elsewhere").exists());
}

#[test]
fn part_of_a_message_says_how_far_along_and_exits_one() {
    let world = World::new();
    let (alice, bob) = pair(&world);
    // A long enough note that a bundle takes several parts.
    let bundle = small_bundle(&world, &alice, &"made up words for the test. ".repeat(80));
    let set = world.root.join("set");
    assert_eq!(alice.run(&["qr", "write", bundle.to_str().unwrap(), set.to_str().unwrap()], "").status, 0);
    let frames = pngs(&set.join("frames"));
    assert!(frames.len() >= 6, "{}", frames.len());
    let part = world.root.join("part");
    fs::create_dir_all(&part).unwrap();
    fs::copy(&frames[0], part.join("0001.png")).unwrap();
    let out = bob.run(&["qr", "read", part.to_str().unwrap(), "--into", world.root.join("drop").to_str().unwrap()], "");
    assert_eq!(out.status, 1, "{}", out.text);
    assert!(out.text.contains("Not enough yet") && out.text.contains("more parts are needed"), "{}", out.text);
    assert!(!world.root.join("drop").exists(), "nothing was put anywhere");

    // Two different messages are not mixed.
    let other = small_bundle(&world, &alice, &"other made up words for the test. ".repeat(80));
    let set2 = world.root.join("set2");
    assert_eq!(alice.run(&["qr", "write", other.to_str().unwrap(), set2.to_str().unwrap()], "").status, 0);
    fs::copy(pngs(&set2.join("frames"))[1].as_path(), part.join("0002.png")).unwrap();
    let mixed = bob.run(&["qr", "read", part.to_str().unwrap(), "--into", world.root.join("drop").to_str().unwrap()], "");
    assert_eq!(mixed.status, 1, "{}", mixed.text);
    assert!(mixed.text.contains("different message"), "{}", mixed.text);
    // And what isn't a picture is said, not trusted.
    fs::write(part.join("0003.png"), b"not a picture").unwrap();
    let junk = bob.run(&["qr", "read", part.join("0003.png").to_str().unwrap(), "--into", world.root.join("drop").to_str().unwrap()], "");
    assert_eq!(junk.status, 1, "{}", junk.text);
    assert!(junk.text.contains("couldn't be read as pictures"), "{}", junk.text);
}

#[test]
fn a_bundle_too_big_for_codes_is_refused_with_a_sentence() {
    let world = World::new();
    let (alice, _bob) = pair(&world);
    let stick = world.root.join("stick");
    let big = alice.work.join("big.bin");
    fs::write(&big, (0..70_000_u32).map(|i| (i % 251) as u8).collect::<Vec<u8>>()).unwrap();
    assert_eq!(alice.send(&["bob"], &stick, &[&big]).status, 0);
    let bundle = bundles(&stick).remove(0);
    let out = alice.run(&["qr", "write", bundle.to_str().unwrap(), world.root.join("set").to_str().unwrap()], "");
    assert_eq!(out.status, 1, "{}", out.text);
    assert!(out.text.contains("too big") || out.text.contains("larger than this link allows"), "{}", out.text);
    assert!(!world.root.join("set").exists());
    // Neither a bundle nor a card by its name.
    let note = alice.work.join("note.txt");
    fs::write(&note, "x").unwrap();
    let wrong = alice.run(&["qr", "write", note.to_str().unwrap(), world.root.join("set").to_str().unwrap()], "");
    assert_eq!(wrong.status, 1);
    assert!(wrong.text.contains("isn't a bundle or a contact card"), "{}", wrong.text);
}

#[test]
fn a_card_goes_by_qr_and_is_added_as_a_contact() {
    let world = World::new();
    let (alice, bob) = (world.person("alice", PASS_A), world.person("bob", PASS_B));
    alice.id_new();
    bob.id_new();
    // Alice makes her card for Bob, and writes it as codes as well.
    let set = world.root.join("alices-card");
    let made = alice.run(&["card", "bob", "--qr", set.to_str().unwrap()], "");
    assert_eq!(made.status, 0, "{}", made.text);
    assert!(alice.card_path("bob").exists(), "the card file is made as before");
    assert!(pngs(&set.join("frames")).len() >= 2 && set.join("pages.pdf").exists() && set.join("pages.txt").exists());
    assert!(fs::read_to_string(set.join("pages.txt")).unwrap().starts_with("ur:sn-card/"));
    // A folder that can't be written is refused before the card is made.
    let refused = alice.run(&["card", "carol", "--qr", set.to_str().unwrap()], "");
    assert_eq!(refused.status, 1, "{}", refused.text);
    assert!(!alice.card_path("carol").exists());

    // Bob reads the codes into a card here, and adds Alice from it.
    let theirs = bob.card("alice");
    let read = bob.run(&["qr", "read", set.join("frames").to_str().unwrap()], "");
    assert_eq!(read.status, 0, "{}", read.text);
    let saved = bob.work.join("alice.sncard");
    assert_eq!(fs::read(&saved).unwrap(), fs::read(alice.card_path("bob")).unwrap(), "the card came out as it went in");
    assert!(read.text.contains("sn contact add"), "{}", read.text);
    let added = bob.add("alice", &saved);
    assert_eq!(added.status, 0, "{}", added.text);
    // Reading it again never overwrites.
    let again = bob.run(&["qr", "read", set.join("frames").to_str().unwrap()], "");
    assert_eq!(again.status, 1);
    assert!(again.text.contains("nothing is overwritten"), "{}", again.text);
    // And Alice adds Bob from his plain file, so both ways still work.
    assert_eq!(alice.add("bob", &theirs).status, 0);
}

#[test]
fn show_says_what_to_do_plays_a_frame_and_stops_on_enter() {
    let world = World::new();
    let (alice, _bob) = pair(&world);
    let bundle = small_bundle(&world, &alice, "shown in a terminal, made up for the test");
    // Input that ends at once is the same as Enter: it plays the first frame and stops.
    let out = alice.run(&["qr", "show", bundle.to_str().unwrap()], "\n");
    assert_eq!(out.status, 0, "{}", out.text);
    assert!(out.text.starts_with("Point the other machine's camera at this, or photograph it.\n"), "{}", out.text);
    assert!(out.text.contains('\u{2588}') || out.text.contains('\u{2580}') || out.text.contains('\u{2584}'), "half blocks are drawn");
    assert!(out.text.contains("Press Enter to stop") && out.text.trim_end().ends_with("Stopped."), "{}", out.text);
}
