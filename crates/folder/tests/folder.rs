#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, FOLDER_CAP, Mailbox};
use sneakernet_folder::{FolderError, README, Skipped, put, take};

/// A folder of its own under the system's temporary one, removed when dropped. (No `tempfile`: this suite adds no crates it can do without.)
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).unwrap();
        let name = format!("sneakernet-test-{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        Scratch(path)
    }
    fn stick(&self) -> PathBuf {
        self.0.join("stick")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bundle(payload: &[u8]) -> Bundle {
    Bundle::new(&Mailbox::random().unwrap(), payload.to_vec(), DEFAULT_LIFETIME, true).unwrap()
}

fn skipped(list: &[Skipped], name: &str) -> String {
    list.iter().find(|s| s.name == name).unwrap_or_else(|| panic!("{name} is not among {list:?}")).why.clone()
}

fn sha256_of(path: &Path) -> String {
    let out = Command::new("sha256sum").arg(path).output().unwrap();
    String::from_utf8(out.stdout).unwrap().split_whitespace().next().unwrap().to_owned()
}

#[test]
fn put_then_take_round_trips() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let (a, b) = (bundle(b"first"), bundle(b"second"));
    let path_a = put(&dir, &a).unwrap();
    let path_b = put(&dir, &b).unwrap();
    assert_ne!(path_a, path_b);

    let (taken, skipped) = take(&dir, FOLDER_CAP).unwrap();
    assert!(skipped.is_empty(), "{skipped:?}");
    assert_eq!(taken.len(), 2);
    for (path, found) in &taken {
        let original = if *path == path_a { &a } else { &b };
        assert_eq!(found, original);
    }
}

#[test]
fn files_are_named_for_their_sha256_and_the_folder_has_its_readme() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let path = put(&dir, &bundle(b"x")).unwrap();
    assert_eq!(path.parent().unwrap(), dir.join("bundles"));
    let name = path.file_name().unwrap().to_str().unwrap();
    assert_eq!(name, format!("{}.bundle", sha256_of(&path)));
    assert_eq!(fs::read_to_string(dir.join("README.txt")).unwrap(), README);
    // Nothing else is in the folder.
    let mut names: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["README.txt", "bundles"]);
}

#[test]
fn the_readme_is_plain_and_says_what_matters() {
    assert!(README.is_ascii());
    for words in ["Sneakernet", "encrypted", "safe to copy", "`sn`"] {
        assert!(README.contains(words), "{words}");
    }
}

#[test]
fn put_never_overwrites() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let one = bundle(b"one");
    let path = put(&dir, &one).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(matches!(put(&dir, &one), Err(FolderError::AlreadyThere)));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn put_leaves_an_existing_readme_alone() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("README.txt"), "mine").unwrap();
    put(&dir, &bundle(b"x")).unwrap();
    assert_eq!(fs::read_to_string(dir.join("README.txt")).unwrap(), "mine");
}

#[test]
fn put_does_not_follow_a_link_in_place_of_the_folder() {
    let scratch = Scratch::new();
    let real = scratch.0.join("elsewhere");
    fs::create_dir(&real).unwrap();
    let dir = scratch.stick();
    std::os::unix::fs::symlink(&real, &dir).unwrap();
    assert!(matches!(put(&dir, &bundle(b"x")), Err(FolderError::NotAFolder(_))));
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
}

#[test]
fn put_does_not_write_through_a_link_in_place_of_bundles() {
    let scratch = Scratch::new();
    let real = scratch.0.join("elsewhere");
    fs::create_dir(&real).unwrap();
    let dir = scratch.stick();
    fs::create_dir(&dir).unwrap();
    std::os::unix::fs::symlink(&real, dir.join("bundles")).unwrap();
    assert!(matches!(put(&dir, &bundle(b"x")), Err(FolderError::NotAFolder(_))));
    assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
}

#[test]
fn take_from_a_folder_with_no_bundles_is_empty() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    fs::create_dir(&dir).unwrap();
    let (taken, skipped) = take(&dir, FOLDER_CAP).unwrap();
    assert!(taken.is_empty() && skipped.is_empty());
}

#[test]
fn take_from_something_that_is_not_a_folder_is_an_error() {
    let scratch = Scratch::new();
    assert!(matches!(take(&scratch.stick(), FOLDER_CAP), Err(FolderError::NotAFolder(_))));
    let file = scratch.0.join("file");
    fs::write(&file, "x").unwrap();
    assert!(matches!(take(&file, FOLDER_CAP), Err(FolderError::NotAFolder(_))));
}

#[test]
fn links_fifos_folders_and_the_rest_are_skipped_and_named() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let good = put(&dir, &bundle(b"good")).unwrap();
    let good_name = good.file_name().unwrap().to_str().unwrap().to_owned();
    let bundles = dir.join("bundles");

    // A link to a good bundle, named like one.
    let link_name = format!("{}.bundle", "1".repeat(64));
    std::os::unix::fs::symlink(&good, bundles.join(&link_name)).unwrap();
    // A link to something outside.
    let outside = scratch.0.join("outside.bundle");
    fs::write(&outside, b"x").unwrap();
    let outside_link = format!("{}.bundle", "2".repeat(64));
    std::os::unix::fs::symlink(&outside, bundles.join(&outside_link)).unwrap();
    // A FIFO: opening it for reading would wait for ever.
    let fifo = format!("{}.bundle", "3".repeat(64));
    assert!(Command::new("mkfifo").arg(bundles.join(&fifo)).status().unwrap().success());
    // A folder.
    let folder = format!("{}.bundle", "4".repeat(64));
    fs::create_dir(bundles.join(&folder)).unwrap();
    // A good bundle under the wrong name.
    let renamed = format!("{}.bundle", "5".repeat(64));
    fs::copy(&good, bundles.join(&renamed)).unwrap();
    // A file that isn't a bundle, under the right name for what it holds.
    let junk = b"this is not a bundle".to_vec();
    let junk_hash = {
        let path = scratch.0.join("junk");
        fs::write(&path, &junk).unwrap();
        sha256_of(&path)
    };
    let junk_name = format!("{junk_hash}.bundle");
    fs::write(bundles.join(&junk_name), &junk).unwrap();
    // Names that aren't bundle names at all.
    fs::write(bundles.join("notes.txt"), "hello").unwrap();
    fs::write(bundles.join(".hidden"), "hello").unwrap();
    fs::write(bundles.join("empty.bundle"), "").unwrap();

    let (taken, list) = take(&dir, FOLDER_CAP).unwrap();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].0, good);
    let mut named: Vec<_> = list.iter().map(|s| s.name.clone()).collect();
    named.sort();
    let mut expected = vec![
        link_name.clone(),
        outside_link.clone(),
        fifo.clone(),
        folder.clone(),
        renamed.clone(),
        junk_name.clone(),
        "notes.txt".to_owned(),
        ".hidden".to_owned(),
        "empty.bundle".to_owned(),
    ];
    expected.sort();
    assert_eq!(named, expected);
    assert!(!named.contains(&good_name));

    assert!(skipped(&list, &link_name).contains("link"));
    assert!(skipped(&list, &outside_link).contains("link"));
    assert!(skipped(&list, &fifo).contains("never followed"));
    assert!(skipped(&list, &folder).contains("folder"));
    assert!(skipped(&list, &renamed).contains("named for what it holds"));
    assert!(skipped(&list, &junk_name).contains("not a bundle"));
    assert!(skipped(&list, "notes.txt").contains("named like a bundle"));
    assert!(skipped(&list, "empty.bundle").contains("named like a bundle"));

    // Everything was left alone.
    assert!(bundles.join(&link_name).symlink_metadata().unwrap().file_type().is_symlink());
    assert!(bundles.join(&fifo).exists());
    assert!(bundles.join(&folder).is_dir());
    assert!(bundles.join(&renamed).is_file());
    assert!(bundles.join(&junk_name).is_file());
    assert!(bundles.join("notes.txt").is_file());
    assert!(good.is_file());
}

#[test]
fn oversized_files_are_skipped_and_never_read_whole() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let big = bundle(&vec![7; 10_000]);
    let path = put(&dir, &big).unwrap();
    let name = path.file_name().unwrap().to_str().unwrap().to_owned();
    let size = fs::metadata(&path).unwrap().len() as usize;

    let (taken, list) = take(&dir, size - 1).unwrap();
    assert!(taken.is_empty());
    assert!(skipped(&list, &name).contains("larger"));
    // At the cap exactly, it is taken.
    let (taken, list) = take(&dir, size).unwrap();
    assert_eq!(taken.len(), 1);
    assert!(list.is_empty());
}

#[test]
fn a_changed_bundle_is_skipped() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let path = put(&dir, &bundle(b"original")).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 2;
    bytes[last] ^= 1;
    fs::write(&path, bytes).unwrap();
    let (taken, list) = take(&dir, FOLDER_CAP).unwrap();
    assert!(taken.is_empty());
    assert_eq!(list.len(), 1);
    assert!(list[0].why.contains("named for what it holds"));
}

#[test]
fn a_bundle_that_breaks_a_rule_is_skipped_with_the_rule() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let bundles = dir.join("bundles");
    fs::create_dir_all(&bundles).unwrap();
    // Valid BPv7, named correctly, but with a source (so not a Sneakernet bundle).
    let good = bundle(b"x").encode();
    let mut parsed = bp7::Bundle::try_from(good.as_slice()).unwrap();
    parsed.primary.source = bp7::eid::EndpointID::with_dtn("//someone/inbox").unwrap();
    let bad = parsed.to_cbor();
    let tmp = scratch.0.join("bad");
    fs::write(&tmp, &bad).unwrap();
    let name = format!("{}.bundle", sha256_of(&tmp));
    fs::write(bundles.join(&name), &bad).unwrap();

    let (taken, list) = take(&dir, FOLDER_CAP).unwrap();
    assert!(taken.is_empty());
    assert_eq!(skipped(&list, &name), "The bundle names a sender; it must have none.");
}

#[test]
fn take_never_deletes() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let path = put(&dir, &bundle(b"stays")).unwrap();
    take(&dir, FOLDER_CAP).unwrap();
    take(&dir, FOLDER_CAP).unwrap();
    assert!(path.is_file());
}

#[test]
fn a_bundle_with_a_short_life_is_still_taken() {
    // Expiry is the carrier's and the drop's to judge, not the folder's; the folder reads what it finds.
    let scratch = Scratch::new();
    let dir = scratch.stick();
    let short = Bundle::new(&Mailbox::BLIND, b"x".to_vec(), Duration::from_secs(1), true).unwrap();
    put(&dir, &short).unwrap();
    assert_eq!(take(&dir, FOLDER_CAP).unwrap().0.len(), 1);
}

#[cfg(unix)]
#[test]
fn a_name_with_control_characters_is_shown_without_them() {
    let scratch = Scratch::new();
    let dir = scratch.stick();
    fs::create_dir_all(dir.join("bundles")).unwrap();
    fs::write(dir.join("bundles").join("evil\u{1b}[2J.bundle"), b"x").unwrap();
    let (taken, skipped) = take(&dir, FOLDER_CAP).unwrap();
    assert!(taken.is_empty());
    assert_eq!(skipped.len(), 1);
    assert!(!skipped[0].name.chars().any(char::is_control), "{:?}", skipped[0].name);
}

#[cfg(unix)]
#[test]
fn plain_reading_refuses_links_pipes_and_too_much() {
    use sneakernet_folder::plain::{PlainError, read_file, real_folder, write_new};
    let scratch = Scratch::new();
    let dir = scratch.0.clone();
    let file = dir.join("a");
    write_new(&file, b"four").unwrap();
    assert_eq!(write_new(&file, b"again").unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(read_file(&file, 4).unwrap().as_deref(), Some(&b"four"[..]));
    assert_eq!(read_file(&file, 3), Err(PlainError::TooBig));
    assert_eq!(read_file(&dir.join("missing"), 4), Ok(None));
    std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
    assert_eq!(read_file(&dir.join("link"), 4), Err(PlainError::NotPlain));
    assert_eq!(read_file(&dir, 4), Err(PlainError::NotPlain));
    std::os::unix::fs::symlink(&dir, dir.join("dirlink")).unwrap();
    assert!(real_folder(&dir));
    assert!(!real_folder(&dir.join("dirlink")));
    assert!(!real_folder(&file));
}

#[test]
fn a_flood_of_empty_files_does_not_hide_a_bundle() {
    // The hostile-drop test's case: ten thousand empty files whose names sort before every real bundle.
    let scratch = Scratch::new();
    let dir = scratch.stick();
    put(&dir, &bundle(b"the real one")).unwrap();
    for i in 0..sneakernet_folder::MAX_BUNDLES {
        fs::write(dir.join("bundles").join(format!("{i:064}.bundle")), b"").unwrap();
    }
    let (taken, list) = take(&dir, FOLDER_CAP).unwrap();
    assert_eq!(taken.len(), 1);
    let empty: Vec<_> = list.iter().filter(|s| s.why == "is empty.").collect();
    assert_eq!(empty.len(), sneakernet_folder::NAMED_PER_REASON + 1);
    let last = empty.last().unwrap();
    assert_eq!(last.name, format!("{} more files", sneakernet_folder::MAX_BUNDLES - sneakernet_folder::NAMED_PER_REASON));
}

#[test]
fn which_files_a_crowded_take_reads_is_not_the_writers_choice() {
    // More well-formed junk than one take reads: the take says so, and across takes a real bundle is read at least once, whatever its
    // name. With 10 extra junk files among 10,011, a take misses the real one with probability about 1/1000; 30 takes all missing it
    // would be about 1e-90.
    let scratch = Scratch::new();
    let dir = scratch.stick();
    put(&dir, &bundle(b"the real one")).unwrap();
    for i in 0..sneakernet_folder::MAX_BUNDLES + 10 {
        fs::write(dir.join("bundles").join(format!("{i:064}.bundle")), b"x").unwrap();
    }
    let mut seen = false;
    for _ in 0..30 {
        let (taken, list) = take(&dir, FOLDER_CAP).unwrap();
        assert!(list.iter().any(|s| s.name == "11 more files" && s.why.contains("weren't read")), "{:?}", list.last());
        seen |= !taken.is_empty();
    }
    assert!(seen);
}
