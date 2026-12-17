//! The Sneakernet folder: a plain directory of bundles that anyone can open, for sticks, shared drives and anything that copies files.
//!
//! ```text
//! <dir>/
//!   README.txt          what this is and how to open it, in plain words
//!   bundles/
//!     3f9a….bundle      one file per bundle, named by the SHA-256 of its bytes
//! ```
//!
//! [`put`] writes a new file and never overwrites one. [`take`] reads only `bundles/*.bundle`, each a plain file (never a link, never a
//! pipe) no larger than the cap, whose name is the SHA-256 of what it holds; everything else is named in [`Skipped`] and left alone.
//! Nothing here ever deletes a file: a drop is shared, and what is taken stays for the next person.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest as _, Sha256};
use sneakernet_bundle::Bundle;
use thiserror::Error;

use plain::{real_folder, write_new};

/// The text of `README.txt`, written when a folder is first used. `SPEC.md` §3 quotes it.
pub const README: &str = "\
This folder holds Sneakernet bundles.

A Sneakernet bundle is an encrypted message or file. Nobody who only carries or copies this folder can read what is
in the bundles, or tell who wrote them or who they are for. That is on purpose.

It is safe to copy this whole folder, to put it on a stick or a shared drive, and to give it to someone else.
Please don't change or delete the files in the \"bundles\" folder: each one is named after what it holds, and the
program that opens them skips any that have been changed.

To open what is meant for you, run the Sneakernet program, `sn`, on your own computer and tell it to open this folder.
To leave something for someone, tell `sn` to send to this folder. You don't need an internet connection for either.
";

/// What went wrong with the folder as a whole (as opposed to one file in it, which [`take`] reports as [`Skipped`]).
#[derive(Debug, Error)]
pub enum FolderError {
    /// The folder, or its `bundles` folder, is a link or a file, not a folder of its own.
    #[error("{0} is not a folder of its own (a link is never followed).")]
    NotAFolder(PathBuf),
    /// The same bundle is already in the folder; nothing was written.
    #[error("That bundle is already in the folder; nothing was written.")]
    AlreadyThere,
    /// The system refused something.
    #[error("Couldn't {what}: {source}")]
    Io {
        /// What was being done.
        what: &'static str,
        /// The system's answer.
        #[source]
        source: std::io::Error,
    },
}

fn io(what: &'static str) -> impl FnOnce(std::io::Error) -> FolderError {
    move |source| FolderError::Io { what, source }
}

/// A file in `bundles/` that [`take`] left alone, and why, in a plain sentence. Holds no part of the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    /// The file's name in `bundles/`.
    pub name: String,
    /// Why it was left alone.
    pub why: String,
}

/// What [`take`] found: each bundle with the path it came from, and what it left alone.
pub type Taken = (Vec<(PathBuf, Bundle)>, Vec<Skipped>);

const EXTENSION: &str = ".bundle";
/// The most files of `bundles/` looked at in one take: a drop is shared, and each bundle may cost a reader a trial
/// decryption (SNEAKERNET §3.3). The rest are named as skipped and left for the next take.
pub const MAX_BUNDLES: usize = 10_000;

/// Puts `bundle` in the folder as `bundles/<sha256 of its bytes>.bundle`, making the folder, `bundles` and `README.txt` if they aren't there.
/// Returns the new file's path. Never overwrites: an existing file of that name is [`FolderError::AlreadyThere`].
pub fn put(dir: &Path, bundle: &Bundle) -> Result<PathBuf, FolderError> {
    let bundles = dir.join("bundles");
    make_folder(dir)?;
    make_folder(&bundles)?;
    match write_new(&dir.join("README.txt"), README.as_bytes()) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io("write README.txt")(e)),
    }
    let bytes = bundle.encode();
    let path = bundles.join(format!("{}{EXTENSION}", sha256_hex(&bytes)));
    match write_new(&path, &bytes) {
        Ok(()) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(FolderError::AlreadyThere),
        Err(e) => Err(io("write the bundle")(e)),
    }
}

/// Reads every bundle in the folder, each no larger than `cap` bytes ([`sneakernet_bundle::FOLDER_CAP`] for a folder). Returns the bundles
/// with their paths, and every entry of `bundles/` it left alone, in name order. A folder with no `bundles` folder holds nothing.
pub fn take(dir: &Path, cap: usize) -> Result<Taken, FolderError> {
    if !real_folder(dir) {
        return Err(FolderError::NotAFolder(dir.to_path_buf()));
    }
    let bundles = dir.join("bundles");
    match fs::symlink_metadata(&bundles) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), Vec::new())),
        Err(e) => return Err(io("look in bundles")(e)),
        Ok(_) if !real_folder(&bundles) => return Err(FolderError::NotAFolder(bundles)),
        Ok(_) => {}
    }
    let mut names = Vec::new();
    let mut more = 0_usize;
    for entry in fs::read_dir(&bundles).map_err(io("list bundles"))? {
        let name = entry.map_err(io("list bundles"))?.file_name();
        if names.len() < MAX_BUNDLES { names.push(name) } else { more += 1 }
    }
    names.sort();

    let (mut taken, mut skipped) = (Vec::new(), Vec::new());
    if more > 0 {
        skipped.push(Skipped { name: format!("{more} more files"), why: format!("weren't looked at: one take reads at most {MAX_BUNDLES}.") });
    }
    for name in names {
        // A name comes from whoever wrote the stick: nothing in it may steer the terminal it is shown in.
        let shown: String = name.to_string_lossy().chars().map(|c| if c.is_control() { '?' } else { c }).collect();
        let path = bundles.join(&name);
        match read_one(&path, &shown, cap) {
            Ok(bundle) => taken.push((path, bundle)),
            Err(why) => skipped.push(Skipped { name: shown, why }),
        }
    }
    Ok((taken, skipped))
}

/// Judges one entry of `bundles/`; the answer on failure is the plain sentence for [`Skipped`].
fn read_one(path: &Path, name: &str, cap: usize) -> Result<Bundle, String> {
    let Some(stem) = name.strip_suffix(EXTENSION) else {
        return Err("isn't named like a bundle (<sha256>.bundle).".to_owned());
    };
    let bytes = match plain::read_file(path, cap as u64) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err("can't be read.".to_owned()),
        Err(plain::PlainError::TooBig) => return Err("is larger than this folder allows.".to_owned()),
        Err(why) => return Err(why.to_string()),
    };
    if stem != sha256_hex(&bytes) {
        return Err("isn't named for what it holds, so it has been changed or isn't a bundle.".to_owned());
    }
    Bundle::decode(&bytes, cap).map_err(|refused| refused.to_string())
}

/// Reading and writing files that someone else may have put in the way: the hostile-folder reading WebCraft's parcel had
/// (`crates/parcel/src/lib.rs`), moved here so WebCraft and [`take`] share one copy (n3xu5-rs `docs/design/SNEAKERNET.md` §7).
pub mod plain {
    use std::fs::{self, File, OpenOptions};
    use std::io::{Read as _, Write as _};
    use std::path::Path;

    use thiserror::Error;

    /// Why [`read_file`] read nothing. Each says what is wrong in words, without the file's name, which the caller adds.
    #[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
    pub enum PlainError {
        /// A link, a folder, a pipe or a device: never followed and never read.
        #[error("isn't a plain file (a link, a folder or a pipe is never followed).")]
        NotPlain,
        /// The system wouldn't open or read it.
        #[error("can't be read.")]
        Unreadable,
        /// More than the caller's cap.
        #[error("is larger than it may be.")]
        TooBig,
    }

    /// Opens a file that isn't a link and won't wait, as a FIFO would: `O_NOFOLLOW`, so a link swapped in after it was looked at is
    /// refused too.
    #[cfg(unix)]
    fn open_plain(path: &Path) -> std::io::Result<File> {
        use std::os::unix::fs::OpenOptionsExt as _;
        OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)
    }

    #[cfg(not(unix))]
    fn open_plain(path: &Path) -> std::io::Result<File> {
        File::open(path)
    }

    /// Reads a plain file of at most `max` bytes that isn't a link: judged by `lstat`, then again by what was opened, so nothing put in
    /// its place since is read, and never more than `max + 1` bytes of it. `Ok(None)` when there is nothing at `path`.
    pub fn read_file(path: &Path, max: u64) -> Result<Option<Vec<u8>>, PlainError> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(PlainError::Unreadable),
        };
        if !meta.is_file() {
            return Err(PlainError::NotPlain);
        }
        let file = open_plain(path).map_err(|_| PlainError::NotPlain)?;
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return Err(PlainError::NotPlain);
        }
        let mut bytes = Vec::new();
        file.take(max.saturating_add(1)).read_to_end(&mut bytes).map_err(|_| PlainError::Unreadable)?;
        if bytes.len() as u64 > max {
            return Err(PlainError::TooBig);
        }
        Ok(Some(bytes))
    }

    /// Writes a file that must not be there yet, so nothing in the way (a link, a file left behind) is followed or written over. The
    /// error is the system's, so a caller can tell "already there" (`AlreadyExists`).
    pub fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
        OpenOptions::new().write(true).create_new(true).open(path).and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
    }

    /// Whether `dir` is a folder of its own, not a link to one.
    pub fn real_folder(dir: &Path) -> bool {
        fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
    }
}

/// Makes `dir` if it isn't there; if it is, it must be a folder of its own.
fn make_folder(dir: &Path) -> Result<(), FolderError> {
    match fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if real_folder(dir) {
                Ok(())
            } else {
                Err(FolderError::NotAFolder(dir.to_path_buf()))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(io("make the folder"))?;
            if real_folder(dir) { Ok(()) } else { Err(FolderError::NotAFolder(dir.to_path_buf())) }
        }
        Err(e) => Err(io("make the folder")(e)),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in Sha256::digest(bytes).iter() {
        out.push(char::from(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0')));
        out.push(char::from(HEX.get(usize::from(byte & 15)).copied().unwrap_or(b'0')));
    }
    out
}
