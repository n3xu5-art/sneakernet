//! The store: one folder of plain files, mode 0700 with files 0600, each written to a temporary file and renamed into place.
//!
//! ```text
//! me.key            your secret key, armoured and protected by your passphrase
//! me.pub            its public part
//! me.name           the name you gave yourself
//! mailboxes         one line for each mailbox you gave out: <mailbox> <contact name>
//! contacts/<name>.sncard   each contact's card as received
//! seen              the id of every envelope taken, one line each, in hexadecimal
//! said-signature    present once the first send has said what a signature proves
//! received/<YYYY-MM-DD>-<contact>-<n>/   what was taken
//! ```

use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;

use etcetera::BaseStrategy as _;
use sneakernet_bundle::Mailbox;

use crate::card::{Card, MAX_CARD, unhex};
use crate::names::good_contact;
use crate::{Refusal, refuse};

/// The store's folder, and what is in it.
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
}

/// A contact: the name you keep them under, and their card as received.
#[derive(Clone, Debug)]
pub struct Contact {
    pub name: String,
    pub card: Card,
    /// The fingerprint of their key, in hexadecimal.
    pub fingerprint: String,
}

fn io(what: &str) -> impl FnOnce(std::io::Error) -> Refusal + '_ {
    move |_| Refusal(format!("Couldn't {what}. Check that the folder is there, that you may write to it, and that the disk isn't full."))
}

impl Store {
    /// Where the store is: `$SN_HOME` if it is set, else the data folder of the system, then `sneakernet`.
    pub fn locate() -> Result<Store, Refusal> {
        if let Some(home) = std::env::var_os("SN_HOME").filter(|v| !v.is_empty()) {
            return Ok(Store { root: PathBuf::from(home) });
        }
        let strategy = etcetera::choose_base_strategy()
            .map_err(|_| Refusal("Couldn't find your home folder. Set SN_HOME to a folder to keep your Sneakernet files in.".to_owned()))?;
        Ok(Store { root: strategy.data_dir().join("sneakernet") })
    }

    /// A store in a given folder.
    pub fn at(root: PathBuf) -> Store {
        Store { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// Makes the store's folder, mode 0700, and brings an existing one to 0700.
    pub fn ensure(&self) -> Result<(), Refusal> {
        make_private_dir(&self.root).map_err(io("make the Sneakernet folder"))
    }

    /// Makes a subfolder of the store, mode 0700.
    pub fn ensure_dir(&self, name: &str) -> Result<PathBuf, Refusal> {
        self.ensure()?;
        let path = self.path(name);
        make_private_dir(&path).map_err(io("make a folder in the Sneakernet folder"))?;
        Ok(path)
    }

    /// The bytes of a file of the store, at most `cap` of them; `None` if there is no such file.
    pub fn read(&self, name: &str, cap: u64) -> Result<Option<Vec<u8>>, Refusal> {
        read_file(&self.path(name), cap)
    }

    pub fn exists(&self, name: &str) -> bool {
        self.path(name).exists()
    }

    /// The text of a file of the store; `None` if there is none.
    pub fn read_text(&self, name: &str) -> Result<Option<String>, Refusal> {
        match self.read(name, 16 * 1024 * 1024)? {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| Refusal(format!("The file {name} in your Sneakernet folder isn't text, so it was changed. Restore it from a copy."))),
        }
    }

    /// Writes a file of the store whole: to a temporary file, mode 0600, then renamed over `name`.
    pub fn write(&self, name: &str, bytes: &[u8]) -> Result<(), Refusal> {
        self.ensure()?;
        let path = self.path(name);
        if let Some(parent) = path.parent().filter(|p| *p != self.root) {
            make_private_dir(parent).map_err(io("make a folder in the Sneakernet folder"))?;
        }
        write_atomic(&path, bytes).map_err(io("write a file in the Sneakernet folder"))
    }

    /// Adds one line to a file of the store, making it (0600) if there is none.
    pub fn append_line(&self, name: &str, line: &str) -> Result<(), Refusal> {
        self.ensure()?;
        let mut file =
            OpenOptions::new().append(true).create(true).mode(0o600).open(self.path(name)).map_err(io("write a file in the Sneakernet folder"))?;
        file.write_all(format!("{line}\n").as_bytes()).and_then(|()| file.sync_all()).map_err(io("write a file in the Sneakernet folder"))
    }

    /// The mailboxes given out, oldest first, each with the contact it was made for.
    pub fn mailboxes(&self) -> Result<Vec<(Mailbox, String)>, Refusal> {
        let Some(text) = self.read_text("mailboxes")? else { return Ok(Vec::new()) };
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let (mailbox, contact) = line.split_once(' ').unwrap_or((line, ""));
                match Mailbox::from_str(mailbox) {
                    Ok(m) if good_contact(contact) && !m.is_blind() => Ok((m, contact.to_owned())),
                    _ => refuse("The file mailboxes in your Sneakernet folder has a line that isn't a mailbox and a contact name, so it was changed. Restore it from a copy."),
                }
            })
            .collect()
    }

    /// The mailbox most recently given to `contact`.
    pub fn mailbox_for(&self, contact: &str) -> Result<Option<Mailbox>, Refusal> {
        Ok(self.mailboxes()?.into_iter().rev().find(|(_, c)| c == contact).map(|(m, _)| m))
    }

    /// The envelope ids taken so far.
    pub fn seen(&self) -> Result<HashSet<[u8; 16]>, Refusal> {
        let Some(text) = self.read_text("seen")? else { return Ok(HashSet::new()) };
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|line| {
                unhex(line).and_then(|b| <[u8; 16]>::try_from(b).ok()).ok_or_else(|| {
                    Refusal(
                        "The file seen in your Sneakernet folder has a line that isn't an envelope id, so it was changed. Restore it from a copy."
                            .to_owned(),
                    )
                })
            })
            .collect()
    }

    /// Every contact, by name.
    pub fn contacts(&self) -> Result<Vec<Contact>, Refusal> {
        let dir = self.path("contacts");
        let Ok(entries) = fs::read_dir(&dir) else { return Ok(Vec::new()) };
        let mut names: Vec<String> = entries
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".sncard").map(str::to_owned))
            .filter(|n| good_contact(n))
            .collect();
        names.sort();
        names
            .into_iter()
            .map(|name| self.contact(&name).and_then(|c| c.ok_or_else(|| Refusal("A contact's card went missing.".to_owned()))))
            .collect()
    }

    /// One contact; `None` if there is none by that name.
    pub fn contact(&self, name: &str) -> Result<Option<Contact>, Refusal> {
        let Some(bytes) = self.read(&format!("contacts/{name}.sncard"), MAX_CARD as u64)? else { return Ok(None) };
        let damaged = |why: String| Refusal(format!("The card kept for {name} {why} Restore it from a copy, or remove it and add them again."));
        let card = Card::decode(&bytes).map_err(|fault| damaged(format!("{fault}")))?;
        let fingerprint = card.fingerprint().ok_or_else(|| damaged("holds a key that can't be read.".to_owned()))?;
        Ok(Some(Contact { name: name.to_owned(), card, fingerprint }))
    }
}

fn make_private_dir(path: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => {
            if meta.permissions().mode() & 0o777 != 0o700 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        }
        Ok(_) => Err(std::io::Error::other("not a folder")),
        Err(_) => DirBuilder::new().recursive(true).mode(0o700).create(path),
    }
}

/// Reads the first `most` bytes of a file, however large it is. `None` if there is no such file.
pub fn read_at_most(path: &Path, most: u64) -> Result<Option<Vec<u8>>, Refusal> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return refuse("Couldn't read a file. Check that you may read it."),
    };
    let mut bytes = Vec::new();
    file.take(most).read_to_end(&mut bytes).map_err(|_| Refusal("Couldn't read a file.".to_owned()))?;
    Ok(Some(bytes))
}

/// Reads at most `cap` bytes of a file; an error if it is larger. `None` if there is no such file.
pub fn read_file(path: &Path, cap: u64) -> Result<Option<Vec<u8>>, Refusal> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return refuse("Couldn't read a file. Check that you may read it."),
    };
    let mut bytes = Vec::new();
    (&mut file).take(cap.saturating_add(1)).read_to_end(&mut bytes).map_err(|_| Refusal("Couldn't read a file.".to_owned()))?;
    if bytes.len() as u64 > cap {
        return refuse("A file is larger than it may be.");
    }
    Ok(Some(bytes))
}

/// Writes `bytes` to `path` by a temporary file beside it, mode 0600, then a rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let temporary = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let written = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}
