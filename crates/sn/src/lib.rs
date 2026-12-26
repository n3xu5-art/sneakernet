//! `sn`, the Sneakernet command line (SN-1c): two people swap contact cards, check a safety number, then send and take files by a stick, or
//! by any folder (`SPEC.md` §5 and §6).
//!
//! The commands are in [`commands`]; what they keep is in [`store`]; the contact card and the safety number are in [`card`]. This crate writes
//! no cryptography: it calls `sneakernet_seal::envelope` and `sneakernet_seal::secret`, and the safety number's SHA-256 is the one hash it
//! makes. No message, file name, passphrase or key is ever printed: what is said is how many, where, and why not.
//!
//! The store and the files it writes are for a Unix system (modes 0700 and 0600).
#![cfg(unix)]

pub mod card;
pub mod commands;
pub mod names;
pub mod passphrase;
pub mod qrcmd;
pub mod store;
pub mod time;

use std::fmt;
use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Why a command didn't do what was asked, in plain sentences that say what to do next. The exit status is 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(pub String);

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

/// A refusal from a sentence.
pub fn refuse<T>(why: impl Into<String>) -> Result<T, Refusal> {
    Err(Refusal(why.into()))
}

/// What was said when a key is shown, every time.
pub const NOT_PQ: &str = "Not yet post-quantum.";

#[derive(Debug, Parser)]
#[command(
    name = "sn",
    version,
    about = "Sneakernet: send and take files by a stick, with nobody online.",
    long_about = "Sneakernet: send and take files by a stick, with nobody online.\n\nMake your key with `sn id new`, make a card for each person with `sn card`, \
                  trade cards in person and check the safety number with `sn contact add`, then `sn send` to a folder and `sn take` from it."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Your own key.
    Id {
        #[command(subcommand)]
        what: IdCommand,
    },
    /// Make your card for one person: a fresh mailbox that only they are told, and your public key.
    Card {
        /// What you call this person here: 1 to 32 characters, lowercase letters, digits and `-`.
        contact: String,
        /// Where to write the card (default: `<your name>-for-<contact>.sncard` here).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Also write the card as QR codes and printable pages into this new or empty folder, as `sn qr write` does.
        #[arg(long, value_name = "DIR")]
        qr: Option<PathBuf>,
    },
    /// People you can send to and take from.
    Contact {
        #[command(subcommand)]
        what: ContactCommand,
    },
    /// List your contacts and their fingerprints.
    Contacts,
    /// Send files to one or more contacts, onto a stick or any folder.
    Send {
        /// Who gets them; say it again for more people. Each gets a bundle of their own.
        #[arg(long = "to", required = true, value_name = "CONTACT")]
        to: Vec<String>,
        /// The folder to put the bundles in (the stick).
        #[arg(long)]
        on: PathBuf,
        /// Address each bundle to the shared drop, not to a mailbox, so that the stick says nothing of whom the bundles are for.
        #[arg(long)]
        drop: bool,
        /// A file to send, by its base name only.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Read the passphrase from the first line of this file, for scripts.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// A bundle or a contact card as QR codes and paper, for a camera, a screen or a printer.
    Qr {
        #[command(subcommand)]
        what: QrCommand,
    },
    /// Put bundles that came over a Bundle Protocol network into a folder, as their senders wrote them, ready for `sn take`.
    Receive {
        /// Files, each a bundle as a node handed it over.
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// The folder to put them in: a stick, or any folder.
        #[arg(long, value_name = "FOLDER")]
        into: PathBuf,
    },
    /// Take what is meant for you from a stick, into a new folder under your store.
    Take {
        /// The stick: a folder with a `bundles` folder in it.
        folder: PathBuf,
        /// Leave what was taken on the stick.
        #[arg(long)]
        keep: bool,
        /// Read the passphrase from the first line of this file, for scripts.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum IdCommand {
    /// Make your key. Asks for a passphrase twice.
    New {
        /// The name you give yourself, which your contacts see: 1 to 64 characters.
        name: String,
        /// Read the passphrase from the first line of this file, for scripts.
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ContactCommand {
    /// Read a contact's card, check the safety number together, and keep them.
    Add {
        /// The name you gave when you made your card for them.
        contact: String,
        /// Their card.
        card: PathBuf,
        /// Skip the question, for scripts. The safety number is still shown.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum QrCommand {
    /// Write a bundle (.bundle) or a contact card (.sncard) as pictures of QR codes, a PDF to print and the same words as text.
    Write {
        /// The bundle or card.
        file: PathBuf,
        /// A new or empty folder to write `frames/`, `pages.pdf` and `pages.txt` into.
        dir: PathBuf,
    },
    /// Play a bundle or a card as QR codes in this terminal, for another machine's camera. Press Enter to stop.
    Show {
        /// The bundle or card.
        file: PathBuf,
    },
    /// Read QR codes back from pictures (PNG files, or folders of them), or from typed words, and keep what they hold.
    Read {
        /// Read typed words (text files like pages.txt, or what you typed from a page) instead of pictures.
        #[arg(long)]
        typed: bool,
        /// Pictures or folders of pictures, read in name order; with --typed, text files.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// For a bundle: the folder to put it in, ready for `sn take`. A card is saved in the current folder.
        #[arg(long, value_name = "FOLDER")]
        into: Option<PathBuf>,
    },
}
