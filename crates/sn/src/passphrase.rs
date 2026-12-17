//! Where a passphrase comes from: typed on the terminal with echo off, or the first line of a file for scripts. Never an environment variable,
//! never an argument. It is held in a [`Zeroizing`] string and written nowhere.

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;

use rustix::termios::{self, LocalModes, OptionalActions};
use zeroize::Zeroizing;

use crate::{Refusal, refuse};

/// The most bytes of a passphrase this reads.
const MOST: usize = 1024;

/// Reads the passphrase named by `file`, or typed on the terminal with `prompt` shown when there is no file.
pub fn ask(file: Option<&Path>, prompt: &str) -> Result<Zeroizing<String>, Refusal> {
    match file {
        Some(path) => from_file(path),
        None => from_terminal(prompt),
    }
}

/// Asks twice on the terminal and checks the two agree; from a file, reads it once.
pub fn ask_twice(file: Option<&Path>) -> Result<Zeroizing<String>, Refusal> {
    if file.is_some() {
        return ask(file, "");
    }
    let first = from_terminal("Passphrase: ")?;
    let second = from_terminal("The same passphrase again: ")?;
    if first.as_bytes() != second.as_bytes() {
        return refuse("The two passphrases are different. Nothing was made. Run the command again and type the same one twice.");
    }
    Ok(first)
}

fn from_file(path: &Path) -> Result<Zeroizing<String>, Refusal> {
    let bytes = Zeroizing::new(
        fs::read(path).map_err(|_| Refusal("The passphrase file couldn't be read. Check its name and that you may read it.".to_owned()))?,
    );
    let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() || line.len() > MOST {
        return refuse("The first line of the passphrase file is empty or too long. Put the passphrase alone on its first line.");
    }
    let text = std::str::from_utf8(line).map_err(|_| Refusal("The passphrase file isn't text. Write the passphrase in plain text.".to_owned()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

fn from_terminal(prompt: &str) -> Result<Zeroizing<String>, Refusal> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|_| {
        Refusal(
            "There is no terminal to type a passphrase on. Run sn in a terminal, or give --passphrase-file <path> to read it from a file.".to_owned(),
        )
    })?;
    let _ = tty.write_all(prompt.as_bytes());
    let line = read_quietly(&mut tty);
    let _ = tty.write_all(b"\n");
    let bytes = line.ok_or_else(|| Refusal("The passphrase couldn't be read from the terminal.".to_owned()))?;
    let bytes = if bytes.len() > MOST { return refuse("That passphrase is too long.") } else { bytes };
    let text = std::str::from_utf8(&bytes).map_err(|_| Refusal("That passphrase isn't text. Use letters, digits and punctuation.".to_owned()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// One line from `tty` with echo off, restored afterwards whatever happens. The line without its end, or `None` if it couldn't be read.
fn read_quietly(tty: &mut File) -> Option<Zeroizing<Vec<u8>>> {
    let before = termios::tcgetattr(&*tty).ok()?;
    let mut quiet = before.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    termios::tcsetattr(&*tty, OptionalActions::Flush, &quiet).ok()?;
    let mut line = Zeroizing::new(Vec::new());
    let mut byte = [0_u8; 1];
    // One byte at a time, so no buffer holds a second copy of what was typed.
    let read = loop {
        match tty.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break true,
            Ok(1) => {
                if line.len() > MOST {
                    break true;
                }
                line.push(byte[0]);
            }
            _ => break !line.is_empty(),
        }
    };
    let _ = termios::tcsetattr(&*tty, OptionalActions::Flush, &before);
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    read.then_some(line)
}
