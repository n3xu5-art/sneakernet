//! `sn qr` and `sn card --qr` (SN-2a, `SPEC.md` §7.5): a bundle or a contact card as pictures of QR codes, a PDF to print and a text file, played
//! in a terminal, and read back. All of this only decodes: nothing that is read is run or opened, and a bundle is checked before it is kept.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{IsTerminal as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use sneakernet_bundle::{Bundle, RADIO_CAP};
use sneakernet_folder::{self as folder, FolderError};
use sneakernet_qr::{DEFAULT_FRAGMENT, Decoder, Encoder, Fault, Kind, MAX_MESSAGE, Outcome, paper, qr, typed};

use crate::card::Card;
use crate::commands::Context;
use crate::names::{file_safe, hides};
use crate::store::read_at_most;
use crate::{QrCommand, Refusal, refuse};

/// How long each frame stays on the terminal: about four a second.
const FRAME: Duration = Duration::from_millis(250);
/// The most files looked at in one `sn qr read`, and the most bytes of one typed file.
const MOST_FILES: usize = 20_000;
const MOST_TYPED: u64 = 4 * 1024 * 1024;

fn shown(text: &str) -> String {
    text.chars().map(|c| if hides(c) { '?' } else { c }).collect()
}

pub fn run(ctx: &mut Context<'_>, what: QrCommand) -> Result<(), Refusal> {
    match what {
        QrCommand::Write { file, dir } => {
            let (kind, bytes) = load(&file)?;
            write_set(ctx, kind, &bytes, &dir)
        }
        QrCommand::Show { file } => {
            let (kind, bytes) = load(&file)?;
            show(ctx, kind, &bytes)
        }
        QrCommand::Read { typed, paths, into } => read(ctx, typed, &paths, into.as_deref()),
    }
}

fn fault(f: Fault) -> Refusal {
    Refusal(f.to_string())
}

/// A bundle or a card from its file, checked: the file's name must end in `.bundle` or `.sncard`, and what is in it must be what that says.
fn load(path: &Path) -> Result<(Kind, Vec<u8>), Refusal> {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    let kind = if name.ends_with(".bundle") {
        Kind::Bundle
    } else if name.ends_with(".sncard") {
        Kind::Card
    } else {
        return refuse("That isn't a bundle or a contact card: a bundle's name ends in .bundle and a card's in .sncard.");
    };
    let bytes =
        read_at_most(path, MAX_MESSAGE as u64 + 1)?.ok_or_else(|| Refusal(format!("There is no file at {}. Check the name.", path.display())))?;
    if bytes.len() > MAX_MESSAGE {
        return Err(fault(Fault::TooBig));
    }
    match kind {
        Kind::Bundle => {
            Bundle::decode(&bytes, RADIO_CAP).map_err(|why| Refusal(format!("That file isn't a bundle that can be sent this way. {why}")))?;
        }
        Kind::Card => {
            Card::decode(&bytes).map_err(|why| Refusal(format!("That card {why}")))?;
        }
    }
    Ok((kind, bytes))
}

fn title(kind: Kind) -> &'static str {
    match kind {
        Kind::Bundle => "Sneakernet bundle",
        Kind::Card => "Sneakernet contact card",
    }
}

/// The frames of a message: the pure parts, then as many fountain parts again, so a camera that misses some of them still finishes.
fn frames(kind: Kind, bytes: &[u8]) -> Result<(Vec<String>, usize), Refusal> {
    let mut encoder = Encoder::new(kind, bytes, DEFAULT_FRAGMENT).map_err(fault)?;
    let n = encoder.sequence_len();
    let mut all = Vec::with_capacity(2 * n);
    for _ in 0..2 * n {
        all.push(encoder.next_part().map_err(fault)?);
    }
    Ok((all, n))
}

fn make_dir(path: &Path) -> Result<(), Refusal> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
        .map_err(|_| Refusal(format!("Couldn't make the folder {}. Check that you may write there.", path.display())))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Refusal> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(path)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .map_err(|_| Refusal(format!("Couldn't write {}. Check that you may write there.", path.display())))
}

/// The folder for a set must be new or empty.
pub fn check_dir(dir: &Path) -> Result<(), Refusal> {
    match fs::read_dir(dir) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return refuse(format!(
                    "The folder {} isn't empty. Choose a new folder, or an empty one, so nothing is mixed up or overwritten.",
                    dir.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => refuse(format!("{} isn't a folder that can be used. Choose a new folder, or an empty one.", dir.display())),
    }
}

/// `sn qr write`, and what `sn card --qr` does after it makes the card.
pub fn write_set(ctx: &mut Context<'_>, kind: Kind, bytes: &[u8], dir: &Path) -> Result<(), Refusal> {
    check_dir(dir)?;
    let (all, pure) = frames(kind, bytes)?;
    let pure_parts: Vec<String> = all.iter().take(pure).cloned().collect();
    // Everything is made before anything is written, so a refusal leaves no half-written folder.
    let images: Result<Vec<Vec<u8>>, Fault> = all.iter().map(|p| qr::image(p)).collect();
    let images = images.map_err(fault)?;
    let pdf = paper::pdf(&pure_parts, title(kind)).map_err(fault)?;
    let text = paper::text(&pure_parts).map_err(fault)?;
    make_dir(&dir.join("frames"))?;
    for (i, image) in images.iter().enumerate() {
        write_new(&dir.join("frames").join(format!("{:04}.png", i + 1)), image)?;
    }
    write_new(&dir.join("pages.pdf"), &pdf)?;
    write_new(&dir.join("pages.txt"), text.as_bytes())?;
    let pages = pure.div_ceil(paper::PARTS_PER_PAGE);
    ctx.say(&format!(
        "Wrote {} frames to {}, and {pages} {} to {} to print.",
        images.len(),
        dir.join("frames").display(),
        if pages == 1 { "page" } else { "pages" },
        dir.join("pages.pdf").display()
    ));
    ctx.say(&format!("The words under each code are also in {}, as plain text.", dir.join("pages.txt").display()));
    ctx.say("Show the frames one after another on a screen, or print the pages, and point a camera at them. A code that won't scan can be typed in from its words.");
    ctx.say(&format!("To read them on the other machine: sn qr read {} --into <folder>", dir.join("frames").display()));
    Ok(())
}

/// A pause that ends early if Enter is pressed, or the input is closed. True if it ended early.
fn stopped(ctx: &mut Context<'_>, wait: Duration) -> bool {
    let stdin = std::io::stdin();
    let timeout = Timespec { tv_sec: wait.as_secs() as _, tv_nsec: i64::from(wait.subsec_nanos()) as _ };
    let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
    match poll(&mut fds, Some(&timeout)) {
        Ok(0) => false,
        Ok(_) => {
            let mut line = String::new();
            let _ = ctx.input.read_line(&mut line);
            true
        }
        // A signal ended the wait; going on is harmless, and Ctrl-C ends the program by itself.
        Err(_) => false,
    }
}

fn show(ctx: &mut Context<'_>, kind: Kind, bytes: &[u8]) -> Result<(), Refusal> {
    let (all, _) = frames(kind, bytes)?;
    let drawn: Result<Vec<Vec<String>>, Fault> = all.iter().map(|p| qr::terminal(p)).collect();
    let drawn = drawn.map_err(fault)?;
    let width = all.iter().map(|p| qr::terminal_width(p)).collect::<Result<Vec<_>, _>>().map_err(fault)?.into_iter().max().unwrap_or(0);
    let tall = drawn.iter().map(Vec::len).max().unwrap_or(0);
    let on_screen = std::io::stdout().is_terminal();
    if on_screen && let Ok(size) = rustix::termios::tcgetwinsize(std::io::stdout()) {
        if usize::from(size.ws_col) < width {
            return refuse(format!(
                "This terminal is {} characters wide and the code needs {width}. Make the window wider, or the text smaller, and run this again. Or use sn qr write to make pictures.",
                size.ws_col
            ));
        }
        if usize::from(size.ws_row) < tall + 3 {
            return refuse(format!(
                "This terminal is {} lines tall and the code needs {}. Make the window taller, or the text smaller, and run this again. Or use sn qr write to make pictures.",
                size.ws_row,
                tall + 3
            ));
        }
    }
    ctx.say("Point the other machine's camera at this, or photograph it.");
    ctx.say("It plays about four codes a second, round and round. Press Enter to stop.");
    ctx.say("");
    'rounds: loop {
        for lines in &drawn {
            for line in lines {
                // Dark modules are the filled blocks, so a screen is told to draw them black on white, whatever its own colours are.
                let _ = if on_screen { writeln!(ctx.out, "\x1b[30;47m{line}\x1b[0m") } else { writeln!(ctx.out, "{line}") };
            }
            let _ = ctx.out.flush();
            if stopped(ctx, FRAME) {
                break 'rounds;
            }
            if on_screen {
                let _ = write!(ctx.out, "\x1b[{}A\x1b[J", lines.len());
            } else {
                let _ = writeln!(ctx.out);
            }
        }
    }
    ctx.say("Stopped.");
    Ok(())
}

/// The files a path names, in name order: the file itself, or the plain files of a folder (a link is never followed).
fn files_in(path: &Path, typed_files: bool) -> Result<Vec<PathBuf>, Refusal> {
    let meta = fs::metadata(path).map_err(|_| Refusal(format!("There is no file or folder at {}. Check the name.", path.display())))?;
    if !meta.is_dir() {
        return Ok(vec![path.to_path_buf()]);
    }
    let entries = fs::read_dir(path).map_err(|_| Refusal(format!("Couldn't read the folder {}.", path.display())))?;
    let mut names: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| typed_files || p.extension().is_some_and(|x| x.eq_ignore_ascii_case("png")))
        .collect();
    names.sort();
    Ok(names)
}

fn read(ctx: &mut Context<'_>, typed_input: bool, paths: &[PathBuf], into: Option<&Path>) -> Result<(), Refusal> {
    let mut files = Vec::new();
    for path in paths {
        files.extend(files_in(path, typed_input)?);
        if files.len() > MOST_FILES {
            return refuse("That is more files than a message ever needs. Give fewer, or one folder of just the codes.");
        }
    }
    let mut decoder = Decoder::new();
    let (mut codes, mut ignored, mut unreadable) = (0_usize, 0_usize, 0_usize);
    'files: for file in &files {
        let name = shown(&file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
        if typed_input {
            let bytes = read_at_most(file, MOST_TYPED + 1)?.ok_or_else(|| Refusal(format!("There is no file at {}.", file.display())))?;
            if bytes.len() as u64 > MOST_TYPED {
                return refuse(format!("{name} is too large to be typed words. Give the text file that sn qr write made, pages.txt."));
            }
            let text = String::from_utf8_lossy(&bytes);
            for (at, chunk) in typed::split(&text).iter().enumerate() {
                let label = format!("In {name}, part {} of what was typed", at + 1);
                let part = typed::to_part(chunk).map_err(|f| Refusal(format!("{label}: {f}")))?;
                match decoder.receive(&part) {
                    Ok(()) => codes += 1,
                    Err(Fault::Damaged) => {
                        return refuse(format!(
                            "{label} ({}) doesn't check out: a word is wrong, missing or extra. Compare it with the words printed under the code, and run this again.",
                            Decoder::label(&part)
                        ));
                    }
                    Err(f) => return Err(Refusal(format!("{label}: {f}"))),
                }
                if matches!(decoder.message(), Ok(Outcome::Whole { .. })) {
                    break 'files;
                }
            }
        } else {
            let Some(bytes) = read_at_most(file, qr::MAX_PNG as u64 + 1)? else { continue };
            if bytes.len() > qr::MAX_PNG {
                unreadable += 1;
                continue;
            }
            let Ok(found) = qr::read(&bytes) else {
                unreadable += 1;
                continue;
            };
            for text in found {
                match decoder.receive(&text) {
                    Ok(()) => codes += 1,
                    Err(f) if f.is_mix() => return Err(Refusal(format!("In {name}: {f}"))),
                    Err(_) => ignored += 1,
                }
            }
            if matches!(decoder.message(), Ok(Outcome::Whole { .. })) {
                break 'files;
            }
        }
    }
    if unreadable > 0 {
        ctx.say(&format!(
            "{unreadable} {} couldn't be read as pictures and {} left out.",
            noun(unreadable, "file"),
            if unreadable == 1 { "was" } else { "were" }
        ));
    }
    if ignored > 0 {
        ctx.say(&format!(
            "{ignored} {} in the pictures {} not Sneakernet parts, or {} damaged, and {} left out.",
            noun(ignored, "code"),
            if ignored == 1 { "was" } else { "were" },
            if ignored == 1 { "was" } else { "were" },
            if ignored == 1 { "was" } else { "were" }
        ));
    }
    match decoder.message().map_err(fault)? {
        Outcome::Whole { kind, bytes } => keep(ctx, kind, &bytes, into, codes),
        Outcome::Partial(progress) if progress.total == 0 => refuse(if typed_input {
            "Found no Sneakernet parts in what you gave. Each part starts with ur:sn-bundle/ or ur:sn-card/ and its numbers, as in pages.txt."
        } else {
            "Found no Sneakernet codes in those pictures. Check that they are pictures of the codes, whole and sharp, and that the whole code is in the picture."
        }),
        Outcome::Partial(progress) => {
            let what = decoder.kind().map_or("message", Kind::noun);
            refuse(format!(
                "Not enough yet: this {what} has {} pieces and {} are known from {} different parts. About {} more parts are needed. Add more pictures, or more of the typed words, and run this again with all of them.",
                progress.total,
                progress.resolved,
                progress.received,
                progress.about_more().max(1)
            ))
        }
    }
}

fn noun(n: usize, word: &str) -> String {
    if n == 1 { word.to_owned() } else { format!("{word}s") }
}

/// A whole message: a bundle is checked and put in the folder, a card is checked and saved here as `<name>.sncard`.
fn keep(ctx: &mut Context<'_>, kind: Kind, bytes: &[u8], into: Option<&Path>, parts: usize) -> Result<(), Refusal> {
    match kind {
        Kind::Bundle => {
            let Some(into) = into else {
                return refuse(
                    "That is a whole bundle. Say where to put it with --into <folder>, and then take it from there with sn take <folder>.",
                );
            };
            let bundle = Bundle::decode(bytes, RADIO_CAP).map_err(|why| Refusal(format!("What was read is not a bundle that can be kept. {why}")))?;
            match folder::put(into, &bundle) {
                Ok(_) => {}
                Err(FolderError::AlreadyThere) => {
                    ctx.say(&format!("That bundle is already in {}. Nothing was written.", into.display()));
                    return Ok(());
                }
                Err(why) => return Err(Refusal(why.to_string())),
            }
            ctx.say(&format!("Read a whole bundle from {parts} {} and put it in {}.", noun(parts, "part"), into.display()));
            ctx.say(&format!("It is still sealed. To open what is meant for you: sn take {}", into.display()));
        }
        Kind::Card => {
            let card = Card::decode(bytes).map_err(|why| Refusal(format!("What was read is not a card that can be kept. It {why}")))?;
            let path = PathBuf::from(format!("{}.sncard", file_safe(&card.name)));
            if path.exists() {
                return refuse(format!(
                    "There is already a file called {}. Move it away or give it another name, and read the codes again, so nothing is overwritten.",
                    path.display()
                ));
            }
            write_new(&path, bytes)?;
            ctx.say(&format!(
                "Read a whole contact card from {parts} {}. It says they are called \"{}\", and is saved as {}.",
                noun(parts, "part"),
                card.name,
                path.display()
            ));
            ctx.say(&format!("To add them, with the name you gave when you made your card for them: sn contact add <name> {}", path.display()));
        }
    }
    Ok(())
}
