//! The commands. Each says what it did in plain sentences; none prints a passphrase, a key, a file's name or what a file holds.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{BufRead, Write};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use ciborium::Value;
use sneakernet_bundle::{Bundle, DEFAULT_LIFETIME, FOLDER_CAP, Mailbox, MailboxKey};
use sneakernet_folder as folder;
use sneakernet_seal::envelope::{self, Header, Key, MAX_ENVELOPE, Refused};
use sneakernet_seal::{Recipients, secret};

use crate::card::{Card, MAX_CARD, grouped, safety_number, unhex};
use crate::names::{clean_file_name, good_contact, good_self_name, hides, numbered};
use crate::store::{Contact, Store, read_at_most, read_file};
use crate::time::{date, dtn_now_ms, run_out, unix_now};
use crate::{Command, ContactCommand, IdCommand, NOT_PQ, Refusal, passphrase, refuse};

/// What a command works with: the store, where it says things, and where a yes or no is read from.
pub struct Context<'a> {
    pub store: Store,
    pub out: &'a mut dyn Write,
    pub input: &'a mut dyn BufRead,
}

impl Context<'_> {
    /// Says one line. A closed output is not a reason to stop what was asked.
    pub(crate) fn say(&mut self, line: &str) {
        let _ = writeln!(self.out, "{line}");
        let _ = self.out.flush();
    }
}

/// The most files in one envelope that are read, and the most of one name that are told apart.
const MOST_FILES: usize = 10_000;

/// Runs one command.
pub fn run(ctx: &mut Context<'_>, command: Command) -> Result<(), Refusal> {
    match command {
        Command::Id { what: IdCommand::New { name, passphrase_file } } => id_new(ctx, &name, passphrase_file.as_deref()),
        Command::Card { contact, output, qr } => make_card(ctx, &contact, output.as_deref(), qr.as_deref()),
        Command::Qr { what } => crate::qrcmd::run(ctx, what),
        Command::Contact { what: ContactCommand::Add { contact, card, yes } } => contact_add(ctx, &contact, &card, yes),
        Command::Contacts => contacts(ctx),
        Command::Send { to, on, drop, files, passphrase_file } => send(ctx, &to, &on, drop, &files, passphrase_file.as_deref()),
        Command::Receive { files, into } => receive(ctx, &files, &into),
        Command::Take { folder, keep, passphrase_file } => take(ctx, &folder, keep, passphrase_file.as_deref()),
    }
}

/// Your key's public side and name.
struct Me {
    name: String,
    fingerprint: String,
    fingerprint_bytes: Vec<u8>,
    /// The binary public key, as it goes in a card.
    public: Vec<u8>,
}

fn no_key<T>() -> Result<T, Refusal> {
    refuse("You have no key yet. Make one first: sn id new <your name>")
}

fn load_me(store: &Store) -> Result<Me, Refusal> {
    if !store.exists("me.key") {
        return no_key();
    }
    let broken = || Refusal("Your key files in the Sneakernet folder can't be read, so they were changed. Restore them from a copy.".to_owned());
    let public = store.read("me.pub", 1 << 20)?.ok_or_else(broken)?;
    let name = store.read_text("me.name")?.ok_or_else(broken)?;
    let keys = Recipients::parse(&public).map_err(|_| broken())?;
    let key = keys.keys().first().ok_or_else(broken)?;
    let fingerprint = key.fingerprint().to_owned();
    Ok(Me {
        name: name.trim().to_owned(),
        fingerprint_bytes: unhex(&fingerprint).ok_or_else(broken)?,
        public: key.to_bytes().ok_or_else(broken)?,
        fingerprint,
    })
}

fn unlock(store: &Store, file: Option<&Path>) -> Result<Key, Refusal> {
    let Some(armoured) = store.read_text("me.key")? else { return no_key() };
    let pass = passphrase::ask(file, "Passphrase: ")?;
    Key::unlock(&armoured, &pass).map_err(|e| Refusal(e.to_string()))
}

fn check_contact_name(name: &str) -> Result<(), Refusal> {
    if good_contact(name) {
        Ok(())
    } else {
        refuse("A contact name is 1 to 32 characters: lowercase letters, digits and -. Choose one like that, for example: alice")
    }
}

/// Text from a stranger or a stick, made safe to show: anything that would steer a terminal becomes `?`.
fn shown(text: &str) -> String {
    text.chars().map(|c| if hides(c) { '?' } else { c }).collect()
}

fn id_new(ctx: &mut Context<'_>, name: &str, file: Option<&Path>) -> Result<(), Refusal> {
    if !good_self_name(name) {
        return refuse("Your name must be 1 to 64 printable characters, with nothing that hides or reorders text. Choose another.");
    }
    ctx.store.ensure()?;
    if ctx.store.exists("me.key") {
        return refuse("You already have a key here, so a new one wasn't made. To start over, move your Sneakernet folder out of the way first.");
    }
    let pass = passphrase::ask_twice(file)?;
    let made = secret::make_key(name, &pass).map_err(|e| Refusal(e.to_string()))?;
    ctx.store.write("me.pub", made.public.as_bytes())?;
    ctx.store.write("me.name", name.as_bytes())?;
    ctx.store.write("me.key", made.secret.as_bytes())?;
    ctx.say(&format!("Made your key, named \"{name}\". It is kept in {}.", ctx.store.root().display()));
    ctx.say(&format!("Its fingerprint is: {}", grouped(&made.fingerprint)));
    ctx.say(NOT_PQ);
    ctx.say("Next, for each person you want to write to: sn card <their name>");
    Ok(())
}

fn make_card(ctx: &mut Context<'_>, contact: &str, output: Option<&Path>, qr: Option<&Path>) -> Result<(), Refusal> {
    check_contact_name(contact)?;
    let me = load_me(&ctx.store)?;
    if let Some(dir) = qr {
        crate::qrcmd::check_dir(dir)?;
    }
    let path = match output {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(format!("{}-for-{contact}.sncard", crate::names::file_safe(&me.name))),
    };
    if path.exists() {
        return refuse(format!("There is already a file at {}. Choose another place with -o <file>, so nothing is overwritten.", path.display()));
    }
    let earlier = ctx.store.mailbox_for(contact)?.is_some();
    // The mailbox is made from a key kept here, so that this person, and nobody who has only seen the mailbox, can show a node it is theirs
    // (SPEC §2.1).
    let key = MailboxKey::random().map_err(|_| Refusal("The system gave no random numbers, so no mailbox could be made.".to_owned()))?;
    let mailbox = key.mailbox();
    let card = Card { name: me.name.clone(), mailbox, key: me.public.clone() };
    // The key and the mailbox are kept before the card goes out, so no card ever names a mailbox whose key is lost. A card that then fails
    // to be written leaves a mailbox nobody was given, which costs nothing.
    ctx.store.append_line("mailbox-keys", &key.to_string())?;
    ctx.store.append_line("mailboxes", &format!("{mailbox} {contact}"))?;
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&path)
        .and_then(|mut f| f.write_all(&card.encode()).and_then(|()| f.sync_all()));
    written.map_err(|_| {
        Refusal(format!("Couldn't write the card to {}. Check that the folder is there and that you may write to it.", path.display()))
    })?;
    ctx.say(&format!("Made your card for {contact}: {}", path.display()));
    ctx.say("Give it to them in person, or by any way you trust to bring it unchanged. It holds your name, your public key and a mailbox only they are told.");
    if earlier {
        ctx.say(&format!(
            "You made a card for {contact} before. Give them this new one: sn contact add uses the newest. The mailbox on the old card still works until you run sn contact add {contact} with their card."
        ));
    }
    ctx.say(&format!("When you have theirs: sn contact add {contact} <their card>"));
    if let Some(dir) = qr {
        crate::qrcmd::write_set(ctx, sneakernet_qr::Kind::Card, &card.encode(), dir)?;
    }
    Ok(())
}

/// Whether `send` could seal to `key`, said in the seal crate's own words if not.
fn can_seal_to(key: &Recipients, now: i64) -> Result<(), Refusal> {
    envelope::sealable(key, now).map_err(|e| Refusal(format!("That card's key can't be sent to. {e}")))
}

fn contact_add(ctx: &mut Context<'_>, contact: &str, card_path: &Path, yes: bool) -> Result<(), Refusal> {
    check_contact_name(contact)?;
    let me = load_me(&ctx.store)?;
    let Some(mine) = ctx.store.mailbox_for(contact)? else {
        return refuse(format!("You haven't made your card for {contact}. Make your card for them first: sn card {contact}"));
    };
    let bytes = read_at_most(card_path, MAX_CARD as u64 + 1)?
        .ok_or_else(|| Refusal(format!("There is no file at {}. Check the name of their card.", card_path.display())))?;
    let card = Card::decode(&bytes).map_err(|fault| Refusal(format!("That card {fault} Ask them for a new one.")))?;
    let fingerprint = card.fingerprint().ok_or_else(|| Refusal("That card's key can't be read. Ask them for a new one.".to_owned()))?;
    if fingerprint.eq_ignore_ascii_case(&me.fingerprint) {
        return refuse("That card holds your own key. Ask the other person for their card, not yours.");
    }
    if ctx.store.exists(&format!("contacts/{contact}.sncard")) {
        return refuse(format!(
            "You already have a contact called {contact}. Use another name, or remove contacts/{contact}.sncard from your Sneakernet folder to start again."
        ));
    }
    if let Some(same) = ctx.store.contacts()?.iter().find(|c| c.fingerprint.eq_ignore_ascii_case(&fingerprint)) {
        return refuse(format!("That key is already your contact {}. One person is kept under one name.", same.name));
    }
    let keys = Recipients::parse_binary(&card.key).map_err(|f| Refusal(format!("That card's key {f}.")))?;
    can_seal_to(&keys, unix_now())?;

    let theirs = unhex(&fingerprint).ok_or_else(|| Refusal("That card's key can't be read.".to_owned()))?;
    let number = safety_number((&me.fingerprint_bytes, &mine.to_string()), (&theirs, &card.mailbox.to_string()));
    ctx.say(&format!("Their card says they are called \"{}\".", card.name));
    ctx.say(&format!("Their fingerprint is: {}", grouped(&fingerprint)));
    ctx.say(NOT_PQ);
    ctx.say(&format!("Safety number: {number}"));
    ctx.say("Read it to them, and listen to theirs, in person or by a way you trust. If the numbers differ, someone changed a card on the way.");
    if !yes {
        let _ = write!(ctx.out, "Is the same number on both screens? (yes or no) ");
        let _ = ctx.out.flush();
        let mut answer = String::new();
        let _ = ctx.input.read_line(&mut answer);
        if answer.trim().to_lowercase() != "yes" {
            return refuse("Nothing was saved. If the numbers differ, don't trust that card: ask for a new one in person.");
        }
    }
    ctx.store.write(&format!("contacts/{contact}.sncard"), &bytes)?;
    ctx.say(&format!("Saved {contact}. To send them files: sn send --to {contact} --on <stick> <file>"));
    Ok(())
}

fn contacts(ctx: &mut Context<'_>) -> Result<(), Refusal> {
    let all = ctx.store.contacts()?;
    if all.is_empty() {
        ctx.say("You have no contacts yet. Make your card for someone, trade cards in person, then: sn contact add <name> <their card>");
        return Ok(());
    }
    ctx.say(&format!("You have {} {}.", all.len(), if all.len() == 1 { "contact" } else { "contacts" }));
    for c in &all {
        ctx.say(&format!("{}: calls themselves \"{}\". Fingerprint {}. {NOT_PQ}", c.name, c.card.name, grouped(&c.fingerprint)));
    }
    Ok(())
}

/// The body of an envelope of files: an array of maps of `name` and `data`.
fn encode_files(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    let text = |s: &str| Value::Text(s.to_owned());
    let list = files.iter().map(|(n, d)| Value::Map(vec![(text("name"), text(n)), (text("data"), Value::Bytes(d.clone()))])).collect();
    let mut out = Vec::new();
    let _ = ciborium::into_writer(&Value::Array(list), &mut out);
    out
}

/// The files in a body, read as strictly as they are written: `None` for anything else.
fn decode_files(body: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let mut reader = body;
    let value: Value = ciborium::from_reader(&mut reader).ok()?;
    if !reader.is_empty() {
        return None;
    }
    let Value::Array(items) = value else { return None };
    if items.len() > MOST_FILES {
        return None;
    }
    let files: Vec<(String, Vec<u8>)> = items
        .into_iter()
        .map(|item| match item {
            Value::Map(entries) => match <[(Value, Value); 2]>::try_from(entries).ok()? {
                [(Value::Text(k0), Value::Text(name)), (Value::Text(k1), Value::Bytes(data))] if k0 == "name" && k1 == "data" => Some((name, data)),
                _ => None,
            },
            _ => None,
        })
        .collect::<Option<_>>()?;
    (encode_files(&files) == body).then_some(files)
}

fn send(ctx: &mut Context<'_>, to: &[String], on: &Path, blind: bool, files: &[PathBuf], file: Option<&Path>) -> Result<(), Refusal> {
    if !ctx.store.exists("me.key") {
        return no_key();
    }
    let mut people: Vec<Contact> = Vec::new();
    for name in to {
        check_contact_name(name)?;
        if people.iter().any(|c| &c.name == name) {
            return refuse(format!("{name} is named twice. Name each person once."));
        }
        let Some(contact) = ctx.store.contact(name)? else {
            return refuse(format!("You have no contact called {name}. See who you have with: sn contacts"));
        };
        people.push(contact);
    }
    let mut items = Vec::with_capacity(files.len());
    let mut total = 0_u64;
    for path in files {
        let meta = fs::metadata(path).map_err(|_| Refusal(format!("Couldn't find {}. Check its name.", path.display())))?;
        if !meta.is_file() {
            return refuse(format!("{} isn't a file. Send files one by one, or put a folder in one file first.", path.display()));
        }
        total = total.saturating_add(meta.len());
        if total > MAX_ENVELOPE as u64 {
            return refuse(format!("That is more than one send holds ({} MiB in all). Send fewer files at a time.", MAX_ENVELOPE >> 20));
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| Refusal(format!("The name of {} can't be written down as text. Rename the file and try again.", path.display())))?;
        let data = read_file(path, MAX_ENVELOPE as u64)?.ok_or_else(|| Refusal(format!("Couldn't read {}.", path.display())))?;
        items.push((name.to_owned(), data));
    }
    let body = encode_files(&items);
    drop(items);

    let key = unlock(&ctx.store, file)?;
    let now = unix_now();
    let mut bundles: Vec<(String, Bundle)> = Vec::with_capacity(people.len());
    for person in &people {
        let their = Recipients::parse_binary(&person.card.key).map_err(|f| Refusal(format!("The key of {} {f}.", person.name)))?;
        let reply = ctx.store.mailbox_for(&person.name)?;
        let mut header = Header::new("files").ok_or_else(|| Refusal("The files couldn't be labelled.".to_owned()))?;
        header.reply = reply.map(|m| m.to_string());
        let sealed = envelope::seal(&body, &header, &key, &their, now).map_err(|e| Refusal(format!("Nothing was sent to {}. {e}", person.name)))?;
        let destination = if blind { Mailbox::BLIND } else { person.card.mailbox };
        let bundle = Bundle::new(&destination, sealed, DEFAULT_LIFETIME, true)
            .map_err(|e| Refusal(format!("Nothing was sent to {}. The bundle couldn't be made: {e}", person.name)))?;
        bundles.push((person.name.clone(), bundle));
    }
    let mut sizes = Vec::new();
    for (name, bundle) in &bundles {
        folder::put(on, bundle).map_err(|e| Refusal(format!("Couldn't put the bundle for {name} on the stick: {e}")))?;
        sizes.push(bundle.encode().len());
    }
    let list = sizes.iter().map(|s| format!("{s} bytes")).collect::<Vec<_>>().join(", ");
    let noun = if sizes.len() == 1 { "bundle" } else { "bundles" };
    ctx.say(&format!("Put {} {noun} on the stick, one for each person: {list}.", sizes.len()));
    if blind {
        ctx.say("They are addressed to the shared drop, not to anyone's mailbox, so whoever finds the stick can't tell whom they are for.");
        ctx.say("Each person who reads from the drop tries every bundle there, and only the person a bundle was sealed to can open it.");
    } else {
        ctx.say("Each is sealed to one person only, so nobody who picks the stick up can tell who it is for.");
    }
    if !ctx.store.exists("said-signature") {
        ctx.say("Said once: your signature proves to the person you sent it to that it was you who sent it, and it would prove that to anyone they show it to.");
        ctx.store.write("said-signature", b"said\n")?;
    }
    Ok(())
}

/// Makes the next free `received/<date>-<contact>-<n>` folder.
fn new_received(store: &Store, contact: &str, now: i64) -> Result<PathBuf, Refusal> {
    let parent = store.ensure_dir("received")?;
    for n in 1..=MOST_FILES {
        let path = parent.join(format!("{}-{contact}-{n}", date(now)));
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => return refuse("Couldn't make a folder for what was taken. Check that you may write in your Sneakernet folder."),
        }
    }
    refuse("There are too many folders for one day and one person. Move some of received/ away.")
}

/// Writes the files of an envelope into `dir`, under cleaned names, never over another file.
fn write_received(dir: &Path, files: &[(String, Vec<u8>)]) -> Result<(), Refusal> {
    let failed = || {
        Refusal("Couldn't write a file that was taken. Check that the disk isn't full. The id was recorded, so this bundle will be refused a second time: ask for it again.".to_owned())
    };
    for (name, data) in files {
        let clean = clean_file_name(name);
        let mut written = false;
        for n in 1..=MOST_FILES {
            match OpenOptions::new().write(true).create_new(true).mode(0o600).open(dir.join(numbered(&clean, n))) {
                Ok(mut f) => {
                    f.write_all(data).and_then(|()| f.sync_all()).map_err(|_| failed())?;
                    written = true;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err(failed()),
            }
        }
        if !written {
            return Err(failed());
        }
    }
    Ok(())
}

/// What a network's nodes changed is undone (`SPEC.md` §2.8), so a folder holds only what a sender wrote, under the name it was sent with.
fn receive(ctx: &mut Context<'_>, files: &[PathBuf], into: &Path) -> Result<(), Refusal> {
    let (mut put, mut refused) = (0_usize, 0_usize);
    for path in files {
        let name = path.file_name().map(|n| shown(&n.to_string_lossy())).unwrap_or_default();
        let read = match folder::plain::read_file(path, FOLDER_CAP as u64) {
            Ok(Some(bytes)) => Bundle::from_network(&bytes, FOLDER_CAP).map_err(|why| why.to_string()),
            Ok(None) => Err("There is no such file.".to_owned()),
            Err(why) => Err(format!("It {why}")),
        };
        match read.map(|bundle| folder::put(into, &bundle)) {
            Ok(Ok(_)) => put += 1,
            Ok(Err(folder::FolderError::AlreadyThere)) => ctx.say(&format!("{name}: already in that folder.")),
            // The folder itself won't take a bundle, so it won't take the next one.
            Ok(Err(why)) => return Err(Refusal(why.to_string())),
            Err(why) => {
                refused += 1;
                ctx.say(&format!("{name}: refused. {why}"));
            }
        }
    }
    ctx.say(&format!("Put {put} {} in {}.", if put == 1 { "bundle" } else { "bundles" }, into.display()));
    if put > 0 {
        ctx.say(&format!("To open what is meant for you: sn take {}", into.display()));
    }
    if refused > 0 {
        return refuse(format!("{refused} {} could not be received, as said above.", if refused == 1 { "file" } else { "files" }));
    }
    Ok(())
}

fn take(ctx: &mut Context<'_>, from: &Path, keep: bool, file: Option<&Path>) -> Result<(), Refusal> {
    if !ctx.store.exists("me.key") {
        return no_key();
    }
    let (bundles, skipped) = folder::take(from, FOLDER_CAP).map_err(|e| Refusal(e.to_string()))?;
    let mine: Vec<Mailbox> = ctx.store.mailboxes()?.into_iter().map(|(m, _)| m).collect();
    let (for_me, others): (Vec<_>, Vec<_>) = bundles.into_iter().partition(|(_, b)| b.destination().is_blind() || mine.contains(b.destination()));
    let mut left = others.len();
    let mut refused = 0_usize;
    let (mut took, mut files_taken) = (0_usize, 0_usize);

    if !for_me.is_empty() {
        let key = unlock(&ctx.store, file)?;
        let all = ctx.store.contacts()?;
        let contacts = if all.is_empty() {
            None
        } else {
            Some(
                Recipients::parse_contacts(all.iter().map(|c| c.card.key.as_slice()))
                    .map_err(|f| Refusal(format!("Your contacts' keys can't be read together: they {f}.")))?,
            )
        };
        let mut seen = ctx.store.seen()?;
        let now = unix_now();
        for (path, bundle) in for_me {
            let name = path.file_name().map(|n| shown(&n.to_string_lossy())).unwrap_or_default();
            let blind = bundle.destination().is_blind();
            if let (Some(day), Some(now_ms)) = (bundle.created_day(), dtn_now_ms()) {
                let lifetime = u64::try_from(bundle.lifetime().as_millis()).unwrap_or(u64::MAX);
                if run_out(day, lifetime, now_ms) {
                    refused += 1;
                    ctx.say(&format!("{name}: refused. Its lifetime has run out, so it is too old to open. It was left on the stick."));
                    continue;
                }
            }
            let Some(contacts) = &contacts else {
                if blind {
                    left += 1;
                } else {
                    refused += 1;
                    ctx.say(&format!("{name}: refused. {} You have no contacts yet. It was left on the stick.", Refused::UnknownSigner));
                }
                continue;
            };
            let opened = match envelope::open(bundle.payload(), std::slice::from_ref(&key), &[], contacts, &["files"], &|id| seen.contains(id), now) {
                Ok(opened) => opened,
                // A blind bundle that doesn't open for you was for someone else, which is what a shared drop is.
                Err(Refused::NotForYou) if blind => {
                    left += 1;
                    continue;
                }
                Err(why) => {
                    refused += 1;
                    ctx.say(&format!("{name}: refused. {why} It was left on the stick."));
                    continue;
                }
            };
            let Some(files) = decode_files(&opened.body) else {
                // Recorded all the same: it was opened, and a second opening would say the same.
                ctx.store.append_line("seen", &hex(&opened.header.id))?;
                seen.insert(opened.header.id);
                refused += 1;
                ctx.say(&format!("{name}: refused. It opened, but what it holds isn't a set of files this program reads. It was left on the stick."));
                continue;
            };
            // Recorded first, so that a failure after this can't make it open twice.
            ctx.store.append_line("seen", &hex(&opened.header.id))?;
            seen.insert(opened.header.id);
            let contact = all.iter().find(|c| c.fingerprint.eq_ignore_ascii_case(&opened.from)).map_or("unknown", |c| c.name.as_str());
            let dir = new_received(&ctx.store, contact, now)?;
            write_received(&dir, &files)?;
            took += 1;
            files_taken += files.len();
            ctx.say(&format!(
                "{name}: took {} {} from {contact} into {}.",
                files.len(),
                if files.len() == 1 { "file" } else { "files" },
                dir.display()
            ));
            if !keep && fs::remove_file(&path).is_err() {
                ctx.say("It couldn't be removed from the stick. Remove it yourself, or it will be refused as already seen next time.");
            }
        }
    }
    for s in &skipped {
        ctx.say(&format!("Left alone on the stick: {}: {}", shown(&s.name), s.why));
    }
    if left > 0 {
        ctx.say(&format!(
            "{left} {} for other people {} left on the stick.",
            if left == 1 { "bundle" } else { "bundles" },
            if left == 1 { "was" } else { "were" }
        ));
    }
    if took == 0 && refused == 0 {
        ctx.say("Nothing on the stick was for you.");
    } else {
        ctx.say(&format!(
            "Took {files_taken} {} from {took} {}{}.",
            if files_taken == 1 { "file" } else { "files" },
            if took == 1 { "bundle" } else { "bundles" },
            if keep { ", and left them on the stick" } else { ", and removed those bundles from the stick" }
        ));
    }
    if refused > 0 {
        return refuse(format!("{refused} {} for you could not be opened, as said above.", if refused == 1 { "bundle" } else { "bundles" }));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
