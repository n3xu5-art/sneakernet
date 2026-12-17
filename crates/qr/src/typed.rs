//! Typed words read back (`SPEC.md` §7.4). A printed part is its `ur:` prefix and then its fragment in standard-style Bytewords: four-letter
//! words with spaces. Someone who can't scan a code types them, in any case and with any spaces, and this turns them into the minimal form
//! that [`crate::Decoder`] reads. The words' own checksum, which the decoder checks, catches a slip that is still a word.

use std::collections::HashMap;
use std::sync::OnceLock;

use ur::bytewords::{Style, encode};

use crate::{Fault, shown};

/// How many characters of a mistyped word are said back.
const SHOWN_WORD: usize = 16;

/// The 256 Bytewords, each with the byte it stands for.
fn words() -> &'static HashMap<String, u8> {
    static WORDS: OnceLock<HashMap<String, u8>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let all: Vec<u8> = (0..=255).collect();
        // The encoding ends with four more words, the checksum of the bytes; the first 256 are the list.
        encode(&all, Style::Standard).split(' ').take(256).zip(0_u8..=255).map(|(word, byte)| (word.to_owned(), byte)).collect()
    })
}

/// A part as typed, in standard Bytewords with its `ur:<type>/<n>-<count>/` prefix, as the minimal text [`crate::Decoder::receive`] reads.
/// A word that isn't a Bytewords word is refused by its number and the word ("word 12, 'abcd', isn't a Bytewords word.").
pub fn to_part(text: &str) -> Result<String, Fault> {
    let text = text.trim();
    // The prefix is everything up to and with its second slash: `ur:<type>/<n>-<count>/`.
    let mut slashes = text.match_indices('/').map(|(at, _)| at);
    let (Some(_), Some(second)) = (slashes.next(), slashes.next()) else { return Err(Fault::BadIndices) };
    let (prefix, words_text) = text.split_at(second + 1);
    if !prefix.get(..3).is_some_and(|start| start.eq_ignore_ascii_case("ur:")) {
        return Err(Fault::NotAPart);
    }
    let mut minimal = String::with_capacity(words_text.len() / 2);
    let mut count = 0_usize;
    for (at, word) in words_text.split_whitespace().enumerate() {
        let lower = word.to_ascii_lowercase();
        if !words().contains_key(&lower) {
            return Err(Fault::BadWord { number: at + 1, word: shown(word, SHOWN_WORD) });
        }
        let mut letters = lower.chars();
        if let (Some(first), Some(last)) = (letters.next(), letters.next_back()) {
            minimal.push(first);
            minimal.push(last);
        }
        count += 1;
    }
    if count == 0 {
        return Err(Fault::NoWords);
    }
    Ok(format!("{}{minimal}", prefix.to_ascii_lowercase()))
}

/// Splits what was typed or pasted into one text for each part. A part starts at a word that begins with `ur:`; lines, blank lines and
/// spaces between words don't matter.
pub fn split(text: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        let starts = word.get(..3).is_some_and(|start| start.eq_ignore_ascii_case("ur:"));
        match parts.last_mut() {
            Some(last) if !starts => {
                last.push(' ');
                last.push_str(word);
            }
            _ if starts => parts.push(word.to_owned()),
            // Words before the first prefix belong to no part.
            _ => {}
        }
    }
    parts
}

/// A part as it is printed under its code: its `ur:<type>/<n>-<count>/` prefix, then its fragment in standard-style Bytewords, four-letter
/// words with spaces. The reverse of [`to_part`].
pub fn to_words(part: &str) -> Result<String, Fault> {
    let part = part.trim();
    let (prefix, minimal) = part.rsplit_once('/').ok_or(Fault::NotAPart)?;
    let bytes = ur::bytewords::decode(&minimal.to_ascii_lowercase(), Style::Minimal).map_err(|_| Fault::Damaged)?;
    Ok(format!("{}/ {}", prefix.to_ascii_lowercase(), encode(&bytes, Style::Standard)))
}
