//! The names this program takes from a person or a stranger, and what it makes of a file name that arrives.

/// The most characters of a contact name, the name you keep someone under.
pub const MAX_CONTACT: usize = 32;
/// The most characters of the name a person gives themselves.
pub const MAX_SELF_NAME: usize = 64;
/// The most bytes of a received file's name.
pub const MAX_FILE_NAME: usize = 255;

/// Whether `name` can be a contact name: 1 to [`MAX_CONTACT`] characters, lowercase letters, digits and `-`.
pub fn good_contact(name: &str) -> bool {
    (1..=MAX_CONTACT).contains(&name.chars().count()) && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// Whether `c` moves, reorders or hides what a terminal shows, which no name may hold: control characters, the bidirectional marks,
/// embeddings and isolates, the zero-width characters and the byte order mark.
pub fn hides(c: char) -> bool {
    c.is_control() || matches!(c, '\u{ad}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

/// Whether `name` can be what a person calls themselves: 1 to [`MAX_SELF_NAME`] printable characters, no control characters, and nothing that
/// hides or reorders what is shown.
pub fn good_self_name(name: &str) -> bool {
    (1..=MAX_SELF_NAME).contains(&name.chars().count()) && !name.chars().any(hides) && !name.trim().is_empty()
}

/// A file name made safe from what a sender wrote: its base name only (after the last `/` or `\`), no control or hiding characters, no `..`,
/// no leading `.`, at most [`MAX_FILE_NAME`] bytes. Never empty: a name with nothing left is `file`.
pub fn clean_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let mut cleaned: String = base.chars().filter(|c| !hides(*c)).collect();
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }
    let cleaned = cleaned.trim_start_matches('.').trim();
    let cut = truncated(cleaned, MAX_FILE_NAME);
    if cut.is_empty() { "file".to_owned() } else { cut.to_owned() }
}

/// The name for the `n`th file of that name (`n` of 1 is the name itself): ` (2)` goes before the extension, and the whole stays within
/// [`MAX_FILE_NAME`] bytes.
pub fn numbered(name: &str, n: usize) -> String {
    if n <= 1 {
        return name.to_owned();
    }
    let (stem, extension) = match name.rfind('.') {
        Some(at) if at > 0 => name.split_at(at),
        _ => (name, ""),
    };
    let suffix = format!(" ({n}){extension}");
    format!("{}{suffix}", truncated(stem, MAX_FILE_NAME.saturating_sub(suffix.len())))
}

/// `text` cut to at most `bytes` bytes, at a character boundary.
fn truncated(text: &str, bytes: usize) -> &str {
    let mut end = text.len().min(bytes);
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default()
}

/// A name for a file made from what a person calls themselves: letters, digits, `-` and `_` kept, anything else a `-`.
pub fn file_safe(name: &str) -> String {
    let safe: String = name.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '_' { c } else { '-' }).collect();
    let safe = safe.trim_matches('-');
    if safe.is_empty() { "me".to_owned() } else { safe.to_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_names() {
        assert!(good_contact("alice"));
        assert!(good_contact("a-1"));
        assert!(good_contact(&"a".repeat(32)));
        assert!(!good_contact(""));
        assert!(!good_contact(&"a".repeat(33)));
        assert!(!good_contact("Alice"));
        assert!(!good_contact("al ice"));
        assert!(!good_contact("al/ice"));
        assert!(!good_contact("é"));
    }

    #[test]
    fn self_names() {
        assert!(good_self_name("Alice B."));
        assert!(good_self_name("Ünï"));
        assert!(!good_self_name(""));
        assert!(!good_self_name("   "));
        assert!(!good_self_name("a\nb"));
        assert!(!good_self_name("a\u{202e}b"));
        assert!(!good_self_name(&"a".repeat(65)));
    }

    #[test]
    fn cleaned_names() {
        assert_eq!(clean_file_name("../x"), "x");
        assert_eq!(clean_file_name("..\\..\\x.txt"), "x.txt");
        assert_eq!(clean_file_name(".hidden"), "hidden");
        assert_eq!(clean_file_name("a\u{1}b\u{7f}.txt"), "ab.txt");
        assert_eq!(clean_file_name("a..b"), "a.b");
        assert_eq!(clean_file_name(".."), "file");
        assert_eq!(clean_file_name("dir/"), "file");
        assert_eq!(clean_file_name("/etc/passwd"), "passwd");
        assert_eq!(clean_file_name(&"é".repeat(200)).len(), 254);
    }

    #[test]
    fn numbered_names() {
        assert_eq!(numbered("a.txt", 1), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("a", 3), "a (3)");
        assert_eq!(numbered(".x", 2), ".x (2)");
        assert!(numbered(&"é".repeat(127), 12).len() <= MAX_FILE_NAME);
    }

    #[test]
    fn file_safe_names() {
        assert_eq!(file_safe("Alice B."), "Alice-B");
        assert_eq!(file_safe("../.."), "me");
    }
}
