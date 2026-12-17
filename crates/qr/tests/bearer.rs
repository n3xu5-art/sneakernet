//! The parts, the codes, the pictures and the paper, round trip. The messages here are made-up bytes; nothing is secret.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use sneakernet_qr::{DEFAULT_FRAGMENT, Decoder, Encoder, Fault, Kind, MAX_MESSAGE, Outcome, paper, qr, typed};

/// A small deterministic generator, so a failure can be run again.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.below(i + 1));
        }
    }
}

fn message(seed: u64, len: usize) -> Vec<u8> {
    Rng(seed | 1).bytes(len)
}

fn whole(decoder: &Decoder) -> Option<(Kind, Vec<u8>)> {
    match decoder.message().unwrap() {
        Outcome::Whole { kind, bytes } => Some((kind, bytes)),
        Outcome::Partial(_) => None,
    }
}

fn pure(kind: Kind, bytes: &[u8]) -> Vec<String> {
    Encoder::new(kind, bytes, DEFAULT_FRAGMENT).unwrap().pure_parts().unwrap()
}

#[test]
fn round_trips_at_the_sizes_that_matter() {
    for (i, len) in [1, 1024, 4096, MAX_MESSAGE].into_iter().enumerate() {
        let bytes = message(i as u64 + 1, len);
        let mut encoder = Encoder::new(Kind::Bundle, &bytes, DEFAULT_FRAGMENT).unwrap();
        let mut decoder = Decoder::new();
        for _ in 0..encoder.sequence_len() {
            decoder.receive(&encoder.next_part().unwrap()).unwrap();
        }
        assert_eq!(whole(&decoder), Some((Kind::Bundle, bytes)), "{len} bytes");
    }
}

#[test]
fn a_card_is_its_own_kind() {
    let bytes = message(9, 300);
    let mut decoder = Decoder::new();
    for part in pure(Kind::Card, &bytes) {
        assert!(part.starts_with("ur:sn-card/"));
        decoder.receive(&part).unwrap();
    }
    assert_eq!(whole(&decoder), Some((Kind::Card, bytes)));
}

#[test]
fn over_the_cap_and_nothing_are_refused() {
    assert_eq!(Encoder::new(Kind::Bundle, &vec![7; MAX_MESSAGE + 1], DEFAULT_FRAGMENT).err(), Some(Fault::TooBig));
    assert_eq!(Encoder::new(Kind::Bundle, &[], DEFAULT_FRAGMENT).err(), Some(Fault::Empty));
    assert_eq!(Encoder::new(Kind::Bundle, b"x", 3).err(), Some(Fault::FragmentSize));
    assert_eq!(Encoder::new(Kind::Bundle, b"x", 100_000).err(), Some(Fault::FragmentSize));
}

#[test]
fn pure_parts_are_the_first_parts_and_do_not_move_the_stream() {
    let bytes = message(3, 2000);
    let mut encoder = Encoder::new(Kind::Bundle, &bytes, DEFAULT_FRAGMENT).unwrap();
    let pure = encoder.pure_parts().unwrap();
    assert_eq!(pure.len(), encoder.sequence_len());
    for part in &pure {
        assert_eq!(&encoder.next_part().unwrap(), part);
    }
    // After the pure ones come fountain parts, and they go on.
    let more: Vec<String> = encoder.by_ref().take(30).collect();
    assert_eq!(more.len(), 30);
}

#[test]
fn parts_in_reversed_and_shuffled_order() {
    let bytes = message(4, 5000);
    let mut parts = pure(Kind::Bundle, &bytes);
    parts.reverse();
    let mut decoder = Decoder::new();
    parts.iter().for_each(|p| decoder.receive(p).unwrap());
    assert_eq!(whole(&decoder).unwrap().1, bytes);
    for seed in 1..=5 {
        Rng(seed * 7919).shuffle(&mut parts);
        let mut decoder = Decoder::new();
        parts.iter().for_each(|p| decoder.receive(p).unwrap());
        assert_eq!(whole(&decoder).unwrap().1, bytes, "shuffle {seed}");
    }
}

#[test]
fn a_third_of_the_frames_dropped_still_finishes() {
    for (seed, len) in [(5, 8000), (7, 3000), (9, 500), (21, 20_000), (23, MAX_MESSAGE)] {
        let bytes = message(seed, len);
        for lost in 0..3_usize {
            // The frames `sn qr write` makes are the pure parts and as many fountain parts again, and the player goes round and round them.
            // A camera that misses every third frame must finish within two rounds: the fountain parts are what make it possible, since
            // with the pure parts alone a missing frame is missing for good.
            let mut encoder = Encoder::new(Kind::Bundle, &bytes, DEFAULT_FRAGMENT).unwrap();
            let n = encoder.sequence_len();
            let frames: Vec<String> = encoder.by_ref().take(2 * n).collect();
            let mut decoder = Decoder::new();
            // The misses are as random as a hand's: one frame in three, by a fixed generator.
            let mut rng = Rng(1000 + lost as u64 * 31 + len as u64);
            for frame in frames.iter().cycle().take(4 * n) {
                if rng.below(3) != 0 {
                    decoder.receive(frame).unwrap();
                }
            }
            assert!(whole(&decoder).is_some_and(|w| w.1 == bytes), "{len} bytes, frames lost from {lost}");
        }
    }
}

#[test]
fn progress_says_how_far_along() {
    let bytes = message(6, 2000);
    let parts = pure(Kind::Bundle, &bytes);
    let mut decoder = Decoder::new();
    assert_eq!(decoder.progress().total, 0);
    decoder.receive(&parts[0]).unwrap();
    decoder.receive(&parts[0]).unwrap();
    let progress = decoder.progress();
    assert_eq!((progress.resolved, progress.total, progress.received), (1, parts.len(), 1));
    assert_eq!(progress.about_more(), parts.len() - 1);
    assert!(matches!(decoder.message().unwrap(), Outcome::Partial(_)));
}

#[test]
fn the_decoder_refuses_mixed_kinds_and_mixed_messages() {
    let a = pure(Kind::Bundle, &message(11, 2000));
    let b = pure(Kind::Bundle, &message(13, 2000));
    let card = pure(Kind::Card, &message(11, 2000));
    let mut decoder = Decoder::new();
    decoder.receive(&a[0]).unwrap();
    assert!(matches!(decoder.receive(&card[1]), Err(Fault::OtherKind { .. })));
    assert_eq!(decoder.receive(&b[1]), Err(Fault::OtherMessage));
    // Another message with another count is refused too.
    let short = pure(Kind::Bundle, &message(15, 900));
    assert_eq!(decoder.receive(&short[0]), Err(Fault::OtherMessage));
    // What was refused changed nothing: the first message still finishes.
    a.iter().for_each(|p| decoder.receive(p).unwrap());
    assert_eq!(whole(&decoder).unwrap().1, message(11, 2000));
}

#[test]
fn the_decoder_refuses_what_is_not_a_part_and_caps_what_it_holds() {
    let mut decoder = Decoder::new();
    for bad in ["", "hello", "ur:", "ur:bytes/1-2/aeadaolazmjyfn", "ur:sn-bundle/abc", "ur:sn-bundle/0-3/aeadaolazmjyfn", "ur:sn-bundle/1-3"] {
        assert!(decoder.receive(bad).is_err(), "{bad}");
    }
    assert_eq!(decoder.receive("ur:sn-bundle/1-999999/aeadaolazmjyfn"), Err(Fault::TooManyFragments));
    let long = format!("ur:sn-bundle/1-3/{}", "ae".repeat(600));
    assert_eq!(decoder.receive(&long), Err(Fault::TooLong));
    assert_eq!(decoder.progress().received, 0);
    // A part with a right shape and a wrong checksum is damaged, not a panic.
    let part = pure(Kind::Bundle, &message(13, 500))[0].clone();
    let mut broken = part.into_bytes();
    let last = broken.len() - 1;
    broken[last] = if broken[last] == b'a' { b'b' } else { b'a' };
    assert!(decoder.receive(&String::from_utf8(broken).unwrap()).is_err());
}

#[test]
fn typed_words_read_back() {
    let bytes = message(14, 1500);
    let parts = pure(Kind::Bundle, &bytes);
    let printed = typed::to_words(&parts[2]).unwrap();
    assert!(printed.starts_with(&format!("ur:sn-bundle/3-{}/ ", parts.len())));
    // As printed.
    assert_eq!(typed::to_part(&printed).unwrap(), parts[2]);
    // In the wrong case, with extra spaces and line breaks.
    let messy = printed.to_uppercase().replace(' ', "   \n ");
    assert_eq!(typed::to_part(&messy).unwrap(), parts[2]);
    // Every part, typed, finishes the message.
    let mut decoder = Decoder::new();
    for part in &parts {
        decoder.receive(&typed::to_part(&typed::to_words(part).unwrap()).unwrap()).unwrap();
    }
    assert_eq!(whole(&decoder).unwrap().1, bytes);
}

#[test]
fn a_mistyped_word_is_refused_by_name_and_a_slip_that_is_a_word_by_the_checksum() {
    let parts = pure(Kind::Bundle, &message(15, 1500));
    let printed = typed::to_words(&parts[0]).unwrap();
    let mut words: Vec<&str> = printed.split(' ').collect();
    // words[0] is the prefix, so the twelfth word is at 12.
    words[12] = "abcd";
    let err = typed::to_part(&words.join(" ")).unwrap_err();
    assert_eq!(err.to_string(), "word 12, 'abcd', isn't a Bytewords word.");
    // Swap two words that are both words: the part is no longer what was printed, and the checksum says so.
    let mut words: Vec<&str> = printed.split(' ').collect();
    words.swap(3, 4);
    if words[3] != words[4] {
        let slipped = typed::to_part(&words.join(" ")).unwrap();
        assert_eq!(Decoder::new().receive(&slipped), Err(Fault::Damaged));
    }
    assert_eq!(typed::to_part("ur:sn-bundle/1-3/"), Err(Fault::NoWords));
    assert!(typed::to_part("hello there").is_err());
}

#[test]
fn a_typed_file_is_split_into_parts() {
    let parts = pure(Kind::Card, &message(16, 700));
    let file: String = parts.iter().map(|p| typed::to_words(p).unwrap()).collect::<Vec<_>>().join("\n\n");
    let split = typed::split(&file);
    assert_eq!(split.len(), parts.len());
    // On one line, or one word to a line, the same.
    assert_eq!(typed::split(&file.replace('\n', " ")).len(), parts.len());
    assert_eq!(typed::split(&file.replace(' ', "\n")).len(), parts.len());
    let back: Vec<String> = split.iter().map(|s| typed::to_part(s).unwrap()).collect();
    assert_eq!(back, parts);
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Pictures

fn grey(png_bytes: &[u8]) -> (usize, usize, Vec<u8>) {
    let mut reader = png::Decoder::new(Cursor::new(png_bytes)).read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut buf).unwrap();
    assert_eq!(info.color_type, png::ColorType::Grayscale);
    (info.width as usize, info.height as usize, buf)
}

fn png_of(w: usize, h: usize, pixels: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, w as u32, h as u32);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header().unwrap().write_image_data(pixels).unwrap();
    out
}

fn rotate90(w: usize, h: usize, p: &[u8]) -> (usize, usize, Vec<u8>) {
    let mut out = vec![0; p.len()];
    for y in 0..h {
        for x in 0..w {
            out[x * h + (h - 1 - y)] = p[y * w + x];
        }
    }
    (h, w, out)
}

fn salt_and_pepper(p: &[u8], seed: u64) -> Vec<u8> {
    let mut rng = Rng(seed);
    p.iter().map(|&v| if rng.below(100) < 2 { if rng.below(2) == 0 { 0 } else { 255 } } else { v }).collect()
}

fn shrink(w: usize, p: &[u8], by: usize) -> (usize, usize, Vec<u8>) {
    let (nw, nh) = (w / by, p.len() / w / by);
    let mut out = Vec::with_capacity(nw * nh);
    for y in 0..nh {
        for x in 0..nw {
            let mut sum = 0_usize;
            for dy in 0..by {
                for dx in 0..by {
                    sum += usize::from(p[(y * by + dy) * w + x * by + dx]);
                }
            }
            out.push((sum / (by * by)) as u8);
        }
    }
    (nw, nh, out)
}

fn reads_as(png_bytes: &[u8], part: &str, what: &str) {
    let found = qr::read(png_bytes).unwrap();
    assert_eq!(found.len(), 1, "{what}: found {} codes", found.len());
    assert_eq!(found[0], part.to_ascii_uppercase(), "{what}");
    // And what it read is a part that the decoder takes.
    Decoder::new().receive(&found[0]).unwrap();
}

#[test]
fn a_code_reads_back_from_its_picture_and_from_damaged_copies() {
    let bytes = message(20, 4096);
    let mut encoder = Encoder::new(Kind::Bundle, &bytes, DEFAULT_FRAGMENT).unwrap();
    let n = encoder.sequence_len();
    let frames: Vec<String> = encoder.by_ref().take(2 * n).collect();
    let mut decoder = Decoder::new();
    for (i, frame) in frames.iter().enumerate() {
        let image = qr::image(frame).unwrap();
        reads_as(&image, frame, &format!("frame {} as drawn", i + 1));
        let (w, h, pixels) = grey(&image);
        let (rw, rh, r90) = rotate90(w, h, &pixels);
        reads_as(&png_of(rw, rh, &r90), frame, &format!("frame {} turned 90 degrees", i + 1));
        let mut r180 = pixels.clone();
        r180.reverse();
        reads_as(&png_of(w, h, &r180), frame, &format!("frame {} turned 180 degrees", i + 1));
        reads_as(&png_of(w, h, &salt_and_pepper(&pixels, 77 + i as u64)), frame, &format!("frame {} with 2% noise", i + 1));
        let (sw, sh, small) = shrink(w, &pixels, qr::PIXELS_PER_MODULE / 2);
        reads_as(&png_of(sw, sh, &small), frame, &format!("frame {} at 2 pixels a module", i + 1));
        // The picture drawn at 2 pixels a module to begin with reads too.
        reads_as(&qr::image_scaled(frame, 2).unwrap(), frame, &format!("frame {} drawn at 2 pixels a module", i + 1));
        for text in qr::read(&image).unwrap() {
            decoder.receive(&text).unwrap();
        }
    }
    assert_eq!(whole(&decoder).unwrap().1, bytes);
}

#[test]
fn a_picture_with_no_code_gives_none_and_a_bad_picture_a_sentence() {
    let blank = png_of(50, 50, &[255; 2500]);
    assert_eq!(qr::read(&blank).unwrap(), Vec::<String>::new());
    let err = qr::read(b"not a picture").unwrap_err();
    assert!(err.to_string().starts_with("That picture can't be read"), "{err}");
    assert!(qr::read(&[]).is_err());
}

#[test]
fn two_codes_in_one_picture_are_both_read() {
    let parts = pure(Kind::Card, &message(21, 600));
    let a = grey(&qr::image(&parts[0]).unwrap());
    let b = grey(&qr::image(&parts[1]).unwrap());
    assert_eq!((a.0, a.1), (b.0, b.1));
    let (w, h) = (a.0, a.1);
    let mut both = vec![255_u8; w * 2 * h];
    for y in 0..h {
        both[y * 2 * w..y * 2 * w + w].copy_from_slice(&a.2[y * w..(y + 1) * w]);
        both[y * 2 * w + w..(y + 1) * 2 * w].copy_from_slice(&b.2[y * w..(y + 1) * w]);
    }
    let mut found = qr::read(&png_of(2 * w, h, &both)).unwrap();
    found.sort();
    let mut expected = vec![parts[0].to_ascii_uppercase(), parts[1].to_ascii_uppercase()];
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn the_terminal_form_is_as_wide_as_it_says() {
    let part = &pure(Kind::Bundle, &message(22, 300))[0];
    let lines = qr::terminal(part).unwrap();
    let width = qr::terminal_width(part).unwrap();
    assert!(lines.iter().all(|l| l.chars().count() == width));
    assert_eq!(lines.len(), width.div_ceil(2));
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Paper

fn tool(name: &str) -> bool {
    Command::new(name).arg("-v").output().is_ok()
}

/// Poppler and qpdf are needed. Here a missing one skips the test with a message; in CI (`CI` is set) it fails.
fn have_pdf_tools() -> bool {
    let ok = tool("pdftoppm") && tool("pdftotext") && tool("qpdf");
    if !ok {
        assert!(std::env::var_os("CI").is_none(), "pdftoppm, pdftotext and qpdf must be installed in CI");
        eprintln!("skipped: pdftoppm, pdftotext or qpdf is not installed (CI requires them)");
    }
    ok
}

fn write_pdf(dir: &Path, parts: &[String], title: &str) -> std::path::PathBuf {
    let path = dir.join("pages.pdf");
    std::fs::write(&path, paper::pdf(parts, title).unwrap()).unwrap();
    path
}

#[test]
fn the_pdf_passes_qpdf_and_says_what_it_is() {
    if !have_pdf_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for len in [1, 700, 5000, MAX_MESSAGE] {
        let parts = pure(Kind::Bundle, &message(30, len));
        let path = write_pdf(dir.path(), &parts, "Sneakernet bundle (made up)");
        let out = Command::new("qpdf").arg("--check").arg(&path).output().unwrap();
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(out.status.success(), "{len} bytes: qpdf said: {said}");
        assert!(!said.contains("WARNING"), "{len} bytes: qpdf warned: {said}");
        assert!(said.contains("PDF Version: 1.4"), "{said}");
    }
    let pdf = std::fs::read(dir.path().join("pages.pdf")).unwrap();
    let text = String::from_utf8_lossy(&pdf);
    assert!(text.contains("/Lang (en)") && text.contains("/Title <FEFF"), "title and language are set");
    // A4 wide, Letter tall, and nothing embedded: Courier by name.
    assert!(text.contains("/MediaBox [0 0 595.28 792.00]") && text.contains("/BaseFont /Courier"));
    assert!(!text.contains("/FontFile"));
}

#[test]
fn every_page_of_the_pdf_reads_back_to_the_whole_message() {
    if !have_pdf_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    for (seed, len) in [(31, 1), (32, 1000), (33, 4096)] {
        let bytes = message(seed, len);
        let parts = pure(Kind::Bundle, &bytes);
        let path = write_pdf(dir.path(), &parts, "Sneakernet bundle (made up)");
        let prefix = dir.path().join(format!("page{len}"));
        let status = Command::new("pdftoppm").args(["-r", "150", "-png"]).arg(&path).arg(&prefix).status().unwrap();
        assert!(status.success());
        let mut pages: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with(&format!("page{len}-")))
            .collect();
        pages.sort();
        assert_eq!(pages.len(), parts.len().div_ceil(2), "{len} bytes: pages");
        let mut decoder = Decoder::new();
        let mut codes = 0;
        for page in &pages {
            let found = qr::read(&std::fs::read(page).unwrap()).unwrap();
            // Two to a page, one on the last page of an odd count.
            assert!(!found.is_empty() && found.len() <= 2, "{len} bytes: {} found on {}", found.len(), page.display());
            codes += found.len();
            found.iter().for_each(|f| decoder.receive(f).unwrap());
        }
        assert_eq!(codes, parts.len());
        assert_eq!(whole(&decoder).unwrap().1, bytes, "{len} bytes");
    }
}

#[test]
fn the_pdf_text_holds_every_parts_words_and_the_header() {
    if !have_pdf_tools() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let parts = pure(Kind::Card, &message(34, 1500));
    let path = write_pdf(dir.path(), &parts, "Sneakernet contact card");
    let out = Command::new("pdftotext").arg("-layout").arg(&path).arg("-").output().unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let squashed: String = text.split_whitespace().collect::<Vec<_>>().join(" ");
    for (i, part) in parts.iter().enumerate() {
        let words = typed::to_words(part).unwrap();
        assert!(squashed.contains(&words), "part {} is not in the text of the pdf", i + 1);
    }
    for expected in ["Sneakernet contact card", "Page 1 of ", "Scan the codes in any order.", "sn qr read --typed"] {
        assert!(squashed.contains(expected), "missing: {expected}");
    }
}

#[test]
fn page_text_is_the_parts_as_paragraphs() {
    let parts = pure(Kind::Card, &message(35, 900));
    let text = paper::text(&parts).unwrap();
    let paragraphs: Vec<&str> = text.trim_end().split("\n\n").collect();
    assert_eq!(paragraphs.len(), parts.len());
    for (paragraph, part) in paragraphs.iter().zip(&parts) {
        assert_eq!(*paragraph, typed::to_words(part).unwrap());
        assert!(!paragraph.contains('\n'));
    }
    assert!(paper::text(&[]).unwrap().trim().is_empty());
    assert_eq!(paper::pdf(&[], "x").err(), Some(Fault::NoParts));
}

#[test]
fn a_hostile_title_stays_inside_the_file_format() {
    let parts = pure(Kind::Card, &message(36, 100));
    let pdf = paper::pdf(&parts, "Odd (title) \\ with \u{1F600} and \u{e9}").unwrap();
    assert!(pdf.starts_with(b"%PDF-1.4"));
    assert!(pdf.ends_with(b"%%EOF\n"));
}

mod properties {
    use proptest::prelude::*;
    use sneakernet_qr::{Decoder, Kind, typed};

    proptest! {
        /// No text, however odd, makes the decoder or the typed reader panic.
        #[test]
        fn no_text_panics_the_decoder(text in ".{0,300}") {
            let mut decoder = Decoder::new();
            let _ = decoder.receive(&text);
            let _ = typed::to_part(&text);
            let _ = typed::split(&text);
            let _ = decoder.message();
        }

        /// Text shaped like a part, with any numbers and any letters, doesn't either.
        #[test]
        fn no_part_shaped_text_panics_the_decoder(kind in prop::sample::select(vec!["sn-bundle", "SN-CARD", "bytes", ""]), a in 0_u64..100_000_000_000, b in 0_u64..100_000_000_000, body in "[a-z]{0,400}") {
            let mut decoder = Decoder::new();
            let text = format!("ur:{kind}/{a}-{b}/{body}");
            let _ = decoder.receive(&text);
            let _ = decoder.receive(&text);
            let _ = typed::to_part(&text);
            let _ = decoder.message();
            let _ = decoder.progress();
        }

        /// Any message, cut any way, in any order with a third lost, comes back.
        #[test]
        fn any_message_comes_back(bytes in prop::collection::vec(any::<u8>(), 1..3000), fragment in 16_usize..400, seed in any::<u64>()) {
            let mut encoder = sneakernet_qr::Encoder::new(Kind::Bundle, &bytes, fragment).unwrap();
            let n = encoder.sequence_len();
            let mut frames: Vec<String> = encoder.by_ref().take(2 * n + 3).collect();
            // Drop every third, then a deterministic shuffle.
            let mut state = seed | 1;
            let mut index = 0;
            frames.retain(|_| { index += 1; index % 3 != 0 });
            for i in (1..frames.len()).rev() {
                state ^= state << 13; state ^= state >> 7; state ^= state << 17;
                frames.swap(i, (state % (i as u64 + 1)) as usize);
            }
            let mut decoder = Decoder::new();
            for frame in &frames { decoder.receive(frame).unwrap(); }
            match decoder.message().unwrap() {
                sneakernet_qr::Outcome::Whole { bytes: got, .. } => prop_assert_eq!(got, bytes),
                // A third lost and half again sent: finishing is expected, but a fountain code has no promise, so only a wrong answer fails.
                sneakernet_qr::Outcome::Partial(_) => {}
            }
        }

        /// Whatever the words, typed text that is turned into a part is a part the decoder can read the shape of.
        #[test]
        fn typed_words_that_pass_are_parts(words in prop::collection::vec("[a-z]{4}", 1..30)) {
            if let Ok(part) = typed::to_part(&format!("ur:sn-card/1-2/ {}", words.join(" "))) {
                prop_assert!(part.starts_with("ur:sn-card/1-2/"));
                prop_assert_eq!(part.len(), "ur:sn-card/1-2/".len() + 2 * words.len());
            }
        }
    }
}
