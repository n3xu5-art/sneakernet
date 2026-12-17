//! Parts on paper (`SPEC.md` §7.3): a PDF 1.4 written by hand, and the same parts as plain text.
//!
//! Each page holds two parts. A part is its QR code, drawn as filled squares so that it prints sharp at any size, and under it the part as
//! text in 9-point Courier, a standard font, so nothing is embedded and the words can be copied out of the PDF. The content of a page stays
//! within 190 by 250 mm, centred on a page 210 mm wide and 279.4 mm tall, so it prints whole on A4 and on US Letter.

use std::fmt::Write as _;

use crate::qr::{self, Matrix, QUIET};
use crate::typed::to_words;
use crate::{Fault, shown};

/// Points to a millimetre.
const MM: f64 = 72.0 / 25.4;
/// The page: 210 by 279.4 mm, which is A4's width and Letter's height.
const PAGE_W: f64 = 210.0 * MM;
const PAGE_H: f64 = 279.4 * MM;
/// The content: 190 by 250 mm, centred.
const BOX_W: f64 = 190.0 * MM;
const BOX_H: f64 = 250.0 * MM;
const LEFT: f64 = (PAGE_W - BOX_W) / 2.0;
const TOP: f64 = PAGE_H - (PAGE_H - BOX_H) / 2.0;
/// Courier is 0.6 em wide: at 9 points, 5.4. A line holds a little fewer than that many, to be safe.
const TEXT_SIZE: f64 = 9.0;
const TEXT_LEAD: f64 = 11.0;
const TEXT_CHARS: usize = 96;
/// The header: how tall it is, and how long a line of its instructions may be (Helvetica 10 point, about 5.5 points a character, at most).
const HEADER_H: f64 = 76.0;
const HEADER_CHARS: usize = 96;
const GAP: f64 = 10.0;
/// The longest title shown, in characters.
const TITLE_CHARS: usize = 80;
/// How many parts to a page.
pub const PARTS_PER_PAGE: usize = 2;

/// What the header tells the reader to do.
pub const INSTRUCTIONS: &str = "Scan the codes in any order. If a code won't scan, type the words under it into `sn qr read --typed`.";

/// The parts as plain text for a screen reader or for copying by hand: each part as it is printed, its prefix and then its words, one to a
/// paragraph with a blank line between.
pub fn text(parts: &[String]) -> Result<String, Fault> {
    let paragraphs: Result<Vec<String>, Fault> = parts.iter().map(|p| to_words(p)).collect();
    let mut out = paragraphs?.join("\n\n");
    out.push('\n');
    Ok(out)
}

/// Breaks text at spaces into lines of at most `width` characters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.len() + 1 + word.len() <= width => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.to_owned()),
        }
    }
    lines
}

/// A string for a content stream: Latin-1 as WinAnsi has it, `?` for the rest, with the three characters PDF needs escaped.
fn literal(text: &str) -> String {
    let mut out = String::from("(");
    for c in text.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            // Latin-1 above the controls is written as an octal escape, so the file stays ASCII.
            '\u{a0}'..='\u{ff}' => {
                let _ = write!(out, "\\{:03o}", u32::from(c));
            }
            _ => out.push('?'),
        }
    }
    out.push(')');
    out
}

/// A string for the document's title, as UTF-16BE in hex, so any title keeps its letters.
fn title_string(text: &str) -> String {
    let mut out = String::from("<FEFF");
    for unit in text.encode_utf16() {
        let _ = write!(out, "{unit:04X}");
    }
    out.push('>');
    out
}

/// One page's content stream.
fn page_content(title: &str, number: usize, pages: usize, slots: &[(&Matrix, Vec<String>)]) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "0 g");
    let top = TOP;
    let _ = writeln!(s, "BT /F2 14 Tf {:.2} {:.2} Td {} Tj ET", LEFT, top - 14.0, literal(&shown(title, TITLE_CHARS)));
    let _ = writeln!(s, "BT /F1 10 Tf {:.2} {:.2} Td {} Tj ET", LEFT, top - 28.0, literal(&format!("Page {number} of {pages}")));
    for (i, line) in wrap(INSTRUCTIONS, HEADER_CHARS).iter().enumerate() {
        let _ = writeln!(s, "BT /F1 10 Tf {:.2} {:.2} Td {} Tj ET", LEFT, top - 44.0 - 13.0 * i as f64, literal(line));
    }
    let slot_h = (BOX_H - HEADER_H) / PARTS_PER_PAGE as f64;
    for (i, (matrix, lines)) in slots.iter().enumerate() {
        let slot_top = top - HEADER_H - slot_h * i as f64;
        let text_h = TEXT_LEAD * lines.len() as f64;
        let side = (slot_h - text_h - GAP * 2.0).min(BOX_W).clamp(40.0, 262.0);
        let size = (matrix.width + 2 * QUIET) as f64;
        let unit = side / size;
        // The code: one path of filled squares, a run of dark modules to a rectangle, drawn in module units and scaled once.
        let x0 = LEFT + (BOX_W - side) / 2.0;
        let y0 = slot_top - GAP - side;
        let _ = writeln!(s, "q {unit:.5} 0 0 {unit:.5} {x0:.3} {y0:.3} cm");
        for y in 0..matrix.width {
            let mut x = 0;
            while x < matrix.width {
                if matrix.is_dark(x, y) {
                    let start = x;
                    while x < matrix.width && matrix.is_dark(x, y) {
                        x += 1;
                    }
                    let _ = writeln!(s, "{} {} {} 1 re", start + QUIET, matrix.width - 1 - y + QUIET, x - start);
                } else {
                    x += 1;
                }
            }
        }
        let _ = writeln!(s, "f Q");
        // The words under it.
        let _ = writeln!(s, "BT /F3 {TEXT_SIZE} Tf {TEXT_LEAD} TL {:.2} {:.2} Td", LEFT, y0 - GAP - TEXT_SIZE);
        for line in lines {
            let _ = writeln!(s, "{} Tj T*", literal(line));
        }
        let _ = writeln!(s, "ET");
    }
    s
}

/// A PDF of the parts, two to a page, with `title` at the top of every page and as the document's title. Parts are as [`crate::Encoder`] makes
/// them; paper needs only [`crate::Encoder::pure_parts`].
pub fn pdf(parts: &[String], title: &str) -> Result<Vec<u8>, Fault> {
    if parts.is_empty() {
        return Err(Fault::NoParts);
    }
    let prepared: Result<Vec<(Matrix, Vec<String>)>, Fault> = parts.iter().map(|p| Ok((qr::matrix(p)?, wrap(&to_words(p)?, TEXT_CHARS)))).collect();
    let prepared = prepared?;
    let pages = prepared.len().div_ceil(PARTS_PER_PAGE);

    // Objects: 1 the catalog, 2 the page tree, 3 the information, 4 to 6 the fonts, then a page and its content for each page.
    let first_page = 7;
    let mut objects: Vec<Vec<u8>> = Vec::new();
    let kids: String = (0..pages).map(|i| format!("{} 0 R", first_page + 2 * i)).collect::<Vec<_>>().join(" ");
    objects.push(b"<< /Type /Catalog /Pages 2 0 R /Lang (en) /ViewerPreferences << /DisplayDocTitle true >> >>".to_vec());
    objects.push(format!("<< /Type /Pages /Kids [{kids}] /Count {pages} >>").into_bytes());
    objects.push(format!("<< /Title {} /Producer (sneakernet-qr) >>", title_string(title)).into_bytes());
    for font in ["Helvetica", "Helvetica-Bold", "Courier"] {
        objects.push(format!("<< /Type /Font /Subtype /Type1 /BaseFont /{font} /Encoding /WinAnsiEncoding >>").into_bytes());
    }
    for (i, chunk) in prepared.chunks(PARTS_PER_PAGE).enumerate() {
        let slots: Vec<(&Matrix, Vec<String>)> = chunk.iter().map(|(m, lines)| (m, lines.clone())).collect();
        let content = page_content(title, i + 1, pages, &slots);
        objects.push(
            format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2} {PAGE_H:.2}] /Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> /Contents {} 0 R >>",
                first_page + 2 * i + 1
            )
            .into_bytes(),
        );
        let mut stream = format!("<< /Length {} >>\nstream\n", content.len()).into_bytes();
        stream.extend_from_slice(content.as_bytes());
        stream.extend_from_slice(b"endstream");
        objects.push(stream);
    }

    let mut out: Vec<u8> = b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n".to_vec();
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    let mut table = format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for offset in &offsets {
        let _ = writeln!(table, "{offset:010} 00000 n ");
    }
    let _ = write!(table, "trailer\n<< /Size {} /Root 1 0 R /Info 3 0 R >>\nstartxref\n{xref}\n%%EOF\n", objects.len() + 1);
    out.extend_from_slice(table.as_bytes());
    Ok(out)
}
