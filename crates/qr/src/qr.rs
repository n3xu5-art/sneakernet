//! Parts as QR codes, and QR codes in pictures read back (`SPEC.md` §7.2).
//!
//! A part is written in upper case, which is how UR meets QR's alphanumeric mode, at error correction level M, with a quiet zone of 4
//! modules.

use std::io::Cursor;

use png::{BitDepth, ColorType, Decoder, Encoder, Limits, Transformations};
use qrcode::render::unicode::Dense1x2;
use qrcode::{Color, EcLevel, QrCode};

use crate::Fault;

/// The quiet zone round a code, in modules.
pub const QUIET: usize = 4;
/// Pixels to a module in [`image`].
pub const PIXELS_PER_MODULE: usize = 6;
/// The most pixels in a picture that is read: about 50 million, a large camera's picture and then some.
pub const MAX_PIXELS: usize = 50_000_000;
/// The most bytes of picture file that is read.
pub const MAX_PNG: usize = 64 * 1024 * 1024;

/// A code's modules, without the quiet zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Matrix {
    /// Modules across (and down).
    pub width: usize,
    /// Row by row; `true` is a dark module.
    pub dark: Vec<bool>,
}

impl Matrix {
    /// Whether the module at (`x`, `y`) is dark. Anything outside the code is light.
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.width && y < self.width && self.dark.get(y * self.width + x).copied().unwrap_or(false)
    }
}

fn code(part: &str) -> Result<QrCode, Fault> {
    QrCode::with_error_correction_level(part.to_ascii_uppercase().as_bytes(), EcLevel::M).map_err(|_| Fault::Draw)
}

/// The code for a part: upper case, level M.
pub fn matrix(part: &str) -> Result<Matrix, Fault> {
    let code = code(part)?;
    let dark = code.to_colors().into_iter().map(|c| c == Color::Dark).collect();
    Ok(Matrix { width: code.width(), dark })
}

/// A PNG picture of a part's code: black on white, grey scale, [`PIXELS_PER_MODULE`] pixels to a module and a quiet zone round it.
pub fn image(part: &str) -> Result<Vec<u8>, Fault> {
    image_scaled(part, PIXELS_PER_MODULE)
}

/// As [`image`], with `scale` pixels to a module (1 to 32).
pub fn image_scaled(part: &str, scale: usize) -> Result<Vec<u8>, Fault> {
    if !(1..=32).contains(&scale) {
        return Err(Fault::Draw);
    }
    let m = matrix(part)?;
    let side = (m.width + 2 * QUIET) * scale;
    let mut pixels = vec![255_u8; side * side];
    for y in 0..m.width {
        for x in 0..m.width {
            if m.is_dark(x, y) {
                for row in 0..scale {
                    let start = ((y + QUIET) * scale + row) * side + (x + QUIET) * scale;
                    if let Some(run) = pixels.get_mut(start..start + scale) {
                        run.fill(0);
                    }
                }
            }
        }
    }
    let side = u32::try_from(side).map_err(|_| Fault::Draw)?;
    let mut out = Vec::new();
    let mut encoder = Encoder::new(&mut out, side, side);
    encoder.set_color(ColorType::Grayscale);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header().map_err(|_| Fault::Draw)?;
    writer.write_image_data(&pixels).map_err(|_| Fault::Draw)?;
    writer.finish().map_err(|_| Fault::Draw)?;
    Ok(out)
}

/// The code for a part as lines of Unicode half blocks for a terminal, quiet zone included, one line to two rows of modules. Dark modules are
/// the filled blocks, so a terminal must draw them dark on light (`sn qr show` sets that).
pub fn terminal(part: &str) -> Result<Vec<String>, Fault> {
    let image =
        code(part)?.render::<Dense1x2>().dark_color(Dense1x2::Dark).light_color(Dense1x2::Light).quiet_zone(true).module_dimensions(1, 1).build();
    Ok(image.lines().map(str::to_owned).collect())
}

/// How many characters across [`terminal`] draws a part.
pub fn terminal_width(part: &str) -> Result<usize, Fault> {
    Ok(code(part)?.width() + 2 * QUIET)
}

fn picture(what: &str) -> Fault {
    Fault::Image(format!("That picture can't be read: {what}."))
}

/// Every QR code in a PNG picture, as the text it holds, in no particular order. A picture with none gives an empty list. Codes that are
/// found but can't be decoded are left out.
pub fn read(png_bytes: &[u8]) -> Result<Vec<String>, Fault> {
    if png_bytes.len() > MAX_PNG {
        return Err(picture("the file is too big"));
    }
    let mut decoder = Decoder::new_with_limits(Cursor::new(png_bytes), Limits { bytes: MAX_PNG });
    decoder.set_transformations(Transformations::EXPAND | Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|_| picture("it isn't a PNG, or is damaged"))?;
    let (w, h) = (reader.info().width as usize, reader.info().height as usize);
    if w == 0 || h == 0 || w.checked_mul(h).is_none_or(|n| n > MAX_PIXELS) {
        return Err(picture("it is too large"));
    }
    let size = reader.output_buffer_size().ok_or_else(|| picture("it is too large"))?;
    let mut buf = vec![0_u8; size];
    let info = reader.next_frame(&mut buf).map_err(|_| picture("it is damaged"))?;
    let step = match info.color_type {
        ColorType::Grayscale => 1,
        ColorType::GrayscaleAlpha => 2,
        ColorType::Rgb => 3,
        ColorType::Rgba => 4,
        ColorType::Indexed => return Err(picture("its colours aren't in a form this can read")),
    };
    if info.bit_depth != BitDepth::Eight {
        return Err(picture("its colours aren't in a form this can read"));
    }
    let grey = |x: usize, y: usize| -> u8 {
        let at = y * info.line_size + x * step;
        match buf.get(at..at + step) {
            Some(&[g]) | Some(&[g, _]) => g,
            Some(&[r, g, b]) | Some(&[r, g, b, _]) => ((299 * u32::from(r) + 587 * u32::from(g) + 114 * u32::from(b)) / 1000) as u8,
            _ => 255,
        }
    };
    let mut pixels = Vec::with_capacity(w * h);
    for y in 0..h {
        for x in 0..w {
            pixels.push(grey(x, y));
        }
    }
    let found = scan(w, h, &pixels);
    if !found.is_empty() {
        return Ok(found);
    }
    // Nothing found: a picture with speckle (a noisy camera, a dirty scan) is tried again, filtered. Each pixel as the median of its
    // neighbours removes single wrong pixels and leaves the edges of modules where they were; at half the size, each pixel the average of
    // four, it also smooths what a median leaves.
    let m1 = median(w, h, &pixels, 1);
    let found = scan(w, h, &m1);
    if !found.is_empty() {
        return Ok(found);
    }
    let (hw, hh, half) = halved(w, h, &m1);
    let found = scan(hw, hh, &half);
    if !found.is_empty() {
        return Ok(found);
    }
    let found = scan(w, h, &median(w, h, &pixels, 2));
    if !found.is_empty() {
        return Ok(found);
    }
    let (hw, hh, half) = halved(w, h, &pixels);
    Ok(scan(hw, hh, &half))
}

/// The picture at half its width and height, each pixel the average of the four it covers.
fn halved(w: usize, h: usize, pixels: &[u8]) -> (usize, usize, Vec<u8>) {
    let (hw, hh) = (w / 2, h / 2);
    let mut out = Vec::with_capacity(hw * hh);
    for y in 0..hh {
        for x in 0..hw {
            let at = |dx: usize, dy: usize| pixels.get((2 * y + dy) * w + 2 * x + dx).map_or(255, |&p| u32::from(p));
            out.push(((at(0, 0) + at(1, 0) + at(0, 1) + at(1, 1)) / 4) as u8);
        }
    }
    (hw, hh, out)
}

/// The codes in a grey-scale picture.
fn scan(w: usize, h: usize, pixels: &[u8]) -> Vec<String> {
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| pixels.get(y * w + x).copied().unwrap_or(255));
    prepared.detect_grids().into_iter().filter_map(|grid| grid.decode().ok()).map(|(_, text)| text).collect()
}

/// Each pixel as the median of the pixels within `radius` of it, a square (the edge of the picture repeats).
fn median(w: usize, h: usize, pixels: &[u8], radius: isize) -> Vec<u8> {
    let at = |x: isize, y: isize| -> u8 {
        let x = x.clamp(0, w as isize - 1) as usize;
        let y = y.clamp(0, h as isize - 1) as usize;
        pixels.get(y * w + x).copied().unwrap_or(255)
    };
    let mut around: Vec<u8> = Vec::with_capacity(((2 * radius + 1) * (2 * radius + 1)) as usize);
    let mut out = Vec::with_capacity(w * h);
    for y in 0..h as isize {
        for x in 0..w as isize {
            around.clear();
            for dy in -radius..=radius {
                for dx in -radius..=radius {
                    around.push(at(x + dx, y + dy));
                }
            }
            around.sort_unstable();
            out.push(around.get(around.len() / 2).copied().unwrap_or(255));
        }
    }
    out
}
