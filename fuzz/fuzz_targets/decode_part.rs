#![no_main]
//! A part as the decoder or a person typing meets it: any bytes, taken as text, line by line and whole. Nothing may panic, and a part that
//! the typed reader accepts must be a part the decoder can at least look at.
use libfuzzer_sys::fuzz_target;
use sneakernet_qr::{Decoder, typed};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let mut decoder = Decoder::new();
    for line in text.lines() {
        let _ = decoder.receive(line);
    }
    let _ = decoder.receive(&text);
    let _ = decoder.message();
    let _ = decoder.progress();
    for chunk in typed::split(&text) {
        if let Ok(part) = typed::to_part(&chunk) {
            let _ = decoder.receive(&part);
        }
    }
    let _ = typed::to_part(&text);
    let _ = decoder.message();
});
