#![no_main]
//! `Bundle::decode` on arbitrary bytes, at both caps: it must answer, never panic, and what it accepts it must write again as read.
//! `Bundle::from_network` on the same bytes: what it gives back must be a bundle `decode` takes.
use libfuzzer_sys::fuzz_target;
use sneakernet_bundle::{Bundle, FOLDER_CAP, RADIO_CAP};

fuzz_target!(|data: &[u8]| {
    for cap in [RADIO_CAP, FOLDER_CAP] {
        if let Ok(bundle) = Bundle::decode(data, cap) {
            assert_eq!(bundle.encode(), data);
        }
        if let Ok(bundle) = Bundle::from_network(data, cap) {
            assert_eq!(Bundle::decode(&bundle.encode(), cap), Ok(bundle));
        }
    }
});
