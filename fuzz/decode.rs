//! Decodes arbitrary bytes both ways that a host does. Whatever is accepted
//! must encode to the same meaning.
#![no_main]

use band_core::{Digest, Record};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Ok(record) = Record::decode(bytes) {
        assert_eq!(record.as_bytes(), bytes);
        assert!(record.value().len() <= Record::MAX_VALUE_LEN);
    }
    if let Ok(digest) = Digest::decode(bytes) {
        assert_eq!(Digest::decode(&digest.encode()), Ok(digest));
    }
});
