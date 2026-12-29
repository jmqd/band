//! Pins the bytes that hosts keep on disk, list in members files and send to
//! each other. If a test here fails, running bands would stop understanding
//! one another: add a new format instead of changing this one.

use band_core::{Record, Registry, WorkingKey, ping};

/// Signed once and kept, because signing again gives other bytes.
const RECORD: &[u8] = include_bytes!("record-0.bin");
const AUTHOR: &str = "22f82df09f1c26792f2da878c71a859147393f355020d6c8ae280209725c066a";
const SEQ: u64 = 0x0102_0304_0506_0708;

#[test]
fn a_seed_keeps_its_host_id() {
    assert_eq!(WorkingKey::from_seed(&[7; 32]).id().to_string(), AUTHOR);
}

#[test]
fn a_record_in_format_0_can_still_be_read() {
    let record = Record::decode(RECORD).unwrap();
    assert_eq!(record.author().to_string(), AUTHOR);
    assert_eq!(record.version().seq(), SEQ);
    assert_eq!(record.value(), b"up");
}

#[test]
fn a_digest_lists_an_id_a_number_and_a_hash() {
    let record = Record::decode(RECORD).unwrap();
    let mut registry = Registry::new([record.author()]);
    registry.merge(record);
    let digest = registry.digest().encode();
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let sha256_of_up = "75a288c0d6898c5f7b054590845978a82a3ad79fcce3d43ff68a7501e5a91ee9";
    assert_eq!(hex, format!("{AUTHOR}{SEQ:016x}{sha256_of_up}"));
}

#[test]
fn pings_keep_their_words() {
    assert_eq!(ping::ALPN, b"band/ping/0");
    assert_eq!((&ping::PING, &ping::PONG), (b"ping", b"pong"));
}
