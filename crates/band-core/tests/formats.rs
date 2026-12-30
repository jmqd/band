//! Pins the bytes that hosts keep on disk, list in members files and send to
//! each other. If a test here fails, running bands would stop understanding
//! one another: add a new format instead of changing this one.

use std::time::Duration;

use band_core::{Heart, Kind, Record, Registry, WorkingKey, ping};

/// Signed once and kept, because signing again gives other bytes.
const RECORD: &[u8] = include_bytes!("record-0.bin");
/// Opened by the same host with the secret `[9; 32]`, to beat every 30 s.
const SESSION: &[u8] = include_bytes!("session-0.bin");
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
    assert_eq!(record.kind(), Kind::Announcement);
    assert_eq!(record.payload(), b"up");
}

/// Python's hashlib gave every hash here.
#[test]
fn a_session_in_format_0_can_still_be_read() {
    let session = Record::decode(SESSION).unwrap();
    assert_eq!(session.author().to_string(), AUTHOR);
    assert_eq!(session.version().seq(), SEQ);
    assert_eq!(session.kind(), Kind::Session);
    let anchor = "771a85829b2148c912880ee6edf2bcd62e6617b478524ef346b911ab1da83b45";
    assert_eq!(hex(session.payload()), format!("{anchor}{:08x}", 30_000));
}

#[test]
fn a_digest_lists_an_id_two_versions_and_a_heartbeat() {
    let announcement = Record::decode(RECORD).unwrap();
    let session = Record::decode(SESSION).unwrap();
    let author = announcement.author();
    let sha256_of_up = "75a288c0d6898c5f7b054590845978a82a3ad79fcce3d43ff68a7501e5a91ee9";
    let announcement_only = format!("{AUTHOR}{SEQ:016x}{sha256_of_up}{:0148}", 0);
    let mut registry = Registry::new([author]);
    registry.merge(announcement);
    assert_eq!(hex(&registry.digest().encode()), announcement_only);

    let key = WorkingKey::from_seed(&[7; 32]);
    let every = Duration::from_secs(30);
    let mut heart = Heart::open(&key, &mut registry, every, SEQ, [9; 32]);
    assert!(!registry.merge(session), "not the session that was kept");

    for _ in 0..3 {
        heart.beat(&key, &mut registry, SEQ, [0; 32]);
    }

    let sha256_of_opening = "289d66b111e2014786bca7851935d5ebf868436ab701efadb08dc32f1335423f";
    let third_link = "9609b4b9cbf27924e26726af4fe8338eb1a73377b6e69c06c34f494cbf72ff4b";
    assert_eq!(
        hex(&registry.digest().encode()),
        format!(
            "{AUTHOR}{SEQ:016x}{sha256_of_up}{SEQ:016x}{sha256_of_opening}{:04x}{third_link}",
            3
        )
    );
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn pings_keep_their_words() {
    assert_eq!(ping::ALPN, b"band/ping/0");
    assert_eq!((&ping::PING, &ping::PONG), (b"ping", b"pong"));
}
