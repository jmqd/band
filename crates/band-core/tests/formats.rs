//! Pins the bytes that hosts keep on disk, list in members files and send to
//! each other. If a test here fails, running bands would stop understanding
//! one another: add a new format instead of changing this one.

use std::sync::Arc;

use band_core::{
    chain::Secret,
    clock::WallTime,
    heart::Heart,
    identity::WorkingKey,
    interval::Interval,
    ping,
    record::{Announcement, Record},
    registry::{Merged, Registry},
    summary::Summary,
};

/// Signed once and kept, because signing again gives other bytes.
const ANNOUNCEMENT: &[u8] = include_bytes!("announcement-0.bin");
/// Opened by the same host with the secret `[9; 32]`, to beat every 30 s.
const SESSION: &[u8] = include_bytes!("session-1.bin");
const AUTHOR: &str = "22f82df09f1c26792f2da878c71a859147393f355020d6c8ae280209725c066a";
const TIME: u64 = 0x0102_0304_0506_0708;

#[test]
fn a_seed_keeps_its_host_id() {
    assert_eq!(WorkingKey::from_seed(&[7; 32]).id().to_string(), AUTHOR);
}

#[test]
fn an_announcement_in_format_0_can_still_be_read() {
    let announcement = Announcement::decode(ANNOUNCEMENT).unwrap();
    assert_eq!(announcement.author().to_string(), AUTHOR);
    // No date is that far off, so it prints as a number.
    assert_eq!(announcement.time().to_string(), TIME.to_string());
    assert_eq!(announcement.payload().as_bytes(), b"up");
}

/// Python's hashlib gave every hash here.
#[test]
fn a_session_in_format_1_can_still_be_read() {
    let Record::Session(session) = Record::decode(SESSION).unwrap() else {
        panic!("not a session");
    };

    assert_eq!(session.author().to_string(), AUTHOR);
    assert_eq!(session.version().time().to_string(), TIME.to_string());
    assert_eq!(session.every(), Interval::from_millis(30_000).unwrap());

    let mut registry = Registry::new([session.author()]);
    registry.merge(session, WallTime::from_millis(TIME));
    let sha256_of_opening = "28f73d76b30dba2f8a9fef36190ab070a212bd1c55f7a09746c7f89ce421bbb8";
    let anchor = "4092a121c46d320d9b09c123e841a884b600f2420e201d1b2a28eddbe68c86b7";
    let session_only = format!(
        "{AUTHOR}{:080}{TIME:016x}{sha256_of_opening}0000{anchor}",
        0
    );
    assert_eq!(hex(&registry.digest().encode()), session_only);
}

/// Python's hashlib gave every hash here too.
#[test]
fn a_digest_and_its_summary_keep_their_layout() {
    let announcement = Announcement::decode(ANNOUNCEMENT).unwrap();
    let session = Record::decode(SESSION).unwrap();
    let author = announcement.author();
    let sha256_of_up = "75a288c0d6898c5f7b054590845978a82a3ad79fcce3d43ff68a7501e5a91ee9";
    let announcement_only = format!("{AUTHOR}{TIME:016x}{sha256_of_up}{:0148}", 0);
    let mut registry = Registry::new([author]);
    registry.merge(announcement, WallTime::from_millis(TIME));
    assert_eq!(hex(&registry.digest().encode()), announcement_only);

    let key = Arc::new(WorkingKey::from_seed(&[7; 32]));
    let every = Interval::from_millis(30_000).unwrap();
    let now = WallTime::from_millis(TIME);
    let secret = |byte| Secret::from_random([byte; 32]);
    let mut heart = Heart::open(key, &mut registry, every, now, secret(9));
    assert_eq!(
        registry.merge(session, WallTime::from_millis(TIME)),
        Merged::NotNewer,
        "not the session that was kept"
    );

    for _ in 0..3 {
        heart.beat(&mut registry, now, secret(0));
    }

    let sha256_of_opening = "28f73d76b30dba2f8a9fef36190ab070a212bd1c55f7a09746c7f89ce421bbb8";
    let third_link = "16993c5d49ffe1296d5b7fa401d8974ae91f7a77d065623abb0de8259b73e5b5";
    assert_eq!(
        hex(&registry.digest().encode()),
        format!(
            "{AUTHOR}{TIME:016x}{sha256_of_up}{TIME:016x}{sha256_of_opening}{:04x}{third_link}",
            3
        )
    );
    let sha256_of_records = "b98c00edfbf4f34d6030d2fa6b655f210c291aadf8d4d3f968fdcf0e8d1c220f";
    assert_eq!(
        hex(&Summary::of(&registry.digest()).encode()),
        format!("{sha256_of_records}{:04x}", 3)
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
