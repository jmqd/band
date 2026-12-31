//! Lets the fuzzer play the other end of an exchange. It can send any mix of
//! raw bytes and well-formed frames, and holds some genuine records and
//! digests to send or damage. Whatever it does, the host must finish, hold only
//! genuine records and heartbeats, and never go back.
#![no_main]

use std::sync::{Arc, LazyLock, Mutex};

use arbitrary::Arbitrary;
use band::sync::{exchange, lock};
use band_core::{
    announcer::Announcer,
    chain::Secret,
    clock::WallTime,
    digest::Digest,
    heart::Heart,
    identity::WorkingKey,
    payload::Payload,
    record::Record,
    registry::Registry,
};
use libfuzzer_sys::fuzz_target;

/// When something arrives makes no difference to what is checked here.
const ANY_TIME: WallTime = WallTime::from_millis(1);

static KEYS: LazyLock<[Arc<WorkingKey>; 3]> =
    LazyLock::new(|| std::array::from_fn(|n| Arc::new(WorkingKey::from_seed(&[n as u8; 32]))));

/// What the peer has to work with.
struct Genuine {
    /// Two announcements and two sessions of each of the first two hosts, which
    /// are members, and of the third, which is not.
    records: Vec<Record>,
    /// Encoded digests of each host, taken after each of its heartbeats. Every
    /// heartbeat ever sent is in one of them.
    digests: Vec<Vec<u8>>,
}

static GENUINE: LazyLock<Genuine> = LazyLock::new(|| {
    let (mut records, mut digests) = (vec![], vec![]);

    for key in &*KEYS {
        for number in [1, 2] {
            let now = WallTime::from_millis(number.into());
            let secret = |byte| Secret::from_random([byte; 32]);
            let payload = Payload::new("payload").expect("it is short");
            let mut host = Registry::new([key.id()]);
            let announcement = Announcer::new(key.clone()).sign(&host, now, payload);
            records.push(announcement.into());
            let every = "1".parse().expect("a second");
            let mut heart = Heart::open(key.clone(), &mut host, every, now, secret(number));
            let nothing = Digest::decode(&[]).expect("an empty digest");
            records.extend(host.missing_from(&nothing));
            digests.push(host.digest().encode());

            for _ in 0..5 {
                heart.beat(&mut host, now, secret(0));
                digests.push(host.digest().encode());
            }

            heart.stop(&mut host, now, secret(0));
            digests.push(host.digest().encode());
        }
    }

    Genuine { records, digests }
});

/// The last part of a digest's entry: a session's version, and the count and
/// link of a heartbeat.
const HEARTBEAT_LEN: usize = 40 + 2 + 32;

#[derive(Arbitrary, Debug)]
enum Piece<'a> {
    Raw(&'a [u8]),
    Frame(&'a [u8]),
    Record(u8),
    Damaged { record: u8, at: u16, xor: u8 },
    Digest { which: u8, at: u16, xor: u8 },
}

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    held: [Option<u8>; 2],
    pieces: Vec<Piece<'a>>,
}

fn pick<T>(from: &[T], which: u8) -> &T {
    &from[usize::from(which) % from.len()]
}

fn hear(registry: &mut Registry, digest: &Digest) {
    for (id, heartbeat) in digest.heartbeats() {
        registry.hear(id, heartbeat, ANY_TIME);
    }
}

fn damage(bytes: &[u8], at: u16, xor: u8) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    let at = usize::from(at) % bytes.len();
    bytes[at] ^= xor;
    bytes
}

fn frame(sent: &mut Vec<u8>, bytes: &[u8]) {
    sent.extend((bytes.len() as u32).to_be_bytes());
    sent.extend(bytes);
}

fuzz_target!(|input: Input| {
    let Genuine { records, digests } = &*GENUINE;
    let mut registry = Registry::new(KEYS[..2].iter().map(|key| key.id()));
    for which in input.held.into_iter().flatten() {
        registry.merge(pick(records, which).clone(), ANY_TIME);
        let digest = Digest::decode(pick(digests, which)).expect("a genuine digest");
        hear(&mut registry, &digest);
    }
    let before = registry.clone();

    let mut sent = vec![];
    for piece in input.pieces {
        match piece {
            Piece::Raw(bytes) => sent.extend(bytes),
            Piece::Frame(bytes) => frame(&mut sent, bytes),
            Piece::Record(which) => frame(&mut sent, pick(records, which).as_bytes()),
            Piece::Damaged { record, at, xor } => {
                frame(&mut sent, &damage(pick(records, record).as_bytes(), at, xor));
            }
            Piece::Digest { which, at, xor } => {
                frame(&mut sent, &damage(pick(digests, which), at, xor));
            }
        }
    }

    let registry = Mutex::new(registry);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime starts");
    // Any outcome is fine, as long as there is one.
    let peer = KEYS[1].id();
    let _outcome = runtime.block_on(exchange(&registry, &peer, tokio::io::sink(), &sent[..]));

    let after = lock(&registry);
    assert!(before.missing_from(&after.digest()).is_empty(), "went back");
    let mut again = after.clone();
    hear(&mut again, &before.digest());
    assert_eq!(again.digest(), after.digest(), "went back to an old beat");
    let stranger = KEYS[2].id();
    assert!(
        after.announcement(&stranger).is_none() && after.heartbeat(&stranger).is_none(),
        "took a stranger's record"
    );
    for record in after.iter().filter_map(|(_, member)| member.announcement) {
        assert!(
            records
                .iter()
                .any(|genuine| genuine.as_bytes() == record.as_bytes()),
            "took a forged record"
        );
    }
    let digest = after.digest().encode();
    for entry in digest.chunks(Digest::max_len(1)) {
        let heartbeat = &entry[entry.len() - HEARTBEAT_LEN..];
        assert!(
            heartbeat == [0; HEARTBEAT_LEN]
                || digests.iter().any(|genuine| genuine.ends_with(heartbeat)),
            "took a forged heartbeat"
        );
    }
});
