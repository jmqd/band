//! Lets the fuzzer play the other end of an exchange. It can send any mix of
//! raw bytes and well-formed frames, and holds some genuine records and
//! digests to send or damage. Whatever it does, the host must finish, hold only
//! genuine records and heartbeats, and never go back.
#![no_main]

use std::{
    sync::{LazyLock, Mutex},
    time::Duration,
};

use arbitrary::Arbitrary;
use band::sync::{exchange, lock};
use band_core::{Digest, Heart, Record, Registry, WorkingKey};
use libfuzzer_sys::fuzz_target;

static KEYS: LazyLock<[WorkingKey; 3]> =
    LazyLock::new(|| std::array::from_fn(|n| WorkingKey::from_seed(&[n as u8; 32])));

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
        for seq in [1, 2] {
            records.push(key.sign(seq, b"payload").expect("a short payload"));
            let mut host = Registry::new([key.id()]);
            let every = Duration::from_secs(1);
            let mut heart = Heart::open(key, &mut host, every, seq, [seq as u8; 32]);
            let nothing = Digest::decode(&[]).expect("an empty digest");
            records.extend(host.missing_from(&nothing));
            digests.push(host.digest().encode());

            for _ in 0..5 {
                heart.beat(key, &mut host, seq, [0; 32]);
                digests.push(host.digest().encode());
            }

            heart.leave(key, &mut host, seq, [0; 32]);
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
        registry.hear(id, heartbeat);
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
    let mut registry = Registry::new(KEYS[..2].iter().map(WorkingKey::id));
    for which in input.held.into_iter().flatten() {
        registry.merge(pick(records, which).clone());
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
        after.get(&stranger).is_none() && after.heartbeat(&stranger).is_none(),
        "took a stranger's record"
    );
    for record in after.iter().filter_map(|(_, record)| record) {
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
