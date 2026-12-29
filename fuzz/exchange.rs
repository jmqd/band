//! Lets the fuzzer play the other end of an exchange. It can send any mix of
//! raw bytes and well-formed frames, and holds some genuine records to send or
//! damage. Whatever it does, the host must finish, hold only genuine records,
//! and never go back.
#![no_main]

use std::sync::{LazyLock, Mutex};

use arbitrary::Arbitrary;
use band::sync::{exchange, lock};
use band_core::{Record, Registry, SigningKey};
use libfuzzer_sys::fuzz_target;

static KEYS: LazyLock<[SigningKey; 3]> =
    LazyLock::new(|| std::array::from_fn(|n| SigningKey::from_seed(&[n as u8; 32])));

/// Two records of each of the first two hosts, which are members, and of the
/// third, which is not.
static RECORDS: LazyLock<Vec<Record>> = LazyLock::new(|| {
    KEYS.iter()
        .flat_map(|key| [1, 2].map(|seq| key.sign(seq, b"value").expect("a short value")))
        .collect()
});

#[derive(Arbitrary, Debug)]
enum Piece<'a> {
    Raw(&'a [u8]),
    Frame(&'a [u8]),
    Record(u8),
    Damaged { record: u8, at: u16, xor: u8 },
}

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    held: [Option<u8>; 2],
    pieces: Vec<Piece<'a>>,
}

fn pick(which: u8) -> &'static Record {
    &RECORDS[usize::from(which) % RECORDS.len()]
}

fn frame(sent: &mut Vec<u8>, bytes: &[u8]) {
    sent.extend((bytes.len() as u32).to_be_bytes());
    sent.extend(bytes);
}

fuzz_target!(|input: Input| {
    let mut registry = Registry::new(KEYS[..2].iter().map(SigningKey::id));
    for which in input.held.into_iter().flatten() {
        registry.merge(pick(which).clone());
    }
    let before = registry.clone();

    let mut sent = vec![];
    for piece in input.pieces {
        match piece {
            Piece::Raw(bytes) => sent.extend(bytes),
            Piece::Frame(bytes) => frame(&mut sent, bytes),
            Piece::Record(which) => frame(&mut sent, pick(which).as_bytes()),
            Piece::Damaged { record, at, xor } => {
                let mut bytes = pick(record).as_bytes().to_vec();
                let at = usize::from(at) % bytes.len();
                bytes[at] ^= xor;
                frame(&mut sent, &bytes);
            }
        }
    }

    let registry = Mutex::new(registry);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime starts");
    // Any outcome is fine, as long as there is one.
    let _outcome = runtime.block_on(exchange(&registry, tokio::io::sink(), &sent[..]));

    let after = lock(&registry);
    assert!(before.missing_from(&after.digest()).is_empty(), "went back");
    assert!(
        after.get(&KEYS[2].id()).is_none(),
        "took a stranger's record"
    );
    for record in after.iter().filter_map(|(_, record)| record) {
        assert!(
            RECORDS
                .iter()
                .any(|genuine| genuine.as_bytes() == record.as_bytes()),
            "took a forged record"
        );
    }
});
