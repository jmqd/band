//! The exchange between two hosts, over an in-memory pipe that can be narrow,
//! cut short, or in the hands of someone hostile.

use std::{
    sync::{LazyLock, Mutex},
    time::Duration,
};

use anyhow::Result;
use band::sync::{ALPN, exchange, lock};
use band_core::{Record, Registry, WorkingKey};
use proptest::{
    collection::vec,
    prelude::*,
    sample::{Index, select},
};
use tokio::io::{AsyncReadExt, duplex, split};

static KEYS: LazyLock<[WorkingKey; 4]> =
    LazyLock::new(|| std::array::from_fn(|n| WorkingKey::from_seed(&[n as u8; 32])));

static RECORDS: LazyLock<Vec<Record>> = LazyLock::new(|| {
    KEYS.iter()
        .flat_map(|key| {
            (1..=3).map(|seq| {
                key.sign(seq, &[b'x'; 300])
                    .expect("the value is short enough")
            })
        })
        .collect()
});

fn registry() -> impl Strategy<Value = Registry> {
    vec(select(&RECORDS[..]), 0..8).prop_map(|records| holding(&records))
}

fn holding(records: &[Record]) -> Registry {
    let mut registry = Registry::new(KEYS.iter().map(WorkingKey::id));

    for record in records {
        registry.merge(record.clone());
    }

    registry
}

fn both(a: &Registry, b: &Registry) -> Registry {
    let mut both = a.clone();

    for record in b.missing_from(&a.digest()) {
        both.merge(record);
    }

    both
}

/// Runs `test` on a clock that jumps ahead whenever every task is waiting, so
/// an exchange that hangs fails at once.
fn run<T>(test: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("a runtime starts")
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(60), test)
                .await
                .expect("the exchange does not hang")
        })
}

/// Syncs two hosts over a pipe that holds `width` bytes. The first host reads
/// only `cut` bytes before the connection breaks.
fn sync(a: &Mutex<Registry>, b: &Mutex<Registry>, width: usize, cut: u64) -> [Result<()>; 2] {
    run(async {
        let (near, far) = duplex(width);
        // Each future owns its end, so that when one gives up the other sees
        // the connection close.
        let first = async move {
            let (receive, send) = split(near);
            exchange(a, send, receive.take(cut)).await
        };
        let second = async move {
            let (receive, send) = split(far);
            exchange(b, send, receive).await
        };
        let (first, second) = tokio::join!(first, second);
        [first, second]
    })
}

proptest! {
    #[test]
    fn a_sync_levels_both_hosts_however_narrow_the_pipe(
        a in registry(),
        b in registry(),
        width in 1..20_000usize,
    ) {
        let expected = both(&a, &b).digest();
        let (a, b) = (Mutex::new(a), Mutex::new(b));
        for result in sync(&a, &b, width, u64::MAX) {
            prop_assert!(result.is_ok(), "{result:?}");
        }
        prop_assert_eq!(lock(&a).digest(), expected.clone());
        prop_assert_eq!(lock(&b).digest(), expected);
    }

    #[test]
    fn a_sync_cut_anywhere_keeps_what_arrived_and_the_next_one_finishes(
        a in registry(),
        b in registry(),
        cut in 0..40_000u64,
    ) {
        let (before_a, before_b) = (a.clone(), b.clone());
        let expected = both(&a, &b);
        let (a, b) = (Mutex::new(a), Mutex::new(b));
        let _broken = sync(&a, &b, 1 << 16, cut);

        // Nothing was lost and nothing was invented.
        for (now, before) in [(&a, before_a), (&b, before_b)] {
            prop_assert!(before.missing_from(&lock(now).digest()).is_empty());
            prop_assert!(lock(now).missing_from(&expected.digest()).is_empty());
        }

        for result in sync(&a, &b, 1 << 16, u64::MAX) {
            prop_assert!(result.is_ok(), "{result:?}");
        }
        prop_assert_eq!(lock(&a).digest(), expected.digest());
        prop_assert_eq!(lock(&b).digest(), expected.digest());
    }

    #[test]
    fn a_hostile_peer_gets_nowhere_past_its_genuine_records(
        before in registry(),
        pieces in vec(piece(), 0..6),
    ) {
        let mut expected = before.clone();
        for piece in &pieces {
            let Piece::Genuine(record) = piece else { break };
            expected.merge(record.clone());
        }
        let honest = pieces.iter().all(|piece| matches!(piece, Piece::Genuine(_)));

        let digest = frame(&[]);
        let sent = pieces.iter().map(Piece::bytes).fold(digest, |sent, bytes| [sent, bytes].concat());
        let sent = [sent, frame(&[])].concat();
        let registry = Mutex::new(before);
        let result = run(exchange(&registry, tokio::io::sink(), &sent[..]));
        prop_assert_eq!(result.is_ok(), honest, "{:?}", result);
        prop_assert_eq!(lock(&registry).digest(), expected.digest());
    }
}

/// Something that a hostile peer can send in place of a record.
#[derive(Clone, Debug)]
enum Piece {
    Genuine(Record),
    Damaged(Record, Index, u8),
    Garbage(Vec<u8>),
}

impl Piece {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Self::Genuine(record) => frame(record.as_bytes()),
            Self::Damaged(record, at, xor) => {
                let mut bytes = record.as_bytes().to_vec();
                bytes[at.index(record.as_bytes().len())] ^= xor;
                frame(&bytes)
            }
            Self::Garbage(bytes) => frame(bytes),
        }
    }
}

fn piece() -> impl Strategy<Value = Piece> {
    let genuine = || select(&RECORDS[..]);

    prop_oneof![
        4 => genuine().prop_map(Piece::Genuine),
        1 => (genuine(), any::<Index>(), 1..=u8::MAX)
            .prop_map(|(record, at, xor)| Piece::Damaged(record, at, xor)),
        1 => vec(any::<u8>(), 1..9000).prop_map(Piece::Garbage),
    ]
}

fn frame(bytes: &[u8]) -> Vec<u8> {
    let len = u32::try_from(bytes.len()).expect("the frame is short");
    [&len.to_be_bytes(), bytes].concat()
}

/// Otherwise a host that restarts and asks everyone at once would get the same
/// few records from all of them.
#[test]
fn two_hosts_that_are_cut_off_have_sent_different_records() {
    let keys: Vec<_> = (0..40).map(|n| WorkingKey::from_seed(&[n; 32])).collect();
    let empty = || Registry::new(keys.iter().map(WorkingKey::id));
    let mut full = empty();

    for key in &keys {
        full.merge(key.sign(1, b"up").expect("a short value"));
    }

    let ten = 10
        * full
            .iter()
            .map(|(_, _, record)| record.map_or(0, |r| r.as_bytes().len() + 4))
            .max()
            .unwrap() as u64;
    let got = [(); 2].map(|()| {
        let (asking, asked) = (Mutex::new(empty()), Mutex::new(full.clone()));
        let _cut_off = sync(&asking, &asked, 1 << 20, ten + 4);
        asking.into_inner().unwrap().digest()
    });
    assert_ne!(got[0], got[1]);
}

#[test]
fn a_frame_that_claims_to_be_huge_is_refused_unread() {
    let registry = Mutex::new(holding(&[]));
    let result = run(async {
        let mut sent = vec![];
        exchange(&registry, &mut sent, &u32::MAX.to_be_bytes()[..]).await
    });
    let error = result.unwrap_err().to_string();
    assert!(error.contains("4294967295"), "{error}");
}

/// A daemon built today must still answer one built from the first version.
#[test]
fn syncs_keep_their_name() {
    assert_eq!(ALPN, b"band/sync/1");
}
