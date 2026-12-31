//! The exchange between two hosts, over an in-memory pipe that can be narrow,
//! cut short, or in the hands of someone hostile.

use std::{
    collections::BTreeSet,
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};

use anyhow::Result;
use band::sync::{ALPN, exchange, lock};
use band_core::{
    announcer::Announcer,
    chain::Secret,
    clock::WallTime,
    heart::Heart,
    identity::{HostId, WorkingKey},
    interval::Interval,
    liveness::Liveness,
    payload::Payload,
    record::Announcement,
    registry::Registry,
};
use proptest::{
    collection::vec,
    prelude::*,
    sample::{Index, select},
};
use tokio::io::{AsyncReadExt, duplex, split};

/// For what does not depend on when a sign of life came.
const ANY_TIME: WallTime = WallTime::from_millis(1);

static KEYS: LazyLock<[Arc<WorkingKey>; 4]> =
    LazyLock::new(|| std::array::from_fn(|n| Arc::new(WorkingKey::from_seed(&[n as u8; 32]))));

static RECORDS: LazyLock<Vec<Announcement>> = LazyLock::new(|| {
    KEYS.iter()
        .flat_map(|key| (1..=3).map(|time| announce(key, time, &[b'x'; 300])))
        .collect()
});

static EVERY: LazyLock<Interval> = LazyLock::new(|| "1".parse().expect("a second"));

fn announce(key: &Arc<WorkingKey>, time: u64, payload: &'static [u8]) -> Announcement {
    let payload = Payload::new(payload).expect("it is short");
    let nothing = Registry::new([key.id()]);
    Announcer::new(key.clone()).sign(&nothing, WallTime::from_millis(time), payload)
}

fn unused() -> Secret {
    Secret::from_random([0; 32])
}

/// What each host has shown of itself: two sessions, at every point from
/// their start to a farewell.
static SESSIONS: LazyLock<Vec<Registry>> = LazyLock::new(|| {
    let mut shown = vec![];

    for key in &*KEYS {
        for number in [1, 2] {
            let now = WallTime::from_millis(number.into());
            let mut registry = holding(&[]);
            let mut heart = open(key, &mut registry, number);
            shown.push(registry.clone());

            for _ in 0..3 {
                heart.beat(&mut registry, now, unused());
                shown.push(registry.clone());
            }

            heart.stop(&mut registry, now, unused());
            shown.push(registry);
        }
    }

    shown
});

fn open(key: &Arc<WorkingKey>, registry: &mut Registry, number: u8) -> Heart {
    let secret = Secret::from_random([number; 32]);
    let now = WallTime::from_millis(number.into());
    Heart::open(key.clone(), registry, *EVERY, now, secret)
}

fn registry() -> impl Strategy<Value = Registry> {
    (
        vec(select(&RECORDS[..]), 0..8),
        vec(select(&SESSIONS[..]), 0..4),
    )
        .prop_map(|(records, sessions)| {
            sessions
                .iter()
                .fold(holding(&records), |held, shown| both(&held, shown))
        })
}

fn holding(records: &[Announcement]) -> Registry {
    let mut registry = Registry::new(KEYS.iter().map(|key| key.id()));

    for record in records {
        registry.merge(record.clone(), ANY_TIME);
    }

    registry
}

fn both(a: &Registry, b: &Registry) -> Registry {
    let mut both = a.clone();

    for record in b.missing_from(&a.digest()) {
        both.merge(record, ANY_TIME);
    }

    for (id, heartbeat) in b.digest().heartbeats() {
        both.hear(id, heartbeat, ANY_TIME);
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

/// Syncs the first two hosts over a pipe that holds `width` bytes. The first
/// reads only `cut` bytes before the connection breaks.
fn sync(
    a: &Mutex<Registry>,
    b: &Mutex<Registry>,
    width: usize,
    cut: u64,
) -> [Result<BTreeSet<HostId>>; 2] {
    run(async {
        let (near, far) = duplex(width);
        // Each future owns its end, so that when one gives up the other sees
        // the connection close.
        let first = async move {
            let (receive, send) = split(near);
            exchange(a, &KEYS[1].id(), send, receive.take(cut)).await
        };
        let second = async move {
            let (receive, send) = split(far);
            exchange(b, &KEYS[0].id(), send, receive).await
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
            let now = lock(now);
            prop_assert_eq!(both(&now, &before).digest(), now.digest());
            prop_assert_eq!(both(&expected, &now).digest(), expected.digest());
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
        let up_before = before.member(&KEYS[1].id()).unwrap().liveness;
        let mut expected = before.clone();
        for piece in &pieces {
            let Piece::Genuine(record) = piece else { break };
            expected.merge(record.clone(), ANY_TIME);
        }
        let honest = pieces.iter().all(|piece| matches!(piece, Piece::Genuine(_)));

        let digest = frame(&[]);
        let sent = pieces.iter().map(Piece::bytes).fold(digest, |sent, bytes| [sent, bytes].concat());
        let sent = [sent, frame(&[])].concat();
        let registry = Mutex::new(before);
        let peer = KEYS[1].id();
        let result = run(exchange(&registry, &peer, tokio::io::sink(), &sent[..]));
        prop_assert_eq!(result.is_ok(), honest, "{:?}", result);
        // Only a peer that keeps to the protocol counts as up.
        prop_assert!(honest || lock(&registry).member(&peer).unwrap().liveness == up_before);
        prop_assert_eq!(lock(&registry).digest(), expected.digest());
    }
}

/// Something that a hostile peer can send in place of a record.
#[derive(Clone, Debug)]
enum Piece {
    Genuine(Announcement),
    Damaged(Announcement, Index, u8),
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

/// The host it calls must pass this on, and not take the call itself for proof
/// that nothing has changed.
#[test]
fn a_host_that_starts_or_returns_is_news_to_the_one_it_calls() {
    let caller = &KEYS[0];

    for returns in [false, true] {
        let mut called = holding(&[]);

        if returns {
            called = both(&called, &SESSIONS[0]);

            for _ in 0..10 {
                called.tick(*EVERY);
            }

            called.unanswered(&caller.id());
            assert_eq!(
                called.member(&caller.id()).unwrap().liveness,
                Liveness::Silent
            );
        }

        called.take_news();
        let mut calling = holding(&[]);
        let _heart = open(caller, &mut calling, 2);
        let (calling, called) = (Mutex::new(calling), Mutex::new(called));

        for result in sync(&calling, &called, 1 << 16, u64::MAX) {
            result.unwrap();
        }

        assert_eq!(
            lock(&called).member(&caller.id()).unwrap().liveness,
            Liveness::Alive
        );
        assert!(lock(&called).take_news(), "returns: {returns}");
    }
}

/// On a slow link the records can take too long, every time.
#[test]
fn heartbeats_get_through_even_if_no_record_does() {
    let [earlier, later] = [&SESSIONS[1], &SESSIONS[3]].map(|shown| Mutex::new(shown.clone()));
    let digest = 4 + lock(&later).digest().encode().len() as u64;
    let [cut_off, _] = sync(&earlier, &later, 1 << 16, digest);
    assert!(cut_off.is_err());
    assert_eq!(lock(&earlier).digest(), lock(&later).digest());
}

/// Otherwise a host that restarts and asks everyone at once would get the same
/// few records from all of them.
#[test]
fn two_hosts_that_are_cut_off_have_sent_different_records() {
    let keys: Vec<_> = (0..40)
        .map(|n| Arc::new(WorkingKey::from_seed(&[n; 32])))
        .collect();
    let empty = || Registry::new(keys.iter().map(|key| key.id()));
    let mut full = empty();

    for key in &keys {
        full.merge(announce(key, 1, b"up"), ANY_TIME);
    }

    let ten = 10
        * full
            .iter()
            .map(|(_, member)| member.announcement.map_or(0, |a| a.as_bytes().len() + 4))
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
fn a_host_learns_whom_only_the_other_lists_as_a_member() {
    let [ours, theirs] = [&KEYS[..2], &KEYS[..]]
        .map(|keys| Mutex::new(Registry::new(keys.iter().map(|key| key.id()))));

    for key in &*KEYS {
        lock(&theirs).merge(announce(key, 1, b"up"), ANY_TIME);
    }

    let [here, there] = sync(&ours, &theirs, 1 << 16, u64::MAX);
    assert_eq!(
        here.unwrap(),
        KEYS[2..].iter().map(|key| key.id()).collect()
    );
    assert!(there.unwrap().is_empty());
}

#[test]
fn a_frame_that_claims_to_be_huge_is_refused_unread() {
    let registry = Mutex::new(holding(&[]));
    let result = run(async {
        let mut sent = vec![];
        let claim = u32::MAX.to_be_bytes();
        exchange(&registry, &KEYS[1].id(), &mut sent, &claim[..]).await
    });
    let error = result.unwrap_err().to_string();
    assert!(error.contains("4294967295"), "{error}");
}

/// Daemons that speak this version must keep answering each other.
#[test]
fn syncs_keep_their_name() {
    assert_eq!(ALPN, b"band/sync/2");
}
