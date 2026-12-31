//! The exchange between two hosts, over an in-memory pipe that can be narrow,
//! cut short, or in the hands of someone hostile.

use std::{
    collections::BTreeSet,
    sync::{Arc, LazyLock},
    time::Duration,
};

use anyhow::Result;
use band::sync::{ALPN, NEWS_ALPN, Shared, Synced, exchange, hear_news, tell_news};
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
    summary::Summary,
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

/// What a host knows, by a clock and dice that make no difference to a test.
fn shared(registry: Registry) -> Shared<WallTime> {
    Shared::new(ANY_TIME, [0; 32], registry)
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
fn sync(a: &Shared<WallTime>, b: &Shared<WallTime>, width: usize, cut: u64) -> [Result<Synced>; 2] {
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

/// `teller` tells the other what it knows of `authors`.
fn news(
    teller: &Shared<WallTime>,
    listener: &Shared<WallTime>,
    authors: &BTreeSet<HostId>,
    width: usize,
) -> [Result<Synced>; 2] {
    run(async {
        let (near, far) = duplex(width);
        let tells = async move {
            let (receive, send) = split(near);
            tell_news(teller, &KEYS[1].id(), authors, send, receive).await
        };
        let hears = async move {
            let (receive, send) = split(far);
            hear_news(listener, &KEYS[0].id(), send, receive).await
        };
        let (tells, hears) = tokio::join!(tells, hears);
        [tells, hears]
    })
}

/// Two hosts that hold the same records and have heard different heartbeats.
fn same_records() -> impl Strategy<Value = [Registry; 2]> {
    let session = || (any::<bool>(), 0..5usize, 0..5usize);

    (
        vec(select(&RECORDS[..]), 0..8),
        vec(proptest::option::of(session()), KEYS.len()),
    )
        .prop_map(|(records, sessions)| {
            let mut hosts = [holding(&records), holding(&records)];

            for (key, session) in sessions.into_iter().enumerate() {
                let Some((second, a, b)) = session else {
                    continue;
                };

                for (host, beats) in hosts.iter_mut().zip([a, b]) {
                    *host = both(host, &SESSIONS[10 * key + 5 * usize::from(second) + beats]);
                }
            }

            hosts
        })
}

/// How many links each host has heard from each author, as a summary lists
/// them after its hash.
fn counts(registry: &Registry) -> Vec<u16> {
    let summary = Summary::of(&registry.digest()).encode();

    let (counts, []) = summary[32..].as_chunks() else {
        panic!("a count is two bytes")
    };

    counts.iter().copied().map(u16::from_be_bytes).collect()
}

proptest! {
    /// A hash, a count for each author, and only the links that are missing.
    #[test]
    fn hosts_with_the_same_records_send_each_other_little(
        [a, b] in same_records(),
        width in 1..500usize,
    ) {
        let expected = both(&a, &b).digest();
        let missing = counts(&a).iter().zip(counts(&b)).filter(|(a, b)| *a < b).count();
        let enough = (4 + 32 + 2 * counts(&a).len()) + (4 + 32 * missing);
        let (a, b) = (shared(a), shared(b));
        for result in sync(&a, &b, width, enough as u64) {
            prop_assert!(matches!(result, Ok(Synced::Alike)), "{result:?}");
        }
        prop_assert_eq!(a.read().digest(), expected.clone());
        prop_assert_eq!(b.read().digest(), expected);
    }

    #[test]
    fn a_peer_that_makes_up_links_changes_nothing(
        before in registry(),
        claims in vec(any::<u16>(), KEYS.len()),
        link: [u8; 32],
        extra in 0..2usize,
    ) {
        let digest = before.digest();
        let mut summary = Summary::of(&digest).encode();
        for (count, claim) in summary[32..].chunks_mut(2).zip(&claims) {
            count.copy_from_slice(&claim.to_be_bytes());
        }
        let ahead = counts(&before).iter().zip(&claims).filter(|(ours, claim)| ours < claim).count();
        let sent = [frame(&summary), frame(&link.repeat(ahead + extra))].concat();
        let registry = shared(before);
        let _outcome = run(exchange(&registry, &KEYS[1].id(), tokio::io::sink(), &sent[..]));
        prop_assert_eq!(registry.read().digest(), digest);
    }

    #[test]
    fn news_levels_what_two_hosts_know_of_its_authors_and_nothing_else(
        a in registry(),
        b in registry(),
        about in proptest::sample::subsequence(vec![0, 1, 2, 3], 0..=4),
        width in 1..20_000usize,
    ) {
        // News is about hosts of whom the teller has just heard.
        let about: BTreeSet<_> = about.into_iter().map(|n: usize| KEYS[n].id()).collect();
        let about: BTreeSet<_> = a.digest().authors().intersection(&about).copied().collect();
        let others: BTreeSet<_> = KEYS.iter().map(|key| key.id()).filter(|id| !about.contains(id)).collect();
        let expected = both(&a, &b).digest_about(&about);
        let before = [&a, &b].map(|host| host.digest_about(&others));
        let hosts = [shared(a), shared(b)];
        for result in news(&hosts[0], &hosts[1], &about, width) {
            prop_assert!(result.is_ok(), "{result:?}");
        }
        for (host, before) in hosts.iter().zip(before) {
            prop_assert_eq!(host.read().digest_about(&about), expected.clone());
            prop_assert_eq!(host.read().digest_about(&others), before);
        }
    }

    #[test]
    fn a_sync_levels_both_hosts_however_narrow_the_pipe(
        a in registry(),
        b in registry(),
        width in 1..20_000usize,
    ) {
        let expected = both(&a, &b).digest();
        let (a, b) = (shared(a), shared(b));
        for result in sync(&a, &b, width, u64::MAX) {
            prop_assert!(result.is_ok(), "{result:?}");
        }
        prop_assert_eq!(a.read().digest(), expected.clone());
        prop_assert_eq!(b.read().digest(), expected);
    }

    #[test]
    fn a_sync_cut_anywhere_keeps_what_arrived_and_the_next_one_finishes(
        a in registry(),
        b in registry(),
        cut in 0..40_000u64,
    ) {
        let (before_a, before_b) = (a.clone(), b.clone());
        let expected = both(&a, &b);
        let (a, b) = (shared(a), shared(b));
        let _broken = sync(&a, &b, 1 << 16, cut);

        // Nothing was lost and nothing was invented.
        for (now, before) in [(&a, before_a), (&b, before_b)] {
            let now = now.read();
            prop_assert_eq!(both(&now, &before).digest(), now.digest());
            prop_assert_eq!(both(&expected, &now).digest(), expected.digest());
        }

        for result in sync(&a, &b, 1 << 16, u64::MAX) {
            prop_assert!(result.is_ok(), "{result:?}");
        }
        prop_assert_eq!(a.read().digest(), expected.digest());
        prop_assert_eq!(b.read().digest(), expected.digest());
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

        let pieces: Vec<u8> = pieces.iter().flat_map(Piece::bytes).collect();
        let sent = [frame(&[]), pieces, frame(&[])].concat();
        let peer = KEYS[1].id();

        for is_news in [false, true] {
            let registry = shared(before.clone());
            let result = if is_news {
                run(hear_news(&registry, &peer, tokio::io::sink(), &sent[..]))
            } else {
                // A summary that matches nothing comes first.
                let sent = [frame(&[0; 32]), sent.clone()].concat();
                run(exchange(&registry, &peer, tokio::io::sink(), &sent[..]))
            };
            prop_assert_eq!(result.is_ok(), honest, "{:?}", result);
            // Only a peer that keeps to the protocol counts as up.
            prop_assert!(honest || registry.read().member(&peer).unwrap().liveness == up_before);
            prop_assert_eq!(registry.read().digest(), expected.digest());
        }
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
        let (calling, called) = (shared(calling), shared(called));

        for result in sync(&calling, &called, 1 << 16, u64::MAX) {
            result.unwrap();
        }

        assert_eq!(
            called.read().member(&caller.id()).unwrap().liveness,
            Liveness::Alive
        );
        assert!(
            called.update(Registry::take_news).contains(&caller.id()),
            "returns: {returns}"
        );
    }
}

/// On a slow link the records can take too long, every time.
#[test]
fn heartbeats_get_through_even_if_no_record_does() {
    // The second host also holds a record, which will not arrive.
    let earlier = shared(SESSIONS[1].clone());
    let later = shared(both(&SESSIONS[3], &holding(&RECORDS[..1])));

    let digest = later.read().digest();
    let until_records = 4 + Summary::of(&digest).encode().len() + 4 + digest.encode().len();
    let [cut_off, _] = sync(&earlier, &later, 1 << 16, until_records as u64);
    assert!(cut_off.is_err());
    let author = KEYS[0].id();
    assert!(earlier.read().announcement(&author).is_none());
    assert_eq!(
        earlier.read().heartbeat(&author),
        later.read().heartbeat(&author)
    );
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

    let got = [1, 2].map(|asked| {
        let asking = shared(empty());
        // Another host, so it rolls other dice.
        let asked = Shared::new(ANY_TIME, [asked; 32], full.clone());
        let _cut_off = sync(&asking, &asked, 1 << 20, ten + 4);
        asking.read().digest()
    });
    assert_ne!(got[0], got[1]);
}

#[test]
fn a_host_learns_whom_only_the_other_lists_as_a_member() {
    let [ours, theirs] =
        [&KEYS[..2], &KEYS[..]].map(|keys| shared(Registry::new(keys.iter().map(|key| key.id()))));

    for key in &*KEYS {
        theirs.merge(announce(key, 1, b"up"));
    }

    let strangers = sync(&ours, &theirs, 1 << 16, u64::MAX).map(|result| match result.unwrap() {
        Synced::Traded { strangers } => strangers,
        Synced::Alike => panic!("they do not hold the same records"),
    });
    let unknown_here = KEYS[2..].iter().map(|key| key.id()).collect();
    assert_eq!(strangers, [unknown_here, BTreeSet::new()]);
}

#[test]
fn a_frame_that_claims_to_be_huge_is_refused_unread() {
    let registry = shared(holding(&[]));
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
    assert_eq!(ALPN, b"band/sync/3");
    assert_eq!(NEWS_ALPN, b"band/news/0");
}
