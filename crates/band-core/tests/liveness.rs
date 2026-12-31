//! What signs of life promise: nobody can fake one, a host that dies does not
//! look alive for long, and one that is up is not called silent.

use std::{
    collections::BTreeSet,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

use band_core::{
    announcer::Announcer,
    chain::{CHAIN_LEN, Secret},
    clock::WallTime,
    digest::Digest,
    heart::Heart,
    identity::{HostId, WorkingKey},
    interval::Interval,
    liveness::{Liveness, QUIET_LIMIT},
    payload::Payload,
    record::Announcement,
    registry::{Merged, Registry},
};
use proptest::{collection::vec, prelude::*, sample::Index};

const HOSTS: usize = 4;

/// The length of a session's version, and of a heartbeat's count and link,
/// which end each entry of a digest.
const HEARTBEAT_LEN: usize = 40 + 2 + 32;

/// For what does not depend on when a sign of life came.
const ANY_TIME: WallTime = WallTime::from_millis(1);

static EVERY: LazyLock<Interval> = LazyLock::new(|| seconds(1));

static KEYS: LazyLock<[Arc<WorkingKey>; HOSTS]> =
    LazyLock::new(|| std::array::from_fn(|n| Arc::new(WorkingKey::from_seed(&[n as u8; 32]))));

fn id(host: usize) -> HostId {
    KEYS[host].id()
}

fn liveness(registry: &Registry, host: usize) -> Liveness {
    registry.member(&id(host)).expect("a member").liveness
}

fn empty() -> Registry {
    Registry::new(KEYS.iter().map(|key| key.id()))
}

fn seconds(n: u32) -> Interval {
    Interval::from_millis(n * 1000).expect("it is in range")
}

fn announcement(key: &Arc<WorkingKey>, payload: &'static str) -> Announcement {
    let payload = Payload::new(payload).expect("it is short");
    Announcer::new(key.clone()).sign(&empty(), WallTime::from_millis(1), payload)
}

/// Never gives the same one twice, as a daemon never does.
fn secret() -> Secret {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut secret = [0; 32];
    secret[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    Secret::from_random(secret)
}

/// A running host: what it knows, and its own session.
struct Host {
    registry: Registry,
    heart: Heart,
}

impl Host {
    fn start(n: usize, now: u64) -> Self {
        Self::start_with(n, now, *EVERY, secret())
    }

    fn start_with(n: usize, now: u64, every: Interval, secret: Secret) -> Self {
        let mut registry = empty();
        let heart = Heart::open(
            KEYS[n].clone(),
            &mut registry,
            every,
            WallTime::from_millis(now),
            secret,
        );

        Self { registry, heart }
    }

    fn beat(&mut self, now: u64) {
        let now = WallTime::from_millis(now);
        self.heart.beat(&mut self.registry, now, secret());
    }

    fn beats(&mut self, count: usize) {
        (0..count).for_each(|_| self.beat(0));
    }

    fn stop(&mut self) {
        let now = WallTime::from_millis(0);
        self.heart.stop(&mut self.registry, now, secret());
    }

    fn is_superseded(&self) -> bool {
        self.heart.is_superseded(&self.registry)
    }
}

/// `to` learns all that `from` can tell it.
fn tell(from: &Registry, to: &mut Registry) {
    let digest = from.digest();

    for record in from.missing_from(&to.digest()) {
        to.merge(record, ANY_TIME);
    }

    for (id, heartbeat) in digest.heartbeats() {
        to.hear(id, heartbeat, ANY_TIME);
    }
}

fn sync(a: &mut Registry, b: &mut Registry) {
    tell(a, b);
    tell(b, a);
}

/// Whether `now` still holds all that `before` did, or something later.
fn is_not_behind(now: &Registry, before: &Registry) -> bool {
    let mut again = now.clone();
    tell(before, &mut again);
    again.digest() == now.digest()
}

fn quiet_for(registry: &mut Registry, ticks: u32) -> Vec<HostId> {
    (0..ticks).flat_map(|_| registry.tick(*EVERY)).collect()
}

#[test]
fn a_host_that_stays_up_renews_its_session_and_is_heard_throughout() {
    let mut host = Host::start(0, 1);
    let mut witness = empty();
    tell(&host.registry, &mut witness);
    let mut sessions = 1;

    for _ in 0..3 * usize::from(CHAIN_LEN) {
        host.beat(1);
        sessions += host.registry.missing_from(&witness.digest()).len();
        let before = witness.digest();
        tell(&host.registry, &mut witness);
        assert_ne!(witness.digest(), before, "a beat was not taken");
        assert_eq!(witness.digest(), host.registry.digest());
    }

    assert_eq!(liveness(&witness, 0), Liveness::Alive);
    assert_eq!(sessions, 4);
}

#[test]
fn a_host_that_stops_is_seen_as_stopped_until_it_returns() {
    let mut host = Host::start(0, 1);
    let mut witness = empty();
    tell(&host.registry, &mut witness);
    // Whoever missed every beat still understands the farewell.
    host.stop();
    tell(&host.registry, &mut witness);
    assert_eq!(liveness(&witness, 0), Liveness::Stopped);
    // Nobody needs to dial it.
    assert_eq!(quiet_for(&mut witness, 2 * QUIET_LIMIT).len(), HOSTS - 1);

    tell(&Host::start(0, 2).registry, &mut witness);
    assert_eq!(liveness(&witness, 0), Liveness::Alive);
    tell(&host.registry, &mut witness);
    assert_eq!(liveness(&witness, 0), Liveness::Alive);
}

#[test]
fn an_old_heartbeat_of_a_dead_host_does_not_make_it_look_alive() {
    let mut host = Host::start(0, 1);
    host.beats(40);
    let mut late = empty();
    tell(&host.registry, &mut late);
    tell(&host.registry, &mut late);
    assert_eq!(late.digest(), host.registry.digest());
    assert_eq!(liveness(&late, 0), Liveness::Unknown);

    // A host that is up moves on.
    host.beat(1);
    tell(&host.registry, &mut late);
    assert_eq!(liveness(&late, 0), Liveness::Alive);
}

#[test]
fn a_host_is_dialed_once_when_quiet_and_silent_only_if_it_does_not_answer() {
    let mut registry = empty();
    registry.answered(&id(0), ANY_TIME);
    assert_eq!(quiet_for(&mut registry, QUIET_LIMIT - 1), []);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Alive, "not quiet enough");
    assert!(registry.tick(*EVERY).contains(&id(0)));
    assert_eq!(liveness(&registry, 0), Liveness::Alive, "not dialed yet");

    // It answers this time.
    registry.answered(&id(0), ANY_TIME);
    assert_eq!(quiet_for(&mut registry, QUIET_LIMIT), [id(0)]);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Silent);
    assert_eq!(quiet_for(&mut registry, 5 * QUIET_LIMIT), []);

    // It starts for the first time, and this host hears so from another. That
    // could be old news, so it asks, and at once however slowly the host beats.
    let slow = Host::start_with(0, 1, seconds(3600), secret());
    tell(&slow.registry, &mut registry);
    assert_eq!(liveness(&registry, 0), Liveness::Silent);
    assert_eq!(registry.tick(*EVERY), [id(0)]);
    registry.answered(&id(0), ANY_TIME);
    assert_eq!(liveness(&registry, 0), Liveness::Alive);
}

#[test]
fn a_host_was_last_heard_when_it_last_gave_proof_of_life() {
    let at = WallTime::from_millis;
    let mut registry = empty();
    let heard = |registry: &Registry| registry.member(&id(0)).unwrap().last_heard;
    let hear = |registry: &mut Registry, host: &Host, now| {
        for (id, heartbeat) in host.registry.digest().heartbeats() {
            registry.hear(id, heartbeat, now);
        }
    };

    // Its first session and first link may be old news.
    let mut host = Host::start(0, 1);
    host.beat(1);

    for record in host.registry.missing_from(&registry.digest()) {
        registry.merge(record, at(10));
    }

    hear(&mut registry, &host, at(11));
    assert_eq!(heard(&registry), None);

    host.beat(1);
    hear(&mut registry, &host, at(12));
    assert_eq!(heard(&registry), Some(at(12)));
    // Hearing the same again proves nothing, and nor does a missed call.
    hear(&mut registry, &host, at(13));
    quiet_for(&mut registry, QUIET_LIMIT);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Silent);
    assert_eq!(heard(&registry), Some(at(12)));

    registry.answered(&id(0), at(14));
    assert_eq!(heard(&registry), Some(at(14)));

    for record in Host::start(0, 2).registry.missing_from(&registry.digest()) {
        registry.merge(record, at(15));
    }

    assert_eq!(heard(&registry), Some(at(15)));
}

/// It may have to wait for others to be dialed first.
#[test]
fn a_host_heard_of_since_it_went_quiet_need_not_be_dialed() {
    let mut registry = empty();
    let mut host = Host::start(0, 1);
    host.beat(1);
    tell(&host.registry, &mut registry);
    tell(&host.registry, &mut registry);
    assert!(!registry.is_quiet(&id(0)), "not for long enough");
    assert!(quiet_for(&mut registry, QUIET_LIMIT).contains(&id(0)));
    assert!(registry.is_quiet(&id(0)));

    host.beat(1);
    tell(&host.registry, &mut registry);
    assert!(!registry.is_quiet(&id(0)));
}

#[test]
fn nothing_is_known_of_a_host_that_is_not_a_member() {
    let stranger = WorkingKey::from_seed(&[99; 32]).id();
    let mut registry = empty();
    registry.answered(&stranger, ANY_TIME);
    assert!(registry.member(&stranger).is_none());
}

#[test]
fn a_host_that_starts_while_it_is_dialed_is_dialed_again() {
    let mut registry = empty();
    assert!(quiet_for(&mut registry, QUIET_LIMIT).contains(&id(0)));
    tell(&Host::start(0, 1).registry, &mut registry);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Unknown);
    assert_eq!(registry.tick(*EVERY), [id(0)]);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Silent);
}

#[test]
fn a_host_that_beats_slowly_is_given_the_time_it_asked_for() {
    for (every, limit) in [(1, 6), (30, 6), (31, 7), (3600, 720)] {
        let subject = Host::start_with(0, 1, seconds(every), secret());
        let mut observer = empty();
        tell(&subject.registry, &mut observer);
        observer.answered(&id(0), ANY_TIME);
        let ticks = (1..).find(|_| observer.tick(seconds(30)).contains(&id(0)));
        assert_eq!(ticks, Some(limit), "{every} s");
    }
}

/// The clock of a machine without a battery can start far behind.
#[test]
fn a_host_whose_clock_went_back_still_gets_through() {
    let mut witness = empty();
    let mut before = Host::start(0, 1_000);
    before.beats(3);
    before.stop();
    tell(&before.registry, &mut witness);

    for stops in [false, true] {
        let mut host = Host::start(0, 5);
        host.beat(5);
        assert!(!host.is_superseded());
        tell(&host.registry, &mut witness);
        assert_eq!(
            liveness(&witness, 0),
            Liveness::Stopped,
            "still in the past"
        );

        // The band tells it of its later session.
        tell(&witness, &mut host.registry);
        assert!(host.is_superseded());

        if stops {
            host.stop();
            tell(&host.registry, &mut witness);
            assert!(is_not_behind(&witness, &host.registry));
            assert_eq!(liveness(&witness, 0), Liveness::Stopped);
        } else {
            host.beat(5);
            assert!(!host.is_superseded());
            tell(&host.registry, &mut witness);
            assert_eq!(liveness(&witness, 0), Liveness::Alive);
            host.stop();
            tell(&host.registry, &mut witness);
        }

        assert_eq!(witness.digest(), host.registry.digest());
    }
}

/// A virtual machine that goes back to a snapshot repeats itself.
#[test]
fn a_host_rolled_back_within_its_session_opens_another() {
    let [mut first, mut again] =
        [(); 2].map(|()| Host::start_with(0, 1, *EVERY, Secret::from_random([7; 32])));
    let mut witness = empty();
    first.beats(5);
    first.stop();
    tell(&first.registry, &mut witness);
    again.beats(2);
    sync(&mut again.registry, &mut witness);
    assert!(again.is_superseded());

    again.beat(1);
    tell(&again.registry, &mut witness);
    assert_eq!(liveness(&witness, 0), Liveness::Alive);
}

#[test]
fn only_announcements_and_hosts_that_come_or_go_are_news() {
    let mut registry = empty();
    let mut is_news = |change: &dyn Fn(&mut Registry)| {
        change(&mut registry);
        let news = registry.take_news();
        assert!(news.is_empty() || news == BTreeSet::from([id(0)]));
        !news.is_empty()
    };

    let up = announcement(&KEYS[0], "up");
    assert!(is_news(&|registry| {
        assert_eq!(registry.merge(up.clone(), ANY_TIME), Merged::Kept);
    }));
    assert!(!is_news(&|registry| {
        assert_eq!(registry.merge(up.clone(), ANY_TIME), Merged::NotNewer);
    }));

    let mut host = Host::start(0, 1);
    assert!(is_news(&|registry| tell(&host.registry, registry)));

    for _ in 0..3 {
        host.beat(1);
        assert!(!is_news(&|registry| tell(&host.registry, registry)));
    }

    let mut renewed = Host::start(0, 2);
    assert!(!is_news(&|registry| tell(&renewed.registry, registry)));
    renewed.stop();
    assert!(is_news(&|registry| tell(&renewed.registry, registry)));
    assert!(!is_news(&|registry| tell(&renewed.registry, registry)));
    let mut returned = Host::start(0, 3);
    returned.beat(3);
    assert!(is_news(&|registry| tell(&returned.registry, registry)));

    // Then it goes silent twice. The first time it was only cut off, and the
    // second time it had died.
    let goes_silent = |registry: &mut Registry| {
        quiet_for(registry, QUIET_LIMIT);
        registry.unanswered(&id(0));
        assert_eq!(liveness(registry, 0), Liveness::Silent);
    };
    assert!(!is_news(&goes_silent));
    returned.beat(3);
    assert!(is_news(&|registry| tell(&returned.registry, registry)));
    assert!(!is_news(&goes_silent));
    returned = Host::start(0, 4);
    assert!(is_news(&|registry| tell(&returned.registry, registry)));
}

proptest! {
    #[test]
    fn a_heartbeat_with_any_bit_changed_is_ignored(
        held in 1..20usize,
        ahead in 1..20usize,
        stops: bool,
        at in 0..HEARTBEAT_LEN,
        bit in 0..8u32,
    ) {
        let mut host = Host::start(0, 1);
        host.beats(held);
        let mut registry = empty();
        tell(&host.registry, &mut registry);
        host.beats(ahead);

        if stops {
            host.stop();
        }

        let mut bytes = host.registry.digest().encode();
        let heartbeat = bytes.len() - HEARTBEAT_LEN;
        bytes[heartbeat + at] ^= 1u8 << bit;
        let before = registry.digest();

        for (id, heartbeat) in Digest::decode(&bytes).unwrap().heartbeats() {
            registry.hear(id, heartbeat, ANY_TIME);
        }

        prop_assert_eq!(registry.digest(), before);
    }

    #[test]
    fn the_latest_heartbeat_wins_whatever_the_order_or_repeats(
        order in vec(any::<Index>(), 1..30),
    ) {
        // Two sessions, so that beats of the older one turn up as well.
        let mut history = vec![];
        for number in [1, 2] {
            let mut host = Host::start(0, number);
            history.push(host.registry.clone());
            for _ in 0..5 {
                host.beat(number);
                history.push(host.registry.clone());
            }
            host.stop();
            history.push(host.registry.clone());
        }

        let mut registry = empty();
        let mut latest = 0;
        for index in order {
            let at = index.index(history.len());
            tell(&history[at], &mut registry);
            latest = latest.max(at);
        }
        prop_assert_eq!(registry.digest(), history[latest].digest());
    }

    #[test]
    fn a_band_learns_who_is_up_and_keeps_every_announcement(steps in vec(step(), 0..150)) {
        let mut band = Band::new();
        for step in steps {
            band.take(step)?;
        }

        // The network heals, but only just: each host reaches the next one that
        // is up, and nobody answers when dialed. Heartbeats must do.
        let up: Vec<_> = (0..HOSTS).filter(|n| band.is_up(*n)).collect();
        for _ in 0..3 * QUIET_LIMIT {
            for n in &up {
                band.tick(*n, false);
            }
            for pair in up.windows(2) {
                band.sync(pair[0], pair[1]);
            }
        }

        for observer in &up {
            let registry = &band.up[*observer].as_ref().expect("it is up").registry;
            for subject in 0..HOSTS {
                let announced = registry.announcement(&id(subject));
                match liveness(registry, subject) {
                    Liveness::Alive => {
                        prop_assert!(band.is_up(subject));
                        // However often it restarted, its announcement is still
                        // there.
                        prop_assert_eq!(announced.map(|a| a.payload().as_bytes()), Some(&b"kept"[..]));
                    }
                    // It may have come back since and died before anyone heard.
                    Liveness::Stopped => {
                        prop_assert!(band.has_stopped[subject] && !band.is_up(subject));
                    }
                    Liveness::Silent => prop_assert!(!band.is_up(subject)),
                    Liveness::Unknown => prop_assert!(false, "no verdict"),
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
enum Step {
    Tick { host: usize },
    Sync { a: usize, b: usize },
    Crash { host: usize },
    Stop { host: usize, told: usize },
    Start { host: usize },
}

fn step() -> impl Strategy<Value = Step> {
    let host = || 0..HOSTS;

    prop_oneof![
        8 => host().prop_map(|host| Step::Tick { host }),
        6 => (host(), host()).prop_map(|(a, b)| Step::Sync { a, b }),
        1 => host().prop_map(|host| Step::Crash { host }),
        1 => (host(), host()).prop_map(|(host, told)| Step::Stop { host, told }),
        3 => host().prop_map(|host| Step::Start { host }),
    ]
}

struct Band {
    up: [Option<Host>; HOSTS],
    /// Whether any run of the host has ended in a farewell.
    has_stopped: [bool; HOSTS],
}

impl Band {
    /// A clock that never moves on, so that hosts must learn the number of
    /// their last session from the band.
    const NOW: u64 = 1;

    fn new() -> Self {
        let mut band = Self {
            up: [const { None }; HOSTS],
            has_stopped: [false; HOSTS],
        };
        (0..HOSTS).for_each(|n| band.start(n));
        band
    }

    /// Only the host's own announcement is on its disk.
    fn start(&mut self, n: usize) {
        let mut host = Host::start(n, Self::NOW);
        host.registry
            .merge(announcement(&KEYS[n], "kept"), ANY_TIME);
        self.up[n] = Some(host);
    }

    fn is_up(&self, n: usize) -> bool {
        self.up[n].is_some()
    }

    fn take(&mut self, step: Step) -> Result<(), TestCaseError> {
        let before = self
            .up
            .each_ref()
            .map(|host| host.as_ref().map(|host| host.registry.clone()));

        match step {
            Step::Tick { host } => self.tick(host, true),
            Step::Sync { a, b } => self.sync(a, b),
            Step::Crash { host } => self.up[host] = None,
            Step::Stop { host, told } => {
                if let Some(stopping) = &mut self.up[host] {
                    stopping.stop();
                    self.sync(host, told);
                    self.up[host] = None;
                    self.has_stopped[host] = true;
                }
            }
            Step::Start { host } if self.up[host].is_none() => self.start(host),
            Step::Start { .. } => {}
        }

        for (before, host) in before.iter().zip(&self.up) {
            if let (Some(before), Some(host)) = (before, host) {
                prop_assert!(is_not_behind(&host.registry, before));
            }
        }

        for host in self.up.iter().flatten() {
            for (_, member) in host.registry.iter() {
                match member.liveness {
                    Liveness::Alive => prop_assert!(member.last_heard.is_some()),
                    Liveness::Unknown => prop_assert!(member.last_heard.is_none()),
                    Liveness::Silent | Liveness::Stopped => {}
                }
            }
        }

        Ok(())
    }

    fn tick(&mut self, n: usize, answers: bool) {
        let up = self.up.each_ref().map(Option::is_some);
        let Some(host) = &mut self.up[n] else { return };
        host.beat(Self::NOW);

        for quiet in host.registry.tick(*EVERY) {
            let dialed = (0..HOSTS).find(|n| id(*n) == quiet).expect("a member");

            if answers && up[dialed] {
                host.registry.answered(&quiet, ANY_TIME);
            } else {
                host.registry.unanswered(&quiet);
            }
        }
    }

    fn sync(&mut self, a: usize, b: usize) {
        let Ok([Some(first), Some(second)]) = self.up.get_disjoint_mut([a, b]) else {
            return;
        };

        sync(&mut first.registry, &mut second.registry);
        first.registry.answered(&id(b), ANY_TIME);
        second.registry.answered(&id(a), ANY_TIME);
    }
}
