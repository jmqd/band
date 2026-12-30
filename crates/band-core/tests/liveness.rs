//! What signs of life promise: nobody can fake one, a host that dies does not
//! look alive for long, and one that is up is not called silent.

use std::sync::LazyLock;

use band_core::{
    BEATS, Digest, Heart, Heartbeat, HostId, Kind, Liveness, QUIET_LIMIT, Record, Registry,
    WorkingKey,
};
use proptest::{collection::vec, prelude::*, sample::Index};

const HOSTS: usize = 4;

static KEYS: LazyLock<[WorkingKey; HOSTS]> =
    LazyLock::new(|| std::array::from_fn(|n| WorkingKey::from_seed(&[n as u8; 32])));

fn id(host: usize) -> HostId {
    KEYS[host].id()
}

fn empty() -> Registry {
    Registry::new(KEYS.iter().map(WorkingKey::id))
}

fn session(host: usize, number: u64) -> (Heart, Record) {
    Heart::start(&KEYS[host], number, [number as u8; 32])
}

fn liveness(registry: &Registry, host: usize) -> Liveness {
    let mut members = registry.iter();
    let (_, liveness, _) = members
        .find(|(member, ..)| **member == id(host))
        .expect("every host is a member");

    liveness
}

fn beats(heart: &mut Heart, count: usize) -> Heartbeat {
    (0..count)
        .map(|_| heart.beat().expect("the session is not spent"))
        .last()
        .expect("at least one beat")
}

/// One complete sync, as the daemon runs it.
fn sync(a: &mut Registry, b: &mut Registry) {
    let digests = [a.digest(), b.digest()];
    a.hear_all(&digests[1]);
    b.hear_all(&digests[0]);
    let to_b = a.missing_from(&digests[1]);
    let to_a = b.missing_from(&digests[0]);

    for record in to_a {
        a.merge(record);
    }

    for record in to_b {
        b.merge(record);
    }

    a.hear_all(&digests[1]);
    b.hear_all(&digests[0]);
}

fn quiet_for(registry: &mut Registry, ticks: u32) -> Vec<HostId> {
    (0..ticks).flat_map(|_| registry.tick()).collect()
}

#[test]
fn a_session_lasts_for_all_its_beats_and_can_then_be_replaced() {
    let mut registry = empty();
    let (mut heart, record) = session(0, 1);
    assert_eq!(record.kind(), Kind::Session);
    assert!(registry.merge(record));
    let mut last = registry.digest();

    for _ in 1..BEATS {
        let beat = heart.beat().expect("the session is not spent");
        registry.hear(&id(0), &beat);
        assert_ne!(registry.digest(), last, "a beat was not taken");
        last = registry.digest();
    }

    assert_eq!(heart.beat(), None);
    assert_eq!(liveness(&registry, 0), Liveness::Alive);

    let (_, renewed) = session(0, 2);
    assert!(registry.merge(renewed));
    assert_eq!(liveness(&registry, 0), Liveness::Alive);
}

#[test]
fn a_host_that_leaves_is_seen_to_leave_until_it_returns() {
    let mut registry = empty();
    let (heart, record) = session(0, 1);
    registry.merge(record);
    // Whoever missed every beat still understands the last word.
    let farewell = heart.stop();
    registry.hear(&id(0), &farewell);
    assert_eq!(liveness(&registry, 0), Liveness::Left);
    // Nobody needs to dial it.
    assert_eq!(quiet_for(&mut registry, 2 * QUIET_LIMIT).len(), HOSTS - 1);

    registry.merge(session(0, 2).1);
    assert_eq!(liveness(&registry, 0), Liveness::Alive);
    registry.hear(&id(0), &farewell);
    assert_eq!(liveness(&registry, 0), Liveness::Alive);
}

#[test]
fn the_last_words_of_a_dead_host_do_not_make_it_look_alive() {
    let (mut heart, record) = session(0, 1);
    let mut witness = empty();
    witness.merge(record);
    witness.hear(&id(0), &beats(&mut heart, 40));

    let mut late = empty();
    sync(&mut late, &mut witness);
    sync(&mut late, &mut witness);
    assert_eq!(late.digest(), witness.digest());
    assert_eq!(liveness(&late, 0), Liveness::Unknown);

    // A host that is up moves on.
    witness.hear(&id(0), &beats(&mut heart, 1));
    sync(&mut late, &mut witness);
    assert_eq!(liveness(&late, 0), Liveness::Alive);
}

#[test]
fn a_host_is_dialed_once_when_quiet_and_silent_only_if_it_does_not_answer() {
    let mut registry = empty();
    registry.met(&id(0));
    assert_eq!(quiet_for(&mut registry, QUIET_LIMIT - 1), []);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Alive, "not quiet enough");
    assert!(registry.tick().contains(&id(0)));
    assert_eq!(liveness(&registry, 0), Liveness::Alive, "not dialed yet");

    // It answers this time.
    registry.met(&id(0));
    assert_eq!(quiet_for(&mut registry, QUIET_LIMIT), [id(0)]);
    registry.unanswered(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Silent);
    assert_eq!(quiet_for(&mut registry, 5 * QUIET_LIMIT), []);

    registry.met(&id(0));
    assert_eq!(liveness(&registry, 0), Liveness::Alive);
}

#[test]
fn only_values_and_hosts_that_come_or_go_are_news() {
    let mut registry = empty();
    let mut news = 0;
    let mut check = |registry: &Registry, more: u64, what: &str| {
        news += more;
        assert_eq!(registry.news(), news, "{what}");
    };

    let value = KEYS[0].sign(1, b"up").expect("a short value");
    registry.merge(value.clone());
    check(&registry, 1, "a new value");
    registry.merge(value);
    check(&registry, 0, "the same value again");

    let (mut heart, record) = session(0, 1);
    registry.merge(record);
    check(&registry, 1, "a host that starts");
    registry.hear(&id(0), &beats(&mut heart, 1));
    registry.hear(&id(0), &beats(&mut heart, 1));
    check(&registry, 0, "a host that goes on");

    let (heart, renewed) = session(0, 2);
    registry.merge(renewed);
    check(&registry, 0, "a host that renews its session");
    let farewell = heart.stop();
    registry.hear(&id(0), &farewell);
    check(&registry, 1, "a host that leaves");
    registry.hear(&id(0), &farewell);
    check(&registry, 0, "the same farewell again");
    registry.merge(session(0, 3).1);
    check(&registry, 1, "a host that returns");
}

proptest! {
    #[test]
    fn a_heartbeat_with_any_bit_changed_is_ignored(
        held in 1..20usize,
        ahead in 1..20usize,
        leaves: bool,
        at: Index,
        bit in 0..8u32,
    ) {
        let (mut heart, record) = session(0, 1);
        let mut registry = empty();
        registry.merge(record);
        registry.hear(&id(0), &beats(&mut heart, held));

        let mut sender = registry.clone();
        let next = beats(&mut heart, ahead);
        sender.hear(&id(0), &if leaves { heart.stop() } else { next });
        let mut bytes = sender.digest().encode();
        // The last fields of the only entry: session, count and token.
        let heartbeat = bytes.len() - (40 + 2 + 32);
        let at = heartbeat + at.index(bytes.len() - heartbeat);
        bytes[at] ^= 1u8 << bit;

        let before = registry.digest();
        registry.hear_all(&Digest::decode(&bytes).unwrap());
        prop_assert_eq!(registry.digest(), before);
    }

    #[test]
    fn the_latest_heartbeat_wins_whatever_the_order_or_repeats(
        order in vec(any::<Index>(), 1..30),
    ) {
        // Two sessions, so that beats of the older one turn up as well.
        let mut events = vec![];
        for number in [1, 2] {
            let (mut heart, record) = session(0, number);
            events.push((record.clone(), None));
            events.extend((0..5).map(|_| (record.clone(), heart.beat())));
            events.push((record, Some(heart.stop())));
        }

        let mut registry = empty();
        let mut latest = 0;
        for index in order {
            let at = index.index(events.len());
            let (record, beat) = &events[at];
            registry.merge(record.clone());
            if let Some(beat) = beat {
                registry.hear(&id(0), beat);
            }
            latest = latest.max(at);
        }

        let (record, beat) = &events[latest];
        let mut expected = empty();
        expected.merge(record.clone());
        if let Some(beat) = beat {
            expected.hear(&id(0), beat);
        }
        prop_assert_eq!(registry.digest(), expected.digest());
    }

    #[test]
    fn a_band_learns_who_is_up_and_keeps_every_value(steps in vec(step(), 0..150)) {
        let mut band = Band::new();
        for step in steps {
            band.take(step);
            band.check()?;
        }

        // The network heals. Everyone hears of everyone, for long enough to
        // notice who is quiet.
        for _ in 0..2 * QUIET_LIMIT {
            for host in 0..HOSTS {
                band.tick(host);
            }
            for (a, b) in pairs() {
                band.sync(a, b);
            }
        }
        for (observer, subject) in pairs().flat_map(|(a, b)| [(a, b), (b, a)]) {
            if band.hosts[observer].heart.is_none() {
                continue;
            }
            let seen = liveness(&band.hosts[observer].registry, subject);
            let host = &band.hosts[subject];
            if host.heart.is_some() {
                prop_assert_eq!(seen, Liveness::Alive);
            } else if seen == Liveness::Left {
                prop_assert!(host.left);
            } else {
                prop_assert_eq!(seen, Liveness::Silent);
            }
            // However often a host that is up has restarted, the band has its
            // value. Nobody may be left who knew that of a host that is down.
            let value = band.hosts[observer].registry.get(&id(subject));
            if host.heart.is_some() {
                prop_assert_eq!(value.map(Record::value), Some(&b"kept"[..]));
            }
        }
    }
}

fn pairs() -> impl Iterator<Item = (usize, usize)> {
    (0..HOSTS).flat_map(|a| (a + 1..HOSTS).map(move |b| (a, b)))
}

#[derive(Clone, Debug)]
enum Step {
    Tick { host: usize },
    Sync { a: usize, b: usize },
    Crash { host: usize },
    Leave { host: usize },
    Start { host: usize },
}

fn step() -> impl Strategy<Value = Step> {
    let host = || 0..HOSTS;

    prop_oneof![
        8 => host().prop_map(|host| Step::Tick { host }),
        6 => (host(), host()).prop_map(|(a, b)| Step::Sync { a, b }),
        1 => host().prop_map(|host| Step::Crash { host }),
        1 => host().prop_map(|host| Step::Leave { host }),
        3 => host().prop_map(|host| Step::Start { host }),
    ]
}

/// A host that is down has no heart, and its registry stays as it was.
struct Host {
    registry: Registry,
    heart: Option<Heart>,
    left: bool,
}

struct Band {
    hosts: [Host; HOSTS],
    /// Stands for the clock, but one that never moves on, so that hosts must
    /// learn the number of their last session from the band.
    first_number: u64,
}

impl Band {
    fn new() -> Self {
        let mut band = Self {
            hosts: std::array::from_fn(|_| Host {
                registry: empty(),
                heart: None,
                left: false,
            }),
            first_number: 1,
        };
        let values: Vec<Record> = KEYS
            .iter()
            .map(|key| key.sign(1, b"kept").expect("a short value"))
            .collect();

        for host in 0..HOSTS {
            band.start(host);

            for value in &values {
                band.hosts[host].registry.merge(value.clone());
            }
        }

        band
    }

    fn take(&mut self, step: Step) {
        match step {
            Step::Tick { host } => self.tick(host),
            Step::Sync { a, b } => self.sync(a, b),
            Step::Crash { host } => self.hosts[host].heart = None,
            Step::Leave { host } => {
                let host_id = id(host);
                let host = &mut self.hosts[host];

                if let Some(heart) = host.heart.take() {
                    host.registry.hear(&host_id, &heart.stop());
                    host.left = true;
                }
            }
            Step::Start { host } => {
                if self.hosts[host].heart.is_none() {
                    self.start(host);
                }
            }
        }
    }

    /// Only the host's own value is on its disk.
    fn start(&mut self, host: usize) {
        let mut registry = empty();

        if let Some(value) = self.hosts[host].registry.get(&id(host)) {
            registry.merge(value.clone());
        }

        let (heart, record) = session(host, self.first_number);
        registry.merge(record);
        self.hosts[host] = Host {
            registry,
            heart: Some(heart),
            left: false,
        };
    }

    /// As the daemon does it: beat, in a new session if the band has a later
    /// one, and dial whoever has gone quiet.
    fn tick(&mut self, host: usize) {
        let up = self.hosts.each_ref().map(|host| host.heart.is_some());
        let Host {
            registry, heart, ..
        } = &mut self.hosts[host];

        let Some(heart) = heart else { return };

        if registry.session(&id(host)) != Some(heart.session()) {
            let held = registry.session(&id(host)).expect("it merged its own");
            let (new, record) = session(host, held.seq() + 1);
            assert!(registry.merge(record), "a new session is not the greatest");
            *heart = new;
        }

        registry.hear(&id(host), &heart.beat().expect("the test is short"));
        registry.met(&id(host));

        for quiet in registry.tick() {
            let dialed = (0..HOSTS).find(|n| id(*n) == quiet).expect("a member");

            if up[dialed] {
                registry.met(&quiet);
            } else {
                registry.unanswered(&quiet);
            }
        }
    }

    fn sync(&mut self, a: usize, b: usize) {
        let Ok([first, second]) = self.hosts.get_disjoint_mut([a, b]) else {
            return;
        };

        if first.heart.is_none() || second.heart.is_none() {
            return;
        }

        sync(&mut first.registry, &mut second.registry);
        first.registry.met(&id(b));
        second.registry.met(&id(a));
    }

    /// A host that is up always takes itself for alive, unless it has just
    /// learned how its last session ended.
    fn check(&self) -> Result<(), TestCaseError> {
        for (n, host) in self.hosts.iter().enumerate() {
            if host.heart.is_some() {
                prop_assert_ne!(liveness(&host.registry, n), Liveness::Silent);
            }
        }

        Ok(())
    }
}
