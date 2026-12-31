//! The laws that let hosts agree without a coordinator. Lean proves the same
//! laws over a model in `proofs/`; these tests hold the Rust to them.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, LazyLock},
};

use band_core::{
    announcer::Announcer,
    clock::WallTime,
    digest::Digest,
    identity::{HostId, WorkingKey},
    payload::Payload,
    record::Announcement,
    registry::{Merged, Registry},
    version::Version,
};
use proptest::{collection::vec, prelude::*};

const HOSTS: usize = 4;
const TIMES: u64 = 4;

/// When a record arrives makes no difference to any of these laws.
const ANY_TIME: WallTime = WallTime::from_millis(1);

static KEYS: LazyLock<[Arc<WorkingKey>; HOSTS]> =
    LazyLock::new(|| std::array::from_fn(|n| Arc::new(WorkingKey::from_seed(&[n as u8; 32]))));

/// Records of every host, with two different payloads for each time: the
/// second stands for a host that uses a time twice.
static RECORDS: LazyLock<Vec<Announcement>> = LazyLock::new(|| {
    KEYS.iter()
        .flat_map(|key| {
            (1..=TIMES).flat_map(move |time| [sign(key, time, "first"), sign(key, time, "second")])
        })
        .collect()
});

/// What the host would sign if it knew of nothing it had signed before.
fn sign(key: &Arc<WorkingKey>, now: u64, payload: &'static str) -> Announcement {
    let payload = Payload::new(payload).expect("it is short");
    Announcer::new(key.clone()).sign(&empty(), WallTime::from_millis(now), payload)
}

fn empty() -> Registry {
    Registry::new(KEYS.iter().map(|key| key.id()))
}

fn holding<'a>(records: impl IntoIterator<Item = &'a Announcement>) -> Registry {
    let mut registry = empty();

    for record in records {
        registry.merge(record.clone(), ANY_TIME);
    }

    registry
}

fn records() -> impl Strategy<Value = Vec<Announcement>> {
    vec(proptest::sample::select(&RECORDS[..]), 0..24)
}

/// One direction of a sync: `to` learns what `from` has and it lacks.
fn send(from: &Registry, to: &mut Registry) {
    for record in from.missing_from(&to.digest()) {
        to.merge(record, ANY_TIME);
    }
}

/// The greatest version of each author among `records`, worked out without
/// the registry.
fn greatest<'a>(records: impl IntoIterator<Item = &'a Announcement>) -> BTreeMap<HostId, Version> {
    let mut greatest = BTreeMap::new();

    for record in records {
        let held = greatest.entry(record.author()).or_insert(record.version());
        *held = record.version().max(*held);
    }

    greatest
}

fn versions(registry: &Registry) -> BTreeMap<HostId, Version> {
    registry
        .iter()
        .filter_map(|(id, member)| Some((*id, member.announcement?.version())))
        .collect()
}

proptest! {
    #[test]
    fn hosts_with_the_same_records_agree_whatever_the_order_or_repeats(
        (records, shuffled) in records().prop_flat_map(|records| {
            let twice = [records.clone(), records.clone()].concat();
            (Just(records), Just(twice).prop_shuffle())
        }),
    ) {
        let registry = holding(&shuffled);
        prop_assert_eq!(versions(&registry), greatest(&records));
        prop_assert_eq!(registry.digest(), holding(&records).digest());
    }

    #[test]
    fn a_sync_leaves_both_hosts_with_the_greater_of_each_record(a in records(), b in records()) {
        let (mut left, mut right) = (holding(&a), holding(&b));
        // Both work out what to send before either one receives anything.
        let to_right = left.missing_from(&right.digest());
        let to_left = right.missing_from(&left.digest());
        for record in to_right {
            prop_assert_eq!(right.merge(record, ANY_TIME), Merged::Kept, "sent for nothing");
        }
        for record in to_left {
            prop_assert_eq!(left.merge(record, ANY_TIME), Merged::Kept, "sent for nothing");
        }

        let both = greatest(a.iter().chain(&b));
        prop_assert_eq!(versions(&left), both.clone());
        prop_assert_eq!(versions(&right), both);
        prop_assert!(left.missing_from(&right.digest()).is_empty());
        prop_assert!(right.missing_from(&left.digest()).is_empty());
    }

    #[test]
    fn a_digest_survives_the_wire(records in records()) {
        let digest = holding(&records).digest();
        prop_assert_eq!(Digest::decode(&digest.encode()).unwrap(), digest);
    }

    #[test]
    fn a_band_agrees_after_any_run_of_losses_and_crashes(steps in vec(step(), 0..60)) {
        let mut band = Band::new();
        for step in steps {
            band.take(step);
            band.check()?;
        }
        let held = band.hosts.each_ref().map(|host| host.registry.clone());
        let newest = greatest(held.iter().flat_map(Registry::iter).filter_map(|(_, member)| member.announcement));
        band.settle();
        for host in &band.hosts {
            prop_assert_eq!(versions(&host.registry), newest.clone());
        }
        // Only a rollback can lose a record that was announced.
        for (id, version) in greatest(&band.announced) {
            prop_assert!(newest.get(&id) == Some(&version) || band.rolled_back.contains(&id));
        }
    }
}

#[test]
fn a_record_from_outside_the_band_changes_nothing() {
    let mut registry = empty();
    let stranger = Arc::new(WorkingKey::from_seed(&[99; 32]));
    let merged = registry.merge(sign(&stranger, 1, "let me in"), ANY_TIME);
    assert_eq!(merged, Merged::NotAMember);
    assert_eq!(
        registry
            .announcement(&stranger.id())
            .map(Announcement::author),
        None
    );
    assert_eq!(registry.digest(), empty().digest());
}

#[derive(Clone, Debug)]
enum Step {
    /// The host's clock may say anything.
    Announce { host: usize, now: u64 },
    /// `from` answers a digest of `to`, but only the records that `arrives`
    /// marks get there.
    Send {
        from: usize,
        to: usize,
        arrives: [bool; HOSTS],
    },
    /// A copy of any record ever announced turns up, however old.
    Replay {
        which: prop::sample::Index,
        to: usize,
    },
    /// The host keeps its disk, which holds only its own latest record.
    Crash { host: usize },
    /// The host comes back from a backup of its disk taken at the start.
    Rollback { host: usize },
}

fn step() -> impl Strategy<Value = Step> {
    let host = || 0..HOSTS;

    prop_oneof![
        3 => (host(), 0..20u64).prop_map(|(host, now)| Step::Announce { host, now }),
        6 => (host(), host(), any::<[bool; HOSTS]>())
            .prop_map(|(from, to, arrives)| Step::Send { from, to, arrives }),
        2 => (any::<prop::sample::Index>(), host())
            .prop_map(|(which, to)| Step::Replay { which, to }),
        1 => host().prop_map(|host| Step::Crash { host }),
        1 => host().prop_map(|host| Step::Rollback { host }),
    ]
}

struct Host {
    registry: Registry,
    disk: Option<Announcement>,
}

struct Band {
    hosts: [Host; HOSTS],
    announced: Vec<Announcement>,
    rolled_back: BTreeSet<HostId>,
}

impl Band {
    fn new() -> Self {
        Self {
            hosts: std::array::from_fn(|_| Host {
                registry: empty(),
                disk: None,
            }),
            announced: vec![],
            rolled_back: BTreeSet::new(),
        }
    }

    fn take(&mut self, step: Step) {
        match step {
            Step::Announce { host, now } => {
                let key = &KEYS[host];
                let host = &mut self.hosts[host];
                // The payload is unique, so a reused time is a real conflict.
                let payload = Payload::new(self.announced.len().to_string()).expect("it is short");
                let now = WallTime::from_millis(now);
                // Each time, it knows only what is in its registry, as a
                // daemon that has just started does.
                let record = Announcer::new(key.clone()).sign(&host.registry, now, payload);
                host.disk = Some(record.clone());
                host.registry.merge(record.clone(), ANY_TIME);
                self.announced.push(record);
            }
            Step::Send { from, to, arrives } => {
                let digest = self.hosts[to].registry.digest();
                let sent = self.hosts[from].registry.missing_from(&digest);

                for (record, arrives) in sent.into_iter().zip(arrives) {
                    if arrives {
                        self.hosts[to].registry.merge(record, ANY_TIME);
                    }
                }
            }
            Step::Replay { which, to } => {
                if !self.announced.is_empty() {
                    self.hosts[to]
                        .registry
                        .merge(which.get(&self.announced).clone(), ANY_TIME);
                }
            }
            Step::Crash { host } => self.hosts[host].registry = holding(&self.hosts[host].disk),
            Step::Rollback { host } => {
                self.hosts[host] = Host {
                    registry: empty(),
                    disk: None,
                };
                self.rolled_back.insert(KEYS[host].id());
            }
        }
    }

    /// No host holds anything that its author did not announce.
    fn check(&self) -> Result<(), TestCaseError> {
        for host in &self.hosts {
            for (id, member) in host.registry.iter() {
                let Some(record) = member.announcement else {
                    continue;
                };
                prop_assert_eq!(record.author(), *id);
                prop_assert!(
                    self.announced
                        .iter()
                        .any(|p| p.as_bytes() == record.as_bytes())
                );
            }
        }

        Ok(())
    }

    /// The network heals, and every host hears from every other once.
    fn settle(&mut self) {
        for from in 0..HOSTS {
            for to in 0..HOSTS {
                let source = self.hosts[from].registry.clone();
                send(&source, &mut self.hosts[to].registry);
            }
        }
    }
}
