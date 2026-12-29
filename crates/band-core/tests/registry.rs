//! The laws that let hosts agree without a coordinator. Lean proves the same
//! laws over a model in `proofs/`; these tests hold the Rust to them.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

use band_core::{Digest, HostId, Record, Registry, SigningKey, Version};
use proptest::{collection::vec, prelude::*};

const HOSTS: usize = 4;
const SEQS: u64 = 4;

static KEYS: LazyLock<[SigningKey; HOSTS]> =
    LazyLock::new(|| std::array::from_fn(|n| SigningKey::from_seed(&[n as u8; 32])));

/// Records of every host, with two different values for each number: the
/// second stands for a host that reuses a number.
static RECORDS: LazyLock<Vec<Record>> = LazyLock::new(|| {
    KEYS.iter()
        .flat_map(|key| {
            (1..=SEQS).flat_map(move |seq| [sign(key, seq, "first"), sign(key, seq, "second")])
        })
        .collect()
});

fn sign(key: &SigningKey, seq: u64, value: &str) -> Record {
    key.sign(seq, value.as_bytes())
        .expect("the value is short enough")
}

fn empty() -> Registry {
    Registry::new(KEYS.iter().map(SigningKey::id))
}

fn holding<'a>(records: impl IntoIterator<Item = &'a Record>) -> Registry {
    let mut registry = empty();

    for record in records {
        registry.merge(record.clone());
    }

    registry
}

fn records() -> impl Strategy<Value = Vec<Record>> {
    vec(proptest::sample::select(&RECORDS[..]), 0..24)
}

/// One direction of a sync: `to` learns what `from` has and it lacks.
fn send(from: &Registry, to: &mut Registry) {
    for record in from.missing_from(&to.digest()) {
        to.merge(record);
    }
}

/// The greatest version of each author among `records`, worked out without
/// the registry.
fn greatest<'a>(records: impl IntoIterator<Item = &'a Record>) -> BTreeMap<HostId, Version> {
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
        .filter_map(|(id, record)| Some((*id, record?.version())))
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
    fn a_registry_never_goes_back(records in records()) {
        let mut registry = empty();
        for record in records {
            let before = versions(&registry);
            registry.merge(record);
            let after = versions(&registry);
            for (id, version) in before {
                prop_assert!(after[&id] >= version);
            }
        }
    }

    #[test]
    fn a_sync_leaves_both_hosts_with_the_greater_of_each_record(a in records(), b in records()) {
        let (mut left, mut right) = (holding(&a), holding(&b));
        // Both work out what to send before either one receives anything.
        let to_right = left.missing_from(&right.digest());
        let to_left = right.missing_from(&left.digest());
        to_right.into_iter().for_each(|record| right.merge(record));
        to_left.into_iter().for_each(|record| left.merge(record));

        let both = greatest(a.iter().chain(&b));
        prop_assert_eq!(versions(&left), both.clone());
        prop_assert_eq!(versions(&right), both);
        prop_assert!(left.missing_from(&right.digest()).is_empty());
        prop_assert!(right.missing_from(&left.digest()).is_empty());
    }

    #[test]
    fn a_sync_sends_only_records_that_change_the_other_host(a in records(), b in records()) {
        let (left, mut right) = (holding(&a), holding(&b));
        for record in left.missing_from(&right.digest()) {
            let before = right.digest();
            right.merge(record);
            prop_assert_ne!(right.digest(), before);
        }
    }

    #[test]
    fn a_digest_survives_the_wire(records in records()) {
        let digest = holding(&records).digest();
        prop_assert_eq!(Digest::decode(&digest.encode()).unwrap(), digest);
    }

    #[test]
    fn a_digest_of_arbitrary_bytes_is_refused_or_harmless(
        bytes in vec(any::<u8>(), 0..400),
        records in records(),
    ) {
        let registry = holding(&records);
        if let Ok(digest) = Digest::decode(&bytes) {
            prop_assert!(registry.missing_from(&digest).len() <= HOSTS);
        }
    }

    #[test]
    fn a_band_agrees_after_any_run_of_losses_and_crashes(steps in vec(step(), 0..60)) {
        let mut band = Band::new();
        for step in steps {
            band.take(step);
            band.check()?;
        }
        let held = band.hosts.each_ref().map(|host| host.registry.clone());
        let newest = greatest(held.iter().flat_map(Registry::iter).filter_map(|(_, record)| record));
        band.settle();
        for host in &band.hosts {
            prop_assert_eq!(versions(&host.registry), newest.clone());
        }
        // Only a rollback can lose a record that was published.
        for (id, version) in greatest(&band.published) {
            prop_assert!(newest.get(&id) == Some(&version) || band.rolled_back.contains(&id));
        }
    }
}

#[test]
fn a_record_from_outside_the_band_changes_nothing() {
    let mut registry = empty();
    let stranger = SigningKey::from_seed(&[99; 32]);
    registry.merge(stranger.sign(1, b"let me in").unwrap());
    assert_eq!(registry.get(&stranger.id()).map(Record::author), None);
    assert_eq!(registry.digest(), empty().digest());
}

#[derive(Clone, Debug)]
enum Step {
    Publish {
        host: usize,
    },
    /// `from` answers a digest of `to`, but only the records that `arrives`
    /// marks get there.
    Send {
        from: usize,
        to: usize,
        arrives: [bool; HOSTS],
    },
    /// A copy of any record ever published turns up, however old.
    Replay {
        which: prop::sample::Index,
        to: usize,
    },
    /// The host keeps its disk, which holds only its own latest record.
    Crash {
        host: usize,
    },
    /// The host comes back from a backup of its disk taken at the start.
    Rollback {
        host: usize,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let host = || 0..HOSTS;

    prop_oneof![
        3 => host().prop_map(|host| Step::Publish { host }),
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
    disk: Option<Record>,
}

struct Band {
    hosts: [Host; HOSTS],
    published: Vec<Record>,
    rolled_back: BTreeSet<HostId>,
}

impl Band {
    fn new() -> Self {
        Self {
            hosts: std::array::from_fn(|_| Host {
                registry: empty(),
                disk: None,
            }),
            published: vec![],
            rolled_back: BTreeSet::new(),
        }
    }

    fn take(&mut self, step: Step) {
        match step {
            Step::Publish { host } => {
                let key = &KEYS[host];
                let held = self.hosts[host].registry.get(&key.id());
                let seq = held.map_or(0, |record| record.version().seq()) + 1;
                // The value is unique, so a reused number is a real conflict.
                let value = self.published.len().to_string();
                let record = sign(key, seq, &value);
                self.hosts[host].disk = Some(record.clone());
                self.hosts[host].registry.merge(record.clone());
                self.published.push(record);
            }
            Step::Send { from, to, arrives } => {
                let digest = self.hosts[to].registry.digest();
                let sent = self.hosts[from].registry.missing_from(&digest);

                for (record, arrives) in sent.into_iter().zip(arrives) {
                    if arrives {
                        self.hosts[to].registry.merge(record);
                    }
                }
            }
            Step::Replay { which, to } => {
                if !self.published.is_empty() {
                    self.hosts[to]
                        .registry
                        .merge(which.get(&self.published).clone());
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

    /// No host holds anything that its author did not publish.
    fn check(&self) -> Result<(), TestCaseError> {
        for host in &self.hosts {
            for (id, record) in host.registry.iter() {
                let Some(record) = record else { continue };
                prop_assert_eq!(record.author(), *id);
                prop_assert!(
                    self.published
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
