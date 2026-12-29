//! What one host knows about every member of its band.
//!
//! # State
//!
//! For each member, the greatest record seen so far, or none.
//!
//! # Steps
//!
//! [`Registry::merge`] is the only one. It keeps the greater of two records.
//! Two hosts sync by swapping a [`Digest`] each and merging what
//! [`Registry::missing_from`] says the other lacks.
//!
//! # Guarantees
//!
//! - Every record held was signed by its author, and its author is a member.
//! - What a registry holds for an author never goes back to a lesser version.
//!   A daemon that restarts begins with a new registry, which holds only the
//!   host's own record.
//! - Merging is idempotent, commutative and associative. Records may therefore
//!   be lost, repeated, delayed or reordered, and hosts that have received the
//!   same records still hold the same registry.
//! - After a complete sync, both hosts hold the greater record of the two for
//!   every author.
//!
//! `proofs/` proves these over a model of this file, except that authors are
//! members and that signatures hold. The model takes both for granted.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::record::{HostId, Record, Version};

#[derive(Clone, Debug)]
pub struct Registry(BTreeMap<HostId, Option<Record>>);

impl Registry {
    /// Starts with every member known and nothing heard from any of them.
    pub fn new(members: impl IntoIterator<Item = HostId>) -> Self {
        Self(members.into_iter().map(|id| (id, None)).collect())
    }

    /// Keeps `record` if its author is a member and it is greater than the one
    /// held. Otherwise changes nothing and returns false.
    pub fn merge(&mut self, record: Record) -> bool {
        self.0
            .get_mut(&record.author())
            .is_some_and(|held| keep_greater(held, record))
    }

    /// The sequence number for the next record that `id` publishes.
    pub fn next_seq(&self, id: &HostId) -> u64 {
        self.get(id).map_or(1, |held| held.version().seq() + 1)
    }

    /// Returns the record held for `id`, or `None` if there is none yet or
    /// `id` is not a member.
    pub fn get(&self, id: &HostId) -> Option<&Record> {
        self.0.get(id)?.as_ref()
    }

    /// Every member in order of ID, with its record if one has arrived.
    pub fn iter(&self) -> impl Iterator<Item = (&HostId, Option<&Record>)> {
        self.0.iter().map(|(id, record)| (id, record.as_ref()))
    }

    pub fn digest(&self) -> Digest {
        Digest(
            self.iter()
                .filter_map(|(id, record)| Some((*id, record?.version())))
                .collect(),
        )
    }

    /// Returns the records that are news to the host that sent `digest`.
    pub fn missing_from(&self, digest: &Digest) -> Vec<Record> {
        self.0
            .values()
            .flatten()
            .filter(|record| is_news(record, digest.0.get(&record.author()).copied()))
            .cloned()
            .collect()
    }
}

/// Whether a host that holds `held` for the author of `record` would replace
/// it. Both the sender and the receiver of a sync decide by this.
fn is_news(record: &Record, held: Option<Version>) -> bool {
    Some(record.version()) > held
}

fn keep_greater(held: &mut Option<Record>, record: Record) -> bool {
    let news = is_news(&record, held.as_ref().map(Record::version));

    if news {
        *held = Some(record);
    }

    news
}

/// The versions one host holds, by author: enough for another host to work
/// out what it lacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest(BTreeMap<HostId, Version>);

#[derive(Debug, Error, PartialEq, Eq)]
#[error("a digest of the wrong length")]
pub struct DigestError;

/// An author, a sequence number and a value hash.
const ENTRY_LEN: usize = HostId::LEN + 8 + 32;

impl Digest {
    /// The length of the digest of a band of `members` hosts, at most.
    pub const fn max_len(members: usize) -> usize {
        members * ENTRY_LEN
    }

    pub fn encode(&self) -> Vec<u8> {
        self.0.iter().map(encode_entry).collect::<Vec<_>>().concat()
    }

    /// Trusts nothing but the length. A digest that misstates what its sender
    /// holds only changes what that sender gets back.
    pub fn decode(bytes: &[u8]) -> Result<Self, DigestError> {
        let (entries, []) = bytes.as_chunks::<ENTRY_LEN>() else {
            return Err(DigestError);
        };

        Ok(Self(entries.iter().map(decode_entry).collect()))
    }
}

fn encode_entry((author, version): (&HostId, &Version)) -> [u8; ENTRY_LEN] {
    let mut entry = [0; ENTRY_LEN];
    let (id, rest) = entry.split_at_mut(HostId::LEN);
    let (seq, value_hash) = rest.split_at_mut(size_of::<u64>());
    id.copy_from_slice(author.as_bytes());
    seq.copy_from_slice(&version.seq.to_be_bytes());
    value_hash.copy_from_slice(&version.value_hash);
    entry
}

fn decode_entry(entry: &[u8; ENTRY_LEN]) -> (HostId, Version) {
    let (author, rest) = entry.split_first_chunk().expect("an entry holds an ID");
    let (seq, value_hash) = rest.split_first_chunk().expect("an entry holds a number");
    let version = Version {
        seq: u64::from_be_bytes(*seq),
        value_hash: value_hash.try_into().expect("the rest is a hash"),
    };

    (HostId::from_bytes(*author), version)
}

/// Kani checks these for every version. Records here are empty, because the
/// registry never looks inside one.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn record() -> Record {
        let version = Version {
            seq: kani::any(),
            value_hash: kani::any(),
        };

        Record::unsigned(HostId::from_bytes([0; HostId::LEN]), version)
    }

    /// The order of arrival is arbitrary here, so this also says that merging
    /// is commutative, associative and idempotent.
    #[kani::proof]
    #[kani::unwind(34)]
    fn the_greatest_record_is_kept_whatever_the_order() {
        let records = [record(), record(), record()];
        let versions = records.each_ref().map(Record::version);
        let mut held = None;

        for record in records {
            keep_greater(&mut held, record);
        }

        let held = held.expect("three records arrived").version();
        assert!(versions.contains(&held));
        assert!(versions.iter().all(|version| *version <= held));
    }

    #[kani::proof]
    #[kani::unwind(34)]
    fn a_greater_number_wins_whatever_the_values() {
        let (a, b) = (record(), record());
        kani::assume(a.version().seq > b.version().seq);
        assert!(is_news(&a, Some(b.version())));
        assert!(!is_news(&b, Some(a.version())));
    }

    /// A digest is only entries, so one of any length survives too.
    #[kani::proof]
    #[kani::unwind(73)]
    fn a_digest_entry_survives_the_wire() {
        let entry: [u8; ENTRY_LEN] = kani::any();
        let (author, version) = decode_entry(&entry);
        assert_eq!(encode_entry((&author, &version)), entry);
    }
}
