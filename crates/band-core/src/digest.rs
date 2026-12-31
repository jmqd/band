//! What a host tells another it holds, so that the other can work out what it
//! lacks.

use alloc::collections::{BTreeMap, BTreeSet, btree_map};
use alloc::vec::Vec;

use thiserror::Error;

use crate::{heartbeat::ClaimedHeartbeat, identity::HostId, version::Version, wire};

/// The versions one host says it holds, by author. The heartbeats are here in
/// full, so they need no message of their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest(BTreeMap<HostId, Held>);

/// What a host says it holds of one author.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Held {
    pub(crate) announcement: Option<Version>,
    pub(crate) heartbeat: Option<ClaimedHeartbeat>,
}

impl Held {
    pub(crate) fn session(&self) -> Option<Version> {
        self.heartbeat.map(|heartbeat| heartbeat.session())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("a digest of the wrong length")]
pub struct DigestError;

/// An author, the version of its announcement, and its latest heartbeat. Zeros
/// stand for what is not held: nothing is known whose hash is zero.
const ENTRY_LEN: usize = HostId::LEN + HELD_LEN;
const HELD_LEN: usize = Version::LEN + ClaimedHeartbeat::LEN;

impl Digest {
    /// Leaves out the authors of whom nothing is held.
    pub(crate) fn new(held: impl Iterator<Item = (HostId, Held)>) -> Self {
        Self(held.filter(|(_, held)| *held != Held::default()).collect())
    }

    pub(crate) fn of(&self, author: &HostId) -> Held {
        self.0.get(author).copied().unwrap_or_default()
    }

    pub(crate) fn iter(&self) -> btree_map::Iter<'_, HostId, Held> {
        self.0.iter()
    }

    /// The authors of whom its sender holds something.
    pub fn authors(&self) -> BTreeSet<HostId> {
        self.0.keys().copied().collect()
    }

    /// The length of the digest of a band of `members` hosts, at most.
    pub const fn max_len(members: usize) -> usize {
        members * ENTRY_LEN
    }

    /// The latest sign of life that its sender holds of each host.
    pub fn heartbeats(&self) -> impl Iterator<Item = (&HostId, &ClaimedHeartbeat)> {
        self.0
            .iter()
            .filter_map(|(id, held)| Some((id, held.heartbeat.as_ref()?)))
    }

    pub fn encode(&self) -> Vec<u8> {
        self.0.iter().map(encode_entry).collect::<Vec<_>>().concat()
    }

    /// Trusts nothing but the length. A digest that misstates what its sender
    /// holds only changes what that sender gets back, and its heartbeats are
    /// only claims.
    pub fn decode(bytes: &[u8]) -> Result<Self, DigestError> {
        let (entries, []) = bytes.as_chunks::<ENTRY_LEN>() else {
            return Err(DigestError);
        };

        Ok(Self(entries.iter().map(decode_entry).collect()))
    }
}

fn encode_entry((author, held): (&HostId, &Held)) -> [u8; ENTRY_LEN] {
    let Held {
        announcement,
        heartbeat,
    } = held;
    let announcement = announcement.map_or([0; _], Version::to_bytes);
    let heartbeat = heartbeat.map_or([0; _], ClaimedHeartbeat::to_bytes);
    let held: [u8; HELD_LEN] = wire::join(&announcement, &heartbeat);
    wire::join(author.as_bytes(), &held)
}

fn decode_entry(entry: &[u8; ENTRY_LEN]) -> (HostId, Held) {
    let (author, held): (_, &[u8; HELD_LEN]) = wire::split(entry);
    let (announcement, heartbeat) = wire::split(held);

    let held = Held {
        announcement: unless_zero(announcement).map(Version::from_bytes),
        heartbeat: unless_zero(heartbeat).map(ClaimedHeartbeat::from_bytes),
    };

    (HostId::from_bytes(*author), held)
}

fn unless_zero<const N: usize>(bytes: &[u8; N]) -> Option<&[u8; N]> {
    (*bytes != [0; N]).then_some(bytes)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A digest is only entries, so one of any length survives too.
    #[kani::proof]
    #[kani::unwind(76)]
    fn a_digest_entry_survives_the_wire() {
        // All zeros would need a hash of zero, which nobody can produce.
        let announcement = kani::any_where(|bytes| *bytes != [0; Version::LEN]);
        let heartbeat = kani::any_where(|bytes| *bytes != [0; ClaimedHeartbeat::LEN]);
        let held = Held {
            announcement: kani::any::<bool>().then(|| Version::from_bytes(&announcement)),
            heartbeat: kani::any::<bool>().then(|| ClaimedHeartbeat::from_bytes(&heartbeat)),
        };
        let author = HostId::from_bytes(kani::any());
        assert_eq!(
            decode_entry(&encode_entry((&author, &held))),
            (author, held)
        );
    }
}
