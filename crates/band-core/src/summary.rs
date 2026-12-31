//! What a host holds, in few bytes.
//!
//! Two hosts that sync mostly hold the same records already, and differ only in
//! which heartbeats have reached them. A [`Summary`] is one hash over all the
//! records a host holds, and for each author the number of links it has heard.
//! If the hashes of two hosts match, both know what each number is about. Then
//! each sends the links that the other lacks, and no ID or version with them:
//! [`SameRecords`]. If not, they compare their [`Digest`]s.

use alloc::vec::Vec;
use thiserror::Error;

use crate::{
    digest::{Digest, Held},
    hash::Sha256,
    heartbeat::ClaimedHeartbeat,
    identity::HostId,
    version::Version,
};

/// Sums up a digest of this host's own.
pub struct Summary<'a> {
    digest: &'a Digest,
    records: Sha256,
}

/// What another host says is the summary of what it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedSummary {
    records: Sha256,
    /// How many links it has heard from each author, in order of ID.
    counts: Vec<u16>,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("a summary of the wrong length")]
pub struct SummaryError;

#[derive(Debug, Error, PartialEq, Eq)]
#[error("not the links that the summary promised")]
pub struct LinksError;

const COUNT_LEN: usize = size_of::<u16>();

impl<'a> Summary<'a> {
    pub fn of(digest: &'a Digest) -> Self {
        let mut records = b"band/records/0\n".to_vec();

        for (author, held) in digest.iter() {
            let version = |version: Option<Version>| version.map_or([0; _], Version::to_bytes);
            records.extend_from_slice(author.as_bytes());
            records.extend_from_slice(&version(held.announcement));
            records.extend_from_slice(&version(held.session()));
        }

        Self {
            digest,
            records: Sha256::of(&[&records]),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let counts = self
            .digest
            .iter()
            .flat_map(|(_, held)| count(held).to_be_bytes());

        self.records
            .as_bytes()
            .iter()
            .copied()
            .chain(counts)
            .collect()
    }

    /// Returns what the two hosts can send each other if they hold the same
    /// records of the same authors.
    pub fn same_records(&self, theirs: &'a ClaimedSummary) -> Option<SameRecords<'a>> {
        let same =
            theirs.records == self.records && theirs.counts.len() == self.digest.iter().len();

        same.then_some(SameRecords {
            ours: self.digest,
            theirs: &theirs.counts,
        })
    }
}

impl ClaimedSummary {
    /// The length of the summary of a band of `members` hosts, at most.
    pub const fn max_len(members: usize) -> usize {
        Sha256::LEN + members * COUNT_LEN
    }

    /// Trusts nothing but the length. If the numbers are wrong, the links that
    /// follow are only claims.
    pub fn decode(bytes: &[u8]) -> Result<Self, SummaryError> {
        let (records, counts) = bytes.split_first_chunk().ok_or(SummaryError)?;

        let (counts, []) = counts.as_chunks::<COUNT_LEN>() else {
            return Err(SummaryError);
        };

        Ok(Self {
            records: Sha256::from_bytes(*records),
            counts: counts
                .iter()
                .map(|count| u16::from_be_bytes(*count))
                .collect(),
        })
    }
}

/// Two hosts that hold the same records, and how far each has heard every
/// author.
pub struct SameRecords<'a> {
    ours: &'a Digest,
    theirs: &'a [u16],
}

impl SameRecords<'_> {
    /// The length of the links that a host can send in a band of `members`.
    pub const fn max_len(members: usize) -> usize {
        members * Sha256::LEN
    }

    /// The latest link of each author of whom this host has heard more, end to
    /// end. The other end knows from the summaries which ones these are.
    pub fn links_to_give(&self) -> Vec<u8> {
        self.heartbeats()
            .filter(|(_, ours, theirs)| ours.count() > *theirs)
            .flat_map(|(_, ours, _)| *ours.link_hash())
            .collect()
    }

    /// Reads what the other end's `links_to_give` returned.
    pub fn read_links(&self, links: &[u8]) -> Result<Vec<(HostId, ClaimedHeartbeat)>, LinksError> {
        let (links, []) = links.as_chunks::<{ Sha256::LEN }>() else {
            return Err(LinksError);
        };

        let behind: Vec<_> = self
            .heartbeats()
            .filter(|(_, ours, theirs)| ours.count() < *theirs)
            .collect();

        if behind.len() != links.len() {
            return Err(LinksError);
        }

        let claims = behind.into_iter().zip(links);

        Ok(claims
            .map(|((author, ours, theirs), link)| (*author, ours.in_same_session(theirs, *link)))
            .collect())
    }

    fn heartbeats(&self) -> impl Iterator<Item = (&HostId, ClaimedHeartbeat, u16)> {
        self.ours
            .iter()
            .zip(self.theirs)
            .filter_map(|((author, held), theirs)| Some((author, held.heartbeat?, *theirs)))
    }
}

fn count(held: &Held) -> u16 {
    held.heartbeat.map_or(0, |heartbeat| heartbeat.count())
}
