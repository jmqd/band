//! What one host knows about every member of its band.
//!
//! # State
//!
//! For each member: the greatest announcement seen so far, the greatest
//! session record and the latest heartbeat in that session, and a guess at
//! whether the member is up.
//!
//! # Steps
//!
//! [`Registry::merge`] keeps the greater of two records of the same kind, and
//! [`Registry::hear`] keeps the later of two heartbeats. Two hosts sync by
//! swapping a [`Digest`] each, merging what [`Registry::missing_from`] says the
//! other lacks, and hearing the heartbeats in the other's digest.
//!
//! # Guarantees
//!
//! - Every record held was signed by its author, and its author is a member.
//! - What a registry holds for an author never goes back to a lesser version
//!   or an earlier heartbeat. A daemon that restarts begins with a new
//!   registry, which holds only the host's own announcement.
//! - Merging is idempotent, commutative and associative. Records may therefore
//!   be lost, repeated, delayed or reordered, and hosts that have received the
//!   same ones still hold the same ones. Only the guess at who is up depends
//!   on when things arrived.
//! - After a complete sync, both hosts hold the greater record of the two for
//!   every author and kind, and the later heartbeat.
//! - A session never touches an announcement, so a host that restarts cannot
//!   replace what it has announced.
//!
//! `proofs/` proves these over a model of this file, except that authors are
//! members, that signatures hold and that nobody can invert a hash. The model
//! takes those for granted.

use std::{collections::BTreeMap, time::Duration};

use thiserror::Error;

use crate::{
    liveness::{Detector, Heartbeat, Link, Liveness, Opening, QUIET_LIMIT},
    record::{HostId, Kind, Record, Version},
};

#[derive(Clone, Debug)]
pub struct Registry {
    members: BTreeMap<HostId, Member>,
    news: bool,
}

#[derive(Clone, Debug, Default)]
struct Member {
    announcement: Option<Record>,
    session: Option<Session>,
    detector: Detector,
}

#[derive(Clone, Debug)]
struct Session {
    record: Record,
    latest: Heartbeat,
    /// How often the host means to beat, in milliseconds.
    every: u32,
}

impl Session {
    fn open(record: Record) -> Self {
        let Opening { anchor, every } = Opening::of(&record);
        let latest = Heartbeat {
            session: record.version(),
            count: 0,
            link: anchor,
        };

        Self {
            record,
            latest,
            every,
        }
    }
}

impl Member {
    fn held(&self) -> Held {
        Held {
            announcement: self.announcement.as_ref().map(Record::version),
            heartbeat: self.session.as_ref().map(|session| session.latest),
        }
    }

    fn liveness(&self) -> Liveness {
        match &self.session {
            Some(session) if session.latest.is_farewell() => Liveness::Left,
            _ => self.detector.verdict(),
        }
    }

    /// How long this member may be quiet for, to a host that syncs `every` so
    /// often. One that beats more slowly than that gets longer.
    fn quiet_limit(&self, every: Duration) -> Duration {
        let theirs = self.session.as_ref().map_or(0, |session| session.every);
        QUIET_LIMIT * every.max(Duration::from_millis(theirs.into()))
    }
}

impl Registry {
    /// Starts with every member known and nothing heard from any of them.
    pub fn new(members: impl IntoIterator<Item = HostId>) -> Self {
        Self {
            members: members
                .into_iter()
                .map(|id| (id, Member::default()))
                .collect(),
            news: false,
        }
    }

    /// Keeps `record` if its author is a member and it is greater than the one
    /// held. Otherwise changes nothing and returns false.
    pub fn merge(&mut self, record: Record) -> bool {
        let Some(member) = self.members.get_mut(&record.author()) else {
            return false;
        };

        match record.kind() {
            Kind::Announcement => {
                let kept = keep_greater(&mut member.announcement, record);
                self.news |= kept;
                kept
            }
            Kind::Session => {
                let held = member.held().session();

                if !is_newer(&record, held) {
                    return false;
                }

                // A host known to be up has only renewed its session, and
                // that can wait for the next regular sync.
                self.news |= member.liveness() != Liveness::Alive;

                // A first session may be long over. One that replaces another
                // shows that the host was up since.
                if held.is_some() {
                    member.detector.alive();
                } else {
                    member.detector.hint();
                }

                member.session = Some(Session::open(record));
                true
            }
        }
    }

    /// Takes in a sign of life of `id`, unless it is old, false or from a
    /// session that this host does not hold.
    pub fn hear(&mut self, id: &HostId, heartbeat: &Heartbeat) {
        let Some(member) = self.members.get_mut(id) else {
            return;
        };

        let Some(session) = &mut member.session else {
            return;
        };

        if !heartbeat.follows(&session.latest) {
            return;
        }

        // The first link heard only says how far the session had come, and
        // the host may have died since. A later one shows that it went on.
        if session.latest.count > 0 {
            // It was cut off or frozen, and is back without a restart.
            self.news |= member.detector.verdict() == Liveness::Silent;
            member.detector.alive();
        }

        self.news |= heartbeat.is_farewell();
        session.latest = *heartbeat;
    }

    /// Notes that `id` has just answered this host, or been answered by it.
    /// Take in what it said first: a session that arrives from a host already
    /// known to be up is not news.
    pub fn answered(&mut self, id: &HostId) {
        if let Some(member) = self.members.get_mut(id) {
            member.detector.alive();
        }
    }

    /// Notes that `id` did not answer when dialed.
    pub fn unanswered(&mut self, id: &HostId) {
        if let Some(member) = self.members.get_mut(id) {
            member.detector.unanswered();
        }
    }

    /// Lets one of this host's ticks pass, which are `every` apart. Returns
    /// the members that have now been quiet for long enough to dial.
    pub fn tick(&mut self, every: Duration) -> Vec<HostId> {
        let mut quiet = vec![];

        for (id, member) in &mut self.members {
            let limit = member.quiet_limit(every);

            if member.detector.tick(every, limit) && member.liveness() != Liveness::Left {
                quiet.push(*id);
            }
        }

        quiet
    }

    /// Returns whether anything has come in since the last call that other
    /// hosts should hear of at once: a new announcement, or a host that comes
    /// or goes.
    pub fn take_news(&mut self) -> bool {
        std::mem::take(&mut self.news)
    }

    /// The sequence number for the next announcement of `id`, at the time
    /// `now` in milliseconds since 1970.
    pub fn next_seq(&self, id: &HostId, now: u64) -> u64 {
        Version::next_seq(self.get(id).map(Record::version), now)
    }

    /// Returns the announcement held for `id`, or `None` if there is none yet
    /// or `id` is not a member.
    pub fn get(&self, id: &HostId) -> Option<&Record> {
        self.members.get(id)?.announcement.as_ref()
    }

    /// Returns the latest sign of life held for `id`, if it has a session.
    pub fn heartbeat(&self, id: &HostId) -> Option<Heartbeat> {
        self.members.get(id)?.held().heartbeat
    }

    /// What this host makes of `id`, which is unknown if it is not a member.
    pub fn liveness(&self, id: &HostId) -> Liveness {
        self.members
            .get(id)
            .map_or(Liveness::Unknown, Member::liveness)
    }

    /// Every member in order of ID, with its announcement if one has arrived.
    pub fn iter(&self) -> impl Iterator<Item = (&HostId, Option<&Record>)> {
        self.members
            .iter()
            .map(|(id, member)| (id, member.announcement.as_ref()))
    }

    pub fn digest(&self) -> Digest {
        Digest(
            self.members
                .iter()
                .map(|(id, member)| (*id, member.held()))
                .filter(|(_, held)| *held != Held::default())
                .collect(),
        )
    }

    /// Returns the records that the host that sent `digest` lacks.
    pub fn missing_from(&self, digest: &Digest) -> Vec<Record> {
        let mut missing = vec![];

        for (id, member) in &self.members {
            let held = digest.0.get(id).copied().unwrap_or_default();
            let session = member.session.as_ref().map(|session| &session.record);
            missing.extend(
                member
                    .announcement
                    .iter()
                    .filter(|r| is_newer(r, held.announcement)),
            );
            missing.extend(session.filter(|r| is_newer(r, held.session())));
        }

        missing.into_iter().cloned().collect()
    }
}

/// Whether a host that holds `held` for the author and kind of `record` would
/// replace it. Both the sender and the receiver of a sync decide by this.
fn is_newer(record: &Record, held: Option<Version>) -> bool {
    Some(record.version()) > held
}

fn keep_greater(held: &mut Option<Record>, record: Record) -> bool {
    let newer = is_newer(&record, held.as_ref().map(Record::version));

    if newer {
        *held = Some(record);
    }

    newer
}

/// The versions one host holds, by author: enough for another host to work
/// out what it lacks. The heartbeats are here in full, so they need no message
/// of their own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digest(BTreeMap<HostId, Held>);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Held {
    announcement: Option<Version>,
    heartbeat: Option<Heartbeat>,
}

impl Held {
    fn session(&self) -> Option<Version> {
        self.heartbeat.map(|heartbeat| heartbeat.session)
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("a digest of the wrong length")]
pub struct DigestError;

/// A sequence number and a payload hash.
const VERSION_LEN: usize = 8 + 32;

/// An author, the version of its announcement, that of its session, and the
/// count and link of its latest heartbeat. Zeros stand for what is not held: no
/// payload is known whose hash is zero.
const ENTRY_LEN: usize = HostId::LEN + 2 * VERSION_LEN + 2 + Link::LEN;

impl Digest {
    /// The length of the digest of a band of `members` hosts, at most.
    pub const fn max_len(members: usize) -> usize {
        members * ENTRY_LEN
    }

    /// The latest sign of life that its sender holds of each host.
    pub fn heartbeats(&self) -> impl Iterator<Item = (&HostId, &Heartbeat)> {
        self.0
            .iter()
            .filter_map(|(id, held)| Some((id, held.heartbeat.as_ref()?)))
    }

    pub fn encode(&self) -> Vec<u8> {
        self.0.iter().map(encode_entry).collect::<Vec<_>>().concat()
    }

    /// Trusts nothing but the length. A digest that misstates what its sender
    /// holds only changes what that sender gets back, and every heartbeat is
    /// checked against its session.
    pub fn decode(bytes: &[u8]) -> Result<Self, DigestError> {
        let (entries, []) = bytes.as_chunks::<ENTRY_LEN>() else {
            return Err(DigestError);
        };

        Ok(Self(entries.iter().map(decode_entry).collect()))
    }
}

fn encode_entry((author, held): (&HostId, &Held)) -> [u8; ENTRY_LEN] {
    let announcement = encode_version(held.announcement);
    let session = encode_version(held.session());
    let (count, link) = held
        .heartbeat
        .map_or(([0; 2], [0; Link::LEN]), |heartbeat| {
            (heartbeat.count.to_be_bytes(), *heartbeat.link.as_bytes())
        });
    let fields: [&[u8]; 5] = [author.as_bytes(), &announcement, &session, &count, &link];

    let mut entry = [0; ENTRY_LEN];
    let mut rest = &mut entry[..];

    for field in fields {
        let (start, end) = rest.split_at_mut(field.len());
        start.copy_from_slice(field);
        rest = end;
    }

    entry
}

fn decode_entry(entry: &[u8; ENTRY_LEN]) -> (HostId, Held) {
    const FITS: &str = "an entry holds every field";
    let (author, rest) = entry.split_first_chunk().expect(FITS);
    let (announcement, rest) = rest.split_first_chunk().expect(FITS);
    let (session, rest) = rest.split_first_chunk().expect(FITS);
    let (count, link) = rest.split_first_chunk().expect(FITS);
    let heartbeat = decode_version(session).map(|session| Heartbeat {
        session,
        count: u16::from_be_bytes(*count),
        link: Link::from_bytes(link.try_into().expect(FITS)),
    });

    let held = Held {
        announcement: decode_version(announcement),
        heartbeat,
    };

    (HostId::from_bytes(*author), held)
}

fn encode_version(version: Option<Version>) -> [u8; VERSION_LEN] {
    let mut bytes = [0; VERSION_LEN];

    if let Some(version) = version {
        let (seq, payload_hash) = bytes.split_at_mut(size_of::<u64>());
        seq.copy_from_slice(&version.seq.to_be_bytes());
        payload_hash.copy_from_slice(&version.payload_hash);
    }

    bytes
}

fn decode_version(bytes: &[u8; VERSION_LEN]) -> Option<Version> {
    if *bytes == [0; VERSION_LEN] {
        return None;
    }

    let (seq, payload_hash) = bytes.split_first_chunk().expect("a version has a number");

    Some(Version {
        seq: u64::from_be_bytes(*seq),
        payload_hash: payload_hash.try_into().expect("the rest is a hash"),
    })
}

/// Kani checks these for every version. Records here are empty, because these
/// functions never look inside one.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn version() -> Version {
        Version {
            seq: kani::any(),
            payload_hash: kani::any(),
        }
    }

    fn record() -> Record {
        Record::unsigned(HostId::from_bytes([0; HostId::LEN]), version())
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
    fn a_greater_number_wins_whatever_the_payloads() {
        let (a, b) = (record(), record());
        kani::assume(a.version().seq > b.version().seq);
        assert!(is_newer(&a, Some(b.version())));
        assert!(!is_newer(&b, Some(a.version())));
    }

    /// A digest is only entries, so one of any length survives too.
    #[kani::proof]
    #[kani::unwind(42)]
    fn a_digest_entry_survives_the_wire() {
        // A hash of zero is one that nobody can produce.
        let held_version = || {
            let version = version();
            kani::assume(version.payload_hash != [0; 32]);
            version
        };
        let held = Held {
            announcement: kani::any::<bool>().then(held_version),
            heartbeat: kani::any::<bool>().then(|| Heartbeat {
                session: held_version(),
                count: kani::any(),
                link: Link::from_bytes(kani::any()),
            }),
        };
        let author = HostId::from_bytes(kani::any());
        assert_eq!(
            decode_entry(&encode_entry((&author, &held))),
            (author, held)
        );
    }
}
