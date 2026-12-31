//! What one host knows about every member of its band.
//!
//! # State
//!
//! For each member: the newest announcement seen so far, the newest session and
//! the latest heartbeat in it, and a guess at whether the member is up.
//!
//! # Steps
//!
//! [`Registry::merge`] keeps the newer of two records of the same kind, and
//! [`Registry::hear`] keeps the later of two heartbeats. Two hosts sync by
//! swapping a [`Digest`] each, merging what [`Registry::missing_from`] says the
//! other lacks, and hearing the heartbeats in the other's digest. News is the
//! same between two hosts, but only about the authors it concerns.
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
//! - After a complete sync, both hosts hold the newer record of the two for
//!   every author and kind, and the later heartbeat.
//! - A session never touches an announcement, so a host that restarts cannot
//!   replace what it has announced.
//!
//! `proofs/` proves these over a model of this file, except that authors are
//! members, that signatures hold and that nobody can invert a hash. The model
//! takes those for granted.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::{vec, vec::Vec};
use core::time::Duration;

use crate::{
    clock::WallTime,
    digest::{Digest, Held},
    heartbeat::{ClaimedHeartbeat, Heartbeat},
    identity::HostId,
    interval::Interval,
    liveness::{Detector, Liveness, QUIET_LIMIT},
    record::{Announcement, Record, Session},
};

#[derive(Clone, Debug)]
pub struct Registry {
    members: BTreeMap<HostId, Member>,
    /// Those of whom something came in that other hosts should hear of at once.
    news: BTreeSet<HostId>,
}

/// What became of a record that a registry was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Merged {
    Kept,
    /// The registry holds this one, or one that replaces it.
    NotNewer,
    /// Its author is not a member here. Whoever sent it sees that otherwise,
    /// and sends it again at every sync.
    NotAMember,
}

/// What a host knows of one member.
#[derive(Clone, Copy, Debug)]
pub struct MemberView<'a> {
    pub announcement: Option<&'a Announcement>,
    pub liveness: Liveness,
    /// When this host last had proof that the member was up, by its own clock.
    /// `None` if it has had none since its daemon started. What others pass on
    /// can still tell it of such a member, which may have died long before.
    pub last_heard: Option<WallTime>,
}

#[derive(Clone, Debug, Default)]
struct Member {
    announcement: Option<Announcement>,
    session: Option<HeardSession>,
    detector: Detector,
}

/// A session, and the latest heartbeat in it.
#[derive(Clone, Debug)]
struct HeardSession {
    record: Session,
    latest: Heartbeat,
}

impl Member {
    // Naming every field makes the compiler ask, for each new one, whether
    // other hosts should hear of it.
    fn held(&self) -> Held {
        let Self {
            announcement,
            session,
            detector: _,
        } = self;

        Held {
            announcement: announcement.as_ref().map(Announcement::version),
            heartbeat: session.as_ref().map(|session| session.latest.into()),
        }
    }

    /// The records that a host which holds `held` lacks.
    fn missing_from(&self, held: Held) -> impl Iterator<Item = Record> {
        let Self {
            announcement,
            session,
            detector: _,
        } = self;
        let announcement = announcement
            .as_ref()
            .filter(|announcement| announcement.version().replaces(held.announcement))
            .map(|announcement| announcement.clone().into());
        let session = session
            .as_ref()
            .filter(|session| session.record.version().replaces(held.session()))
            .map(|session| session.record.clone().into());

        announcement.into_iter().chain(session)
    }

    fn liveness(&self) -> Liveness {
        match &self.session {
            Some(session) if session.latest.is_farewell() => Liveness::Stopped,
            _ => self.detector.verdict(),
        }
    }

    fn view(&self) -> MemberView<'_> {
        MemberView {
            announcement: self.announcement.as_ref(),
            liveness: self.liveness(),
            last_heard: self.detector.last_heard(),
        }
    }

    /// How long this member may be quiet for, to a host that syncs `every` so
    /// often. One that beats more slowly than that gets longer.
    fn quiet_limit(&self, every: Interval) -> Duration {
        let theirs = self.session.as_ref().map(|session| session.record.every());
        QUIET_LIMIT * theirs.map_or(every, |theirs| every.max(theirs)).duration()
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
            news: BTreeSet::new(),
        }
    }

    /// Keeps `record` if its author is a member and it is newer than the one
    /// held. Otherwise changes nothing.
    ///
    /// Here and below, `now` is when this arrived. It is kept only to show how
    /// long ago the author was last known to be up.
    pub fn merge(&mut self, record: impl Into<Record>, now: WallTime) -> Merged {
        let record = record.into();
        let author = record.author();

        let Some(member) = self.members.get_mut(&author) else {
            return Merged::NotAMember;
        };

        match record {
            Record::Announcement(announcement) => {
                if !announcement.version().replaces(member.held().announcement) {
                    return Merged::NotNewer;
                }

                self.news.insert(author);
                member.announcement = Some(announcement);
            }
            Record::Session(record) => {
                let held = member.held().session();

                if !record.version().replaces(held) {
                    return Merged::NotNewer;
                }

                // A host known to be up has only renewed its session, and
                // that can wait for the next regular sync.
                if member.liveness() != Liveness::Alive {
                    self.news.insert(author);
                }

                // A first session may be long over. One that replaces another
                // shows that the host was up since.
                if held.is_some() {
                    member.detector.alive(now);
                } else {
                    member.detector.hint();
                }

                let latest = Heartbeat::start(&record);
                member.session = Some(HeardSession { record, latest });
            }
        }

        Merged::Kept
    }

    /// Takes in what may be a sign of life of `id`, unless it is old, false or
    /// from a session that this host does not hold.
    pub fn hear(&mut self, id: &HostId, claim: &ClaimedHeartbeat, now: WallTime) {
        let Some(member) = self.members.get_mut(id) else {
            return;
        };

        let Some(session) = &mut member.session else {
            return;
        };

        let Some(heartbeat) = session.latest.advance(claim) else {
            return;
        };

        // The first link heard only says how far the session had come, and
        // the host may have died since. A later one shows that it went on.
        if !session.latest.is_start() {
            // It was cut off or frozen, and is back without a restart.
            if member.detector.verdict() == Liveness::Silent {
                self.news.insert(*id);
            }

            member.detector.alive(now);
        }

        if heartbeat.is_farewell() {
            self.news.insert(*id);
        }

        session.latest = heartbeat;
    }

    /// Notes that `id` has just answered this host, or been answered by it.
    /// Take in what it said first: a session that arrives from a host already
    /// known to be up is not news.
    pub fn answered(&mut self, id: &HostId, now: WallTime) {
        if let Some(member) = self.members.get_mut(id) {
            member.detector.alive(now);
        }
    }

    /// Whether `id` has shown nothing since [`tick`](Self::tick) said that it
    /// was time to dial it. If it has, there is no more need to.
    pub fn is_quiet(&self, id: &HostId) -> bool {
        self.members
            .get(id)
            .is_some_and(|member| member.detector.is_quiet())
    }

    /// Notes that `id` did not answer when dialed.
    pub fn unanswered(&mut self, id: &HostId) {
        if let Some(member) = self.members.get_mut(id) {
            member.detector.unanswered();
        }
    }

    /// Lets one of this host's ticks pass, which are `every` apart. Returns
    /// the members that have now been quiet for long enough to dial.
    pub fn tick(&mut self, every: Interval) -> Vec<HostId> {
        let mut quiet = vec![];

        for (id, member) in &mut self.members {
            let limit = member.quiet_limit(every);

            if member.detector.tick(every.duration(), limit)
                && member.liveness() != Liveness::Stopped
            {
                quiet.push(*id);
            }
        }

        quiet
    }

    /// Returns the hosts of whom something has come in since the last call that
    /// others should hear of at once: a new announcement, or that they come or
    /// go.
    pub fn take_news(&mut self) -> BTreeSet<HostId> {
        core::mem::take(&mut self.news)
    }

    pub fn is_member(&self, id: &HostId) -> bool {
        self.members.contains_key(id)
    }

    /// Returns the announcement held for `id`, or `None` if there is none yet
    /// or `id` is not a member.
    pub fn announcement(&self, id: &HostId) -> Option<&Announcement> {
        self.members.get(id)?.announcement.as_ref()
    }

    /// Returns the latest sign of life held for `id`, if it has a session.
    pub fn heartbeat(&self, id: &HostId) -> Option<Heartbeat> {
        Some(self.members.get(id)?.session.as_ref()?.latest)
    }

    /// Returns what this host knows of `id`, or `None` if it is not a member.
    pub fn member(&self, id: &HostId) -> Option<MemberView<'_>> {
        self.members.get(id).map(Member::view)
    }

    /// Every member in order of ID.
    pub fn iter(&self) -> impl Iterator<Item = (&HostId, MemberView<'_>)> {
        self.members.iter().map(|(id, member)| (id, member.view()))
    }

    pub fn digest(&self) -> Digest {
        Digest::new(self.members.iter().map(|(id, member)| (*id, member.held())))
    }

    /// The part of the digest that is about `authors`.
    pub fn digest_about(&self, authors: &BTreeSet<HostId>) -> Digest {
        Digest::new(self.among(authors).map(|(id, member)| (*id, member.held())))
    }

    /// Returns the records of `authors` that the host that sent `digest` lacks.
    pub fn missing_about(&self, authors: &BTreeSet<HostId>, digest: &Digest) -> Vec<Record> {
        self.among(authors)
            .flat_map(|(id, member)| member.missing_from(digest.of(id)))
            .collect()
    }

    fn among(&self, authors: &BTreeSet<HostId>) -> impl Iterator<Item = (&HostId, &Member)> {
        authors
            .iter()
            .filter_map(|id| self.members.get_key_value(id))
    }

    /// Returns the records that the host that sent `digest` lacks.
    pub fn missing_from(&self, digest: &Digest) -> Vec<Record> {
        self.members
            .iter()
            .flat_map(|(id, member)| member.missing_from(digest.of(id)))
            .collect()
    }
}
