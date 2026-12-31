//! This host's open session, which its heartbeats come from.
//!
//! A host that starts opens a [session](crate::record::Session) with a new
//! [chain](crate::chain), and then reveals one link at each beat. Each step
//! takes the time and a new secret, because the core reads no clock and makes
//! nothing random.

use alloc::sync::Arc;

use crate::{
    chain::{Chain, Link, Secret},
    clock::{Timestamp, WallTime},
    heartbeat::Heartbeat,
    identity::WorkingKey,
    interval::Interval,
    record::{Opening, Session},
    registry::Registry,
};

pub struct Heart {
    key: Arc<WorkingKey>,
    every: Interval,
    /// What this host has shown last.
    latest: Heartbeat,
    chain: Chain,
}

impl Heart {
    /// Opens a session that is newer than any that the registry holds for this
    /// host.
    ///
    /// The clock makes it newer than those of earlier runs too, which the
    /// registry does not know yet. If the clock is wrong, the band sends the
    /// newest one back, and the next step opens a session after that.
    ///
    /// # Panics
    ///
    /// If this host is not a member, because then nobody would ever heed it.
    pub fn open(
        key: Arc<WorkingKey>,
        registry: &mut Registry,
        every: Interval,
        now: WallTime,
        secret: Secret,
    ) -> Self {
        assert!(registry.is_member(&key.id()), "this host is not a member");
        let last = registry.heartbeat(&key.id());
        let time = Timestamp::after(last.map(|last| last.session().time()), now);
        let (anchor, chain) = Chain::new(secret);
        let session = Session::sign(&key, time, Opening { anchor, every });
        let latest = Heartbeat::start(&session);
        registry.merge(session, now);

        Self {
            key,
            every,
            latest,
            chain,
        }
    }

    /// Whether the band has seen more of this host than this daemon has shown.
    /// Then nobody heeds this session: an earlier run had a newer one, or went
    /// further in the same one before this host was rolled back.
    pub fn is_superseded(&self, registry: &Registry) -> bool {
        registry.heartbeat(&self.key.id()) != Some(self.latest)
    }

    /// Shows a sign of life, in a new session if this one is superseded or
    /// spent.
    pub fn beat(&mut self, registry: &mut Registry, now: WallTime, secret: Secret) {
        if !self.is_superseded(registry)
            && let Some(link) = self.chain.reveal()
        {
            return self.show(link, registry, now);
        }

        *self = Self::open(self.key.clone(), registry, self.every, now, secret);
        let link = self.chain.reveal().expect("a new chain has links");
        self.show(link, registry, now);
    }

    /// Tells the band that this host is stopping on purpose.
    pub fn stop(&mut self, registry: &mut Registry, now: WallTime, secret: Secret) {
        // After this, the session is one that the band heeds.
        self.beat(registry, now, secret);
        let link = self.chain.reveal_secret();
        self.show(link, registry, now);
    }

    fn show(&mut self, link: Link, registry: &mut Registry, now: WallTime) {
        self.latest = self.latest.reveal(link);
        registry.hear(&self.key.id(), &self.latest.into(), now);
        registry.answered(&self.key.id(), now);
    }
}
