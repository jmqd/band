//! This host's announcements, each dated after the last.

use alloc::sync::Arc;

use crate::{
    clock::{Timestamp, WallTime},
    identity::WorkingKey,
    payload::Payload,
    record::Announcement,
    registry::Registry,
};

/// Signs what this host announces.
pub struct Announcer {
    key: Arc<WorkingKey>,
    /// The time of the last one signed here, whatever became of it.
    last: Option<Timestamp>,
}

impl Announcer {
    pub fn new(key: Arc<WorkingKey>) -> Self {
        Self { key, last: None }
    }

    /// Signs `payload` as this host's next announcement. It is newer than the
    /// one in `registry`, and than all that were signed here before, so no two
    /// get the same time even if one is never merged.
    ///
    /// To survive a crash, save it before any other host can see it. This
    /// starts afresh with the daemon, and then knows only what was saved.
    pub fn sign(&mut self, registry: &Registry, now: WallTime, payload: Payload) -> Announcement {
        let held = registry
            .announcement(&self.key.id())
            .map(Announcement::time);
        let time = Timestamp::after(self.last.max(held), now);
        self.last = Some(time);
        Announcement::sign(&self.key, time, payload)
    }
}
