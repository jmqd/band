//! How hosts show that they are up, and how others judge it.
//!
//! A host that starts opens a session. It hashes a random secret [`CHAIN_LEN`]
//! times and signs the last hash, the anchor, into a session record. Then, at
//! each beat, it reveals the hash before the one it revealed last. Anyone can
//! check such a link by hashing it, and nobody else can work out the next one,
//! so links need no signature and may pass through any host.
//!
//! The secret itself is the last link. A host reveals it only to say that it
//! is leaving, so a session that ends any other way never shows it.
//!
//! What a host concludes from this is a guess. It says when to try something,
//! never whether that is safe.

use std::{fmt, time::Duration};

use aws_lc_rs::digest::{SHA256, digest};

use crate::{
    record::{Record, Version, WorkingKey},
    registry::Registry,
};

/// How many links follow a session's anchor. A host that has never seen a
/// session must hash its link up to this many times, so a longer chain saves
/// signatures and costs hosts that start.
pub const CHAIN_LEN: u16 = 1024;

/// How many intervals a host may be quiet for before it is worth dialing.
pub const QUIET_LIMIT: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Link([u8; Self::LEN]);

impl Link {
    pub(crate) const LEN: usize = 32;

    pub(crate) fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The link that was revealed one beat earlier.
    fn previous(self) -> Self {
        const PREFIX: &[u8; 12] = b"band/beat/0\n";
        let mut input = [0; PREFIX.len() + Self::LEN];
        input[..PREFIX.len()].copy_from_slice(PREFIX);
        input[PREFIX.len()..].copy_from_slice(&self.0);
        let hash = digest(&SHA256, &input);
        Self(hash.as_ref().try_into().expect("a SHA-256 hash fits"))
    }
}

/// What a host signs when it opens a session.
pub(crate) struct Opening {
    pub(crate) anchor: Link,
    /// How often this host beats, in milliseconds.
    pub(crate) every: u32,
}

impl Opening {
    pub(crate) const LEN: usize = Link::LEN + size_of::<u32>();

    fn encode(&self) -> [u8; Self::LEN] {
        let mut bytes = [0; Self::LEN];
        let (anchor, every) = bytes.split_at_mut(Link::LEN);
        anchor.copy_from_slice(&self.anchor.0);
        every.copy_from_slice(&self.every.to_be_bytes());
        bytes
    }

    pub(crate) fn of(session: &Record) -> Self {
        const FITS: &str = "a session record holds an opening";
        let (anchor, every) = session.value().split_first_chunk().expect(FITS);

        Self {
            anchor: Link(*anchor),
            every: u32::from_be_bytes(every.try_into().expect(FITS)),
        }
    }
}

/// A sign of life: the latest link of a session, and its place in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub(crate) session: Version,
    pub(crate) count: u16,
    pub(crate) link: Link,
}

impl Heartbeat {
    /// Whether the host that sent `held` also sent this, later in the same
    /// session.
    pub(crate) fn follows(&self, held: &Self) -> bool {
        self.session == held.session
            && (held.count + 1..=CHAIN_LEN).contains(&self.count)
            && (held.count..self.count).fold(self.link, |link, _| link.previous()) == held.link
    }

    pub(crate) fn is_farewell(&self) -> bool {
        self.count == CHAIN_LEN
    }
}

/// This host's own session. It reads no clock and makes no secrets, so each
/// step takes the time, in milliseconds, and a random secret for the session
/// that it may have to open. A secret must never be used twice.
pub struct Heart {
    every: Duration,
    /// What this host has shown last.
    latest: Heartbeat,
    /// The links not yet revealed. The secret comes first and goes last.
    links: Vec<Link>,
}

impl Heart {
    /// Opens a session above any that the registry holds for this host.
    ///
    /// The clock puts it above those of earlier runs too, which the registry
    /// does not know yet. If the clock is wrong, the band sends the greater
    /// one back, and the next step opens a session above that.
    pub fn open(
        key: &WorkingKey,
        registry: &mut Registry,
        every: Duration,
        now: u64,
        secret: [u8; 32],
    ) -> Self {
        let held = registry.heartbeat(&key.id());
        let number = held.map_or(now, |held| now.max(held.session.seq() + 1));
        let chain = std::iter::successors(Some(Link(secret)), |link| Some(link.previous()));
        let mut links: Vec<_> = chain.take(usize::from(CHAIN_LEN) + 1).collect();
        let anchor = links.pop().expect("a chain ends in its anchor");
        let opening = Opening {
            anchor,
            every: u32::try_from(every.as_millis()).unwrap_or(u32::MAX),
        };
        registry.merge(key.sign_session(number, &opening.encode()));
        let latest = registry
            .heartbeat(&key.id())
            .expect("a member holds its own session");

        Self {
            every,
            latest,
            links,
        }
    }

    /// Whether the band has seen more of this host than this daemon has shown.
    /// Then nobody heeds this session: an earlier run had a greater one, or
    /// went further in the same one before this host was rolled back.
    pub fn is_superseded(&self, key: &WorkingKey, registry: &Registry) -> bool {
        registry.heartbeat(&key.id()) != Some(self.latest)
    }

    /// Shows a sign of life, in a new session if this one is superseded or
    /// spent.
    pub fn beat(&mut self, key: &WorkingKey, registry: &mut Registry, now: u64, secret: [u8; 32]) {
        if self.is_superseded(key, registry) || self.links.len() <= 1 {
            *self = Self::open(key, registry, self.every, now, secret);
        }

        self.reveal(key, registry);
    }

    /// Tells the band that this host is leaving on purpose.
    pub fn leave(&mut self, key: &WorkingKey, registry: &mut Registry, now: u64, secret: [u8; 32]) {
        // This leaves at least the secret, in a session that the band heeds.
        self.beat(key, registry, now, secret);
        self.links.truncate(1);
        self.reveal(key, registry);
    }

    fn reveal(&mut self, key: &WorkingKey, registry: &mut Registry) {
        let link = self.links.pop().expect("a beat leaves the secret");
        self.latest = Heartbeat {
            session: self.latest.session,
            count: CHAIN_LEN - self.links.len() as u16,
            link,
        };
        registry.hear(&key.id(), &self.latest);
        registry.answered(&key.id());
    }
}

/// What this host makes of another. Hosts can differ on this.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Liveness {
    /// Nothing shows that it has been up since this daemon started.
    #[default]
    Unknown,
    Alive,
    /// It has gone quiet and does not answer.
    Silent,
    /// It said that it was leaving.
    Left,
}

impl fmt::Display for Liveness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Alive => "alive",
            Self::Silent => "silent",
            Self::Left => "left",
        })
    }
}

/// Judges one host by its signs of life. Time passes only with this host's own
/// ticks, so one that was frozen does not wake up and find everyone silent.
#[derive(Clone, Debug, Default)]
pub(crate) struct Detector {
    verdict: Liveness,
    /// How long since the last sign of life.
    quiet: Duration,
    /// Whether `tick` has said to dial it since the last sign of life or hint.
    dialed: bool,
}

impl Detector {
    pub(crate) fn verdict(&self) -> Liveness {
        self.verdict
    }

    pub(crate) fn alive(&mut self) {
        *self = Self {
            verdict: Liveness::Alive,
            quiet: Duration::ZERO,
            dialed: false,
        };
    }

    /// Something about the host is new here, but it may be old elsewhere. That
    /// is enough to dial it once more at the next tick. A try that is still
    /// under way may have begun before the host was up, and no longer counts.
    pub(crate) fn hint(&mut self) {
        if self.dialed {
            self.dialed = false;
            self.quiet = Duration::MAX;
        }
    }

    /// Lets `every` pass. Returns whether it is time to dial the host, which is
    /// once it has been quiet for `limit`, and then not again until it shows
    /// something new.
    pub(crate) fn tick(&mut self, every: Duration, limit: Duration) -> bool {
        self.quiet = self.quiet.saturating_add(every);
        let dial = self.quiet >= limit && !self.dialed;
        self.dialed |= dial;
        dial
    }

    /// The host did not answer when dialed. A sign of life that came in
    /// meanwhile counts for more.
    pub(crate) fn unanswered(&mut self) {
        if self.dialed {
            self.verdict = Liveness::Silent;
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Kani tries every run of this many events, with any interval and with a
    /// limit that can change at every tick.
    const EVENTS: usize = 10;

    fn any_seconds() -> Duration {
        Duration::from_secs(kani::any::<u32>().into())
    }

    /// A host is called silent only after it has shown no sign of life for the
    /// whole limit and then failed to answer, and stays so until it shows one.
    #[kani::proof]
    #[kani::unwind(12)]
    fn only_a_quiet_host_that_does_not_answer_is_silent() {
        let every = any_seconds();
        let mut detector = Detector::default();
        let (mut quiet, mut dialed, mut silent) = (Duration::ZERO, false, false);

        for _ in 0..EVENTS {
            match kani::any_where(|event: &u8| *event < 4) {
                0 => {
                    detector.alive();
                    (quiet, dialed, silent) = (Duration::ZERO, false, false);
                }
                1 => {
                    let limit = any_seconds();
                    let dial = detector.tick(every, limit);
                    quiet = quiet.saturating_add(every);
                    assert_eq!(dial, quiet >= limit && !dialed);
                    dialed |= dial;
                }
                2 => {
                    detector.unanswered();
                    silent |= dialed;
                }
                _ => {
                    detector.hint();

                    if dialed {
                        (quiet, dialed) = (Duration::MAX, false);
                    }
                }
            }

            assert_eq!(detector.verdict() == Liveness::Silent, silent);
        }
    }
}
