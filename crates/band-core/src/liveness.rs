//! How a host judges whether another is up.
//!
//! What it concludes is a guess. It says when to try something, never whether
//! that is safe.

use core::{fmt, time::Duration};

use crate::clock::WallTime;

/// How many intervals a host may be quiet for before it is worth dialing.
pub const QUIET_LIMIT: u32 = 6;

/// What this host makes of another member. Hosts can differ on this.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Liveness {
    /// Nothing shows that it has been up since this daemon started.
    #[default]
    Unknown,
    Alive,
    /// It has gone quiet and does not answer.
    Silent,
    /// It said that it was stopping. It is still a member.
    Stopped,
}

impl fmt::Display for Liveness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown",
            Self::Alive => "alive",
            Self::Silent => "silent",
            Self::Stopped => "stopped",
        })
    }
}

/// Judges one host by its signs of life. Time passes only with this host's own
/// ticks, so one that was frozen does not wake up and find everyone silent.
#[derive(Clone, Debug, Default)]
pub(crate) struct Detector {
    verdict: Liveness,
    /// When the last sign of life came. This is only for people to read: the
    /// clock can jump, so no verdict rests on it.
    last_heard: Option<WallTime>,
    /// How long since the last sign of life, by ticks.
    quiet: Duration,
    /// Whether `tick` has said to dial it since the last sign of life or hint.
    dialed: bool,
}

impl Detector {
    pub(crate) fn verdict(&self) -> Liveness {
        self.verdict
    }

    pub(crate) fn last_heard(&self) -> Option<WallTime> {
        self.last_heard
    }

    pub(crate) fn alive(&mut self, now: WallTime) {
        *self = Self {
            verdict: Liveness::Alive,
            last_heard: Some(now),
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

    /// Whether the host has shown nothing since `tick` said to dial it.
    pub(crate) fn is_quiet(&self) -> bool {
        self.dialed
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
        let mut heard = None;

        for _ in 0..EVENTS {
            match kani::any_where(|event: &u8| *event < 4) {
                0 => {
                    let now = WallTime::from_millis(kani::any());
                    detector.alive(now);
                    (quiet, dialed, silent) = (Duration::ZERO, false, false);
                    heard = Some(now);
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
            assert_eq!(detector.last_heard(), heard);
        }
    }
}
