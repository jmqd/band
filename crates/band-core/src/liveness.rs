//! How hosts show that they are up, and how others judge it.
//!
//! A host that starts opens a session. It hashes a random secret [`BEATS`]
//! times and signs the last hash, the anchor, into a session record. Then, at
//! each beat, it reveals the hash before the one it revealed last. Anyone can
//! check such a token by hashing it, and nobody else can work out the next
//! one, so tokens need no signature and may pass through any host.
//!
//! The secret itself is the last token. A host reveals it only to say that it
//! is leaving, so a session that ends any other way never shows it.
//!
//! What a host concludes from this is a guess. It says when to try something,
//! never whether that is safe.

use std::fmt;

use crate::record::{Record, Version, WorkingKey, sha256};

/// How many tokens follow a session's anchor. A host that has never seen a
/// session must hash its token up to this many times, so a longer chain saves
/// signatures and costs hosts that start.
pub const BEATS: u16 = 1024;

/// How many ticks without a sign of life make a host worth dialing.
pub const QUIET_LIMIT: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Token([u8; Self::LEN]);

impl Token {
    pub(crate) const LEN: usize = 32;

    pub(crate) fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }

    /// The token that was revealed one beat earlier.
    fn previous(self) -> Self {
        Self(sha256(&[b"band/beat/0\n", &self.0]))
    }
}

/// A sign of life: the latest token of a session, and its place in the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    pub(crate) session: Version,
    pub(crate) count: u16,
    pub(crate) token: Token,
}

impl Heartbeat {
    /// Where a session stands before its first beat. The token is its anchor.
    pub(crate) fn anchor(session: &Record) -> Self {
        let anchor = session.value().try_into();

        Self {
            session: session.version(),
            count: 0,
            token: Token(anchor.expect("a session record holds an anchor")),
        }
    }

    /// Whether the host that sent `held` also sent this, later in the same
    /// session.
    pub(crate) fn follows(&self, held: &Self) -> bool {
        self.session == held.session
            && (held.count + 1..=BEATS).contains(&self.count)
            && (held.count..self.count).fold(self.token, |token, _| token.previous()) == held.token
    }

    pub(crate) fn is_farewell(&self) -> bool {
        self.count == BEATS
    }
}

/// This host's own session.
pub struct Heart {
    session: Version,
    /// The tokens not yet revealed. The secret comes first and goes last.
    tokens: Vec<Token>,
}

impl Heart {
    /// Opens a session. Others must have the record to make sense of its
    /// beats. `secret` must be random and never used before.
    pub fn start(key: &WorkingKey, number: u64, secret: [u8; 32]) -> (Self, Record) {
        let chain = std::iter::successors(Some(Token(secret)), |token| Some(token.previous()));
        let mut tokens: Vec<_> = chain.take(usize::from(BEATS) + 1).collect();
        let anchor = tokens.pop().expect("a chain ends in its anchor");
        let record = key.sign_session(number, &anchor);
        let session = record.version();
        (Self { session, tokens }, record)
    }

    pub fn session(&self) -> Version {
        self.session
    }

    /// Returns the next sign of life, or `None` once only the secret is left.
    /// Then it is time for a new session.
    pub fn beat(&mut self) -> Option<Heartbeat> {
        let [_secret, _next, ..] = self.tokens[..] else {
            return None;
        };

        let token = self.tokens.pop()?;

        Some(Heartbeat {
            session: self.session,
            count: BEATS - self.tokens.len() as u16,
            token,
        })
    }

    /// Tells the band that this host is leaving on purpose.
    pub fn stop(self) -> Heartbeat {
        Heartbeat {
            session: self.session,
            count: BEATS,
            token: self.tokens[0],
        }
    }
}

/// What this host makes of another. Hosts can differ on this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// Nothing shows that it has been up since this daemon started.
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

/// Judges one host by its signs of life. Time is counted in this host's own
/// ticks, so one that was frozen does not wake up and find everyone silent.
#[derive(Clone, Debug)]
pub(crate) struct Watch {
    verdict: Liveness,
    /// Ticks since the last sign of life.
    quiet: u32,
}

impl Watch {
    pub(crate) fn new() -> Self {
        Self {
            verdict: Liveness::Unknown,
            quiet: 0,
        }
    }

    pub(crate) fn verdict(&self) -> Liveness {
        self.verdict
    }

    pub(crate) fn alive(&mut self) {
        *self = Self {
            verdict: Liveness::Alive,
            quiet: 0,
        };
    }

    /// Returns whether the host has just been quiet for long enough to dial.
    pub(crate) fn tick(&mut self) -> bool {
        self.quiet = self.quiet.saturating_add(1);
        self.quiet == QUIET_LIMIT
    }

    /// The host did not answer when dialed. A sign of life that came in
    /// meanwhile counts for more.
    pub(crate) fn unanswered(&mut self) {
        if self.quiet >= QUIET_LIMIT {
            self.verdict = Liveness::Silent;
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Kani tries every run of this many events.
    const EVENTS: usize = QUIET_LIMIT as usize + 4;

    /// A host is called silent only after it has shown no sign of life for
    /// the whole limit and then failed to answer.
    #[kani::proof]
    #[kani::unwind(12)]
    fn only_a_quiet_host_that_does_not_answer_is_silent() {
        let mut watch = Watch::new();
        let mut quiet = 0;
        let mut unanswered = false;

        for _ in 0..EVENTS {
            match kani::any_where(|event: &u8| *event < 3) {
                0 => {
                    watch.alive();
                    (quiet, unanswered) = (0, false);
                }
                1 => {
                    let due = watch.tick();
                    quiet += 1;
                    assert_eq!(due, quiet == QUIET_LIMIT);
                }
                _ => {
                    watch.unanswered();
                    unanswered |= quiet >= QUIET_LIMIT;
                }
            }

            assert_eq!(watch.verdict() == Liveness::Silent, unanswered);
        }
    }
}
