//! A hybrid clock: it orders what one host says, whatever its own clock does.
//!
//! A [`WallTime`] is what a host's clock reads. That can be wrong, and it can
//! go back. A [`Timestamp`] is what a host puts on what it signs. It follows
//! the wall clock, but each one is greater than the last that the host knows
//! of, so the greatest is always the newest.
//!
//! Only this crate makes timestamps, when it signs a record, and it looks up
//! the last one itself. A reading of the clock cannot pass for a timestamp:
//!
//! ```compile_fail,E0308
//! # use band_core::clock::{Timestamp, WallTime};
//! let time: Timestamp = WallTime::from_millis(1);
//! ```
//!
//! Timestamps of different hosts compare too, but that says little, because
//! their clocks differ.

use std::{
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use time::OffsetDateTime;

/// What a host's clock reads, in milliseconds since 1970.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WallTime(u64);

impl WallTime {
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// How long ago `earlier` was, or no time at all if the clock has since
    /// gone back past it.
    pub const fn since(self, earlier: Self) -> Span {
        Span::between(earlier.0, self.0)
    }
}

/// How far apart two readings of one host's clock are. It is not the time that
/// went by if that clock was set in between.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span(Duration);

impl Span {
    const fn between(earlier: u64, later: u64) -> Self {
        Self(Duration::from_millis(later.saturating_sub(earlier)))
    }

    pub const fn duration(self) -> Duration {
        self.0
    }
}

/// Prints the largest whole unit alone, as in `45s`, `4m`, `3h` or `2d`.
impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const MINUTE: u64 = 60;
        const HOUR: u64 = 60 * MINUTE;
        const DAY: u64 = 24 * HOUR;

        match self.0.as_secs() {
            seconds @ ..MINUTE => write!(f, "{seconds}s"),
            seconds @ MINUTE..HOUR => write!(f, "{}m", seconds / MINUTE),
            seconds @ HOUR..DAY => write!(f, "{}h", seconds / HOUR),
            seconds => write!(f, "{}d", seconds / DAY),
        }
    }
}

/// A clock set before 1970 reads 1970.
impl From<SystemTime> for WallTime {
    fn from(time: SystemTime) -> Self {
        let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        Self(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
    }
}

/// When a host signed something, by its hybrid clock.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(u64);

impl Timestamp {
    pub(crate) const LEN: usize = size_of::<u64>();

    /// The timestamp for what a host signs at `now`, if `last` is the greatest
    /// that it knows it has used: `now`, or one more than `last` if that is
    /// greater.
    ///
    /// The wall clock is for a host that has forgotten its last timestamp, such
    /// as one restored from a backup. If its clock is behind as well, the band
    /// sends the greater one back in the end.
    pub(crate) fn after(last: Option<Self>, now: WallTime) -> Self {
        let now = Self(now.0);
        // Only a host that signed the greatest number there is stops here.
        last.map_or(now, |last| now.max(Self(last.0.saturating_add(1))))
    }

    /// How far this is ahead of a clock that reads `now`, or no time at all if
    /// it is not. A host whose own timestamps are far ahead has a clock that is
    /// behind, or that was once ahead.
    pub const fn ahead_of(self, now: WallTime) -> Span {
        Span::between(now.0, self.0)
    }

    /// Every number is a timestamp, since a host may sign any.
    pub(crate) const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(u64::from_be_bytes(bytes))
    }

    pub(crate) const fn to_bytes(self) -> [u8; Self::LEN] {
        self.0.to_be_bytes()
    }
}

/// Prints the date and time in UTC. Every date has the same width, so they sort
/// as text. A number too great for a date is printed as it is.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nanoseconds = i128::from(self.0) * 1_000_000;

        match OffsetDateTime::from_unix_timestamp_nanos(nanoseconds) {
            Ok(time) => write!(
                f,
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                time.year(),
                u8::from(time.month()),
                time.day(),
                time.hour(),
                time.minute(),
                time.second(),
                time.millisecond()
            ),
            Err(_) => write!(f, "{}", self.0),
        }
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every clock reading and every last timestamp but the greatest.
    #[kani::proof]
    fn a_new_timestamp_is_later_than_the_last_and_not_behind_the_clock() {
        let last: Option<u64> = kani::any();
        let now: u64 = kani::any();
        let next = Timestamp::after(last.map(Timestamp), WallTime(now));
        assert!(next.0 >= now);
        assert!(last.is_none_or(|last| next.0 > last || last == u64::MAX));
        assert!(next.0 == now || Some(next.0 - 1) == last || last == Some(u64::MAX));
    }
}
