//! How often a host syncs and shows that it is up.

use core::{str::FromStr, time::Duration};

use thiserror::Error;

/// From 0.1 seconds to an hour, in whole milliseconds. Other hosts wait as long
/// as a host's interval asks them to, so none may ask for more.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interval {
    millis: u32,
}

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum IntervalError {
    #[error("not a number of seconds")]
    NotANumber,
    #[error("not between 0.1 and 3600 seconds")]
    OutOfRange,
}

impl Interval {
    const MIN_MILLIS: u32 = 100;
    const MAX_MILLIS: u32 = 3_600_000;

    pub const fn from_millis(millis: u32) -> Result<Self, IntervalError> {
        if millis < Self::MIN_MILLIS || millis > Self::MAX_MILLIS {
            return Err(IntervalError::OutOfRange);
        }

        Ok(Self { millis })
    }

    pub(crate) const fn millis(self) -> u32 {
        self.millis
    }

    pub const fn duration(self) -> Duration {
        Duration::from_millis(self.millis as u64)
    }
}

/// Reads a number of seconds, such as `30` or `0.5`.
impl FromStr for Interval {
    type Err = IntervalError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let seconds: f64 = s.parse().map_err(|_| IntervalError::NotANumber)?;

        // Rounding must not bring in what lies outside.
        if !(0.1..=3600.0).contains(&seconds) {
            return Err(IntervalError::OutOfRange);
        }

        Self::from_millis((seconds * 1e3).round() as u32)
    }
}
