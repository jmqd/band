//! Which of two records from one author is the newer.
//!
//! Every host decides this by [`Version`] alone, so any two hosts that have
//! seen the same records keep the same one.

use crate::{clock::Timestamp, hash::Sha256, wire};

/// Orders the records of one author and kind: the greater version wins
/// everywhere.
///
/// The timestamp decides. The hash matters only when an author uses a timestamp
/// twice, as a host with a wrong clock can once it is restored from an old
/// backup: it still makes every host settle on the same one of the two records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    // The order of the fields is the order of comparison.
    time: Timestamp,
    content: Sha256,
}

impl Version {
    pub(crate) const LEN: usize = Timestamp::LEN + Sha256::LEN;

    pub(crate) fn of(time: Timestamp, content: &[u8]) -> Self {
        Self {
            time,
            content: Sha256::of(&[content]),
        }
    }

    pub fn time(&self) -> Timestamp {
        self.time
    }

    pub(crate) fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        let (time, content) = wire::split(bytes);

        Self {
            time: Timestamp::from_bytes(*time),
            content: Sha256::from_bytes(*content),
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; Self::LEN] {
        wire::join(&self.time.to_bytes(), self.content.as_bytes())
    }

    /// Whether a host that holds `held` would replace it with this. Both the
    /// sender and the receiver of a sync decide by this.
    pub(crate) fn replaces(self, held: Option<Self>) -> bool {
        Some(self) > held
    }
}

/// Kani checks these for every version.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn version() -> Version {
        Version::from_bytes(&kani::any())
    }

    /// The order of arrival is arbitrary here, so this also says that merging
    /// is commutative, associative and idempotent.
    #[kani::proof]
    #[kani::unwind(42)]
    fn the_greatest_version_is_kept_whatever_the_order() {
        let versions = [version(), version(), version()];
        let mut held = None;

        for version in versions {
            if version.replaces(held) {
                held = Some(version);
            }
        }

        let held = held.expect("three versions arrived");
        assert!(versions.contains(&held));
        assert!(versions.iter().all(|version| *version <= held));
    }

    #[kani::proof]
    #[kani::unwind(42)]
    fn a_later_time_wins_whatever_the_contents() {
        let (a, b) = (version(), version());
        kani::assume(a.time() > b.time());
        assert!(a.replaces(Some(b)));
        assert!(!b.replaces(Some(a)));
    }

    #[kani::proof]
    #[kani::unwind(42)]
    fn a_version_survives_the_wire() {
        let version = version();
        assert_eq!(Version::from_bytes(&version.to_bytes()), version);
    }
}
