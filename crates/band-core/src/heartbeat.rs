//! A sign of life that may reach a host through any other.
//!
//! What arrives is a [`ClaimedHeartbeat`], which anyone could have made up. It
//! becomes a [`Heartbeat`] only by following one that is already known, and the
//! first of those comes from a signed [`Session`]. So whoever holds a
//! `Heartbeat` knows that the host itself sent it.

use crate::{
    chain::{ClaimedLink, Link},
    hash::Sha256,
    record::Session,
    version::Version,
    wire,
};

/// The latest link that a host is known to have revealed, and the version of
/// the session that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Heartbeat {
    session: Version,
    link: Link,
}

impl Heartbeat {
    /// What a session shows before its first beat.
    pub(crate) fn start(session: &Session) -> Self {
        Self {
            session: session.version(),
            link: session.anchor().into(),
        }
    }

    /// The version of the session that this belongs to.
    pub(crate) fn session(&self) -> Version {
        self.session
    }

    /// Returns `claim` as a heartbeat if the same host sent it, later in the
    /// same session.
    pub(crate) fn advance(&self, claim: &ClaimedHeartbeat) -> Option<Self> {
        if claim.session != self.session {
            return None;
        }

        Some(Self {
            session: self.session,
            link: self.link.advance(claim.link)?,
        })
    }

    /// The heartbeat with which this host itself reveals `link`.
    pub(crate) fn reveal(self, link: Link) -> Self {
        Self { link, ..self }
    }

    pub(crate) fn is_start(&self) -> bool {
        self.link.is_anchor()
    }

    pub(crate) fn is_farewell(&self) -> bool {
        self.link.is_secret()
    }
}

/// What another host says is a heartbeat of some host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimedHeartbeat {
    session: Version,
    link: ClaimedLink,
}

impl From<Heartbeat> for ClaimedHeartbeat {
    fn from(Heartbeat { session, link }: Heartbeat) -> Self {
        Self {
            session,
            link: link.into(),
        }
    }
}

impl ClaimedHeartbeat {
    pub(crate) const LEN: usize = Version::LEN + Link::LEN;

    pub(crate) fn session(&self) -> Version {
        self.session
    }

    /// How many links of its session have been revealed, this one included.
    pub(crate) fn count(&self) -> u16 {
        self.link.place()
    }

    pub(crate) fn link_hash(&self) -> &[u8; Sha256::LEN] {
        self.link.hash()
    }

    /// The claim that `hash` is link number `count` of the same session.
    pub(crate) fn in_same_session(&self, count: u16, hash: [u8; Sha256::LEN]) -> Self {
        Self {
            session: self.session,
            link: ClaimedLink::new(count, hash),
        }
    }

    pub(crate) fn from_bytes(bytes: &[u8; Self::LEN]) -> Self {
        let (session, link) = wire::split(bytes);

        Self {
            session: Version::from_bytes(session),
            link: ClaimedLink::from_bytes(link),
        }
    }

    pub(crate) fn to_bytes(self) -> [u8; Self::LEN] {
        wire::join(&self.session.to_bytes(), &self.link.to_bytes())
    }
}
