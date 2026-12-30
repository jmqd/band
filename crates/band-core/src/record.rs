//! What hosts sign about themselves and pass on for each other.
//!
//! Every record has an author, a timestamp and a signature. What else it says
//! depends on its kind, and each kind is a type of its own:
//!
//! - An [`Announcement`] carries a [`Payload`], which Band never reads.
//! - A [`Session`] has fixed fields, because Band acts on them.
//!
//! No unsigned record exists: signing makes one, or decoding checks one.
//!
//! To add a kind that Band acts on, add a type here, a variant of [`Record`]
//! and one of `Kind`. The compiler then points at each place that must handle
//! it.

use std::fmt;

use bytes::Bytes;
use thiserror::Error;

pub use crate::envelope::EnvelopeError;
use crate::{
    chain::Anchor,
    clock::Timestamp,
    envelope::{Envelope, Kind, Unverified},
    identity::{HostId, WorkingKey},
    interval::{Interval, IntervalError},
    payload::{Payload, PayloadTooLong},
    version::Version,
    wire,
};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecordError {
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error("the start of a session, where an announcement belongs")]
    NotAnAnnouncement,
    #[error(transparent)]
    Payload(#[from] PayloadTooLong),
    #[error("a session that says too little or too much")]
    Opening,
    #[error("a session with a bad interval: {0}")]
    Interval(#[from] IntervalError),
}

/// A record of any kind, as it travels between hosts.
#[derive(Clone, Debug)]
pub enum Record {
    Announcement(Announcement),
    Session(Session),
}

impl Record {
    /// The length of the longest record of any kind.
    pub const MAX_LEN: usize = {
        let mut longest = 0;
        let mut next = Some(Kind::FIRST);

        while let Some(kind) = next {
            let len = kind.record_len(match kind {
                Kind::Announcement => Payload::MAX_LEN,
                Kind::Session => Opening::LEN,
            });

            if len > longest {
                longest = len;
            }

            next = kind.next();
        }

        longest
    };

    pub fn decode(bytes: impl Into<Bytes>) -> Result<Self, RecordError> {
        let bytes = bytes.into();
        let record = Unverified::split(&bytes)?;
        let content = record.content();

        // The content comes first, because a signature costs more to check.
        match record.kind() {
            Kind::Announcement => {
                let payload = Payload::new(content)?;
                let envelope = record.verify()?;
                Ok(Self::Announcement(Announcement { envelope, payload }))
            }
            Kind::Session => {
                let opening = Opening::decode(&content)?;
                let envelope = record.verify()?;
                Ok(Self::Session(Session { envelope, opening }))
            }
        }
    }

    pub fn author(&self) -> HostId {
        self.envelope().author()
    }

    pub fn version(&self) -> Version {
        self.envelope().version()
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.envelope().as_bytes()
    }

    fn envelope(&self) -> &Envelope {
        match self {
            Self::Announcement(announcement) => &announcement.envelope,
            Self::Session(session) => &session.envelope,
        }
    }
}

/// What a host wants the others to know.
#[derive(Clone)]
pub struct Announcement {
    envelope: Envelope,
    payload: Payload,
}

impl Announcement {
    /// `time` must be later than that of the host's last announcement, which
    /// [`Registry::next_announcement`](crate::registry::Registry::next_announcement)
    /// sees to.
    pub(crate) fn sign(key: &WorkingKey, time: Timestamp, payload: Payload) -> Self {
        let envelope = Envelope::seal(key, Kind::Announcement, time, payload.as_bytes());
        Self { envelope, payload }
    }

    pub fn decode(bytes: impl Into<Bytes>) -> Result<Self, RecordError> {
        match Record::decode(bytes)? {
            Record::Announcement(announcement) => Ok(announcement),
            Record::Session(_) => Err(RecordError::NotAnAnnouncement),
        }
    }

    pub fn author(&self) -> HostId {
        self.envelope.author()
    }

    pub fn version(&self) -> Version {
        self.envelope.version()
    }

    pub fn time(&self) -> Timestamp {
        self.version().time()
    }

    pub fn payload(&self) -> &Payload {
        &self.payload
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.envelope.as_bytes()
    }
}

impl From<Announcement> for Record {
    fn from(announcement: Announcement) -> Self {
        Self::Announcement(announcement)
    }
}

impl fmt::Debug for Announcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Announcement")
            .field("author", &self.author())
            .field("time", &self.time())
            .field("payload", &self.payload)
            .finish()
    }
}

/// The start of a time that a host is up for. Its heartbeats belong to it.
#[derive(Clone)]
pub struct Session {
    envelope: Envelope,
    opening: Opening,
}

impl Session {
    pub(crate) fn sign(key: &WorkingKey, time: Timestamp, opening: Opening) -> Self {
        let envelope = Envelope::seal(key, Kind::Session, time, &opening.encode());
        Self { envelope, opening }
    }

    pub fn author(&self) -> HostId {
        self.envelope.author()
    }

    pub fn version(&self) -> Version {
        self.envelope.version()
    }

    /// How often the host means to beat.
    pub fn every(&self) -> Interval {
        self.opening.every
    }

    pub(crate) fn anchor(&self) -> Anchor {
        self.opening.anchor
    }
}

impl From<Session> for Record {
    fn from(session: Session) -> Self {
        Self::Session(session)
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("author", &self.author())
            .field("time", &self.version().time())
            .field("every", &self.every())
            .finish()
    }
}

/// What a host signs when it opens a session.
#[derive(Clone, Copy)]
pub(crate) struct Opening {
    pub(crate) anchor: Anchor,
    pub(crate) every: Interval,
}

impl Opening {
    const LEN: usize = Anchor::LEN + size_of::<u32>();

    fn encode(&self) -> [u8; Self::LEN] {
        wire::join(self.anchor.as_bytes(), &self.every.millis().to_be_bytes())
    }

    fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let bytes: &[u8; Self::LEN] = bytes.try_into().map_err(|_| RecordError::Opening)?;
        let (anchor, every) = wire::split(bytes);

        Ok(Self {
            anchor: Anchor::from_bytes(*anchor),
            every: Interval::from_millis(u32::from_be_bytes(*every))?,
        })
    }
}
