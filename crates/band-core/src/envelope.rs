//! How a host seals what it signs, whatever that says.
//!
//! An encoded record is its fields end to end, and the signature covers every
//! byte before it:
//!
//! | bytes  | field                                          |
//! |--------|------------------------------------------------|
//! | 30, 25 | [`Kind::format`]: kind, version and algorithm  |
//! | 2592   | the author's public key                        |
//! | 8      | timestamp, big-endian                          |
//! | any    | content, which depends on the kind             |
//! | 4627   | signature                                      |
//!
//! The format fixes the length of every field but the content, so the total
//! length fixes that too, and a record has exactly one encoding.

use bytes::Bytes;
use thiserror::Error;

use crate::{
    clock::Timestamp,
    identity::{HostId, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, WorkingKey},
    version::Version,
};

/// Why some bytes are not a sealed record.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error("not a record in a known format")]
    Format,
    #[error("a record of the wrong length")]
    Length,
    #[error("a record whose signature does not match")]
    Signature,
}

/// What a record is about. Each kind has its own timestamps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Announcement,
    Session,
}

impl Kind {
    pub(crate) const FIRST: Self = Self::Announcement;

    /// Leads from the first kind to every other. A new kind must be linked in,
    /// or no host can decode it.
    pub(crate) const fn next(self) -> Option<Self> {
        match self {
            Self::Announcement => Some(Self::Session),
            Self::Session => None,
        }
    }

    fn all() -> impl Iterator<Item = Self> {
        std::iter::successors(Some(Self::FIRST), |kind| kind.next())
    }

    /// Opens every record of this kind. It keeps a record's signature from
    /// passing as one over anything else, and it names the algorithm. The kind
    /// fixes that, so nobody can pass off a weaker signature. Another format
    /// also needs a new sync protocol version, because `band/sync/2` promises
    /// these.
    const fn format(self) -> &'static [u8] {
        match self {
            Self::Announcement => b"band/announcement/0 ML-DSA-87\n",
            Self::Session => b"band/session/0 ML-DSA-87\n",
        }
    }

    const fn content_start(self) -> usize {
        self.format().len() + PUBLIC_KEY_LEN + Timestamp::LEN
    }

    pub(crate) const fn record_len(self, content_len: usize) -> usize {
        self.content_start() + content_len + SIGNATURE_LEN
    }
}

/// The fields of an encoded record, before anything vouches for them.
struct Fields<'a> {
    kind: Kind,
    signed: &'a [u8],
    public_key: PublicKey<'a>,
    time: Timestamp,
    content: &'a [u8],
    signature: &'a [u8; SIGNATURE_LEN],
}

impl<'a> Fields<'a> {
    fn split(bytes: &'a [u8]) -> Result<Self, EnvelopeError> {
        use EnvelopeError::{Format, Length};
        let (kind, rest) = Kind::all()
            .find_map(|kind| Some((kind, bytes.strip_prefix(kind.format())?)))
            .ok_or(Format)?;
        let (public_key, rest) = rest.split_first_chunk().ok_or(Length)?;
        let (time, rest) = rest.split_first_chunk().ok_or(Length)?;
        let (content, signature) = rest.split_last_chunk().ok_or(Length)?;

        Ok(Self {
            kind,
            signed: &bytes[..bytes.len() - SIGNATURE_LEN],
            public_key: PublicKey(public_key),
            time: Timestamp::from_bytes(*time),
            content,
            signature,
        })
    }
}

/// A record whose signature has yet to be checked.
pub(crate) struct Unverified<'a> {
    bytes: &'a Bytes,
    fields: Fields<'a>,
}

impl<'a> Unverified<'a> {
    pub(crate) fn split(bytes: &'a Bytes) -> Result<Self, EnvelopeError> {
        let fields = Fields::split(bytes)?;
        Ok(Self { bytes, fields })
    }

    pub(crate) fn kind(&self) -> Kind {
        self.fields.kind
    }

    /// The content, which shares the bytes of the record.
    pub(crate) fn content(&self) -> Bytes {
        self.bytes.slice_ref(self.fields.content)
    }

    pub(crate) fn verify(self) -> Result<Envelope, EnvelopeError> {
        let Fields {
            kind: _,
            signed,
            public_key,
            time,
            content,
            signature,
        } = self.fields;

        if !public_key.has_signed(signed, signature) {
            return Err(EnvelopeError::Signature);
        }

        Ok(Envelope {
            author: public_key.host_id(),
            version: Version::of(time, content),
            bytes: self.bytes.clone(),
        })
    }
}

/// A sealed record whose signature is known to be good. A clone shares the
/// bytes.
#[derive(Clone)]
pub(crate) struct Envelope {
    author: HostId,
    version: Version,
    bytes: Bytes,
}

impl Envelope {
    pub(crate) fn seal(key: &WorkingKey, kind: Kind, time: Timestamp, content: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(kind.record_len(content.len()));
        bytes.extend_from_slice(kind.format());
        bytes.extend_from_slice(key.public().0);
        bytes.extend_from_slice(&time.to_bytes());
        bytes.extend_from_slice(content);
        let signature = key.sign(&bytes);
        bytes.extend_from_slice(&signature);

        Self {
            author: key.id(),
            version: Version::of(time, content),
            bytes: bytes.into(),
        }
    }

    pub(crate) fn author(&self) -> HostId {
        self.author
    }

    pub(crate) fn version(&self) -> Version {
        self.version
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Kani checks this for every input a little longer than any record. It cannot
/// see into the C code that checks signatures, so it stops short of that.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Longer than any record, whose content is at most 1024 bytes.
    const LONGEST: usize = Kind::Announcement.record_len(1025);

    /// No bytes make the parser panic, and every field it returns is where the
    /// format says, so nothing in a record goes unread.
    #[kani::proof]
    #[kani::unwind(32)]
    fn a_record_splits_into_exactly_its_fields() {
        let bytes: [u8; LONGEST] = kani::any();
        let len: usize = kani::any_where(|len| *len <= bytes.len());
        let bytes = &bytes[..len];

        match Fields::split(bytes) {
            Ok(fields) => {
                let format = fields.kind.format();
                let start = fields.kind.content_start();
                let end = start + fields.content.len();
                assert!(bytes.starts_with(format));
                assert_eq!(len, fields.kind.record_len(fields.content.len()));
                assert_eq!(fields.signed.len(), end);
                assert_eq!(fields.signed.as_ptr(), bytes.as_ptr());
                assert_eq!(fields.public_key.0.as_ptr(), bytes[format.len()..].as_ptr());
                assert_eq!(
                    fields.time.to_bytes(),
                    bytes[format.len() + PUBLIC_KEY_LEN..start]
                );
                assert_eq!(fields.content.as_ptr(), bytes[start..].as_ptr());
                assert_eq!(fields.signature.as_ptr(), bytes[end..].as_ptr());
            }
            Err(EnvelopeError::Length) => {
                assert!(Kind::all().any(|kind| len < kind.record_len(0)));
            }
            Err(e) => {
                assert_eq!(e, EnvelopeError::Format);
                assert!(!Kind::all().any(|kind| bytes.starts_with(kind.format())));
            }
        }
    }
}
