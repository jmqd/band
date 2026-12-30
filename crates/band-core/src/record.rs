//! A statement that a host signs about itself: either an announcement, or
//! the start of a session.
//!
//! An encoded record is its fields end to end, and the signature covers every
//! byte before it:
//!
//! | bytes  | field                                          |
//! |--------|------------------------------------------------|
//! | 24, 25 | [`Kind::format`]: kind, version and algorithm  |
//! | 2592   | the author's public key                        |
//! | 8      | sequence number, big-endian                    |
//! | 0–1024 | payload; in a session, 36 bytes that open it     |
//! | 4627   | signature                                      |
//!
//! The format fixes the length of every field but the payload, so the total
//! length fixes that too, and a record has exactly one encoding.

use std::{fmt, str::FromStr, sync::Arc};

use aws_lc_rs::{
    digest::{self, SHA256},
    signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey},
};
use data_encoding::HEXLOWER;
use thiserror::Error;

use crate::liveness::Opening;

/// What a record says. Each kind has its own sequence numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// What the host wants the others to know. Band never reads the payload.
    Announcement,
    /// The anchor of a hash chain, whose links show that the host is up, and
    /// how often it means to reveal one.
    Session,
}

impl Kind {
    /// Opens every record of this kind. It keeps a record's signature from
    /// passing as one over anything else, and it names the algorithm. Another
    /// format also needs a new sync protocol version, because `band/sync/1`
    /// promises these.
    const fn format(self) -> &'static [u8] {
        match self {
            Self::Announcement => b"band/record/0 ML-DSA-87\n",
            Self::Session => b"band/session/0 ML-DSA-87\n",
        }
    }

    fn allows(self, payload: &[u8]) -> bool {
        match self {
            Self::Announcement => payload.len() <= Record::MAX_PAYLOAD_LEN,
            Self::Session => payload.len() == Opening::LEN,
        }
    }

    const fn payload_start(self) -> usize {
        self.format().len() + KEY_LEN + size_of::<u64>()
    }
}

const KEY_LEN: usize = 2592;
const SIGNATURE_LEN: usize = 4627;

/// Names a host by the hash of its public working key, so that anyone holding
/// a record can check which host wrote it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostId([u8; Self::LEN]);

impl HostId {
    pub(crate) const LEN: usize = 32;

    fn of(public_key: &[u8; KEY_LEN]) -> Self {
        Self(sha256(&[b"band/host/0 ML-DSA-87\n", public_key]))
    }

    pub(crate) fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(&self.0))
    }
}

impl fmt::Debug for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Error)]
#[error("a host ID is 64 lowercase hex digits")]
pub struct ParseHostIdError;

impl FromStr for HostId {
    type Err = ParseHostIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = HEXLOWER
            .decode(s.as_bytes())
            .map_err(|_| ParseHostIdError)?;

        bytes.try_into().map(Self).map_err(|_| ParseHostIdError)
    }
}

/// Orders the records of one author and kind: the greater version wins
/// everywhere.
///
/// The sequence number decides. The hash matters only when an author reuses a
/// number, as a host with a wrong clock can once it is restored from an old
/// backup: it still makes every host settle on the same one of the two records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version {
    pub(crate) seq: u64,
    pub(crate) payload_hash: [u8; 32],
}

impl Version {
    fn of(seq: u64, payload: &[u8]) -> Self {
        Self {
            seq,
            payload_hash: sha256(&[payload]),
        }
    }

    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The number for an author's next record, if `held` is its last: the
    /// time `now`, in milliseconds since 1970, unless that is not greater.
    ///
    /// The clock is for an author that has forgotten its last record. If the
    /// clock is wrong too, the band sends that record back in the end.
    pub(crate) fn next_seq(held: Option<Self>, now: u64) -> u64 {
        held.map_or(now, |held| now.max(held.seq + 1))
    }
}

/// Signs what a host says about itself. Until there is an identity key, the
/// hash of its public half is also the host's ID.
pub struct WorkingKey {
    pair: PqdsaKeyPair,
    id: HostId,
}

impl WorkingKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .expect("every 32-byte seed yields an ML-DSA key");
        let public_key = pair.public_key().as_ref();
        let id = HostId::of(public_key.try_into().expect("the key length is fixed"));
        Self { pair, id }
    }

    pub fn id(&self) -> HostId {
        self.id
    }

    pub fn sign(&self, seq: u64, payload: &[u8]) -> Result<Record, PayloadTooLong> {
        if !Kind::Announcement.allows(payload) {
            return Err(PayloadTooLong(payload.len()));
        }

        Ok(self.seal(Kind::Announcement, seq, payload))
    }

    pub(crate) fn sign_session(&self, seq: u64, opening: &[u8; Opening::LEN]) -> Record {
        self.seal(Kind::Session, seq, opening)
    }

    fn seal(&self, kind: Kind, seq: u64, payload: &[u8]) -> Record {
        let mut bytes = [
            kind.format(),
            self.pair.public_key().as_ref(),
            &seq.to_be_bytes(),
            payload,
        ]
        .concat();
        let signed = bytes.len();
        bytes.resize(signed + SIGNATURE_LEN, 0);
        let (message, signature) = bytes.split_at_mut(signed);
        self.pair
            .sign(message, signature)
            .expect("the buffer fits the signature");

        Record {
            kind,
            author: self.id,
            version: Version::of(seq, payload),
            bytes: bytes.into(),
        }
    }
}

#[derive(Debug, Error)]
#[error("a payload holds at most {max} bytes, and this one is {0}", max = Record::MAX_PAYLOAD_LEN)]
pub struct PayloadTooLong(usize);

/// A record whose signature has been checked. No other kind exists.
///
/// A clone shares the bytes.
#[derive(Clone)]
pub struct Record {
    kind: Kind,
    author: HostId,
    version: Version,
    bytes: Arc<[u8]>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecordError {
    #[error("not a record in a known format")]
    Format,
    #[error("a record of the wrong length")]
    Length,
    #[error("a record whose signature does not match")]
    Signature,
}

/// The fields of an encoded record, before anything vouches for them.
struct Fields<'a> {
    kind: Kind,
    signed: &'a [u8],
    public_key: &'a [u8; KEY_LEN],
    seq: u64,
    payload: &'a [u8],
    signature: &'a [u8; SIGNATURE_LEN],
}

impl<'a> Fields<'a> {
    fn split(bytes: &'a [u8]) -> Result<Self, RecordError> {
        use RecordError::{Format, Length};
        let (kind, rest) = [Kind::Announcement, Kind::Session]
            .into_iter()
            .find_map(|kind| Some((kind, bytes.strip_prefix(kind.format())?)))
            .ok_or(Format)?;
        let (public_key, rest) = rest.split_first_chunk().ok_or(Length)?;
        let (seq, rest) = rest.split_first_chunk().ok_or(Length)?;
        let (payload, signature) = rest.split_last_chunk().ok_or(Length)?;

        if !kind.allows(payload) {
            return Err(Length);
        }

        Ok(Self {
            kind,
            signed: &bytes[..bytes.len() - SIGNATURE_LEN],
            public_key,
            seq: u64::from_be_bytes(*seq),
            payload,
            signature,
        })
    }
}

impl Record {
    pub const MAX_PAYLOAD_LEN: usize = 1024;
    pub const MAX_LEN: usize =
        Kind::Announcement.payload_start() + Self::MAX_PAYLOAD_LEN + SIGNATURE_LEN;

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let fields = Fields::split(bytes)?;
        UnparsedPublicKey::new(&ML_DSA_87, fields.public_key)
            .verify(fields.signed, fields.signature)
            .map_err(|_| RecordError::Signature)?;

        Ok(Self {
            kind: fields.kind,
            author: HostId::of(fields.public_key),
            version: Version::of(fields.seq, fields.payload),
            bytes: bytes.into(),
        })
    }

    /// Stands in for a signed record in proofs about the registry.
    #[cfg(kani)]
    pub(crate) fn unsigned(author: HostId, version: Version) -> Self {
        Self {
            kind: Kind::Announcement,
            author,
            version,
            bytes: Arc::new([]),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    pub fn author(&self) -> HostId {
        self.author
    }

    pub fn version(&self) -> Version {
        self.version
    }

    pub fn payload(&self) -> &[u8] {
        &self.bytes[self.kind.payload_start()..self.bytes.len() - SIGNATURE_LEN]
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("kind", &self.kind)
            .field("author", &self.author)
            .field("seq", &self.version.seq)
            .field("payload", &self.payload().escape_ascii().to_string())
            .finish()
    }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = digest::Context::new(&SHA256);
    parts.iter().for_each(|part| hash.update(part));
    let hash = hash.finish();

    hash.as_ref()
        .try_into()
        .expect("a SHA-256 digest is 32 bytes")
}

/// Kani checks these for every input within the stated bounds. It cannot see
/// into the C code that checks signatures, so they stop short of that.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// No bytes make the parser panic, and every field it returns is where the
    /// format says, so nothing in a record goes unread.
    #[kani::proof]
    #[kani::unwind(27)]
    fn a_record_splits_into_exactly_its_fields() {
        let bytes: [u8; Record::MAX_LEN + 1] = kani::any();
        let len: usize = kani::any_where(|len| *len <= bytes.len());
        let bytes = &bytes[..len];

        match Fields::split(bytes) {
            Ok(fields) => {
                let format = fields.kind.format();
                let start = fields.kind.payload_start();
                let payload_len = fields.payload.len();
                assert!(bytes.starts_with(format));
                assert!(fields.kind.allows(fields.payload));
                assert_eq!(len, start + payload_len + SIGNATURE_LEN);
                assert_eq!(fields.signed.len(), start + payload_len);
                assert_eq!(fields.signed.as_ptr(), bytes.as_ptr());
                assert_eq!(fields.public_key.as_ptr(), bytes[format.len()..].as_ptr());
                assert_eq!(
                    fields.seq.to_be_bytes(),
                    bytes[format.len() + KEY_LEN..start]
                );
                assert_eq!(fields.payload.as_ptr(), bytes[start..].as_ptr());
                assert_eq!(
                    fields.signature.as_ptr(),
                    bytes[start + payload_len..].as_ptr()
                );
            }
            Err(RecordError::Length) => {}
            Err(e) => {
                assert_eq!(e, RecordError::Format);
                assert!(!bytes.starts_with(Kind::Announcement.format()));
                assert!(!bytes.starts_with(Kind::Session.format()));
            }
        }
    }
}
