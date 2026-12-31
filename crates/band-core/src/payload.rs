//! What a host has to say, as bytes that Band carries and never reads.
//!
//! A [`Payload`] is within the size limit from the moment it exists, so nothing
//! that takes one needs to check again. A clone shares the bytes.
//!
//! The bytes may come from another host. A payload therefore prints escaped, on
//! one line, and nobody can use one to forge a line of output. To get at the
//! bytes themselves takes [`Payload::as_bytes`].

use core::fmt;

use bytes::Bytes;
use thiserror::Error;

#[derive(Clone, PartialEq, Eq)]
pub struct Payload(Bytes);

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[error("a payload holds at most {max} bytes, and this one is {0}", max = Payload::MAX_LEN)]
pub struct PayloadTooLong(usize);

impl Payload {
    pub const MAX_LEN: usize = 1024;

    pub fn new(bytes: impl Into<Bytes>) -> Result<Self, PayloadTooLong> {
        let bytes = bytes.into();

        if bytes.len() > Self::MAX_LEN {
            return Err(PayloadTooLong(bytes.len()));
        }

        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0.escape_ascii(), f)
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}
