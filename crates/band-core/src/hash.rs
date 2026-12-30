//! SHA-256, whose output is a type of its own and not just any 32 bytes.

use aws_lc_rs::digest::{Context, SHA256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Sha256([u8; Self::LEN]);

impl Sha256 {
    pub(crate) const LEN: usize = 32;

    /// Hashes `parts` as if they were joined. Whoever passes several must see
    /// to it that no other parts join to the same bytes.
    pub(crate) fn of(parts: &[&[u8]]) -> Self {
        let mut hash = Context::new(&SHA256);
        parts.iter().for_each(|part| hash.update(part));
        let hash = hash.finish();

        Self(
            hash.as_ref()
                .try_into()
                .expect("a SHA-256 hash is 32 bytes"),
        )
    }

    /// Takes the word of whoever sent `bytes` that they are a hash.
    pub(crate) const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}
