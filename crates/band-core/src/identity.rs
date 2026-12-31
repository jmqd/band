//! Who a host is, and how it proves that it said something.
//!
//! Until there is an identity key, a host's ID is the hash of its public
//! working key. Whoever holds that key can therefore check the ID by itself.

use alloc::vec::Vec;
use core::{fmt, str::FromStr};

use aws_lc_rs::signature::{
    KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};
use data_encoding::HEXLOWER;
use thiserror::Error;

use crate::hash::Sha256;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostId(Sha256);

impl HostId {
    pub(crate) const LEN: usize = Sha256::LEN;

    pub(crate) const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(Sha256::from_bytes(bytes))
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; Self::LEN] {
        self.0.as_bytes()
    }
}

impl fmt::Display for HostId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&HEXLOWER.encode(self.as_bytes()))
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
        let bytes = bytes.try_into().map_err(|_| ParseHostIdError)?;
        Ok(Self::from_bytes(bytes))
    }
}

/// How something is signed. The kind of a record decides this, and never the
/// record itself, so nobody can pass off a weaker signature.
///
/// To add one, add a variant. The compiler then asks how long its keys and
/// signatures are, which key a host signs with, and which host a public key
/// speaks for. A key that no host ID is made of must be vouched for by one that
/// is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Algorithm {
    MlDsa87,
}

impl Algorithm {
    pub(crate) const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa87 => 2592,
        }
    }

    pub(crate) const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa87 => 4627,
        }
    }
}

/// Signs what a host says about itself.
pub struct WorkingKey {
    pair: PqdsaKeyPair,
    id: HostId,
}

impl WorkingKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .expect("every 32-byte seed yields an ML-DSA key");
        let id = ml_dsa_87(&pair).host_id();
        Self { pair, id }
    }

    pub fn id(&self) -> HostId {
        self.id
    }

    /// The public half of the key that this host signs with by `algorithm`.
    pub(crate) fn public(&self, algorithm: Algorithm) -> PublicKey<'_> {
        match algorithm {
            Algorithm::MlDsa87 => ml_dsa_87(&self.pair),
        }
    }

    /// Signs all of `bytes`, and adds the signature to the end of them.
    pub(crate) fn sign(&self, algorithm: Algorithm, bytes: &mut Vec<u8>) {
        let len = bytes.len();
        bytes.resize(len + algorithm.signature_len(), 0);
        let (message, signature) = bytes.split_at_mut(len);

        match algorithm {
            Algorithm::MlDsa87 => self.pair.sign(message, signature),
        }
        .expect("the buffer fits the signature");
    }
}

fn ml_dsa_87(pair: &PqdsaKeyPair) -> PublicKey<'_> {
    PublicKey {
        algorithm: Algorithm::MlDsa87,
        bytes: pair.public_key().as_ref(),
    }
}

/// Claims to be a host's public working key. The signature shows whether the
/// host agrees.
#[derive(Clone, Copy)]
pub(crate) struct PublicKey<'a> {
    pub(crate) algorithm: Algorithm,
    pub(crate) bytes: &'a [u8],
}

impl PublicKey<'_> {
    pub(crate) fn host_id(self) -> HostId {
        match self.algorithm {
            Algorithm::MlDsa87 => HostId(Sha256::of(&[b"band/host/0 ML-DSA-87\n", self.bytes])),
        }
    }

    pub(crate) fn has_signed(self, message: &[u8], signature: &[u8]) -> bool {
        match self.algorithm {
            Algorithm::MlDsa87 => {
                UnparsedPublicKey::new(&ML_DSA_87, self.bytes).verify(message, signature)
            }
        }
        .is_ok()
    }
}
