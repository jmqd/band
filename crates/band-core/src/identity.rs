//! Who a host is, and how it proves that it said something.
//!
//! Until there is an identity key, a host's ID is the hash of its public
//! working key. Whoever holds that key can therefore check the ID by itself.

use std::{fmt, str::FromStr};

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

/// Signs what a host says about itself.
pub struct WorkingKey {
    pair: PqdsaKeyPair,
    id: HostId,
}

impl WorkingKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed)
            .expect("every 32-byte seed yields an ML-DSA key");
        let id = public_key(&pair).host_id();
        Self { pair, id }
    }

    pub fn id(&self) -> HostId {
        self.id
    }

    pub(crate) fn public(&self) -> PublicKey<'_> {
        public_key(&self.pair)
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let mut signature = [0; SIGNATURE_LEN];
        self.pair
            .sign(message, &mut signature)
            .expect("the buffer fits the signature");

        signature
    }
}

fn public_key(pair: &PqdsaKeyPair) -> PublicKey<'_> {
    let bytes = pair.public_key().as_ref();
    PublicKey(bytes.try_into().expect("the key length is fixed"))
}

pub(crate) const PUBLIC_KEY_LEN: usize = 2592;
pub(crate) const SIGNATURE_LEN: usize = 4627;

/// Claims to be a host's public working key. The signature shows whether the
/// host agrees.
#[derive(Clone, Copy)]
pub(crate) struct PublicKey<'a>(pub(crate) &'a [u8; PUBLIC_KEY_LEN]);

impl PublicKey<'_> {
    pub(crate) fn host_id(self) -> HostId {
        HostId(Sha256::of(&[b"band/host/0 ML-DSA-87\n", self.0]))
    }

    pub(crate) fn has_signed(self, message: &[u8], signature: &[u8; SIGNATURE_LEN]) -> bool {
        UnparsedPublicKey::new(&ML_DSA_87, self.0)
            .verify(message, signature)
            .is_ok()
    }
}
