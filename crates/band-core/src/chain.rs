//! A hash chain, which lets a host show many times that it is up for the price
//! of one signature.
//!
//! A host hashes a random [`Secret`] [`CHAIN_LEN`] times and signs the last
//! hash, the anchor. Then it reveals the hash before the one it revealed last,
//! again and again. Anyone can check such a link by hashing it, and nobody else
//! can work out the next one, so links need no signature.
//!
//! The secret itself is the last link of all. A host reveals it only to say
//! that it is stopping.

use crate::{hash::Sha256, wire};
use alloc::vec::Vec;

/// How many links follow an anchor, which is enough for 5.7 days at one beat
/// every 30 seconds.
///
/// A host that has never seen a chain must hash its link up to this many times,
/// so a longer one costs hosts that start. A shorter one makes hosts sign new
/// sessions more often, and until such a record has reached everyone, hosts
/// that sync do not hold the same ones and must send more.
pub const CHAIN_LEN: u16 = 16_384;

/// Random bytes that start one chain. Two chains from the same secret would let
/// others foretell the links of the second, so making a chain uses it up:
///
/// ```compile_fail,E0382
/// # use band_core::chain::Secret;
/// # fn open_session(_: Secret) {}
/// let secret = Secret::from_random([7; 32]);
/// open_session(secret);
/// open_session(secret);
/// ```
pub struct Secret([u8; Sha256::LEN]);

impl Secret {
    /// The bytes must come fresh from a source that nobody can predict.
    pub fn from_random(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// The hash that a host signs, and that every link of its chain leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Anchor(Sha256);

impl Anchor {
    pub(crate) const LEN: usize = Sha256::LEN;

    pub(crate) const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(Sha256::from_bytes(bytes))
    }

    pub(crate) const fn as_bytes(&self) -> &[u8; Self::LEN] {
        self.0.as_bytes()
    }
}

/// A link that is known to lead to a signed anchor, and its distance from it.
/// The host itself revealed it, since nobody else could.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    place: u16,
    hash: Sha256,
}

/// Before the first link, only the anchor itself is known.
impl From<Anchor> for Link {
    fn from(Anchor(hash): Anchor) -> Self {
        Self { place: 0, hash }
    }
}

impl Link {
    pub(crate) const LEN: usize = size_of::<u16>() + Sha256::LEN;

    fn previous(self) -> Option<Self> {
        Some(Self {
            place: self.place.checked_sub(1)?,
            hash: Sha256::of(&[b"band/beat/0\n", self.hash.as_bytes()]),
        })
    }

    pub(crate) const fn is_anchor(&self) -> bool {
        self.place == 0
    }

    pub(crate) const fn is_secret(&self) -> bool {
        self.place == CHAIN_LEN
    }

    /// Returns `claim` as a link if it is a later one of the same chain. The
    /// cost grows with the distance, which the length of a chain limits.
    pub(crate) fn advance(self, claim: ClaimedLink) -> Option<Self> {
        let ClaimedLink(claim) = claim;

        if claim.place <= self.place || claim.place > CHAIN_LEN {
            return None;
        }

        let distance = usize::from(claim.place - self.place);
        let reached = core::iter::successors(Some(claim), |link| link.previous()).nth(distance);
        (reached == Some(self)).then_some(claim)
    }
}

/// What another host says is a link. [`Link::advance`] finds out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClaimedLink(Link);

impl From<Link> for ClaimedLink {
    fn from(link: Link) -> Self {
        Self(link)
    }
}

impl ClaimedLink {
    pub(crate) const fn new(place: u16, hash: [u8; Sha256::LEN]) -> Self {
        Self(Link {
            place,
            hash: Sha256::from_bytes(hash),
        })
    }

    pub(crate) const fn place(&self) -> u16 {
        self.0.place
    }

    pub(crate) const fn hash(&self) -> &[u8; Sha256::LEN] {
        self.0.hash.as_bytes()
    }

    pub(crate) fn from_bytes(bytes: &[u8; Link::LEN]) -> Self {
        let (place, hash) = wire::split(bytes);
        Self::new(u16::from_be_bytes(*place), *hash)
    }

    pub(crate) fn to_bytes(self) -> [u8; Link::LEN] {
        wire::join(&self.0.place.to_be_bytes(), self.0.hash.as_bytes())
    }
}

/// The links that a host has yet to reveal.
pub(crate) struct Chain {
    secret: Link,
    /// The next link comes last. Neither the secret nor the anchor is here.
    links: Vec<Link>,
}

impl Chain {
    /// Returns the anchor to sign, and the chain that leads to it.
    pub(crate) fn new(Secret(secret): Secret) -> (Anchor, Self) {
        let secret = Link {
            place: CHAIN_LEN,
            hash: Sha256::from_bytes(secret),
        };
        let mut links = Vec::with_capacity(CHAIN_LEN.into());
        let mut first = secret;

        while let Some(previous) = first.previous() {
            links.push(previous);
            first = previous;
        }

        links.pop();
        (Anchor(first.hash), Self { secret, links })
    }

    /// Returns the next link, or none once only the secret is left.
    pub(crate) fn reveal(&mut self) -> Option<Link> {
        self.links.pop()
    }

    /// Ends the chain. No other link can follow.
    pub(crate) fn reveal_secret(&mut self) -> Link {
        self.links.clear();
        self.secret
    }
}
