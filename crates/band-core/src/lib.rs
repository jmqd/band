//! Protocol core for band.
//!
//! Nothing in this crate does I/O: no sockets, no clocks, no threads. It is
//! built without the standard library, so the compiler has none to offer. The
//! daemon calls it and carries out what it returns, so tests can run a whole
//! band in one thread and choose every order of events.
//!
//! Each module holds one idea, and uses only modules above it in this list:
//!
//! - `wire` and `hash`: arrays of bytes, and what a hash is
//! - [`clock`]: when a host signed something, by its hybrid clock
//! - [`payload`]: bytes that Band carries and never reads
//! - [`interval`]: how often a host shows that it is up
//! - [`identity`]: who a host is, and the key that proves it
//! - [`version`]: which of two records is the newer
//! - [`chain`]: many signs of life for the price of one signature
//! - `envelope`: how a host seals what it signs, whatever that says
//! - [`record`]: what hosts sign, one type for each kind
//! - [`heartbeat`]: a sign of life that any host may pass on
//! - [`digest`]: what a host tells another it holds
//! - [`summary`]: the same in few bytes, for hosts that hold the same records
//! - [`liveness`]: how a host judges whether another is up
//! - [`registry`]: what one host knows about every member
//! - [`heart`]: this host's open session, which its heartbeats come from
//! - [`announcer`]: this host's announcements, each dated after the last
//!
//! Bytes from outside are parsed once, where they come in. A type here keeps
//! its promise from the moment it exists, so nothing checks it again. What
//! another host only claims has a type that says so, until it is proven.

#![no_std]
#![deny(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "nor may a library bring any of that in: see clippy.toml"
)]

extern crate alloc;

pub mod announcer;
pub mod chain;
pub mod clock;
pub mod digest;
mod envelope;
mod hash;
pub mod heart;
pub mod heartbeat;
pub mod identity;
pub mod interval;
pub mod liveness;
pub mod payload;
pub mod record;
pub mod registry;
pub mod summary;
pub mod version;
mod wire;

/// One question and one answer on a fresh stream.
///
/// The messages carry no nonce and no sender: the connection they travel on
/// already proves who the other host is and that the answer is fresh.
pub mod ping {
    /// Names this protocol and its version when a connection opens.
    pub const ALPN: &[u8] = b"band/ping/0";
    pub const PING: [u8; 4] = *b"ping";
    pub const PONG: [u8; 4] = *b"pong";
}
