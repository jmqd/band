//! Protocol core for band.
//!
//! Nothing in this crate does I/O: no sockets, no clocks, no threads. The
//! daemon feeds events in and carries out what comes back, which lets all of
//! it run under deterministic simulation.

mod record;
mod registry;

pub use record::{DecodeError, HostId, Record, SigningKey, ValueTooLong, Version};
pub use registry::{Digest, DigestError, Registry};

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
