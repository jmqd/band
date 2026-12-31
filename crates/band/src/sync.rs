//! Brings two registries level over one stream.
//!
//! Both ends run the same code. Each sends its digest, reads the other's, and
//! then sends the records that the other lacks. The digests also carry every
//! host's latest heartbeat. Every message is a frame: a 4-byte big-endian
//! length, then that many bytes. An empty frame ends the records.
//!
//! Version 2 promises records in the formats that `band_core` knows. A new
//! format needs a new version, so that hosts which cannot read it are never
//! sent it.

use std::{
    collections::BTreeSet,
    sync::{Mutex, MutexGuard, PoisonError},
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use band_core::{
    clock::WallTime,
    digest::Digest,
    identity::HostId,
    record::Record,
    registry::{Merged, Registry},
};
use rand::seq::SliceRandom;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    try_join,
};

/// Names this protocol and its version when a connection opens.
pub const ALPN: &[u8] = b"band/sync/2";

/// The largest band that may sync. Every sync carries a digest of the whole
/// band each way, so a larger one needs another way to compare.
pub const MAX_MEMBERS: usize = 1_000;

/// Returns once this host has every record that `peer`, at the other end, had
/// to give, and has written every record that it lacked. What it returns are
/// the hosts that are members to `peer` and not to this host.
///
/// Records take effect as they arrive, so an exchange that breaks off still
/// makes progress. Nothing here limits how long the other end may take.
pub async fn exchange(
    registry: &Mutex<Registry>,
    peer: &HostId,
    mut send: impl AsyncWrite + Unpin,
    mut receive: impl AsyncRead + Unpin,
) -> Result<BTreeSet<HostId>> {
    // Each step sends and receives at once. If both ends sent first, both
    // could fill the stream and wait forever for the other to read.
    let ours = lock(registry).digest().encode();
    let ((), theirs) = try_join!(
        write_frame(&mut send, &ours),
        read_frame(&mut receive, Digest::max_len(MAX_MEMBERS)),
    )?;
    let theirs = Digest::decode(&theirs)?;
    hear(registry, &theirs);
    let mut missing = lock(registry).missing_from(&theirs);
    // A host that has just started asks many others at once. In a fixed order
    // they would all send it the same records first.
    missing.shuffle(&mut rand::rng());

    let give = async {
        for record in &missing {
            write_frame(&mut send, record.as_bytes()).await?;
        }

        write_frame(&mut send, &[]).await
    };
    let take = async {
        let mut strangers = BTreeSet::new();

        loop {
            let frame = read_frame(&mut receive, Record::MAX_LEN).await?;

            if frame.is_empty() {
                // The heartbeats of sessions that have only now arrived.
                hear(registry, &theirs);
                return Ok(strangers);
            }

            let record = Record::decode(frame)?;
            let author = record.author();

            match lock(registry).merge(record, now()) {
                Merged::Kept | Merged::NotNewer => {}
                Merged::NotAMember => {
                    strangers.insert(author);
                }
            }
        }
    };
    let ((), strangers) = try_join!(give, take)?;
    lock(registry).answered(peer, now());
    Ok(strangers)
}

/// Lets go of the lock after each heartbeat. The first one from a session can
/// take a thousand hashes to check, and a host that starts gets one from every
/// member.
fn hear(registry: &Mutex<Registry>, digest: &Digest) {
    for (id, heartbeat) in digest.heartbeats() {
        lock(registry).hear(id, heartbeat, now());
    }
}

/// Reads this host's clock.
pub fn now() -> WallTime {
    SystemTime::now().into()
}

/// Locks what a panicking thread may have held. Nothing kept behind a lock
/// here is ever left half changed.
pub fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn write_frame(send: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).context("a frame is too long to send")?;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(bytes).await?;
    Ok(())
}

/// Checks the length before making room for it.
async fn read_frame(receive: &mut (impl AsyncRead + Unpin), max: usize) -> Result<Vec<u8>> {
    let len = receive.read_u32().await? as usize;
    ensure!(
        len <= max,
        "a frame of {len} bytes, where {max} is the most"
    );
    let mut bytes = vec![0; len];
    receive.read_exact(&mut bytes).await?;
    Ok(bytes)
}
