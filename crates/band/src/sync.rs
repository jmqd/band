//! Brings two registries level over one stream.
//!
//! In a sync, both ends run the same code. Each sends a summary of what it
//! holds. Mostly both hold the same records, and then each sends the links of
//! the heartbeats that the other lacks, which ends it. Otherwise each sends its
//! digest, and then the records that the other lacks. The digests also carry
//! every host's latest heartbeat.
//!
//! News goes to other hosts by itself. One end sends the part of its digest
//! that is about the hosts concerned, the other answers with the same part of
//! its own, and then each sends the records of these hosts that the other
//! lacks.
//!
//! Every message is a frame: a 4-byte big-endian length, then that many bytes.
//! An empty frame ends the records.
//!
//! These versions promise records in the formats that `band_core` knows. A new
//! format needs new versions, so that hosts which cannot read it are never sent
//! it.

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
    summary::{ClaimedSummary, SameRecords, Summary},
};
use rand::seq::SliceRandom;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    try_join,
};

/// Name each protocol and its version when a connection opens.
pub const ALPN: &[u8] = b"band/sync/3";
pub const NEWS_ALPN: &[u8] = b"band/news/0";

/// The largest band that may sync. Every sync carries a digest of the whole
/// band each way, so a larger one needs another way to compare.
pub const MAX_MEMBERS: usize = 1_000;

/// How a sync went.
#[derive(Debug)]
pub enum Synced {
    /// Both hosts held the same records already.
    Alike,
    /// They held different ones, or did not compare them all. The `strangers`
    /// are members to the peer and not to this host.
    Traded { strangers: BTreeSet<HostId> },
}

/// Returns once this host has every record that `peer`, at the other end, had
/// to give, and has written every record that it lacked.
///
/// Records take effect as they arrive, so an exchange that breaks off still
/// makes progress. Nothing here limits how long the other end may take.
pub async fn exchange(
    registry: &Mutex<Registry>,
    peer: &HostId,
    mut send: impl AsyncWrite + Unpin,
    mut receive: impl AsyncRead + Unpin,
) -> Result<Synced> {
    // Each step sends and receives at once. If both ends sent first, both
    // could fill the stream and wait forever for the other to read.
    let ours = lock(registry).digest();
    let summary = Summary::of(&ours);
    let encoded = summary.encode();
    let ((), theirs) = try_join!(
        write_frame(&mut send, &encoded),
        read_frame(&mut receive, ClaimedSummary::max_len(MAX_MEMBERS)),
    )?;
    let theirs = ClaimedSummary::decode(&theirs)?;

    if let Some(same) = summary.same_records(&theirs) {
        let links = same.links_to_give();
        let ((), links) = try_join!(
            write_frame(&mut send, &links),
            read_frame(&mut receive, SameRecords::max_len(MAX_MEMBERS)),
        )?;

        for (id, heartbeat) in same.read_links(&links)? {
            lock(registry).hear(&id, &heartbeat, now());
        }

        lock(registry).answered(peer, now());
        return Ok(Synced::Alike);
    }

    let encoded = ours.encode();
    let ((), theirs) = try_join!(
        write_frame(&mut send, &encoded),
        read_frame(&mut receive, Digest::max_len(MAX_MEMBERS)),
    )?;
    let theirs = Digest::decode(&theirs)?;
    hear(registry, &theirs);
    let missing = lock(registry).missing_from(&theirs);
    trade(registry, peer, &theirs, missing, send, receive).await
}

/// Tells `peer` the news about `authors`, and learns what it knows of them
/// itself. Leaves out those of whom this host holds nothing.
pub async fn tell_news(
    registry: &Mutex<Registry>,
    peer: &HostId,
    authors: &BTreeSet<HostId>,
    mut send: impl AsyncWrite + Unpin,
    mut receive: impl AsyncRead + Unpin,
) -> Result<Synced> {
    let ours = lock(registry).digest_about(authors).encode();
    write_frame(&mut send, &ours).await?;
    let theirs = read_frame(&mut receive, Digest::max_len(authors.len())).await?;
    let theirs = Digest::decode(&theirs)?;
    hear(registry, &theirs);
    let missing = lock(registry).missing_about(authors, &theirs);
    trade(registry, peer, &theirs, missing, send, receive).await
}

/// The other end of [`tell_news`].
pub async fn hear_news(
    registry: &Mutex<Registry>,
    peer: &HostId,
    mut send: impl AsyncWrite + Unpin,
    mut receive: impl AsyncRead + Unpin,
) -> Result<Synced> {
    let theirs = read_frame(&mut receive, Digest::max_len(MAX_MEMBERS)).await?;
    let theirs = Digest::decode(&theirs)?;
    let authors = theirs.authors();
    let ours = lock(registry).digest_about(&authors).encode();
    write_frame(&mut send, &ours).await?;
    hear(registry, &theirs);
    let missing = lock(registry).missing_about(&authors, &theirs);
    trade(registry, peer, &theirs, missing, send, receive).await
}

/// The end of any exchange of digests: gives the records that are `missing` at
/// the other end, which sent `theirs`, and takes those that are missing here.
async fn trade(
    registry: &Mutex<Registry>,
    peer: &HostId,
    theirs: &Digest,
    mut missing: Vec<Record>,
    mut send: impl AsyncWrite + Unpin,
    mut receive: impl AsyncRead + Unpin,
) -> Result<Synced> {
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
                hear(registry, theirs);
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
    Ok(Synced::Traded { strangers })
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
