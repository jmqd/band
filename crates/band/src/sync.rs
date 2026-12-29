//! Brings two registries level over one stream.
//!
//! Both ends run the same code. Each sends its digest, reads the other's, and
//! then sends the records that the other lacks. Every message is a frame: a
//! 4-byte big-endian length, then that many bytes. An empty frame ends the
//! records.

use std::sync::{Mutex, MutexGuard};

use anyhow::{Context, Result, ensure};
use band_core::{Digest, Record, Registry};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    try_join,
};

/// Names this protocol and its version when a connection opens.
pub const ALPN: &[u8] = b"band/sync/0";

/// The most memory that another host's digest can claim, enough for more than
/// 14,000 members.
const MAX_DIGEST_LEN: usize = 1 << 20;

/// Returns once this host has every record that the other end had to give, and
/// has written every record that the other end lacked.
///
/// Records take effect as they arrive, so an exchange that breaks off still
/// makes progress. Nothing here limits how long the other end may take.
pub async fn exchange(
    registry: &Mutex<Registry>,
    mut send: impl AsyncWrite + Unpin,
    mut receive: impl AsyncRead + Unpin,
) -> Result<()> {
    // Each step sends and receives at once. If both ends sent first, both
    // could fill the stream and wait forever for the other to read.
    let ours = lock(registry).digest().encode();
    let ((), theirs) = try_join!(
        write_frame(&mut send, &ours),
        read_frame(&mut receive, MAX_DIGEST_LEN),
    )?;
    let missing = lock(registry).missing_from(&Digest::decode(&theirs)?);

    let give = async {
        for record in &missing {
            write_frame(&mut send, record.as_bytes()).await?;
        }

        write_frame(&mut send, &[]).await
    };
    let take = async {
        loop {
            let frame = read_frame(&mut receive, Record::MAX_LEN).await?;

            if frame.is_empty() {
                return Ok(());
            }

            let record = Record::decode(&frame)?;
            lock(registry).merge(record);
        }
    };
    try_join!(give, take)?;
    Ok(())
}

/// A registry is replaced one whole record at a time, so it is sound even
/// after another thread has panicked while holding the lock.
pub fn lock(registry: &Mutex<Registry>) -> MutexGuard<'_, Registry> {
    registry
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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
