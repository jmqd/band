//! A real directory, and the socket in it that local commands use.

use std::{
    fmt,
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io::{self, ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use tokio::net::{UnixListener, UnixStream};

use crate::effects::{Commands, Directory};

#[derive(Clone)]
pub struct Folder(PathBuf);

impl Folder {
    pub(super) fn new(path: PathBuf) -> Self {
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join("sock")
    }

    /// Opens the socket that local commands use. The caller holds the lock, so
    /// a socket already in place is a dead daemon's.
    pub(super) fn listen(&self) -> Result<Socket> {
        let path = self.socket();

        if let Err(e) = fs::remove_file(&path)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e).with_context(|| format!("cannot replace {}", path.display()));
        }

        UnixListener::bind(&path)
            .map(Socket)
            .with_context(|| format!("cannot listen on {}", path.display()))
    }

    /// Reaches the daemon that listens here.
    pub async fn connect(&self) -> Result<UnixStream> {
        let path = self.socket();

        UnixStream::connect(&path)
            .await
            .with_context(|| format!("cannot reach a daemon at {}", path.display()))
    }
}

impl fmt::Display for Folder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.display().fmt(f)
    }
}

impl Directory for Folder {
    type Lock = File;

    fn create(&self) -> io::Result<()> {
        match DirBuilder::new().mode(0o700).create(&self.0) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
            result => result,
        }
    }

    fn flush_own_name(&self) -> io::Result<()> {
        flush(&self.0.join(".."))
    }

    fn lock(&self) -> io::Result<Option<File>> {
        let file = File::create(self.0.join("lock"))?;

        match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    fn exists(&self, file: &str) -> io::Result<bool> {
        fs::exists(self.0.join(file))
    }

    fn read(&self, file: &str) -> io::Result<Vec<u8>> {
        fs::read(self.0.join(file))
    }

    fn write(&self, file: &str, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(self.0.join(file))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.0.join(from), self.0.join(to))
    }

    fn flush(&self) -> io::Result<()> {
        flush(&self.0)
    }
}

fn flush(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

pub struct Socket(UnixListener);

impl Commands for Socket {
    type Stream = UnixStream;

    async fn accept(&self) -> io::Result<UnixStream> {
        self.0.accept().await.map(|(stream, _)| stream)
    }
}
