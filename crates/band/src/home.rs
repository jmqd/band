use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
};

use anyhow::{Context, Result, bail};
use iroh::SecretKey;
use tokio::net::{UnixListener, UnixStream};

/// The directory that holds one host's private state.
pub struct Home(PathBuf);

impl Home {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    /// Returns this host's key, creating it on first use.
    pub fn init(&self) -> Result<SecretKey> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.0)
            .with_context(|| format!("cannot create {}", self.0.display()))?;
        let path = self.key_path();
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path);
        match file {
            Ok(mut file) => {
                let key = SecretKey::generate();
                file.write_all(&key.to_bytes())
                    .and_then(|()| file.sync_all())
                    .with_context(|| format!("cannot write {}", path.display()))?;
                Ok(key)
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => self.key(),
            Err(e) => Err(e).with_context(|| format!("cannot create {}", path.display())),
        }
    }

    pub fn key(&self) -> Result<SecretKey> {
        let path = self.key_path();
        let bytes = fs::read(&path)
            .with_context(|| format!("cannot read {}; run `band init` first", path.display()))?;
        let bytes: [u8; 32] = bytes
            .try_into()
            .ok()
            .with_context(|| format!("{} is not a 32-byte key", path.display()))?;
        Ok(SecretKey::from_bytes(&bytes))
    }

    /// Opens the socket that local commands use, replacing one left behind by
    /// a daemon that has died.
    pub async fn listen(&self) -> Result<UnixListener> {
        let path = self.socket_path();
        match UnixStream::connect(&path).await {
            Ok(_) => bail!("a daemon is already running on {}", path.display()),
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => fs::remove_file(&path)
                .with_context(|| format!("cannot replace {}", path.display()))?,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("cannot use {}", path.display())),
        }
        UnixListener::bind(&path).with_context(|| format!("cannot listen on {}", path.display()))
    }

    pub async fn connect(&self) -> Result<UnixStream> {
        let path = self.socket_path();
        UnixStream::connect(&path)
            .await
            .with_context(|| format!("no daemon is running on {}", path.display()))
    }

    /// The file name records the algorithm, so that a second one can be added.
    fn key_path(&self) -> PathBuf {
        self.0.join("ed25519.key")
    }

    fn socket_path(&self) -> PathBuf {
        self.0.join("sock")
    }
}
