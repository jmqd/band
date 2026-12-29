use std::{
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use band_core::{Record, SigningKey};
use iroh::SecretKey;
use tokio::net::{UnixListener, UnixStream};

/// The directory that holds one host's private state.
pub struct Home(PathBuf);

/// The two keys that make up a host's identity.
pub struct Keys {
    /// Signs records. Its hash is the host's ID.
    pub signing: SigningKey,
    /// Opens connections. iroh names an endpoint by its public half.
    pub endpoint: SecretKey,
}

impl Home {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    /// Returns this host's keys, creating them on first use.
    pub fn init(&self) -> Result<Keys> {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.0)
            .with_context(|| format!("cannot create {}", self.0.display()))?;

        for path in [self.signing_key(), self.endpoint_key()] {
            create_seed(&path).with_context(|| format!("cannot create {}", path.display()))?;
        }

        self.sync_directory()?;
        self.keys()
    }

    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys {
            signing: SigningKey::from_seed(&read_seed(&self.signing_key())?),
            endpoint: SecretKey::from_bytes(&read_seed(&self.endpoint_key())?),
        })
    }

    /// Claims this directory until the returned file is dropped or the
    /// process ends. Two daemons that shared it would each publish under the
    /// same sequence numbers.
    pub fn lock(&self) -> Result<File> {
        let path = self.0.join("lock");
        let file =
            File::create(&path).with_context(|| format!("cannot open {}", path.display()))?;

        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => {
                bail!("a daemon is already running in {}", self.0.display())
            }
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("cannot lock {}", path.display()))
            }
        }
    }

    /// Returns the last record that this host published, if it ever has.
    pub fn record(&self) -> Result<Option<Record>> {
        let path = self.record_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let record = Record::decode(&bytes)
            .with_context(|| format!("{} does not hold a valid record", path.display()))?;

        Ok(Some(record))
    }

    /// Replaces this host's record. A crash at any point leaves either the old
    /// record or the new one, and once this returns, the new one.
    pub fn save(&self, record: &Record) -> Result<()> {
        let path = self.record_path();
        let draft = path.with_extension("new");
        let write = || {
            let mut file = File::create(&draft)?;
            file.write_all(record.as_bytes())?;
            file.sync_all()?;
            fs::rename(&draft, &path)
        };
        write().with_context(|| format!("cannot write {}", path.display()))?;
        self.sync_directory()
    }

    /// Opens the socket that local commands use. Only the daemon that holds
    /// the lock may call this, so a socket already here is a dead daemon's.
    pub fn listen(&self) -> Result<UnixListener> {
        let path = self.socket_path();

        match fs::remove_file(&path) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("cannot replace {}", path.display()));
            }
            _ => {}
        }
        UnixListener::bind(&path).with_context(|| format!("cannot listen on {}", path.display()))
    }

    pub async fn connect(&self) -> Result<UnixStream> {
        let path = self.socket_path();
        UnixStream::connect(&path)
            .await
            .with_context(|| format!("no daemon is running on {}", path.display()))
    }

    /// Makes the names of new files in the directory survive a power cut.
    fn sync_directory(&self) -> Result<()> {
        File::open(&self.0)
            .and_then(|dir| dir.sync_all())
            .with_context(|| format!("cannot sync {}", self.0.display()))
    }

    // Each key's file name records its algorithm, so that others can be added.
    fn signing_key(&self) -> PathBuf {
        self.0.join("ml-dsa-87.key")
    }

    fn endpoint_key(&self) -> PathBuf {
        self.0.join("ed25519.key")
    }

    fn record_path(&self) -> PathBuf {
        self.0.join("record")
    }

    fn socket_path(&self) -> PathBuf {
        self.0.join("sock")
    }
}

/// Writes 32 random bytes to `path`, unless it exists.
fn create_seed(path: &Path) -> std::io::Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path);

    match file {
        Ok(mut file) => {
            file.write_all(&rand::random::<[u8; 32]>())?;
            file.sync_all()
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn read_seed(path: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(path)
        .with_context(|| format!("cannot read {}; run `band init` first", path.display()))?;

    bytes
        .try_into()
        .ok()
        .with_context(|| format!("{} is not a 32-byte key", path.display()))
}
