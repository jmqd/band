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
    /// Signs records. The hash of its public half is the host's ID.
    pub signing_key: SigningKey,
    /// Opens connections. Its public half is the host's endpoint ID.
    pub endpoint_key: SecretKey,
}

impl Home {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    /// Returns this host's keys, creating them on first use. Once this
    /// returns, they survive a power cut.
    pub fn init(&self) -> Result<Keys> {
        if let Err(e) = DirBuilder::new().mode(0o700).create(&self.0)
            && e.kind() != ErrorKind::AlreadyExists
        {
            return Err(e).with_context(|| format!("cannot create {}", self.0.display()));
        }

        let dir = fs::canonicalize(&self.0)
            .with_context(|| format!("cannot find {}", self.0.display()))?;
        sync_directory(dir.parent().unwrap_or(&dir))?;

        if !self.missing_keys()?.is_empty() {
            // Under the lock, no other call can have made them meanwhile.
            let _lock = self.lock()?;

            for path in self.missing_keys()? {
                self.write(&path, &rand::random::<[u8; 32]>())?;
            }
        }

        // An earlier call may have died just before it did this.
        sync_directory(&self.0)?;

        self.keys()
    }

    fn missing_keys(&self) -> Result<Vec<PathBuf>> {
        let mut missing = vec![];

        for path in [self.signing_key_path(), self.endpoint_key_path()] {
            // Only a clear "no" counts, because creating a key replaces it.
            if !fs::exists(&path).with_context(|| format!("cannot check {}", path.display()))? {
                missing.push(path);
            }
        }

        Ok(missing)
    }

    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys {
            signing_key: SigningKey::from_seed(&read_seed(&self.signing_key_path())?),
            endpoint_key: SecretKey::from_bytes(&read_seed(&self.endpoint_key_path())?),
        })
    }

    /// Takes this directory for one daemon.
    pub fn claim(self) -> Result<ClaimedHome> {
        Ok(ClaimedHome {
            _lock: self.lock()?,
            home: self,
        })
    }

    fn lock(&self) -> Result<File> {
        let path = self.0.join("lock");
        let file =
            File::create(&path).with_context(|| format!("cannot open {}", path.display()))?;

        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => {
                bail!("another band process is using {}", self.0.display())
            }
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("cannot lock {}", path.display()))
            }
        }
    }

    /// Writes a private file whole. After a crash the file is as it was
    /// before or as it is after, and once this returns, as it is after. Only
    /// the holder of the lock may call this, because drafts share a name.
    fn write(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        let draft = path.with_extension("new");
        let write = || {
            let mut file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&draft)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&draft, path)
        };
        write().with_context(|| format!("cannot write {}", path.display()))?;
        sync_directory(&self.0)
    }

    pub async fn connect(&self) -> Result<UnixStream> {
        let path = self.socket_path();
        UnixStream::connect(&path)
            .await
            .with_context(|| format!("cannot reach a daemon at {}", path.display()))
    }

    // Each key's file name records its algorithm, so that others can be added.
    fn signing_key_path(&self) -> PathBuf {
        self.0.join("ml-dsa-87.key")
    }

    fn endpoint_key_path(&self) -> PathBuf {
        self.0.join("ed25519.key")
    }

    fn record_path(&self) -> PathBuf {
        self.0.join("record")
    }

    fn socket_path(&self) -> PathBuf {
        self.0.join("sock")
    }
}

/// A home that no other daemon can use until this is dropped. Two daemons that
/// shared one would each publish under the same sequence numbers.
pub struct ClaimedHome {
    home: Home,
    _lock: File,
}

impl ClaimedHome {
    /// Returns the last record that this host published, if it ever has.
    pub fn record(&self) -> Result<Option<Record>> {
        // A daemon that died while saving may have left a record that a power
        // cut could still undo. Nobody may see it before that is settled.
        sync_directory(&self.home.0)?;
        let path = self.home.record_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let record = Record::decode(&bytes)
            .with_context(|| format!("{} does not hold a valid record", path.display()))?;

        Ok(Some(record))
    }

    /// Replaces this host's record for good.
    pub fn save(&self, record: &Record) -> Result<()> {
        self.home.write(&self.home.record_path(), record.as_bytes())
    }

    /// Opens the socket that local commands use. No other daemon is running
    /// here, so a socket already in place is a dead one's.
    pub fn listen(&self) -> Result<UnixListener> {
        let path = self.home.socket_path();

        if let Err(e) = fs::remove_file(&path)
            && e.kind() != ErrorKind::NotFound
        {
            return Err(e).with_context(|| format!("cannot replace {}", path.display()));
        }

        UnixListener::bind(&path).with_context(|| format!("cannot listen on {}", path.display()))
    }
}

/// Makes the names of new files in a directory survive a power cut.
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("cannot sync {}", path.display()))
}

fn read_seed(path: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(path)
        .with_context(|| format!("cannot read {}; run `band init` first", path.display()))?;

    bytes
        .try_into()
        .ok()
        .with_context(|| format!("{} is not a 32-byte key", path.display()))
}
