use std::{
    fs::{self, DirBuilder, File, OpenOptions, TryLockError},
    io::{self, ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use band_core::{Kind, Record, WorkingKey};
use iroh::SecretKey;
use tokio::net::{UnixListener, UnixStream};

/// The directory that holds one host's private state.
pub struct Home(PathBuf);

/// The private keys that a host keeps.
pub struct Keys {
    /// Signs records. The hash of its public half is the host's ID.
    pub working_key: WorkingKey,
    /// Opens connections. Its public half is the host's endpoint ID.
    pub endpoint_key: SecretKey,
}

impl Home {
    pub fn new(dir: PathBuf) -> Self {
        Self(dir)
    }

    /// Returns this host's keys, creating them on first use. Once this
    /// returns, they survive a power cut.
    pub fn keygen(&self) -> Result<Keys> {
        if let Err(e) = DirBuilder::new().mode(0o700).create(&self.0)
            && e.kind() != ErrorKind::AlreadyExists
        {
            return Err(e).with_context(|| format!("cannot create {}", self.0.display()));
        }

        if !self.missing_keys()?.is_empty() {
            match flush_directory(&self.0.join("..")) {
                // Then this user cannot have made the directory, and whoever
                // did has seen to it.
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
                result => result.with_context(|| self.cannot_flush())?,
            }

            // Under the lock, no other call can have made them meanwhile.
            let home = self.lock()?;

            for path in self.missing_keys()? {
                home.write(&path, &rand::random::<[u8; 32]>())?;
            }
        }

        // An earlier call may have died just before it did this.
        flush_directory(&self.0).with_context(|| self.cannot_flush())?;
        self.keys()
    }

    fn missing_keys(&self) -> Result<Vec<PathBuf>> {
        let mut missing = vec![];

        for path in [self.working_key_path(), self.endpoint_key_path()] {
            // Only a clear "no" counts, because creating a key replaces it.
            if !fs::exists(&path).with_context(|| format!("cannot check {}", path.display()))? {
                missing.push(path);
            }
        }

        Ok(missing)
    }

    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys {
            working_key: WorkingKey::from_seed(&read_seed(&self.working_key_path())?),
            endpoint_key: SecretKey::from_bytes(&read_seed(&self.endpoint_key_path())?),
        })
    }

    /// Locks this directory until the result is dropped or the process ends.
    pub fn lock(&self) -> Result<LockedHome> {
        let path = self.0.join("lock");
        let file =
            File::create(&path).with_context(|| format!("cannot open {}", path.display()))?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                bail!("another band process is using {}", self.0.display())
            }
            Err(TryLockError::Error(e)) => {
                return Err(e).with_context(|| format!("cannot lock {}", path.display()));
            }
        }

        // Whoever held the lock before may have died while saving, and left a
        // file that a power cut could still undo. Settle that before anyone
        // sees it.
        flush_directory(&self.0).with_context(|| self.cannot_flush())?;

        Ok(LockedHome {
            home: Self(self.0.clone()),
            _lock: file,
        })
    }

    pub async fn connect(&self) -> Result<UnixStream> {
        let path = self.socket_path();
        UnixStream::connect(&path)
            .await
            .with_context(|| format!("cannot reach a daemon at {}", path.display()))
    }

    fn cannot_flush(&self) -> String {
        format!("cannot flush {} to disk", self.0.display())
    }

    // Each key's file name records its algorithm, so that others can be added.
    fn working_key_path(&self) -> PathBuf {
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

/// A home that no other process can lock. Two daemons that shared one would
/// each announce under the same sequence numbers.
pub struct LockedHome {
    home: Home,
    _lock: File,
}

impl LockedHome {
    /// Returns the last record that this host announced, if it ever has.
    pub fn record(&self) -> Result<Option<Record>> {
        let path = self.home.record_path();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let record = Record::decode(&bytes)
            .with_context(|| format!("{} does not hold a valid record", path.display()))?;
        ensure!(
            record.kind() == Kind::Announcement,
            "{} holds the start of a session, not an announcement",
            path.display()
        );

        Ok(Some(record))
    }

    /// Replaces this host's record for good.
    pub fn save(&self, record: &Record) -> Result<()> {
        self.write(&self.home.record_path(), record.as_bytes())
    }

    /// Writes a private file whole. After a crash the file is as it was before
    /// or as it is after, and once this returns, as it is after.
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
            fs::rename(&draft, path)?;
            flush_directory(&self.home.0)
        };

        write().with_context(|| format!("cannot write {}", path.display()))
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
fn flush_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn read_seed(path: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(path)
        .with_context(|| format!("cannot read {}; run `band keygen` first", path.display()))?;

    bytes
        .try_into()
        .ok()
        .with_context(|| format!("{} is not a 32-byte key", path.display()))
}
