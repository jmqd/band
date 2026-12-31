//! What one host keeps on its disk, and how that survives a crash.

use std::io::ErrorKind;

use anyhow::{Context, Result, bail};
use band_core::{identity::WorkingKey, record::Announcement};
use iroh::SecretKey;

use crate::effects::{Directory, Entropy};

// Each key's file name records its algorithm, so that others can be added.
const WORKING_KEY: &str = "ml-dsa-87.key";
const ENDPOINT_KEY: &str = "ed25519.key";
const ANNOUNCEMENT: &str = "announcement";

/// The directory that holds one host's private state.
pub struct Home<D> {
    directory: D,
}

/// The private keys that a host keeps.
pub struct Keys {
    /// Signs records. The hash of its public half is the host's ID.
    pub working_key: WorkingKey,
    /// Opens connections. Its public half is the host's endpoint ID.
    pub endpoint_key: SecretKey,
}

impl<D: Directory> Home<D> {
    pub fn new(directory: D) -> Self {
        Self { directory }
    }

    /// Returns this host's keys, creating them on first use. Once this
    /// returns, they survive a power cut.
    pub fn keygen(&self, entropy: &impl Entropy) -> Result<Keys> {
        let directory = &self.directory;
        directory
            .create()
            .with_context(|| format!("cannot create {directory}"))?;

        if !self.missing_keys()?.is_empty() {
            match directory.flush_own_name() {
                // Then this user cannot have made the directory, and whoever
                // did has seen to it.
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {}
                result => result.with_context(|| self.cannot_flush())?,
            }

            // Under the lock, no other call can have made them meanwhile.
            let home = self.lock()?;

            for key in self.missing_keys()? {
                home.replace(key, &entropy.secret())?;
            }
        }

        // An earlier call may have died just before it did this.
        directory.flush().with_context(|| self.cannot_flush())?;
        self.keys()
    }

    fn missing_keys(&self) -> Result<Vec<&'static str>> {
        let directory = &self.directory;
        let mut missing = vec![];

        for key in [WORKING_KEY, ENDPOINT_KEY] {
            // Only a clear "no" counts, because creating a key replaces it.
            if !directory
                .exists(key)
                .with_context(|| format!("cannot check {directory}/{key}"))?
            {
                missing.push(key);
            }
        }

        Ok(missing)
    }

    pub fn keys(&self) -> Result<Keys> {
        Ok(Keys {
            working_key: WorkingKey::from_seed(&self.read_seed(WORKING_KEY)?),
            endpoint_key: SecretKey::from_bytes(&self.read_seed(ENDPOINT_KEY)?),
        })
    }

    fn read_seed(&self, key: &str) -> Result<[u8; 32]> {
        let directory = &self.directory;
        let bytes = directory
            .read(key)
            .with_context(|| format!("cannot read {directory}/{key}; run `band keygen` first"))?;

        bytes
            .try_into()
            .ok()
            .with_context(|| format!("{directory}/{key} is not a 32-byte key"))
    }

    /// Locks this directory until the result is dropped or the process ends.
    pub fn lock(&self) -> Result<LockedHome<D>> {
        let directory = &self.directory;
        let lock = directory
            .lock()
            .with_context(|| format!("cannot lock {directory}"))?;

        let Some(lock) = lock else {
            bail!("another band process is using {directory}");
        };

        // Whoever held the lock before may have died while saving, and left a
        // file that a power cut could still undo. Settle that before anyone
        // sees it.
        directory.flush().with_context(|| self.cannot_flush())?;

        Ok(LockedHome {
            directory: directory.clone(),
            _lock: lock,
        })
    }

    fn cannot_flush(&self) -> String {
        format!("cannot flush {} to disk", self.directory)
    }
}

/// A home that no other process can lock. Two daemons that shared one would
/// each announce for the same host.
pub struct LockedHome<D: Directory> {
    directory: D,
    _lock: D::Lock,
}

impl<D: Directory> LockedHome<D> {
    /// Returns this host's last announcement, if it ever made one.
    pub fn announcement(&self) -> Result<Option<Announcement>> {
        let directory = &self.directory;

        match directory.read(ANNOUNCEMENT) {
            Ok(bytes) => Announcement::decode(bytes).map(Some).with_context(|| {
                format!("{directory}/{ANNOUNCEMENT} does not hold a valid announcement")
            }),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("cannot read {directory}/{ANNOUNCEMENT}")),
        }
    }

    /// Replaces this host's last announcement for good.
    pub fn save(&self, announcement: &Announcement) -> Result<()> {
        self.replace(ANNOUNCEMENT, announcement.as_bytes())
    }

    /// Writes a private file whole. After a crash the file is as it was before
    /// or as it is after, and once this returns, as it is after.
    fn replace(&self, file: &str, bytes: &[u8]) -> Result<()> {
        let directory = &self.directory;
        let draft = format!("{file}.new");
        let write = || {
            directory.write(&draft, bytes)?;
            directory.rename(&draft, file)?;
            directory.flush()
        };

        write().with_context(|| format!("cannot write {directory}/{file}"))
    }
}
