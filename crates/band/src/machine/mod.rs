//! The real world: this machine, its clocks, its disk and its network.
//!
//! This is the only part of Band that may reach for any of them. It makes one
//! object for each when the program starts, and hands them out from there.

#![expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "someone has to touch the world, and this is where"
)]

mod directory;
mod log;
mod network;

use std::{
    fs,
    future::Future,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use band_core::{clock::WallTime, interval::Interval};
use tokio::{
    runtime::Handle,
    signal::unix::{SignalKind, signal},
    task::JoinSet,
    time::Instant,
};

pub use self::{directory::Folder, log::StandardError};
use self::{directory::Socket, network::Iroh};
use crate::{
    daemon::{Daemon, Options},
    effects::{Clock, Effects, Entropy, Platform, Tasks, Timer},
    home::{Home, Keys},
    members::Members,
};

/// What the program is given of the world, once, when it starts.
pub struct Machine {
    pub clock: SystemClock,
    pub timer: SystemTimer,
    pub entropy: SystemEntropy,
    pub log: StandardError,
    pub tasks: Threads,
}

impl Platform for Machine {
    type Clock = SystemClock;
    type Timer = SystemTimer;
    type Entropy = SystemEntropy;
    type Log = StandardError;
    type Tasks = Threads;
    type Directory = Folder;
    type Network = Iroh;
    type Commands = Socket;
}

#[derive(Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> WallTime {
        wall_time(SystemTime::now())
    }
}

/// A clock set before 1970 reads 1970.
fn wall_time(time: SystemTime) -> WallTime {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    WallTime::from_millis(u64::try_from(since.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Clone, Copy)]
pub struct SystemTimer {
    start: Instant,
}

impl Timer for SystemTimer {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send {
        tokio::time::sleep(time)
    }
}

#[derive(Clone, Copy)]
pub struct SystemEntropy;

impl Entropy for SystemEntropy {
    fn secret(&self) -> [u8; 32] {
        rand::random()
    }
}

/// Tokio's threads.
#[derive(Clone)]
pub struct Threads(Handle);

impl Tasks for Threads {
    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.0.spawn(task);
    }

    fn spawn_in<T: Send + 'static>(
        &self,
        set: &mut JoinSet<T>,
        task: impl Future<Output = T> + Send + 'static,
    ) {
        set.spawn_on(task, &self.0);
    }

    async fn block<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        Ok(self.0.spawn_blocking(work).await?)
    }
}

impl Machine {
    /// Tasks will run on the runtime that `runtime` belongs to.
    pub fn new(runtime: Handle) -> Self {
        Self {
            clock: SystemClock,
            timer: SystemTimer {
                start: Instant::now(),
            },
            entropy: SystemEntropy,
            log: StandardError::open(),
            tasks: Threads(runtime),
        }
    }

    pub fn directory(&self, path: PathBuf) -> Folder {
        Folder::new(path)
    }

    pub fn members(&self, file: &Path) -> Result<Members> {
        let name = file.display().to_string();
        let text = fs::read_to_string(file).with_context(|| format!("cannot read {name}"))?;
        Members::parse(&text, &name)
    }

    /// Runs a daemon until the process is told to stop.
    pub async fn run_daemon(
        &self,
        directory: Folder,
        members: Members,
        sync_every: Interval,
        out: &mut impl Write,
    ) -> Result<()> {
        let home = Home::new(directory.clone());
        let Keys {
            working_key,
            endpoint_key,
        } = home.keys()?;
        let home = home.lock()?;
        let id = working_key.id();
        let address = members
            .get(&id)
            .with_context(|| format!("this host, {id}, is not in the members file"))?
            .address;
        ensure!(
            members.by_endpoint_id(&endpoint_key.public()).map(|m| m.id) == Some(id),
            "the members file lists another endpoint for this host, whose own is {}",
            endpoint_key.public()
        );
        let members = Arc::new(members);

        let mut terminate = signal(SignalKind::terminate())?;
        let stop = async {
            tokio::select! {
                biased;
                result = tokio::signal::ctrl_c() => result.map_err(Into::into),
                _ = terminate.recv() => Ok(()),
            }
        };
        let network = Iroh::open(self, endpoint_key, address, members.clone()).await?;
        let closer = network.closer();
        let effects = Effects::<Self> {
            clock: self.clock,
            timer: self.timer,
            entropy: self.entropy,
            log: self.log.clone(),
            tasks: self.tasks.clone(),
            home,
            network,
            commands: directory.listen()?,
        };
        let options = Options {
            working_key,
            members,
            sync_every,
        };

        let daemon = Daemon::new(effects, options)?;
        writeln!(out, "ready {id} {address}")?;
        let result = daemon.run(stop).await;
        closer.close().await;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_set_before_1970_reads_1970() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(wall_time(before), WallTime::from_millis(0));
        let after = UNIX_EPOCH + Duration::from_millis(1500);
        assert_eq!(wall_time(after), WallTime::from_millis(1500));
    }
}
