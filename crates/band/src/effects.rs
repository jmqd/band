//! Every effect that Band has on the world, and the world on Band.
//!
//! Nothing in this crate reads a clock, rolls dice, touches a disk, opens a
//! connection or starts a task by itself. Whatever needs to is given an object
//! for it when it is built, and keeps it. All of them are made in one place,
//! before anything runs: [`machine`](crate::machine) has the real ones, and it
//! alone may reach for the world. Anywhere else, the build rejects each way to do
//! so that `clippy.toml` lists.
//!
//! A test can therefore put a simulated world in their place, with a network
//! that breaks on command, a disk that loses power, and a clock that is wrong
//! or jumps ahead whenever nothing is left to do. There, runs repeat exactly.
//!
//! Two libraries still roll dice of their own: aws-lc when it signs, and iroh
//! for its connections. Nothing that Band decides depends on either.
//!
//! Each effect is a small trait of its own, so that what needs only a clock
//! gets only a clock. `band_core` goes further: it has no effects at all, nor a
//! standard library to get them from, and takes the time and its secrets as
//! plain values.

use std::{fmt, future::Future, io, time::Duration};

use anyhow::Result;
use band_core::{clock::WallTime, identity::HostId};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinSet,
};

use crate::{home::LockedHome, members::Member};

/// Names the kind of world that a daemon lives in. There is no value of it: the
/// compiler builds the daemon once for each kind, with every call direct.
pub trait Platform: Sized + 'static {
    type Clock: Clock;
    type Timer: Timer;
    type Entropy: Entropy;
    type Log: Log;
    type Tasks: Tasks;
    type Directory: Directory;
    type Network: Network;
    type Commands: Commands;
}

/// All that a daemon ever uses of the world. It gets no more once it runs.
pub struct Effects<P: Platform> {
    pub clock: P::Clock,
    pub timer: P::Timer,
    pub entropy: P::Entropy,
    pub log: P::Log,
    pub tasks: P::Tasks,
    pub home: LockedHome<P::Directory>,
    pub network: P::Network,
    pub commands: P::Commands,
}

/// Says what time it is, as people see it. It can be wrong, and it can go back.
pub trait Clock: Clone + Send + Sync + 'static {
    fn now(&self) -> WallTime;
}

/// A clock that stands still.
impl Clock for WallTime {
    fn now(&self) -> WallTime {
        *self
    }
}

/// Measures how long things take, and waits.
pub trait Timer: Clone + Send + Sync + 'static {
    /// How long it is since some moment that never changes. Never goes back.
    fn elapsed(&self) -> Duration;

    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send;
}

/// Makes secrets.
pub trait Entropy: Clone + Send + Sync + 'static {
    /// Returns bytes that nobody can foresee.
    fn secret(&self) -> [u8; 32];
}

/// Tells whoever runs this host something.
pub trait Log: Clone + Send + Sync + 'static {
    /// Holds up nothing, whatever becomes of the line.
    fn line(&self, line: fmt::Arguments<'_>);
}

/// Does several things at once.
pub trait Tasks: Clone + Send + Sync + 'static {
    /// Starts a task that nobody waits for.
    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static);

    /// Starts a task that goes when `set` does.
    fn spawn_in<T: Send + 'static>(
        &self,
        set: &mut JoinSet<T>,
        task: impl Future<Output = T> + Send + 'static,
    );

    /// Does something that holds up its thread, such as writing to a disk.
    fn block<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> impl Future<Output = Result<T>> + Send;
}

/// The directory that one host keeps its files in. It prints as its path.
///
/// Only `flush` makes the name of a file survive a power cut. Without it, any
/// number of the last changes to names may be undone, the latest first.
pub trait Directory: Clone + fmt::Display + Send + Sync + 'static {
    /// Holds the lock until it is dropped or its process ends.
    type Lock: Send + 'static;

    /// Creates the directory for this user alone, unless it is there already.
    fn create(&self) -> io::Result<()>;

    /// Makes the name of the directory itself survive a power cut.
    fn flush_own_name(&self) -> io::Result<()>;

    /// Returns `None` if someone else holds the lock.
    fn lock(&self) -> io::Result<Option<Self::Lock>>;

    fn exists(&self, file: &str) -> io::Result<bool>;

    fn read(&self, file: &str) -> io::Result<Vec<u8>>;

    /// Writes a file whole, for this user alone. Once this returns, what is in
    /// it survives a power cut.
    fn write(&self, file: &str, bytes: &[u8]) -> io::Result<()>;

    /// Gives a file another name, and takes that from whichever file had it.
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;

    fn flush(&self) -> io::Result<()>;
}

/// What a call is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Ping,
    Sync,
    News,
}

/// Connects this host with the other members.
pub trait Network: Send + Sync + 'static {
    type Call: Call;

    /// Calls a member. This can take for ever, so whoever dials sets a limit.
    fn dial(
        &self,
        member: &Member,
        protocol: Protocol,
    ) -> impl Future<Output = Result<Self::Call>> + Send;

    /// Waits for the next member to call. `None` once no more can.
    fn accept(&self) -> impl Future<Output = Option<Caller<Self::Call>>> + Send;
}

/// A member that has called this host.
pub struct Caller<C> {
    pub id: HostId,
    pub protocol: Protocol,
    pub call: C,
}

/// An open line between two members. Dropping it hangs up.
pub trait Call: Send + 'static {
    type Send: AsyncWrite + Unpin + Send;
    type Receive: AsyncRead + Unpin + Send;

    fn streams(&mut self) -> (&mut Self::Send, &mut Self::Receive);

    /// Hangs up because all is said. What is still on its way may be lost.
    fn hang_up(self);

    /// Waits for the other end to hang up.
    fn hung_up(self) -> impl Future<Output = ()> + Send;
}

/// Brings in the commands that people and programs on this machine give.
pub trait Commands: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Send + 'static;

    fn accept(&self) -> impl Future<Output = io::Result<Self::Stream>> + Send;
}
