//! What a daemon needs from the machine that it runs on.
//!
//! A daemon reaches the world only through this, and leaves its timers to
//! Tokio. A simulator can then stand in for the machine, with a network that
//! breaks on command and a clock that jumps ahead whenever nothing is left to
//! do. Runs of whole bands take moments there, and repeat exactly.

use std::{fmt, future::Future};

use anyhow::Result;
use band_core::{identity::HostId, record::Announcement};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::members::Member;

/// What a call is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Ping,
    Sync,
    News,
}

pub trait Platform: Send + Sync + 'static {
    type Call: Call;

    /// Calls a member. This can take for ever, so whoever dials sets a limit.
    fn dial(
        &self,
        member: &Member,
        protocol: Protocol,
    ) -> impl Future<Output = Result<Self::Call>> + Send;

    /// Waits for the next member to call. `None` once no more can.
    fn accept(&self) -> impl Future<Output = Option<Caller<Self::Call>>> + Send;

    /// Replaces this host's last announcement. Once this returns, the new one
    /// survives a power cut.
    fn save(&self, announcement: &Announcement) -> Result<()>;

    /// Tells whoever runs this host something.
    fn log(&self, line: fmt::Arguments<'_>);

    /// Every task of the daemon runs inside this, so that a simulator can hold
    /// them all still at once.
    fn wrap<T: Send + 'static>(
        &self,
        task: impl Future<Output = T> + Send + 'static,
    ) -> impl Future<Output = T> + Send + 'static {
        task
    }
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
