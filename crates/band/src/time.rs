//! What can be built from a [`Timer`].

use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::effects::Timer;

/// Rounds that come at least `every` apart. The first comes at once.
pub(crate) struct Rounds<'a, T> {
    timer: &'a T,
    every: Duration,
    due: Duration,
}

impl<'a, T: Timer> Rounds<'a, T> {
    pub(crate) fn new(timer: &'a T, every: Duration) -> Self {
        let due = timer.elapsed();
        Self { timer, every, due }
    }

    /// A round that comes late puts off all that follow. A host that was frozen
    /// therefore does not make up for the rounds that it missed.
    pub(crate) async fn next(&mut self) {
        let early = self.due.saturating_sub(self.timer.elapsed());
        self.timer.sleep(early).await;
        self.due = self.timer.elapsed() + self.every;
    }
}

/// Returns `None` if `step` takes longer than `limit`, and drops it then.
pub(crate) async fn at_most<T>(
    timer: &impl Timer,
    limit: Duration,
    step: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        // What is done in time counts, even if the time is up as well.
        biased;
        done = step => Some(done),
        () = timer.sleep(limit) => None,
    }
}

/// Fails if `step` does, or if it takes longer than `limit`. Either way the
/// error says `what` it was.
pub(crate) async fn in_time<T>(
    timer: &impl Timer,
    what: &str,
    limit: Duration,
    step: impl Future<Output = Result<T>>,
) -> Result<T> {
    match at_most(timer, limit, step).await {
        Some(result) => result.with_context(|| format!("{what} failed")),
        None => bail!("{what} took over {limit:?}"),
    }
}
