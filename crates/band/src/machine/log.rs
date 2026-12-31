//! A log on standard error.

use std::{
    fmt,
    io::Write,
    sync::mpsc::{SyncSender, sync_channel},
    thread,
    time::Duration,
};

use crate::{daemon::printable, effects::Log};

/// How long the program waits at the end for its log to be written, so that
/// the lines that say why it stopped are not lost. With the time that a daemon
/// may take to stop, this must stay under Docker's limit of 10 seconds.
const LOG_TIMEOUT: Duration = Duration::from_millis(500);

/// Leads to a thread that writes the log. A log that is closed or full then
/// costs lines, and not the daemon.
#[derive(Clone)]
pub struct StandardError(SyncSender<Entry>);

enum Entry {
    Line(String),
    /// Is answered once every line before it is written.
    Flush(SyncSender<()>),
}

impl StandardError {
    pub(super) fn open() -> Self {
        let (send, entries) = sync_channel(256);
        thread::spawn(move || {
            for entry in entries {
                match entry {
                    Entry::Line(line) => drop(writeln!(std::io::stderr(), "band: {line}")),
                    Entry::Flush(done) => drop(done.try_send(())),
                }
            }
        });

        Self(send)
    }

    /// Waits until the log is written, or does not get written in time.
    pub fn flush(&self) {
        let (done, flushed) = sync_channel(1);

        if self.0.try_send(Entry::Flush(done)).is_ok() {
            let _in_time = flushed.recv_timeout(LOG_TIMEOUT);
        }
    }
}

impl Log for StandardError {
    fn line(&self, line: fmt::Arguments<'_>) {
        drop(self.0.try_send(Entry::Line(printable(line))));
    }
}
