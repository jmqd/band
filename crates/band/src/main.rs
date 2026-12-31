//! Reads the command line, and builds everything that touches the world.

#![deny(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "what touches the world is passed in: see clippy.toml"
)]

use std::{io::Write, path::PathBuf};

use anyhow::{Result, bail};
use band::{
    home::Home,
    machine::{Folder, Machine},
};
use band_core::interval::Interval;
use clap::{Args, Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWriteExt, BufReader};

/// Self-organizing hosts over a gossip mesh.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct HomeArg {
    /// Directory that holds this host's keys, announcement and local socket.
    #[arg(long)]
    home: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Create this host's keys if it has none, and print its host ID and
    /// endpoint ID. Add an address to make its line in the members file. The
    /// directory that will hold the home must exist.
    Keygen(HomeArg),
    /// Run the daemon in the foreground. The commands below need it.
    Daemon {
        #[command(flatten)]
        home: HomeArg,
        /// File with one `<host ID> <endpoint ID> <IP:port>` line per member,
        /// this host included. The daemon listens on its own line's address.
        #[arg(long)]
        members: PathBuf,
        /// How often to sync with another member and show that this host is
        /// up, from 0.1 to 3600. News does not wait for this. Hosts may
        /// differ. One that is quiet for six times as long, by its own interval
        /// or the observer's, whichever is longer, is dialed, and is silent if
        /// it does not answer.
        #[arg(long, value_name = "SECONDS", default_value = "30")]
        sync_every: Interval,
    },
    /// Call every member directly and print who answers. Fails unless all do.
    Rollcall(HomeArg),
    /// Replace what this host says about itself, and print the time that goes
    /// with it. The other members learn of it by gossip.
    ///
    /// The latest time wins, so a host restored from a backup can announce at
    /// once if its clock is right. If it is behind, wait until `band members`
    /// shows this host's last announcement, or the band may ignore a new one.
    Announce {
        #[command(flatten)]
        home: HomeArg,
        payload: String,
    },
    /// List what the local daemon knows of every member, one per line.
    ///
    /// First comes its ID, and then `alive`, `silent`, `stopped` or `unknown`.
    /// Hosts judge for themselves who is alive, and can be wrong.
    ///
    /// Next is how long ago this daemon last had proof that the member was up,
    /// such as `4m`, or `-` if it has had none since it started.
    ///
    /// Last are the time and payload of the member's last announcement, or `-`
    /// if none has arrived. That time is by the member's own clock.
    Members(HomeArg),
    /// List every member as `members` does, and then again each one that comes,
    /// goes or announces something, until the daemon stops.
    Watch(HomeArg),
}

#[expect(
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "this is where the parts of the world are built and passed in"
)]
fn main() -> Result<()> {
    let command = Cli::parse().command;
    let runtime = tokio::runtime::Runtime::new()?;
    // From here on, whatever touches the world does it through one of these.
    let machine = Machine::new(runtime.handle().clone());
    let result = runtime.block_on(run(command, &machine, &mut std::io::stdout()));
    machine.log.flush();
    // Do not wait for an announcement that is stuck on a dead disk. Cutting it
    // off is no worse than a crash, which saving a record survives.
    runtime.shutdown_background();
    result
}

async fn run(command: Command, machine: &Machine, out: &mut impl Write) -> Result<()> {
    let directory = |HomeArg { home }| machine.directory(home);

    match command {
        Command::Keygen(home) => {
            let keys = Home::new(directory(home)).keygen(&machine.entropy)?;
            writeln!(
                out,
                "{} {}",
                keys.working_key.id(),
                keys.endpoint_key.public()
            )?;
        }
        Command::Daemon {
            home,
            members,
            sync_every,
        } => {
            let members = machine.members(&members)?;
            machine
                .run_daemon(directory(home), members, sync_every, out)
                .await?;
        }
        Command::Rollcall(home) => {
            let tally = ask(&directory(home), "rollcall", b"", out).await?;
            writeln!(out, "{tally}")?;
        }
        Command::Announce { home, payload } => {
            let time = ask(&directory(home), "announce", payload.as_bytes(), out).await?;
            writeln!(out, "{time}")?;
        }
        Command::Members(home) => {
            ask(&directory(home), "members", b"", out).await?;
        }
        Command::Watch(home) => {
            let mut socket = directory(home).connect().await?;
            socket.write_all(b"watch\n").await?;
            answer(&mut socket, out).await?;
        }
    }

    Ok(())
}

/// Runs a command in the local daemon, and returns what it says once done.
async fn ask(
    directory: &Folder,
    command: &str,
    input: &[u8],
    out: &mut impl Write,
) -> Result<String> {
    let mut socket = directory.connect().await?;
    let request = [command.as_bytes(), b"\n", input].concat();
    socket.write_all(&request).await?;
    socket.shutdown().await?;
    answer(&mut socket, out).await
}

/// Writes each line of an answer to `out` except the last, and returns what the
/// last one says after `done`.
async fn answer(socket: &mut (impl AsyncRead + Unpin), out: &mut impl Write) -> Result<String> {
    let mut lines = BufReader::new(socket).lines();

    while let Some(line) = lines.next_line().await? {
        match line.split_once(' ') {
            Some(("done", result)) => return Ok(result.to_owned()),
            Some(("error", e)) => bail!("{e}"),
            // Unlike `println!`, does not panic when the reader has gone.
            _ => writeln!(out, "{line}")?,
        }
    }

    bail!("the daemon stopped before it finished")
}
