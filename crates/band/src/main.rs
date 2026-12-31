use std::{io::Write, path::PathBuf};

use anyhow::{Result, bail};
use band::{home::Home, machine, members::Members};
use band_core::interval::Interval;
use clap::{Args, Parser, Subcommand};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
};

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

fn main() -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run(Cli::parse().command));
    // Do not wait for an announcement that is stuck on a dead disk. Cutting it
    // off is no worse than a crash, which saving a record survives.
    runtime.shutdown_background();
    result
}

async fn run(command: Command) -> Result<()> {
    let mut out = std::io::stdout();

    match command {
        Command::Keygen(HomeArg { home }) => {
            let keys = Home::new(home).keygen()?;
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
            let members = Members::load(&members)?;
            let result = machine::run(Home::new(home.home), members, sync_every).await;
            machine::flush_log();
            result?;
        }
        Command::Rollcall(home) => {
            writeln!(out, "{}", ask(home, "rollcall", b"").await?)?;
        }
        Command::Announce { home, payload } => {
            writeln!(out, "{}", ask(home, "announce", payload.as_bytes()).await?)?;
        }
        Command::Members(home) => drop(ask(home, "members", b"").await?),
        Command::Watch(HomeArg { home }) => {
            let mut socket = Home::new(home).connect().await?;
            socket.write_all(b"watch\n").await?;
            answer(&mut socket).await?;
        }
    }

    Ok(())
}

/// Runs a command in the local daemon, and returns what it says once done.
async fn ask(HomeArg { home }: HomeArg, command: &str, input: &[u8]) -> Result<String> {
    let mut socket = Home::new(home).connect().await?;
    let request = [command.as_bytes(), b"\n", input].concat();
    socket.write_all(&request).await?;
    socket.shutdown().await?;
    answer(&mut socket).await
}

/// Prints each line of an answer except the last, and returns what the last one
/// says after `done`.
async fn answer(socket: &mut UnixStream) -> Result<String> {
    let mut lines = BufReader::new(socket).lines();
    while let Some(line) = lines.next_line().await? {
        match line.split_once(' ') {
            Some(("done", result)) => return Ok(result.to_owned()),
            Some(("error", e)) => bail!("{e}"),
            // Unlike `println!`, does not panic when the reader has gone.
            _ => writeln!(std::io::stdout(), "{line}")?,
        }
    }

    bail!("the daemon stopped before it finished")
}
