mod daemon;
mod home;
mod members;

use std::{io::Write, path::PathBuf};

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{home::Home, members::Members};

/// Self-organizing hosts over a gossip mesh.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct HomeArg {
    /// Directory that holds this host's keys, record and local socket.
    #[arg(long)]
    home: PathBuf,
}

#[derive(Subcommand)]
enum Command {
    /// Create this host's keys if it has none, and print its host ID and
    /// endpoint ID. Add an address to make its line in the members file. The
    /// directory that will hold the home must exist.
    Init(HomeArg),
    /// Run the daemon.
    Run {
        #[command(flatten)]
        home: HomeArg,
        /// File with one `<host ID> <endpoint ID> <IP:port>` line per member,
        /// this host included. The daemon listens on its own line's address.
        #[arg(long)]
        members: PathBuf,
    },
    /// Ask the local daemon to ping every member. Fails unless all answer.
    Ping(HomeArg),
    /// Replace what this host says about itself, and print the new record's
    /// sequence number. The other members learn of it by gossip.
    ///
    /// After restoring the home from a backup, wait until `band records` shows
    /// this host's latest record. Until then the band may discard a new one.
    Publish {
        #[command(flatten)]
        home: HomeArg,
        value: String,
    },
    /// Print what the local daemon knows of every member: its ID, then its
    /// record's sequence number and value, or `-` if none has arrived.
    Records(HomeArg),
}

fn main() -> Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(run(Cli::parse().command));
    // Do not wait for a publish that is stuck on a dead disk. Cutting it off
    // is no worse than a crash, which saving a record survives.
    runtime.shutdown_background();
    result
}

async fn run(command: Command) -> Result<()> {
    let mut out = std::io::stdout();

    match command {
        Command::Init(HomeArg { home }) => {
            let keys = Home::new(home).init()?;
            writeln!(
                out,
                "{} {}",
                keys.working_key.id(),
                keys.endpoint_key.public()
            )?;
        }
        Command::Run { home, members } => {
            daemon::run(Home::new(home.home), Members::load(&members)?).await?;
        }
        Command::Ping(home) => writeln!(out, "{}", ask(home, "ping", b"").await?)?,
        Command::Publish { home, value } => {
            writeln!(out, "{}", ask(home, "publish", value.as_bytes()).await?)?;
        }
        Command::Records(home) => drop(ask(home, "records", b"").await?),
    }

    Ok(())
}

/// Runs a command in the local daemon. Prints each line of its answer except
/// the last, and returns what the last one says after `done`.
async fn ask(HomeArg { home }: HomeArg, command: &str, input: &[u8]) -> Result<String> {
    let mut socket = Home::new(home).connect().await?;
    let request = [command.as_bytes(), b"\n", input].concat();
    socket.write_all(&request).await?;
    socket.shutdown().await?;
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
