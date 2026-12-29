mod daemon;
mod home;
mod members;

use std::{path::PathBuf, process::ExitCode};

use anyhow::{Context, Result, bail};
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
    /// endpoint ID. Add an address to make its line in the members file.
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
    Publish {
        #[command(flatten)]
        home: HomeArg,
        value: String,
    },
    /// Print what the local daemon knows of every member: its ID, then its
    /// record's sequence number and value, or `-` if none has arrived.
    Records(HomeArg),
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Init(HomeArg { home }) => {
            let keys = Home::new(home).init()?;
            println!("{} {}", keys.signing_key.id(), keys.endpoint_key.public());
        }
        Command::Run { home, members } => {
            daemon::run(Home::new(home.home), Members::load(&members)?).await?;
        }
        Command::Ping(home) => {
            let tally = ask(home, "ping", b"").await?;
            let (answered, members) = tally
                .split_once(' ')
                .context("the daemon sent a malformed tally")?;
            println!("{answered} of {members} members answered");

            if answered != members {
                return Ok(ExitCode::FAILURE);
            }
        }
        Command::Publish { home, value } => {
            println!("{}", ask(home, "publish", value.as_bytes()).await?);
        }
        Command::Records(home) => {
            ask(home, "records", b"").await?;
        }
    }

    Ok(ExitCode::SUCCESS)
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
            _ => println!("{line}"),
        }
    }

    bail!("the daemon stopped before it finished")
}
