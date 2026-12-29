mod daemon;
mod home;
mod members;

use std::{path::PathBuf, process::ExitCode};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{home::Home, members::Members};

/// Self-organizing hosts over a gossip mesh.
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create this host's key if it has none, and print the host's ID.
    Init {
        /// Directory that holds this host's key and local socket.
        #[arg(long)]
        home: PathBuf,
    },
    /// Run the daemon: answer pings from members, and serve `band ping`.
    Run {
        #[arg(long)]
        home: PathBuf,
        /// File with one `<host ID> <IP:port>` line per member, this host
        /// included. The daemon listens on its own line's address.
        #[arg(long)]
        members: PathBuf,
    },
    /// Ask the local daemon to ping every member. Fails unless all answer.
    Ping {
        #[arg(long)]
        home: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    match Cli::parse().command {
        Command::Init { home } => {
            println!("{}", Home::new(home).init()?.public());
            Ok(ExitCode::SUCCESS)
        }
        Command::Run { home, members } => {
            let members = Members::load(&members)?;
            daemon::run(&Home::new(home), members).await?;
            Ok(ExitCode::SUCCESS)
        }
        Command::Ping { home } => ping(&Home::new(home)).await,
    }
}

async fn ping(home: &Home) -> Result<ExitCode> {
    let mut socket = home.connect().await?;
    socket.write_all(b"ping\n").await?;
    let mut lines = BufReader::new(socket).lines();
    while let Some(line) = lines.next_line().await? {
        let Some(tally) = line.strip_prefix("done ") else {
            println!("{line}");
            continue;
        };
        let (answered, members) = tally
            .split_once(' ')
            .context("the daemon sent a malformed tally")?;
        println!("{answered} of {members} members answered");
        return Ok(if answered == members {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        });
    }
    anyhow::bail!("the daemon stopped before the ping finished")
}
