//! Answers the commands that come from this machine, over the daemon's socket.
//!
//! A command is a line that names it, then its input up to the end of the
//! stream. The answer ends with a line that starts with `done` or `error`. Only
//! `watch` has no end: it goes on until whoever sent it hangs up.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use anyhow::{Error, Result, anyhow, ensure};
use band_core::{clock::WallTime, payload::Payload, registry::MemberView};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, split},
    task::JoinSet,
};

use crate::{
    daemon::{Daemon, printable},
    effects::{Commands, Platform, Tasks, Timer},
};

type Stream<P> = <<P as Platform>::Commands as Commands>::Stream;

pub(crate) async fn serve<P: Platform>(daemon: &Arc<Daemon<P>>) -> ! {
    loop {
        let stream = match daemon.commands().accept().await {
            Ok(stream) => stream,
            Err(e) => {
                daemon.log(format_args!("cannot accept a local command: {e}"));
                // Most likely too many files are open, which may pass.
                daemon.timer().sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        let handler = daemon.clone();
        daemon.tasks().spawn(async move {
            if let Err(e) = answer(&handler, stream).await {
                handler.log(format_args!("cannot answer a local command: {e:#}"));
            }
        });
    }
}

async fn answer<P: Platform>(daemon: &Arc<Daemon<P>>, stream: Stream<P>) -> Result<()> {
    let (read, mut write) = split(stream);
    let mut read = BufReader::new(read);
    let (mut name, mut input) = (String::new(), vec![]);
    read.read_line(&mut name).await?;

    if name.trim_end() == "watch" {
        return tokio::select! {
            biased;
            result = watch(daemon, &mut write) => result,
            // This ends when the other end hangs up.
            _ = read.read_to_end(&mut input) => Ok(()),
        };
    }

    read.read_to_end(&mut input).await?;

    let answer = match name.trim_end() {
        "rollcall" => call_roll(daemon, &mut write).await,
        "announce" => match Payload::new(input) {
            Ok(payload) => {
                let announcer = daemon.clone();
                let announced = daemon.tasks().block(move || announcer.announce(payload));
                announced.await?.map(|time| time.to_string())
            }
            Err(e) => Err(e.into()),
        },
        "members" => {
            write.write_all(list_members(daemon).as_bytes()).await?;
            Ok(String::new())
        }
        other => Err(anyhow!("this daemon does not know the command {other:?}")),
    };
    let last = match answer {
        Ok(result) => format!("done {result}\n"),
        Err(e) => format!("error {}\n", one_line(&e)),
    };
    write.write_all(last.as_bytes()).await?;
    Ok(())
}

/// One line for each member.
fn list_members<P: Platform>(daemon: &Daemon<P>) -> String {
    let now = daemon.known().now();
    let known = daemon.known().read();
    let lines = known.iter().map(|(id, member)| {
        let (liveness, record) = (member.liveness, record_of(&member));
        format!("{id} {liveness} {} {record}\n", heard_ago(&member, now))
    });

    lines.collect()
}

/// Writes the same lines, and then again each one that says something new. How
/// long ago a member was heard changes all the time, so that alone is not new.
/// Whoever reads too slowly misses what did not last.
async fn watch<P: Platform>(
    daemon: &Daemon<P>,
    write: &mut (impl AsyncWriteExt + Unpin),
) -> Result<()> {
    let mut known = daemon.known().follow();
    let mut written = BTreeMap::new();

    loop {
        let mut lines = String::new();
        let now = daemon.known().now();

        for (id, member) in known.borrow_and_update().iter() {
            let news = (member.liveness, record_of(&member));

            if written.get(id) != Some(&news) {
                let (liveness, record) = &news;
                let heard = heard_ago(&member, now);
                lines += &format!("{id} {liveness} {heard} {record}\n");
                written.insert(*id, news);
            }
        }

        write.write_all(lines.as_bytes()).await?;
        known.changed().await?;
    }
}

fn heard_ago(member: &MemberView<'_>, now: WallTime) -> String {
    let heard = member.last_heard.map(|heard| now.since(heard).to_string());
    heard.unwrap_or_else(|| "-".to_owned())
}

/// A payload prints escaped, so no host can forge another's line.
fn record_of(member: &MemberView<'_>) -> String {
    let record = member
        .announcement
        .map(|announcement| format!("{} {}", announcement.time(), announcement.payload()));

    record.unwrap_or_else(|| "-".to_owned())
}

/// Pings every member and writes a line for each. Fails unless all answer.
async fn call_roll<P: Platform>(
    daemon: &Arc<Daemon<P>>,
    write: &mut (impl AsyncWriteExt + Unpin),
) -> Result<String> {
    let mut round = JoinSet::new();
    let mut answered = 0;

    for &member in daemon.members().iter() {
        if member.id == daemon.id() {
            answered += 1;
            let line = format!("{} this host\n", member.id);
            write.write_all(line.as_bytes()).await?;
            continue;
        }

        let caller = daemon.clone();
        let ping = async move { (member.id, caller.ping(&member).await) };
        daemon.tasks().spawn_in(&mut round, ping);
    }

    while let Some(finished) = round.join_next().await {
        let (id, result) = finished?;
        let line = match result {
            Ok(took) => {
                answered += 1;
                format!("{id} answered {:.2} ms\n", took.as_secs_f64() * 1e3)
            }
            Err(e) => format!("{id} unanswered {}\n", one_line(&e)),
        };
        write.write_all(line.as_bytes()).await?;
    }

    let members = daemon.members().iter().len();
    let tally = format!("{answered} of {members} members answered");
    ensure!(answered == members, "{tally}");
    Ok(tally)
}

/// Keeps an error to one line, because answers go by lines. It can quote bytes
/// that a stranger sent.
fn one_line(e: &Error) -> String {
    printable(format_args!("{e:#}"))
}
