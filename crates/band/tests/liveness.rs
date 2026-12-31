//! Who the daemons think is up, and how fast news travels between them.

mod common;

use std::{
    fs::{self, File},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::Result;
use band::sync::{self, exchange, hear_news, lock};
use band_core::{
    identity::HostId,
    liveness::Liveness,
    ping::{PING, PONG},
    registry::Registry,
};
use common::{Host, Running, eventually, hosts, members, stderr};
use iroh::endpoint::Connection;
use tempfile::TempDir;

/// So long that no test sees a regular sync or a second beat.
const NEVER: &str = "3600";

/// News reaches nearly every host at once. One in a hundred times it misses
/// one of a band as small as this, which the regular sync would make up for.
fn eventually_all_but_one(what: &str, hosts: &[Host], holds: impl Fn(&Host) -> bool) {
    eventually(what, || {
        let count = hosts.iter().filter(|host| holds(host)).count();
        (count + 1 >= hosts.len()).then_some(())
    });
}

#[test]
fn news_does_not_wait_for_the_regular_sync() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 7] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let mut running = hosts
        .each_ref()
        .map(|host| Some(Running::start(&mut host.daemon_every(NEVER, &members))));

    let [first, others @ ..] = &hosts;
    first.announce("hear, hear");
    eventually_all_but_one("the payload spreads", others, |host| {
        host.payload_of(first) == "hear, hear"
    });

    // A host that stops says so, and one that returns does too.
    running[0].take().unwrap().stops();
    eventually_all_but_one("the farewell spreads", others, |host| {
        host.liveness_of(first) == "stopped"
    });
    others[0].announce("missed it");
    eventually_all_but_one("the other payload spreads", others, |host| {
        host.payload_of(&others[0]) == "missed it"
    });

    let _back = Running::start(&mut first.daemon_every(NEVER, &members));
    eventually_all_but_one("the return spreads", others, |host| {
        host.liveness_of(first) == "alive"
    });
    // It catches up at once too.
    first.eventually_knows(&others[0], "missed it");
}

#[test]
fn a_host_that_dies_is_found_out_and_welcomed_back() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [_first, _second, third] = hosts.each_ref().map(|host| host.run(&members));

    for (observer, subject) in [(0, 1), (0, 2), (1, 2), (2, 0), (0, 0)] {
        hosts[observer].eventually_sees(&hosts[subject], "alive");
    }

    drop(third);

    for observer in &hosts[..2] {
        observer.eventually_sees(&hosts[2], "silent");
    }

    assert_eq!(hosts[0].liveness_of(&hosts[1]), "alive");

    let _back = hosts[2].run(&members);

    for observer in &hosts {
        observer.eventually_sees(&hosts[2], "alive");
    }
}

/// What the others pass on about a dead host is no proof that it was up while
/// this daemon ran.
#[test]
fn a_host_that_died_before_the_observer_started_shows_as_never_heard() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [observer, witness, dead] = &hosts;
    let [first_run, _witness, dying] = hosts.each_ref().map(|host| host.run(&members));

    dead.announce("last words");
    witness.eventually_knows(dead, "last words");
    observer.eventually_sees(dead, "alive");
    drop(dying);
    observer.eventually_sees(dead, "silent");
    // That took six intervals of a second.
    let heard = observer.heard_of(dead);
    assert!(!["-", "0s", "1s", "2s"].contains(&&*heard), "{heard}");

    drop(first_run);
    let _second_run = observer.run(&members);
    observer.eventually_knows(dead, "last words");
    observer.eventually_sees(dead, "silent");
    assert_eq!(observer.heard_of(dead), "-");
    observer.eventually_sees(witness, "alive");
    assert_ne!(observer.heard_of(witness), "-");
}

/// Its clock puts each session above the last. If it did not, the greater hash
/// would win, and some restart out of several would find itself superseded.
#[test]
fn a_host_that_restarts_opens_a_later_session_at_once() {
    let dir = TempDir::new().unwrap();
    let [host, witness]: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &[&host, &witness]);
    let _witness = witness.run(&members);

    for run in 0..6 {
        let log = dir.path().join(format!("log-{run}"));
        let mut daemon = host.daemon(&members);
        let _running = Running::start(daemon.stderr(File::create(&log).unwrap()));
        // By then the witness has told it of its last session.
        host.eventually_sees(&witness, "alive");
        thread::sleep(Duration::from_millis(1500));
        let log = fs::read_to_string(&log).unwrap();
        assert!(!log.contains("a later session of this host"), "{log}");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Sync,
    News,
    Ping,
}

impl Call {
    fn of(connection: &Connection) -> Self {
        match connection.alpn() {
            sync::ALPN => Self::Sync,
            sync::NEWS_ALPN => Self::News,
            _ => Self::Ping,
        }
    }
}

/// Answers calls to a host in its place, and counts them.
struct StandIn {
    /// How many calls of each kind have come, in the order of `Call`.
    calls: Arc<[AtomicUsize; 3]>,
    /// What it has learned about its one caller.
    registry: Arc<Mutex<Registry>>,
}

impl StandIn {
    /// Hangs up on each call that `serves` rejects, given its kind and how many
    /// of that kind came before.
    async fn start(
        host: &Host,
        caller: &Host,
        serves: impl Fn(Call, usize) -> bool + Send + 'static,
    ) -> Self {
        let endpoint = host.endpoint().await;
        let caller: HostId = caller.id().parse().expect("a host ID");
        let calls = Arc::new([const { AtomicUsize::new(0) }; 3]);
        let registry = Arc::new(Mutex::new(Registry::new([caller])));
        let stand_in = Self {
            calls: calls.clone(),
            registry: registry.clone(),
        };

        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(connection) = incoming.await else {
                    continue;
                };

                let call = Call::of(&connection);

                if serves(call, calls[call as usize].fetch_add(1, Ordering::Relaxed)) {
                    tokio::spawn(serve(connection, registry.clone(), caller));
                } else {
                    connection.close(0u32.into(), b"not now");
                }
            }
        });

        stand_in
    }

    fn count(&self, call: Call) -> usize {
        self.calls[call as usize].load(Ordering::Relaxed)
    }

    fn verdict_on(&self, caller: &HostId) -> Liveness {
        let registry = lock(&self.registry);
        registry.member(caller).expect("its one member").liveness
    }
}

async fn serve(
    connection: Connection,
    registry: Arc<Mutex<Registry>>,
    caller: HostId,
) -> Result<()> {
    let (mut send, mut receive) = connection.accept_bi().await?;

    match Call::of(&connection) {
        Call::Sync => drop(exchange(&registry, &caller, &mut send, &mut receive).await?),
        Call::News => drop(hear_news(&registry, &caller, &mut send, &mut receive).await?),
        Call::Ping => {
            receive.read_exact(&mut [0; PING.len()]).await?;
            send.write_all(&PONG).await?;
        }
    }

    send.finish()?;
    connection.closed().await;
    Ok(())
}

/// Nothing but the answers to its second tries shows that this host is up.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_that_misses_one_ping_of_two_is_alive() {
    let dir = TempDir::new().unwrap();
    let [observer, flaky]: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &[&observer, &flaky]);
    let answers = |call, nth| call == Call::Ping && nth % 2 == 1;
    let _flaky = StandIn::start(&flaky, &observer, answers).await;
    let _observer = Running::start(&mut observer.daemon_every("0.2", &members));

    eventually("the host is seen as alive", || {
        let liveness = observer.liveness_of(&flaky);
        assert_ne!(liveness, "silent");
        (liveness == "alive").then_some(())
    });
    let end = Instant::now() + Duration::from_secs(5);

    while Instant::now() < end {
        assert_eq!(observer.liveness_of(&flaky), "alive");
        thread::sleep(Duration::from_millis(50));
    }
}

/// Each dial costs the host a handshake, and a thousand at once would make them
/// all too slow to succeed.
#[test]
fn many_quiet_hosts_are_not_dialed_all_at_once() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 21] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _observer = Running::start(&mut hosts[0].daemon_every("0.1", &members));
    let silent = || {
        let output = hosts[0].ask("members", &[]);
        common::stdout(&output).matches(" silent ").count()
    };
    let first = eventually("some are silent", || Some(silent()).filter(|n| *n > 0));
    assert!(first < 20, "all were dialed together");
    eventually("all are silent", || (silent() == 20).then_some(()));
}

#[tokio::test(flavor = "multi_thread")]
async fn news_that_reached_nobody_is_told_again_and_then_no_more() {
    let dir = TempDir::new().unwrap();
    let [teller, busy]: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &[&teller, &busy]);
    let is_busy = Arc::new(AtomicBool::new(false));
    let rejects = is_busy.clone();
    // The first call of each kind fails too.
    let answers =
        move |call, nth| call == Call::Ping || nth > 0 && !rejects.load(Ordering::Relaxed);
    let peer = StandIn::start(&busy, &teller, answers).await;
    let _teller = Running::start(&mut teller.daemon_every(NEVER, &members));

    let id: HostId = teller.id().parse().unwrap();
    eventually("the host makes itself known", || {
        (peer.verdict_on(&id) == Liveness::Alive).then_some(())
    });
    // It has now told the other everything, and seen that nothing is missing.
    let quiet_for = |time| {
        let calls = || [Call::Sync, Call::News].map(|call| peer.count(call));
        let before = calls();
        thread::sleep(time);
        calls() == before
    };
    eventually("it leaves the other alone", || {
        quiet_for(Duration::from_secs(3)).then_some(())
    });
    is_busy.store(true, Ordering::Relaxed);
    teller.announce("hear, hear");
    let tried = peer.count(Call::News);
    eventually("it tries more than once", || {
        (peer.count(Call::News) > tried + 1).then_some(())
    });
    is_busy.store(false, Ordering::Relaxed);
    eventually("the news arrives", || {
        let registry = lock(&peer.registry);
        registry.announcement(&id).map(|_| ())
    });
    eventually("it leaves the other alone again", || {
        quiet_for(Duration::from_secs(3)).then_some(())
    });
    assert!(peer.count(Call::News) < 40 && peer.count(Call::Sync) < 40);
}

/// Each piece of news misses a host now and then. With so many at once, that
/// would leave someone without a record if nobody looked for what it missed.
#[test]
fn a_band_that_restarts_all_at_once_needs_no_regular_sync() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 30] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let start = || {
        thread::scope(|scope| {
            let starting = hosts.each_ref().map(|host| {
                scope.spawn(|| Running::start(&mut host.daemon_every(NEVER, &members)))
            });

            starting.map(|host| host.join().unwrap())
        })
    };

    let running = start();
    hosts.iter().for_each(|host| drop(host.announce("hello")));
    drop(running);
    let _running = start();

    for host in &hosts {
        eventually("the host knows every record", || {
            let known = common::stdout(&host.ask("members", &[]));
            (known.matches(" hello\n").count() == hosts.len()).then_some(())
        });
    }
}

/// However large the band, a host starts one sync in each interval.
#[tokio::test(flavor = "multi_thread")]
async fn an_idle_host_syncs_with_one_other_at_a_time() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 6] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [idle, others @ ..] = &hosts;
    let mut peers = vec![];

    for other in others {
        peers.push(StandIn::start(other, idle, |_, _| true).await);
    }

    let syncs = || {
        peers
            .iter()
            .map(|peer| peer.count(Call::Sync))
            .sum::<usize>()
    };
    let _idle = Running::start(&mut idle.daemon_every("0.5", &members));
    // Until the news of its start is out.
    thread::sleep(Duration::from_secs(3));
    let before = syncs();
    thread::sleep(Duration::from_secs(10));
    let count = syncs() - before;
    // Around 20, and 100 if it called every peer in each interval.
    assert!((8..=40).contains(&count), "{count} syncs");
}

/// It cannot know that it is no longer cut off.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_that_finds_everyone_silent_still_says_that_it_stops() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [stopping, other] = &hosts;
    let id: HostId = stopping.id().parse().unwrap();
    let healed = Arc::new(AtomicBool::new(false));
    let serves = healed.clone();
    let peer = StandIn::start(other, stopping, move |_, _| serves.load(Ordering::Relaxed)).await;

    for heals in [false, true] {
        healed.store(false, Ordering::Relaxed);
        let log = dir.path().join("log");
        let mut daemon = stopping.daemon(&members);
        let running = Running::start(daemon.stderr(File::create(&log).unwrap()));
        stopping.eventually_sees(other, "silent");
        healed.store(heals, Ordering::Relaxed);
        running.stops();

        let was_told = peer.verdict_on(&id) == Liveness::Stopped;
        let log = fs::read_to_string(&log).unwrap();
        assert_eq!(was_told, heals, "{log}");
        assert_eq!(log.contains("could not tell"), !heals, "{log}");
    }
}

/// Most of this band is down, so the two hosts that are up sync with each other
/// too rarely to see the other's beats in time. Only by dialing can one tell
/// that the other is up.
#[test]
fn a_quiet_host_that_answers_is_not_called_silent() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 20] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _quiet = Running::start(&mut hosts[1].daemon_every("0.2", &members));
    let _observer = Running::start(&mut hosts[0].daemon_every("0.2", &members));
    hosts[0].eventually_sees(&hosts[1], "alive");
    hosts[0].eventually_sees(&hosts[2], "silent");
    let end = Instant::now() + Duration::from_secs(8);

    while Instant::now() < end {
        assert_eq!(hosts[0].liveness_of(&hosts[1]), "alive");
        thread::sleep(Duration::from_millis(50));
    }
}

/// The same host at another address, with a home of its own.
fn copy_of(host: &Host, address: &str, home: &Path) -> Host {
    fs::create_dir(home).expect("the home is new");

    for key in ["ml-dsa-87.key", "ed25519.key"] {
        fs::copy(host.home.join(key), home.join(key)).expect("the host has keys");
    }

    Host {
        home: home.to_owned(),
        line: host.line.replace(host.address(), address),
    }
}

/// The copy starts later, so it stands for an earlier run of the host whose
/// clock was ahead.
#[test]
fn a_host_whose_session_is_not_the_latest_does_not_wait_to_open_another() {
    let dir = TempDir::new().unwrap();
    let [host, witness, spare]: [Host; 3] = hosts(&dir);
    let copy = copy_of(&host, spare.address(), &dir.path().join("copy"));
    let real = members(&dir, "members", &[&host, &witness]);
    let other = members(&dir, "other", &[&copy, &witness]);

    let log = dir.path().join("log");

    let _witness = Running::start(&mut witness.daemon_every(NEVER, &real));
    let mut daemon = host.daemon_every(NEVER, &real);
    let _host = Running::start(daemon.stderr(File::create(&log).unwrap()));
    Running::start(&mut copy.daemon_every(NEVER, &other)).stops();
    // This makes it sync with the witness, which tells it of the other session,
    // unless they have synced since anyway.
    host.announce("still here");
    eventually("the host learns of the other session", || {
        let log = fs::read_to_string(&log).unwrap();
        log.contains("a later session of this host").then_some(())
    });
    witness.eventually_sees(&host, "alive");
}

#[test]
fn two_daemons_with_the_same_keys_are_reported() {
    let dir = TempDir::new().unwrap();
    let [host, witness, spare]: [Host; 3] = hosts(&dir);
    let copy = copy_of(&host, spare.address(), &dir.path().join("copy"));

    let real = members(&dir, "members", &[&host, &witness]);
    let other = members(&dir, "other", &[&copy, &witness]);
    let log = dir.path().join("log");
    let _witness = witness.run(&real);
    let _host = Running::start(host.daemon(&real).stderr(File::create(&log).unwrap()));
    let _copy = copy.run(&other);

    eventually("the daemon reports the other one", || {
        fs::read_to_string(&log)
            .unwrap()
            .contains("another daemon is running with the same keys")
            .then_some(())
    });
}

#[test]
fn an_interval_that_makes_no_sense_is_refused() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);

    for bad in ["0", "0.09", "3601", "-1", "NaN", "inf", "soon"] {
        let output = host.daemon_every(bad, &members).output().unwrap();
        assert!(!output.status.success(), "{bad}");
        assert!(stderr(&output).contains("--sync-every"), "{output:?}");
    }
}
