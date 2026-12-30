//! Who the daemons think is up, and how fast news travels between them.

mod common;

use std::{
    fs::{self, File},
    thread,
    time::{Duration, Instant},
};

use common::{Host, Running, eventually, hosts, members, stderr};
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
    first.publish("hear, hear");
    eventually_all_but_one("the value spreads", others, |host| {
        host.record_of(first) == "1 hear, hear"
    });

    // A host that leaves says so, and one that returns does too.
    running[0].take().unwrap().stops();
    eventually_all_but_one("the farewell spreads", others, |host| {
        host.liveness_of(first) == "left"
    });
    others[0].publish("missed it");
    eventually_all_but_one("the other value spreads", others, |host| {
        host.record_of(&others[0]) == "1 missed it"
    });

    let _back = Running::start(&mut first.daemon_every(NEVER, &members));
    eventually_all_but_one("the return spreads", others, |host| {
        host.liveness_of(first) == "alive"
    });
    // It catches up at once too.
    first.eventually_knows(&others[0], "1 missed it");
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

#[test]
fn two_daemons_with_the_same_keys_are_reported() {
    let dir = TempDir::new().unwrap();
    let [host, witness, spare]: [Host; 3] = hosts(&dir);
    let address = spare.address();
    let copy = Host {
        home: dir.path().join("copy"),
        line: host.line.replace(host.address(), address),
    };
    fs::create_dir(&copy.home).unwrap();

    for key in ["ml-dsa-87.key", "ed25519.key"] {
        fs::copy(host.home.join(key), copy.home.join(key)).unwrap();
    }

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
