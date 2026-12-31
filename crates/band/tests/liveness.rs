//! Who the daemons think is up. The simulator has the rest of this, and all
//! that depends on time.

mod common;

use std::{fs, net::SocketAddr, path::Path, sync::Arc};

use common::{Host, Running, hosts, members, stderr};
use tempfile::TempDir;

/// So long that no test sees a regular sync or a second beat.
const NEVER: &str = "3600";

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

/// The same host at another address, with a home of its own.
fn copy_of(host: &Host, address: SocketAddr, home: &Path) -> Host {
    fs::create_dir(home).expect("the home is new");

    for key in ["ml-dsa-87.key", "ed25519.key"] {
        fs::copy(host.home.join(key), home.join(key)).expect("the host has keys");
    }

    Host::new(home.to_owned(), address)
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

    let log = Arc::default();
    let _witness = Running::start(&mut witness.daemon_every(NEVER, &real));
    let _host = Running::start_logged(&mut host.daemon_every(NEVER, &real), &log);
    Running::start(&mut copy.daemon_every(NEVER, &other)).stops();
    // This makes it sync with the witness, which tells it of the other session,
    // unless they have synced since anyway.
    host.announce("still here");
    log.until_says("a later session of this host");
    witness.eventually_sees(&host, "alive");
}

#[test]
fn two_daemons_with_the_same_keys_are_reported() {
    let dir = TempDir::new().unwrap();
    let [host, witness, spare]: [Host; 3] = hosts(&dir);
    let copy = copy_of(&host, spare.address(), &dir.path().join("copy"));

    let real = members(&dir, "members", &[&host, &witness]);
    let other = members(&dir, "other", &[&copy, &witness]);
    let log = Arc::default();
    let _witness = witness.run(&real);
    let _host = Running::start_logged(&mut host.daemon(&real), &log);
    let _copy = copy.run(&other);
    log.until_says("another daemon is running with the same keys");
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
