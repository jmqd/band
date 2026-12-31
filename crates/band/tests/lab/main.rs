//! Runs whole bands of real daemons on a network of their own, and does to
//! them what real networks and machines do.
//!
//! These need root on Linux and the bands from `lab/bands.nix`, both of which
//! `scripts/check.sh lab` provides, so a plain `cargo test` skips them.

#[path = "../common/mod.rs"]
mod common;
mod network;

use std::{
    collections::BTreeSet,
    env, fs, thread,
    time::{Duration, Instant},
};

use common::{Host, eventually, members, stdout};
use network::{Lab, Machine, Place, Region, bands, cut, split};
use rand::{RngExt, SeedableRng, rngs::StdRng, seq::IndexedRandom};

fn all_know(machines: &[Machine], about: &Host, expected: &str) {
    for machine in machines {
        machine.eventually_knows(about, expected);
    }
}

fn all_see(machines: &[Machine], others: &[Machine], expected: &str) {
    for (a, b) in machines
        .iter()
        .flat_map(|a| others.iter().map(move |b| (a, b)))
    {
        a.eventually_sees(b, expected);
    }
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn regions_that_lose_each_other_carry_on_and_agree_once_they_meet_again() {
    let lab = Lab::start("two-regions");
    let [america, asia] = ["america", "asia"].map(|name| lab.region(name));
    let (here, there) = (&america.machines[..], &asia.machines[..]);

    here[0].announce("before");
    all_know(here, &here[0], "before");
    all_know(there, &here[0], "before");

    let apart = split(america, asia);
    here[0].announce("news from here");
    there[0].announce("news from there");
    all_know(here, &here[0], "news from here");
    all_know(there, &there[0], "news from there");
    all_see(here, there, "silent");
    all_see(there, here, "silent");
    all_see(here, here, "alive");
    all_see(there, there, "alive");

    for (a, b) in here.iter().zip(there) {
        assert_eq!(a.payload_of(&there[0]), "-");
        assert_eq!(b.payload_of(&here[0]), "before");
    }

    drop(apart);

    for side in [here, there] {
        all_know(side, &here[0], "news from here");
        all_know(side, &there[0], "news from there");
        all_see(side, here, "alive");
        all_see(side, there, "alive");
    }
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn news_passes_through_a_host_that_can_reach_both_sides() {
    let lab = Lab::start("chain");
    let [left, middle, right] = ["left", "middle", "right"].map(|name| &lab.region(name).machines);
    left[0].announce("over the wall");
    all_know(right, &left[0], "over the wall");
    all_know(middle, &left[0], "over the wall");
    let rollcall = right[0].ask("rollcall", &[]);
    assert!(
        !rollcall.status.success(),
        "left and right are cut off: {rollcall:?}"
    );
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn a_host_that_is_killed_goes_silent_and_one_that_is_stopped_says_so() {
    let lab = Lab::start("one-region");
    let machines = &lab.region("home").machines;
    let (gone, others) = machines.split_at(2);

    let [killed, stopped] = gone else {
        unreachable!("two are gone")
    };

    all_see(others, gone, "alive");
    killed.kill();
    stopped.stop();

    for host in others {
        host.eventually_sees(stopped, "stopped");
        host.eventually_sees(killed, "silent");
        assert_eq!(host.liveness_of(stopped), "stopped");
    }

    killed.boot();
    stopped.boot();
    all_see(machines, gone, "alive");
}

/// Each start opens a new session. That must not make an announcement from an
/// old backup look newer than what the host announced since.
#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn a_host_restored_from_a_backup_returns_without_undoing_what_it_announced() {
    let lab = Lab::start("one-region");

    let [restored, others @ ..] = &lab.region("home").machines[..] else {
        unreachable!("it has five hosts")
    };

    let saved = restored.home.join("announcement");
    let backup = lab.dir.path().join("backup");
    restored.announce("old");
    fs::copy(&saved, &backup).unwrap();
    restored.announce("new");
    all_know(others, restored, "new");

    let cuts: Vec<_> = others.iter().map(|host| cut(host, restored)).collect();
    fs::copy(&backup, &saved).unwrap();

    for _ in 0..4 {
        restored.kill();
        restored.boot();
        restored.eventually_sees(restored, "alive");
        assert_eq!(restored.payload_of(restored), "old");
    }

    others[0].eventually_sees(restored, "silent");
    drop(cuts);

    for host in lab.machines() {
        host.eventually_sees(restored, "alive");
        host.eventually_knows(restored, "new");
    }
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn a_bad_network_slows_news_but_does_not_stop_it() {
    let lab = Lab::start("one-region");
    let machines = &lab.region("home").machines;
    // The largest payload takes the most packets.
    let largest = "x".repeat(1024);

    for host in machines {
        host.degrade("delay 60ms 40ms loss 20% duplicate 10% reorder 25% corrupt 2%");
    }

    for host in machines {
        host.announce("small");
        host.announce(&largest);
    }

    for host in machines {
        all_know(machines, host, &largest);
    }
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn a_band_killed_all_at_once_recovers() {
    let lab = Lab::start("one-region");
    let machines = &lab.region("home").machines;

    for host in machines {
        host.announce(&host.name);
    }

    machines.iter().for_each(Machine::kill);
    lab.boot();

    for host in machines {
        all_know(machines, host, &host.name);
    }
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn a_host_that_freezes_catches_up_when_it_thaws() {
    let lab = Lab::start("one-region");

    let [frozen, others @ ..] = &lab.region("home").machines[..] else {
        unreachable!("it has five hosts")
    };

    let author = &others[0];

    // It must be up before it can freeze.
    for host in others {
        host.eventually_sees(frozen, "alive");
        frozen.eventually_sees(host, "alive");
    }

    frozen.freeze();
    author.announce("while you slept");
    all_know(others, author, "while you slept");

    for host in others {
        host.eventually_sees(frozen, "silent");
    }

    // Outlast every timeout, so that open connections are gone too.
    thread::sleep(Duration::from_secs(8));

    // It slept for longer than it takes to call a host silent, but it was the
    // one that was silent. Nobody answers it at first, so if it counted the
    // time it slept, it would call the others silent within 6 seconds.
    let cuts: Vec<_> = others.iter().map(|host| cut(host, frozen)).collect();
    frozen.thaw();
    let end = Instant::now() + Duration::from_secs(8);

    while Instant::now() < end {
        for host in others {
            assert_ne!(frozen.liveness_of(host), "silent");
        }

        thread::sleep(Duration::from_millis(100));
    }

    drop(cuts);
    frozen.eventually_knows(author, "while you slept");

    for host in others {
        host.eventually_sees(frozen, "alive");
    }
}

#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn an_impostor_at_a_members_address_is_refused_both_ways() {
    let lab = Lab::start("one-region");

    let [genuine, others @ ..] = &lab.region("home").machines[..] else {
        unreachable!("it has five hosts")
    };

    let first = &others[0];
    genuine.announce("genuine");
    all_know(others, genuine, "genuine");
    genuine.kill();

    // A new machine with its own keys takes over the address.
    let impostor = Host::new(lab.dir.path().join("impostor"), genuine.address());
    let mut fooled: Vec<&Host> = others.iter().map(|host| &**host).collect();
    fooled.push(&impostor);
    let fooled = members(&lab.dir, "fooled", &fooled);
    let _daemon = genuine.run_as(&impostor, &fooled);
    impostor.announce("trust me");

    first.announce("secret");
    all_know(others, first, "secret");
    // Every host tries every other within two rounds of gossip.
    thread::sleep(Duration::from_secs(8));
    assert_eq!(impostor.record_of(first), "-");

    for host in others {
        assert_eq!(host.payload_of(genuine), "genuine");
        assert!(!stdout(&host.ask("members", &[])).contains(impostor.id()));
    }
}

/// Harms every band at random for a while, then heals it and checks that all
/// its hosts agree on the last records confirmed.
///
/// `BAND_LAB_SEED` repeats the same harm in the same order, though real
/// daemons never repeat their timing exactly. `BAND_LAB_STEPS` sets how much.
#[test]
#[ignore = "needs Linux: run scripts/check.sh lab"]
fn every_band_survives_random_harm() {
    let setting = |name| {
        let text = env::var(name).ok()?;
        Some(text.parse().expect("a number"))
    };
    let seed = setting("BAND_LAB_SEED").unwrap_or_else(rand::random);
    let steps = setting("BAND_LAB_STEPS").unwrap_or(100);
    eprintln!("BAND_LAB_SEED={seed} BAND_LAB_STEPS={steps}");

    thread::scope(|scope| {
        for band in bands() {
            scope.spawn(move || survives_random_harm(&band, seed, steps));
        }
    });
}

fn survives_random_harm(band: &str, seed: u64, steps: u64) {
    let lab = Lab::start(band);
    let machines: Vec<&Machine> = lab.machines().collect();
    let regions: Vec<&Region> = lab.regions().collect();
    let mut rng = StdRng::seed_from_u64(seed);
    let mut down = BTreeSet::new();
    let mut frozen = BTreeSet::new();
    let mut cuts = vec![];
    // As `members` shows them, so that a later one sorts after an earlier one.
    let mut confirmed = vec!["-".to_owned(); machines.len()];

    for step in 0..steps {
        let n = rng.random_range(0..machines.len());
        let machine = machines[n];

        let harm = match rng.random_range(0..12) {
            _ if down.remove(&n) => {
                machine.boot();
                "boots".to_owned()
            }
            _ if frozen.remove(&n) => {
                machine.thaw();
                "thaws".to_owned()
            }
            0..5 => {
                let payload = format!("step {step}");
                let record = format!("{} {payload}", machine.announce(&payload));
                assert!(record > confirmed[n], "{record} follows {}", confirmed[n]);
                confirmed[n] = record;
                "announces".to_owned()
            }
            5 => {
                machine.kill();
                down.insert(n);
                "is killed".to_owned()
            }
            6 => {
                machine.stop();
                down.insert(n);
                "stops".to_owned()
            }
            7 => {
                machine.freeze();
                frozen.insert(n);
                "freezes".to_owned()
            }
            8 | 9 => {
                let [from, to]: [&dyn Place; 2] = [(); 2].map(|()| {
                    let region: &dyn Place = *regions.choose(&mut rng).expect("a region");
                    let machine: &dyn Place = *machines.choose(&mut rng).expect("a machine");
                    if rng.random() { region } else { machine }
                });
                cuts.push(cut(from, to));

                format!(
                    "watches a cut from {} to {}",
                    from.addresses(),
                    to.addresses()
                )
            }
            10 => {
                cuts.clear();
                "watches every cut mend".to_owned()
            }
            _ => {
                machine.degrade("delay 30ms 20ms loss 15% reorder 20%");
                "gets a bad network".to_owned()
            }
        };
        eprintln!("{band}, step {step}: {} {harm}", machine.name);
        thread::sleep(Duration::from_millis(rng.random_range(0..400)));
    }

    drop(cuts);
    down.iter().for_each(|&n| machines[n].boot());
    frozen.iter().for_each(|&n| machines[n].thaw());
    machines.iter().for_each(|machine| machine.degrade(""));

    for (author, record) in machines.iter().zip(&confirmed) {
        for host in &machines {
            let (here, there) = (&host.name, &author.name);
            eventually(
                &format!("in {band}, {here} has {record:?} of {there}"),
                || (host.record_of(author) == *record).then_some(()),
            );
            host.eventually_sees(author, "alive");
        }
    }
}
