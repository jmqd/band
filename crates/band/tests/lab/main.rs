//! Runs whole bands of real daemons on a network of their own, and does to
//! them what real networks and machines do.
//!
//! These need root on Linux and the bands from `lab/bands.nix`, both of which
//! `scripts/check.sh lab` provides, so a plain `cargo test` skips them.

#[path = "../common/mod.rs"]
mod common;
mod network;

use common::Host;
use network::{Lab, Machine, split};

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
