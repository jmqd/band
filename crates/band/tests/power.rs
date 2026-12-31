//! Cuts the power of a machine with a disk of its own.
//!
//! These need Docker and the image that `scripts/check.sh power` builds, so a
//! plain `cargo test` skips them.

mod common;

use std::process::{Command, Output};

use common::eventually;

const IMAGE: &str = "band-power";

fn docker(args: &[&str]) -> Output {
    Command::new("docker")
        .args(args)
        .output()
        .expect("docker runs")
}

fn must(args: &[&str]) -> String {
    let output = docker(args);
    assert!(output.status.success(), "docker {args:?}: {output:?}");

    String::from_utf8(output.stdout)
        .expect("output is text")
        .trim()
        .to_owned()
}

/// A host whose home is on a filesystem inside an image file. The file holds
/// only what that filesystem has written out, which is all that a power cut
/// leaves, so going on from a copy of the file is what a reboot would do.
struct Machine(String);

impl Machine {
    fn start() -> Self {
        let machine = Self(must(&[
            "run",
            "--detach",
            "--privileged",
            IMAGE,
            "sleep",
            "infinity",
        ]));
        // A container sees only the loop devices that existed when it started,
        // and other tests add and take them all the time.
        machine.sh(
            "for n in $(seq 0 63); do [ -e /dev/loop$n ] || mknod /dev/loop$n b 7 $n; done
            truncate --size 64M /image; mkfs.ext4 -q /image
            mkdir /disk; mount -o loop /image /disk",
        );

        machine
    }

    fn sh(&self, script: &str) -> String {
        must(&["exec", &self.0, "sh", "-euc", script])
    }

    fn cut_power(&self) {
        self.sh(
            "cp /image /left; kill -9 $(pidof band) || true; umount --lazy /disk
            mv /left /image; mount -o loop /image /disk",
        );
    }

    /// Returns the host's IDs, and lets a daemon run under them.
    fn keygen(&self) -> String {
        let ids = self.sh("band keygen --home /disk/band");
        self.sh(&format!("echo '{ids} 127.0.0.1:7100' > /members"));
        ids
    }

    fn boot(&self) {
        let run = "exec band daemon --home /disk/band --members /members --sync-every 1";
        must(&["exec", "--detach", &self.0, "sh", "-c", run]);
        self.eventually("band members --home /disk/band");
    }

    fn eventually(&self, script: &str) {
        eventually(script, || {
            let output = docker(&["exec", &self.0, "sh", "-euc", script]);
            output.status.success().then_some(())
        });
    }

    fn assert_saved(&self, payload: &str) {
        self.sh(&format!(
            "grep --quiet --text '{payload}' /disk/band/announcement"
        ));
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        docker(&["rm", "--force", &self.0]);
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh power"]
fn a_power_cut_loses_no_key_and_no_confirmed_record() {
    let machine = Machine::start();
    let ids = machine.keygen();
    machine.cut_power();
    assert_eq!(machine.keygen(), ids);

    for n in 1..=8 {
        machine.boot();
        let announce = format!("band announce --home /disk/band payload-{n}");
        machine.sh(&announce);
        machine.cut_power();
        machine.assert_saved(&format!("payload-{n}"));
    }
}

/// A process can die between renaming a file into place and flushing the
/// directory. The next one sees the file, and must not act on it while a power
/// cut could still take it away.
#[test]
#[ignore = "needs Docker: run scripts/check.sh power"]
fn a_power_cut_after_a_crash_takes_back_nothing_that_was_shown() {
    let machine = Machine::start();
    let put = |file: &str, from: &str| {
        machine.sh(&format!(
            "cd /disk/band; cp {from} {file}.new; sync {file}.new; mv {file}.new {file}"
        ));
    };
    machine.sh("band keygen --home /spare; mkdir -m 700 /disk/band; sync /disk");
    put("ml-dsa-87.key", "/spare/ml-dsa-87.key");
    put("ed25519.key", "/spare/ed25519.key");
    let ids = machine.keygen();
    machine.cut_power();
    assert_eq!(machine.keygen(), ids);

    machine.boot();

    for payload in ["older", "newer"] {
        machine.sh(&format!(
            "band announce --home /disk/band {payload}; cp /disk/band/announcement /{payload}"
        ));
    }

    machine.cut_power();
    put("announcement", "/older");
    machine.sh("sync /disk/band");
    put("announcement", "/newer");
    machine.boot();
    machine.sh("band members --home /disk/band | grep --quiet newer");
    machine.cut_power();
    machine.assert_saved("newer");
}
