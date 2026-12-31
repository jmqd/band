//! Runs a band of containers, each with its own address, disk and network
//! stack, and does to them what real networks and machines do.
//!
//! These need Docker and the image that `scripts/check.sh e2e` builds, so a
//! plain `cargo test` skips them.

use std::{
    collections::BTreeSet,
    io::Write,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU8, Ordering},
    thread,
    time::{Duration, Instant},
};

use rand::{RngExt, SeedableRng, rngs::StdRng, seq::IndexedRandom};

const IMAGE: &str = "band-e2e";

/// Long enough for every host to have synced with every other several times,
/// even when many of those syncs time out.
const PATIENCE: Duration = Duration::from_secs(90);

/// Waits for the members file, so that a container can start before the IDs of
/// the others are known. After a restart the file is already there.
const BOOT: &str = "until [ -f /members ]; do sleep 0.05; done
exec band daemon --home /home/band --members /members --sync-every 1";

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

struct Host {
    container: String,
    address: String,
    id: String,
    endpoint: String,
}

impl Host {
    fn start(network: &str, address: &str) -> Self {
        let container = must(&[
            "run",
            "--detach",
            "--cap-add",
            "NET_ADMIN",
            "--network",
            network,
            "--ip",
            address,
            IMAGE,
            "sh",
            "-c",
            BOOT,
        ]);
        let ids = must(&["exec", &container, "band", "keygen", "--home", "/home/band"]);
        let (id, endpoint) = ids.split_once(' ').expect("keygen prints two IDs");

        Self {
            address: address.to_owned(),
            id: id.to_owned(),
            endpoint: endpoint.to_owned(),
            container,
        }
    }

    fn line(&self) -> String {
        format!("{} {} {}:7100\n", self.id, self.endpoint, self.address)
    }

    /// Lets the daemon start, with these hosts as its band.
    fn join<'a>(&self, members: impl IntoIterator<Item = &'a Host>) {
        let lines: String = members.into_iter().map(Host::line).collect();
        let mut write = Command::new("docker")
            .args(["exec", "--interactive", &self.container, "sh", "-c"])
            .arg("cat > /members.new && mv /members.new /members")
            .stdin(Stdio::piped())
            .spawn()
            .expect("docker runs");
        let mut stdin = write.stdin.take().expect("stdin is piped");
        stdin.write_all(lines.as_bytes()).expect("the file is sent");
        drop(stdin);
        assert!(write.wait().expect("docker finishes").success());
    }

    fn sh(&self, script: &str) {
        must(&["exec", &self.container, "sh", "-c", script]);
    }

    fn band(&self, args: &[&str]) -> Output {
        let (command, rest) = args.split_first().expect("a command");
        let call = [
            "exec",
            &self.container,
            "band",
            command,
            "--home",
            "/home/band",
        ];
        docker(&[&call, rest].concat())
    }

    /// Returns the record's time, which sorts as text, if the daemon confirmed
    /// it.
    fn try_announce(&self, payload: &str) -> Option<String> {
        let output = self.band(&["announce", payload]);
        let time = String::from_utf8(output.stdout).expect("output is text");

        output.status.success().then(|| time.trim().to_owned())
    }

    fn announce(&self, payload: &str) {
        eventually("an announcement succeeds", || self.try_announce(payload));
    }

    /// What this host makes of `about`: whether it is up, and then
    /// `<time> <payload>`, or `-` if it has no record. `None` if the daemon
    /// does not answer or `about` is not in its band.
    fn view_of(&self, about: &Host) -> Option<(String, String)> {
        let output = self.band(&["members"]);
        let text = String::from_utf8(output.stdout).expect("output is text");
        let mut lines = text.lines().filter_map(|line| line.split_once(' '));
        let (_, view) = lines.find(|(id, _)| *id == about.id)?;
        let mut fields = view.splitn(3, ' ');
        let mut field = || {
            fields
                .next()
                .expect("three fields follow the ID")
                .to_owned()
        };
        let (liveness, _heard, record) = (field(), field(), field());
        Some((liveness, record))
    }

    fn record_of(&self, about: &Host) -> Option<String> {
        Some(self.view_of(about)?.1)
    }

    /// The payload alone, or `-`.
    fn payload_of(&self, about: &Host) -> Option<String> {
        let record = self.record_of(about)?;
        let payload = record
            .split_once(' ')
            .map(|(_, payload)| payload.to_owned());
        Some(payload.unwrap_or(record))
    }

    fn eventually_sees(&self, about: &Host, expected: &str) {
        eventually(&format!("{} sees {expected}", self.address), || {
            (self.view_of(about)?.0 == expected).then_some(())
        });
    }

    fn eventually_knows(&self, about: &Host, expected: &str) {
        eventually(&format!("{} learns {expected:?}", self.address), || {
            (self.payload_of(about)? == expected).then_some(())
        });
    }

    /// Kills the daemon, which takes its memory and network settings with it.
    /// Unlike a power cut, this keeps what the kernel had yet to write.
    fn kill(&self) {
        must(&["kill", &self.container]);
    }

    fn boot(&self) {
        must(&["start", &self.container]);
    }

    /// Drops everything this host sends to `other`.
    fn cut(&self, other: &Host) {
        self.sh(&format!("ip route replace blackhole {}", other.address));
    }

    fn mend(&self) {
        self.sh("ip route flush type blackhole");
    }

    fn degrade(&self, netem: &str) {
        self.sh(&format!("tc qdisc replace dev eth0 root netem {netem}"));
    }

    fn log(&self) -> String {
        let output = docker(&["logs", "--tail", "40", &self.container]);

        [output.stdout, output.stderr]
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .concat()
    }
}

fn eventually<T>(what: &str, mut attempt: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + PATIENCE;

    loop {
        if let Some(done) = attempt() {
            return done;
        }

        assert!(Instant::now() < deadline, "gave up waiting until {what}");
        thread::sleep(Duration::from_millis(100));
    }
}

/// A network and the hosts on it. Dropping it removes them all.
struct Band {
    network: String,
    subnet: String,
    hosts: Vec<Host>,
}

impl Band {
    fn start(size: u8) -> Self {
        // Each test in this process gets its own subnet.
        static NEXT: AtomicU8 = AtomicU8::new(0);
        let subnet = format!("10.213.{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let network = format!("band-e2e-{subnet}");
        must(&[
            "network",
            "create",
            "--subnet",
            &format!("{subnet}.0/24"),
            &network,
        ]);
        let mut band = Self {
            network,
            subnet,
            hosts: vec![],
        };

        for n in 0..size {
            let address = band.address(n);
            band.hosts.push(Host::start(&band.network, &address));
        }

        for host in &band.hosts {
            host.join(&band.hosts);
        }

        band
    }

    fn address(&self, n: u8) -> String {
        format!("{}.{}", self.subnet, n + 10)
    }

    /// Cuts every path between the hosts in `side` and the rest.
    fn split(&self, side: &[usize]) {
        for (n, a) in self.hosts.iter().enumerate() {
            for (m, b) in self.hosts.iter().enumerate() {
                if side.contains(&n) != side.contains(&m) {
                    a.cut(b);
                }
            }
        }
    }

    fn eventually_all_know(&self, about: &Host, expected: &str) {
        for host in &self.hosts {
            host.eventually_knows(about, expected);
        }
    }
}

impl Drop for Band {
    fn drop(&mut self) {
        if thread::panicking() {
            for host in &self.hosts {
                eprintln!("--- {} {}\n{}", host.address, host.id, host.log());
            }
        }

        for host in &self.hosts {
            docker(&["rm", "--force", "--volumes", &host.container]);
        }

        docker(&["network", "rm", &self.network]);
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_split_band_works_on_each_side_and_agrees_once_it_heals() {
    let band = Band::start(5);

    let [a, b, c, d, e] = band.hosts.as_slice() else {
        unreachable!("five hosts were started")
    };

    a.announce("before");
    band.eventually_all_know(a, "before");

    band.split(&[0, 1]);
    a.announce("during");
    e.announce("other side");
    b.eventually_knows(a, "during");

    for host in [c, d] {
        host.eventually_knows(e, "other side");
        assert_eq!(host.payload_of(a).as_deref(), Some("before"));
    }

    assert_eq!(a.record_of(e).as_deref(), Some("-"));

    band.hosts.iter().for_each(Host::mend);
    band.eventually_all_know(a, "during");
    band.eventually_all_know(e, "other side");
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn each_side_of_a_split_sees_the_other_go_silent_and_return() {
    let band = Band::start(5);
    let up = |hosts: &[Host]| {
        for (a, b) in hosts.iter().flat_map(|a| hosts.iter().map(move |b| (a, b))) {
            a.eventually_sees(b, "alive");
        }
    };
    up(&band.hosts);
    band.split(&[0, 1]);
    let (few, most) = band.hosts.split_at(2);

    for (a, b) in few.iter().flat_map(|a| most.iter().map(move |b| (a, b))) {
        a.eventually_sees(b, "silent");
        b.eventually_sees(a, "silent");
    }

    up(few);
    up(most);
    band.hosts.iter().for_each(Host::mend);
    up(&band.hosts);
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_host_that_is_killed_goes_silent_and_one_that_is_stopped_says_so() {
    let band = Band::start(4);

    let [first, second, killed, stopped] = band.hosts.as_slice() else {
        unreachable!("four hosts were started")
    };

    for host in [killed, stopped] {
        first.eventually_sees(host, "alive");
        second.eventually_sees(host, "alive");
    }

    killed.kill();
    must(&["stop", &stopped.container]);

    for host in [first, second] {
        host.eventually_sees(stopped, "stopped");
        host.eventually_sees(killed, "silent");
        assert_eq!(host.view_of(stopped).expect("it is up").0, "stopped");
    }

    killed.boot();
    stopped.boot();

    for host in &band.hosts {
        host.eventually_sees(killed, "alive");
        host.eventually_sees(stopped, "alive");
    }
}

/// Each start opens a new session. That must not make an announcement from an
/// old backup look newer than what the host announced since.
#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_host_restored_from_a_backup_returns_without_undoing_what_it_announced() {
    let band = Band::start(3);

    let [restored, first, second] = band.hosts.as_slice() else {
        unreachable!("three hosts were started")
    };

    restored.announce("old");
    restored.sh("cp /home/band/announcement /backup");
    restored.announce("new");
    first.eventually_knows(restored, "new");
    second.eventually_knows(restored, "new");

    for host in [first, second] {
        host.cut(restored);
    }

    restored.sh("cp /backup /home/band/announcement");

    for _ in 0..4 {
        restored.kill();
        restored.boot();
        restored.eventually_sees(restored, "alive");
        assert_eq!(restored.payload_of(restored).as_deref(), Some("old"));
    }

    first.eventually_sees(restored, "silent");
    first.mend();
    second.mend();

    for host in &band.hosts {
        host.eventually_sees(restored, "alive");
        host.eventually_knows(restored, "new");
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn news_passes_through_a_host_that_can_reach_both_sides() {
    let band = Band::start(3);

    let [left, middle, right] = band.hosts.as_slice() else {
        unreachable!("three hosts were started")
    };

    left.cut(right);
    right.cut(left);
    left.announce("over the wall");
    right.eventually_knows(left, "over the wall");
    middle.eventually_knows(left, "over the wall");
    let rollcall = right.band(&["rollcall"]);
    assert!(
        !rollcall.status.success(),
        "left and right are cut off: {rollcall:?}"
    );
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_bad_network_slows_news_but_does_not_stop_it() {
    let band = Band::start(4);

    for host in &band.hosts {
        host.degrade("delay 60ms 40ms loss 20% duplicate 10% reorder 25% corrupt 2%");
    }

    for (n, host) in band.hosts.iter().enumerate() {
        host.announce(&format!("host {n}"));
        // The largest payload takes the most packets.
        host.announce(&"x".repeat(1024));
    }

    for host in &band.hosts {
        band.eventually_all_know(host, &"x".repeat(1024));
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_band_killed_all_at_once_recovers() {
    let band = Band::start(4);

    for (n, host) in band.hosts.iter().enumerate() {
        host.announce(&format!("host {n}"));
    }

    let containers: Vec<_> = band.hosts.iter().map(|host| &*host.container).collect();
    must(&[&["kill"], &containers[..]].concat());
    must(&[&["start"], &containers[..]].concat());

    for (n, host) in band.hosts.iter().enumerate() {
        band.eventually_all_know(host, &format!("host {n}"));
    }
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
#[ignore = "needs Docker: run scripts/check.sh e2e"]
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
#[ignore = "needs Docker: run scripts/check.sh e2e"]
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

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_host_that_freezes_catches_up_when_it_thaws() {
    let band = Band::start(3);

    let [author, witness, frozen] = band.hosts.as_slice() else {
        unreachable!("three hosts were started")
    };

    // It must be up before it can freeze.
    for host in [author, witness] {
        host.eventually_sees(frozen, "alive");
        frozen.eventually_sees(host, "alive");
    }

    must(&["pause", &frozen.container]);
    author.announce("while you slept");
    witness.eventually_knows(author, "while you slept");
    witness.eventually_sees(frozen, "silent");
    // Outlast every timeout, so that open connections are gone too.
    thread::sleep(Duration::from_secs(8));

    // It slept for longer than it takes to call a host silent, but it was the
    // one that was silent. Nobody answers it at first, so if it counted the
    // time it slept, it would call the others silent within 6 seconds.
    for host in [author, witness] {
        host.cut(frozen);
    }

    must(&["unpause", &frozen.container]);
    let end = Instant::now() + Duration::from_secs(8);

    while Instant::now() < end {
        for host in [author, witness] {
            assert_ne!(frozen.view_of(host).expect("it is up").0, "silent");
        }

        thread::sleep(Duration::from_millis(100));
    }

    author.mend();
    witness.mend();
    frozen.eventually_knows(author, "while you slept");
    witness.eventually_sees(frozen, "alive");
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn an_impostor_at_a_members_address_is_refused_both_ways() {
    let mut band = Band::start(3);
    band.hosts[2].announce("genuine");
    band.hosts[0].eventually_knows(&band.hosts[2], "genuine");
    band.hosts[2].kill();
    must(&[
        "network",
        "disconnect",
        &band.network,
        &band.hosts[2].container,
    ]);

    // A new machine with its own keys takes over the address.
    let address = band.hosts[2].address.clone();
    let impostor = Host::start(&band.network, &address);
    impostor.join(band.hosts[..2].iter().chain([&impostor]));
    impostor.announce("trust me");
    band.hosts.push(impostor);

    let [first, second, genuine, impostor] = band.hosts.as_slice() else {
        unreachable!("four hosts were started")
    };

    first.announce("secret");
    second.eventually_knows(first, "secret");
    // Every host tries every other within two rounds of gossip.
    thread::sleep(Duration::from_secs(8));
    assert_eq!(impostor.record_of(first).as_deref(), Some("-"));

    for host in [first, second] {
        assert_eq!(host.payload_of(genuine).as_deref(), Some("genuine"));
        assert_eq!(host.record_of(impostor), None);
    }
}

/// Does random harm for a while, then heals everything and checks that the
/// band agrees on records no older than the last ones confirmed.
///
/// `BAND_CHAOS_SEED` repeats a run and `BAND_CHAOS_STEPS` sets its length.
#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_band_survives_random_harm() {
    let setting = |name| {
        std::env::var(name)
            .ok()
            .map(|text| text.parse().expect("a number"))
    };
    let seed: u64 = setting("BAND_CHAOS_SEED").unwrap_or_else(rand::random);
    let steps: u64 = setting("BAND_CHAOS_STEPS").unwrap_or(60);
    eprintln!("BAND_CHAOS_SEED={seed} BAND_CHAOS_STEPS={steps}");
    let mut rng = StdRng::seed_from_u64(seed);

    let band = Band::start(5);
    let mut down = BTreeSet::new();
    let mut confirmed = vec![(String::new(), String::new()); band.hosts.len()];

    for step in 0..steps {
        let n = rng.random_range(0..band.hosts.len());
        let host = &band.hosts[n];

        match rng.random_range(0..10) {
            _ if down.contains(&n) => {
                host.boot();
                down.remove(&n);
            }
            0..5 => {
                let payload = format!("step {step}");

                // The daemon may still be starting, so this can fail.
                if let Some(time) = host.try_announce(&payload) {
                    assert!(time > confirmed[n].0, "{time} was given out twice");
                    confirmed[n] = (time, payload);
                }
            }
            5 => {
                host.kill();
                down.insert(n);
            }
            6 | 7 => {
                let up = || (0..band.hosts.len()).filter(|n| !down.contains(n));
                let others: Vec<_> = up().filter(|other| *other != n).collect();

                if let Some(&other) = others.choose(&mut rng) {
                    host.cut(&band.hosts[other]);
                }
            }
            8 => host.mend(),
            _ => host.degrade("delay 30ms 20ms loss 15% reorder 20%"),
        }

        thread::sleep(Duration::from_millis(rng.random_range(0..400)));
    }

    for n in down {
        band.hosts[n].boot();
    }

    for host in &band.hosts {
        host.mend();
        host.degrade("delay 0ms");
    }

    for (author, (time, payload)) in band.hosts.iter().zip(&confirmed) {
        let own = eventually("the author is up", || author.record_of(author));

        if !time.is_empty() {
            assert_eq!(own, format!("{time} {payload}"));
        }

        for host in &band.hosts {
            eventually("every host holds the same record", || {
                (host.record_of(author)? == own).then_some(())
            });
            host.eventually_sees(author, "alive");
        }
    }
}
