//! Runs a band of containers, each with its own address, disk and network
//! stack, and does to them what real networks and machines do.
//!
//! These need Docker and the image that `scripts/check.sh e2e` builds, so a
//! plain `cargo test` skips them.

use std::{
    collections::BTreeSet,
    io::Write,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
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
exec band run --home /home/band --members /members";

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
        let ids = must(&["exec", &container, "band", "init", "--home", "/home/band"]);
        let (id, endpoint) = ids.split_once(' ').expect("init prints two IDs");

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

    /// Returns the sequence number if the daemon confirmed the record.
    fn try_publish(&self, value: &str) -> Option<u64> {
        let output = self.band(&["publish", value]);
        let seq = String::from_utf8(output.stdout).expect("output is text");

        output
            .status
            .success()
            .then(|| seq.trim().parse().expect("a sequence number"))
    }

    fn publish(&self, value: &str) -> u64 {
        eventually("a publish succeeds", || self.try_publish(value))
    }

    /// `<sequence> <value>`, or `-` if this host has no record of `about`.
    fn record_of(&self, about: &Host) -> Option<String> {
        let output = self.band(&["records"]);
        let text = String::from_utf8(output.stdout).expect("output is text");
        let mut lines = text.lines().filter_map(|line| line.split_once(' '));
        let (_, record) = lines.find(|(id, _)| *id == about.id)?;
        Some(record.to_owned())
    }

    fn eventually_knows(&self, about: &Host, expected: &str) {
        eventually(&format!("{} learns {expected:?}", self.address), || {
            (self.record_of(about)? == expected).then_some(())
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
        let mut band = Self::empty();

        for n in 0..size {
            let address = band.address(n);
            band.hosts.push(Host::start(&band.network, &address));
        }

        for host in &band.hosts {
            host.join(&band.hosts);
        }

        band
    }

    fn empty() -> Self {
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

        Self {
            network,
            subnet,
            hosts: vec![],
        }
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
fn every_host_learns_what_every_other_publishes() {
    let band = Band::start(5);

    for (n, host) in band.hosts.iter().enumerate() {
        assert_eq!(host.publish(&format!("host {n}")), 1);
    }

    for (n, host) in band.hosts.iter().enumerate() {
        band.eventually_all_know(host, &format!("1 host {n}"));
        let ping = host.band(&["ping"]);
        assert!(ping.status.success(), "{ping:?}");
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_split_band_works_on_each_side_and_agrees_once_it_heals() {
    let band = Band::start(5);

    let [a, b, c, d, e] = band.hosts.as_slice() else {
        unreachable!("five hosts were started")
    };

    a.publish("before");
    band.eventually_all_know(a, "1 before");

    band.split(&[0, 1]);
    a.publish("during");
    e.publish("other side");
    b.eventually_knows(a, "2 during");

    for host in [c, d] {
        host.eventually_knows(e, "1 other side");
        assert_eq!(host.record_of(a).as_deref(), Some("1 before"));
    }

    assert_eq!(a.record_of(e).as_deref(), Some("-"));

    band.hosts.iter().for_each(Host::mend);
    band.eventually_all_know(a, "2 during");
    band.eventually_all_know(e, "1 other side");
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
    left.publish("over the wall");
    right.eventually_knows(left, "1 over the wall");
    middle.eventually_knows(left, "1 over the wall");
    let ping = right.band(&["ping"]);
    assert!(
        !ping.status.success(),
        "left and right are cut off: {ping:?}"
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
        host.publish(&format!("host {n}"));
        // The largest value takes the most packets.
        host.publish(&"x".repeat(1024));
    }

    for host in &band.hosts {
        band.eventually_all_know(host, &format!("2 {}", "x".repeat(1024)));
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_host_killed_while_publishing_keeps_every_record_it_confirmed() {
    let band = Band::start(3);
    let author = &band.hosts[0];
    let mut last = author.publish("first");

    for life in 0..6u64 {
        let dead = AtomicBool::new(false);
        let confirmed = thread::scope(|scope| {
            let publisher = scope.spawn(|| {
                let mut confirmed = vec![];

                for n in 0.. {
                    if dead.load(Ordering::Relaxed) {
                        break;
                    }

                    let value = format!("life {life} value {n}");
                    confirmed.extend(author.try_publish(&value).map(|seq| (seq, value)));
                }

                confirmed
            });
            thread::sleep(Duration::from_millis(400 + 170 * life));
            author.kill();
            dead.store(true, Ordering::Relaxed);
            publisher.join().expect("the publisher finishes")
        });

        for (seq, _) in &confirmed {
            assert!(*seq > last, "number {seq} was given out twice");
            last = *seq;
        }

        author.boot();
        let own = eventually("the author is back", || author.record_of(author));
        let (seq, value) = own.split_once(' ').expect("it has published");
        let seq: u64 = seq.parse().expect("a sequence number");
        // One publish may have reached the disk without being confirmed.
        assert!(seq == last || seq == last + 1, "{seq} after {last}");

        if let Some((confirmed, expected)) = confirmed.last()
            && *confirmed == seq
        {
            assert_eq!(value, expected);
        }

        last = seq;
        band.eventually_all_know(author, &own);
    }

    assert!(last > 1, "nothing was published while it was being killed");
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_band_killed_all_at_once_recovers() {
    let band = Band::start(4);

    for (n, host) in band.hosts.iter().enumerate() {
        host.publish(&format!("host {n}"));
    }

    let containers: Vec<_> = band.hosts.iter().map(|host| &*host.container).collect();
    must(&[&["kill"], &containers[..]].concat());
    must(&[&["start"], &containers[..]].concat());

    for (n, host) in band.hosts.iter().enumerate() {
        band.eventually_all_know(host, &format!("1 host {n}"));
    }
}

/// Runs a host on a filesystem of its own inside an image file. The file holds
/// only what that filesystem has written out, which is all that a power cut
/// leaves, so going on from a copy of the file is what a reboot would do.
#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_power_cut_loses_no_key_and_no_confirmed_record() {
    struct Machine(String);
    impl Drop for Machine {
        fn drop(&mut self) {
            docker(&["rm", "--force", &self.0]);
        }
    }
    let machine = Machine(must(&[
        "run",
        "--detach",
        "--privileged",
        IMAGE,
        "sleep",
        "infinity",
    ]));
    let sh = |script: &str| must(&["exec", &machine.0, "sh", "-euc", script]);
    sh(
        "truncate --size 64M /image && mkfs.ext4 -q /image && mkdir /disk && mount -o loop /image /disk",
    );
    let cut_power = || {
        sh(
            "cp /image /left; kill -9 $(pidof band) || true; umount --lazy /disk
            mv /left /image; mount -o loop /image /disk",
        );
    };

    let ids = sh("band init --home /disk/band");
    cut_power();
    assert_eq!(sh("band init --home /disk/band"), ids);
    sh(&format!("echo '{ids} 127.0.0.1:7100' > /members"));

    for n in 1..=8 {
        let run = "band run --home /disk/band --members /members";
        must(&["exec", "--detach", &machine.0, "sh", "-c", run]);
        let value = format!("value-{n}");
        let publish = format!("band publish --home /disk/band {value}");
        let seq = eventually("the daemon is up", || {
            let output = docker(&["exec", &machine.0, "sh", "-c", &publish]);
            output.status.success().then_some(output.stdout)
        });
        assert_eq!(String::from_utf8_lossy(&seq).trim(), n.to_string());
        cut_power();
        sh(&format!("grep --quiet --text '{value}' /disk/band/record"));
    }
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn a_host_that_freezes_catches_up_when_it_thaws() {
    let band = Band::start(3);

    let [author, witness, frozen] = band.hosts.as_slice() else {
        unreachable!("three hosts were started")
    };

    must(&["pause", &frozen.container]);
    author.publish("while you slept");
    witness.eventually_knows(author, "1 while you slept");
    // Outlast every timeout, so that open connections are gone too.
    thread::sleep(Duration::from_secs(8));
    must(&["unpause", &frozen.container]);
    frozen.eventually_knows(author, "1 while you slept");
}

#[test]
#[ignore = "needs Docker: run scripts/check.sh e2e"]
fn an_impostor_at_a_members_address_is_refused_both_ways() {
    let mut band = Band::start(3);
    band.hosts[2].publish("genuine");
    band.hosts[0].eventually_knows(&band.hosts[2], "1 genuine");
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
    impostor.publish("trust me");
    band.hosts.push(impostor);

    let [first, second, genuine, impostor] = band.hosts.as_slice() else {
        unreachable!("four hosts were started")
    };

    first.publish("secret");
    second.eventually_knows(first, "1 secret");
    // Every host tries every other within two rounds of gossip.
    thread::sleep(Duration::from_secs(8));
    assert_eq!(impostor.record_of(first).as_deref(), Some("-"));

    for host in [first, second] {
        assert_eq!(host.record_of(genuine).as_deref(), Some("1 genuine"));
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
    let mut confirmed = vec![(0, String::new()); band.hosts.len()];

    for step in 0..steps {
        let n = rng.random_range(0..band.hosts.len());
        let host = &band.hosts[n];

        match rng.random_range(0..10) {
            _ if down.contains(&n) => {
                host.boot();
                down.remove(&n);
            }
            0..5 => {
                let value = format!("step {step}");

                // The daemon may still be starting, so this can fail.
                if let Some(seq) = host.try_publish(&value) {
                    assert!(seq > confirmed[n].0, "number {seq} was given out twice");
                    confirmed[n] = (seq, value);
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

    for (author, (seq, value)) in band.hosts.iter().zip(&confirmed) {
        let own = eventually("the author is up", || author.record_of(author));

        if *seq > 0 {
            assert_eq!(own, format!("{seq} {value}"));
        }

        band.eventually_all_know(author, &own);
    }
}
