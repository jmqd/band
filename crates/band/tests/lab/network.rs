//! Starts a band that `lab/bands.nix` describes, and breaks it.
//!
//! Each host is a network namespace with its own address, home directory and
//! daemon. Each region is a router that its hosts send everything through.
//! What may not pass, a router drops without a word, as a dead cable would.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
    net::Ipv4Addr,
    ops::Deref,
    path::{Path, PathBuf},
    process::{self, ChildStderr, Command, Stdio},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicU32, Ordering},
    },
    thread,
};

use tempfile::TempDir;

use crate::{
    bands::{Description, Quality, description},
    common::{self, Host, PATIENCE, Running},
};

/// A network of its own, which goes when this is dropped.
pub struct Namespace(String);

impl Namespace {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let namespace = Self(format!("band-{}-{n}", process::id()));
        must(Command::new("ip").args(["netns", "add", &namespace.0]));
        namespace.ip("link set lo up");
        namespace
    }

    fn ip(&self, arguments: &str) {
        must(
            Command::new("ip")
                .args(["-n", &self.0])
                .args(arguments.split_whitespace()),
        );
    }

    /// Does this to every packet that leaves through `device`, and nothing
    /// that an earlier call asked for.
    fn netem(&self, device: &str, options: &str) {
        must(
            Command::new("tc")
                .args(["-n", &self.0])
                .args(["qdisc", "replace", "dev", device, "root", "netem"])
                .args(options.split_whitespace()),
        );
    }

    /// The same command, run inside.
    fn inside(&self, command: &Command) -> Command {
        let mut inside = Command::new("ip");
        inside.args(["netns", "exec", &self.0]);
        inside.arg(command.get_program()).args(command.get_args());
        inside
    }
}

impl Drop for Namespace {
    fn drop(&mut self) {
        // The container takes along whatever this leaves.
        drop(
            Command::new("ip")
                .args(["netns", "delete", &self.0])
                .output(),
        );
    }
}

fn must(command: &mut Command) {
    let output = command.output().expect("the lab has ip and tc");
    assert!(output.status.success(), "{command:?}: {output:?}");
}

/// Something with addresses that a cut can apply to.
pub trait Place {
    fn router(&self) -> &Namespace;
    fn addresses(&self) -> String;
}

/// Drops everything that one place sends to another, until it is dropped
/// itself.
pub struct Cut<'lab> {
    router: &'lab Namespace,
    rule: u32,
}

pub fn cut<'lab>(from: &'lab dyn Place, to: &dyn Place) -> Cut<'lab> {
    // Each has its own number, so that two of the same do not collide.
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let rule = NEXT.fetch_add(1, Ordering::Relaxed);
    let (router, from, to) = (from.router(), from.addresses(), to.addresses());
    router.ip(&format!(
        "rule add pref {rule} from {from} to {to} blackhole"
    ));
    Cut { router, rule }
}

/// Cuts both ways.
pub fn split<'lab>(a: &'lab dyn Place, b: &'lab dyn Place) -> [Cut<'lab>; 2] {
    [cut(a, b), cut(b, a)]
}

impl Drop for Cut<'_> {
    fn drop(&mut self) {
        // After a failure the whole network goes, and a second panic would
        // hide the first.
        if !thread::panicking() {
            self.router.ip(&format!("rule delete pref {}", self.rule));
        }
    }
}

pub struct Region {
    number: u8,
    router: Arc<Namespace>,
    pub machines: Vec<Machine>,
}

impl Region {
    fn new(number: u8) -> Self {
        let router = Namespace::new();
        must(
            &mut router
                .inside(Command::new("sh").args(["-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"])),
        );
        router.ip("route add blackhole 10.0.0.0/8");
        let region = Self {
            number,
            router: Arc::new(router),
            machines: vec![],
        };
        let gateway = region.gateway();
        region.router.ip(&format!("address add {gateway} dev lo"));
        region
    }

    fn gateway(&self) -> Ipv4Addr {
        Ipv4Addr::new(10, self.number, 255, 254)
    }

    /// Connects this region to `other`, but not the other way.
    fn reach(&self, other: &Self, netem: &str) {
        let device = format!("region{}", other.number);
        let (addresses, gateway) = (other.addresses(), other.gateway());
        self.router.ip(&format!("link set {device} up"));
        self.router.ip(&format!(
            "route add {addresses} via {gateway} dev {device} onlink"
        ));
        self.router.netem(&device, netem);
    }
}

impl Place for Region {
    fn router(&self) -> &Namespace {
        &self.router
    }

    fn addresses(&self) -> String {
        format!("10.{}.0.0/16", self.number)
    }
}

/// What a daemon has logged so far, and a way to wait for more.
#[derive(Default)]
pub struct Log {
    lines: Mutex<Vec<String>>,
    grown: Condvar,
}

impl Log {
    /// Takes in each line as soon as it is written, until the writer is gone.
    fn follow(self: &Arc<Self>, output: ChildStderr) {
        let log = self.clone();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                log.lines.lock().expect("no panic").push(line);
                log.grown.notify_all();
            }
        });
    }

    /// Waits until a line contains `text`.
    pub fn until_says(&self, text: &str) {
        let lines = self.lines.lock().expect("no panic");
        let (lines, waited) = self
            .grown
            .wait_timeout_while(lines, PATIENCE, |lines| {
                !lines.iter().any(|line| line.contains(text))
            })
            .expect("no panic");
        drop(lines);
        assert!(!waited.timed_out(), "no line ever said {text:?}");
    }
}

/// A host, and what can happen to it.
pub struct Machine {
    pub name: String,
    host: Host,
    namespace: Namespace,
    router: Arc<Namespace>,
    members: PathBuf,
    daemon: Mutex<Option<Running>>,
    /// What all its daemons have logged.
    pub log: Arc<Log>,
}

impl Machine {
    /// Connects a new machine, which is still off, to its region.
    fn new(name: String, index: u16, region: &Region, dir: &Path) -> Self {
        let (router, gateway) = (Arc::clone(&region.router), region.gateway());
        let [high, low] = (index + 1).to_be_bytes();
        let address = Ipv4Addr::new(10, region.number, high, low);
        let namespace = Namespace::new();
        let device = format!("host{index}");
        router.ip(&format!(
            "link add {device} type veth peer name eth0 netns {}",
            namespace.0
        ));
        router.ip(&format!("link set {device} up"));
        router.ip(&format!("route add {address} dev {device}"));
        namespace.ip(&format!("address add {address} dev eth0"));
        namespace.ip("link set eth0 up");
        namespace.ip(&format!("route add {gateway} dev eth0"));
        namespace.ip(&format!("route add default via {gateway}"));

        Self {
            host: Host::new(dir.join(&name), (address, 7100).into()),
            name,
            namespace,
            router,
            members: dir.join("members"),
            daemon: Mutex::new(None),
            log: Arc::default(),
        }
    }

    /// Runs a daemon as any host, from this machine's address.
    pub fn run_as(&self, host: &Host, members: &Path, log: &Arc<Log>) -> Running {
        let mut daemon = self.namespace.inside(&host.daemon(members));
        let mut running = Running::start(daemon.stderr(Stdio::piped()));
        log.follow(running.stderr());
        running
    }

    pub fn boot(&self) {
        let daemon = self.run_as(&self.host, &self.members, &self.log);
        let before = self.daemon.lock().expect("no panic").replace(daemon);
        assert!(before.is_none(), "{} was already up", self.name);
    }

    fn take(&self) -> Running {
        let daemon = self.daemon.lock().expect("no panic").take();
        daemon.unwrap_or_else(|| panic!("{} is down", self.name))
    }

    /// Kills the daemon, which takes its memory with it. Unlike a power cut,
    /// this keeps what the kernel had yet to write.
    pub fn kill(&self) {
        drop(self.take());
    }

    pub fn stop(&self) {
        self.take().stops();
    }

    /// Stops the machine where it is, until it thaws. Its clock runs on.
    pub fn freeze(&self) {
        let daemon = self.daemon.lock().expect("no panic");
        daemon.as_ref().expect("the machine is up").freeze();
    }

    pub fn thaw(&self) {
        let daemon = self.daemon.lock().expect("no panic");
        daemon.as_ref().expect("the machine is up").thaw();
    }

    /// Does this to all that the machine sends, until the next call: any
    /// options of tc-netem(8), or none for a perfect network.
    pub fn degrade(&self, netem: &str) {
        self.namespace.netem("eth0", netem);
    }
}

impl Deref for Machine {
    type Target = Host;

    fn deref(&self) -> &Host {
        &self.host
    }
}

impl Place for Machine {
    fn router(&self) -> &Namespace {
        &self.router
    }

    fn addresses(&self) -> String {
        self.host.address().ip().to_string()
    }
}

/// A running band. Dropping it removes everything.
pub struct Lab {
    band: String,
    regions: BTreeMap<String, Region>,
    pub dir: TempDir,
}

impl Lab {
    pub fn start(band: &str) -> Self {
        let Description { hosts, links } = description(band);
        let dir = TempDir::new().expect("a directory");
        let mut regions = BTreeMap::new();

        for (number, (name, size)) in (1..).zip(hosts) {
            let mut region = Region::new(number);
            region.machines = (0..size)
                .map(|n| Machine::new(format!("{name}-{}", n + 1), n, &region, dir.path()))
                .collect();
            regions.insert(name, region);
        }

        let lab = Self {
            band: band.to_owned(),
            regions,
            dir,
        };

        for (a, others) in &links {
            for (b, quality) in others {
                lab.link(lab.region(a), lab.region(b), *quality);
            }
        }

        let everyone: Vec<&Host> = lab.machines().map(|machine| &machine.host).collect();
        common::members(&lab.dir, "members", &everyone);
        lab.boot();
        lab
    }

    fn link(&self, a: &Region, b: &Region, quality: Quality) {
        let Quality {
            delay_ms,
            jitter_ms,
            loss_percent,
        } = quality;
        let netem = format!("delay {delay_ms}ms {jitter_ms}ms loss {loss_percent}%");
        a.router.ip(&format!(
            "link add region{} type veth peer name region{} netns {}",
            b.number, a.number, b.router.0
        ));
        a.reach(b, &netem);
        b.reach(a, &netem);
    }

    /// Starts every machine at once.
    pub fn boot(&self) {
        thread::scope(|scope| {
            for machine in self.machines() {
                scope.spawn(|| machine.boot());
            }
        });
    }

    pub fn region(&self, name: &str) -> &Region {
        let region = self.regions.get(name);
        region.unwrap_or_else(|| panic!("{} has no region {name}", self.band))
    }

    pub fn machines(&self) -> impl Iterator<Item = &Machine> {
        self.regions.values().flat_map(|region| &region.machines)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if !thread::panicking() {
            return;
        }

        for machine in self.machines() {
            let lines = machine.log.lines.lock().expect("no panic");
            let last = &lines[lines.len().saturating_sub(20)..];
            eprintln!(
                "--- {}: {} {}\n{}",
                self.band,
                machine.name,
                machine.line,
                last.join("\n")
            );
        }
    }
}
