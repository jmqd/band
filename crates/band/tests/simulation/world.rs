//! A world for daemons to live in, where every fault is a switch.
//!
//! The daemons are the real ones, but every effect that they are given is not:
//! a call is a pair of pipes, a disk can lose power at any operation, and the
//! clock jumps ahead whenever nobody has anything left to do. All of it runs in
//! one thread, and chance comes from seeds, so the same run goes the same way
//! every time.

use std::{
    collections::BTreeMap,
    fmt,
    future::pending,
    io,
    net::{Ipv4Addr, SocketAddr},
    ops::Range,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicI64, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Result, bail};
use band::{
    daemon::{Daemon, Options},
    effects::{self, Call, Caller, Directory, Effects, Platform, Protocol},
    home::Home,
    members::{Member, Members},
};
use band_core::{
    clock::WallTime, identity::HostId, interval::Interval, liveness::Liveness, payload::Payload,
    record::Announcement, registry::Registry,
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::{Mutex as AsyncMutex, Notify, futures::Notified, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::{Instant, sleep, timeout},
};

use crate::{
    bands::{Description, Quality},
    disk::Disk,
};

/// How long the hosts get to reach what a test waits for, by their own clocks.
/// It costs next to nothing, so it is generous.
const PATIENCE: Duration = Duration::from_secs(600);

/// How long a lost packet takes to be missed and sent again, on top of the time
/// that it travels.
const RESEND: Duration = Duration::from_millis(200);

/// What fits in the pipe between two hosts at once.
const WINDOW: usize = 64 * 1024;

/// Longer than any call waits for the other end.
const LONG_AFTER: Duration = Duration::from_secs(60);

/// 1 January 2027, when every world begins.
const BEGINNING: u64 = 1_798_761_600_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Power {
    On,
    /// Still there, but nothing in it moves.
    Frozen,
    /// This daemon is gone for good. The next one has a switch of its own.
    Off,
}

/// Something that tests change and others wait for. It wakes them in the order
/// that they came, where Tokio's `watch` channel would pick at random.
struct Switch<T> {
    state: Mutex<T>,
    flipped: Notify,
}

impl<T> Switch<T> {
    fn new(state: T) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(state),
            flipped: Notify::new(),
        })
    }

    fn read(&self) -> MutexGuard<'_, T> {
        lock(&self.state)
    }

    fn flip(&self, change: impl FnOnce(&mut T)) {
        change(&mut self.read());
        self.flipped.notify_waiters();
    }

    /// Resolves at the first flip after this call, so call it before `read`.
    fn next_flip(&self) -> Notified<'_> {
        self.flipped.notified()
    }
}

/// Runs `task` while the power is on. Once it is off, `task` is gone.
async fn powered<T>(power: Arc<Switch<Power>>, task: impl Future<Output = T>) -> T {
    let mut task = Box::pin(task);

    loop {
        let flipped = power.next_flip();
        let now = *power.read();

        match now {
            Power::On => tokio::select! {
                biased;
                () = flipped => {}
                output = &mut task => return output,
            },
            Power::Frozen => flipped.await,
            Power::Off => {
                drop(task);
                return pending().await;
            }
        }
    }
}

/// A host by its number, or a run of them, such as a region.
pub type Place = Range<usize>;

/// Which way the network lets things through.
#[derive(Default)]
struct Paths {
    /// The number of each host's region.
    regions: Vec<usize>,
    links: BTreeMap<(usize, usize), Quality>,
    /// Hosts whose own connection is bad.
    degraded: BTreeMap<usize, Quality>,
    /// Nothing gets from the first of each to the second.
    cuts: Vec<(Place, Place)>,
}

impl Paths {
    /// What happens to a packet on its way, or `None` if it cannot get there.
    fn between(&self, from: usize, to: usize) -> Option<Quality> {
        if self
            .cuts
            .iter()
            .any(|(a, b)| a.contains(&from) && b.contains(&to))
        {
            return None;
        }

        let regions = (self.regions[from], self.regions[to]);
        let link = if regions.0 == regions.1 {
            Quality::default()
        } else {
            *self.links.get(&regions)?
        };
        let own = self.degraded.get(&from).copied().unwrap_or_default();

        Some(Quality {
            delay_ms: link.delay_ms + own.delay_ms,
            jitter_ms: link.jitter_ms + own.jitter_ms,
            loss_percent: link.loss_percent.max(own.loss_percent),
        })
    }
}

struct Knock {
    caller: Caller<Line>,
    answered: oneshot::Sender<()>,
}

/// Where calls to a daemon go.
#[derive(Clone)]
struct Door {
    /// Only members get in.
    members: Arc<Members>,
    knocks: mpsc::UnboundedSender<Knock>,
    power: Arc<Switch<Power>>,
}

/// Whether a host hangs up on a call of this kind.
type Refuses = Box<dyn FnMut(Protocol) -> bool + Send>;

struct Network {
    paths: Arc<Switch<Paths>>,
    /// Hosts that hang up on some calls.
    refusals: Mutex<BTreeMap<usize, Refuses>>,
    /// Every call that got through, from which host to which.
    calls: Mutex<Vec<(usize, usize, Protocol)>>,
    /// One for each host that is on.
    doors: Mutex<BTreeMap<usize, Door>>,
    dice: Mutex<StdRng>,
    names: Vec<String>,
    /// The hosts by the start of their IDs, to make the log readable.
    ids: Vec<HostId>,
    log: Mutex<Vec<String>>,
    beginning: Instant,
}

impl Network {
    /// Waits as long as something takes to get from one host to another, which
    /// is for ever if it cannot. What is lost on the way is sent again.
    async fn cross(&self, from: usize, to: usize) {
        loop {
            let flipped = self.paths.next_flip();
            let quality = self.paths.read().between(from, to);

            let Some(quality) = quality else {
                flipped.await;
                continue;
            };

            let (early_or_late, is_lost) = {
                let mut dice = lock(&self.dice);

                (
                    dice.random_range(0..=2 * quality.jitter_ms),
                    dice.random_range(0..100) < quality.loss_percent,
                )
            };
            let delay = (quality.delay_ms + early_or_late).saturating_sub(quality.jitter_ms);
            // Even next door is not here.
            sleep(Duration::from_micros(200 + 1000 * u64::from(delay))).await;

            // It may have been cut while this was on its way.
            if !is_lost && self.paths.read().between(from, to).is_some() {
                return;
            }

            sleep(RESEND).await;
        }
    }

    /// Lays a pipe from one host to another, and returns the end to write to
    /// and the end to read from. `power` is that of the host that writes.
    fn pipe(
        self: &Arc<Self>,
        from: usize,
        to: usize,
        power: Arc<Switch<Power>>,
    ) -> (DuplexStream, DuplexStream) {
        let (send, mut sent) = duplex(WINDOW);
        let (mut arrived, receive) = duplex(WINDOW);
        let network = self.clone();
        tokio::spawn(async move {
            let mut window = vec![0; WINDOW];

            loop {
                let len = sent.read(&mut window).await.unwrap_or(0);

                // A host that dies does not say goodbye.
                if len == 0 && *power.read() == Power::Off {
                    return sleep(LONG_AFTER).await;
                }

                network.cross(from, to).await;

                if len == 0 || arrived.write_all(&window[..len]).await.is_err() {
                    return;
                }
            }
        });

        (send, receive)
    }

    fn note(&self, host: usize, line: fmt::Arguments<'_>) {
        let mut line = line.to_string();

        for (id, name) in self.ids.iter().zip(&self.names) {
            line = line.replace(&id.to_string(), name);
        }

        let time = self.beginning.elapsed().as_secs_f64();
        let name = &self.names[host];
        lock(&self.log).push(format!("{time:9.3} {name}: {line}"));
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("no panic")
}

/// One end of a call.
struct Line {
    send: DuplexStream,
    receive: DuplexStream,
}

impl Call for Line {
    type Send = DuplexStream;
    type Receive = DuplexStream;

    fn streams(&mut self) -> (&mut DuplexStream, &mut DuplexStream) {
        (&mut self.send, &mut self.receive)
    }

    fn hang_up(self) {}

    async fn hung_up(mut self) {
        drop(self.receive.read_to_end(&mut vec![]).await);
    }
}

/// Names the simulated kind of world.
enum Simulated {}

impl Platform for Simulated {
    type Clock = Clock;
    type Timer = Timer;
    type Entropy = Entropy;
    type Log = Log;
    type Tasks = Tasks;
    type Directory = Disk;
    type Network = Plug;
    type Commands = Socket;
}

/// A host's own clock, which can be wrong by any number of milliseconds.
#[derive(Clone)]
struct Clock {
    beginning: Instant,
    wrong_by: Arc<AtomicI64>,
}

impl effects::Clock for Clock {
    fn now(&self) -> WallTime {
        let right = BEGINNING + self.beginning.elapsed().as_millis() as u64;
        WallTime::from_millis(right.saturating_add_signed(self.wrong_by.load(Ordering::Relaxed)))
    }
}

/// Tokio's timers, on a clock that jumps ahead whenever every task waits.
#[derive(Clone)]
struct Timer {
    beginning: Instant,
}

impl effects::Timer for Timer {
    fn elapsed(&self) -> Duration {
        self.beginning.elapsed()
    }

    fn sleep(&self, time: Duration) -> impl Future<Output = ()> + Send {
        sleep(time)
    }
}

/// Secrets that anyone with the seed can foresee.
#[derive(Clone)]
pub struct Entropy(Arc<Mutex<StdRng>>);

impl Entropy {
    pub fn new(dice: StdRng) -> Self {
        Self(Arc::new(Mutex::new(dice)))
    }
}

impl effects::Entropy for Entropy {
    fn secret(&self) -> [u8; 32] {
        lock(&self.0).random()
    }
}

#[derive(Clone)]
struct Log {
    host: usize,
    network: Arc<Network>,
}

impl effects::Log for Log {
    fn line(&self, line: fmt::Arguments<'_>) {
        self.network.note(self.host, line);
    }
}

/// Everything that a daemon does, which all stops when its power does.
#[derive(Clone)]
struct Tasks {
    power: Arc<Switch<Power>>,
}

impl effects::Tasks for Tasks {
    fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(powered(self.power.clone(), task));
    }

    fn spawn_in<T: Send + 'static>(
        &self,
        set: &mut JoinSet<T>,
        task: impl Future<Output = T> + Send + 'static,
    ) {
        set.spawn(powered(self.power.clone(), task));
    }

    async fn block<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        Ok(work())
    }
}

/// Where a host gives commands to its own daemon.
struct Socket(AsyncMutex<mpsc::UnboundedReceiver<DuplexStream>>);

impl effects::Commands for Socket {
    type Stream = DuplexStream;

    async fn accept(&self) -> io::Result<DuplexStream> {
        match self.0.lock().await.recv().await {
            Some(stream) => Ok(stream),
            // The test has no more to say.
            None => pending().await,
        }
    }
}

/// Where one host is plugged into the network.
struct Plug {
    number: usize,
    id: HostId,
    network: Arc<Network>,
    power: Arc<Switch<Power>>,
    door: AsyncMutex<mpsc::UnboundedReceiver<Knock>>,
}

impl effects::Network for Plug {
    type Call = Line;

    async fn dial(&self, member: &Member, protocol: Protocol) -> Result<Line> {
        let (from, to) = (self.number, usize::from(member.address.port()));
        self.network.cross(from, to).await;

        // Where nobody is at home, nobody says so.
        let Some(door) = lock(&self.network.doors).get(&to).cloned() else {
            return pending().await;
        };

        lock(&self.network.calls).push((from, to, protocol));

        let is_refused = lock(&self.network.refusals)
            .get_mut(&to)
            .is_some_and(|refuses| refuses(protocol));

        if is_refused || door.members.get(&self.id).is_none() {
            bail!("it hung up");
        }

        let (send, far_receive) = self.network.pipe(from, to, self.power.clone());
        let (far_send, receive) = self.network.pipe(to, from, door.power);
        let (answered, is_answered) = oneshot::channel();
        let caller = Caller {
            id: self.id,
            protocol,
            call: Line {
                send: far_send,
                receive: far_receive,
            },
        };

        if door.knocks.send(Knock { caller, answered }).is_err() || is_answered.await.is_err() {
            return pending().await;
        }

        self.network.cross(to, from).await;
        Ok(Line { send, receive })
    }

    async fn accept(&self) -> Option<Caller<Line>> {
        loop {
            let Knock { caller, answered } = self.door.lock().await.recv().await?;

            // Whoever knocked while this host was frozen has left.
            if answered.send(()).is_ok() {
                return Some(caller);
            }
        }
    }
}

/// A machine, whether it is on or not.
struct Machine {
    disk: Disk,
    clock: Clock,
    entropy: Entropy,
    /// What its members file says.
    members: Vec<Member>,

    running: Option<Running>,
}

struct Running {
    daemon: Arc<Daemon<Simulated>>,
    power: Arc<Switch<Power>>,
    commands: mpsc::UnboundedSender<DuplexStream>,
    stop: oneshot::Sender<Result<()>>,
    task: JoinHandle<Result<()>>,
}

/// A band, and everything that can happen to it. Hosts go by their numbers.
pub struct Band {
    network: Arc<Network>,
    sync_every: Interval,
    regions: BTreeMap<String, Place>,
    machines: Vec<Machine>,
}

impl Band {
    /// Starts every host, each of which syncs once a second.
    pub fn start(description: &Description, seed: u64) -> Self {
        let mut band = Self::off(description, "1", seed);
        band.boot_all();
        band
    }

    /// Lays out a band whose hosts are all off, but have their keys. `seed`
    /// decides all that is left to chance, the keys as well.
    pub fn off(description: &Description, sync_every: &str, seed: u64) -> Self {
        let mut seeds = StdRng::seed_from_u64(seed);
        let mut paths = Paths::default();
        let (mut regions, mut names) = (BTreeMap::new(), vec![]);

        for (number, (region, &size)) in description.hosts.iter().enumerate() {
            let first = names.len();
            names.extend((1..=size).map(|n| format!("{region}-{n}")));
            paths.regions.resize(names.len(), number);
            regions.insert(region.clone(), first..names.len());
        }

        for (a, others) in &description.links {
            for (b, quality) in others {
                let [a, b] = [a, b].map(|name| paths.regions[regions[name].start]);
                paths.links.extend([((a, b), *quality), ((b, a), *quality)]);
            }
        }

        let beginning = Instant::now();
        let (mut machines, mut members) = (vec![], vec![]);

        for port in 0..names.len() as u16 {
            // A stream of its own for each host, so that none disturbs another.
            let entropy = Entropy::new(StdRng::from_rng(&mut seeds));
            let disk = Disk::default();
            let keys = Home::new(disk.clone()).keygen(&entropy);
            let keys = keys.expect("the disk works");
            members.push(Member {
                id: keys.working_key.id(),
                endpoint_id: keys.endpoint_key.public(),
                address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            });
            machines.push(Machine {
                disk,
                clock: Clock {
                    beginning,
                    wrong_by: Arc::default(),
                },
                entropy,
                members: vec![],
                running: None,
            });
        }

        for machine in &mut machines {
            machine.members.clone_from(&members);
        }

        Self {
            sync_every: sync_every.parse().expect("an interval"),
            network: Arc::new(Network {
                paths: Switch::new(paths),
                refusals: Mutex::default(),
                calls: Mutex::default(),
                doors: Mutex::default(),
                dice: Mutex::new(StdRng::from_rng(&mut seeds)),
                names,
                ids: members.iter().map(|member| member.id).collect(),
                log: Mutex::default(),
                beginning,
            }),
            regions,
            machines,
        }
    }

    pub fn boot_all(&mut self) {
        self.hosts().for_each(|host| self.boot(host));
    }

    /// Takes `other` out of the members file that `host` starts with.
    pub fn unlist(&mut self, host: usize, other: usize) {
        let id = self.network.ids[other];
        self.machines[host].members.retain(|member| member.id != id);
    }

    pub fn hosts(&self) -> Place {
        0..self.machines.len()
    }

    pub fn regions(&self) -> impl Iterator<Item = &Place> {
        self.regions.values()
    }

    pub fn boot(&mut self, host: usize) {
        let Machine {
            disk,
            clock,
            entropy,
            members,
            running,
        } = &mut self.machines[host];
        assert!(running.is_none(), "it is on already");
        let members = Members::new(members.iter().copied()).expect("each host is another");
        let members = Arc::new(members);
        let power = Switch::new(Power::On);
        let (knocks, door) = mpsc::unbounded_channel();
        let door_to = Door {
            members: members.clone(),
            knocks,
            power: power.clone(),
        };
        lock(&self.network.doors).insert(host, door_to);
        self.network.note(host, format_args!("- boots"));

        let home = Home::new(disk.clone());
        let keys = home.keys().expect("it has its keys");
        let (commands, socket) = mpsc::unbounded_channel();
        let effects = Effects::<Simulated> {
            clock: clock.clone(),
            timer: Timer {
                beginning: self.network.beginning,
            },
            entropy: entropy.clone(),
            log: Log {
                host,
                network: self.network.clone(),
            },
            tasks: Tasks {
                power: power.clone(),
            },
            home: home.lock().expect("no other daemon runs here"),
            network: Plug {
                number: host,
                id: keys.working_key.id(),
                network: self.network.clone(),
                power: power.clone(),
                door: AsyncMutex::new(door),
            },
            commands: Socket(AsyncMutex::new(socket)),
        };
        let options = Options {
            working_key: keys.working_key,
            members,
            sync_every: self.sync_every,
        };
        let (stop, stopped) = oneshot::channel();
        let daemon = Daemon::new(effects, options).expect("it saved its own announcement");
        let run = daemon.clone().run(async { stopped.await? });
        *running = Some(Running {
            task: tokio::spawn(powered(power.clone(), run)),
            daemon,
            power,
            commands,
            stop,
        });
    }

    fn take(&mut self, host: usize) -> Running {
        self.machines[host].running.take().expect("it is on")
    }

    fn running(&self, host: usize) -> &Running {
        self.machines[host].running.as_ref().expect("it is on")
    }

    /// Nothing of the daemon is left but its files.
    pub fn kill(&mut self, host: usize) {
        self.network.note(host, format_args!("- is killed"));
        self.turn_off(host);
        self.machines[host].disk.crash();
    }

    /// Nothing is left but what a power cut leaves of its files. Out of the
    /// changes that it could undo, it undoes this many, or as many as there
    /// are.
    pub fn cut_power(&mut self, host: usize, undone: usize) {
        let disk = self.machines[host].disk.clone();
        let undone = undone.min(disk.at_risk());
        self.network
            .note(host, format_args!("- loses power, and {undone} changes"));
        self.turn_off(host);
        disk.lose_power(undone);
    }

    fn turn_off(&mut self, host: usize) {
        lock(&self.network.doors).remove(&host);
        self.take(host).power.flip(|power| *power = Power::Off);
    }

    /// Asks the daemon to stop, and waits until it has.
    pub async fn stop(&mut self, host: usize) {
        self.network.note(host, format_args!("- is stopped"));
        let Running {
            stop, task, power, ..
        } = self.take(host);
        stop.send(Ok(())).expect("it is running");
        let result = task.await.expect("no panic");
        result.expect("it stops well");
        lock(&self.network.doors).remove(&host);
        power.flip(|power| *power = Power::Off);
        self.machines[host].disk.crash();
    }

    pub fn freeze(&self, host: usize) {
        self.network.note(host, format_args!("- freezes"));
        self.running(host)
            .power
            .flip(|power| *power = Power::Frozen);
    }

    pub fn thaw(&self, host: usize) {
        self.network.note(host, format_args!("- thaws"));
        self.running(host).power.flip(|power| *power = Power::On);
    }

    /// Sets the host's clock this many milliseconds ahead of the right time, or
    /// behind it.
    pub fn set_clock(&self, host: usize, wrong_by: i64) {
        self.network
            .note(host, format_args!("- has a clock wrong by {wrong_by} ms"));
        let clock = &self.machines[host].clock;
        clock.wrong_by.store(wrong_by, Ordering::Relaxed);
    }

    /// Lets nothing through from one place to another, until all is mended.
    pub fn cut(&self, from: &Place, to: &Place) {
        self.network
            .note(from.start, format_args!("- cut: {from:?} to {to:?}"));
        self.network
            .paths
            .flip(|paths| paths.cuts.push((from.clone(), to.clone())));
    }

    pub fn mend(&self) {
        self.network.note(0, format_args!("- every cut is mended"));
        self.network.paths.flip(|paths| paths.cuts.clear());
    }

    /// Worsens all that `host` sends, on top of what links do.
    pub fn degrade(&self, host: usize, quality: Quality) {
        self.network.note(host, format_args!("- gets {quality:?}"));
        self.network.paths.flip(|paths| {
            paths.degraded.insert(host, quality);
        });
    }

    /// Makes the host hang up on each call that `refuses` says it does.
    pub fn refuse(&self, host: usize, refuses: impl FnMut(Protocol) -> bool + Send + 'static) {
        lock(&self.network.refusals).insert(host, Box::new(refuses));
    }

    /// How many calls of this kind have got through from one host to any of
    /// `to`, refused or not.
    pub fn calls(&self, from: usize, to: &Place, kind: Protocol) -> usize {
        let calls = lock(&self.network.calls);
        let such = calls
            .iter()
            .filter(|(a, b, protocol)| *a == from && to.contains(b) && *protocol == kind);

        such.count()
    }

    /// Lets the band go on for a while, by its own clock.
    pub async fn pass(&self, time: Duration) {
        sleep(time).await;
    }

    /// Has the host announce something, and returns it as saved.
    pub fn announce(&self, host: usize, payload: &str) -> Announcement {
        self.network
            .note(host, format_args!("- announces {payload}"));

        self.try_announce(host, payload)
            .expect("nothing stands in its way")
    }

    fn try_announce(&self, host: usize, payload: &str) -> Result<Announcement> {
        let payload = Payload::new(payload.to_owned()).expect("it is short");
        let time = self.running(host).daemon.announce(payload)?;
        let saved = self.saved(host).expect("it was saved");
        assert_eq!(saved.time(), time);
        Ok(saved)
    }

    /// Has the host announce something on a disk that works for only this many
    /// more operations. Returns the announcement if it was confirmed.
    pub fn announce_on_failing_disk(
        &self,
        host: usize,
        payload: &str,
        operations: usize,
    ) -> Option<Announcement> {
        self.network.note(
            host,
            format_args!("- announces {payload}, and its disk fails after {operations} operations"),
        );
        self.machines[host].disk.fail_after(operations);
        let payload = Payload::new(payload.to_owned()).expect("it is short");
        let result = self.running(host).daemon.announce(payload);
        let time = result.ok()?;
        // One more, to read what was saved.
        self.machines[host].disk.fail_after(1);
        self.saved(host).filter(|saved| saved.time() == time)
    }

    /// The announcement on the host's disk.
    pub fn saved(&self, host: usize) -> Option<Announcement> {
        let bytes = self.machines[host].disk.read("announcement").ok()?;
        Some(Announcement::decode(bytes).expect("it is whole"))
    }

    /// Gives the host's daemon a local command, and returns the stream that its
    /// answer comes on. The daemon goes on until that is dropped.
    pub async fn command(&self, host: usize, command: &str) -> DuplexStream {
        let (mut near, far) = duplex(WINDOW);
        let sent = self.running(host).commands.send(far);
        sent.expect("the daemon listens");
        let written = near.write_all(format!("{command}\n").as_bytes()).await;
        written.expect("the daemon listens");
        near
    }

    /// Lets the band go on until what `host` knows is as wanted. Returns how
    /// long that took, by the clock of this world.
    pub async fn until(
        &self,
        host: usize,
        what: &str,
        mut holds: impl FnMut(&Registry) -> bool,
    ) -> Duration {
        let start = Instant::now();
        let mut known = self.running(host).daemon.known().follow();
        let found = timeout(PATIENCE, known.wait_for(|registry| holds(registry))).await;
        assert!(
            found.is_ok(),
            "{} never got there: {what}",
            self.network.names[host]
        );

        start.elapsed()
    }

    pub async fn until_sees(&self, host: usize, about: usize, expected: Liveness) -> Duration {
        let (id, name) = (self.network.ids[about], &self.network.names[about]);

        self.until(host, &format!("{name} is {expected}"), |registry| {
            registry.member(&id).expect("a member").liveness == expected
        })
        .await
    }

    /// Lets the band go on for `time`, in which `host` must not see `about`
    /// like that for even a moment.
    pub async fn never_sees(&self, host: usize, about: usize, unwanted: Liveness, time: Duration) {
        let id = self.network.ids[about];
        let mut known = self.running(host).daemon.known().follow();
        let seen =
            known.wait_for(|registry| registry.member(&id).expect("a member").liveness == unwanted);
        assert!(
            timeout(time, seen).await.is_err(),
            "it saw it as {unwanted}"
        );
    }

    /// `None` stands for a host that has never announced anything.
    pub async fn until_knows(&self, host: usize, about: usize, expected: Option<&Announcement>) {
        let (id, name) = (self.network.ids[about], &self.network.names[about]);
        let expected = expected.map(Announcement::as_bytes);
        self.until(host, &format!("the last record of {name}"), |registry| {
            registry.announcement(&id).map(Announcement::as_bytes) == expected
        })
        .await;
    }

    pub fn name(&self, host: usize) -> &str {
        &self.network.names[host]
    }

    pub fn id(&self, host: usize) -> String {
        self.network.ids[host].to_string()
    }

    /// Everything that happened, and when. Hosts go by their names there.
    pub fn log(&self) -> Vec<String> {
        lock(&self.network.log).clone()
    }

    /// How often `host` has logged something with `text` in it.
    pub fn logged(&self, host: usize, text: &str) -> usize {
        let host = format!(" {}: ", self.network.names[host]);
        let log = lock(&self.network.log);
        let such = log
            .iter()
            .filter(|line| line.contains(&host) && line.contains(text));

        such.count()
    }
}

impl Drop for Band {
    fn drop(&mut self) {
        if thread::panicking() {
            let log = self.log();
            let last = &log[log.len().saturating_sub(200)..];
            eprintln!("{}", last.join("\n"));
        }
    }
}
