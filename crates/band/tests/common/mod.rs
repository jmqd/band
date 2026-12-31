//! Drives the real binary: each host is its own process with its own keys.

#![allow(dead_code, reason = "each test file uses its own part")]

use std::{
    fs,
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, ChildStderr, Command, Output, Stdio},
    sync::{
        Arc, Condvar, LazyLock, Mutex,
        atomic::{AtomicU16, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use band::sync;
use band_core::ping;
use iroh::{
    Endpoint, RelayMode, SecretKey,
    endpoint::{Builder, presets},
};
use rustls::crypto::aws_lc_rs;
use tempfile::TempDir;

/// How long anything may take before a test gives up on it. In the lab, a host
/// may need several syncs with every other, many of which time out.
pub const PATIENCE: Duration = Duration::from_secs(90);

pub struct Host {
    pub home: PathBuf,
    /// This host's line in the members file.
    pub line: String,
}

#[must_use = "dropping it kills the daemon"]
pub struct Running(Child);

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

    pub fn lines(&self) -> Vec<String> {
        self.lines.lock().expect("no panic").clone()
    }

    pub fn count(&self, text: &str) -> usize {
        let lines = self.lines();
        lines.iter().filter(|line| line.contains(text)).count()
    }

    /// Waits until some line contains `text`.
    pub fn until_says(&self, text: &str) {
        self.until_says_times(text, 1);
    }

    pub fn until_says_times(&self, text: &str, times: usize) {
        let lines = self.lines.lock().expect("no panic");
        let said = |lines: &[String]| lines.iter().filter(|line| line.contains(text)).count();
        let (lines, waited) = self
            .grown
            .wait_timeout_while(lines, PATIENCE, |lines| said(lines) < times)
            .expect("no panic");
        drop(lines);
        assert!(!waited.timed_out(), "it never said {text:?} {times} times");
    }
}

impl Drop for Running {
    /// Kills the daemon as a crash would, with no chance to clean up.
    fn drop(&mut self) {
        // Both fail only if the daemon has already exited.
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

pub fn band() -> Command {
    Command::new(env!("CARGO_BIN_EXE_band"))
}

/// An endpoint that speaks to the daemon's level of cryptography.
pub fn endpoint(key: SecretKey) -> Builder {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::SECP384R1MLKEM1024];

    Endpoint::builder(presets::Empty)
        .crypto_provider(Arc::new(provider))
        .relay_mode(RelayMode::Disabled)
        .secret_key(key)
}

pub fn hosts<const N: usize>(dir: &TempDir) -> [Host; N] {
    std::array::from_fn(|n| {
        let address = (Ipv4Addr::LOCALHOST, free_port()).into();
        Host::new(dir.path().join(n.to_string()), address)
    })
}

/// Returns a port that no other test gets, below the range that systems hand
/// out by themselves. Trying it first would do harm: on macOS a process that
/// another test starts at that moment can inherit the socket and keep it.
fn free_port() -> u16 {
    static NEXT: LazyLock<AtomicU16> =
        LazyLock::new(|| AtomicU16::new(rand::random_range(10_000..25_000)));

    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub fn members(dir: &TempDir, name: &str, hosts: &[&Host]) -> PathBuf {
    let path = dir.path().join(name);
    let lines: String = hosts
        .iter()
        .map(|host| format!("{}\n", host.line))
        .collect();
    fs::write(&path, lines).expect("the members file is writable");
    path
}

impl Host {
    /// Creates the keys of a host that will listen on `address`.
    pub fn new(home: PathBuf, address: SocketAddr) -> Self {
        let keygen = band().arg("keygen").arg("--home").arg(&home).output();
        let keygen = keygen.expect("band keygen runs");
        assert!(keygen.status.success(), "{keygen:?}");
        let line = format!("{} {address}", stdout(&keygen).trim());
        Self { home, line }
    }

    pub fn id(&self) -> &str {
        self.line.split(' ').next().expect("a line holds an ID")
    }

    pub fn endpoint_id(&self) -> &str {
        self.line
            .split(' ')
            .nth(1)
            .expect("a line has three fields")
    }

    pub fn address(&self) -> SocketAddr {
        let address = self.line.rsplit(' ').next();
        let address = address.expect("a line ends in an address");
        address.parse().expect("an address")
    }

    /// A daemon that syncs every second.
    pub fn daemon(&self, members: &Path) -> Command {
        self.daemon_every("1", members)
    }

    pub fn daemon_every(&self, seconds: &str, members: &Path) -> Command {
        let mut command = band();
        command.arg("daemon").arg("--home").arg(&self.home);
        command.arg("--members").arg(members);
        command.arg(format!("--sync-every={seconds}"));
        command
    }

    pub fn run(&self, members: &Path) -> Running {
        Running::start(&mut self.daemon(members))
    }

    /// Takes this host's place on the network, for a test that answers calls
    /// by hand.
    pub async fn endpoint(&self) -> Endpoint {
        let key = fs::read(self.home.join("ed25519.key")).expect("the key is readable");
        let key = key[..].try_into().expect("a key is 32 bytes");

        endpoint(SecretKey::from_bytes(key))
            .alpns(
                [ping::ALPN, sync::ALPN, sync::NEWS_ALPN]
                    .map(Vec::from)
                    .into(),
            )
            .clear_ip_transports()
            .bind_addr(self.address())
            .expect("one address")
            .bind()
            .await
            .expect("the address is free")
    }
}

impl Running {
    /// Starts a daemon and waits until it is ready.
    pub fn start(daemon: &mut Command) -> Self {
        let mut child = daemon
            .stdout(Stdio::piped())
            .spawn()
            .expect("the daemon starts");
        let output = child.stdout.take().expect("stdout is piped");
        let running = Running(child);
        let mut line = String::new();
        BufReader::new(output)
            .read_line(&mut line)
            .expect("the daemon's output is text");
        assert!(line.starts_with("ready "), "the daemon said {line:?}");
        running
    }

    /// Starts a daemon whose log goes to `log`.
    pub fn start_logged(daemon: &mut Command, log: &Arc<Log>) -> Self {
        let mut running = Self::start(daemon.stderr(Stdio::piped()));
        log.follow(running.0.stderr.take().expect("stderr is piped"));
        running
    }

    /// Stops the process where it is, as when a virtual machine is paused.
    pub fn freeze(&self) {
        assert!(signal("STOP", self.0.id()));
    }

    pub fn thaw(&self) {
        assert!(signal("CONT", self.0.id()));
    }

    /// Asks the daemon to stop, and checks that it does.
    pub fn stops(mut self) {
        assert!(signal("TERM", self.0.id()));
        let (done, exited) = mpsc::channel();
        thread::spawn(move || done.send(self.0.wait()));
        let exit = exited.recv_timeout(PATIENCE).expect("the daemon stops");
        let exit = exit.expect("the daemon can be waited for");
        assert!(exit.success(), "{exit:?}");
    }
}

impl Host {
    /// Checks that the daemon refuses to start, and says why.
    pub fn fails_to_run(&self, members: &Path, why: &str) {
        let output = finish(self.daemon(members));
        assert!(!output.status.success(), "{output:?}");
        assert!(stderr(&output).contains(why), "{output:?}");
    }

    pub fn command(&self, name: &str, input: &[&str]) -> Command {
        let mut command = band();
        command.arg(name).arg("--home").arg(&self.home).args(input);
        command
    }

    pub fn ask(&self, name: &str, input: &[&str]) -> Output {
        finish(self.command(name, input))
    }

    /// Announces `payload` and returns its time, which sorts as text.
    pub fn announce(&self, payload: &str) -> String {
        let output = self.ask("announce", &[payload]);
        assert!(output.status.success(), "{output:?}");
        stdout(&output).trim().to_owned()
    }

    /// What this host's daemon knows of `about`: whether it is up, how long ago
    /// it was heard or `-`, and then `<time> <payload>` or `-`.
    fn view_of(&self, about: &Host) -> [String; 3] {
        let output = self.ask("members", &[]);
        assert!(output.status.success(), "{output:?}");
        view(line_about(&stdout(&output), about))
    }

    /// Follows what this host makes of `about` until it is as wanted. Every
    /// change arrives by itself, so nothing is asked twice or missed.
    fn until(&self, about: &Host, what: &str, wanted: impl Fn(&[String; 3]) -> bool) {
        let mut watch = self
            .command("watch", &[])
            .stdout(Stdio::piped())
            .spawn()
            .expect("band runs");
        let output = BufReader::new(watch.stdout.take().expect("stdout is piped"));
        let _watch = Running(watch);
        let (send, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in output.lines().map_while(Result::ok) {
                // Nobody listens any more once all is as wanted.
                if send.send(line).is_err() {
                    return;
                }
            }
        });
        let deadline = Instant::now() + PATIENCE;

        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = lines.recv_timeout(left).unwrap_or_else(|e| {
                panic!(
                    "gave up waiting until {} {what} {}: {e}",
                    self.address(),
                    about.address()
                )
            });

            if line.starts_with(about.id()) && wanted(&view(&line)) {
                return;
            }
        }
    }

    pub fn record_of(&self, about: &Host) -> String {
        let [.., record] = self.view_of(about);
        record
    }

    /// The payload alone, or `-`.
    pub fn payload_of(&self, about: &Host) -> String {
        payload_in(&self.record_of(about)).to_owned()
    }

    pub fn liveness_of(&self, about: &Host) -> String {
        let [liveness, ..] = self.view_of(about);
        liveness
    }

    /// How long ago this host last heard from `about`, or `-`.
    pub fn heard_of(&self, about: &Host) -> String {
        let [_, heard, _] = self.view_of(about);
        heard
    }

    pub fn eventually_sees(&self, about: &Host, expected: &str) {
        self.until(about, &format!("says {expected} of"), |[liveness, ..]| {
            liveness == expected
        });
    }

    /// Waits for a record as `record_of` returns it.
    pub fn eventually_holds(&self, about: &Host, expected: &str) {
        self.until(about, &format!("holds {expected:?} of"), |[.., record]| {
            record == expected
        });
    }

    pub fn eventually_knows(&self, about: &Host, expected: &str) {
        self.until(about, &format!("learns {expected:?} of"), |[.., record]| {
            payload_in(record) == expected
        });
    }
}

/// What a line says after the ID: whether the member is up, how long ago it was
/// heard, and its record.
fn view(line: &str) -> [String; 3] {
    let mut fields = line.splitn(4, ' ').skip(1);
    [(); 3].map(|()| fields.next().expect("four fields").to_owned())
}

/// The payload alone, or `-`.
fn payload_in(record: &str) -> &str {
    record
        .split_once(' ')
        .map_or(record, |(_, payload)| payload)
}

/// Runs a command to its end, and fails if it does not get there in time.
fn finish(mut command: Command) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = command.spawn().expect("band runs");
    let pid = child.id();
    let (done, output) = mpsc::channel();
    thread::spawn(move || done.send(child.wait_with_output()));

    match output.recv_timeout(PATIENCE) {
        Ok(output) => output.expect("the command can be waited for"),
        Err(_) => {
            signal("TERM", pid);
            panic!("{command:?} did not end")
        }
    }
}

/// Sends a signal through the shell, because small Linux images have no `kill`
/// program.
fn signal(name: &str, pid: u32) -> bool {
    let kill = Command::new("sh")
        .args(["-c", &format!("kill -{name} {pid}")])
        .status();
    kill.expect("sh runs").success()
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("output is text")
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("output is text")
}

/// The one line of `output` that mentions `host`.
pub fn line_about<'a>(output: &'a str, host: &Host) -> &'a str {
    let mut lines = output.lines().filter(|line| line.contains(host.id()));
    let found = lines.next().expect("every member is reported");
    assert_eq!(lines.next(), None, "a member is reported once");
    found
}
