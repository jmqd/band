//! Drives the real binary: each host is its own process with its own keys.

#![allow(dead_code, reason = "each test file uses its own part")]

use std::{
    fs,
    io::{BufRead, BufReader},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use tempfile::TempDir;

pub struct Host {
    pub home: PathBuf,
    /// This host's line in the members file.
    pub line: String,
}

pub struct Running(Child);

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

pub fn hosts<const N: usize>(dir: &TempDir) -> [Host; N] {
    // Hold every port until all are chosen, so that no two hosts share one.
    let ports: [UdpSocket; N] =
        std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").expect("a free UDP port"));

    std::array::from_fn(|n| {
        let home = dir.path().join(n.to_string());
        let init = band().arg("init").arg("--home").arg(&home).output();
        let init = init.expect("band init runs");
        assert!(init.status.success(), "{init:?}");
        let address = ports[n].local_addr().expect("a bound address");

        Host {
            home,
            line: format!("{} {address}", stdout(&init).trim()),
        }
    })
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
    pub fn id(&self) -> &str {
        self.line.split(' ').next().expect("a line holds an ID")
    }

    pub fn daemon(&self, members: &Path) -> Command {
        let mut command = band();
        command.arg("run").arg("--home").arg(&self.home);
        command.arg("--members").arg(members);
        command
    }

    /// Starts the daemon and waits until it is ready.
    pub fn run(&self, members: &Path) -> Running {
        let mut child = self
            .daemon(members)
            .stdout(Stdio::piped())
            .spawn()
            .expect("band run starts");
        let output = child.stdout.take().expect("stdout is piped");
        let running = Running(child);
        let mut line = String::new();
        BufReader::new(output)
            .read_line(&mut line)
            .expect("the daemon's output is text");
        assert!(line.starts_with("ready "), "the daemon said {line:?}");
        running
    }

    /// Checks that the daemon refuses to start, and says why.
    pub fn fails_to_run(&self, members: &Path, why: &str) {
        let output = self.daemon(members).output().expect("band runs");
        assert!(!output.status.success(), "{output:?}");
        assert!(stderr(&output).contains(why), "{output:?}");
    }

    pub fn command(&self, name: &str, input: &[&str]) -> Command {
        let mut command = band();
        command.arg(name).arg("--home").arg(&self.home).args(input);
        command
    }

    pub fn ask(&self, name: &str, input: &[&str]) -> Output {
        self.command(name, input).output().expect("band runs")
    }

    /// Publishes `value` and returns its sequence number.
    pub fn publish(&self, value: &str) -> u64 {
        let output = self.ask("publish", &[value]);
        assert!(output.status.success(), "{output:?}");
        stdout(&output).trim().parse().expect("a sequence number")
    }

    /// What this host's daemon knows of `about`: `<sequence> <value>` or `-`.
    pub fn record_of(&self, about: &Host) -> String {
        let output = self.ask("records", &[]);
        assert!(output.status.success(), "{output:?}");

        line_about(&stdout(&output), about)
            .split_once(' ')
            .expect("a record follows the ID")
            .1
            .to_owned()
    }

    pub fn eventually_knows(&self, about: &Host, expected: &str) {
        let deadline = Instant::now() + Duration::from_secs(20);

        loop {
            let known = self.record_of(about);

            if known == expected {
                return;
            }

            assert!(
                Instant::now() < deadline,
                "still {known:?}, not {expected:?}"
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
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
