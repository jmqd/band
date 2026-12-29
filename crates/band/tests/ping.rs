//! Drives the real binary: each host is its own process with its own key.

use std::{
    fs,
    io::{BufRead, BufReader},
    net::UdpSocket,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
};

use tempfile::TempDir;

struct Host {
    home: PathBuf,
    id: String,
    address: String,
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // Both fail only if the daemon has already exited.
        drop(self.0.kill());
        drop(self.0.wait());
    }
}

fn band() -> Command {
    Command::new(env!("CARGO_BIN_EXE_band"))
}

fn hosts<const N: usize>(dir: &TempDir) -> [Host; N] {
    // Hold every port until all are chosen, so that no two hosts share one.
    let ports: [UdpSocket; N] =
        std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").expect("a free UDP port"));
    std::array::from_fn(|n| {
        let home = dir.path().join(n.to_string());
        let init = band().arg("init").arg("--home").arg(&home).output();
        let init = init.expect("band init runs");
        assert!(init.status.success(), "{init:?}");
        let address = ports[n].local_addr().expect("a bound address").to_string();
        Host {
            home,
            id: stdout(&init).trim().to_owned(),
            address,
        }
    })
}

fn members(dir: &TempDir, name: &str, hosts: &[&Host]) -> PathBuf {
    let path = dir.path().join(name);
    let lines: String = hosts
        .iter()
        .map(|host| format!("{} {}\n", host.id, host.address))
        .collect();
    fs::write(&path, lines).expect("the members file is writable");
    path
}

fn run(host: &Host, members: &Path) -> Running {
    let mut child = band()
        .arg("run")
        .arg("--home")
        .arg(&host.home)
        .arg("--members")
        .arg(members)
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

fn ping(host: &Host) -> Output {
    let output = band().arg("ping").arg("--home").arg(&host.home).output();
    output.expect("band ping runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("output is text")
}

fn line<'a>(output: &'a str, host: &Host) -> &'a str {
    let mut lines = output.lines().filter(|line| line.contains(&host.id));
    let found = lines.next().expect("every member is reported");
    assert_eq!(lines.next(), None, "a member is reported once");
    found
}

#[test]
fn a_ping_from_any_host_gets_a_pong_from_every_member() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _running = hosts.each_ref().map(|host| run(host, &members));

    for from in &hosts {
        let output = ping(from);
        let text = stdout(&output);
        assert!(output.status.success(), "{text}");
        for host in &hosts {
            assert!(line(&text, host).starts_with("pong "), "{text}");
        }
    }
}

#[test]
fn a_dead_member_is_reported_and_the_others_still_answer() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [_first, _second, third] = hosts.each_ref().map(|host| run(host, &members));
    drop(third);

    let output = ping(&hosts[0]);
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(line(&text, &hosts[1]).starts_with("pong "), "{text}");
    assert!(line(&text, &hosts[2]).starts_with("lost "), "{text}");
}

#[test]
fn a_host_outside_the_band_gets_no_pong() {
    let dir = TempDir::new().unwrap();
    let [member, stranger]: [Host; 2] = hosts(&dir);
    let real = members(&dir, "members", &[&member]);
    let forged = members(&dir, "forged", &[&member, &stranger]);
    let _member = run(&member, &real);
    let _stranger = run(&stranger, &forged);

    let output = ping(&stranger);
    let text = stdout(&output);
    assert!(!output.status.success(), "{text}");
    assert!(line(&text, &member).starts_with("lost "), "{text}");
    assert!(line(&text, &member).contains("not a member"), "{text}");
}

#[test]
fn a_restarted_host_keeps_its_id_and_answers_again() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _first = run(&hosts[0], &members);
    // Killing the daemon leaves its socket file behind for the next one.
    drop(run(&hosts[1], &members));
    let _second = run(&hosts[1], &members);

    let output = ping(&hosts[0]);
    assert!(output.status.success(), "{}", stdout(&output));
}
