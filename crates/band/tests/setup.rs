//! What a person sees when setting a host up, and when it goes wrong.

mod common;

use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
};

use common::{Host, band, hosts, members, stderr, stdout};
use tempfile::TempDir;

#[test]
fn init_prints_the_same_ids_every_time() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let again = host.ask("init", &[]);
    assert!(host.line.starts_with(stdout(&again).trim()), "{again:?}");
}

#[test]
fn init_finishes_what_a_crash_left_half_done() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    fs::write(home.join("ml-dsa-87.new"), b"cut sho").unwrap();
    let init = || band().args(["init", "--home"]).arg(&home).output().unwrap();
    let first = init();
    assert!(first.status.success(), "{first:?}");
    assert_eq!(stdout(&init()), stdout(&first));
}

#[test]
fn a_daemon_without_keys_says_to_run_init() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let output = band()
        .args(["run", "--home", "nowhere", "--members"])
        .arg(members)
        .output()
        .unwrap();
    assert!(stderr(&output).contains("band init"), "{output:?}");
}

#[test]
fn a_daemon_refuses_a_members_file_that_is_wrong_and_says_where() {
    let dir = TempDir::new().unwrap();
    let [host, other]: [Host; 2] = hosts(&dir);
    let line = &host.line;

    let [id, endpoint, address] = line.split(' ').collect::<Vec<_>>()[..] else {
        panic!("a line has three fields: {line}")
    };

    let [other_id, other_endpoint, _] = other.line.split(' ').collect::<Vec<_>>()[..] else {
        panic!("a line has three fields")
    };

    let path = dir.path().join("members");

    for (text, why) in [
        (format!("{endpoint} {address}"), "members:1"),
        (format!("# old\n{endpoint} {address}"), "members:2"),
        (format!("{endpoint} {address}"), "expected `<host ID>"),
        (format!("{line}\n{line}"), "is listed twice"),
        (
            format!("{line}\n{id} {other_endpoint} {address}"),
            "is listed twice",
        ),
        (
            format!("{line}\nabc {other_endpoint} {address}"),
            "64 lowercase hex",
        ),
        (
            format!("{line}\n{other_id} abc {address}"),
            "bad endpoint ID",
        ),
        (
            format!("{line}\n{other_id} {other_endpoint} here"),
            "bad address",
        ),
        (other.line.clone(), "is not in the members file"),
        (
            format!("{id} {other_endpoint} {address}"),
            "another endpoint",
        ),
    ] {
        fs::write(&path, &text).unwrap();
        host.fails_to_run(&path, why);
    }

    fs::write(&path, format!("# comment\n\n  {line}  \n")).unwrap();
    drop(host.run(&path));
}

#[test]
fn a_command_from_a_newer_band_is_refused_in_words() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let _running = host.run(&members(&dir, "members", &[&host]));
    let mut socket = UnixStream::connect(host.home.join("sock")).unwrap();
    socket.write_all(b"dance\n").unwrap();
    socket.shutdown(Shutdown::Write).unwrap();
    let mut answer = String::new();
    socket.read_to_string(&mut answer).unwrap();
    assert!(
        answer.starts_with("error ") && answer.contains("dance"),
        "{answer:?}"
    );
}
