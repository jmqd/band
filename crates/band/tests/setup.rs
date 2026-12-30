//! What a person sees when setting a host up, and when it goes wrong.

mod common;

use std::{
    fs::{self, Permissions},
    io::{Read, Write},
    net::Shutdown,
    os::unix::{fs::PermissionsExt, net::UnixStream},
};

use common::{Host, band, hosts, members, stderr, stdout};
use tempfile::TempDir;

#[test]
fn keygen_prints_the_same_ids_every_time() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let again = host.ask("keygen", &[]);
    assert!(host.line.starts_with(stdout(&again).trim()), "{again:?}");
}

/// Renaming a key file or printing another ID for it would give every running
/// host a new identity.
#[test]
fn keys_from_the_first_version_still_name_the_same_host() {
    let dir = TempDir::new().unwrap();

    for name in ["ml-dsa-87.key", "ed25519.key"] {
        fs::write(dir.path().join(name), [7; 32]).unwrap();
    }

    let keygen = band().args(["keygen", "--home"]).arg(dir.path()).output();
    assert_eq!(
        stdout(&keygen.unwrap()),
        "22f82df09f1c26792f2da878c71a859147393f355020d6c8ae280209725c066a \
         ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c\n"
    );
}

#[test]
fn a_reader_that_leaves_early_gets_no_panic() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let _running = host.run(&members(&dir, "members", &[&host]));
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = host
        .command("members", &[])
        .stdout(writer)
        .output()
        .unwrap();
    assert!(!stderr(&output).contains("panicked"), "{output:?}");
}

/// systemd keeps the homes of its dynamic users under such a directory.
#[test]
fn keygen_works_under_a_directory_that_it_may_not_read() {
    let dir = TempDir::new().unwrap();
    let parent = dir.path().join("private");
    let home = parent.join("band");
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&parent, Permissions::from_mode(0o311)).unwrap();
    let keygen = band()
        .args(["keygen", "--home"])
        .arg(&home)
        .output()
        .unwrap();
    assert!(keygen.status.success(), "{keygen:?}");
    fs::set_permissions(&parent, Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn keygen_finishes_what_a_crash_left_half_done() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    fs::write(home.join("ml-dsa-87.new"), b"cut sho").unwrap();
    let keygen = || {
        band()
            .args(["keygen", "--home"])
            .arg(&home)
            .output()
            .unwrap()
    };
    let first = keygen();
    assert!(first.status.success(), "{first:?}");
    assert_eq!(stdout(&keygen()), stdout(&first));
}

#[test]
fn a_daemon_without_keys_says_to_run_keygen() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let output = band()
        .args(["daemon", "--home", "nowhere", "--members"])
        .arg(members)
        .output()
        .unwrap();
    assert!(stderr(&output).contains("band keygen"), "{output:?}");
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
fn an_unknown_command_is_refused_by_name() {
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
