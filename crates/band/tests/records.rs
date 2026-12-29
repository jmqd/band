mod common;

use std::fs;

use common::{Host, hosts, members, stderr};
use tempfile::TempDir;

#[test]
fn a_published_record_reaches_every_member_and_a_newer_one_replaces_it() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _running = hosts.each_ref().map(|host| host.run(&members));

    assert_eq!(hosts[1].record_of(&hosts[0]), "-");
    assert_eq!(hosts[0].publish("up"), 1);

    for host in &hosts {
        host.eventually_knows(&hosts[0], "1 up");
    }

    assert_eq!(hosts[0].publish("leaving"), 2);
    assert_eq!(hosts[0].record_of(&hosts[0]), "2 leaving");

    for host in &hosts {
        host.eventually_knows(&hosts[0], "2 leaving");
    }
}

#[test]
fn a_record_outlives_its_author() {
    let dir = TempDir::new().unwrap();
    let [author, witness, late]: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &[&author, &witness, &late]);
    let _witness = witness.run(&members);
    let running = author.run(&members);
    author.publish("last words");
    witness.eventually_knows(&author, "1 last words");
    drop(running);

    let _late = late.run(&members);
    late.eventually_knows(&author, "1 last words");
}

#[test]
fn a_crash_never_loses_or_reuses_a_number() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);

    for n in 1..=5 {
        let running = host.run(&members);
        assert_eq!(host.publish(&format!("life {n}")), n);
        drop(running);
    }

    let _running = host.run(&members);
    assert_eq!(host.record_of(&host), "5 life 5");
}

#[test]
fn a_host_restored_from_an_old_backup_still_agrees_with_the_band() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _witness = hosts[1].run(&members);
    let running = hosts[0].run(&members);
    hosts[0].publish("one");
    let backup = fs::read(hosts[0].home.join("record")).unwrap();
    hosts[0].publish("two");
    hosts[0].publish("three");
    hosts[1].eventually_knows(&hosts[0], "3 three");
    drop(running);

    fs::write(hosts[0].home.join("record"), backup).unwrap();
    let _running = hosts[0].run(&members);
    hosts[0].eventually_knows(&hosts[0], "3 three");
    assert_eq!(hosts[0].publish("four"), 4);
    hosts[1].eventually_knows(&hosts[0], "4 four");
}

#[test]
fn a_host_outside_the_band_neither_learns_nor_teaches() {
    let dir = TempDir::new().unwrap();
    let [member, other, stranger]: [Host; 3] = hosts(&dir);
    let real = members(&dir, "members", &[&member, &other]);
    let forged = members(&dir, "forged", &[&member, &other, &stranger]);
    let _running = [member.run(&real), other.run(&real), stranger.run(&forged)];

    stranger.publish("let me in");
    member.publish("first");
    other.eventually_knows(&member, "1 first");
    // Every host has now tried every other at least once.
    std::thread::sleep(std::time::Duration::from_secs(4));

    assert_eq!(stranger.record_of(&member), "-");
    let known = member.ask("records", &[]);
    assert!(!common::stdout(&known).contains(stranger.id()));
}

#[test]
fn a_damaged_record_stops_the_daemon_instead_of_starting_over() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let running = host.run(&members);
    host.publish("up");
    drop(running);

    let path = host.home.join("record");
    let mut bytes = fs::read(&path).unwrap();
    bytes[2700] ^= 1;
    fs::write(&path, bytes).unwrap();
    let output = host.daemon(&members).output().unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("signature"), "{output:?}");
}

#[test]
fn a_second_daemon_cannot_share_a_home() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let _running = host.run(&members);
    let output = host.daemon(&members).output().unwrap();
    assert!(!output.status.success());
    assert!(stderr(&output).contains("already running"), "{output:?}");
    assert_eq!(host.publish("still here"), 1);
}

#[test]
fn a_value_is_printed_on_one_line_and_refused_when_too_long() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let _running = host.run(&members);

    host.publish("two\nlines");
    assert_eq!(host.record_of(&host), r"1 two\nlines");

    let longest = "x".repeat(1024);
    assert_eq!(host.publish(&longest), 2);
    let output = host.ask("publish", &[&format!("{longest}x")]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("1024"), "{output:?}");
    assert_eq!(host.record_of(&host), format!("2 {longest}"));
}
