mod common;

use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::net::UnixStream,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use band_core::{
    announcer::Announcer, clock::WallTime, identity::WorkingKey, payload::Payload,
    registry::Registry,
};
use common::{Host, Running, eventually, hosts, members, stderr, stdout};
use tempfile::TempDir;

#[test]
fn an_announced_record_reaches_every_member_and_a_newer_one_replaces_it() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _running = hosts.each_ref().map(|host| host.run(&members));

    assert_eq!(hosts[1].record_of(&hosts[0]), "-");
    hosts[0].announce("up");

    for host in &hosts {
        host.eventually_knows(&hosts[0], "up");
    }

    let time = hosts[0].announce("leaving");

    for host in &hosts {
        host.eventually_knows(&hosts[0], "leaving");
        assert_eq!(host.record_of(&hosts[0]), format!("{time} leaving"));
    }
}

#[test]
fn a_record_outlives_its_author() {
    let dir = TempDir::new().unwrap();
    let [author, witness, late]: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &[&author, &witness, &late]);
    let _witness = witness.run(&members);
    let running = author.run(&members);
    author.announce("last words");
    witness.eventually_knows(&author, "last words");
    drop(running);

    let _late = late.run(&members);
    late.eventually_knows(&author, "last words");
}

#[test]
fn a_host_killed_while_announcing_keeps_every_record_it_confirmed() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [author, witness] = &hosts;
    let _witness = witness.run(&members);
    let mut last = String::new();

    for life in 0..8u64 {
        let running = author.run(&members);
        // At least one announcement succeeds, and death may strike at any time.
        let mut confirmed = vec![(author.announce("alive"), "alive".to_owned())];
        let dead = AtomicBool::new(false);
        thread::scope(|scope| {
            let announcer = scope.spawn(|| {
                for n in 0.. {
                    if dead.load(Ordering::Relaxed) {
                        break;
                    }

                    let payload = format!("life-{life}-payload-{n}");
                    let output = author.ask("announce", &[&payload]);

                    if output.status.success() {
                        confirmed.push((stdout(&output).trim().to_owned(), payload));
                    }
                }
            });
            thread::sleep(Duration::from_millis(50 + 37 * life));
            drop(running);
            dead.store(true, Ordering::Relaxed);
            announcer.join().unwrap();
        });

        for (time, _) in &confirmed {
            assert!(*time > last, "{time} was given out twice");
            last.clone_from(time);
        }

        let _running = author.run(&members);
        let own = author.record_of(author);
        let (time, payload) = own.split_once(' ').expect("it has announced");
        // One announcement may have reached the disk without being confirmed.
        assert!(time >= last.as_str(), "{time} after {last}");

        if time == last {
            assert_eq!(payload, confirmed.last().unwrap().1);
        }

        last = time.to_owned();
        eventually("the witness learns the same", || {
            (witness.record_of(author) == own).then_some(())
        });
    }
}

#[test]
fn a_host_restored_from_an_old_backup_still_agrees_with_the_band() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let _witness = hosts[1].run(&members);
    let running = hosts[0].run(&members);
    hosts[0].announce("one");
    let backup = fs::read(hosts[0].home.join("announcement")).unwrap();
    hosts[0].announce("two");
    hosts[0].announce("three");
    hosts[1].eventually_knows(&hosts[0], "three");
    drop(running);

    fs::write(hosts[0].home.join("announcement"), backup).unwrap();
    let _running = hosts[0].run(&members);
    hosts[0].eventually_knows(&hosts[0], "three");
    hosts[0].announce("four");
    hosts[1].eventually_knows(&hosts[0], "four");
}

#[test]
fn a_host_that_forgot_its_record_can_announce_before_it_catches_up() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let [restored, witness] = &hosts;
    let both = members(&dir, "members", &[restored, witness]);
    let alone = members(&dir, "alone", &[restored]);
    let _witness = witness.run(&both);
    let running = restored.run(&both);
    restored.announce("one");
    restored.announce("two");
    witness.eventually_knows(restored, "two");
    drop(running);

    fs::remove_file(restored.home.join("announcement")).unwrap();
    // Nobody can tell it what it has forgotten.
    let running = restored.run(&alone);
    assert_eq!(restored.record_of(restored), "-");
    restored.announce("three");
    drop(running);

    let _running = restored.run(&both);
    witness.eventually_knows(restored, "three");
}

/// The clock was once in 2099, and has been set right since.
#[test]
fn a_host_whose_announcements_are_dated_ahead_of_its_clock_says_so() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let [ahead, normal] = &hosts;

    let seed = fs::read(ahead.home.join("ml-dsa-87.key")).unwrap();
    let key = WorkingKey::from_seed(&seed.try_into().unwrap());
    let in_2099 = WallTime::from_millis(4_070_908_800_000);
    let payload = Payload::new("from the future").unwrap();
    let nothing = Registry::new([key.id()]);
    let saved = Announcer::new(Arc::new(key)).sign(&nothing, in_2099, payload);
    fs::write(ahead.home.join("announcement"), saved.as_bytes()).unwrap();

    let logs = [0, 1].map(|n| dir.path().join(format!("log-{n}")));
    let _running: Vec<_> = hosts
        .iter()
        .zip(&logs)
        .map(|(host, log)| Running::start(host.daemon(&members).stderr(File::create(log).unwrap())))
        .collect();
    let warnings = |log| {
        let log = fs::read_to_string(log).unwrap();
        log.matches("ahead of its clock").count()
    };

    normal.announce("on time");
    eventually("it says so at the start", || {
        (warnings(&logs[0]) == 1).then_some(())
    });
    assert_eq!(ahead.announce("in order"), "2099-01-01T00:00:00.001Z");
    eventually("it says so again", || {
        (warnings(&logs[0]) == 2).then_some(())
    });
    normal.eventually_knows(ahead, "in order");
    assert_eq!(warnings(&logs[1]), 0);
}

#[test]
fn a_host_outside_the_band_neither_learns_nor_teaches() {
    let dir = TempDir::new().unwrap();
    let [member, other, stranger]: [Host; 3] = hosts(&dir);
    let real = members(&dir, "members", &[&member, &other]);
    let forged = members(&dir, "forged", &[&member, &other, &stranger]);
    let _running = [member.run(&real), other.run(&real), stranger.run(&forged)];

    stranger.announce("let me in");
    member.announce("first");
    other.eventually_knows(&member, "first");
    // Every host has now tried every other at least once.
    thread::sleep(Duration::from_secs(4));

    assert_eq!(stranger.record_of(&member), "-");
    let known = member.ask("members", &[]);
    assert!(!stdout(&known).contains(stranger.id()));
}

/// Its records come again at every sync, but the log should say so once.
#[test]
fn a_host_that_is_missing_from_one_members_file_is_reported_there_once() {
    let dir = TempDir::new().unwrap();
    let [added, updated, behind]: [Host; 3] = hosts(&dir);
    let new = members(&dir, "new", &[&added, &updated, &behind]);
    let old = members(&dir, "old", &[&updated, &behind]);
    let log = dir.path().join("log");
    let _running = [
        added.run(&new),
        updated.run(&new),
        Running::start(behind.daemon(&old).stderr(File::create(&log).unwrap())),
    ];

    added.announce("hello");
    updated.eventually_knows(&added, "hello");
    let line = format!("{} lists {} as a member", updated.id(), added.id());
    let lines = || fs::read_to_string(&log).unwrap().matches(&line).count();
    eventually("the mismatch is reported", || (lines() > 0).then_some(()));
    // Several more syncs bring the same records.
    thread::sleep(Duration::from_secs(4));
    assert_eq!(lines(), 1);
}

#[test]
fn a_daemon_refuses_a_record_that_it_cannot_trust_or_read() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());

    for host in &hosts {
        let running = host.run(&members);
        host.announce("up");
        drop(running);
    }

    let [mine, theirs] = hosts.each_ref().map(|host| host.home.join("announcement"));

    let mut damaged = fs::read(&mine).unwrap();
    damaged[2700] ^= 1;
    fs::write(&mine, damaged).unwrap();
    hosts[0].fails_to_run(&members, "signature");

    fs::copy(theirs, mine).unwrap();
    hosts[0].fails_to_run(&members, "another host");

    // Whatever cannot be read may be a record, so it must not count as none.
    let unreadable = hosts[1].home.join("announcement");
    fs::remove_file(&unreadable).unwrap();
    fs::create_dir(&unreadable).unwrap();
    hosts[1].fails_to_run(&members, "cannot read");
}

#[test]
fn a_second_daemon_cannot_share_a_home() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let _running = host.run(&members);
    host.fails_to_run(&members, "another band process");
    host.announce("still here");
}

#[test]
fn a_payload_is_printed_on_one_line_and_refused_when_too_long() {
    let dir = TempDir::new().unwrap();
    let [host]: [Host; 1] = hosts(&dir);
    let members = members(&dir, "members", &[&host]);
    let _running = host.run(&members);

    host.announce("two\nlines");
    assert_eq!(host.payload_of(&host), r"two\nlines");

    let longest = "x".repeat(1024);
    host.announce(&longest);

    for excess in [1, 100_000] {
        let output = host.ask("announce", &[&"x".repeat(1024 + excess)]);
        assert!(!output.status.success());
        let expected = format!("this one is {}", 1024 + excess);
        assert!(stderr(&output).contains(&expected), "{output:?}");
    }

    assert_eq!(host.payload_of(&host), longest);
}

#[test]
fn a_stalled_disk_holds_up_nothing_but_announcing() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 2] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    // With a single thread, anything that waits holds up everything.
    let running = Running::start(hosts[0].daemon(&members).env("TOKIO_WORKER_THREADS", "1"));
    let _other = hosts[1].run(&members);

    // Opening a pipe that nobody reads waits forever, as a dead disk can.
    let draft = hosts[0].home.join("announcement.new");
    let made = Command::new("mkfifo").arg(&draft).status().unwrap();
    assert!(made.success());
    // One of these waits for the disk, and the other is turned away.
    let mut announcements = ["never", "nor I"].map(|payload| {
        let mut announcement = hosts[0].command("announce", &[payload]);
        announcement.stderr(Stdio::null()).spawn().unwrap()
    });
    let refused = eventually("one announcement is turned away", || {
        announcements
            .iter_mut()
            .find_map(|announcement| announcement.try_wait().unwrap())
    });
    assert!(!refused.success());

    assert_eq!(
        hosts[0].record_of(&hosts[0]),
        "-",
        "shown before it was saved"
    );
    hosts[1].announce("news");
    hosts[0].eventually_knows(&hosts[1], "news");
    let rollcall = hosts[1].ask("rollcall", &[]);
    assert!(rollcall.status.success(), "{rollcall:?}");
    running.stops();

    for mut announcement in announcements {
        announcement.wait().unwrap();
    }
}

#[test]
fn a_full_log_holds_up_nothing() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 3] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let (_reader, writer) = std::io::pipe().unwrap();
    let mut filler = writer.try_clone().unwrap();
    // This thread waits for good once the pipe is full.
    thread::spawn(move || filler.write_all(&[b'.'; 1 << 20]));
    thread::sleep(Duration::from_millis(300));

    let mut daemon = hosts[0].daemon(&members);
    let daemon = daemon.env("TOKIO_WORKER_THREADS", "1").stderr(writer);
    let running = Running::start(daemon);
    let _other = hosts[1].run(&members);

    // Each of these gives the daemon something to complain of.
    for _ in 0..600 {
        let mut socket = UnixStream::connect(hosts[0].home.join("sock")).unwrap();
        // macOS refuses this once the daemon has hung up, so it comes first.
        socket
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        socket.write_all(b"\xff\n").unwrap();
        socket.read_to_end(&mut vec![]).unwrap();
    }

    hosts[1].announce("news");
    hosts[0].eventually_knows(&hosts[1], "news");
    running.stops();
}

#[test]
fn hosts_that_are_down_cost_a_line_each_and_hold_up_nobody() {
    let dir = TempDir::new().unwrap();
    let hosts: [Host; 7] = hosts(&dir);
    let members = members(&dir, "members", &hosts.each_ref());
    let log = dir.path().join("log");
    let mut daemon = hosts[0].daemon(&members);
    let _running = Running::start(daemon.stderr(fs::File::create(&log).unwrap()));
    // One round of six hosts, and the time that the last one has to answer.
    // In turn, they would take three times as long.
    thread::sleep(Duration::from_secs(12));
    let lines = |what: &str, about: &Host| {
        let log = fs::read_to_string(&log).unwrap();
        let wanted = |line: &&str| line.contains(what) && line.contains(about.id());
        log.lines().filter(wanted).count()
    };

    for host in &hosts[1..] {
        assert_eq!(lines("no sync with", host), 1);
    }

    let _back = hosts[1].run(&members);
    eventually("the host is heard from", || {
        (lines("syncing with", &hosts[1]) > 0).then_some(())
    });
    thread::sleep(Duration::from_secs(7));
    // A host heard from again must have been lost first.
    let heard = lines("syncing with", &hosts[1]);
    assert!(heard <= lines("no sync with", &hosts[1]));
}
