//! Runs whole bands of the real daemon in a simulated world, where every fault
//! is a switch and time costs nothing.
//!
//! Nothing here waits for a real clock or a real network, and a seed repeats a
//! run exactly. What only real packets and processes can show is in the lab.

#[path = "../common/bands.rs"]
mod bands;
mod disk;
mod world;

use std::{collections::BTreeSet, env, num::NonZero, sync::Mutex, thread, time::Duration};

use band::{effects::Protocol, home::Home};
use band_core::{liveness::Liveness, record::Announcement, registry::Registry};
use bands::{Description, Quality, description, descriptions};
use disk::Disk;
use rand::{RngExt, SeedableRng, rngs::StdRng, seq::IteratorRandom};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    runtime,
    time::timeout,
};
use world::{Band, Entropy, Place};

/// A frozen host must not count the time that it missed, or it would find
/// everyone silent as soon as it thaws.
#[tokio::test(start_paused = true)]
async fn a_host_that_was_frozen_gives_the_others_time_to_be_heard() {
    let band = Band::start(&description("one-region"), 0);
    let (frozen, other) = (0, 1);
    band.until_sees(frozen, other, Liveness::Alive).await;
    band.freeze(frozen);
    band.until_sees(other, frozen, Liveness::Silent).await;
    band.pass(60 * MINUTE).await;
    // Nobody can reach it when it thaws, so in the end it must call them
    // silent.
    band.cut(&band.hosts(), &(frozen..frozen + 1));
    band.thaw(frozen);
    let took = band.until_sees(frozen, other, Liveness::Silent).await;
    // Six intervals of a second, one of which may have gone by before it froze,
    // and then two calls that it gives three seconds each.
    assert!(took >= Duration::from_secs(5 + 6), "it took {took:?}");
}

/// So long that a regular sync hardly ever comes.
const NEVER: &str = "3600";
const MINUTE: Duration = Duration::from_secs(60);

#[tokio::test(start_paused = true)]
async fn news_does_not_wait_for_the_regular_sync() {
    let mut band = Band::off(&Description::of(7), NEVER, 0);
    band.boot_all();
    let news = band.announce(0, "hear, hear");

    for host in 1..7 {
        band.until_knows(host, 0, Some(&news)).await;
    }

    // A host that stops says so, and one that returns does too.
    band.stop(0).await;

    for host in 1..7 {
        band.until_sees(host, 0, Liveness::Stopped).await;
    }

    let missed = band.announce(1, "missed it");

    for host in 2..7 {
        band.until_knows(host, 1, Some(&missed)).await;
    }

    band.boot(0);

    for host in 1..7 {
        band.until_sees(host, 0, Liveness::Alive).await;
    }

    // It catches up at once too.
    band.until_knows(0, 1, Some(&missed)).await;
}

/// Its clock puts each session above the last. If it did not, the greater hash
/// would win, and some restart out of several would find itself superseded.
#[tokio::test(start_paused = true)]
async fn a_host_that_restarts_opens_a_later_session_at_once() {
    let mut band = Band::start(&Description::of(2), 0);

    for _ in 0..20 {
        // By then the other has told it of its last session.
        band.until_sees(0, 1, Liveness::Alive).await;
        band.pass(MINUTE).await;
        band.kill(0);
        band.boot(0);
    }

    band.pass(MINUTE).await;
    assert_eq!(band.logged(0, "a later session of this host"), 0);
}

/// Nothing but the answers to its second tries shows that this host is up.
#[tokio::test(start_paused = true)]
async fn a_host_that_misses_one_ping_of_two_is_alive() {
    let band = Band::start(&Description::of(2), 0);
    let (observer, flaky) = (0, 1);
    band.refuse(observer, |_| true);
    let mut pings = 0;
    band.refuse(flaky, move |protocol| {
        pings += usize::from(protocol == Protocol::Ping);
        protocol != Protocol::Ping || pings % 2 == 1
    });
    band.until_sees(observer, flaky, Liveness::Alive).await;
    let silent = band.never_sees(observer, flaky, Liveness::Silent, 10 * MINUTE);
    silent.await;
    assert!(band.calls(observer, &(flaky..flaky + 1), Protocol::Ping) > 20);
}

/// Each dial costs the host a handshake, and a thousand at once would make them
/// all too slow to succeed.
#[tokio::test(start_paused = true)]
async fn many_quiet_hosts_are_not_dialed_all_at_once() {
    let mut band = Band::off(&Description::of(21), "1", 0);
    band.boot(0);
    let silent = |registry: &Registry| {
        let members = registry.iter();

        members
            .filter(|(_, member)| member.liveness == Liveness::Silent)
            .count()
    };
    let mut first = 0;
    band.until(0, "some are silent", |registry| {
        first = silent(registry);
        first > 0
    })
    .await;
    assert!(first <= 8, "{first} were dialed together");
    band.until(0, "all are silent", |registry| silent(registry) == 20)
        .await;
}

#[tokio::test(start_paused = true)]
async fn news_that_reached_nobody_is_told_again_and_then_no_more() {
    let mut band = Band::off(&Description::of(2), NEVER, 0);
    let (teller, busy) = (0, 1);
    let calls = |band: &Band| {
        [Protocol::Sync, Protocol::News].map(|kind| band.calls(teller, &(busy..busy + 1), kind))
    };

    // Of the regular syncs, which come once an hour, one may fall in a minute.
    let left_alone = |[syncs, told]: [usize; 2], band: &Band| {
        let [syncs_now, told_now] = calls(band);
        told_now == told && syncs_now <= syncs + 1
    };
    // The first call of each kind fails too.
    let mut came = vec![];
    band.refuse(busy, move |protocol| {
        let is_first = !came.contains(&protocol);
        came.push(protocol);
        is_first
    });
    band.boot_all();
    band.until_sees(busy, teller, Liveness::Alive).await;
    // It has now told the other everything, and seen that nothing is missing.
    band.pass(MINUTE).await;
    let before = calls(&band);
    band.pass(MINUTE).await;
    assert!(left_alone(before, &band));

    band.refuse(busy, |protocol| protocol != Protocol::Ping);
    let news = band.announce(teller, "hear, hear");
    band.pass(MINUTE).await;
    let [_, told] = calls(&band);
    assert!(told > before[1] + 1, "it tries more than once");
    band.refuse(busy, |_| false);
    band.until_knows(busy, teller, Some(&news)).await;
    band.pass(MINUTE).await;
    let after = calls(&band);
    band.pass(MINUTE).await;
    assert!(left_alone(after, &band));
}

/// Each piece of news misses a host now and then. With so many at once, that
/// would leave someone without a record if nobody looked for what it missed.
#[tokio::test(start_paused = true)]
async fn a_band_that_restarts_all_at_once_needs_no_regular_sync() {
    let mut band = Band::off(&Description::of(60), NEVER, 0);
    band.boot_all();
    let announced: Vec<_> = band.hosts().map(|n| band.announce(n, "hello")).collect();
    band.hosts().for_each(|host| band.kill(host));
    band.boot_all();

    for host in band.hosts() {
        for (author, announcement) in announced.iter().enumerate() {
            band.until_knows(host, author, Some(announcement)).await;
        }
    }
}

/// However large the band, a host starts one sync in each interval.
#[tokio::test(start_paused = true)]
async fn an_idle_host_syncs_with_one_other_at_a_time() {
    let band = Band::start(&Description::of(6), 0);
    // Until the news of its start is out.
    band.pass(MINUTE).await;
    let before = band.calls(0, &band.hosts(), Protocol::Sync);
    band.pass(10 * MINUTE).await;
    let syncs = band.calls(0, &band.hosts(), Protocol::Sync) - before;
    // One more or less with each of the five others.
    assert!((595..=605).contains(&syncs), "{syncs} syncs in 600 seconds");
}

/// It cannot know that it is no longer cut off.
#[tokio::test(start_paused = true)]
async fn a_host_that_finds_everyone_silent_still_says_that_it_stops() {
    let mut band = Band::start(&Description::of(2), 0);
    let (stopping, other) = (0, 1);

    for (round, heals) in [false, true].into_iter().enumerate() {
        band.until_sees(other, stopping, Liveness::Alive).await;
        band.cut(&band.hosts(), &band.hosts());
        band.until_sees(stopping, other, Liveness::Silent).await;

        if heals {
            band.mend();
        }

        band.stop(stopping).await;
        // Only the first time did it reach nobody.
        assert_eq!(band.logged(stopping, "could not tell"), 1, "{round}");

        if heals {
            band.until_sees(other, stopping, Liveness::Stopped).await;
        } else {
            band.until_sees(other, stopping, Liveness::Silent).await;
            band.mend();
            band.boot(stopping);
        }
    }
}

/// Most of this band is down, so the two hosts that are up sync with each other
/// too rarely to see the other's beats in time. Only by dialing can one tell
/// that the other is up.
#[tokio::test(start_paused = true)]
async fn a_quiet_host_that_answers_is_not_called_silent() {
    let mut band = Band::off(&Description::of(20), "1", 0);
    band.boot(0);
    band.boot(1);
    band.until_sees(0, 1, Liveness::Alive).await;
    band.until_sees(0, 2, Liveness::Silent).await;
    band.never_sees(0, 1, Liveness::Silent, 10 * MINUTE).await;
}

/// The records of a host that one members file lacks come again at every sync,
/// but the log should say so once.
#[tokio::test(start_paused = true)]
async fn a_host_that_is_missing_from_one_members_file_is_reported_there_once() {
    let mut band = Band::off(&Description::of(3), "1", 0);
    let (added, updated, behind) = (0, 1, 2);
    band.unlist(behind, added);
    band.boot_all();
    let news = band.announce(added, "hello");
    band.until_knows(updated, added, Some(&news)).await;
    band.pass(10 * MINUTE).await;
    let line = format!(
        "{} lists {} as a member",
        band.name(updated),
        band.name(added)
    );
    assert_eq!(band.logged(behind, &line), 1);
}

#[tokio::test(start_paused = true)]
async fn hosts_that_are_down_cost_a_line_each_and_hold_up_nobody() {
    let mut band = Band::off(&Description::of(7), "1", 0);
    band.boot(0);
    // One round of six hosts, and the time that the last one has to answer.
    // In turn, they would take three times as long.
    band.pass(Duration::from_secs(6 + 3 + 1)).await;
    let lost = |band: &Band, host| {
        let line = format!("no sync with {}", band.name(host));
        band.logged(0, &line)
    };
    let found = |band: &Band, host| {
        let line = format!("syncing with {} again", band.name(host));
        band.logged(0, &line)
    };

    for host in 1..7 {
        assert_eq!(lost(&band, host), 1);
    }

    band.boot(1);
    band.pass(10 * MINUTE).await;
    assert_eq!((lost(&band, 1), found(&band, 1)), (1, 1));

    for host in 2..7 {
        assert_eq!((lost(&band, host), found(&band, host)), (1, 0));
    }
}

/// A host's clock was a year ahead, and is set right while the host is down.
/// Its next session then looks older than its last.
#[tokio::test(start_paused = true)]
async fn a_host_whose_clock_was_ahead_is_heard_again_once_it_is_right() {
    const YEAR: i64 = 365 * 24 * 60 * 60 * 1000;
    let mut band = Band::off(&Description::of(3), "1", 0);
    band.set_clock(0, YEAR);
    band.boot_all();
    let ahead = band.announce(0, "from next year");
    band.until_knows(1, 0, Some(&ahead)).await;
    band.until_sees(1, 0, Liveness::Alive).await;
    band.kill(0);
    band.until_sees(1, 0, Liveness::Silent).await;

    band.set_clock(0, 0);
    band.boot(0);
    band.until_sees(1, 0, Liveness::Alive).await;
    assert!(band.logged(0, "ahead of its clock") > 0);
    let right = band.announce(0, "from now on");
    assert!(right.time() > ahead.time());

    for host in band.hosts() {
        band.until_knows(host, 0, Some(&right)).await;
        band.until_sees(host, 0, Liveness::Alive).await;
    }
}

/// Every operation that saving takes is tried as the last one before the disk
/// fails, and then the power, with every number of changes undone.
#[tokio::test(start_paused = true)]
async fn a_power_cut_at_any_moment_loses_nothing_that_was_confirmed() {
    const ENOUGH: usize = 6;

    for operations in 0..=ENOUGH {
        for undone in 0..4 {
            let mut band = Band::start(&Description::of(1), 0);
            let first = band.announce(0, "first");
            let second = band.announce_on_failing_disk(0, "second", operations);
            band.cut_power(0, undone);
            band.boot(0);
            let left = band.saved(0).expect("the first was confirmed");

            match &second {
                Some(second) => assert_eq!(left.as_bytes(), second.as_bytes()),
                // It may have been saved all the same, but nobody was told so.
                None => assert!(left.as_bytes() == first.as_bytes() || left.time() > first.time()),
            }

            assert!(
                second.is_some() || operations < ENOUGH,
                "some moments are left out"
            );
            let third = band.announce(0, "third");
            assert!(third.time() > left.time(), "a time was used twice");
        }
    }
}

/// The same, for the keys. Losing one would make this another host.
#[test]
fn a_power_cut_at_any_moment_loses_no_key_that_was_printed() {
    const ENOUGH: usize = 20;
    let entropy = Entropy::new(StdRng::seed_from_u64(0));
    let keygen = |disk: &Disk| {
        let keys = Home::new(disk.clone()).keygen(&entropy)?;
        anyhow::Ok((keys.working_key.id(), keys.endpoint_key.public()))
    };

    for operations in 0..=ENOUGH {
        for undone in 0..8 {
            let disk = Disk::default();
            disk.fail_after(operations);
            let printed = keygen(&disk).ok();
            assert!(
                printed.is_some() || operations < ENOUGH,
                "some moments are left out"
            );

            // The process may die before the power does. The next one then
            // finds keys that nobody has seen yet, and shows them.
            let shown = if printed.is_none() && undone % 2 == 0 {
                disk.crash();
                Some(keygen(&disk).expect("the disk works again"))
            } else {
                printed
            };
            disk.lose_power(undone.min(disk.at_risk()));
            let left = keygen(&disk).expect("the disk works again");
            assert!(
                shown.is_none_or(|shown| shown == left),
                "{operations}, {undone}"
            );
        }
    }
}

/// A daemon can die right after it renamed a file into place. The next one sees
/// the file, and must not act on it while a power cut could still undo that.
#[tokio::test(start_paused = true)]
async fn a_power_cut_after_a_crash_takes_back_nothing_that_was_shown() {
    for operations in 0..6 {
        for undone in 0..4 {
            let mut band = Band::start(&Description::of(1), 0);
            band.announce(0, "first");
            band.announce_on_failing_disk(0, "second", operations);
            band.kill(0);
            band.boot(0);
            let shown = band.saved(0).expect("the first was confirmed");
            band.cut_power(0, undone);
            band.boot(0);
            let left = band.saved(0).expect("it was shown");
            assert_eq!(left.as_bytes(), shown.as_bytes());
        }
    }
}

/// Whoever watches is told only what is new. That a member was heard again is
/// not.
#[tokio::test(start_paused = true)]
async fn a_watcher_hears_each_change_and_nothing_else() {
    let mut band = Band::start(&Description::of(3), 0);
    let mut lines = BufReader::new(band.command(0, "watch").await).lines();
    band.pass(MINUTE).await;
    band.announce(1, "news");
    band.pass(60 * MINUTE).await;
    band.kill(2);
    band.pass(MINUTE).await;
    let mut said = vec![];

    while let Ok(line) = timeout(MINUTE, lines.next_line()).await {
        said.push(line.unwrap().expect("it goes on"));
    }

    let about = |host, what: &str| {
        let is_such = |line: &&String| line.starts_with(&band.id(host)) && line.contains(what);
        said.iter().filter(is_such).count()
    };
    assert_eq!(about(1, " news"), 1);
    assert_eq!(about(2, " silent "), 1);
    // Each of the three at the start, once alive, and the two changes.
    assert!(said.len() <= 3 + 3 + 2, "{said:#?}");
}

/// Harms every band at random for a while, then heals it and checks that all
/// its hosts agree on the last records confirmed.
///
/// `BAND_SIM_SEED` picks the first seed and `BAND_SIM_RUNS` how many follow.
/// The default ones are fixed, so that this never fails by chance.
#[test]
fn every_band_survives_random_harm() {
    let first = setting("BAND_SIM_SEED").unwrap_or(0);
    let runs = setting("BAND_SIM_RUNS").unwrap_or(10);
    let bands = descriptions();
    let runs = (first..first + runs).flat_map(|seed| bands.iter().map(move |band| (seed, band)));
    let runs = Mutex::new(runs);
    let workers = thread::available_parallelism().map_or(1, NonZero::get);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                while let Some((seed, (name, band))) = next(&runs) {
                    eprintln!("BAND_SIM_SEED={seed} BAND_SIM_RUNS=1, {name}");
                    survives_random_harm(band, seed);
                }
            });
        }
    });
}

/// Lets go of the lock before its caller goes on.
fn next<T>(items: &Mutex<impl Iterator<Item = T>>) -> Option<T> {
    items.lock().expect("no panic").next()
}

/// Without this, a failure that the test above finds could not be found again.
#[test]
fn a_seed_repeats_a_run_exactly() {
    for band in descriptions().values() {
        let [first, second] = [(); 2].map(|()| survives_random_harm(band, 1));
        let same = first.iter().zip(&second).take_while(|(a, b)| a == b);
        let same = same.count();
        assert_eq!(first.get(same), second.get(same), "after {same} lines");
    }
}

fn is_same(a: &Option<Announcement>, b: &Option<Announcement>) -> bool {
    a.as_ref().map(Announcement::as_bytes) == b.as_ref().map(Announcement::as_bytes)
}

fn setting(name: &str) -> Option<u64> {
    let text = env::var(name).ok()?;
    Some(text.parse().expect("a number"))
}

fn survives_random_harm(band: &Description, seed: u64) -> Vec<String> {
    let runtime = runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build();

    runtime.expect("a runtime starts").block_on(async {
        let mut band = Band::start(band, seed);
        harm(&mut band, seed).await;
        band.log()
    })
}

async fn harm(band: &mut Band, seed: u64) {
    const STEPS: u64 = 200;
    let mut dice = StdRng::seed_from_u64(seed);
    let regions: Vec<Place> = band.regions().cloned().collect();
    let mut down = BTreeSet::new();
    let mut frozen = BTreeSet::new();
    let mut last: Vec<Option<Announcement>> = band.hosts().map(|_| None).collect();

    for step in 0..STEPS {
        let host = dice.random_range(band.hosts());

        match dice.random_range(0..15) {
            _ if down.remove(&host) => band.boot(host),
            _ if frozen.remove(&host) => band.thaw(host),
            0..5 => {
                let announcement = band.announce(host, &format!("step {step}"));
                let time = last[host].as_ref().map(Announcement::time);
                assert!(Some(announcement.time()) > time, "a time was used twice");
                last[host] = Some(announcement);
            }
            5 => {
                band.kill(host);
                down.insert(host);
            }
            6 => {
                band.stop(host).await;
                down.insert(host);
            }
            7 => {
                band.freeze(host);
                frozen.insert(host);
            }
            8 | 9 => {
                let [from, to] = [(); 2].map(|()| {
                    if dice.random() {
                        regions.iter().choose(&mut dice).expect("a region").clone()
                    } else {
                        let host = dice.random_range(band.hosts());
                        host..host + 1
                    }
                });
                band.cut(&from, &to);
            }
            10 => band.mend(),
            11 => {
                const DAY: i64 = 24 * 60 * 60 * 1000;
                band.set_clock(host, dice.random_range(-DAY..DAY));
            }
            12 => {
                band.cut_power(host, dice.random_range(0..4));
                down.insert(host);
            }
            13 => {
                let payload = format!("step {step}");
                let operations = dice.random_range(0..5);
                let confirmed = band.announce_on_failing_disk(host, &payload, operations);
                band.cut_power(host, dice.random_range(0..4));
                down.insert(host);
                // If it was not confirmed, it may be there or not.
                let saved = band.saved(host);
                assert!(confirmed.is_none() || is_same(&confirmed, &saved));
                assert!(
                    is_same(&last[host], &saved)
                        || saved.is_some_and(|saved| {
                            last[host]
                                .as_ref()
                                .is_none_or(|last| saved.time() > last.time())
                        })
                );
                last[host] = band.saved(host);
            }
            _ => band.degrade(
                host,
                Quality {
                    delay_ms: 30,
                    jitter_ms: 20,
                    loss_percent: 15,
                },
            ),
        }

        let pause = Duration::from_millis(dice.random_range(1..3_000));
        band.pass(pause).await;
    }

    down.into_iter().for_each(|host| band.boot(host));
    frozen.into_iter().for_each(|host| band.thaw(host));
    band.hosts()
        .for_each(|host| band.degrade(host, Quality::default()));
    band.mend();

    for host in band.hosts() {
        for (author, last) in last.iter().enumerate() {
            band.until_knows(host, author, last.as_ref()).await;
            band.until_sees(host, author, Liveness::Alive).await;
        }
    }
}
