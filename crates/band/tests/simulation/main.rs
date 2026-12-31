//! Runs whole bands of the real daemon in a simulated world, where every fault
//! is a switch and time costs nothing.
//!
//! Nothing here waits for a real clock or a real network, and a seed repeats a
//! run exactly. What only real packets and processes can show is in the lab.

#[path = "../common/bands.rs"]
mod bands;
mod world;

use std::{collections::BTreeSet, env, num::NonZero, sync::Mutex, thread, time::Duration};

use band_core::{liveness::Liveness, record::Announcement};
use bands::{Description, Quality, description, descriptions};
use rand::{RngExt, SeedableRng, rngs::StdRng, seq::IteratorRandom};
use tokio::{runtime, time::sleep};
use world::{Band, Place};

/// A frozen host must not count the time that it missed, or it would find
/// everyone silent as soon as it thaws.
#[tokio::test(start_paused = true)]
async fn a_host_that_was_frozen_gives_the_others_time_to_be_heard() {
    let band = Band::start(&description("one-region"), 0);
    let (frozen, other) = (0, 1);
    band.until_sees(frozen, other, Liveness::Alive).await;
    band.freeze(frozen);
    band.until_sees(other, frozen, Liveness::Silent).await;
    sleep(Duration::from_secs(3600)).await;
    // Nobody can reach it when it thaws, so in the end it must call them
    // silent.
    band.cut(&band.hosts(), &(frozen..frozen + 1));
    band.thaw(frozen);
    let took = band.until_sees(frozen, other, Liveness::Silent).await;
    // Six intervals of a second, one of which may have gone by before it froze,
    // and then two calls that it gives three seconds each.
    assert!(took >= Duration::from_secs(5 + 6), "it took {took:?}");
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

        match dice.random_range(0..12) {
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
            _ => band.degrade(
                host,
                Quality {
                    delay_ms: 30,
                    jitter_ms: 20,
                    loss_percent: 15,
                },
            ),
        }

        sleep(Duration::from_millis(dice.random_range(1..3_000))).await;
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
