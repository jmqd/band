//! What the smallest types promise to everything built on them.

use std::{
    sync::{Arc, LazyLock},
    time::{Duration, UNIX_EPOCH},
};

use band_core::{
    announcer::Announcer,
    clock::{Timestamp, WallTime},
    identity::WorkingKey,
    interval::Interval,
    payload::Payload,
    registry::Registry,
};
use proptest::{collection::vec, prelude::*};

/// The last millisecond of the year 9999.
const LAST_DATE: u64 = 253_402_300_799_999;

static KEY: LazyLock<Arc<WorkingKey>> = LazyLock::new(|| Arc::new(WorkingKey::from_seed(&[7; 32])));

/// The time of the next thing a host says, if it knows what `registry` holds.
fn next(registry: &mut Registry, now: u64) -> Timestamp {
    let payload = Payload::new("tick").expect("it is short");
    let next = Announcer::new(KEY.clone()).sign(registry, WallTime::from_millis(now), payload);
    let time = next.time();
    registry.merge(next, WallTime::from_millis(now));
    time
}

fn at(now: u64) -> Timestamp {
    next(&mut Registry::new([KEY.id()]), now)
}

#[test]
fn a_span_prints_its_largest_whole_unit() {
    let then = WallTime::from_millis(5);

    for (millis, printed) in [
        (0, "0s"),
        (59_999, "59s"),
        (60_000, "1m"),
        (3_599_999, "59m"),
        (3_600_000, "1h"),
        (86_399_999, "23h"),
        (86_400_000, "1d"),
        (100 * 86_400_000, "100d"),
    ] {
        let now = WallTime::from_millis(5 + millis);
        assert_eq!(now.since(then).to_string(), printed);
        assert_eq!(then.since(now).to_string(), "0s", "the clock went back");
    }
}

#[test]
fn a_timestamp_tells_how_far_ahead_of_a_clock_it_is() {
    let now = WallTime::from_millis(30_000);
    assert_eq!(
        at(150_000).ahead_of(now).duration(),
        Duration::from_secs(120)
    );
    assert_eq!(at(30_000).ahead_of(now).duration(), Duration::ZERO);
    assert_eq!(at(10_000).ahead_of(now).duration(), Duration::ZERO);
}

proptest! {
    #[test]
    fn a_host_never_goes_back_in_time_whatever_its_clock_does(
        clock in vec(prop_oneof![0..50u64, 0..=LAST_DATE], 1..8),
    ) {
        let mut registry = Registry::new([KEY.id()]);
        let mut last = None;
        for now in clock {
            let next = next(&mut registry, now);
            prop_assert!(next >= at(now), "behind the clock");
            prop_assert!(Some(next) > last, "not after the last");
            last = Some(next);
        }
    }

    #[test]
    fn no_two_announcements_share_a_time_even_if_none_is_merged(
        clock in vec(0..50u64, 2..8),
    ) {
        let registry = Registry::new([KEY.id()]);
        let mut announcer = Announcer::new(KEY.clone());
        let times: Vec<_> = clock
            .into_iter()
            .map(|now| {
                let payload = Payload::new("tick").expect("it is short");
                announcer.sign(&registry, WallTime::from_millis(now), payload).time()
            })
            .collect();
        prop_assert!(times.is_sorted_by(|a, b| a < b), "{times:?}");
    }

    #[test]
    fn dates_sort_as_text(a in 0..=LAST_DATE, b in 0..=LAST_DATE) {
        let (a, b) = (at(a), at(b));
        prop_assert_eq!(a.to_string().cmp(&b.to_string()), a.cmp(&b));
    }

    #[test]
    fn a_payload_prints_on_one_line_and_no_two_print_alike(
        a in vec(any::<u8>(), 0..40),
        b in vec(any::<u8>(), 0..40),
    ) {
        let [printed_a, printed_b] =
            [&a, &b].map(|bytes| Payload::new(bytes.clone()).unwrap().to_string());
        prop_assert!(printed_a.chars().all(|c| c == ' ' || c.is_ascii_graphic()));
        prop_assert_eq!(printed_a == printed_b, a == b);
    }

    #[test]
    fn an_interval_reads_as_the_seconds_it_lasts(millis in 100..=3_600_000u32) {
        let read: Interval = format!("{}", f64::from(millis) / 1e3).parse().unwrap();
        prop_assert_eq!(read.duration(), Duration::from_millis(millis.into()));
    }
}

#[test]
fn a_timestamp_prints_as_a_date_while_there_is_one() {
    for (millis, printed) in [
        (0, "1970-01-01T00:00:00.000Z"),
        (951_782_400_001, "2000-02-29T00:00:00.001Z"),
        (LAST_DATE, "9999-12-31T23:59:59.999Z"),
        (LAST_DATE + 1, "253402300800000"),
    ] {
        assert_eq!(at(millis).to_string(), printed);
    }
}

#[test]
fn a_clock_set_before_1970_reads_1970() {
    let before = UNIX_EPOCH - Duration::from_secs(1);
    assert_eq!(WallTime::from(before), WallTime::from_millis(0));
    let after = UNIX_EPOCH + Duration::from_millis(1500);
    assert_eq!(WallTime::from(after), WallTime::from_millis(1500));
}

#[test]
fn a_payload_over_the_limit_is_refused() {
    assert!(Payload::new(vec![0; Payload::MAX_LEN]).is_ok());
    let refused = Payload::new(vec![0; Payload::MAX_LEN + 1]).unwrap_err();
    assert!(refused.to_string().contains("this one is 1025"));
}

#[test]
fn an_interval_out_of_range_is_refused() {
    for bad in [
        "",
        "x",
        "0",
        "-1",
        "0.09",
        "0.0996",
        "3600.0004",
        "3601",
        "inf",
        "NaN",
        "1e99",
    ] {
        assert!(bad.parse::<Interval>().is_err(), "{bad}");
    }
}
