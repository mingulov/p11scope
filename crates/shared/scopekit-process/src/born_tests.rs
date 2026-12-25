//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Was it there: the rounding, the sleeping clock and the order of readings.

use crate::born::*;
use crate::pin::PidPin;
use std::cell::Cell;

const SECOND: u64 = 1_000_000_000;

/// Clocks of a machine that has slept `slept` in all.
fn clocks(monotonic: u64, slept: u64) -> Option<RecordClocks> {
    RecordClocks::from_readings(|| Some(monotonic), || Some(monotonic + slept))
}

#[test]
fn only_a_start_after_the_latest_meaning_of_an_instant_is_later() {
    let tick = clock_tick_ns();
    let start = 1_000;
    let born = start * tick;
    for (stamp, there) in [
        (born - tick, There::BornLater),
        (born - 1, There::BornLater),
        (born, There::CannotTell(Unsure::Close)),
        (born + tick - 1, There::CannotTell(Unsure::Close)),
        (born + tick, There::Yes),
    ] {
        assert_eq!(there_at(start, At::Own(stamp)), there, "{stamp}");
        let awake = clocks(2 * born, 0);
        assert_eq!(record_there_at(start, stamp, awake), there, "{stamp}");
    }
    assert_eq!(there_at(u64::MAX, At::Own(u64::MAX)), There::Yes);
}

/// The record's clock stands still while the machine sleeps, and the stamp
/// does not say when it slept.
#[test]
fn a_sleep_since_boot_widens_the_doubt_and_drops_nothing() {
    let tick = clock_tick_ns();
    let start = 100_000;
    let born = start * tick;
    let slept = 60 * SECOND;
    let clocks = clocks(born + SECOND, slept);
    for (stamp, there) in [
        // Its own record, when the machine slept before it was born.
        (born - slept + 1, There::CannotTell(Unsure::Close)),
        (born - slept, There::CannotTell(Unsure::Close)),
        (born - slept - 1, There::BornLater),
        (born + tick, There::Yes),
    ] {
        assert_eq!(record_there_at(start, stamp, clocks), there, "{stamp}");
    }
}

#[test]
fn without_a_stamp_or_clocks_nothing_is_told() {
    let unknown = There::CannotTell(Unsure::Incomparable);
    assert_eq!(record_there_at(5, 0, clocks(SECOND, 0)), unknown);
    assert_eq!(record_there_at(5, SECOND, None), unknown);
    assert_eq!(RecordClocks::from_readings(|| None, || Some(1)), None);
    assert_eq!(RecordClocks::from_readings(|| Some(1), || None), None);
}

/// The observer can be held up between its two readings. A program that began
/// just before its first call must still not look younger than the call.
#[test]
fn a_pause_between_the_two_readings_errs_towards_there() {
    let tick = clock_tick_ns();
    let slept = 1_000 * SECOND;
    let start = 2_000 * SECOND / tick;
    let call = start * tick - slept + SECOND / 1_000;
    // The boot clock of a machine that runs on while each reading is taken.
    let now = Cell::new(start * tick + SECOND);
    let read = |behind: u64| {
        let reading = now.get() - behind;
        now.set(now.get() + 5 * SECOND);
        Some(reading)
    };
    let clocks = RecordClocks::from_readings(|| read(slept), || read(0));
    assert_eq!(
        record_there_at(start, call, clocks),
        There::CannotTell(Unsure::Close)
    );
}

#[test]
fn this_process_was_there_after_it_began_and_not_before() {
    let pin = PidPin::open(std::process::id()).unwrap();
    let start = pin.start_time().unwrap();
    let now = crate::clock::monotonic_ns().unwrap();
    assert_ne!(there_at(start, At::Record(now)), There::BornLater);
    let born = start * clock_tick_ns();
    let age = crate::clock::boot_ns().unwrap() - born;
    assert_eq!(
        there_at(start, At::Record(now - age - SECOND)),
        There::BornLater
    );
}
