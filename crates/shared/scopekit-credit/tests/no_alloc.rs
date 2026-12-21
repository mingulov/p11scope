//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The hot primitives never allocate: `io()`, `try_unit`,
//! `try_units`, `spend_after` and the readouts run under a counting
//! allocator scoped to the measured thread, as do the shared stride
//! cursor's `unit`, `spend_within` and `used`. This binary holds a
//! single test; other threads' allocations (harness, profiler
//! runtime) are outside the window by construction, while any
//! allocation the hot primitives make on this thread still counts.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);

thread_local! {
    /// Set only on the measured test thread, only around the window.
    /// The counter is thread-scoped: allocations by other threads
    /// (the harness, the coverage profiler runtime) are not the hot
    /// primitives' and must not fail the measurement. Const init
    /// keeps the flag itself allocation-free on every thread.
    static MEASURED: Cell<bool> = const { Cell::new(false) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let measured = MEASURED.try_with(|flag| flag.get()).unwrap_or(false);
        if measured {
            ALLOCS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static A: Counting = Counting;

#[test]
fn hot_primitives_never_allocate() {
    use scopekit_credit::{Credit, ManualClock, PostDebitSite, Stride};
    use std::hint::black_box;
    use std::time::{Duration, Instant};

    // Everything below that may allocate (clocks, credits, deadlines)
    // is built before the window; the window itself only drives the
    // hot primitives, and the checksum keeps the optimizer from
    // deleting the calls.
    let start = Instant::now();
    let mut big = Credit::units(u32::MAX);
    let mut timed = Credit::units_on(u32::MAX, ManualClock::new(start))
        .with_deadline(start + Duration::from_secs(3600));
    let mut small = Credit::units(1);
    let mut spent = Credit::units(0);
    let site = PostDebitSite::JointMachine;
    let mut stride = Stride::new();
    let mut bounded = Stride::new();
    let _ = black_box(big.try_unit());
    let _ = black_box(timed.available());
    let _ = black_box(small.io().is_ok());

    MEASURED.with(|flag| flag.set(true));
    let before = ALLOCS.load(Ordering::SeqCst);
    let mut checksum = 0u64;
    for _ in 0..10_000 {
        checksum += u64::from(black_box(big.io().is_ok()));
        checksum += u64::from(black_box(big.try_unit().is_ok()));
        checksum += u64::from(black_box(big.try_units(3).is_ok()));
        big.spend_after(black_box(2), site);
        checksum += black_box(big.spent());
        checksum += u64::from(black_box(big.remaining()));
        checksum += u64::from(black_box(big.available()));
        checksum += u64::from(black_box(big.within_deadline()));
        checksum += u64::from(black_box(timed.try_unit().is_ok()));
        checksum += u64::from(black_box(timed.available()));
        timed.spend_after(black_box(1), site);
        // Refusal paths allocate nothing either.
        checksum += u64::from(black_box(small.io().is_ok()));
        checksum += u64::from(black_box(spent.try_units(1).is_ok()));
        checksum += u64::from(black_box(spent.available()));
        // The shared stride cursor: lap and non-lap units, a bounded
        // spend to exhaustion, and the readout. The stop closures
        // capture nothing, so the calls stay allocation-free.
        checksum += u64::from(black_box(stride.unit(&|| false)));
        checksum += u64::from(black_box(stride.unit(&|| true)));
        checksum += u64::from(black_box(bounded.spend_within(100)));
        checksum += black_box(stride.used());
    }
    let after = ALLOCS.load(Ordering::SeqCst);
    MEASURED.with(|flag| flag.set(false));
    assert_eq!(after, before, "the hot primitives allocated");
    assert_ne!(black_box(checksum), 0, "the loop ran");
    assert_eq!(timed.deadline(), Some(start + Duration::from_secs(3600)));
}
