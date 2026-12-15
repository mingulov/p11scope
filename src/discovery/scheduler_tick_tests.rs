//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scheduler.rs

use crate::discovery::scheduler::DiscoveryScheduler;

/// The admissions extension bounds the whole tick at two quanta
/// from the tick start: rescans stop at the first quantum, then
/// admissions run to the doubled deadline. Outside a tick it is a
/// no-op, and a failed tick-start clock keeps the expired deadline.
#[test]
fn admissions_extension_bounds_the_tick_at_two_quanta() {
    let mut scheduler = DiscoveryScheduler::new();
    scheduler.set_tick_quantum_ns_for_test(100);
    scheduler.extend_tick_deadline_for_admissions();
    assert!(
        !scheduler.tick_expired(Some(u64::MAX)),
        "outside a tick there is no deadline to extend"
    );
    scheduler.begin_deep_scan_tick(Some(1_000));
    assert!(
        scheduler.tick_expired(Some(1_100)),
        "rescans stop at one quantum"
    );
    scheduler.extend_tick_deadline_for_admissions();
    assert!(!scheduler.tick_expired(Some(1_199)));
    assert!(
        scheduler.tick_expired(Some(1_200)),
        "admissions stop at two quanta"
    );
    scheduler.begin_deep_scan_tick(None);
    scheduler.extend_tick_deadline_for_admissions();
    assert!(
        scheduler.tick_expired(Some(u64::MAX)),
        "a failed clock keeps the phase stopped, never unbounded"
    );
}
