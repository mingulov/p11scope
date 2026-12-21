//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator/metadata.rs

use super::*;
use crate::caller_metadata::runtime::job::test_support::worker_lock;
use crate::discovery::caller_registry::OsProcessSource;
use std::time::{Duration, Instant};

fn coordinator() -> InventoryCoordinator<OsProcessSource> {
    InventoryCoordinator::new(
        Scope::Pid(std::process::id()),
        HookRegistry::builtin(),
        Vec::new(),
        vec![],
        OsProcessSource,
        RegistryLimits::default_limits(),
    )
    .unwrap()
}

#[test]
fn caller_metadata_stop_poll_disabled_is_allocation_free() {
    let mut coordinator = coordinator();
    let (joined, allocations, bytes) =
        crate::test_alloc::count_allocs_during(|| coordinator.poll_caller_metadata_stop(1));
    assert!(joined);
    assert_eq!((allocations, bytes), (0, 0));
    assert!(coordinator.caller_metadata.is_none());
}

#[test]
fn caller_metadata_stop_poll_waits_for_actual_worker_join() {
    let _serial = worker_lock();
    let mut coordinator = coordinator();
    coordinator.enable_caller_metadata(1).unwrap();
    let before = coordinator.metadata_frame().summary.retained_bytes;
    let held = coordinator
        .caller_metadata
        .as_mut()
        .unwrap()
        .hold_worker_for_test();
    let retained = coordinator.metadata_frame().summary.retained_bytes;
    assert!(
        retained > before,
        "the actual worker owns its runtime budget"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(!coordinator.poll_caller_metadata_stop(2));
        assert_eq!(
            coordinator.metadata_frame().summary.retained_bytes,
            retained
        );
        if held.cancelled() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the actual worker observed no cancellation"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    // The helper deliberately panics after release; it cannot fabricate a
    // metadata Completion, identity observation or qualified sample.
    held.release();
    while !coordinator.poll_caller_metadata_stop(3) {
        assert!(
            Instant::now() < deadline,
            "the finished worker was not joined"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(coordinator.metadata_frame().summary.retained_bytes, before);
    assert!(coordinator.poll_caller_metadata_stop(4));
}

#[test]
fn caller_metadata_stop_finalization_returns_with_charged_worker_pending() {
    let _serial = worker_lock();
    let mut coordinator = coordinator();
    coordinator.enable_caller_metadata(1).unwrap();
    let before = coordinator.metadata_frame().summary.retained_bytes;
    let held = coordinator
        .caller_metadata
        .as_mut()
        .unwrap()
        .hold_worker_for_test();
    let retained = coordinator.metadata_frame().summary.retained_bytes;
    assert!(retained > before);
    let started = Instant::now();
    crate::inventory::finish_caller_metadata_cleanup_for_test(&mut coordinator, &|| false);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!coordinator.poll_caller_metadata_stop(2));
    assert_eq!(
        coordinator.metadata_frame().summary.retained_bytes,
        retained
    );
    assert!(held.cancelled());
    held.release();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !coordinator.poll_caller_metadata_stop(3) {
        assert!(
            Instant::now() < deadline,
            "pending worker was not joined after release"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(coordinator.metadata_frame().summary.retained_bytes, before);
}
