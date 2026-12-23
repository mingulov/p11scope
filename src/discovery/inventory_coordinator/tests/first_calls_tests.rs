//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Every call the kernel counted for a process is in its row, the first one
//! included; only calls already counted elsewhere are left out.
use super::tests::{NativeScene, watched_native_with_setup, watched_native_with_setup_prepared};
use super::*;

/// The first call of a process may fetch the function table, and the row may
/// be recorded before or after the process was admitted, with one call or
/// with several. None of that changes what is counted.
#[test]
fn the_first_call_is_counted_whatever_it_was_and_whenever_the_row_came() {
    type Watched = fn() -> (NativeScene, CallerId, usize, usize);
    let watched: [Watched; 2] = [
        watched_native_with_setup,
        watched_native_with_setup_prepared,
    ];
    for (prepared, watched) in watched.into_iter().enumerate() {
        for fetches_the_table in [true, false] {
            for recorded_at in [40, 200] {
                for (first, last) in [(1, 1), (1, 44), (5, 44)] {
                    let case = format!(
                        "prepared {prepared} table {fetches_the_table} at {recorded_at}: {first}, {last}"
                    );
                    let (mut native, caller, setup, ordinary) = watched();
                    let member = if fetches_the_table { setup } else { ordinary };
                    native.answer(7, 500, 41);
                    let mut row = native.row(41, 1, 7, recorded_at, member);
                    row.entry_count = first;
                    native.read(vec![row]);
                    native.counts_read(Vec::new(), vec![(41, 1, member, last)]);
                    native.drain();
                    native.scene.coordinator.commit_batch(false).unwrap();
                    let edge_count = native
                        .scene
                        .coordinator
                        .registry
                        .edges()
                        .find(|edge| edge.caller == caller)
                        .expect("the caller has an edge")
                        .entry_count;
                    assert_eq!(edge_count, last, "{case}");
                    let UseCoverage::Counted {
                        since_ns, lossy, ..
                    } = native.scene.coverage(caller)
                    else {
                        panic!("{case}: not counted");
                    };
                    assert!(since_ns <= recorded_at && !lossy, "{case}: {since_ns}");
                    let domain = native.domain;
                    native.stage(NativeBatch::Finish { domain });
                    native.scene.coordinator.commit_batch(false).unwrap();
                    assert!(
                        !native
                            .scene
                            .coordinator
                            .disclose_settled_aggregates_for_final(),
                        "{case}: nothing was left out or placed later"
                    );
                }
            }
        }
    }
}

#[test]
fn counts_for_a_successor_reviving_past_a_zero_tombstone_are_whole() {
    // The tombstoned twin of the dropped route: the
    // pre-mint rows drop with nothing attributed, the drop
    // prunes to a zero tombstone, and the successor revives
    // past it: nothing was counted elsewhere, so refresh to 44
    // reads 44.
    let (mut native, caller, _setup, ordinary) = watched_native_with_setup();
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
    later.entry_count = 0;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    // The zero drop prunes to a zero tombstone before the
    // successor's rows bind.
    let at = native.stamps.tick();
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    let bound = native.row(41, 2, 7, at + 20, ordinary);
    let bound_events = native.witness(vec![bound]);
    assert!(bound_events.is_empty(), "{bound_events:?}");
    native.counts_read(Vec::new(), vec![(41, 2, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 44);
}

#[test]
fn counts_for_a_successor_rebinding_past_a_nonzero_drop_start_after_it() {
    // Complement of the zero-drop arm: the pre-mint rows drop
    // with 5 attributed (folded to the unbound bucket, not the
    // edge), and the successor's rebind starts past them: refresh to
    // 44 reads 39.
    let (mut native, caller, _setup, ordinary) = watched_native_with_setup();
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
    later.entry_count = 5;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    native.scene.project(7, 1_150);
    native.scene.coordinator.commit_batch(false).unwrap();
    let bound = native.row(41, 2, 7, 1_200, ordinary);
    let bound_events = native.witness(vec![bound]);
    assert!(bound_events.is_empty(), "{bound_events:?}");
    native.counts_read(Vec::new(), vec![(41, 2, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 39);
}

#[test]
fn counts_for_a_successor_reviving_past_a_nonzero_tombstone_start_after_it() {
    // Tombstoned twin of the nonzero-drop pin: the drop of 5
    // prunes to a nonzero tombstone, and the revival starts past it:
    // refresh to 44 reads 39.
    let (mut native, caller, _setup, ordinary) = watched_native_with_setup();
    native.answer(7, 500, 41);
    let mut first = native.row(41, 1, 7, 100, ordinary);
    first.entry_count = 0;
    native.witness(vec![first]);
    let mut later = native.row(41, 2, 7, 1_100, ordinary);
    later.entry_count = 5;
    let events = native.witness(vec![later]);
    let [CallerEvent::ExecRetired { old, new }] = events.as_slice() else {
        panic!("the row path must mint the successor: {events:?}");
    };
    assert_eq!(*old, caller);
    let successor = *new;
    let at = native.stamps.tick();
    native
        .scene
        .coordinator
        .prune_departed_native_state(at + EXEC_STATE_GRACE_NS);
    native.scene.project(7, at + 10);
    native.scene.coordinator.commit_batch(false).unwrap();
    let bound = native.row(41, 2, 7, at + 20, ordinary);
    let bound_events = native.witness(vec![bound]);
    assert!(bound_events.is_empty(), "{bound_events:?}");
    native.counts_read(Vec::new(), vec![(41, 2, 0, 44)]);
    native.drain();
    native.scene.coordinator.commit_batch(false).unwrap();
    let registry = &native.scene.coordinator.registry;
    let edge = registry
        .edges()
        .find(|edge| edge.caller == successor)
        .expect("the successor has an edge");
    assert_eq!(edge.entry_count, 39);
}
