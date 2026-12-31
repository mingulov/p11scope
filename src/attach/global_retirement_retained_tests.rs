//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::fixture::GlobalSession;
use super::*;
use crate::attach::pid_continuity::tests::fixture;
use crate::discovery::identity::provider_metadata_read_test;
use crate::discovery::identity::test_fixture;
use scopekit_identity::file::opened::fake;
use std::cell::Cell;
use std::rc::Rc;

/// Cross-custody twins through select_retained: the earlier point holds
/// custody A, the later twin custody B, and the survivor is custody B.
/// The survivor custody-matches only its own twin, so the earlier twin
/// must be fed to publish on physical evidence alone; the episode then
/// closes from the earliest start (40), not the survivor twin's (50).
#[test]
fn merge_cross_custody_twins_select_retained_close_exact_gap() {
    let (dir, _pins_a, target) = fixture();
    let path = dir.path().join("provider");
    let pins_b = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_b = target0.clone();
    twin_b.slot.index = 7;
    twin_b.slot.object = object_b;
    twin_b.path = pins_b.attach_path_for(object_b).unwrap();
    twin_b.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_b.clone(),
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let survivor = twin_b.clone();
    session
        .retirements
        .select_retained(std::slice::from_ref(&survivor));
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&0));
    session.attach(&[survivor], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: true,
        }
    );
    assert_eq!(session.retirements.points.len(), 0);
}

/// The same cross-custody shape on a filesystem without unique inode
/// numbers: the evidence cannot decide the twins, so publish merges them
/// marked and the episode counts without an exact gap.
#[test]
fn merge_cross_custody_twins_select_retained_count_gap_without_exact() {
    let _nonunique = fake::set_numbers_are_unique(false);
    let (dir, _pins_a, target) = fixture();
    let path = dir.path().join("provider");
    // Seen through another mount: under one name it would be known again.
    let pins_b = test_fixture::real_scan_pin(&path, None, 2, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_b = target0.clone();
    twin_b.slot.index = 7;
    twin_b.slot.object = object_b;
    twin_b.path = pins_b.attach_path_for(object_b).unwrap();
    twin_b.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_b.clone(),
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let survivor = twin_b.clone();
    session
        .retirements
        .select_retained(std::slice::from_ref(&survivor));
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    let keeper = session.retirements.points.get(&0).expect("keeper");
    assert!(keeper.unproven_merge);
    session.attach(&[survivor], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert_eq!(session.retirements.points.len(), 0);
}

/// A genuinely different file at the same offset must not be fed to the
/// survivor's twin group: it stays pending on its own, and the survivor
/// twin still publishes and closes from the earliest same-file start.
#[test]
fn merge_cross_custody_foreign_point_select_retained_stays_pending() {
    let (dir, _pins_a, target) = fixture();
    let path = dir.path().join("provider");
    let pins_b = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let key = target.held.as_ref().unwrap().object_key();
    let other_path = dir.path().join("other-provider");
    std::fs::write(&other_path, b"held provider bytes").unwrap();
    let pins_c = test_fixture::real_scan_pin(&other_path, Some(key), 1, test_fixture::SHA);
    let object_c = pins_c.pinned().next().unwrap().id;
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_b = target0.clone();
    twin_b.slot.index = 7;
    twin_b.slot.object = object_b;
    twin_b.path = pins_b.attach_path_for(object_b).unwrap();
    twin_b.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_b.clone(),
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let mut foreign = target0.clone();
    foreign.slot.index = 1;
    foreign.slot.object = object_c;
    foreign.path = pins_c.attach_path_for(object_c).unwrap();
    foreign.held = Some(pins_c.retain_inventory_target(object_c).unwrap());
    session.retirements.points.insert(
        1,
        RetiredPoint {
            target: foreign,
            pair,
            started_ns: Some(45),
            selected: None,
            unproven_merge: false,
        },
    );
    let survivor = twin_b.clone();
    session
        .retirements
        .select_retained(std::slice::from_ref(&survivor));
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 2);
    assert!(session.retirements.points.contains_key(&0));
    assert!(session.retirements.points.contains_key(&1));
    session.attach(&[survivor], &[60, 70, 100], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(60),
            open: false,
            unknown: true,
        }
    );
    // The foreign point is preserved pending; only the merged keeper left.
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&1));
}

/// The feeder anchors on custody-matched survivors only: a target that
/// matches no ledgered point by custody cannot select either twin, so
/// both points stay pending and no episode opens.
#[test]
fn merge_unmatched_survivor_anchors_no_twin_select_retained() {
    let (dir, _pins_a, target) = fixture();
    let path = dir.path().join("provider");
    let pins_b = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let pins_c = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object_c = pins_c.pinned().next().unwrap().id;
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_b = target0.clone();
    twin_b.slot.index = 7;
    twin_b.slot.object = object_b;
    twin_b.path = pins_b.attach_path_for(object_b).unwrap();
    twin_b.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_b,
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let mut survivor_c = target0.clone();
    survivor_c.slot.index = 9;
    survivor_c.slot.object = object_c;
    survivor_c.path = pins_c.attach_path_for(object_c).unwrap();
    survivor_c.held = Some(pins_c.retain_inventory_target(object_c).unwrap());
    session
        .retirements
        .select_retained(std::slice::from_ref(&survivor_c));
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: false,
        }
    );
    assert_eq!(session.retirements.points.len(), 2);
    assert!(
        session
            .retirements
            .points
            .values()
            .all(|point| point.selected.is_none())
    );
}

/// An unfed point whose slot is among the survivors still latches
/// unknown: the affected survivor must not vanish from the rebuild's
/// coverage accounting just because its evidence proved nothing.
#[test]
fn merge_unfed_same_slot_survivor_select_retained_latches_unknown() {
    let (dir, _pins, target) = fixture();
    let key = target.held.as_ref().unwrap().object_key();
    let other_path = dir.path().join("other-provider");
    std::fs::write(&other_path, b"held provider bytes").unwrap();
    let pins_c = test_fixture::real_scan_pin(&other_path, Some(key), 1, test_fixture::SHA);
    let object_c = pins_c.pinned().next().unwrap().id;
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let mut foreign = target.clone();
    foreign.slot.object = object_c;
    foreign.path = pins_c.attach_path_for(object_c).unwrap();
    foreign.held = Some(pins_c.retain_inventory_target(object_c).unwrap());
    session
        .retirements
        .select_retained(std::slice::from_ref(&foreign));
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert_eq!(session.retirements.points.len(), 1);
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .is_none()
    );
}

/// Metered native reads of one publish pass over a twin group: the
/// keeper's evidence doubles as its own member comparison, so doubling
/// the group doubles the reads exactly (a re-read of the keeper breaks
/// the ratio by one evidence). The uniqueness verdict is faked so the
/// meter counts evidence reads only, never the per-device verdict.
#[test]
fn twin_publish_native_reads_scale_linearly_per_pass() {
    fn publish_reads(count: u32) -> (u64, PhysicalGapSummary, usize) {
        let (_dir, _pins, target) = fixture();
        let mut session = GlobalSession::default();
        session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
        session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
        let (target0, pair) = {
            let point = session.retirements.points.get(&0).expect("retired point");
            (point.target.clone(), point.pair)
        };
        for index in 1..count {
            let mut twin = target0.clone();
            twin.slot.index = index;
            session.retirements.points.insert(
                index,
                RetiredPoint {
                    target: twin,
                    pair,
                    started_ns: Some(40 + 10 * u64::from(index)),
                    selected: None,
                    unproven_merge: false,
                },
            );
        }
        let selected: Vec<_> = (0..count)
            .map(|index| {
                let mut selected_target = target0.clone();
                selected_target.slot.index = 5;
                (index, selected_target)
            })
            .collect();
        let reads = Rc::new(Cell::new(0u64));
        let counter = reads.clone();
        let _unique = fake::set_numbers_are_unique(true);
        provider_metadata_read_test::observe(
            move |_post_sample| counter.set(counter.get() + 1),
            || session.retirements.publish_selection(selected),
        );
        (
            reads.get(),
            session.retirements.summary(),
            session.retirements.points.len(),
        )
    }

    let (two, summary, points) = publish_reads(2);
    let (four, _, _) = publish_reads(4);
    assert_eq!(points, 1);
    assert_eq!(summary.episodes, 1);
    assert!(summary.open);
    assert!(two > 0);
    assert_eq!(four, 2 * two);
}
