//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov

use super::fixture::GlobalSession;
use super::*;
use crate::attach::pid_continuity::tests::fixture;
use crate::attach::{extract_selected_links, prune_linkless_retained};
use crate::discovery::identity::provider_metadata_read_test;
use crate::discovery::identity::test_fixture;
use scopekit_identity::file::opened::fake;
use std::cell::Cell;
use std::rc::Rc;

/// Name-table class (FUSE, NFS, SMB, SMB2, CIFS, 9p, Ceph, AFS, Coda:
/// see the crate's table of file systems): the classifier withholds the uniqueness
/// verdict, so a cross-store re-retire cannot prove identity. The twin
/// must still resolve to a counted gap instead of wedging reselect.
#[test]
fn merge_unproven_name_table_filesystem_counts_gap_without_wedging() {
    let _nonunique = fake::set_numbers_are_unique(false);
    let (dir, _pins_a, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    // A re-scan repins the same file into a fresh store: distinct open
    // descriptions sharing pin, digest, mapping and device numbers.
    let path = dir.path().join("provider");
    // Seen through another mount: under one name it would be known again.
    let pins_b = test_fixture::real_scan_pin(&path, None, 2, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let revive = |slot_target: &RetainedStaticTarget, index: u32, descriptor: u32| {
        let mut revived = slot_target.clone();
        revived.slot.index = index;
        revived.slot.descriptor_index = descriptor;
        revived.slot.object = object_b;
        revived.path = pins_b.attach_path_for(object_b).unwrap();
        revived.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
        revived
    };
    let revival_a = revive(&target, 7, 9);
    let revival_b = revive(&sibling, 1, 3);
    session
        .retirements
        .select(&[revival_a.slot.clone(), revival_b.slot.clone()], &pins_b);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    session.attach(&[revival_a], &[60, 70, 80], false);
    // Exit under the new index while B is pending: identity is unprovable,
    // so a twin is ledgered instead of merging.
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::new(),
        &session.retained,
        || Some(45),
    );
    drop(extract_selected_links(
        &mut session.links,
        &mut session.pairs,
        |link| link.slots().contains(&7),
    ));
    prune_linkless_retained(&mut session.retained, &session.links);
    assert_eq!(session.retirements.points.len(), 3);
    // Both providers return; the unprovable twin group resolves to one
    // counted gap with unknown extent, and the episode still closes.
    let comeback_a = revive(&target, 9, 11);
    let comeback_b = revive(&sibling, 1, 3);
    session
        .retirements
        .select(&[comeback_a.slot.clone(), comeback_b.slot.clone()], &pins_b);
    assert_eq!(session.retirements.points.len(), 2);
    session.attach(&[comeback_a], &[110, 120, 130], false);
    session.attach(&[comeback_b], &[140, 150, 180], false);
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

/// Tmpfs-inode32 class: same verdict shape through crafted cross-store
/// twins resolved by select.
#[test]
fn merge_unproven_inode32_filesystem_counts_gap_without_wedging() {
    let _nonunique = fake::set_numbers_are_unique(false);
    let (dir, _pins_a, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let path = dir.path().join("provider");
    // Seen through another mount: under one name it would be known again.
    let pins_b = test_fixture::real_scan_pin(&path, None, 2, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    twin_target.slot.object = object_b;
    twin_target.path = pins_b.attach_path_for(object_b).unwrap();
    twin_target.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let mut comeback = target;
    comeback.slot.index = 9;
    comeback.slot.descriptor_index = 11;
    comeback.slot.object = object_b;
    comeback.path = pins_b.attach_path_for(object_b).unwrap();
    comeback.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session
        .retirements
        .select(std::slice::from_ref(&comeback.slot), &pins_b);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&0));
    session.attach(&[comeback], &[60, 70, 100], false);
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

/// Unresolvable-mount class: same-description twins need no uniqueness
/// verdict at all, so select_retained merges them exactly.
#[test]
fn merge_same_description_select_retained_ignores_uniqueness_verdict() {
    let _nonunique = fake::set_numbers_are_unique(false);
    let (_dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let mut survivor = target0.clone();
    survivor.slot.index = 7;
    session
        .retirements
        .select_retained(std::slice::from_ref(&survivor));
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&0));
    session.attach(&[survivor], &[60, 70, 100], false);
    // Identity is proven by the shared description, so the exact gap is
    // recorded; only the twin anomaly itself stays unknown.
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

/// Same-description twins through select need no uniqueness verdict.
#[test]
fn merge_same_description_select_ignores_uniqueness_verdict() {
    let _nonunique = fake::set_numbers_are_unique(false);
    let (_dir, pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let mut comeback = target;
    comeback.slot.index = 9;
    comeback.slot.descriptor_index = 11;
    session
        .retirements
        .select(std::slice::from_ref(&comeback.slot), &pins);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    assert_eq!(session.retirements.points.len(), 1);
    assert!(session.retirements.points.contains_key(&0));
    session.attach(&[comeback], &[60, 70, 100], false);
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

/// A same-store re-retire shares the held description with its ledgered
/// point, so it merges exactly on any filesystem, with no twin and no
/// unknown. Same script as the clean re-retire close, under a withheld
/// uniqueness verdict.
#[test]
fn merge_same_description_retire_ignores_uniqueness_verdict() {
    let _nonunique = fake::set_numbers_are_unique(false);
    let (_dir, pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    assert_eq!(session.retirements.summary(), PhysicalGapSummary::default());
    let mut revival_a = target.clone();
    revival_a.slot.index = 7;
    revival_a.slot.descriptor_index = 9;
    session
        .retirements
        .select(&[revival_a.slot.clone(), sibling.slot.clone()], &pins);
    assert_eq!(session.retirements.summary().episodes, 1);
    assert!(session.retirements.summary().open);
    session.attach(&[revival_a], &[60, 70, 80], false);
    session.attach(&[sibling.clone()], &[90, 95, 99], true);
    drop(extract_selected_links(
        &mut session.links,
        &mut session.pairs,
        |link| link.slots().contains(&1),
    ));
    prune_linkless_retained(&mut session.retained, &session.links);
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::from([1]),
        &session.retained,
        || Some(45),
    );
    drop(extract_selected_links(
        &mut session.links,
        &mut session.pairs,
        |link| link.slots().contains(&7),
    ));
    prune_linkless_retained(&mut session.retained, &session.links);
    assert_eq!(session.retirements.points.len(), 2);
    assert!(!session.retirements.points.contains_key(&7));
    let mut comeback_a = target.clone();
    comeback_a.slot.index = 9;
    comeback_a.slot.descriptor_index = 11;
    session
        .retirements
        .select(&[comeback_a.slot.clone(), sibling.slot.clone()], &pins);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: None,
            open: true,
            unknown: false,
        }
    );
    session.attach(&[comeback_a], &[110, 120, 130], false);
    session.attach(&[sibling], &[140, 150, 180], false);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 1,
            max_gap_ns: Some(140),
            open: false,
            unknown: false,
        }
    );
    assert_eq!(session.retirements.points.len(), 0);
}

/// Merging a completed keeper clears its stale completion (the selected
/// slot detached again) while keeping the earliest start, the original
/// pair and the clean-merge mark.
#[test]
fn merge_completed_keeper_clears_completion_and_keeps_authority() {
    let (_dir, pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    session
        .retirements
        .select(&[target.slot.clone(), sibling.slot.clone()], &pins);
    session.attach(&[target], &[60, 70, 100], false);
    assert!(session.retirements.summary().open);
    let pair = session.retirements.points.get(&0).expect("point").pair;
    // A exits under a new index while B is still pending.
    let mut revival_a = session.retained.get(&0).expect("retained").clone();
    revival_a.slot.index = 7;
    revival_a.slot.descriptor_index = 9;
    session.attach(&[revival_a], &[110, 120, 130], false);
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::from([0, 1]),
        &session.retained,
        || Some(145),
    );
    let keeper = session.retirements.points.get(&0).expect("keeper");
    let selected = keeper.selected.as_ref().expect("selected keeper");
    assert_eq!(selected.completed_ns, None);
    assert_eq!(selected.completed_pair, None);
    assert_eq!(keeper.started_ns, Some(40));
    assert_eq!(keeper.pair, pair);
    assert!(!keeper.unproven_merge);
    assert_eq!(session.retirements.points.len(), 2);
}

/// A pair whose held descriptions both observe a change is refused even
/// when the stored pins and digests still agree: validity gates every
/// merge direction.
#[test]
fn merge_changed_descriptions_are_refused_despite_stored_agreement() {
    let (dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let path = dir.path().join("provider");
    let pins_b = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 1;
    twin_target.slot.object = object_b;
    twin_target.path = pins_b.attach_path_for(object_b).unwrap();
    twin_target.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retirements.points.insert(
        1,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(40),
            selected: None,
            unproven_merge: false,
        },
    );
    // Rewrite after every pin: both descriptions observe the change while
    // their stored pins and digests still agree with each other.
    std::fs::write(&path, b"rewritten provider bytes of another size").unwrap();
    let mut first = target0.clone();
    first.slot.index = 5;
    let mut second = session
        .retirements
        .points
        .get(&1)
        .expect("point")
        .target
        .clone();
    second.slot.index = 5;
    session
        .retirements
        .publish_selection(vec![(0, first), (1, second)]);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .is_none()
    );
    assert!(
        session
            .retirements
            .points
            .get(&1)
            .expect("point")
            .selected
            .is_none()
    );
}

/// A marked keeper keeps its sticky unproven mark through the retire
/// merge branch: re-retiring the same description under a new index
/// merges into the keeper and clears only the stale completion.
#[test]
fn merge_marked_keeper_survives_retire_merge_mark() {
    let (_dir, pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    session
        .retirements
        .select(&[target.slot.clone(), sibling.slot.clone()], &pins);
    session.attach(&[target], &[60, 70, 100], false);
    assert!(session.retirements.summary().open);
    let pair = session.retirements.points.get(&0).expect("point").pair;
    session
        .retirements
        .points
        .get_mut(&0)
        .expect("keeper")
        .unproven_merge = true;
    let mut revival_a = session.retained.get(&0).expect("retained").clone();
    revival_a.slot.index = 7;
    revival_a.slot.descriptor_index = 9;
    session.attach(&[revival_a], &[110, 120, 130], false);
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::from([0, 1]),
        &session.retained,
        || Some(145),
    );
    let keeper = session.retirements.points.get(&0).expect("keeper");
    let selected = keeper.selected.as_ref().expect("selected keeper");
    assert_eq!(selected.completed_ns, None);
    assert_eq!(selected.completed_pair, None);
    assert_eq!(keeper.started_ns, Some(40));
    assert_eq!(keeper.pair, pair);
    assert!(keeper.unproven_merge);
    assert_eq!(session.retirements.points.len(), 2);
}

/// A marked point keeps its sticky mark through the same-index re-touch
/// branch as well: only the stale completion is cleared.
#[test]
fn merge_marked_point_survives_same_index_retouch_mark() {
    let (_dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let point = session.retirements.points.get_mut(&0).expect("point");
    point.unproven_merge = true;
    point.selected = Some(Selection {
        target: target0.clone(),
        completed_ns: Some(90),
        completed_pair: pair,
    });
    session.attach(std::slice::from_ref(&target), &[60, 70, 80], false);
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::new(),
        &session.retained,
        || Some(145),
    );
    let point = session.retirements.points.get(&0).expect("point");
    let selected = point.selected.as_ref().expect("selected point");
    assert_eq!(selected.completed_ns, None);
    assert_eq!(selected.completed_pair, None);
    assert_eq!(point.started_ns, Some(40));
    assert_eq!(point.pair, pair);
    assert!(point.unproven_merge);
    assert_eq!(session.retirements.points.len(), 1);
}

/// Validity gates before the same-description fast path: twins sharing
/// one lease whose file changed in place must refuse, never merge. The
/// stored pins still agree, so only the validity order decides this.
#[test]
fn merge_same_lease_changed_descriptions_are_refused() {
    let (dir, _pins, target) = fixture();
    let mut session = GlobalSession::default();
    session.attach(std::slice::from_ref(&target), &[10, 20, 30], false);
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    let (target0, pair) = {
        let point = session.retirements.points.get(&0).expect("retired point");
        (point.target.clone(), point.pair)
    };
    let mut twin_target = target0.clone();
    twin_target.slot.index = 7;
    session.retirements.points.insert(
        7,
        RetiredPoint {
            target: twin_target,
            pair,
            started_ns: Some(50),
            selected: None,
            unproven_merge: false,
        },
    );
    let path = dir.path().join("provider");
    std::fs::write(&path, b"rewritten provider bytes of another size").unwrap();
    let mut first = target0.clone();
    first.slot.index = 5;
    let mut second = session
        .retirements
        .points
        .get(&7)
        .expect("twin point")
        .target
        .clone();
    second.slot.index = 5;
    session
        .retirements
        .publish_selection(vec![(0, first), (7, second)]);
    assert_eq!(
        session.retirements.summary(),
        PhysicalGapSummary {
            episodes: 0,
            max_gap_ns: None,
            open: false,
            unknown: true,
        }
    );
    assert_eq!(session.retirements.points.len(), 2);
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .is_none()
    );
    assert!(
        session
            .retirements
            .points
            .get(&7)
            .expect("twin point")
            .selected
            .is_none()
    );
}

/// The same-index re-touch latch: a slot retired again under different
/// custody keeps its earliest point, clears the stale completion and
/// latches unknown instead of inserting a twin or re-proving identity.
#[test]
fn merge_same_index_retouch_under_new_custody_latches_and_clears() {
    let (dir, pins, target) = fixture();
    let mut sibling = target.clone();
    sibling.slot.index = 1;
    sibling.slot.file_offset += 8;
    let mut session = GlobalSession::default();
    session.attach(
        &[target.clone(), sibling.clone()],
        &[10, 20, 21, 22, 30],
        false,
    );
    session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
    session
        .retirements
        .select(&[target.slot.clone(), sibling.slot.clone()], &pins);
    session.attach(&[target], &[60, 70, 100], false);
    assert!(session.retirements.summary().open);
    assert!(!session.retirements.summary().unknown);
    let pair = session.retirements.points.get(&0).expect("point").pair;
    assert!(
        session
            .retirements
            .points
            .get(&0)
            .expect("point")
            .selected
            .as_ref()
            .expect("selected point")
            .completed_ns
            .is_some()
    );
    let path = dir.path().join("provider");
    let pins_b = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
    let object_b = pins_b.pinned().next().unwrap().id;
    let mut foreign = session.retained.get(&0).expect("retained").clone();
    foreign.slot.object = object_b;
    foreign.path = pins_b.attach_path_for(object_b).unwrap();
    foreign.held = Some(pins_b.retain_inventory_target(object_b).unwrap());
    session.retained.insert(0, foreign);
    session.retirements.retire_selected(
        UProbeScope::AllProcesses,
        false,
        &session.links,
        &vec![true; session.links.len()],
        &BTreeSet::new(),
        &session.retained,
        || Some(145),
    );
    assert!(session.retirements.summary().unknown);
    let point = session.retirements.points.get(&0).expect("point");
    let selected = point.selected.as_ref().expect("selected point");
    assert_eq!(selected.completed_ns, None);
    assert_eq!(selected.completed_pair, None);
    assert_eq!(point.started_ns, Some(40));
    assert_eq!(point.pair, pair);
    assert!(!point.unproven_merge);
    assert_eq!(session.retirements.points.len(), 2);
}

/// Metered native reads of one retire pass: evidence is read once per
/// ledgered point and once per affected slot, never per pair. Every
/// target shares one probe offset in its own file, so no offset
/// short-circuit can hide a per-pair loop: doubling the ledger and the
/// affected set scales the reads by exactly twice the evidence delta
/// (one fstat for validity plus one for identity; the per-device
/// uniqueness verdict cancels out).
#[test]
fn twin_scan_native_reads_scale_linearly_per_pass() {
    fn scan_reads(point_count: u32, slot_count: u32) -> u64 {
        let dir = tempfile::tempdir().unwrap();
        let mut stores = Vec::new();
        let mut make_target = |tag: String, index: u32| {
            let path = dir.path().join(&tag);
            std::fs::write(&path, b"held provider bytes").unwrap();
            let pins = test_fixture::real_scan_pin(&path, None, 1, test_fixture::SHA);
            let object = pins.pinned().next().unwrap().id;
            let target = RetainedStaticTarget {
                slot: crate::plan::Slot {
                    index,
                    descriptor_index: index,
                    object,
                    object_path: path.to_str().unwrap().into(),
                    file_offset: 0x10,
                    names: vec!["C_Sign".into()],
                    aliased: false,
                    semantics: p11scope_ebpf_common::SlotSemantics::COUNT_ONLY,
                    semantic_authorized: false,
                    semantic_ambiguous: false,
                    fork_safe: false,
                    module_ids: vec![crate::plan::ModuleId(0)],
                },
                path: pins.attach_path_for(object).unwrap(),
                abi: scopekit_elf::ElfAbi::Lp64,
                held: Some(pins.retain_inventory_target(object).unwrap()),
            };
            stores.push(pins);
            target
        };
        let ledger: Vec<_> = (0..point_count)
            .map(|index| make_target(format!("ledger-{index}"), index))
            .collect();
        let clocks: Vec<u64> = (1..=2 * u64::from(point_count) + 1).collect();
        let mut session = GlobalSession::default();
        session.attach(&ledger, &clocks, false);
        session.retire(UProbeScope::AllProcesses, false, BTreeSet::new());
        assert_eq!(
            session.retirements.points.len(),
            point_count as usize,
            "ledger holds one point per retired slot"
        );
        let fresh: Vec<_> = (0..slot_count)
            .map(|index| make_target(format!("fresh-{index}"), 100 + index))
            .collect();
        let clocks: Vec<u64> = (1_000..1_000 + 2 * u64::from(slot_count) + 1).collect();
        session.attach(&fresh, &clocks, false);
        let reads = Rc::new(Cell::new(0u64));
        let counter = reads.clone();
        provider_metadata_read_test::observe(
            move |_post_sample| counter.set(counter.get() + 1),
            || {
                session.retirements.retire_selected(
                    UProbeScope::AllProcesses,
                    false,
                    &session.links,
                    &vec![true; session.links.len()],
                    &BTreeSet::new(),
                    &session.retained,
                    || Some(50_000),
                );
            },
        );
        reads.get()
    }

    let small = scan_reads(1, 1);
    let big = scan_reads(3, 3);
    assert_eq!(big - small, 2 * ((3 + 3) - (1 + 1)));
}
