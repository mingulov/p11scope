//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/prearm_module.rs

use super::*;
use crate::plan::{ModuleId, ModuleSummary, Slot};

fn key(object: u32, file_offset: u64) -> AttachKey {
    AttachKey {
        object: PinnedObjectId(object),
        file_offset,
    }
}

fn link(key: AttachKey, linked: bool, stamped_at: Option<u64>) -> DeclaredLink {
    DeclaredLink {
        key,
        linked,
        stamped_at,
    }
}

fn watched(declared: BTreeSet<AttachKey>) -> PrearmWatch {
    PrearmWatch::new(declared)
}

#[test]
fn empty_declared_set_never_arms() {
    let mut watch = watched(BTreeSet::new());
    assert_eq!(watch.render().state, PrearmWatchState::Unavailable);
    watch.evaluate_arm(&[]);
    assert_eq!(watch.render().state, PrearmWatchState::Unavailable);
    assert_eq!(watch.render().since_ns, None);
    assert_eq!(watch.render().until_ns, None);
}

#[test]
fn arm_requires_full_declared_set_and_real_stamps() {
    let a = key(1, 0x1000);
    let b = key(1, 0x2000);
    // Partial attachment stays unarmed for the declared set.
    let mut watch = watched(BTreeSet::from([a, b]));
    watch.evaluate_arm(&[link(a, true, Some(100)), link(b, false, None)]);
    assert_eq!(watch.render().state, PrearmWatchState::PinnedUnarmed);
    assert_eq!(watch.render().since_ns, None);
    // Fully linked but unstamped: no armed interval is claimable, so the
    // unarmed wait discharges instead of arming.
    watch.evaluate_arm(&[link(a, true, None), link(b, true, None)]);
    assert_eq!(watch.render().state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by(), Some(PrearmWatchEnd::Attached));
    assert_eq!(watch.render().until_ns, None);
    // Stamped: readiness never precedes the last member's stamp.
    let mut watch = watched(BTreeSet::from([a, b]));
    watch.evaluate_arm(&[link(a, true, Some(100)), link(b, true, Some(140))]);
    assert_eq!(watch.render().state, PrearmWatchState::Armed);
    assert_eq!(watch.render().since_ns, Some(140));
}

#[test]
fn mixed_known_unknown_stamps_never_arm() {
    let a = key(1, 0x1000);
    let b = key(1, 0x2000);
    // One known stamp is not the known maximum of the declared set: a
    // missing required stamp fails closed to unknown readiness, in both
    // link orderings.
    for links in [
        vec![link(a, true, Some(100)), link(b, true, None)],
        vec![link(a, true, None), link(b, true, Some(100))],
    ] {
        let mut watch = watched(BTreeSet::from([a, b]));
        watch.evaluate_arm(&links);
        assert_eq!(watch.render().state, PrearmWatchState::Ended);
        assert_eq!(watch.ended_by(), Some(PrearmWatchEnd::Attached));
        assert_eq!(watch.render().since_ns, None);
    }
}

#[test]
fn idle_qualifies_only_when_unused_and_clean() {
    let a = key(1, 0x1000);
    let mut watch = watched(BTreeSet::from([a]));
    // Idle evaluation before arming is a no-op.
    watch.evaluate_idle(false, true);
    assert_eq!(watch.render().state, PrearmWatchState::PinnedUnarmed);
    watch.evaluate_arm(&[link(a, true, Some(100))]);
    watch.evaluate_idle(true, true);
    assert_eq!(watch.render().state, PrearmWatchState::Armed);
    watch.evaluate_idle(false, false);
    assert_eq!(watch.render().state, PrearmWatchState::Armed);
    watch.evaluate_idle(false, true);
    assert_eq!(watch.render().state, PrearmWatchState::ArmedIdle);
}

#[test]
fn lost_link_truncates_at_last_verified_bound() {
    let a = key(1, 0x1000);
    let b = key(1, 0x2000);
    let mut watch = watched(BTreeSet::from([a, b]));
    watch.evaluate_arm(&[link(a, true, Some(100)), link(b, true, Some(100))]);
    watch.verify_links(
        &[link(a, true, Some(100)), link(b, true, Some(100))],
        Some(200),
    );
    assert_eq!(watch.render().state, PrearmWatchState::Armed);
    watch.verify_links(&[link(a, true, Some(100)), link(b, false, None)], Some(300));
    assert_eq!(watch.render().state, PrearmWatchState::Ended);
    assert_eq!(watch.ended_by(), Some(PrearmWatchEnd::HealthLoss));
    // The claim cannot ride past its proof: it ends at the last
    // verified instant, not at detection time.
    assert_eq!(watch.render().until_ns, Some(200));
}

#[test]
fn end_latches_exactly_once_and_preserves_earned_idle() {
    let a = key(1, 0x1000);
    let mut watch = watched(BTreeSet::from([a]));
    watch.evaluate_arm(&[link(a, true, Some(100))]);
    watch.evaluate_idle(false, true);
    watch.end(PrearmWatchEnd::ScopeEnd, Some(300));
    assert_eq!(watch.render().state, PrearmWatchState::ArmedIdle);
    assert_eq!(watch.render().until_ns, Some(300));
    assert_eq!(watch.ended_by(), Some(PrearmWatchEnd::ScopeEnd));
    // A second end cannot move the latched bound.
    watch.end(PrearmWatchEnd::Stop, Some(400));
    assert_eq!(watch.render().until_ns, Some(300));
    assert_eq!(watch.ended_by(), Some(PrearmWatchEnd::ScopeEnd));
}

#[test]
fn truncation_end_closes_at_proven_bound_not_now() {
    let a = key(1, 0x1000);
    let mut watch = watched(BTreeSet::from([a]));
    watch.evaluate_arm(&[link(a, true, Some(100))]);
    watch.end(PrearmWatchEnd::HealthLoss, Some(500));
    assert_eq!(watch.render().state, PrearmWatchState::Ended);
    assert_eq!(watch.render().until_ns, Some(100));
}

#[test]
fn clamp_to_stop_preserves_real_change_bracket() {
    // Packet 6.13 round-3 (re-audit finding 1): the published coverage
    // end caps at the first stop, but the held-FD bracket is observed
    // evidence — a last-ok/detected pair after the stop stays as
    // observed, never rewritten to the stop.
    let a = key(1, 0x1000);
    let mut watch = watched(BTreeSet::from([a]));
    watch.evaluate_arm(&[link(a, true, Some(100))]);
    watch.note_object_changed(PrearmObjectChange {
        last_ok_ns: 3000,
        detected_ns: 4000,
        previous_ino: 42,
    });
    watch.clamp_to_stop(Some(1000));
    assert_eq!(watch.render().until_ns, Some(1000));
    assert_eq!(
        watch.render().changed,
        Some(PrearmObjectChange {
            last_ok_ns: 3000,
            detected_ns: 4000,
            previous_ino: 42,
        }),
    );
}

fn quiet_health() -> PrearmHealth {
    PrearmHealth {
        discovery_ring_loss: 0,
        discovery_state_failures: 0,
        discovery_read_failures: 0,
        discovery_truncated: 0,
        malformed_discovery: 0,
        discovery_abi_refusals: 0,
        kernel: crate::metrics::KernelEvidence::default(),
        use_counts_known: true,
        malformed_records: 0,
        link_gap: false,
        own_attach_failures: false,
        identity_unproven: false,
    }
}

#[test]
fn idle_health_clean_requires_all_quiet() {
    assert!(idle_health_clean(&quiet_health()));
    let mut dirty = quiet_health();
    dirty.discovery_ring_loss = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.discovery_state_failures = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.discovery_read_failures = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.discovery_truncated = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.malformed_discovery = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.own_attach_failures = true;
    assert!(!idle_health_clean(&dirty));
}

#[test]
fn idle_health_clean_feeds_call_scope_and_link_health() {
    // Every terminal loss/scope/link input voids the quiet claim, even
    // with zero observed use and a clean discovery ring.
    let mut dirty = quiet_health();
    dirty.kernel.ring_loss = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.kernel.cgroup_scope_failures = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.kernel.abi_refusals = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.discovery_abi_refusals = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.kernel.control.identity_unavailable = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.malformed_records = 1;
    assert!(!idle_health_clean(&dirty));
    let mut dirty = quiet_health();
    dirty.link_gap = true;
    assert!(!idle_health_clean(&dirty));
}

#[test]
fn loss_cause_separates_scope_uncertainty_from_health_loss() {
    let mut scope = quiet_health();
    scope.kernel.cgroup_scope_failures = 1;
    assert_eq!(prearm_loss_cause(&scope), PrearmWatchEnd::ScopeUncertain);
    let mut scope = quiet_health();
    scope.kernel.control.identity_unavailable = 1;
    assert_eq!(prearm_loss_cause(&scope), PrearmWatchEnd::ScopeUncertain);
    let mut loss = quiet_health();
    loss.kernel.ring_loss = 1;
    assert_eq!(prearm_loss_cause(&loss), PrearmWatchEnd::HealthLoss);
    let mut loss = quiet_health();
    loss.malformed_records = 1;
    assert_eq!(prearm_loss_cause(&loss), PrearmWatchEnd::HealthLoss);
}

fn slot(index: u32, object: u32, file_offset: u64, module: u32) -> Slot {
    Slot {
        index,
        descriptor_index: 1,
        object: PinnedObjectId(object),
        object_path: format!("/proc/self/fd/{object}"),
        file_offset,
        names: vec!["C_Sign".into()],
        aliased: false,
        semantics: crate::kinds::DESCRIPTORS[1],
        semantic_authorized: true,
        semantic_ambiguous: false,
        fork_safe: false,
        module_ids: vec![ModuleId(module)],
    }
}

fn module(id: u32, object: u32) -> ModuleSummary {
    ModuleSummary {
        id: ModuleId(id),
        object: PinnedObjectId(object),
        key: crate::plan::TEST_OBJECT,
        path: format!("/prearm/{id}.so"),
        tables: Vec::new(),
        interfaces: 0,
        source: "prearm",
        corroborated: false,
        skipped: Vec::new(),
        admission_class: None,
    }
}

fn record(id: u32, sources: Vec<&'static str>) -> crate::render::DiscoveredModule {
    crate::render::DiscoveredModule {
        identity: None,
        early_use: Default::default(),
        replaced: false,
        id: ModuleId(id),
        admission_class: None,
        dev: (8, 1),
        ino: 42,
        sha256: None,
        path: format!("/prearm/{id}.so"),
        build_id: None,
        layer: None,
        objects: Vec::new(),
        sources,
        corroborated: false,
        corroboration: Vec::new(),
        tables: Vec::new(),
        interfaces: 0,
        skipped: Vec::new(),
        watch: None,
        attached_at_ns: None,
        unobserved_windows: None,
        coverage_retired_folded: None,
        first_attached_at_ns: None,
        first_attach_points: None,
        first_loaded_by: None,
    }
}

#[test]
fn assembly_emits_pre_attach_window_for_attached_module() {
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
    let mut records = vec![record(3, vec!["scan"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900)]),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    assert_eq!(records[0].attached_at_ns, Some(Some(900)));
    assert_eq!(
        records[0].unobserved_windows,
        Some(vec![UnobservedWindow {
            start_ns: 50,
            end_ns: 900,
            reason: UnobservedReason::PreAttach,
        }]),
    );
}

/// The program of a `--pid` capture ends before the report is made and its
/// module leaves the plan: the file was still there when the capture began, so
/// its calls before the hooks are a note, not a library that came late.
#[test]
fn a_module_that_left_the_plan_keeps_what_the_first_scan_saw() {
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
    state.record_mapped_at_start([PinnedObjectId(7)]);
    plan.modules.clear();
    let mut records = vec![record(3, vec!["scan"])];
    let stamps = BTreeMap::from([(0, 900)]);
    state.assemble(
        &mut records,
        &plan,
        &stamps,
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    let object = state.initial_object(ModuleId(3));
    assert_eq!(object, Some(PinnedObjectId(7)));
    assert!(state.is_mapped_at_start(PinnedObjectId(7)));
    assert_eq!(
        records[0].unobserved_windows,
        Some(vec![UnobservedWindow {
            start_ns: 50,
            end_ns: 900,
            reason: UnobservedReason::PreAttach,
        }]),
    );
}

/// A library that a scan hooked before it was learned has a watch without a
/// declared place. The report still says when its hooks came, and that calls
/// before that are missing.
#[test]
fn assembly_reads_the_slots_of_a_module_whose_watch_declares_nothing() {
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.install_watch_for_test(PinnedObjectId(7), watched(BTreeSet::new()));
    let mut records = vec![record(3, vec!["scan"])];
    let stamps = BTreeMap::from([(0, 900)]);
    let first = BTreeMap::from([(key(7, 0x1000), (Some(850), 900))]);
    state.assemble(&mut records, &plan, &stamps, &first, &BTreeMap::new());
    assert_eq!(records[0].attached_at_ns, Some(Some(900)));
    assert_eq!(records[0].first_attached_at_ns, Some(900));
    let window = UnobservedWindow {
        start_ns: 50,
        end_ns: 900,
        reason: UnobservedReason::LateDiscovery,
    };
    assert_eq!(records[0].unobserved_windows, Some(vec![window]));
}

/// A declared key whose slot an ended `--pid` group retirement
/// deactivated keeps its real stamp: the declared set still reads its
/// attach instant and pre-attach window (twin: without the kept stamp
/// the unresolved key leaves the instant unknown and no window).
#[test]
fn assembly_reads_a_declared_key_deactivated_by_an_ended_pid_retirement() {
    let assemble = |kept: bool| {
        let mut plan =
            crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 3)]);
        plan.modules = vec![module(3, 7)];
        plan.deactivate(1);
        let mut state = PrearmState::empty();
        state.set_scope_start_ns(Some(50));
        state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
        state.install_watch_for_test(
            PinnedObjectId(7),
            watched(BTreeSet::from([key(7, 0x1000), key(7, 0x2000)])),
        );
        // Undeclared keys are never kept.
        state.note_ended_pid_deactivation(key(7, 0x3000), 1);
        if kept {
            state.note_ended_pid_deactivation(key(7, 0x2000), 950);
            state.note_ended_pid_deactivation(key(7, 0x2000), 990);
        }
        assert_eq!(state.ended_pid_stamp(key(7, 0x3000)), None);
        let mut records = vec![record(3, vec!["scan", "prearm"])];
        state.assemble(
            &mut records,
            &plan,
            &BTreeMap::from([(0, 900), (1, 950)]),
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        records.remove(0)
    };
    let record = assemble(true);
    assert_eq!(record.attached_at_ns, Some(Some(950)));
    assert_eq!(
        record.unobserved_windows,
        Some(vec![UnobservedWindow {
            start_ns: 50,
            end_ns: 950,
            reason: UnobservedReason::PreAttach,
        }]),
    );
    let record = assemble(false);
    assert_eq!(record.attached_at_ns, Some(None));
    assert_eq!(record.unobserved_windows, None);
}

/// A probe replaced mid-capture (a new slot at the same attach point)
/// moves `attached_at_ns` to the replacement while the first complete
/// attach instant stays at the first stamps: per endpoint the
/// earliest, then the latest endpoint. An endpoint that never attached
/// leaves the first attach unknown.
#[test]
fn assembly_keeps_the_first_attach_across_a_replaced_probe() {
    let mut plan =
        crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    // Both current slots were (re)attached late (900, 950); the
    // session's first stamps per attach point stayed at 100 and 120.
    let current = BTreeMap::from([(0, 900), (1, 950)]);
    let first = BTreeMap::from([
        (key(7, 0x1000), (Some(90), 100)),
        (key(7, 0x2000), (None, 120)),
    ]);
    let mut records = vec![record(3, vec!["scan"])];
    state.assemble(&mut records, &plan, &current, &first, &BTreeMap::new());
    assert_eq!(records[0].attached_at_ns, Some(Some(950)));
    assert_eq!(records[0].first_attached_at_ns, Some(120));
    assert_eq!(
        records[0].first_attach_points,
        Some(vec![
            crate::render::FirstAttachPoint {
                file_offset: 0x1000,
                began_ns: Some(90),
                attached_ns: 100,
            },
            crate::render::FirstAttachPoint {
                file_offset: 0x2000,
                began_ns: None,
                attached_ns: 120,
            },
        ])
    );
    // An endpoint without a first stamp leaves the first attach unknown.
    let partial = BTreeMap::from([(key(7, 0x1000), (Some(90), 100))]);
    let mut records = vec![record(3, vec!["scan"])];
    state.assemble(&mut records, &plan, &current, &partial, &BTreeMap::new());
    assert_eq!(records[0].first_attached_at_ns, None);
    assert_eq!(
        records[0].first_attach_points.as_ref().map(Vec::len),
        Some(1)
    );
}

#[test]
fn assembly_marks_late_module_late_discovery() {
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    // Object 7 missed the initial build: discovered late.
    let mut records = vec![record(3, vec!["scan"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900)]),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    assert_eq!(
        records[0].unobserved_windows,
        Some(vec![UnobservedWindow {
            start_ns: 50,
            end_ns: 900,
            reason: UnobservedReason::LateDiscovery,
        }]),
    );
}

#[test]
fn assembly_matching_proof_empties_windows() {
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
    let proofs = BTreeMap::from([(
        PinnedObjectId(7),
        ExactnessProof {
            interval_start_ns: 50,
            interval_end_ns: 900,
            kind: ExactnessProofKind::OrderingEvidence,
        },
    )]);
    let mut records = vec![record(3, vec!["scan"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900)]),
        &BTreeMap::new(),
        &proofs,
    );
    assert_eq!(records[0].attached_at_ns, Some(Some(900)));
    assert_eq!(records[0].unobserved_windows, Some(Vec::new()));
}

#[test]
fn assembly_mismatched_proof_fails_closed_to_window() {
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
    // The proof names a different interval than the would-be window.
    let proofs = BTreeMap::from([(
        PinnedObjectId(7),
        ExactnessProof {
            interval_start_ns: 60,
            interval_end_ns: 900,
            kind: ExactnessProofKind::PauseGateHeld,
        },
    )]);
    let mut records = vec![record(3, vec!["scan"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900)]),
        &BTreeMap::new(),
        &proofs,
    );
    assert!(records[0].unobserved_windows.as_ref().is_some_and(
        |windows| windows.len() == 1 && windows[0].reason == UnobservedReason::PreAttach
    ),);
}

#[test]
fn assembly_watched_module_reports_declared_and_undeclared() {
    let declared = key(7, 0x1000);
    let mut plan =
        crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x5000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
    state
        .watches
        .insert(PinnedObjectId(7), watched(BTreeSet::from([declared])));
    // Mapped (scan source) so the base window applies, with one attached
    // endpoint outside the declared set.
    let mut records = vec![record(3, vec!["scan", "prearm"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900), (1, 1200)]),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    // Declared-set max only: the undeclared attach is disclosed, never
    // folded into the provider's attach instant.
    assert_eq!(records[0].attached_at_ns, Some(Some(900)));
    assert_eq!(
        records[0].unobserved_windows,
        Some(vec![
            UnobservedWindow {
                start_ns: 50,
                end_ns: 900,
                reason: UnobservedReason::PreAttach,
            },
            UnobservedWindow {
                start_ns: 50,
                end_ns: 1200,
                reason: UnobservedReason::MappedUnattached,
            },
        ]),
    );
}

/// One provider file seen under two pinned identities (vng 6.6: the
/// same inode under device 0:42 and 0:22): the watch declares the
/// later object's keys while the module's undeclared slots on the
/// first object attached earlier at the same file offsets and counted
/// the calls in between. Each endpoint's first attach is the earliest
/// over the endpoint keys plus every slot of the module at that
/// offset, never the declared object's later stamp alone; the module's
/// declared-set instant is unchanged, and an undeclared offset gets no
/// point.
#[test]
fn assembly_takes_each_endpoints_first_attach_over_every_module_slot() {
    let declared = key(8, 0x1000);
    let mut plan = crate::plan::AttachPlan::from_slots(vec![
        slot(0, 7, 0x1000, 3),
        slot(1, 8, 0x1000, 3),
        slot(2, 7, 0x5000, 3),
    ]);
    plan.modules = vec![module(3, 8)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state
        .watches
        .insert(PinnedObjectId(8), watched(BTreeSet::from([declared])));
    let first = BTreeMap::from([
        (key(7, 0x1000), (Some(90), 100)),
        (declared, (Some(800), 900)),
        // An undeclared offset is no endpoint: its later attach is the
        // `mapped_unattached` window's, never a point past the module's
        // first attach.
        (key(7, 0x5000), (Some(1100), 1200)),
    ]);
    let mut records = vec![record(3, vec!["scan", "prearm"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 100), (1, 900), (2, 1200)]),
        &first,
        &BTreeMap::new(),
    );
    assert_eq!(records[0].first_attached_at_ns, Some(900));
    assert_eq!(
        records[0].first_attach_points,
        Some(vec![crate::render::FirstAttachPoint {
            file_offset: 0x1000,
            began_ns: Some(90),
            attached_ns: 100,
        }])
    );
}

#[test]
fn assembly_requires_every_declared_stamp_for_attached_at() {
    let a = key(7, 0x1000);
    let b = key(7, 0x2000);
    // A subset maximum is not declared-set readiness: whichever member
    // lacks a stamp, the attach instant stays unknown and undisclosed.
    for attached in [BTreeMap::from([(0, 900)]), BTreeMap::from([(1, 1200)])] {
        let mut plan =
            crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3), slot(1, 7, 0x2000, 3)]);
        plan.modules = vec![module(3, 7)];
        let mut state = PrearmState::empty();
        state.set_scope_start_ns(Some(50));
        state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
        state
            .watches
            .insert(PinnedObjectId(7), watched(BTreeSet::from([a, b])));
        let mut records = vec![record(3, vec!["scan", "prearm"])];
        state.assemble(
            &mut records,
            &plan,
            &attached,
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert_eq!(records[0].attached_at_ns, Some(None));
        assert_eq!(records[0].unobserved_windows, None);
    }
}

#[test]
fn assembly_never_mapped_watch_skips_base_window() {
    let declared = key(7, 0x1000);
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state.record_initial_modules([(ModuleId(3), PinnedObjectId(7))]);
    state
        .watches
        .insert(PinnedObjectId(7), watched(BTreeSet::from([declared])));
    // Pre-arm-only record: no scan source, so the watch speaks and no
    // base window emits.
    let mut records = vec![record(3, vec!["prearm"])];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900)]),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    assert_eq!(records[0].attached_at_ns, Some(Some(900)));
    assert_eq!(records[0].unobserved_windows, None);
}

#[test]
fn assembly_learned_never_mapped_module_discloses_late_window() {
    let declared = key(7, 0x1000);
    let mut plan = crate::plan::AttachPlan::from_slots(vec![slot(0, 7, 0x1000, 3)]);
    plan.modules = vec![module(3, 7)];
    let mut state = PrearmState::empty();
    state.set_scope_start_ns(Some(50));
    state
        .watches
        .insert(PinnedObjectId(7), watched(BTreeSet::from([declared])));
    // A learned file counts as mapped: the drain saw its short-lived
    // load, so the missed first use is a named window even though no
    // live scan ever mapped it.
    let mut learned = record(3, vec!["prearm"]);
    learned.first_loaded_by = Some(crate::render::FirstLoadedBy {
        exe: Some("/usr/bin/pkcs11-tool".to_string()),
        exe_unknown_reason: None,
        pre_attach_loads: 1,
    });
    let mut records = vec![learned];
    state.assemble(
        &mut records,
        &plan,
        &BTreeMap::from([(0, 900)]),
        &BTreeMap::new(),
        &BTreeMap::new(),
    );
    assert_eq!(records[0].attached_at_ns, Some(Some(900)));
    assert_eq!(
        records[0].unobserved_windows,
        Some(vec![UnobservedWindow {
            start_ns: 50,
            end_ns: 900,
            reason: UnobservedReason::LateDiscovery,
        }]),
    );
}
