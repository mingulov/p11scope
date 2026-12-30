//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

#[test]
pub(super) fn edges_of_ranges_one_callers_edges_and_notes_carry_their_evidence() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    for caller in 0..3 {
        for module in 0..3 {
            let info = module_info(
                &format!("/opt/m{module}.so"),
                50 + module,
                AdmissionState::Admitted,
            );
            if caller == 1 && module == 2 {
                registry.note_maps_match(CallerId(caller), 10 + caller, info, 5);
            } else {
                registry.note_mapping(CallerId(caller), 10 + caller, info, 5);
            }
        }
    }
    registry.publish();
    let edges: Vec<(u32, u32, &str)> = registry
        .edges_of(CallerId(1))
        .map(|edge| (edge.caller.0, edge.module.0, edge.mapping_evidence.label()))
        .collect();
    assert_eq!(
        edges,
        vec![
            (1, 0, "deep_scan"),
            (1, 1, "deep_scan"),
            (1, 2, "maps_match")
        ]
    );
    assert_eq!(registry.edges_of(CallerId(7)).count(), 0);
    // The latest note's evidence wins.
    let info = module_info("/opt/m2.so", 52, AdmissionState::Admitted);
    registry.note_mapping(CallerId(1), 11, info, 6);
    registry.publish();
    let module = registry
        .module_id_for(&ModuleKey::known(
            crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 52),
            Some("sha0052".into()),
        ))
        .unwrap();
    assert_eq!(
        registry.edge(CallerId(1), module).unwrap().mapping_evidence,
        MappingEvidence::DeepScan
    );
}

#[test]
pub(super) fn forgotten_retired_caller_still_refuses_late_mapping_evidence() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let caller = CallerId(5);
    registry.retire_caller(caller, "caller retired".into(), 10);
    registry.publish();
    registry.compact_folded_caller(caller);
    assert_eq!(registry.memory_lens().callers.len, 0);
    let info = module_info("/opt/late.so", 60, AdmissionState::Admitted);
    registry.note_mapping(caller, 42, info, 20);
    registry.publish();
    assert_eq!(
        registry.memory_lens().callers.len,
        0,
        "late evidence never invents a caller row"
    );
    assert_eq!(
        registry.retired_mapping_refusals(),
        1,
        "the refusal is counted"
    );
    assert!(
        registry
            .gaps()
            .iter()
            .any(|gap| gap.subject == "mapping for a retired caller"),
        "the refusal is disclosed, never silent"
    );
}

#[test]
pub(super) fn folded_caller_compacts_without_a_rendered_state_scan() {
    // Item 9: the departed fold removes every edge, instance and
    // instance-semantic row of the caller, so compacting a folded
    // caller needs no per-candidate scan; the retired refusal
    // entry stays exactly like the scanning path.
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let caller = CallerId(5);
    registry.retire_caller(caller, "caller retired".into(), 10);
    registry.publish();
    registry.compact_folded_caller(caller);
    assert_eq!(registry.memory_lens().callers.len, 0);
    let info = module_info("/opt/late.so", 60, AdmissionState::Admitted);
    registry.note_mapping(caller, 42, info, 20);
    registry.publish();
    assert_eq!(
        registry.memory_lens().callers.len,
        0,
        "late evidence never invents a caller row"
    );
    assert_eq!(
        registry.retired_mapping_refusals(),
        1,
        "the refusal is counted"
    );
}

#[test]
pub(super) fn retired_id_ranges_stay_flat_and_exact_across_late_evidence() {
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    // Retire a long contiguous run with one gap, as a busy host's
    // short-lived callers produce: two ranges, not one row per ID.
    for id in 0..10_000u32 {
        if id != 5_000 {
            registry.retire_caller(CallerId(id), "retired".into(), 1);
        }
    }
    registry.publish();
    let lens = registry.memory_lens();
    assert_eq!(lens.retired.len, 2, "one range per contiguous run");
    assert!(registry.retired.contains(CallerId(4_999)));
    assert!(registry.retired.contains(CallerId(5_001)));
    assert!(!registry.retired.contains(CallerId(5_000)));
    // The never-retired ID is a normal first mapping; every retired
    // ID is still refused exactly, however long the capture ran.
    let info = module_info("/opt/fresh.so", 61, AdmissionState::Admitted);
    registry.note_mapping(CallerId(5_000), 43, info.clone(), 2);
    registry.note_mapping(CallerId(9_999), 44, info, 2);
    registry.publish();
    assert_eq!(registry.memory_lens().callers.len, 1);
    assert_eq!(registry.retired_mapping_refusals(), 1);
}

#[test]
pub(super) fn exit_then_pid_reuse_mints_distinct_retained_incarnations() {
    let (source, mut adapter) = adapter();
    source.spawn(4242, 1000);
    let first = adapter.admit(4242, AUTHORITY, 10).unwrap();
    assert_eq!(adapter.record(first).unwrap().incarnation, 0);
    // Exit: the incarnation retires with its evidence retained.
    source.kill(4242);
    let events = adapter.reconcile(&BTreeSet::new(), &mut |_| AUTHORITY, 20);
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], CallerEvent::Exited { id, .. } if id == first));
    let retired = adapter.record(first).unwrap();
    assert!(retired.retired);
    assert_eq!(retired.lifecycle, CallerLifecycle::Exited);
    assert_eq!(retired.last_seen_ns, 20);
    assert!(adapter.live_id(4242).is_none());
    // Reuse: the same numeric pid with a distinct start epoch is a
    // new incarnation — never merged into the old one.
    source.spawn(4242, 2000);
    let mut observed = BTreeSet::new();
    observed.insert(4242);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 30);
    assert_eq!(events.len(), 1);
    let second = match &events[0] {
        CallerEvent::Admitted { id } => *id,
        other => panic!("expected admission, got {other:?}"),
    };
    assert_ne!(first, second);
    let (old, new) = (
        adapter.record(first).unwrap(),
        adapter.record(second).unwrap(),
    );
    assert_eq!(old.start_time, Some(1000));
    assert_eq!(new.start_time, Some(2000));
    assert_eq!(new.incarnation, 1);
    assert!(!new.retired);
    // The old incarnation is retained with disjoint evidence.
    assert!(old.retired && old.last_seen_ns == 20 && new.first_seen_ns == 30);
}

#[test]
pub(super) fn forgotten_callers_release_their_incarnation_counters() {
    let (source, mut adapter) = adapter();
    source.spawn(4242, 1000);
    let first = adapter.admit(4242, AUTHORITY, 10).unwrap();
    source.kill(4242);
    let events = adapter.reconcile(&BTreeSet::new(), &mut |_| AUTHORITY, 20);
    assert!(matches!(events[0], CallerEvent::Exited { id, .. } if id == first));
    // A retained retired row still needs the pid's counter: a reused
    // pid must mint a distinct incarnation while any row is visible.
    adapter.prune_incarnations(|| false);
    assert_eq!(adapter.memory_lens().incarnations.len, 1);
    source.spawn(4242, 2000);
    let mut observed = BTreeSet::new();
    observed.insert(4242);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 30);
    let _second = match &events[0] {
        CallerEvent::Admitted { id } => *id,
        other => panic!("expected admission, got {other:?}"),
    };
    assert_eq!(
        adapter.record(first).unwrap().incarnation,
        0,
        "the retained first row keeps its evidence"
    );
    // Forget both rendered/retired rows: the counter is released and
    // the per-ever pid map cannot grow with capture length.
    assert!(adapter.forget_caller(first));
    let second = adapter.live_id(4242).unwrap();
    source.kill(4242);
    adapter.reconcile(&BTreeSet::new(), &mut |_| AUTHORITY, 40);
    assert!(adapter.forget_caller(second));
    adapter.prune_incarnations(|| false);
    assert_eq!(
        adapter.memory_lens().incarnations.len,
        0,
        "no retained row holds the pid any more"
    );
    // The pid may be reused with a fresh admission order: nothing
    // that could collide (a retained row with the same identity)
    // remains.
    source.spawn(4242, 3000);
    let third = adapter.admit(4242, AUTHORITY, 50).unwrap();
    assert_eq!(adapter.record(third).unwrap().incarnation, 0);
    adapter.prune_incarnations(|| false);
    assert_eq!(adapter.memory_lens().incarnations.len, 1);
}

#[test]
pub(super) fn live_reuse_without_a_quiet_period_still_splits() {
    let (source, mut adapter) = adapter();
    source.spawn(99, 50);
    let first = adapter.admit(99, AUTHORITY, 10).unwrap();
    // The generation turns over between passes with no quiet period:
    // the pin dies and a new generation answers at once.
    source.kill(99);
    source.spawn(99, 60);
    let mut observed = BTreeSet::new();
    observed.insert(99);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 20);
    assert_eq!(events.len(), 1);
    let second = match &events[0] {
        CallerEvent::Reused { old, new } => {
            assert_eq!(*old, first);
            *new
        }
        other => panic!("expected reuse, got {other:?}"),
    };
    assert_ne!(first, second);
    assert_eq!(
        adapter.record(first).unwrap().lifecycle,
        CallerLifecycle::Exited
    );
    assert_eq!(adapter.record(second).unwrap().start_time, Some(60));
}

#[test]
pub(super) fn unreadable_turnover_retires_unknown_never_exited() {
    let (source, mut adapter) = adapter();
    source.spawn(99, 50);
    let first = adapter.admit(99, AUTHORITY, 10).unwrap();
    // The generation turns over and the pid's current state goes
    // unreadable at once: the pin dies, liveness answers, but no
    // identity read can prove the turnover.
    source.kill(99);
    source.spawn(99, 60);
    source.blind(99);
    let mut observed = BTreeSet::new();
    observed.insert(99);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 20);
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], CallerEvent::Reused { old, .. } if old == first));
    assert_eq!(
        adapter.record(first).unwrap().lifecycle,
        CallerLifecycle::Unknown
    );
}

#[test]
pub(super) fn scoped_retirement_pages_eventually_check_later_live_callers() {
    let (source, mut adapter) = adapter();
    for pid in 1..=257 {
        source.spawn(pid, 500);
        adapter.admit(pid, AUTHORITY, 50).unwrap();
    }
    let later = adapter.live_id(257).unwrap();
    source.exec(257, 200, "/bin/later-image");
    for _ in 0..3 {
        adapter.reconcile_scoped(100, &mut || true);
    }
    assert!(adapter.record(later).unwrap().retired);
    assert_eq!(adapter.live_id(257), None);
    assert_eq!(
        adapter.len(),
        257,
        "no successor inherited scope membership"
    );
}

#[test]
pub(super) fn retire_ended_touches_only_ended_callers_and_admits_nothing() {
    let (source, mut adapter) = adapter();
    for pid in [7, 8, 9] {
        source.spawn(pid, 500);
        adapter.admit(pid, AUTHORITY, 10).unwrap();
    }
    let ids = [7, 8, 9].map(|pid| adapter.live_id(pid).unwrap());
    // 7 ended, 8 ended and its pid names a new process, 9 runs on.
    source.kill(7);
    source.kill(8);
    source.spawn(8, 900);
    let events = adapter.retire_ended(100);
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(adapter.record(ids[0]).unwrap().retired);
    assert!(adapter.record(ids[1]).unwrap().retired);
    assert!(!adapter.record(ids[2]).unwrap().retired);
    assert_eq!(adapter.live_id(8), None, "the new process is not admitted");
    assert_eq!(adapter.len(), 3);
}

/// A running program whose record cannot be read, held without a pidfd, is not
/// known to have ended: its row stays and no number reuse is recorded.
#[test]
pub(super) fn a_caller_that_cannot_be_checked_keeps_its_row() {
    let (source, mut adapter) = adapter();
    source.spawn(7, 500);
    source.refuse_pidfd(7);
    let id = adapter.admit(7, AUTHORITY, 10).unwrap();
    source.blind(7);

    assert_eq!(adapter.retire_ended(100), Vec::new());
    let observed = BTreeSet::from([7]);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 110);
    assert_eq!(events, Vec::new());
    assert_eq!(adapter.reconcile_scoped(120, &mut || true), Vec::new());

    assert!(!adapter.record(id).unwrap().retired);
    assert_eq!(adapter.live_id(7), Some(id));
    assert_eq!(adapter.take_pid_reuses(), Vec::new());
}

/// The source in use says the same of a pin that proves nothing either way.
#[test]
pub(super) fn the_os_source_tells_nothing_of_a_pin_that_proves_nothing() {
    let own = std::process::id();
    let pin = crate::process::PidPin::test_pidfd_fallback(own, None);
    assert!(matches!(
        OsProcessSource.life(&pin),
        crate::process::Life::Unknown(_)
    ));
    let pin = crate::process::PidPin::open(own).unwrap();
    assert_eq!(OsProcessSource.life(&pin), crate::process::Life::Runs);
}

#[test]
pub(super) fn exec_retires_the_old_image_and_admits_the_new() {
    let (source, mut adapter) = adapter();
    source.spawn(7, 500);
    let first = adapter.admit(7, AUTHORITY, 10).unwrap();
    // Same pid, same generation, new image: leader or nonleader exec.
    source.exec(7, 200, "/bin/other");
    let mut observed = BTreeSet::new();
    observed.insert(7);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 20);
    assert_eq!(events.len(), 1);
    let second = match &events[0] {
        CallerEvent::ExecRetired { old, new } => {
            assert_eq!(*old, first);
            *new
        }
        other => panic!("expected exec retirement, got {other:?}"),
    };
    let (old, new) = (
        adapter.record(first).unwrap(),
        adapter.record(second).unwrap(),
    );
    assert_eq!(old.lifecycle, CallerLifecycle::ExecRetired);
    assert!(old.retired);
    assert_eq!(old.start_time, new.start_time);
    assert_eq!(new.exe.as_ref().unwrap().ino, 200);
    assert_eq!(new.incarnation, 1);
}

#[test]
pub(super) fn an_exec_handoff_retires_a_live_caller_and_ignores_a_retired_one() {
    let (source, mut adapter) = adapter();
    source.spawn(7, 500);
    let first = adapter.admit(7, AUTHORITY, 10).unwrap();
    let new = adapter.hand_off_exec(first, 20).unwrap().unwrap();
    let retired = adapter.record(first).unwrap();
    assert_eq!(retired.lifecycle, CallerLifecycle::ExecRetired);
    assert!(retired.retired);
    let successor = adapter.record(new).unwrap();
    assert_eq!(successor.first_seen_ns, 20);
    assert_eq!(adapter.live_id(7), Some(new));
    // A second proof for the retired incarnation changes nothing.
    assert!(adapter.hand_off_exec(first, 30).is_none());
    assert_eq!(adapter.live_id(7), Some(new));
    assert_eq!(adapter.len(), 2);
}

#[test]
pub(super) fn zombies_are_gone_and_refuse_admission() {
    // A real zombie: spawned, exited, deliberately unreaped until
    // the end of the test. `std::process::Child` never reaps on its
    // own, so the pid stays a zombie while we probe it.
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !main_thread_finished(pid) {
        assert!(
            std::time::Instant::now() < deadline,
            "spawned `true` never became observable as exited"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // The generation is dead but `/proc` still parses — exactly the
    // case that used to re-admit every pass as "PID reuse".
    assert!(process_start_time(pid).is_ok());
    assert!(!crate::process::look(pid).is_free());
    let source = OsProcessSource;
    assert!(source.gone(pid));
    let mut adapter = CallerAdapter::new(
        OsProcessSource,
        CallerRegistry::new(RegistryLimits::default_limits()).semantic_storage_reserver(),
    );
    let error = adapter.admit(pid, AUTHORITY, 10).unwrap_err();
    assert!(
        format!("{error:#}").contains("no live process"),
        "zombie admission must fail honestly, got {error:#}"
    );
    assert!(adapter.live_id(pid).is_none());
    child.wait().unwrap();
}

#[test]
pub(super) fn affirmative_leader_proof_needs_a_pidfd_a_live_pin_and_a_live_stat() {
    // The production proof's three arms, each isolated: a held
    // pidfd for a live process proves; a tick-only fallback pin
    // never proves even with a live stat; a dead stat refuses even
    // with a held pin; and a lapsed pin refuses even with a live
    // stat. Cross-pid pairs keep each arm deterministic.
    let source = OsProcessSource;
    let live = std::process::id();
    let pin = OsProcessSource.open(live).unwrap();
    assert!(pin.has_pidfd(), "the test host grants pidfds");
    assert!(
        source.leader_proven_live(live, &pin),
        "a held pidfd plus a live stat proves"
    );
    let fallback = PidPin::test_pidfd_fallback(live, pin.start_time());
    assert!(
        !source.leader_proven_live(live, &fallback),
        "a tick-only pin never proves, even with a live stat"
    );
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let dead = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !main_thread_finished(dead) {
        assert!(
            std::time::Instant::now() < deadline,
            "spawned `true` never became observable as exited"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let dead_pin = OsProcessSource.open(dead).unwrap();
    assert!(
        !source.leader_proven_live(dead, &pin),
        "a dead stat refuses, even with a held pin"
    );
    child.wait().unwrap();
    assert!(
        !source.leader_proven_live(live, &dead_pin),
        "a lapsed pin refuses, even with a live stat"
    );
}

#[test]
pub(super) fn unobservable_pids_are_admit_failed_events_not_silence() {
    let (_source, mut adapter) = adapter();
    let mut observed = BTreeSet::new();
    observed.insert(1234);
    let events = adapter.reconcile(&observed, &mut |_| AUTHORITY, 10);
    assert_eq!(events.len(), 1);
    assert!(matches!(
        events[0],
        CallerEvent::AdmitFailed { pid: 1234, .. }
    ));
}

#[test]
pub(super) fn registry_limits_reject_empty_envelopes() {
    for limits in [
        (0, 1, 1, 1, 1, 1),
        (1, 0, 1, 1, 1, 1),
        (1, 1, 0, 1, 1, 1),
        (1, 1, 1, 0, 1, 1),
        (1, 1, 1, 1, 0, 1),
        (1, 1, 1, 1, 1, 0),
    ] {
        assert!(
            RegistryLimits::new(limits.0, limits.1, limits.2, limits.3, limits.4, limits.5)
                .is_err(),
            "envelope {limits:?} must be refused"
        );
    }
    assert!(RegistryLimits::new(1, 1, 1, 1, 1, 1).is_ok());
}

#[test]
pub(super) fn reconcile_one_matches_reconcile_inner_across_five_branches() {
    // Stage 2a: `reconcile_one` is a pure move of `reconcile_inner`'s
    // loop body. Two identically scripted adapters — one reconciled
    // whole, one per pid — must produce identical events and the same
    // live set across all five branches: unchanged (11), gone (12),
    // exec (13), pid reuse (14), new (15).
    fn script() -> (ScriptedSource, CallerAdapter<ScriptedSource>) {
        let (source, mut adapter) = adapter();
        for pid in [11, 12, 13, 14] {
            source.spawn(pid, 1000);
            adapter.admit(pid, AUTHORITY, 10).unwrap();
        }
        source.kill(12);
        source.exec(13, 200, "/bin/driver2");
        source.kill(14);
        source.spawn(14, 2000);
        source.spawn(15, 1000);
        (source, adapter)
    }
    let observed: BTreeSet<u32> = [11, 13, 14, 15].into_iter().collect();
    let (_source, mut whole) = script();
    let expected = whole.reconcile(&observed, &mut |_| AUTHORITY, 20);
    let (_source, mut per_pid) = script();
    let mut seen = Vec::new();
    for pid in [11, 12, 13, 14] {
        let id = per_pid.live_id(pid);
        seen.extend(per_pid.reconcile_one(
            pid,
            id,
            &mut |_| AUTHORITY,
            20,
            &mut || None,
            SuccessorAdmission::Unrestricted,
        ));
    }
    for pid in [11, 13, 14, 15] {
        if per_pid.live_id(pid).is_some() {
            continue;
        }
        seen.extend(per_pid.reconcile_one(
            pid,
            None,
            &mut |_| AUTHORITY,
            20,
            &mut || None,
            SuccessorAdmission::Unrestricted,
        ));
    }
    assert_eq!(seen, expected, "per-pid events match the whole pass");
    assert!(!expected.is_empty(), "the scenario covers live branches");
    for pid in [11, 12, 13, 14, 15] {
        assert_eq!(
            per_pid.live_id(pid),
            whole.live_id(pid),
            "live set matches for pid {pid}"
        );
    }
}

/// Two passes note one file seen through two containers in opposite orders,
/// each folded without the other: the registry still files one module.
/// Two identities would file two modules and two rows for one file.
#[test]
pub(super) fn two_passes_with_opposite_first_sights_note_one_module() {
    use crate::discovery::identity::test_fixture::folded_two_views_in_order;
    use crate::discovery::identity::{ScriptedAnswer, let_kernel_say_for_test};
    let_kernel_say_for_test(ScriptedAnswer::OneFile);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lib.so");
    std::fs::write(&path, "provider-bytes").unwrap();
    let mut registry = registry();
    for minors in [[102, 104], [104, 102]] {
        let pins = folded_two_views_in_order(&path, minors, "sha-a");
        let id = pins.pinned().next().unwrap().id;
        let identity = pins.identity(id).unwrap();
        registry.note_mapping(
            CallerId(7),
            4242,
            ModuleInfo {
                path: path.to_str().unwrap().into(),
                key: ModuleKey::known(identity, Some("sha-a".into())),
                double_loaded: false,
                build_id: None,
                identity_source: Some("mountinfo".into()),
                admission: AdmissionState::Admitted,
                admission_class: Some("exact".into()),
                admission_endpoints: Some(2),
                admission_reasons: Vec::new(),
            },
            5,
        );
        registry.publish();
    }
    assert_eq!(registry.module_count(), 1, "one file is one module");
}
