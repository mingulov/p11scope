//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry/tests.rs

use super::*;

/// O2: admitting a scan-discovered pid that exited before the pin
/// says so plainly — the operator typed nothing, so the named-pid
/// "typo" advice and the doubled "cannot pin" prefix must not appear.
#[test]
pub(super) fn admit_reports_an_exited_scan_pid_without_typo_advice() {
    let (source, mut adapter) = adapter();
    source.spawn(200, 22);
    source.kill(200);
    let error = adapter
        .admit(200, AUTHORITY, 10)
        .expect_err("admitting an exited pid fails");
    assert_eq!(
        format!("{error:#}"),
        "cannot pin caller pid 200: no live process with that pid (it exited)"
    );
}

/// O2: when the pin fails while the process is still alive, the
/// registry names the admission failure once — the source error
/// keeps its own shape without a doubled "cannot pin" prefix.
#[test]
pub(super) fn admit_wraps_a_live_pin_failure_without_doubling() {
    let (source, mut adapter) = adapter();
    source.spawn(200, 22);
    source.poison_reopen();
    let error = adapter
        .admit(200, AUTHORITY, 10)
        .expect_err("a poisoned reopen fails admission");
    assert_eq!(
        format!("{error:#}"),
        "cannot admit caller pid 200: poisoned numeric-PID reopen of 200"
    );
}

#[test]
pub(super) fn adapter_and_registry_memory_lens_move_with_admission() {
    let (source, mut adapter) = adapter();
    let zero = adapter.memory_lens();
    assert_eq!(zero.callers.len, 0);
    assert_eq!(zero.incarnations.len, 0);
    assert_eq!(zero.live_by_pid.len, 0);
    source.spawn(200, 22);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let lens = adapter.memory_lens();
    assert_eq!(lens.callers.len, 1);
    assert_eq!(lens.incarnations.len, 1);
    assert_eq!(lens.live_by_pid.len, 1);
    assert!(lens.callers.bytes > 0);

    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let zero = registry.memory_lens();
    assert_eq!(zero.callers.len, 0);
    assert_eq!(zero.modules.len, 0);
    assert_eq!(zero.edges.len, 0);
    assert_eq!(zero.modules_by_key.len, 0);
    assert_eq!(zero.gap_index.len, 0);
    registry.records.callers.insert(id);
    let key = ModuleKey::known(
        crate::discovery::identity::KernelFileIdentity::scripted(8, 1, 11),
        Some("sha0011".into()),
    );
    registry.scripted_module_edge(key, id);
    registry.push_gap_as(
        RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "lens".to_string(),
            reason: "gap-index movement".to_string(),
            budget: None,
            units: None,
        },
        false,
        false,
    );
    let lens = registry.memory_lens();
    assert_eq!(lens.callers.len, 1);
    assert_eq!(lens.retired.len, 0);
    assert_eq!(lens.modules.len, 1);
    assert_eq!(lens.edges.len, 1);
    assert_eq!(lens.modules_by_key.len, 1);
    assert_eq!(lens.gap_index.len, 1);
    assert_eq!(
        lens.mech_pool_used_bytes,
        registry.semantic_resource_snapshot().charged_bytes as u64
    );
    assert!(lens.edges.bytes > 0);
}

/// A0 step 3: the per-entry heap ceilings behind the R1/R2 byte
/// factors, measured with the committed allocation probe.
#[test]
pub(super) fn per_entry_heap_costs_stay_pinned() {
    let (source, mut adapter) = adapter();
    source.spawn(300, 33);
    let (_, _, admit_bytes) =
        crate::test_alloc::count_allocs_during(|| adapter.admit(300, AUTHORITY, 10).unwrap());
    assert!(
        admit_bytes <= 4096,
        "one incarnation admit cost {admit_bytes} heap bytes, ceiling 4096"
    );

    // Production edge cost: N distinct edges through the real
    // mapping + semantic feed (note_mapping/publish +
    // observe_semantic/publish), each with a materialized reducer
    // and one observed session. The module is shared, so its cost
    // amortizes over N; the pin is the steady-state marginal edge.
    // Harness inputs (ModuleInfo/SemanticCall values) are built
    // outside the probe, so only registry work counts.
    const N_EDGES: usize = 256;
    let mut registry = CallerRegistry::new(RegistryLimits::default_limits());
    let template = module_info("/lib/b.so", 12, AdmissionState::Admitted);
    let key = template.key.clone();
    let infos: Vec<ModuleInfo> = (0..N_EDGES)
        .map(|_| module_info("/lib/b.so", 12, AdmissionState::Admitted))
        .collect();
    let calls: Vec<SemanticCall> = (0..N_EDGES)
        .map(|i| SemanticCall {
            function: "C_OpenSession".to_string(),
            session: 7 + i as u64,
            ts_ns: 100 + i as u64,
            ..SemanticCall::default()
        })
        .collect();
    let (_, _, total_bytes) = crate::test_alloc::count_allocs_during(|| {
        for (i, info) in infos.into_iter().enumerate() {
            registry.note_mapping(CallerId(i as u32), 50 + i as u32, info, 100);
        }
        registry.publish();
        for (i, call) in calls.into_iter().enumerate() {
            registry.observe_semantic(CallerId(i as u32), &key, call);
        }
        registry.publish();
    });
    let per_edge = total_bytes / N_EDGES;
    assert!(
        per_edge > 0,
        "production edge insert measured 0 heap bytes/edge (vacuous pin)"
    );
    // Round 4 correction (Opus blocker 1): the production path
    // costs 3561/edge, exceeding the round-1 3072 ceiling from a
    // test-only edge. Pinned at 4096 (measured + 535 headroom).
    // One-file identity: the fixed identity keeps one more device
    // number per key than the raw triple it replaces (+8 heap
    // bytes/key), so the production path costs 4119/edge. Pinned at
    // 4654 (measured + the same 535 headroom).
    assert!(
        per_edge <= 4654,
        "one production edge insert cost {per_edge} heap bytes/edge (total {total_bytes} for {N_EDGES}), ceiling 4654"
    );
}

#[test]
pub(super) fn launcher_chain_records_parent_start_time_against_pid_reuse() {
    let (source, mut adapter) = adapter();
    source.spawn(1, 1);
    source.exec(1, 1, "/sbin/init");
    source.spawn(50, 5);
    source.exec(50, 50, "/bin/grand");
    source.set_ppid(50, 1);
    source.spawn(100, 11);
    source.exec(100, 101, "/bin/parent-a");
    source.set_ppid(100, 50);
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    let chain = &record.launched_by;
    assert_eq!(
        chain.len(),
        2,
        "caller -> parent -> grand; init is never shown"
    );
    assert_eq!((chain[0].pid, chain[0].start_time), (100, Some(11)));
    assert_eq!(chain[0].exe.as_deref(), Some("parent-a"));
    assert_eq!((chain[1].pid, chain[1].start_time), (50, Some(5)));
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "chain");
    assert!(record.launched_by_unit.is_none());
    // The parent pid is reused by a new generation: a later admission
    // must record the live generation, never the stale one, while the
    // first caller's chain stays frozen evidence.
    source.kill(100);
    source.spawn(100, 77);
    source.exec(100, 102, "/bin/parent-b");
    source.set_ppid(100, 50);
    // The new caller starts after the live parent generation: a
    // parent younger than its child would prove pid reuse.
    source.spawn(201, 99);
    source.set_ppid(201, 100);
    let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
    let chain2 = &adapter.record(id2).unwrap().launched_by;
    assert_eq!((chain2[0].pid, chain2[0].start_time), (100, Some(77)));
    assert_eq!(chain2[0].exe.as_deref(), Some("parent-b"));
    let frozen = &adapter.record(id).unwrap().launched_by;
    assert_eq!((frozen[0].pid, frozen[0].start_time), (100, Some(11)));
    assert_eq!(frozen[0].exe.as_deref(), Some("parent-a"));
}

#[test]
pub(super) fn launcher_chain_reports_an_exited_parent_as_a_named_gap() {
    let (source, mut adapter) = adapter();
    source.spawn(100, 11);
    source.kill(100);
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(record.launched_by.is_empty());
    assert_eq!(
        record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("launcher exited before read")
    );
    assert_eq!(record.launched_by_origin.label(), "gap");
    // A live parent with an exited grandparent keeps the partial chain.
    source.spawn(101, 12);
    source.exec(101, 103, "/bin/parent");
    source.set_ppid(101, 102);
    source.spawn(102, 13);
    source.kill(102);
    source.spawn(201, 23);
    source.set_ppid(201, 101);
    let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
    let record2 = adapter.record(id2).unwrap();
    assert_eq!(record2.launched_by.len(), 1);
    assert_eq!(
        (
            record2.launched_by[0].pid,
            record2.launched_by[0].start_time
        ),
        (101, Some(12))
    );
    assert_eq!(
        record2.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("launcher exited before read")
    );
    assert_eq!(record2.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_stops_at_init_and_truncates_after_four() {
    let (source, mut adapter) = adapter();
    source.spawn(1, 1);
    source.exec(1, 1, "/sbin/init");
    source.spawn(311, 31);
    source.exec(311, 311, "/bin/mid");
    source.set_ppid(311, 1);
    // The caller starts after its parent: a younger parent would
    // prove pid reuse instead of an init stop.
    source.spawn(310, 32);
    source.set_ppid(310, 311);
    let id = adapter.admit(310, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(record.launched_by.len(), 1, "init is never recorded");
    assert_eq!(record.launched_by[0].pid, 311);
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "chain");
    // Six ancestors: four are kept, the fifth is a named truncation.
    for pid in 301..=305 {
        source.spawn(pid, pid as u64);
        source.set_ppid(pid, pid - 1);
    }
    source.set_ppid(301, 1);
    // The deep caller starts after every ancestor generation.
    source.spawn(300, 390);
    source.set_ppid(300, 305);
    let deep = adapter.admit(300, AUTHORITY, 11).unwrap();
    let record = adapter.record(deep).unwrap();
    assert_eq!(
        record
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![305, 304, 303, 302]
    );
    assert_eq!(
        record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("parent chain truncated after 4 ancestors")
    );
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_four_real_plus_init_stops_cleanly() {
    let (source, mut adapter) = adapter();
    source.spawn(1, 1);
    source.exec(1, 1, "/sbin/init");
    // Four real ancestors with init directly above the fourth: the
    // fifth link is a boundary, not a truncated ancestor.
    for pid in 302..=305 {
        source.spawn(pid, pid as u64);
        source.set_ppid(pid, pid - 1);
    }
    source.set_ppid(302, 1);
    source.spawn(300, 390);
    source.set_ppid(300, 305);
    let id = adapter.admit(300, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(
        record
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![305, 304, 303, 302]
    );
    assert!(
        record.launcher_gap.is_none(),
        "init above the fourth ancestor ends the walk, never truncates it: {:?}",
        record.launcher_gap
    );
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_four_real_plus_user_manager_stops_cleanly() {
    let (source, mut adapter) = adapter();
    source.spawn(1500, 9);
    source.exec(1500, 150, "/usr/lib/systemd/systemd");
    source.set_cgroup(
        1500,
        "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
    );
    for pid in 302..=305 {
        source.spawn(pid, pid as u64);
        source.set_ppid(pid, pid - 1);
    }
    source.set_ppid(302, 1500);
    source.spawn(300, 390);
    source.set_ppid(300, 305);
    let id = adapter.admit(300, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(
        record
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![305, 304, 303, 302]
    );
    assert!(
        record.launcher_gap.is_none(),
        "the user manager above the fourth ancestor ends the walk: {:?}",
        record.launcher_gap
    );
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_four_real_plus_container_init_stops_cleanly() {
    let (source, mut adapter) = adapter();
    source.spawn(5000, 40);
    source.exec(5000, 500, "/sbin/tini");
    source.set_container_init(5000, true);
    for pid in 302..=305 {
        source.spawn(pid, pid as u64);
        source.set_ppid(pid, pid - 1);
    }
    source.set_ppid(302, 5000);
    source.spawn(300, 390);
    source.set_ppid(300, 305);
    let id = adapter.admit(300, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(
        record
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![305, 304, 303, 302]
    );
    assert!(
        record.launcher_gap.is_none(),
        "a container init above the fourth ancestor ends the walk: {:?}",
        record.launcher_gap
    );
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_four_real_plus_kthread_stops_cleanly() {
    let (source, mut adapter) = adapter();
    // A kernel thread above four real ancestors (a user-mode helper
    // chain four shells deep under kthreadd): the fifth link is a
    // boundary, not a truncated ancestor.
    source.spawn(2, 2);
    source.hide_ancestor_exe(2);
    source.set_kthread(2, true);
    for pid in 302..=305 {
        source.spawn(pid, pid as u64);
        source.set_ppid(pid, pid - 1);
    }
    source.set_ppid(302, 2);
    source.spawn(300, 390);
    source.set_ppid(300, 305);
    let id = adapter.admit(300, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(
        record
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![305, 304, 303, 302]
    );
    assert!(
        record.launcher_gap.is_none(),
        "a kernel thread above the fourth ancestor ends the walk: {:?}",
        record.launcher_gap
    );
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_ppid_zero_is_an_init_parent() {
    let (source, mut adapter) = adapter();
    // No parent in this pid namespace: a boundary, never an empty chain.
    source.spawn(200, 22);
    source.set_cgroup(200, "0::/system.slice/backup.service\n");
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "no parent in this namespace means no launcher links"
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "init_parent");
    assert_eq!(record.launched_by_unit.as_deref(), Some("backup.service"));
    // Without a unit, init_parent still claims neither launch nor reparent.
    source.spawn(201, 23);
    let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
    let record2 = adapter.record(id2).unwrap();
    assert!(record2.launched_by.is_empty());
    assert!(record2.launcher_gap.is_none());
    assert_eq!(record2.launched_by_origin.label(), "init_parent");
    assert!(record2.launched_by_unit.is_none());
}

#[test]
pub(super) fn launcher_chain_reports_an_init_only_parent_with_its_unit() {
    let (source, mut adapter) = adapter();
    source.spawn(1, 1);
    source.exec(1, 1, "/sbin/init");
    source.spawn(200, 22);
    source.set_ppid(200, 1);
    source.set_cgroup(200, "0::/system.slice/backup.service\n");
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "init is never shown as the launcher"
    );
    assert!(
        record.launcher_gap.is_none(),
        "init_parent is not a read failure"
    );
    assert_eq!(record.launched_by_origin.label(), "init_parent");
    assert_eq!(record.launched_by_unit.as_deref(), Some("backup.service"));
    // Without a unit, init_parent shows nothing but still claims neither
    // "launched by a service manager" nor "reparented".
    source.spawn(201, 23);
    source.set_ppid(201, 1);
    let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
    let record2 = adapter.record(id2).unwrap();
    assert!(record2.launched_by.is_empty());
    assert!(record2.launcher_gap.is_none());
    assert_eq!(record2.launched_by_origin.label(), "init_parent");
    assert!(record2.launched_by_unit.is_none());
}

#[test]
pub(super) fn launcher_chain_suppresses_the_systemd_user_manager() {
    let (source, mut adapter) = adapter();
    source.spawn(1500, 9);
    source.exec(1500, 150, "/usr/lib/systemd/systemd");
    source.set_cgroup(
        1500,
        "0::/user.slice/user-1000.slice/user@1000.service/init.scope\n",
    );
    source.spawn(200, 22);
    source.set_ppid(200, 1500);
    source.set_cgroup(
        200,
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gated.scope\n",
    );
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "the user manager is never shown as the launcher"
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "init_parent");
    assert_eq!(record.launched_by_unit.as_deref(), Some("app-gated.scope"));
}

#[test]
pub(super) fn launcher_chain_suppresses_a_container_init() {
    let (source, mut adapter) = adapter();
    source.spawn(5000, 40);
    source.exec(5000, 500, "/sbin/tini");
    source.set_container_init(5000, true);
    source.spawn(200, 50);
    source.set_ppid(200, 5000);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "a container init is never shown as the launcher"
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "init_parent");
}

#[test]
pub(super) fn launcher_chain_pid_namespace_boundary_is_an_init_parent() {
    let (source, mut adapter) = adapter();
    // A host parent (one NSpid level) above a container child (two
    // levels): the parent is outside the child's pid namespace, so
    // it is a boundary like a container init, never the launcher.
    source.spawn(100, 11);
    source.exec(100, 101, "/usr/bin/shim");
    source.set_nspid(100, vec![100]);
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    source.set_nspid(200, vec![200, 42]);
    source.set_cgroup(200, "0::/system.slice/docker-abc.scope\n");
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "a pid-namespace boundary is never shown as the launcher"
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "init_parent");
    assert_eq!(record.launched_by_unit.as_deref(), Some("docker-abc.scope"));
}

#[test]
pub(super) fn launcher_chain_pid_namespace_boundary_above_real_links_stops_cleanly() {
    let (source, mut adapter) = adapter();
    source.spawn(100, 11);
    source.exec(100, 101, "/usr/bin/shim");
    source.set_nspid(100, vec![100]);
    source.spawn(150, 15);
    source.exec(150, 150, "/bin/mid");
    source.set_ppid(150, 100);
    source.set_nspid(150, vec![150, 7]);
    source.spawn(200, 22);
    source.set_ppid(200, 150);
    source.set_nspid(200, vec![200, 42]);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(
        record
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![150]
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_container_init_caller_is_an_init_parent() {
    let (source, mut adapter) = adapter();
    // The caller is itself a container init (innermost NSpid 1):
    // its observer-visible parent did not launch it. The parent
    // keeps the same depth so only the caller rule can fire.
    source.spawn(100, 11);
    source.exec(100, 101, "/usr/bin/shim");
    source.set_nspid(100, vec![100, 7]);
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    source.set_nspid(200, vec![200, 1]);
    source.set_cgroup(200, "0::/system.slice/docker-abc.scope\n");
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "a container init's observer-visible parent is not its launcher"
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "init_parent");
    assert_eq!(record.launched_by_unit.as_deref(), Some("docker-abc.scope"));
}

#[test]
pub(super) fn launcher_chain_kthread_parent_is_a_boundary() {
    let (source, mut adapter) = adapter();
    // kthreadd has no exe link at all: an immediate kthread parent
    // bounds the walk like init instead of scaring the operator
    // about a missing ptrace read access.
    source.spawn(2, 2);
    source.hide_ancestor_exe(2);
    source.set_kthread(2, true);
    source.spawn(200, 22);
    source.set_ppid(200, 2);
    source.set_cgroup(200, "0::/system.slice/request-key.service\n");
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(
        record.launched_by.is_empty(),
        "a kernel thread is never shown as the launcher"
    );
    assert!(record.launcher_gap.is_none());
    assert_eq!(record.launched_by_origin.label(), "init_parent");
    assert_eq!(
        record.launched_by_unit.as_deref(),
        Some("request-key.service")
    );
    // Above real links the kthread just ends the walk.
    source.spawn(101, 12);
    source.exec(101, 103, "/bin/parent");
    source.set_ppid(101, 2);
    source.spawn(201, 23);
    source.set_ppid(201, 101);
    let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
    let record2 = adapter.record(id2).unwrap();
    assert_eq!(
        record2
            .launched_by
            .iter()
            .map(|ancestor| ancestor.pid)
            .collect::<Vec<_>>(),
        vec![101]
    );
    assert!(record2.launcher_gap.is_none());
    assert_eq!(record2.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_dead_generation_exe_reports_exit_not_unreadable() {
    // The ancestor stat reads generation 11, then the generation
    // dies before the revalidation stat: the exe gap names the
    // exit instead of blaming ptrace read access.
    let stats = Rc::new(RefCell::new(HashMap::from([
        (200u32, vec![(Some(22), Some(100))]),
        (100u32, vec![(Some(11), Some(0)), (None, None)]),
    ])));
    let source = FlappingSource { stats, gone: true };
    let captured = capture_launcher_chain(&source, 200, Some(22), Some(100));
    assert_eq!(captured.ancestors.len(), 1);
    assert!(captured.ancestors[0].exe.is_none());
    assert_eq!(
        captured.ancestors[0].exe_gap,
        Some(LAUNCHER_GAP_EXITED),
        "a dead generation's exe gap is the exit, never unreadable"
    );
    assert!(captured.gap.is_none());
}

#[test]
pub(super) fn launcher_chain_proven_exit_reports_exited_despite_hidepid() {
    let (source, mut adapter) = adapter();
    // Pid 100 never lived: the exit proof decides alone, so no
    // mount state is consulted and none can override it.
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(record.launched_by.is_empty());
    assert_eq!(
        record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("launcher exited before read")
    );
    assert_eq!(record.launched_by_origin.label(), "gap");
}

#[test]
pub(super) fn launcher_chain_hidden_alive_parent_reports_hidden_not_exited() {
    let (source, mut adapter) = adapter();
    // Pid 100 lives but its stat is unreadable (hidden or
    // unpermitted): without an exit proof the gap names the hiding,
    // never an exit.
    source.spawn(100, 11);
    source.blind(100);
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(record.launched_by.is_empty());
    assert_eq!(
        record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("launcher hidden by /proc hidepid")
    );
    assert_eq!(record.launched_by_origin.label(), "gap");
}

#[test]
pub(super) fn launcher_chain_refuses_a_parent_younger_than_its_child() {
    let (source, mut adapter) = adapter();
    // The parent pid was recycled after the caller started: the live
    // generation cannot be the original parent.
    source.spawn(100, 77);
    source.exec(100, 102, "/bin/parent-b");
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert!(record.launched_by.is_empty());
    assert_eq!(
        record.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("launcher exited before read")
    );
    assert_eq!(record.launched_by_origin.label(), "gap");
    // A recycled grandparent keeps the partial chain plus the gap.
    source.spawn(101, 12);
    source.exec(101, 103, "/bin/parent");
    source.set_ppid(101, 102);
    source.spawn(102, 90);
    source.exec(102, 104, "/bin/recycled-grand");
    source.spawn(201, 23);
    source.set_ppid(201, 101);
    let id2 = adapter.admit(201, AUTHORITY, 11).unwrap();
    let record2 = adapter.record(id2).unwrap();
    assert_eq!(record2.launched_by.len(), 1);
    assert_eq!(record2.launched_by[0].pid, 101);
    assert_eq!(
        record2.launcher_gap.as_ref().map(|gap| gap.reason.as_str()),
        Some("launcher exited before read")
    );
    assert_eq!(record2.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_marks_an_unreadable_ancestor_exe_with_a_named_gap() {
    let (source, mut adapter) = adapter();
    source.spawn(100, 11);
    source.exec(100, 101, "/bin/parent");
    source.hide_ancestor_exe(100);
    source.set_ppid(100, 0);
    source.spawn(200, 22);
    source.set_ppid(200, 100);
    let id = adapter.admit(200, AUTHORITY, 10).unwrap();
    let record = adapter.record(id).unwrap();
    assert_eq!(record.launched_by.len(), 1);
    assert!(record.launched_by[0].exe.is_none());
    assert_eq!(
        record.launched_by[0].exe_gap,
        Some(LAUNCHER_GAP_EXE_UNREADABLE),
        "a stat-readable ancestor with no exe read carries the exe gap"
    );
    assert!(
        record.launcher_gap.is_none(),
        "the chain itself stopped cleanly"
    );
    assert_eq!(record.launched_by_origin.label(), "chain");
}

#[test]
pub(super) fn launcher_chain_drops_an_exe_pinned_to_a_recycled_generation() {
    // Caller 200 (start 22) parented to 100. The first ancestor stat
    // reads generation 11; the exe read then races a recycle, and the
    // revalidation stat reads generation 77: the exe must be dropped.
    let stats = Rc::new(RefCell::new(HashMap::from([
        (200u32, vec![(Some(22), Some(100))]),
        (100u32, vec![(Some(11), Some(0)), (Some(77), Some(0))]),
    ])));
    let source = FlappingSource { stats, gone: false };
    let captured = capture_launcher_chain(&source, 200, Some(22), Some(100));
    assert_eq!(captured.ancestors.len(), 1);
    assert_eq!(captured.ancestors[0].pid, 100);
    assert_eq!(captured.ancestors[0].start_time, Some(11));
    assert!(
        captured.ancestors[0].exe.is_none(),
        "the recycled exe is dropped"
    );
    assert_eq!(
        captured.ancestors[0].exe_gap,
        Some(LAUNCHER_GAP_EXITED),
        "a recycle between the stat and the readlink names the exit"
    );
    assert!(captured.gap.is_none());
}

#[test]
pub(super) fn launcher_collapse_folds_adjacent_identical_wrappers() {
    let chain = vec![
        LauncherAncestor {
            pid: 100,
            start_time: Some(11),
            exe: Some("sh".into()),
            label: None,
            exe_gap: None,
        },
        LauncherAncestor {
            pid: 90,
            start_time: Some(9),
            exe: Some("sh".into()),
            label: None,
            exe_gap: None,
        },
        LauncherAncestor {
            pid: 80,
            start_time: Some(8),
            exe: Some("cron".into()),
            label: None,
            exe_gap: None,
        },
    ];
    let collapsed = collapse_launcher_chain(&chain);
    assert_eq!(collapsed.len(), 2);
    assert_eq!(collapsed[0].0.pid, 100, "the nearest of the run is kept");
    assert_eq!(collapsed[0].1, 1, "one additional wrapper folded");
    assert_eq!(collapsed[1].0.pid, 80);
    assert_eq!(collapsed[1].1, 0);
    // Non-adjacent repeats do not fold; labels distinguish wrappers.
    let chain = vec![
        LauncherAncestor {
            pid: 100,
            start_time: Some(11),
            exe: Some("sh".into()),
            label: Some("a".into()),
            exe_gap: None,
        },
        LauncherAncestor {
            pid: 90,
            start_time: Some(9),
            exe: Some("cron".into()),
            label: None,
            exe_gap: None,
        },
        LauncherAncestor {
            pid: 80,
            start_time: Some(8),
            exe: Some("sh".into()),
            label: Some("a".into()),
            exe_gap: None,
        },
    ];
    let collapsed = collapse_launcher_chain(&chain);
    assert_eq!(collapsed.len(), 3);
    // Nameless links never fold: without ptrace read access every
    // ancestor is `pid N`, and folding them would hide generations.
    let chain = vec![
        LauncherAncestor {
            pid: 100,
            start_time: Some(11),
            exe: None,
            label: None,
            exe_gap: Some(LAUNCHER_GAP_EXE_UNREADABLE),
        },
        LauncherAncestor {
            pid: 90,
            start_time: Some(9),
            exe: None,
            label: None,
            exe_gap: Some(LAUNCHER_GAP_EXE_UNREADABLE),
        },
    ];
    let collapsed = collapse_launcher_chain(&chain);
    assert_eq!(collapsed.len(), 2);
    assert_eq!((collapsed[0].1, collapsed[1].1), (0, 0));
}
