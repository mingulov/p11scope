
/// Startup stride deferral mirrors H-1: with the stride forced to one,
/// the second never-armed view defers past initial export attach with
/// its refresh queued and no mark, so nothing files for an arm that
/// never ran. Dropping the export skip files for it.
#[test]
fn initial_exports_stride_deferral_skips_attach_without_loss() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view_a = engine.view_table.views[0].id();
    let me_pid = std::process::id();
    let view_b = ProcessViewId::for_test(4);
    engine
        .view_table.views
        .push(ProcessView::open(view_b, me_pid).unwrap());
    let mut module_b = engine.publish.modules[0].clone();
    module_b.scanned.view = view_b;
    engine.publish.modules.push(module_b);
    engine.view_table.ids.set_next(5);
    for pid in [child.pid(), me_pid] {
        assert!(engine.request_refresh(pid, crate::attach::monotonic_ns()));
    }
    engine.getter.stamp_stride_for_test = Some(1);
    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    let mut closure = PauseClosure::new(true);
    engine.attach_initial_exports(&mut session, &mut true, &mut pending, &mut closure);
    assert!(
        engine
            .refresh_queue
            .get(&child.pid())
            .is_some_and(|request| request.deferred_rearm == Some(view_a)),
        "the first view stamps"
    );
    let deferred_entry = engine
        .refresh_queue
        .get(&me_pid)
        .expect("the deferred view is still re-driven");
    assert_eq!(
        deferred_entry.deferred_rearm, None,
        "deferral carries no mark"
    );
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 1,
        "only the stamped view is examined"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "deferral files nothing: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

/// Fallback pins price worst-case: one pidfd view plus one fallback
/// view spend six units for two probes. Uniform pricing either way
/// reds (two for all-pidfd pricing, ten for all-fallback).
#[test]
fn skipped_arm_stride_prices_fallback_pins_at_worst_case() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view_a = engine.view_table.views[0].id();
    let view_b = ProcessViewId::for_test(4);
    let fallback =
        crate::process::start_time_pinned_process_view_for_test(view_b, std::process::id())
            .expect("a fallback-pinned view on a live pid");
    engine.view_table.views.push(fallback);
    let mut module_b = engine.publish.modules[0].clone();
    module_b.scanned.view = view_b;
    engine.publish.modules.push(module_b);
    engine.view_table.ids.set_next(5);
    let candidates: Vec<(ProcessViewId, u32, bool)> = [view_a, view_b]
        .iter()
        .map(|id| {
            let view = engine
                .view_table.views
                .iter()
                .find(|candidate| candidate.id() == *id)
                .expect("pushed view");
            (view.id(), view.pid(), view.uses_pidfd_pin())
        })
        .collect();
    assert_eq!(
        candidates
            .iter()
            .map(|(_, _, pidfd)| *pidfd)
            .collect::<Vec<_>>(),
        vec![true, false],
        "premise: mixed pin kinds"
    );
    let probes_before = crate::process::generation_probe_test::count();
    let deferred =
        engine.stamp_skipped_arm_marks(&candidates, crate::discovery::engine::GRAPH_STRIDE);
    assert!(deferred.is_empty(), "nothing defers under the stride");
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 16,
        "pin price plus five per unqueued pid: 6 pidfd plus 10 fallback"
    );
    assert_eq!(
        crate::process::generation_probe_test::count() - probes_before,
        4,
        "two liveness probes plus one request probe per unqueued pid"
    );
    assert!(
        engine
            .refresh_queue
            .get(&child.pid())
            .is_some_and(|request| request.deferred_rearm == Some(view_a)),
        "pidfd view stamped"
    );
    assert!(
        engine
            .refresh_queue
            .get(&std::process::id())
            .is_some_and(|request| request.deferred_rearm == Some(view_b)),
        "fallback view stamped"
    );
    child.close();
}

/// Release clears attempt state: a presented view that exits and
/// releases its ID must not pass its attempted mark to the newcomer
/// admitted under the reused ID; the newcomer stamps and retries
/// instead of filing the stale permanent gap.
#[test]
fn startup_attempt_set_clears_on_release_for_reused_ids() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let template = engine.publish.modules[0].clone();
    engine.loader.fail_next_loader_locate_for_test = true;
    let mut session = ScriptedSession::default();
    let mut pending = PendingViewRetirements::new();
    let mut additions = true;
    let (fatal, _) =
        engine.arm_initial_views(&mut session, &mut additions, &mut pending, &|| false);
    assert!(fatal.is_none());
    assert!(
        engine.getter.startup_arms_attempted.contains(&view),
        "premise: the failed arm was presented"
    );
    // The generation exits with no committed rows naming it, then the
    // release frees the ID (models settled post-exit prune).
    child.close();
    engine.publish.modules.retain(|module| module.scanned.view != view);
    engine.release_view_id(view);
    assert!(
        !engine.getter.startup_arms_attempted.contains(&view),
        "release clears attempt state for the recycled ID"
    );
    // Newcomer under the reused ID, never presented.
    let me_pid = std::process::id();
    engine.view_table.views.retain(|candidate| candidate.id() != view);
    engine.view_table.views.push(ProcessView::open(view, me_pid).unwrap());
    let mut module = template;
    module.scanned.view = view;
    engine.publish.modules.push(module);
    engine.attach_initial_exports(
        &mut session,
        &mut true,
        &mut pending,
        &mut PauseClosure::new(true),
    );
    assert!(
        engine
            .refresh_queue
            .get(&me_pid)
            .is_some_and(|request| request.deferred_rearm == Some(view)),
        "the reused-ID newcomer stamps like any never-armed view"
    );
    assert!(
        !engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"),
        "no stale gap for the newcomer: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Stamp re-drive never triggers queue relief I/O: with a full queue
/// the relief gate refuses new requests, the allowance is untouched,
/// and the unqueueable view keeps fail-closed filing instead of a
/// silent deferral.
#[test]
fn skipped_arm_stamp_never_triggers_queue_relief() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    for fake in 0..256u32 {
        assert!(
            engine.request_refresh(3_000_000 + fake, crate::attach::monotonic_ns()),
            "filling the queue without relief"
        );
    }
    assert_eq!(engine.refresh_queue.len(), 256);
    let allowance_before = engine.refresh_queue.relief_allowance_for_test();
    let pinfd = engine.view_table.views[0].uses_pidfd_pin();
    let deferred = engine.stamp_skipped_arm_marks(
        &[(view, pid, pinfd)],
        crate::discovery::engine::GRAPH_STRIDE,
    );
    assert_eq!(
        engine.refresh_queue.relief_allowance_for_test(),
        allowance_before,
        "no relief I/O from stamping"
    );
    assert!(
        engine.refresh_queue.get(&pid).is_none(),
        "nothing queued into a full queue"
    );
    assert!(
        deferred.is_empty(),
        "unqueueable views are not deferred silently"
    );
    assert_eq!(
        engine.getter.stamp_units_spent_for_test,
        if pinfd { 6 } else { 10 },
        "the pin price plus five for the missing queue entry"
    );
    let mut session = ScriptedSession::default();
    let outcome = engine.attach_refreshed_exports(view, &mut session, &mut true);
    assert!(
        !outcome.0 && !outcome.1 && !outcome.2,
        "unre-driveable attach files honestly: {outcome:?}"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"),
        "the honest gap stands: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

#[test]
fn stamp_pass_past_stride_without_queue_entry_files_instead_of_deferring() {
    let (child, mut engine, _modules) = engine_with_one_accepted_provider();
    let view = engine.view_table.views[0].id();
    let pid = engine.view_table.views[0].pid();
    let pinfd = engine.view_table.views[0].uses_pidfd_pin();
    // A zero bound drives the only candidate straight into the
    // over-stride branch with no queue entry to re-drive on.
    let deferred = engine.stamp_skipped_arm_marks(&[(view, pid, pinfd)], 0);
    assert!(
        deferred.is_empty(),
        "no entry, no silent deferral: {deferred:?}"
    );
    assert_eq!(
        engine.getter.stamp_units_spent_for_test, 0,
        "nothing examined, nothing charged"
    );
    assert!(
        engine.refresh_queue.get(&pid).is_none(),
        "the deferred branch performs no queue insert of its own"
    );
    let mut session = ScriptedSession::default();
    let outcome = engine.attach_refreshed_exports(view, &mut session, &mut true);
    assert!(
        !outcome.0 && !outcome.1 && !outcome.2,
        "fail-closed attach files honestly: {outcome:?}"
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live export hook"
                && skip.reason == "a refreshed provider had no unique attached loader context"),
        "the honest gap stands: {:?}",
        engine.publish.counters.object_skips
    );
    child.close();
}

fn exit_rescan_provider_key(inode: u64) -> ObjectKey {
    ObjectKey {
        device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
        inode,
    }
}

fn exit_rescan_plan_with_table(inode: u64) -> plan::AttachPlan {
    let mut plan = plan::build_from_reconciled_modules(&[]);
    plan.modules = vec![plan::ModuleSummary {
        id: plan::ModuleId(0),
        object: PinnedObjectId(inode as u32),
        key: exit_rescan_provider_key(inode),
        path: "/opt/p11.so".into(),
        tables: vec![plan::TableSummary {
            version: (2, 40),
            entries: 68,
            source: "scan",
            file_offset: None,
            linkage: "heuristic",
            exports_agreeing: Some(0),
        }],
        interfaces: 0,
        source: "scan",
        corroborated: false,
        skipped: vec![],
        admission_class: None,
    }];
    plan
}

fn exit_rescan_tally(
    pid: u32,
    hook_ts_ns: u64,
    calls: Option<u64>,
) -> crate::history::ExitCallTally {
    crate::history::ExitCallTally {
        pid,
        hook_ts_ns,
        calls,
        late: false,
    }
}

/// The engine seam of the exit-rescan account (owner requirement): a
/// helper that signed and exited during a failed re-scan is counted
/// exactly and named; its zero-call, fully attached twin is silent; a
/// zero-call twin that held an unattached provider mapping is still
/// named; a pending process keeps the capture-wide latch until it is
/// decided.
#[test]
fn exit_rescan_records_count_name_and_latch_at_the_engine_seam() {
    use crate::discovery::exit_rescan::ExitRescan;
    let mut engine = Engine::empty();
    engine.publish.plan = exit_rescan_plan_with_table(42);
    let attached = exit_rescan_provider_key(42);
    let unattached = exit_rescan_provider_key(43);
    let ledger = engine.budget.exit_rescans_mut();
    // The signer: open session + sign = 2 calls, proven exited.
    ledger.hold(ExitRescan::new(
        ProcessViewId::for_test(1),
        700,
        100,
        Some(5),
        true,
        Some(vec![attached]),
    ));
    // Zero-call twin, every provider file attached: silent.
    ledger.hold(ExitRescan::new(
        ProcessViewId::for_test(2),
        701,
        100,
        Some(6),
        true,
        Some(vec![attached]),
    ));
    // Zero-call twin with a provider file nothing attached: named.
    ledger.hold(ExitRescan::new(
        ProcessViewId::for_test(3),
        702,
        100,
        None,
        true,
        Some(vec![attached, unattached]),
    ));
    engine.settle_exit_rescans(vec![
        exit_rescan_tally(700, 200, Some(2)),
        exit_rescan_tally(701, 200, Some(0)),
        exit_rescan_tally(702, 200, Some(0)),
    ]);
    assert_eq!(engine.capture_facts().discovery.scan_unavailable, None);
    assert_eq!(engine.scan_unavailable_now(), None);
    let evidence = engine.exit_rescan_evidence();
    assert_eq!(evidence.processes, 2);
    assert_eq!(evidence.calls, Some(2));
    assert_eq!(evidence.list_dropped, 0);
    assert_eq!(
        evidence.list,
        vec![
            render::ExitRescanEntry {
                pid: 700,
                start_time: Some(5),
                executable: None,
                executable_unknown: Some(render::EXIT_RESCAN_EXECUTABLE_NOT_RETAINED),
                calls: Some(2),
                unscanned_mapping: false,
            },
            render::ExitRescanEntry {
                pid: 702,
                start_time: None,
                executable: None,
                executable_unknown: Some(render::EXIT_RESCAN_EXECUTABLE_NOT_RETAINED),
                calls: Some(0),
                unscanned_mapping: true,
            },
        ]
    );
    let skips = engine.exit_rescan_skips();
    assert_eq!(skips.len(), 2, "{skips:?}");
    assert!(
        skips
            .iter()
            .all(|skip| render::capture_skipped_out(skip).reason
                == crate::report_reasons::EXIT_RESCAN_PUBLIC_REASON),
        "{skips:?}"
    );

    // A process not yet proven exited latches until its view retires.
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(4),
        703,
        100,
        Some(7),
        false,
        Some(Vec::new()),
    ));
    assert_eq!(
        engine.capture_facts().discovery.scan_unavailable.as_deref(),
        Some("gone")
    );
    assert_eq!(engine.scan_unavailable_now(), Some("gone"));
    assert_eq!(
        engine.exit_rescan_evidence().processes,
        2,
        "pending is not counted"
    );
    engine
        .budget
        .exit_rescans_mut()
        .settle_retired(ProcessViewId::for_test(4), 703, Some(7), true);
    assert_eq!(engine.capture_facts().discovery.scan_unavailable, None);
    engine.settle_exit_rescans(vec![exit_rescan_tally(703, 300, Some(0))]);
    assert_eq!(
        engine.exit_rescan_evidence().processes,
        2,
        "the decided zero-call exit is silent"
    );
}

/// Mutant guard: a K > 0 exit whose every provider file was attached is
/// still named (silencing it whenever coverage holds must fail).
#[test]
fn exit_rescan_with_calls_is_named_even_when_fully_attached() {
    use crate::discovery::exit_rescan::ExitRescan;
    let mut engine = Engine::empty();
    engine.publish.plan = exit_rescan_plan_with_table(42);
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(1),
        700,
        100,
        Some(5),
        true,
        Some(vec![exit_rescan_provider_key(42)]),
    ));
    engine.settle_exit_rescans(vec![exit_rescan_tally(700, 200, Some(1))]);
    let evidence = engine.exit_rescan_evidence();
    assert_eq!((evidence.processes, evidence.calls), (1, Some(1)));
    assert!(!evidence.list[0].unscanned_mapping);
    assert_eq!(engine.exit_rescan_skips().len(), 1);
}

/// Mutant guard: a provider file the plan knows but attached no table
/// or slot for is not covered, so a zero-call exit that held it is named.
#[test]
fn exit_rescan_tableless_planned_file_is_not_covered() {
    use crate::discovery::exit_rescan::ExitRescan;
    let mut engine = Engine::empty();
    engine.publish.plan = exit_rescan_plan_with_table(42);
    engine.publish.plan.modules[0].tables.clear();
    engine.budget.exit_rescans_mut().hold(ExitRescan::new(
        ProcessViewId::for_test(1),
        700,
        100,
        Some(5),
        true,
        Some(vec![exit_rescan_provider_key(42)]),
    ));
    engine.settle_exit_rescans(vec![exit_rescan_tally(700, 200, Some(0))]);
    let evidence = engine.exit_rescan_evidence();
    assert_eq!(evidence.processes, 1);
    assert!(evidence.list[0].unscanned_mapping);
}

/// The published list holds at most `EXIT_RESCAN_LIST_LIMIT` entries in
/// pid order and counts the rest as dropped; the totals cover all.
#[test]
fn exit_rescan_list_is_capped_and_counts_the_rest() {
    use crate::discovery::exit_rescan::ExitRescan;
    let mut engine = Engine::empty();
    engine.publish.plan = exit_rescan_plan_with_table(42);
    let total = render::EXIT_RESCAN_LIST_LIMIT as u32 + 1;
    for index in 0..total {
        let pid = 900 - index;
        engine.budget.exit_rescans_mut().hold(ExitRescan::new(
            ProcessViewId::for_test(index + 1),
            pid,
            100,
            Some(5),
            true,
            Some(vec![exit_rescan_provider_key(42)]),
        ));
    }
    engine.settle_exit_rescans(
        (0..total)
            .map(|index| exit_rescan_tally(900 - index, 200, Some(1)))
            .collect(),
    );
    let evidence = engine.exit_rescan_evidence();
    assert_eq!(evidence.processes, u64::from(total));
    assert_eq!(evidence.calls, Some(u64::from(total)));
    assert_eq!(evidence.list.len(), render::EXIT_RESCAN_LIST_LIMIT);
    assert_eq!(evidence.list_dropped, 1);
    assert_eq!(evidence.list[0].pid, 900 - total + 1);
    assert!(
        evidence
            .list
            .windows(2)
            .all(|pair| pair[0].pid < pair[1].pid)
    );
}

/// Loud twin: a wrapped mem failure that names no exit is `unreadable`:
/// nothing is held, the latch stands and the mem record stays filed.
#[test]
fn unreadable_mem_failure_keeps_its_record_and_latch() {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let view = ProcessView::open(ProcessViewId::for_test(9193), pid).unwrap();
    let mut counters = DiscoveryCounters::default();
    let mut budget = CaptureWorkBudget::default();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            crate::discovery::scan::scan_with_wrapped_mem_failure_for_test(
                request,
                view,
                budget,
                "cold process filesystem metadata unreadable: Input/output error (os error 5)",
            )
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    assert!(result.is_ok(), "the live scan runs: {result:?}");
    assert_eq!(counters.scan_unavailable, Some("unreadable"));
    assert!(budget.exit_rescans().records().is_empty());
    assert!(
        counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == format!("/proc/{pid}/mem")),
        "the mem record stays filed: {:?}",
        counters.object_skips
    );
    child.close();
}

/// The live exit shape (FF-NOMOD / CR-RUN-SIGN helpers): the exit fails
/// the mem open AND the closing bracket's maps re-read and generation
/// check, which clears the scan's modules. The record is filed with the
/// first successful maps read's provider listing, stamped with its scan
/// start, and carries the executable the view sampled while live.
fn exit_cut_live_shape(id: ProcessViewId, engine: &mut Engine) -> (u32, u64) {
    let mut child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = child.pid();
    let view = ProcessView::open(id, pid).unwrap();
    let mut counters = DiscoveryCounters::default();
    let before = crate::attach::monotonic_ns().unwrap();
    let result = scan_and_pin_with(
        &view,
        &[],
        &HookRegistry::builtin(),
        &mut engine.budget,
        &mut counters,
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            // The scripted IO plays the exit inside the scan (mem open
            // and bracket); the real exit and reap follow before the
            // engine's decision, making the whole-group proof final.
            let outcome = crate::discovery::scan::scan_with_exit_cut_bracket_for_test(
                request,
                view,
                budget,
                "opening retained proc member: No such file or directory (os error 2)",
            );
            let inner = child.inner_mut();
            inner.kill().unwrap();
            inner.wait().unwrap();
            outcome
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    if let Err(error) = &result {
        assert!(
            error.to_string().contains("process generation exited")
                || error.to_string().contains("pinning process view"),
            "the pin fails only on the proven exit: {error:?}"
        );
    }
    assert_eq!(
        counters.scan_unavailable, None,
        "{:?}",
        counters.object_skips
    );
    let records = engine.budget.exit_rescans().records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(
        records[0].proof,
        crate::discovery::exit_rescan::ExitProof::Proven
    );
    assert_eq!(
        records[0].mapped,
        Some(Vec::new()),
        "the first read's listing survives the cleared bracket"
    );
    let scan_ns = records[0].scan_ns.expect("the scan start is stamped");
    assert!(scan_ns >= before);
    let expected = exe_path_of_test_binary_child();
    assert_eq!(
        records[0].executable,
        Some(Some(expected)),
        "sampled at scan start, while the group was live"
    );
    drop(child);
    (pid, scan_ns)
}

/// What `/proc/<pid>/exe` names for a `sleep` child (the sampled path).
fn exe_path_of_test_binary_child() -> String {
    let child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let path = std::fs::read_link(format!("/proc/{}/exe", child.pid()))
        .unwrap()
        .to_string_lossy()
        .into_owned();
    drop(child);
    path
}

/// The engine files the scan's first-read listing, not the cleared
/// outcome: a hinted provider the closing bracket cleared stays in the
/// record's listing (a listing from the outcome would be empty).
#[test]
fn the_record_lists_the_first_read_not_the_cleared_outcome() {
    // The victim file comes from a private parked child, never from
    // this shared libtest process: concurrent tests map and drop
    // short-lived fixture objects there, so a self-maps pick races
    // their TempDir cleanup. The guard holds the child parked
    // through the read; the assertions below are unchanged.
    let _child = ParkedSleep::spawn_parked(std::process::Command::new("sleep").arg("600"));
    let pid = _child.pid();
    let own = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    let so = own
        .lines()
        .filter(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|p| p.contains('x'))
        })
        .filter_map(|line| line.split_whitespace().nth(5))
        .find(|path| path.starts_with('/') && path.contains(".so"))
        .expect("this test binary maps a shared library")
        .to_string();
    let lines: String = own
        .lines()
        .filter(|line| line.split_whitespace().nth(5) == Some(so.as_str()))
        .map(|line| format!("{line}\n"))
        .collect();
    let entry = parse_maps(lines.as_bytes()).unwrap().remove(0);
    let key = ObjectKey {
        device: entry.device,
        inode: entry.inode,
    };
    let view = ProcessView::open(ProcessViewId::for_test(9303), pid).unwrap();
    let mut engine = Engine::empty();
    let _ = scan_and_pin_with(
        &view,
        &[PathBuf::from(&so)],
        &HookRegistry::builtin(),
        &mut engine.budget,
        &mut DiscoveryCounters::default(),
        false,
        &mut crate::timing::StageTimings::default(),
        &mut TeardownDeferralBudget::new(),
        None,
        |request, view, budget| {
            let outcome = crate::discovery::scan::scan_with_exit_cut_bracket_maps_for_test(
                request,
                view,
                budget,
                "opening retained proc member: No such file or directory (os error 2)",
                lines.clone().into_bytes(),
            );
            if let Ok(outcome) = &outcome {
                assert!(outcome.modules().is_empty(), "the bracket cleared it");
            }
            outcome
        },
        None,
        crate::discovery::handle_table::Filing::Untracked,
    );
    let records = engine.budget.exit_rescans().records();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].mapped, Some(vec![key]));
}

/// Exact live shape, nothing loaded after the first read: silent.
#[test]
fn exit_cut_bracket_with_first_read_listing_is_silent() {
    let mut engine = Engine::empty();
    let (pid, _) = exit_cut_live_shape(ProcessViewId::for_test(9301), &mut engine);
    engine.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(0))]);
    assert!(
        engine.exit_rescan_skips().is_empty(),
        "{:?}",
        engine.exit_rescan_skips()
    );
    assert_eq!(engine.exit_rescan_evidence().processes, 0);
    assert_eq!(engine.scan_unavailable_now(), None);
}

/// Same shape plus a loader event of the pid after the first read
/// (still parked, not yet dispatched): the process may have mapped a
/// provider the listing never saw, so the record is emitted. An event
/// before the scan, or of another pid, leaves it silent.
#[test]
fn exit_cut_bracket_with_a_later_witnessed_load_is_emitted() {
    let parked = |pid: u32, ts: u64| {
        let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
        record.kind = DISCOVERY_KIND_LOADER;
        record.pid_tgid = (u64::from(pid) << 32) | u64::from(pid);
        record.hook_ts_ns = ts;
        QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        }
    };
    let mut engine = Engine::empty();
    let (pid, scan_ns) = exit_cut_live_shape(ProcessViewId::for_test(9302), &mut engine);
    engine
        .intake.pending_discovery_records
        .push(parked(pid, scan_ns - 1));
    engine
        .intake.pending_discovery_records
        .push(parked(pid + 1, scan_ns + 5));
    engine.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(0))]);
    assert!(
        engine.exit_rescan_skips().is_empty(),
        "{:?}",
        engine.exit_rescan_skips()
    );

    // A deletion maps nothing: an RT_DELETE record after the scan is no
    // witness.
    let mut deletion = parked(pid, scan_ns + 3);
    deletion.record.announced_count = 2;
    engine.intake.pending_discovery_records.push(deletion);
    engine.settle_exit_rescans(Vec::new());
    assert!(
        engine.exit_rescan_skips().is_empty(),
        "{:?}",
        engine.exit_rescan_skips()
    );

    // RT_ADD (the mapping follows) is a witness.
    let mut added = Engine::empty();
    let (added_pid, added_scan) = exit_cut_live_shape(ProcessViewId::for_test(9304), &mut added);
    let mut adding = parked(added_pid, added_scan + 4);
    adding.record.announced_count = 1;
    added.intake.pending_discovery_records.push(adding);
    added.settle_exit_rescans(vec![exit_rescan_tally(added_pid, u64::MAX / 2, Some(0))]);
    assert_eq!(added.exit_rescan_evidence().processes, 1);

    // RT_CONSISTENT (state 0, the mapping precedes it) is a witness.
    engine
        .intake.pending_discovery_records
        .push(parked(pid, scan_ns + 5));
    engine.settle_exit_rescans(Vec::new());
    let evidence = engine.exit_rescan_evidence();
    assert_eq!(evidence.processes, 1);
    assert!(evidence.list[0].unscanned_mapping);
    assert_eq!(engine.exit_rescan_skips().len(), 1);

    // A lost loader record trusts no listing either.
    let mut lossy = Engine::empty();
    let (pid, _) = exit_cut_live_shape(ProcessViewId::for_test(9303), &mut lossy);
    lossy.publish.counter_snapshot.ring_loss = 1;
    lossy.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(0))]);
    assert_eq!(lossy.exit_rescan_evidence().processes, 1);
}

/// A dispatched loader record is a witness too (the record has left the
/// parked queue by the time the exit settles).
#[test]
fn a_dispatched_loader_record_witnesses_a_later_load() {
    use crate::discovery::exit_rescan::ExitRescan;
    let (_fixture, mut engine, _context, mut record, mut session) =
        armed_seed_route_with_retained_provider(1);
    record.announced_count = 0;
    let pid = (record.pid_tgid >> 32) as u32;
    record.hook_ts_ns = 5_000;
    engine.update_counter_snapshot(&session).unwrap();
    engine
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    let hold = |scan_ns| {
        ExitRescan::new(ProcessViewId::for_test(77), pid, 1, Some(5), true, Some(Vec::new()))
            .with_scan_ns(Some(scan_ns))
    };
    engine.budget.exit_rescans_mut().hold(hold(4_000));
    engine.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(0))]);
    assert_eq!(
        engine.exit_rescan_evidence().processes,
        1,
        "load after scan"
    );

    let (_fixture, mut early, _context, mut record, mut session) =
        armed_seed_route_with_retained_provider(1);
    record.announced_count = 0;
    record.hook_ts_ns = 5_000;
    let pid = (record.pid_tgid >> 32) as u32;
    early.update_counter_snapshot(&session).unwrap();
    early
        .dispatch_discovery_record(
            QueuedDiscoveryRecord {
                record,
                terminal_owner: None,
                terminal_exports: Vec::new(),
            },
            &mut session,
            &mut true,
            &mut PendingViewRetirements::new(),
            &mut BTreeSet::new(),
            &mut Vec::new(),
        )
        .unwrap();
    early.budget.exit_rescans_mut().hold(
        ExitRescan::new(ProcessViewId::for_test(77), pid, 1, Some(5), true, Some(Vec::new()))
            .with_scan_ns(Some(6_000)),
    );
    early.settle_exit_rescans(vec![exit_rescan_tally(pid, u64::MAX / 2, Some(0))]);
    assert_eq!(
        early.exit_rescan_evidence().processes,
        0,
        "load before scan"
    );
}
