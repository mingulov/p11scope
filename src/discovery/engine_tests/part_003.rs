use crate::discovery::identity::test_fixture::{
    PATH as OVERLAY_PATH, SHA as OVERLAY_SHA, backing_file as overlay_backing_file,
    module as overlay_module, overlay as overlay_key, own_all_raws, own_all_raws_under,
    pins as overlay_pins, real_scan_pin as overlay_real_scan_pin, reback as overlay_reback,
    record_scan_ownership, view_pin as overlay_view_pin,
};
use crate::discovery::identity::{
    ManifestStaleReason, PIN_WAIT_SUBJECT, PinnedObjectId, ReconciledModule, open_view_object,
    pin_manifest_objects, pin_manifest_objects_deferred, pin_scanned_objects,
    pin_scanned_view_objects, reconcile_scanned_modules,
};
use crate::discovery::loader::LoaderContextSpec;
use crate::discovery::refresh_queue::{RefreshRequest, RetirementProof};
use crate::discovery::scan::{
    IO_CEILING_REASON, ObjectExports, SCAN_DEADLINE_REASON, ScanLimits, ScanOutcome, ScannedEntry,
    ScannedTable, WORK_CEILING_REASON, order_tables_by_evidence,
};
use crate::discovery::scheduler::MAX_PENDING_REFRESH;
use crate::{semantics, trace};
use p11scope_ebpf_common::{
    CounterMode, DISCOVERY_EXEC_SAME_TASK_CANDIDATE, DISCOVERY_EXEC_TASK_REPLACED,
    DISCOVERY_KIND_EXEC, DISCOVERY_KIND_LEADER_EXIT_MAPPINGS,
    DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED, DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT,
    DISCOVERY_STATUS_EXIT_MAP_OVERFLOW, DISCOVERY_STATUS_EXIT_MAP_SHARED_MM,
};
use scopekit_identity::file::probe::SelfMappedFallback;
use p11scope_manifest::manifest::{
    Acquisition, AliasEntry, AliasGroup, FunctionRecord, InterfaceClassification, SurfaceRecord,
    SurfaceSource, Version, WalkOutcome,
};
use scopekit_procfs::maps::{Device, ObjectKey, parse_maps};
use std::cell::Cell;
use std::io::Write as _;
use std::path::PathBuf;
/// Task 11 fix round 2 (csf_ce5962b root closure): the live per-record
/// snapshot read charges the capture budget and honors the installed
/// batch deadline on the real `/proc` path, refusing before a byte is read.
#[test]
fn live_maps_snapshot_charges_the_budget_and_honors_the_installed_deadline() {
    use crate::discovery::scan::SCAN_DEADLINE_REASON;
    let view = ProcessView::open(ProcessViewId(0), std::process::id()).unwrap();
    let mut budget = CaptureWorkBudget::default();
    assert!(!Engine::read_maps(&view, &mut budget).unwrap().is_empty());
    assert!(
        budget.attempted_io_bytes() > 0,
        "the snapshot read is charged to the capture budget"
    );
    let mut budget = CaptureWorkBudget::default();
    budget.set_deadline(Some(0));
    let error = Engine::read_maps(&view, &mut budget)
        .err()
        .map(|error| error.to_string());
    assert_eq!(error.as_deref(), Some(SCAN_DEADLINE_REASON));
    assert_eq!(
        budget.attempted_io_bytes(),
        0,
        "an expired deadline refuses before a byte is read"
    );
}

#[test]
fn lifecycle_tier_gap_uses_existing_public_discovery_evidence() {
    let mut engine = Engine::empty();
    let mut session = ScriptedSession::default();
    session.lifecycle_tracking_unavailable =
        Some("live lifecycle tracking unavailable: tracefs not found");
    engine.record_session_lifecycle_tracking(&session);
    record_object_skips(
        &mut engine.publish.plan,
        &engine.publish.counters.object_skips,
        &mut engine
            .publish.capture_facts
            .visible_history_mut()
            .scan_gap_tombstones,
    );
    engine.publish_current_capture_facts().unwrap();
    assert_eq!(engine.publish.plan.skipped.len(), 1);
    assert_eq!(
        render::capture_skipped_out(&engine.publish.plan.skipped[0]),
        render::SkippedOut {
            name: "discovery subject".into(),
            reason: "discovery unavailable".into(),
        }
    );
    assert!(
        !engine.publish.plan.skipped.is_empty(),
        "the final engine plan supplies the existing public PARTIAL projection"
    );
}

#[test]
fn unvalidated_discovery_accounting_changes_only_bounded_loss_evidence() {
    let (mut engine, owner) = Engine::retiring_loader_context(std::process::id());
    let view = ProcessViewId(0);
    let timing = timing_key(0);
    engine.timings.observe(&timing, 1_000_000);
    engine.timings.complete(&timing, 2_000_000);
    engine.intake.discovery_truncated = 1;
    engine.request_refresh(std::process::id(), None);
    engine.retire.pending_retirements.insert(view);
    engine.retire.ready_expected_removals.insert(view);
    engine.expected_exit.expected_target_exit_pending = Some(view);
    engine.loader.loader_records_accepted = 7;
    engine.publish.counter_snapshot.loader_hits = 11;
    engine.terminal.terminal_journal = Some(TerminalJournal {
        owner,
        dispatch_started: true,
        retry_used: false,
    });
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LOADER;
    engine
        .intake.pending_discovery_records
        .push(QueuedDiscoveryRecord {
            record,
            terminal_owner: None,
            terminal_exports: Vec::new(),
        });
    let confirmation = PauseClosure::new(true);
    let before_plan = engine.publish.plan.clone();
    let before_discovery = engine.publish.discovery.clone();
    let before_views: Vec<_> = engine.view_table.views.iter().map(ProcessView::id).collect();
    let before_refresh = engine.refresh_queue.snapshot_map_for_test();
    let before_retirements = engine.retire.pending_retirements.clone();
    let before_ready = engine.retire.ready_expected_removals.clone();
    let before_facts = engine.capture_facts();
    let before_journal = engine.terminal_journal_for_test();
    engine.account_unvalidated_discovery(0);
    assert_eq!(engine.timings.gap_ns(&timing), Some(1_000_000));
    engine.account_unvalidated_discovery(u64::MAX);
    engine.account_unvalidated_discovery(1);
    assert_eq!(engine.intake.discovery_truncated, u64::MAX);
    assert_eq!(engine.capture_facts().discovery_truncated, u64::MAX);
    assert_eq!(engine.capture_facts().attach_gap_ms(), None);
    assert_eq!(engine.publish.plan, before_plan);
    assert_eq!(engine.publish.discovery, before_discovery);
    assert_eq!(
        engine.view_table.views.iter().map(ProcessView::id).collect::<Vec<_>>(),
        before_views
    );
    assert_eq!(engine.refresh_queue.snapshot_map_for_test(), before_refresh);
    assert_eq!(engine.loader.loader_records_accepted, 7);
    assert_eq!(engine.publish.counter_snapshot.loader_hits, 11);
    assert_eq!(engine.loader_context_state_for_test(owner), Some("live"));
    assert_eq!(engine.retire.pending_retirements, before_retirements);
    assert_eq!(engine.retire.ready_expected_removals, before_ready);
    assert_eq!(engine.expected_exit.expected_target_exit_pending, Some(view));
    assert_eq!(engine.terminal_journal_for_test(), before_journal);
    assert!(engine.terminal_batch_for_test().is_none());
    assert_eq!(engine.intake.pending_discovery_records.len(), 1);
    assert!(confirmation.required_complete());
    assert_eq!(
        engine.capture_facts().table_entries,
        before_facts.table_entries
    );
    assert_eq!(engine.capture_facts().slots, before_facts.slots);
}
fn dynamic_export_work(module: PinnedTimingKey, already_attached: bool) -> DynamicExportWork {
    DynamicExportWork {
        context: LoaderContextId::from_case_id(0),
        module: Some(module),
        object: PinnedObjectId(7),
        file_offset: 0x10,
        cookie: 1,
        abi: HookAbi::FunctionList,
        already_attached,
        selection_binding: None,
    }
}
fn timing_key(index: usize) -> PinnedTimingKey {
    static KEYS: std::sync::OnceLock<Vec<PinnedTimingKey>> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        let view = ProcessView::open(ProcessViewId(99), std::process::id()).unwrap();
        let mut keys = Vec::new();
        // First key: the small owned fixture. The test binary itself would be the natural first
        // executable object, but hashing hundreds of megabytes per key would stall the fixture
        // (production pins at any size since v0.8.0).
        let module = crate::discovery::identity::test_fixture::small_owned_module(&view);
        let pins = pin_test_module(&view, &module);
        let object = pins
            .id_for_scanned(&module, module.key, &module.path)
            .unwrap();
        keys.push(pins.owned_timing_key(object).unwrap());
        // The kernel renders /proc/self/maps in chunks and drops its lock in
        // between, so a snapshot taken while other test threads map and
        // unmap can overlap itself. Take a consistent one.
        let maps = (0..100)
            .find_map(|_| {
                let maps = scopekit_procfs::maps_read::read_maps_file("/proc/self/maps").ok()?;
                MapIndex::new(&maps).is_ok().then_some(maps)
            })
            .expect("a consistent self maps snapshot");
        let map_index = MapIndex::new(&maps).expect("the self maps snapshot is valid");
        for mapping in maps
            .iter()
            .filter(|mapping| mapping.permissions[2] == b'x' && mapping.inode != 0)
        {
            let Resolved::File {
                path: MappedPath::Usable(path),
                ..
            } = map_index.resolve(mapping.start)
            else {
                continue;
            };
            // Fixture-only bound: objects past 64 MiB (notably this test binary once instrumented)
            // would stall key collection with a whole-file hash, so they contribute no key.
            // Production pins at any size since v0.8.0.
            if std::fs::metadata(&path).is_ok_and(|facts| facts.len() > 64 * 1024 * 1024) {
                continue;
            }
            let module = mapped_object(&view, mapping, &path);
            let pins = pin_test_module(&view, &module);
            let object = pins
                .id_for_scanned(&module, module.key, &module.path)
                .unwrap();
            let key = pins.owned_timing_key(object).unwrap();
            if !keys.contains(&key) {
                keys.push(key);
            }
            if keys.len() == 3 {
                break;
            }
        }
        assert_eq!(
            keys.len(),
            3,
            "the test process has three executable objects"
        );
        keys
    })[index]
        .clone()
}

#[test]
fn pause_closure_preserves_real_required_attachment_failure() {
    let failed = timing_key(0);
    let outcome = ApplyOutcome {
        disposition: ApplyDisposition::Accepted,
        static_failures: [failed].into_iter().collect(),
        ..ApplyOutcome::default()
    };
    let mut closure = PauseClosure::new(true);
    closure.observe_apply(&outcome);
    assert!(!closure.required_complete());
}

#[test]
fn unattributed_selection_rejection_marks_loss_and_invalidates_coverage() {
    // WINS: the seven unattributed-selection rejections share one
    // helper — loss marker, coverage invalidation, Rejected outcome.
    let mut engine = Engine::empty();
    let outcome = engine.reject_unattributed_selection(7, "a test selection record");
    assert!(matches!(
        outcome,
        DiscoveryRecordOutcome::Rejected(RecordRejection::SelectionUnattributed)
    ));
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    let skipped = &engine.publish.counters.object_skips[0];
    assert_eq!(skipped.subject, "live interface selection");
    assert_eq!(skipped.reason, "a test selection record");
}

#[test]
fn pinned_unchanged_check_refreshes_the_sticky_flag() {
    // The bool stays discarded here — evidence reads the sticky flag.
    let engine = Engine::empty();
    engine.pinned().check_unchanged().map(|_| ()).unwrap();
    assert!(!engine.pinned().provider_changed());
}

#[test]
fn every_rejected_discovery_record_fails_the_pause_closure() {
    let rejections = [
        RecordRejection::ExportNoRetainedView,
        RecordRejection::ExportNoLowerableOwner,
        RecordRejection::SelectionUnattributed,
        RecordRejection::LoaderMissingCounterAuthority,
        RecordRejection::LoaderInvalidContext,
        RecordRejection::LoaderNoRetainedView,
        RecordRejection::LoaderUnknownContext,
        RecordRejection::LoaderMissingMapping,
        RecordRejection::LoaderMismatchedMapping,
        RecordRejection::LoaderPinnedIdentityMismatch,
        RecordRejection::LoaderValidationFailure,
        RecordRejection::UnknownKind,
    ];
    for rejection in rejections {
        let outcome = DiscoveryRecordOutcome::Rejected(rejection);
        assert!(
            !outcome.required_complete(),
            "{rejection:?} must make a pause batch non-confirmable"
        );
    }
}

#[test]
fn loader_retirement_never_owns_an_untimed_session_dequeue() {
    let retirement = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::retire_loader_contexts",
    );
    assert!(!retirement.contains("Self::collect_discovery_records(session)"));
    assert!(retirement.contains("collect(session)"));
}
fn malformed_dequeues(count: usize) -> Vec<Result<Option<crate::events::DiscoveryItem>>> {
    (0..count)
        .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed)))
        .collect()
}
/// One record past the quantum, then a dequeue that must never be reached:
/// a producer that keeps the live ring nonempty must not keep the shared
/// collector from returning to its caller's deadline and signal checks.
#[test]
fn live_collector_stops_at_its_quantum_with_the_backlog_still_queued() {
    let record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    let mut session = ScriptedSession::default();
    session.dequeues.extend(
        (0..=LIVE_DISCOVERY_DRAIN_QUANTUM)
            .map(|_| Ok(Some(crate::events::DiscoveryItem::Record(record)))),
    );
    session
        .dequeues
        .push_back(Err(anyhow!("dequeued past the quantum")));
    let incomplete = match Engine::collect_discovery_records(&mut session) {
        Ok((records, malformed)) => panic!(
            "a quantum stop is an incomplete drain, never an empty ring: {} records, {malformed} malformed",
            records.len()
        ),
        Err(error) => error
            .downcast::<IncompleteTerminalDrain>()
            .expect("the exact prefix travels with the stop"),
    };
    assert!(incomplete.backlog, "{incomplete:?}");
    assert_eq!(incomplete.records.len(), LIVE_DISCOVERY_DRAIN_QUANTUM);
    assert_eq!(incomplete.malformed, 0);
    assert_eq!(
        session.dequeues.len(),
        2,
        "the record past the quantum and the sentinel stay queued"
    );
}
/// The generic tick route applies its frame's exact prefix — up to
/// `LIVE_DISCOVERY_FRAME_QUANTA` quanta — and returns; the backlog waits on
/// the ring for the next tick, behind the run loop's duration/signal checks,
/// and is never a batch error.
#[test]
fn the_live_drain_applies_the_quantum_prefix_and_leaves_the_backlog_queued() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    let frame = LIVE_DISCOVERY_FRAME_QUANTA * LIVE_DISCOVERY_DRAIN_QUANTUM;
    session.dequeues.extend(malformed_dequeues(frame + 1));
    session
        .dequeues
        .push_back(Err(anyhow!("dequeued past the frame bound")));
    engine
        .drain_discovery_from(&mut session)
        .expect("a backlog is not a drain failure");
    assert_eq!(engine.intake.malformed_discovery, frame as u64);
    assert_eq!(session.dequeues.len(), 2);
    session.dequeues.pop_back();
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(engine.intake.malformed_discovery, frame as u64 + 1);
    assert!(session.dequeues.is_empty());
}
/// The shallow predicate is the exact deferral contract: a quiet
/// non-pid engine may skip the inventory sweep, while pending work, a
/// refresh request, staged facts, or pid scope always forces the full
/// pass. Pid scope never defers: its per-tick sweep is the generation
/// authority and already cheap.
#[test]
fn shallow_idle_predicate_covers_pending_refresh_staged_and_scope() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    assert!(engine.discovery_shallow_idle());
    engine.retire.pending_retirements.insert(ProcessViewId(7));
    assert!(!engine.discovery_shallow_idle());
    engine.retire.pending_retirements.clear();
    engine.request_refresh(std::process::id(), None);
    assert!(!engine.discovery_shallow_idle());
    engine.refresh_queue.clear_for_test();
    engine.publish.capture_facts.staged = Some(engine.publish.capture_facts.history.clone());
    assert!(!engine.discovery_shallow_idle());
    engine.publish.capture_facts.staged = None;
    engine.inputs.scope = Scope::Pid(std::process::id());
    assert!(!engine.discovery_shallow_idle());
    assert!(engine.loader.pending_loader_scans.is_empty());
    assert!(engine.retire.pending_rejected_keys.is_empty());
    assert!(engine.leader_exit.pending_leader_exit_views.is_empty());
    assert!(engine.expected_exit.expected_target_exit_pending.is_none());
    assert!(engine.retire.ready_expected_removals.is_empty());
    assert!(engine.intake.pending_discovery_records.is_empty());
}

/// Loader events are never delayed by shallow frames: a ring with
/// records upgrades to the full pass and applies them same-frame.
#[test]
fn shallow_drain_applies_ring_records_like_a_full_pass() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(3));
    assert!(
        !engine
            .drain_discovery_shallow_from(&mut session, false)
            .expect("records upgrade, never fail")
    );
    assert_eq!(engine.intake.malformed_discovery, 3);
    assert!(session.dequeues.is_empty());
}

/// A quiet frame applies nothing and changes nothing: no plan change,
/// no counter movement, no queued work.
#[test]
fn shallow_drain_skips_quiet_frames_without_side_effects() {
    let (mut engine, _dir) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    assert!(
        !engine
            .drain_discovery_shallow_from(&mut session, false)
            .unwrap()
    );
    assert!(
        !engine
            .drain_discovery_shallow_from(&mut session, true)
            .expect("a forced full pass over quiet state still applies nothing")
    );
    assert_eq!(engine.intake.malformed_discovery, 0);
    assert!(engine.intake.pending_discovery_records.is_empty());
    assert!(engine.retire.pending_retirements.is_empty());
}

#[test]
fn terminal_drain_consumes_all_discovery_quanta_and_refreshes_counters() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.counters.loader_hits = 7;
    session.dequeues.extend(
        (0..=LIVE_DISCOVERY_DRAIN_QUANTUM)
            .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed))),
    );
    session.dequeues.push_back(Ok(None));
    assert!(!engine.drain_discovery_terminal_from(&mut session).unwrap());
    assert_eq!(
        engine.malformed_discovery_for_test(),
        LIVE_DISCOVERY_DRAIN_QUANTUM as u64 + 1
    );
    assert_eq!(
        engine.capture_facts().discovery_truncated,
        LIVE_DISCOVERY_DRAIN_QUANTUM as u64 + 1
    );
    assert_eq!(engine.loader_discovery().hits, 7);
    assert_eq!(
        session.counter_reads(),
        2,
        "each applied quantum refreshes counters"
    );
    assert!(
        session.dequeues.is_empty(),
        "the terminating empty read is consumed"
    );
}

#[test]
fn terminal_drain_never_attaches_a_late_valid_export() {
    let (view, _maps, record) = self_export_fixture(ProcessViewId(0));
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut session = ScriptedSession::default();
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Record(record))),
        Ok(None),
    ]);
    engine
        .drain_discovery_terminal_from(&mut session)
        .expect("a valid late record is accounted without post-detach attach");
    assert!(session.attached_slots.is_empty());
    assert!(session.dynamic_attach_calls.is_empty());
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| !engine.publish.plan.is_active(slot.index)),
        "terminal discovery must not admit active targets"
    );
    assert!(session.dequeues.is_empty());
}

#[test]
fn bounded_terminal_drain_rejects_late_export_and_leaves_one_quantum_backlog() {
    let (view, _maps, record) = self_export_fixture(ProcessViewId(0));
    let mut engine = Engine::empty();
    engine.view_table.ids.set_next(1);
    engine.view_table.views.push(view);
    engine.budget = CaptureWorkBudget::new(ScanLimits {
        per_object_bytes: u64::MAX,
        total_bytes: u64::MAX,
    });
    let mut session = ScriptedSession::default();
    session
        .dequeues
        .push_back(Ok(Some(crate::events::DiscoveryItem::Record(record))));
    session.dequeues.extend(
        (0..LIVE_DISCOVERY_DRAIN_QUANTUM)
            .map(|_| Ok(Some(crate::events::DiscoveryItem::Malformed))),
    );
    engine
        .drain_discovery_terminal_bounded_from(&mut session)
        .expect("a bounded terminal drain keeps its unread backlog");
    assert!(session.attached_slots.is_empty());
    assert!(session.dynamic_attach_calls.is_empty());
    assert!(
        engine
            .publish.plan
            .slots
            .iter()
            .all(|slot| !engine.publish.plan.is_active(slot.index)),
        "detach-failure discovery must not admit active targets"
    );
    assert_eq!(
        session.dequeues.len(),
        1,
        "only the record beyond the bounded quantum remains queued"
    );
    assert_eq!(
        engine.malformed_discovery_for_test(),
        (LIVE_DISCOVERY_DRAIN_QUANTUM - 1) as u64
    );
}

#[test]
fn terminal_drain_applies_a_consumed_prefix_before_reporting_dequeue_failure() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Malformed)),
        Ok(Some(crate::events::DiscoveryItem::Malformed)),
        Err(anyhow!("scripted terminal dequeue failed")),
    ]);
    let error = engine
        .drain_discovery_terminal_from(&mut session)
        .unwrap_err();
    assert_eq!(error.to_string(), "scripted terminal dequeue failed");
    assert_eq!(engine.malformed_discovery_for_test(), 2);
    assert_eq!(engine.capture_facts().discovery_truncated, 2);
    assert!(session.dequeues.is_empty());
}

#[test]
fn bounded_terminal_drain_applies_a_consumed_prefix_before_dequeue_failure() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session.dequeues.extend([
        Ok(Some(crate::events::DiscoveryItem::Malformed)),
        Err(anyhow!("scripted bounded terminal dequeue failed")),
    ]);
    let error = engine
        .drain_discovery_terminal_bounded_from(&mut session)
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "scripted bounded terminal dequeue failed"
    );
    assert_eq!(engine.malformed_discovery_for_test(), 1);
    assert_eq!(engine.capture_facts().discovery_truncated, 1);
    assert!(session.dequeues.is_empty());
}

#[test]
fn a_real_dequeue_failure_gaps_the_generic_route_with_its_prefix() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    session
        .dequeues
        .push_back(Err(anyhow!("scripted ring read failed")));
    // Never-stop: the generic route applies the (here empty) prefix,
    // records a transport gap, and continues instead of aborting.
    let changed = engine
        .drain_discovery_from(&mut session)
        .expect("transport failure gaps the generic route");
    assert!(!changed);
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.reason.starts_with("discovery transport unavailable")),
        "{:?}",
        engine.publish.counters.object_skips
    );
}

/// Every dequeue is capture-wide work, charged at the sink the records
/// enter so the one work ceiling counts ring traffic too. The budget has
/// no unit accessor and `DEFAULT_WORK_CEILING` is private to scan.rs, so
/// the charge is observed exactly through the ceiling itself.
#[test]
fn dequeued_discovery_work_is_charged_to_the_capture_budget() {
    const WORK_CEILING: u64 = 16 * 1024 * 1024;
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    assert!(engine.budget.charge(WORK_CEILING - 3));
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(3));
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(
        !engine.budget.charge(1),
        "three dequeues must have consumed the last three work units"
    );
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    assert!(engine.budget.charge(WORK_CEILING - 4));
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(3));
    engine.drain_discovery_from(&mut session).unwrap();
    assert!(engine.budget.charge(1), "exactly one unit per dequeue");
    assert!(!engine.budget.charge(1));
}

/// Past the ceiling the records are already off the ring, so they are
/// still applied — dropping them would be silent loss — and the stop the
/// refused charge latches is published as a named counted gap. The next
/// batch renews the interval with a fresh allowance instead of stalling
/// (controller ruling 11:38: no capture-lifetime sticky work ceiling).
#[test]
fn a_drain_past_the_work_ceiling_still_applies_the_dequeued_records() {
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    assert!(engine.budget.charge(16 * 1024 * 1024));
    let mut session = ScriptedSession::default();
    session.dequeues.extend(malformed_dequeues(2));
    engine.drain_discovery_from(&mut session).unwrap();
    session.dequeues.extend(malformed_dequeues(1));
    engine.drain_discovery_from(&mut session).unwrap();
    assert_eq!(
        engine.intake.malformed_discovery, 3,
        "dequeued records are never dropped"
    );
    assert!(
        engine.budget.charge(1),
        "the tripped interval renewed with a fresh allowance"
    );
    assert_eq!(
        engine.budget.pass_owner_ref().interval_exhaustions(),
        1,
        "one tripped interval counted"
    );
    assert!(
        engine.publish.counters.object_skips.iter().any(|skip| {
            skip.subject == "live discovery drain"
                && skip.reason == crate::discovery::scan::WORK_CEILING_REASON
        }),
        "the tripped interval filed its named counted gap: {:?}",
        engine.publish.counters.object_skips
    );
}

/// Task 11 fix round 3 (writer A1 follow-ups 1 and 2). A1's drain quantum
/// returns to the caller at this sink, so the sink is where the live
/// collector path polls the clock: a batch deadline that expired during the
/// drain stops the capture at the quantum boundary instead of one whole
/// batch later. A refused charge is published there exactly once, under
/// whichever ceiling actually stopped it — the work ceiling and the
/// deadline are never labelled as each other.
#[test]
fn a_drained_quantum_polls_the_batch_deadline_and_publishes_its_own_stop() {
    let drain_skip = |engine: &Engine| -> Vec<Skipped> {
        engine
            .publish.counters
            .object_skips
            .iter()
            .filter(|skip| skip.subject == "live discovery drain")
            .cloned()
            .collect()
    };
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(
            &mut session,
            Vec::new(),
            2,
            true,
            false,
            &mut collect,
            Some(0),
        )
        .unwrap();
    assert_eq!(
        drain_skip(&engine),
        vec![Skipped {
            subject: "live discovery drain".into(),
            reason: SCAN_DEADLINE_REASON.into(),
        }],
        "an expired batch deadline stops the drain at its quantum, once"
    );
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    assert!(engine.budget.charge(16 * 1024 * 1024));
    let mut session = ScriptedSession::default();
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(&mut session, Vec::new(), 2, true, false, &mut collect, None)
        .unwrap();
    assert_eq!(
        drain_skip(&engine),
        vec![Skipped {
            subject: "live discovery drain".into(),
            reason: WORK_CEILING_REASON.into(),
        }],
        "a refused charge is the work ceiling, never mislabelled as the deadline"
    );
    // An ordinary drain inside its deadline publishes nothing at all.
    let (mut engine, _scope) = engine_over_cgroup_naming(&[]);
    let mut session = ScriptedSession::default();
    let mut collect = Engine::collect_discovery_records;
    engine
        .apply_discovery_batch_with(
            &mut session,
            Vec::new(),
            2,
            true,
            false,
            &mut collect,
            Some(u64::MAX),
        )
        .unwrap();
    assert!(drain_skip(&engine).is_empty());
}

#[test]
fn owned_session_prearms_while_exclusively_borrowing_the_unreleased_child() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let owned_entry = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::start_owned_session",
    );
    assert!(owned_entry.contains("child: &mut OwnedChild"));
    let route = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::start_session_with",
    );
    assert!(route.contains("arm_owned_loader_before_release("));
    assert!(!route.contains("child.release()"));
    assert!(source.contains("child.revalidate_after_exec()"));
    let prearm = route.find("self.arm_owned_loader_before_release(").unwrap();
    let exports = route.find("self.attach_initial_exports(").unwrap();
    let coverage = route.find("self.mark_owned_selection_pending(").unwrap();
    let ready = route.rfind("Ok(session)").unwrap();
    assert!(prearm < exports && exports < coverage && coverage < ready);
    assert!(route.contains("if owned_prearmed && let Some(generation)"));
    let owned_run =
        crate::test_support::split_sources::item_body("src/run.rs", "fn run_owned_inner_with_host");
    assert!(
        owned_run.find(".start_owned_session(").unwrap()
            < owned_run.find(".release_until_recorded(").unwrap()
    );
    assert!(!owned_entry.contains("child.release_until("));
    let finish = crate::test_support::split_sources::item_body("src/run.rs", "Owned::finish");
    assert!(
        finish.find("finish_owned_selection_coverage(").unwrap()
            < finish.find("self.coordinator.cleanup(").unwrap()
    );
}

/// Startup T3 retarget of `initial_provider_exports_are_attached_before_session_readiness`:
/// the session now returns before loader arming, so the order pin moves to
/// `complete_initial_arming` (arms, then exports, then the backlog drain)
/// plus both capture loops running the completion after the ready line and
/// before the first tick. Same intent — nothing goes live unarmed — across
/// the new boundary.
#[test]
fn initial_provider_exports_are_attached_after_ready_before_first_tick() {
    let completion = crate::test_support::split_sources::item_body(
        "src/discovery/engine.rs",
        "Engine::complete_initial_arming",
    );
    let mut pos = 0;
    for marker in [
        "self.arm_initial_views(",
        "self.attach_initial_exports(",
        "self.process_discovery_records(",
    ] {
        let at = completion[pos..]
            .find(marker)
            .unwrap_or_else(|| panic!("completion lacks {marker}"));
        pos += at + marker.len();
    }
    let profile = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_profile");
    let trace = crate::test_support::split_sources::item_body("src/run.rs", "fn capture_trace");
    for (name, body) in [("profile", profile), ("trace", trace)] {
        let mut pos = 0;
        for marker in [
            "capture_ready_line(",
            "complete_initial_arming(",
            "capture_tick_with(",
        ] {
            let at = body[pos..]
                .find(marker)
                .unwrap_or_else(|| panic!("{name} loop lacks {marker}"));
            pos += at + marker.len();
        }
    }
}
fn prepared_loader_registry() -> (LoaderRegistry, LoaderContextId) {
    use scopekit_elf::SymbolFact;
    let mut registry = LoaderRegistry::default();
    let prepared = registry
        .preflight(LoaderContextSpec {
            view: ProcessViewId(3),
            loader: PinnedObjectId(9),
            mapping: None,
            hook: SymbolFact {
                virtual_address: 0x2100,
                file_offset: 0x2100,
            },
            state_address: None,
        })
        .unwrap();
    let context = registry.prepare(prepared).unwrap();
    (registry, context)
}

#[test]
fn prearm_mark_attached_failure_retires_and_drains_before_reporting() {
    let (mut registry, context) = prepared_loader_registry();
    let order = std::cell::RefCell::new(vec!["detach"]);
    let mut errors = vec!["loader registry mark-attached failed".to_string()];
    let drained =
        begin_owned_prearm_retirement_with(&mut registry, context, false, &mut errors, || {
            order.borrow_mut().push("drain");
            Ok("accounted")
        });
    assert_eq!(*order.borrow(), ["detach", "drain"]);
    assert_eq!(drained, Some("accounted"));
    assert!(registry.is_tombstoned(context));
    assert!(errors.iter().any(|error| error.contains("mark-attached")));
}

#[test]
fn prearm_detach_failure_still_drains_and_remains_lifecycle_fatal() {
    let (mut registry, context) = prepared_loader_registry();
    registry.mark_attached(context).unwrap();
    let mut errors = vec!["dynamic loader detach failed".to_string()];
    let drained =
        begin_owned_prearm_retirement_with(&mut registry, context, true, &mut errors, || {
            Ok("accounted")
        });
    assert_eq!(drained, Some("accounted"));
    assert!(registry.is_tombstoned(context));
    assert!(errors.iter().any(|error| error.contains("detach failed")));
}

#[test]
fn typed_prearm_attach_unavailability_is_the_only_fallback() {
    use crate::attach::DynamicLoaderAttachFailure;
    assert!(matches!(
        classify_owned_prearm_attach(GenerationMutation::Committed(Err(
            DynamicLoaderAttachFailure::KernelUnavailable(anyhow!(
                "kernel loader attach unavailable"
            ))
        ))),
        OwnedPrearmAttachDisposition::Unavailable { .. }
    ));
    for failure in [
        DynamicLoaderAttachFailure::Provenance(anyhow!("pinned identity changed")),
        DynamicLoaderAttachFailure::Registry(anyhow!("attach path unavailable")),
        DynamicLoaderAttachFailure::ProgramMissing,
        DynamicLoaderAttachFailure::ProgramType(anyhow!("wrong Aya program type")),
        DynamicLoaderAttachFailure::InvalidPid,
    ] {
        assert!(matches!(
            classify_owned_prearm_attach(GenerationMutation::Committed(Err(failure))),
            OwnedPrearmAttachDisposition::Lifecycle {
                producer_exists: false,
                ..
            }
        ));
    }
    assert!(matches!(
        classify_owned_prearm_attach(GenerationMutation::PrecheckFailed),
        OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: false,
            ..
        }
    ));
    assert!(matches!(
        classify_owned_prearm_attach(GenerationMutation::PostcheckFailed(Ok(true))),
        OwnedPrearmAttachDisposition::Lifecycle {
            producer_exists: true,
            ..
        }
    ));
}
