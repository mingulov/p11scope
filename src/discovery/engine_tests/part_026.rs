
/// Other parallel tests legitimately keep a provider mapped after unlinking its
/// pathname. Manifest acquisition must not inspect that test worker's maps.
#[test]
fn lifecycle_manifest_acquisition_ignores_an_unrelated_deleted_mapping() {
    const TEST: &str = "discovery::engine::tests::lifecycle_manifest_acquisition_ignores_an_unrelated_deleted_mapping";
    if !crate::test_support::isolation::enter(TEST, "e07-unrelated-deleted-mapping") {
        return;
    }
    let unrelated = E07Provider::dlopen();
    std::fs::remove_file(&unrelated.path).unwrap();
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    assert!(
        maps.lines()
            .any(|line| line.contains(unrelated.path.to_str().unwrap())
                && line.ends_with(" (deleted)")),
        "the interfering mapping must actually remain present"
    );

    let fixture = DiscoveryLifecycleFixture::start();
    let manifest: Manifest =
        serde_json::from_slice(&std::fs::read(&fixture.manifest).unwrap()).unwrap();
    assert_eq!(manifest.module_path, fixture.provider.to_str().unwrap());
    assert!(
        manifest
            .provenance_objects
            .iter()
            .all(|object| object.path != unrelated.path.to_str().unwrap()),
        "a foreign test worker's mapping is not fixture provenance"
    );
}

/// Plan Task 8 Step 1 checkbox 8, deferred to Step 2 because it needs the
/// crate-private `DiscoveryItem`/record path: strategy, timing, and
/// capture counts deduplicate the exact internal
/// `{process generation, optional bound tuple}` once, while `hits` and
/// `state_read_failures` come only from their BPF counters and never from
/// received-record counts.
#[test]
fn loader_counts_deduplicate_one_context_and_take_hits_only_from_bpf_counters() {
    let view = ProcessViewId::for_test(3);
    let mut engine = Engine::empty();

    // Same context, recorded on every tick of a live capture: one context,
    // one strategy count, one timing count, one capture count.
    for _ in 0..5 {
        engine.record_loader_arm(view, true);
    }
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.unavailable, 1);
    assert_eq!(aggregate.initial_set_timing.none, 1);
    assert_eq!(aggregate.initial_set_capture.none, 1);
    assert_eq!(aggregate.initial_set_capture.eligible, 0);
    assert_eq!(aggregate.dlopen_timing, render::LoaderTiming::default());

    // A second exact process generation is a second context.
    engine.record_loader_arm(ProcessViewId::for_test(4), false);
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.unavailable, 2);
    assert_eq!(aggregate.dlopen_timing.none, 1);
    assert_eq!(
        aggregate.initial_set_capture.none, 1,
        "an ordinary dlopen context is not a second initial-set capture"
    );

    // Records are not counts. Dispatching loader records moves neither
    // `hits` nor `state_read_failures`; only the BPF producer counters do.
    engine.loader.loader_records_accepted = 9;
    assert_eq!(engine.loader_discovery().hits, 0);
    assert_eq!(engine.loader_discovery().state_read_failures, 0);
    engine.publish.counter_snapshot.loader_hits = 7;
    engine.publish.counter_snapshot.loader_state_read_failures = 2;
    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.hits, 7);
    assert_eq!(aggregate.state_read_failures, 2);
    assert_eq!(
        aggregate.strategies.unavailable, 2,
        "a producer counter is not a classification"
    );

    // `capture_facts()` publishes the BPF-owned discovery losses verbatim
    // and derives the truncation accumulator, never a second copy of the
    // loader state-read counter.
    engine.publish.counter_snapshot.ring_loss = 4;
    engine.publish.counter_snapshot.export_state_failures = 5;
    engine.publish.counter_snapshot.export_bounded_read_failures = 6;
    engine.intake.discovery_truncated = 1;
    engine.intake.malformed_discovery = 2;
    let facts = engine.capture_facts();
    assert_eq!(facts.discovery_losses(), [4, 5, 6, 3]);
    assert_eq!(
        facts.attach_gap_ms(),
        None,
        "an unmeasured gap is never zero"
    );
}

#[test]
fn loader_counts_deduplicate_replaced_context_by_stable_bound_tuple() {
    use scopekit_elf::SymbolFact;

    let view = ProcessViewId::for_test(5);
    let module = overlay_module(overlay_key(105));
    let mut pins = overlay_pins(&[(module.key, OVERLAY_SHA, 1)]);
    own_all_raws(&mut pins);
    let loader = pins
        .id_for_scanned(&module, module.key, &module.path)
        .unwrap();
    let mut engine = Engine::empty();
    engine.publish.pinned = pins;
    let spec = LoaderContextSpec {
        view,
        loader,
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };

    let first = engine.loader_registry.preflight(spec.clone()).unwrap();
    let first = engine.loader_registry.prepare(first).unwrap();
    engine.loader_registry.mark_attached(first).unwrap();
    engine.record_loader_arm(view, false);
    engine.loader_registry.tombstone(first).unwrap();
    engine.loader_registry.remove(first).unwrap();

    let replacement = engine.loader_registry.preflight(spec.clone()).unwrap();
    let replacement = engine.loader_registry.prepare(replacement).unwrap();
    engine.loader_registry.mark_attached(replacement).unwrap();
    engine.record_loader_arm(view, false);

    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.debug_state_every_hit, 1);
    assert_eq!(aggregate.dlopen_timing.unproven, 1);
    assert_eq!(
        aggregate.initial_set_timing,
        render::LoaderTiming::default()
    );
    assert_eq!(
        aggregate.initial_set_capture,
        render::InitialSetCapture::default()
    );

    engine.loader_registry.tombstone(replacement).unwrap();
    engine.loader_registry.remove(replacement).unwrap();
    let initial_set = engine.loader_registry.preflight(spec).unwrap();
    let initial_set = engine.loader_registry.prepare(initial_set).unwrap();
    engine.loader_registry.mark_attached(initial_set).unwrap();
    engine.record_loader_arm(view, true);

    let aggregate = engine.loader_discovery();
    assert_eq!(aggregate.strategies.debug_state_every_hit, 2);
    assert_eq!(aggregate.dlopen_timing.unproven, 1);
    assert_eq!(aggregate.initial_set_timing.unproven, 1);
    assert_eq!(aggregate.initial_set_capture.none, 1);
}
/// fix5 contract: a bind replaces its view's stale `Unbound` entry — the
/// aggregate counts contexts, not attempts, so a view that came to own a
/// live loader context is not also unavailable. The unkeyed disclosure
/// (the skip) and the replacement counting below are unchanged.
#[test]
fn loader_counts_distinguish_unbound_and_unkeyed_contexts() {
    use scopekit_elf::SymbolFact;

    let view = ProcessViewId::for_test(6);
    let mut engine = Engine::empty();
    engine.record_loader_arm(view, false);
    let spec = LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000,
            end: 0x5000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: scopekit_procfs::maps::Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib/ld.so".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    let first = engine.loader_registry.preflight(spec.clone()).unwrap();
    let first = engine.loader_registry.prepare(first).unwrap();
    engine.loader_registry.mark_attached(first).unwrap();
    engine.record_loader_arm(view, false);
    engine.record_loader_arm(view, false);

    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 0,
        "the bind replaced the stale unbound entry"
    );
    assert_eq!(aggregate.strategies.debug_state_every_hit, 1);
    assert_eq!(aggregate.dlopen_timing.unproven, 1);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
    assert_eq!(
        render::capture_skipped_out(&engine.publish.counters.object_skips[0]).reason,
        "discovery unavailable"
    );

    engine.loader_registry.tombstone(first).unwrap();
    engine.loader_registry.remove(first).unwrap();
    let replacement = engine.loader_registry.preflight(spec).unwrap();
    let replacement = engine.loader_registry.prepare(replacement).unwrap();
    engine.loader_registry.mark_attached(replacement).unwrap();
    engine.record_loader_arm(view, false);

    let aggregate = engine.loader_discovery();
    assert_eq!(
        aggregate.strategies.unavailable, 0,
        "the replacement bind keeps the stale unbound entry cleared"
    );
    assert_eq!(aggregate.strategies.debug_state_every_hit, 2);
    assert_eq!(aggregate.dlopen_timing.unproven, 2);
    assert_eq!(engine.publish.counters.object_skips.len(), 1);
}
/// Plan Task 8 Step 2: a named target's expected exit is what ends the
/// capture the ordinary way, with no interrupt and no `--duration`. A
/// cgroup capture never reaches that state when one member exits — it
/// stops only by its normal capture policy — and the asymmetry lives in
/// exactly one place: only `Scope::Pid` arms the pending marker.
#[test]
fn only_a_named_targets_expected_exit_finishes_the_capture() {
    let view = ProcessViewId::for_test(21);

    let mut named = Engine::empty();
    named.inputs.scope = Scope::Pid(1);
    assert!(!named.expected_target_exit(), "nothing has exited yet");
    named.arm_expected_target_exit(view);
    named.finalize_expected_target_exit();
    assert!(
        named.expected_target_exit(),
        "a named target's expected exit must end the capture"
    );

    let mut cgroup = Engine::empty();
    let cgroup_dir = tempfile::tempdir().expect("a scope directory");
    cgroup.inputs.scope = crate::scope::cgroup(cgroup_dir.path()).expect("open scope directory");
    cgroup.arm_expected_target_exit(view);
    cgroup.finalize_expected_target_exit();
    assert!(
        !cgroup.expected_target_exit(),
        "one cgroup member exiting must not end a cgroup capture"
    );
}
/// Settlement deliberately reaps the named PID-scope target before the
/// terminal pass: the mark keeps that pass from bailing on the empty
/// scope instead of sealing the report. Other scopes never name one
/// generation, so the mark stays unset there.
#[test]
fn owned_target_reap_marks_expected_exit_in_pid_scope_only() {
    let mut named = Engine::empty();
    named.inputs.scope = Scope::Pid(1);
    assert!(!named.expected_target_exit(), "nothing has exited yet");
    named.note_owned_target_reaped();
    assert!(
        named.expected_target_exit(),
        "a reaped named target must read as an expected exit"
    );

    let mut system = Engine::empty();
    system.inputs.scope = Scope::System;
    system.note_owned_target_reaped();
    assert!(
        !system.expected_target_exit(),
        "system scope names no generation to expect"
    );

    let mut cgroup = Engine::empty();
    let cgroup_dir = tempfile::tempdir().expect("a scope directory");
    cgroup.inputs.scope = crate::scope::cgroup(cgroup_dir.path()).expect("open scope directory");
    cgroup.note_owned_target_reaped();
    assert!(
        !cgroup.expected_target_exit(),
        "one cgroup member exiting must not end a cgroup capture"
    );
}
#[test]
fn expected_target_exit_completes_only_after_conservative_cleanup() {
    let view = ProcessViewId::for_test(17);
    let mut engine = Engine::empty();
    engine.inputs.scope = Scope::Pid(1);
    engine.expected_exit.expected_target_exit_pending = Some(view);
    engine.retire.pending_retirements.insert(view);

    engine.finalize_expected_target_exit();
    assert!(!engine.expected_exit.expected_target_exit);
    assert_eq!(engine.expected_exit.expected_target_exit_pending, Some(view));

    engine.retire.pending_retirements.clear();
    let owner = LoaderContextId::from_case_id(1);
    let journal = TerminalJournal {
        owner,
        dispatch_started: false,
        retry_used: false,
    };
    let batch = TerminalBatch::empty(TerminalAuthority {
        owner,
        exports: Vec::new(),
    });

    // Every terminal-journal state blocks finalization on its own: an
    // undispatched batch, a started journal with no batch, and both.
    for (pending_journal, pending_batch) in [
        (Some(journal), None),
        (
            None,
            Some(TerminalBatch::empty(TerminalAuthority {
                owner,
                exports: Vec::new(),
            })),
        ),
        (Some(journal), Some(batch)),
        (
            Some(TerminalJournal {
                dispatch_started: true,
                ..journal
            }),
            None,
        ),
    ] {
        engine.terminal.terminal_journal = pending_journal;
        engine.terminal.terminal_batch = pending_batch;
        engine.finalize_expected_target_exit();
        assert!(
            !engine.expected_exit.expected_target_exit,
            "a pending terminal lifecycle state cannot prove expected exit"
        );
        assert_eq!(engine.expected_exit.expected_target_exit_pending, Some(view));
    }

    engine.terminal.terminal_batch = None;
    engine.terminal.terminal_journal = None;
    engine.finalize_expected_target_exit();
    assert!(engine.expected_exit.expected_target_exit);
    assert_eq!(engine.expected_exit.expected_target_exit_pending, None);
}
/// The tombstoned registry context a real terminal drain leaves behind is
/// carried through detach and return: finalization stays blocked until the
/// continuation removes it.
#[test]
fn a_real_terminal_drain_blocks_expected_exit_until_its_journal_clears() {
    let mut child = SystemScopeChildGuard::new(
        std::process::Command::new("sleep")
            .arg("600")
            .die_with_parent()
            .spawn()
            .unwrap(),
    );
    let pid = child.pid();
    let (mut engine, owner) = Engine::retiring_loader_context(pid);
    let view = engine.view_table.views[0].id();
    let mut session = ScriptedSession::with_records([], 16);
    session.detach_exports = vec![terminal_export()];
    start_failed_terminal_drain(&mut engine, &mut session, owner);
    // The original exits while the real terminal journal is retained. Use
    // the exit transition: a still-live EXEC refresh correctly owes a rescan.
    child.reap().unwrap();
    assert!(engine.view_table.views[0].original_exited().unwrap());
    engine.queue_retirement(
        view,
        RetirementCause::ExpectedRemoval,
        &mut PendingViewRetirements::new(),
    );

    let retained = std::mem::take(&mut engine.view_table.views);
    let intents = std::mem::take(&mut engine.retire.retirement_intents);
    engine.expected_exit.expected_target_exit_pending = Some(view);
    engine.finalize_expected_target_exit();

    assert!(
        !engine.expected_exit.expected_target_exit,
        "a tombstoned context with an undispatched batch is not a clean exit"
    );
    assert_eq!(
        engine.loader_context_state_for_test(owner),
        Some("tombstoned")
    );

    engine.view_table.views = retained;
    engine.retire.retirement_intents = intents;
    apply_ordinary_batch(&mut engine, &mut session, Vec::new()).unwrap();

    assert!(engine.terminal.terminal_journal.is_none());
    assert!(engine.loader_registry.context(owner).is_none());
    assert!(engine.view_table.views.is_empty());
    assert!(engine.retire.retirement_intents.is_empty());
    assert!(engine.retire.pending_retirements.is_empty());
    assert!(!engine.refresh_queue.contains_key(&pid));
    engine.finalize_expected_target_exit();
    assert!(engine.expected_exit.expected_target_exit);
}
#[test]
fn delayed_pre_admission_exec_cannot_refresh_a_reused_pid() {
    let view = ProcessView::open(ProcessViewId::for_test(16), std::process::id()).unwrap();
    let mut delayed: DiscoveryRecord = unsafe { std::mem::zeroed() };
    delayed.kind = DISCOVERY_KIND_EXEC;
    delayed.pid_tgid = u64::from(view.pid()) << 32;
    delayed.hook_ts_ns = view.admitted_ns().saturating_sub(1);
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut pending = PendingViewRetirements::new();

    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &delayed, &mut pending);

    assert!(pending.is_empty());
    assert!(!engine.refresh_queue.contains_key(&std::process::id()));
}

#[test]
fn only_complete_cgroup_enumeration_authorizes_absence() {
    assert_eq!(
        inventory_retirement_cause(true, true, false, false),
        Some((RetirementCause::ExpectedRemoval, true))
    );
    assert_eq!(
        inventory_retirement_cause(false, true, false, false),
        Some((RetirementCause::ExpectedRemoval, true)),
        "authoritative absence proves clean departure even after the process exited"
    );
    assert_eq!(
        inventory_retirement_cause(true, false, false, false),
        None,
        "unreadable or truncated membership cannot prove departure"
    );
    assert_eq!(
        inventory_retirement_cause(false, false, false, false),
        Some((RetirementCause::GenerationLost, false)),
        "an independently stale retained pin remains genuine loss"
    );
    assert_eq!(
        inventory_retirement_cause(true, false, true, true),
        Some((RetirementCause::ExecRefresh, false))
    );
}

#[test]
fn cgroup_departure_is_journaled_before_fallible_retirement() {
    let view = ProcessView::open(ProcessViewId::for_test(20), std::process::id()).unwrap();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let retirement_views = [ProcessViewId::for_test(20)].into_iter().collect();
    let departed = [ProcessViewId::for_test(20)].into_iter().collect();
    let mut pending = PendingViewRetirements::new();

    engine.queue_inventory_retirements(
        &retirement_views,
        &BTreeSet::new(),
        &departed,
        &mut pending,
    );

    assert_eq!(
        engine.retire.retirement_intents.get(&ProcessViewId::for_test(20)),
        Some(&RetirementCause::ExpectedRemoval)
    );
    assert!(engine.retire.ready_expected_removals.contains(&ProcessViewId::for_test(20)));
    assert!(!engine.refresh_queue.contains_key(&std::process::id()));
    pending.clear();
    assert_eq!(
        engine.retire.retirement_intents.get(&ProcessViewId::for_test(20)),
        Some(&RetirementCause::ExpectedRemoval),
        "an unconsumed drain retry keeps the selected exact view"
    );
}

#[test]
fn cgroup_walk_does_not_silently_drop_directory_entry_errors() {
    let source = crate::test_support::split_sources::read("src/discovery/engine.rs");
    let walk = source
        .split_once("fn scope_pids(")
        .unwrap()
        .1
        .split_once("fn scope_label(")
        .unwrap()
        .0;

    assert!(!walk.contains("entries.flatten()"));
    assert!(!walk.contains("file_type().is_ok_and"));
    assert!(walk.contains("membership absence is not authoritative"));
}

#[test]
fn retirement_intent_is_persistent_and_recorded_loss_is_sticky() {
    let view = ProcessView::open(ProcessViewId::for_test(15), std::process::id()).unwrap();
    let mut engine = lifecycle_discovered(vec![view]);
    let mut pending = PendingViewRetirements::new();

    engine.queue_retirement(
        ProcessViewId::for_test(15),
        RetirementCause::ExecRefresh,
        &mut pending,
    );
    engine.queue_retirement(
        ProcessViewId::for_test(15),
        RetirementCause::ExpectedRemoval,
        &mut pending,
    );
    // E17 midfinal correction: a loss report for this live view is
    // declined (the pin re-reads Current), so it neither records nor
    // merges — the ExpectedRemoval intent persists untouched.
    engine.queue_retirement(
        ProcessViewId::for_test(15),
        RetirementCause::GenerationLost,
        &mut pending,
    );

    assert_eq!(
        engine.retire.retirement_intents.get(&ProcessViewId::for_test(15)),
        Some(&RetirementCause::ExpectedRemoval)
    );
    assert_eq!(
        pending.get(&ProcessViewId::for_test(15)),
        Some(&RetirementCause::ExpectedRemoval)
    );
    assert!(
        engine
            .publish.counters
            .object_skips
            .iter()
            .any(|skip| skip.subject == "live discovery generation"
                && skip.reason.contains("contradicted or unprovable")),
        "the deferral is marked: {:?}",
        engine.publish.counters.object_skips
    );

    // A recorded loss (inserted directly: no queue path records one
    // without positive evidence anymore) stays sticky through later merges.
    engine
        .retire.retirement_intents
        .insert(ProcessViewId::for_test(15), RetirementCause::GenerationLost);
    engine.queue_retirement(
        ProcessViewId::for_test(15),
        RetirementCause::ExpectedRemoval,
        &mut pending,
    );
    assert_eq!(
        engine.retire.retirement_intents.get(&ProcessViewId::for_test(15)),
        Some(&RetirementCause::GenerationLost)
    );
    assert_eq!(
        pending.get(&ProcessViewId::for_test(15)),
        Some(&RetirementCause::GenerationLost)
    );
}

#[test]
fn expected_exit_waits_for_the_original_process_pin() {
    let child = ParkedSleep::spawn_unparked(std::process::Command::new("sleep").arg("600"));

    wait_sleep_child_settled(child.pid());
    let view = ProcessView::open(ProcessViewId::for_test(16), child.pid()).unwrap();
    let mut record: DiscoveryRecord = unsafe { std::mem::zeroed() };
    record.kind = DISCOVERY_KIND_LEADER_EXIT;
    record.pid_tgid = u64::from(child.pid()) << 32;
    record.hook_ts_ns = view.admitted_ns();
    let mut engine = Engine::empty();
    engine.view_table.views.push(view);
    let mut pending = PendingViewRetirements::new();
    engine.dispatch_lifecycle_record(&mut ScriptedSession::default(), &record, &mut pending);

    assert!(
        pending.is_empty(),
        "leader exit awaits generation settlement"
    );
    assert!(
        engine
            .leader_exit.pending_leader_exit_views
            .contains(&ProcessViewId::for_test(16))
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);

    child.close();

    let mut additions_allowed = true;
    let mut closure = PauseClosure::new(true);
    let assessments = engine.leader_exit.pending_leader_exit_views.clone();
    engine.settle_leader_exit_assessments(
        &assessments,
        &mut pending,
        &mut additions_allowed,
        &mut closure,
    );
    assert_eq!(
        pending.get(&ProcessViewId::for_test(16)),
        Some(&RetirementCause::ExpectedRemoval)
    );
    assert_eq!(engine.leader_exit.task_uprobe_link_losses, 0);
    assert!(retirement_ready(RetirementCause::ExpectedRemoval, &engine.view_table.views[0]).unwrap());
}

#[test]
fn apply_outcome_keeps_static_timing_and_generation_loss_ownership() {
    let completed = timing_key(0);
    let failed = timing_key(1);
    let stale = ProcessViewId::for_test(9);
    let mut engine = Engine::empty();
    engine.timings.observe(&completed, 10);
    engine.timings.observe(&failed, 10);
    let outcome = ApplyOutcome {
        disposition: ApplyDisposition::Accepted,
        changed: true,
        stale_views: [stale].into_iter().collect(),
        missing_contexts: Vec::new(),
        static_completions: vec![([completed.clone()].into_iter().collect(), Some(20))],
        static_failures: [failed.clone()].into_iter().collect(),
        static_failure_targets: BTreeSet::new(),
        newly_rejected_keys: BTreeSet::new(),
        selection_authorized: false,
        unpublished_views: BTreeSet::new(),
        left_newcomers: BTreeSet::new(),
        given_back: None,
        published_newcomers: BTreeSet::new(),
        detach_failed: false,
        silent_proven_exit_abort: false,
        left_out: false,
    };

    engine.record_apply_timing(&outcome);

    assert_eq!(engine.timings.gap_ns(&completed), Some(10));
    assert_eq!(engine.timings.gap_ns(&failed), None);
    assert_eq!(outcome.stale_views, [stale].into_iter().collect());
    assert!(outcome.accepted() && outcome.changed);
}

/// One provider module over a real file-backed mapping of `view`. The
/// table is synthetic; the identity, the pin, and the process view are all
/// real, which is what the transaction path is about.
fn provider_module(
    view: &ProcessView,
    mapping: &MapEntry,
    path: &Path,
    offset: u64,
) -> ScannedModule {
    let mut module = mapped_object(view, mapping, path);
    module.decoder_abi = Some(ElfAbi::Lp64);
    module.exports = vec!["C_GetFunctionList".into()];
    module.tables = vec![ScannedTable {
        version: (2, 40),
        walk: "full",
        entries: vec![ScannedEntry {
            name: "C_Initialize",
            object: module.key,
            object_path: module.path.clone(),
            file_offset: offset,
        }],
        null_entries: vec![],
        unpinned: vec![],
        address: 0x7000,
        file_offset: Some(0),
        live_return: false,
        manifest_supported: false,
        extension_impossible: false,
    }];
    module
}

struct LoadedSeedProvider {
    child: std::process::Child,
    peers: Vec<std::process::Child>,
    _dir: tempfile::TempDir,
}

impl Drop for LoadedSeedProvider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for peer in &mut self.peers {
            let _ = peer.kill();
            let _ = peer.wait();
        }
    }
}

impl LoadedSeedProvider {
    fn spawn_peer(&mut self) -> u32 {
        let runner = self._dir.path().join("seed-runner");
        let library = self._dir.path().join("seed-provider.so");
        let (child, ..) = start_seed_provider(&runner, &library);
        let pid = child.id();
        self.peers.push(child);
        pid
    }

    fn respawn_peer(&mut self, pid: u32) -> u32 {
        let position = self
            .peers
            .iter()
            .position(|child| child.id() == pid)
            .unwrap_or_else(|| panic!("respawn target {pid} is not a fixture peer"));
        let mut child = self.peers.remove(position);
        let _ = child.kill();
        let _ = child.wait();
        self.spawn_peer()
    }
}

/// Starts `runner` with `library` and waits until the loader has done its work: a list
/// of mappings read before that can overlap. Also gives where the library begins.
fn start_seed_provider(
    runner: &Path,
    library: &Path,
) -> (std::process::Child, scopekit_procfs::maps::MapEntry, PathBuf) {
    // A program started before this one left its report.
    let ready = runner.with_extension("ready");
    let _ = std::fs::remove_file(&ready);
    let mut child = std::process::Command::new(runner)
        .arg(library)
        .arg(&ready)
        .die_with_parent()
        .spawn()
        .unwrap();
    wait_loaded_seed_peer(&mut child, runner, library, &ready, |_| {});
    let maps = parse_maps(&std::fs::read(format!("/proc/{}/maps", child.id())).unwrap()).unwrap();
    let map_index = MapIndex::new(&maps).expect("nothing is mapped any more");
    let begin = maps
        .iter()
        .find_map(|mapping| match map_index.resolve(mapping.start) {
            Resolved::File {
                path: MappedPath::Usable(path),
                ..
            } if path == library => Some((mapping.clone(), path)),
            _ => None,
        });
    let (mapping, path) = begin.expect("the provider is mapped");
    (child, mapping, path)
}

/// Wait for a seed peer's cooperative READY report: the runner writes
/// it past `dlopen`, so every loader mapping is complete and final (the
/// pause loop never maps again) — no stability inference, no wchan
/// proxy. `ready` is the argv[2] report path, unlinked before spawn.
/// Exits and deadlines fail loudly; afterwards both executable images
/// are verified one-shot.
fn wait_loaded_seed_peer(
    child: &mut std::process::Child,
    runner: &Path,
    library: &Path,
    ready: &Path,
    mut after_probe: impl FnMut(&mut std::process::Child),
) {
    let runner = std::fs::canonicalize(runner).unwrap();
    let library = std::fs::canonicalize(library).unwrap();
    let pid = child.id();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        // The runner flushes the 6-byte report in one write: readers see
        // missing, empty, then exactly READY — never a torn prefix.
        if std::fs::read_to_string(ready).is_ok_and(|report| report == "READY\n") {
            break;
        }
        after_probe(child);
        assert!(
            child.try_wait().unwrap().is_none(),
            "seed peer {pid} exited before reporting READY"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "seed peer {pid} never reported READY"
        );
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    // One-shot sanity: a READY report proves past-dlopen, so both
    // executable images must be present; anything else is a
    // template/runner mismatch, failed loudly.
    let image = std::fs::read_link(format!("/proc/{pid}/exe"));
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap_or_default();
    assert!(
        image.is_ok_and(|image| image == runner)
            && maps_have_executable_image(&maps, &runner)
            && maps_have_executable_image(&maps, &library),
        "seed peer {pid} reported READY without its runner and provider mapped"
    );
}

#[test]
fn loaded_seed_peer_waits_for_exact_runner_and_provider_mapping() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let (fixture, _primary, _module, _pins) = loaded_seed_provider();
    let runner = fixture._dir.path().join("seed-runner");
    let library = fixture._dir.path().join("seed-provider.so");
    // The launcher forwards "$@" through the exec, so the runner still
    // reports READY past its own dlopen (lowercase 'ready' on stdout is
    // the launcher's own pre-exec acknowledgement, a separate channel).
    let ready = fixture._dir.path().join("launcher.ready");
    let _ = std::fs::remove_file(&ready);
    let mut held = crate::discovery::test_subject::OwnedMapper::from_child(
        Command::new("sh")
            .args([
                "-c",
                "printf 'ready\\n'; read -r ignored; exec \"$@\"",
                "seed-pre-exec",
            ])
            .arg(&runner)
            .arg(&library)
            .arg(&ready)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .die_with_parent()
            .spawn()
            .unwrap(),
        std::time::Duration::from_secs(10),
    )
    .unwrap();
    let pid = held.pid();
    let before = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert_ne!(before, runner, "launcher exec'd before release");
    let mut probes = 0;
    wait_loaded_seed_peer(&mut held.0, &runner, &library, &ready, |child| {
        probes += 1;
        if probes == 2 {
            // The first real probe must keep the peer held. Release only on
            // a later readiness opportunity, independent of host scheduling.
            child.stdin.as_mut().unwrap().write_all(b"!\n").unwrap();
            // SAFETY: OwnedMapper acknowledged and stopped this unreaped child.
            assert_eq!(unsafe { libc::kill(child.id() as i32, libc::SIGCONT) }, 0);
        }
    });
    let image = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap();
    assert_eq!(image, runner, "peer readiness accepted launcher {before:?}");
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap();
    assert!(maps_have_executable_image(&maps, &runner));
    assert!(maps_have_executable_image(&maps, &library));
    let view = ProcessView::open(ProcessViewId::for_test(1), pid).unwrap();
    assert!(view.still_the_same());
}

/// A seed peer that can never report fails its wait loudly: with an
/// unwritable report path the runner exits 4 instead of printing READY,
/// and the wait must panic rather than hang or pass vacuously.
#[test]
fn seed_handshake_reports_a_peer_that_cannot_report() {
    let (fixture, _view, _module, _pins) = loaded_seed_provider();
    let runner = fixture._dir.path().join("seed-runner");
    let library = fixture._dir.path().join("seed-provider.so");
    let ready = fixture._dir.path().join("no-such-dir").join("peer.ready");
    // Custody before readiness: the seed runner blocks until killed,
    // so the guard owns it across the loud wait and the assert below
    // (an assert panic used to strand it until the manual tail).
    let mut child = ParkedSleep::spawn_unparked(
        std::process::Command::new(&runner)
            .arg(&library)
            .arg(&ready),
    );
    let loud = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_loaded_seed_peer(child.inner_mut(), &runner, &library, &ready, |_| {});
    }));
    assert!(
        loud.is_err(),
        "an unreported peer must fail the wait loudly"
    );
    drop(child);
}

fn loaded_seed_provider() -> (
    LoadedSeedProvider,
    ProcessView,
    ScannedModule,
    PinnedObjects,
) {
    loaded_seed_provider_with_owned_loader(false)
}

fn loaded_seed_provider_with_owned_loader(
    owned_loader: bool,
) -> (
    LoadedSeedProvider,
    ProcessView,
    ScannedModule,
    PinnedObjects,
) {
    loaded_seed_provider_with_seed_table(owned_loader, false)
}
