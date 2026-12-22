
/// Mechanical custody audit (fix8 ruling, fix11 per-occurrence
/// fail-closed rule, fix12 occurrence-keyed rows, fix14
/// allowlisted transfers): every spawn-constructor occurrence in
/// the lane-touched test files carries its own disposition. A
/// recognized `Command` occurrence constructed inside a guard
/// call is guarded; an inline plain allowlisted literal program
/// is Other; a chain that reaps inline is waited. Anything else
/// with a spawn on its chain is bare and must match exactly one
/// exemption row keyed by occurrence (file, token, enclosing
/// fn). Pure builders, orphan `.spawn()` dots, and malformed
/// calls are splits, pinned exactly with custody evidence. Every
/// `into_inner` release is valid only textually inside the
/// argument list of a call to an allowlisted receiving
/// constructor, else it is unrowable and fails; there are no
/// rows for releases and no nesting exceptions. Every
/// `forget`/`replace`/`swap`/`ManuallyDrop::new` occurrence
/// always needs an ownership row. A bare spawn, transfer, or
/// release fails here naming file:line:column.
///
/// Lane files: the seven `files` entries below, count-asserted. Marker
/// `Drop` proofs live in the round report's marker table (line refs
/// rot; the report is regenerated per round). Each exemption pins
/// file, token, enclosing fn, and reason; retargeted, stale, or
/// doubly-blessing rows fail loudly. The
/// guarded/Other/waited/received counts are pinned: silent lexer
/// regressions fail here instead of passing green-to-green.
#[test]
fn sleep_spawns_hold_a_guard_or_exemption() {
    // (file, token, enclosing fn, reason). A row blesses exactly one
    // occurrence: rows and bare occurrences correspond one to one, so
    // a sibling in the same function or a retarget fails loudly; it
    // never blesses a neighboring spawn.
    const EXEMPT: [(&str, &str, &str, &str); 30] = [
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sh)",
            "spawn",
            "SettledChild::spawn: stdin/stdout are taken and readiness is proven before Self exists; Drop kills+reaps",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "parked_sleep_has_a_stable_full_census",
            "proven-then-adopted by design: the park wait proves, adopt_proven takes custody; the pre-adoption window is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sh)",
            "owned_tree_watch_exec_restarts_the_backoff_streak",
            "READY-proven then adopt_proven takes custody, close() at tail; the pre-adoption window is die_with_parent-bounded",
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            "std::process::Command::new(sh)",
            "workload_fd_deadline_guard_terminates_an_acknowledged_descendant",
            "moved into WorkloadWorker; Drop kills the process group and reaps",
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            "std::process::Command::new(sleep)",
            "grow_native_owners_to_257",
            "moved into the local Reaper; Drop kills+waits every child",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&runner)",
            "spawn_peer",
            "pushed into LoadedSeedProvider.peers (Drop kills+waits); only infallible .id() between",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&runner)",
            "loaded_seed_provider_with_seed_table",
            "moved into LoadedSeedProvider (Drop kills+waits); only infallible moves between",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&runner)",
            "exit_loader_subject",
            "moved into LoadedSeedProvider (Drop kills+waits); only infallible moves between",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(self.dir.path().join(\"tabled-runner\"))",
            "spawn_peer_library",
            "pushed into TabledSeedProvider.peers (Drop kills+waits); only infallible .id() between",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&runner)",
            "loaded_tabled_provider",
            "moved into TabledSeedProvider (Drop kills+waits); only infallible moves between",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&fixtures.mapper)",
            "run_capture",
            "short-lived mapper: runs to completion via wait_with_output; ExitMappingChildrenGuard is backstop",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&fixtures.plain)",
            "run_capture",
            "short-lived plain child: runs to completion via wait_with_output; ExitMappingChildrenGuard is backstop",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&fixtures.threaded)",
            "run_capture",
            "short-lived threaded mapper: runs to completion via wait_with_output; ExitMappingChildrenGuard is backstop",
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            "Command::new(std::env::current_exe().unwrap())",
            "run_workload_worker",
            "moved into WorkloadWorker (Drop kills the process group and reaps); only infallible .id() between",
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            "Command::new(/bin/sleep)",
            "build",
            "pushed into Children (Drop kills+waits); the if/else only selects the spawn, no fallible step",
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            "Command::new(/bin/sleep)",
            "build",
            "pushed into Children (Drop kills+waits); the if/else only selects the spawn, no fallible step",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "exit_mapping_spawn_guards_reap_dropped_children",
            "map-collect into ExitMappingChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "exit_mapping_children_guard_reaps_remainder_after_mid_reap_panic",
            "map-collect into ExitMappingChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "initial_scan_zombie_member_is_silent_like_a_reaped_exit",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "max_scan_pids_bounds_initial_scan_and_refresh",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "zero_cap_refresh_short_circuits_the_sweep_to_empty",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "ordinary_over_cap_refresh_performs_no_maps_sweep",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "reconcile_pass_rereads_maps_rarity_selects_and_advances_cursor",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "reconcile_waiter_outside_slice_settles_within_one_sweep",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "reconcile_quantum_zero_defers_the_whole_slice",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "refresh_newcomer_zombie_is_silent_like_a_reaped_exit",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "refresh_requests_survive_allocation_exhaustion",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "peer_census_alignment_respawns_a_mismatched_peer",
            "pushed directly into LoadedSeedProvider.peers (Drop kills+waits); spawn feeds push in one expression",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(sleep)",
            "newcomer_dead_and_live_arrive_together_dead_silent_live_admitted",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            "std::process::Command::new(&runner)",
            "loaded_twin_provider",
            "moved into LoadedSeedProvider (Drop kills+waits); only infallible moves between",
        ),
    ];
    // Ownership rows (file, token, enclosing fn, reason): every
    // forget/replace/swap/ManuallyDrop occurrence
    // (those never auto-pass). There are NO rows for into_inner
    // releases: received-or-unrowable, decided by the allowlist.
    // Same exact-correspondence rule as EXEMPT.
    const TRANSFER: [(&str, &str, &str, &str); 7] = [
        (
            "src/discovery/engine_tests.rs",
            "forget:self",
            "into_inner",
            "inside into_inner: forgets the emptied shell; the returned child is the single owner",
        ),
        (
            "src/discovery/engine_tests.rs",
            "forget:child",
            "fd_inheritor_dies_with_spawning_thread",
            "non-Child forget: FdInheritor (raw fork struct) deliberately forgotten; reaped in-test via waitpid with SIGKILL-cause proof",
        ),
        (
            "src/discovery/engine_tests.rs",
            "replace:&mut engine.publish.pinned",
            "an_ended_pid_retirement_keeping_a_grouped_slot_deactivates_it",
            "non-custody: PinnedObjects swap; old value moves into the new struct, still owned",
        ),
        (
            "src/discovery/engine_tests.rs",
            "replace:&mut engine.publish.pinned",
            "an_ended_pid_retirement_closes_over_the_disturbed_group_only",
            "non-custody: PinnedObjects swap; old value moves into the new struct, still owned",
        ),
        (
            "src/discovery/engine_tests.rs",
            "replace:&mut engine.publish.pinned",
            "an_ended_pid_retirement_retiring_nothing_keeps_every_grouped_slot",
            "non-custody: PinnedObjects swap; old value moves into the new struct, still owned",
        ),
        (
            "src/discovery/engine_tests.rs",
            "swap:&mut survivor",
            "a_foreign_exit_during_arming_requests_the_newcomer_it_left_unarmed",
            "non-release: swaps two SystemScopeChildGuard owners; both stay owned, nothing dropped",
        ),
        (
            "src/discovery/engine_tests.rs",
            "manuallydrop:first",
            "review_metadata_unmap_releases_omitted_provider_pins_after_memory_rescan",
            "non-Child: provider module struct; the moved-out dir guard keeps its Drop, no double dlclose",
        ),
    ];
    // Each file with its parts, without its child modules: the lane
    // names the children it covers.
    let files = [
        "src/discovery/engine_tests.rs",
        "src/discovery/exit_proof_tests.rs",
        "src/discovery/engine_tests/exe_generation_tail.rs",
        "src/discovery/async_global_tests.rs",
        "src/inventory/cgroup_runtime_tests.rs",
        "src/discovery/test_subject.rs",
        "src/discovery/trace_system_seed_tests.rs",
        "src/discovery/inventory_workload_tests.rs",
    ]
    .map(|name| (name, crate::test_support::split_sources::file_text(name)));
    assert_eq!(files.len(), 8, "the lane touches 8 test files");
    let mut bare: Vec<(String, usize, usize, String)> = Vec::new();
    let mut transfer_bare: Vec<(String, usize, usize, String)> = Vec::new();
    let mut transfer_unrowable: Vec<(String, usize, usize, String)> = Vec::new();
    let mut transfer_defs: Vec<(String, String)> = Vec::new();
    let mut splits: Vec<(String, String)> = Vec::new();
    let mut guarded_total = 0usize;
    let mut guarded_lines: Vec<(String, usize)> = Vec::new();
    let mut split_lines: Vec<(String, usize)> = Vec::new();
    let mut other = 0usize;
    let mut waited = 0usize;
    let mut received: Vec<(String, String)> = Vec::new();
    for (name, source) in files {
        let classes = custody_classify_file(source);
        guarded_total += classes.guarded.len();
        other += classes.other;
        waited += classes.waited;
        for line in classes.guarded {
            guarded_lines.push((name.to_string(), line));
        }
        for (line, col, token) in classes.bare {
            bare.push((name.to_string(), line, col, token));
        }
        for (line, _) in classes.splits {
            splits.push((name.to_string(), custody_enclosing_fn(source, line)));
            split_lines.push((name.to_string(), line));
        }
        let transfers = custody_classify_transfers(source);
        for line in transfers.received {
            received.push((name.to_string(), custody_enclosing_fn(source, line)));
        }
        for (line, col, token) in transfers.bare {
            transfer_bare.push((name.to_string(), line, col, token));
        }
        for line in transfers.defs {
            transfer_defs.push((name.to_string(), custody_enclosing_fn(source, line)));
        }
        for (line, col, token) in transfers.unrowable {
            transfer_unrowable.push((name.to_string(), line, col, token));
        }
    }
    assert_eq!(
        transfer_unrowable,
        [],
        "release outside its receiving expression (unrowable): {transfer_unrowable:?}"
    );
    custody_rows_cover_exactly("bare spawn", &files, &bare, &EXEMPT);
    custody_rows_cover_exactly("bare transfer", &files, &transfer_bare, &TRANSFER);
    // Coverage pins: every guarded/Other/waited occurrence is counted,
    // so a lexer regression that silently drops sites fails here
    // instead of passing green-to-green. Update deliberately with each
    // conversion (bare→guarded moves one unit from the exemption list
    // to the guarded count).
    assert_eq!(guarded_total, 258, "guarded constructor occurrences");
    assert_eq!(other, 55, "Other (allowlisted literal) occurrences");
    assert_eq!(waited, 4, "inline-waited occurrences");
    assert_eq!(
        received,
        [
            (
                "src/discovery/engine_tests.rs".to_string(),
                "parked_sleep_into_inner_transfers_custody_once".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "owned_mapper_rejects_bad_readiness_and_reaps_the_child".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "owned_mapper_bounds_partial_readiness_and_reaps_the_child".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "new".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_finish_pending_graph_retains_actual_view_and_id".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "new".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_session_requires_original_q".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "new".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "new".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_barrier_fences_records_and_assessments".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_native_error_is_contained".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_exec_refresh_is_disposed_once".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_rejection_only_requests_graph".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_unready_intent_is_disposed_once_at_q".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_empty_selection_finishes_without_copy".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "engine_with_ready_graph_intent".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "scanned_module_copy_is_exact".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_wedged_native_poll_reaches_finite_incomplete_stop".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_wedged_owed_cancel_reaches_finite_incomplete_stop".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "collected_graph_reclaim_refusal_retains_and_finishes".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "slot_copy_is_exact".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "facts_two_provider_engine".to_string()
            ),
        ],
        "unexpected received-transfer set: {received:?}"
    );
    // Exactly one release definition exists, at its pinned site.
    assert_eq!(
        transfer_defs,
        [(
            "src/discovery/engine_tests.rs".to_string(),
            "into_inner".to_string()
        )],
        "unexpected release-definition set: {transfer_defs:?}"
    );
    // Each allowlisted constructor is defined where its entry says.
    for (name, file, snippet) in CUSTODY_RECEIVING_CTORS {
        let source = files
            .iter()
            .find(|(entry, _)| *entry == file)
            .unwrap_or_else(|| panic!("allowlist names an unscanned file: {file}"))
            .1;
        let owner = name
            .split("::")
            .next()
            .expect("a constructor names its type");
        let defined = source
            .split_once(&format!("\nimpl {owner} {{\n"))
            .and_then(|(_, rest)| rest.split_once("\n}\n"))
            .is_some_and(|(body, _)| body.contains(snippet));
        assert!(
            defined,
            "allowlist drifted: {name} is not defined in {file}"
        );
    }
    // Split halves (pure builder, orphan spawn, or malformed call):
    // each is pinned exactly, with its custody evidence in
    // SPLIT_GUARDS below. A new split hides a spawn from the program
    // analysis, so the set fails loudly on any change.
    assert_eq!(
        splits,
        [
            (
                "src/discovery/engine_tests.rs".to_string(),
                "spawn_inner".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "spawn_inner".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "spawn_unparked".to_string()
            ),
            (
                "src/discovery/engine_tests.rs".to_string(),
                "refresh_queue_full_consumed_reused_pid_with_dead_view_files_live_loss".to_string()
            ),
            (
                "src/discovery/trace_system_seed_tests.rs".to_string(),
                "command".to_string()
            ),
            (
                "src/discovery/trace_system_seed_tests.rs".to_string(),
                "build".to_string()
            ),
            (
                "src/discovery/trace_system_seed_tests.rs".to_string(),
                "fresh_system_trace_provider_association_alone_cannot_grant_a_name".to_string()
            ),
            (
                "src/discovery/inventory_workload_tests.rs".to_string(),
                "inject_provider_mutation_case".to_string()
            ),
            (
                "src/discovery/inventory_workload_tests.rs".to_string(),
                "inject_provider_mutation_case".to_string()
            ),
        ],
        "unexpected split-half configuration: {splits:?}"
    );
    // Per-split custody needles: (file, enclosing fn, guard statement
    // that must appear within `window` lines below that function's
    // last split, dangerous ops that must not appear between the split
    // and the guard). Pure builders construct no `Child`, so they
    // carry no needle; their spawn halves do.
    const SPLIT_GUARDS: [(&str, &str, &str, usize, &[&str]); 5] = [
        (
            "src/discovery/engine_tests.rs",
            "spawn_inner",
            "child: Some(child),",
            12,
            &[],
        ),
        (
            "src/discovery/engine_tests.rs",
            "spawn_unparked",
            "child: Some(child),",
            6,
            &[],
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            "build",
            "children.0.push(child);",
            25,
            &[
                "ProcessView::open",
                "open_spawned_view",
                "ProviderFixture::ready",
            ],
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            "fresh_system_trace_provider_association_alone_cannot_grant_a_name",
            "capture._children.0.push(child);",
            6,
            &["ProviderFixture::ready", "ProcessView::open"],
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            "inject_provider_mutation_case",
            "ChildReaper(child);",
            8,
            &["wait_for("],
        ),
    ];
    for (file, enclosing, guard, window, forbidden) in SPLIT_GUARDS {
        let source = files
            .iter()
            .find(|(name, _)| *name == file)
            .unwrap_or_else(|| panic!("split guard names an unscanned file: {file}"))
            .1;
        let line = split_lines
            .iter()
            .filter(|(name, line)| name == file && custody_enclosing_fn(source, *line) == enclosing)
            .map(|(_, line)| *line)
            .max()
            .unwrap_or_else(|| panic!("split guard {file}:{enclosing} has no split"));
        let rows: Vec<&str> = source.lines().collect();
        let from = line.min(rows.len());
        let to = (line + window).min(rows.len());
        let position = rows[from..to]
            .iter()
            .position(|row| custody_code_text(row).contains(guard))
            .unwrap_or_else(|| {
                panic!("split {file}:{line} lost its guard {guard:?} within {window} lines")
            });
        for row in &rows[from..from + position] {
            let code = custody_code_text(row);
            for denied in forbidden {
                assert!(
                    !code.contains(denied),
                    "split {file}:{line}: {denied:?} precedes the guard"
                );
            }
        }
    }
    // Spot pins: commented guarded spawns must resolve as guarded. A
    // lexer regression that turns these silent (the site vanishes from
    // every class, green-to-green) fails here naming the fn.
    for name in [
        "conservative_replays_under_churn_never_burn_capacity",
        "named_reserve_ignores_failed_attaches_across_conservative_replays",
        "collected_graph_barrier_fences_records_and_assessments",
        "opus_static_sleeper_fallback_builds_and_sleeps",
        "detailed_proof_baseline_request_rechecks_capacity_before_health",
    ] {
        let key = format!("fn {name}(");
        let (file, source) = files
            .iter()
            .find(|(n, s)| s.contains(&key) && *n == "src/discovery/engine_tests.rs")
            .expect("spot fn lives in engine_tests.rs");
        let rows: Vec<&str> = source.lines().collect();
        let start = rows
            .iter()
            .position(|line| line.contains(&key))
            .expect("spot fn");
        let mut end = rows.len();
        for (idx, line) in rows.iter().enumerate().skip(start + 1) {
            if idx > start + 5 && (line.starts_with("fn ") || line.starts_with("#[test]")) {
                end = idx;
                break;
            }
        }
        let in_range = |line: usize| line > start && line <= end;
        let spot_guarded = guarded_lines
            .iter()
            .filter(|(f, line)| f == file && in_range(*line))
            .count();
        assert!(
            spot_guarded > 0,
            "{file}:{name}: spot fn lost its guarded spawn"
        );
        assert!(
            !bare
                .iter()
                .any(|(f, line, _, _)| f == file && in_range(*line)),
            "{file}:{name}: spot fn grew a bare spawn"
        );
        assert!(
            !split_lines
                .iter()
                .any(|(f, line)| f == file && in_range(*line)),
            "{file}:{name}: spot fn grew a split"
        );
    }
}
