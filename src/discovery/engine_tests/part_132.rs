
/// Mechanical custody audit (fix8 ruling, fix11 per-occurrence
/// fail-closed rule, fix12 occurrence-keyed rows, fix14
/// allowlisted transfers): every spawn-constructor occurrence in
/// the lane-touched test files carries its own disposition. A
/// recognized `Command` occurrence constructed inside a guard
/// call is guarded; an inline plain allowlisted literal program
/// is Other; a chain that reaps inline is waited. Anything else
/// with a spawn on its chain is bare and must match exactly one
/// exemption row keyed by occurrence (file, line, column,
/// token). Pure builders, orphan `.spawn()` dots, and malformed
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
/// file, line, column, token, enclosing fn, and reason; drifted,
/// retargeted, stale, or doubly-blessing rows fail loudly. The
/// guarded/Other/waited/received counts are pinned: silent lexer
/// regressions fail here instead of passing green-to-green.
#[test]
fn sleep_spawns_hold_a_guard_or_exemption() {
    // (file, line, column, token, enclosing fn, reason). A row
    // blesses exactly one occurrence: line, column, and token must
    // all match, and rows and bare occurrences correspond exactly.
    // A shift, a same-line sibling, or a retarget fails loudly; it
    // never blesses a neighboring spawn.
    const EXEMPT: [(&str, usize, usize, &str, &str, &str); 30] = [
        (
            "src/discovery/engine_tests.rs",
            13155,
            25,
            "std::process::Command::new(sh)",
            "spawn",
            "SettledChild::spawn: stdin/stdout are taken and readiness is proven before Self exists; Drop kills+reaps",
        ),
        (
            "src/discovery/engine_tests.rs",
            47264,
            17,
            "std::process::Command::new(sleep)",
            "parked_sleep_has_a_stable_full_census",
            "proven-then-adopted by design: the park wait proves, adopt_proven takes custody; the pre-adoption window is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            116359,
            22,
            "std::process::Command::new(sh)",
            "owned_tree_watch_exec_restarts_the_backoff_streak",
            "READY-proven then adopt_proven takes custody, close() at tail; the pre-adoption window is die_with_parent-bounded",
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            338,
            17,
            "std::process::Command::new(sh)",
            "workload_fd_deadline_guard_terminates_an_acknowledged_descendant",
            "moved into WorkloadWorker; Drop kills the process group and reaps",
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            901,
            13,
            "std::process::Command::new(sleep)",
            "grow_native_owners_to_257",
            "moved into the local Reaper; Drop kills+waits every child",
        ),
        (
            "src/discovery/engine_tests.rs",
            20600,
            21,
            "std::process::Command::new(&runner)",
            "spawn_peer",
            "pushed into LoadedSeedProvider.peers (Drop kills+waits); only infallible .id() between",
        ),
        (
            "src/discovery/engine_tests.rs",
            20891,
            17,
            "std::process::Command::new(&runner)",
            "loaded_seed_provider_with_seed_table",
            "moved into LoadedSeedProvider (Drop kills+waits); only infallible moves between",
        ),
        (
            "src/discovery/engine_tests.rs",
            32073,
            17,
            "std::process::Command::new(&runner)",
            "exit_loader_subject",
            "moved into LoadedSeedProvider (Drop kills+waits); only infallible moves between",
        ),
        (
            "src/discovery/engine_tests.rs",
            27858,
            21,
            "std::process::Command::new(self.dir.path().join(\"tabled-runner\"))",
            "spawn_peer_library",
            "pushed into TabledSeedProvider.peers (Drop kills+waits); only infallible .id() between",
        ),
        (
            "src/discovery/engine_tests.rs",
            27930,
            17,
            "std::process::Command::new(&runner)",
            "loaded_tabled_provider",
            "moved into TabledSeedProvider (Drop kills+waits); only infallible moves between",
        ),
        (
            "src/discovery/engine_tests.rs",
            11033,
            28,
            "std::process::Command::new(&fixtures.mapper)",
            "run_capture",
            "short-lived mapper: runs to completion via wait_with_output; ExitMappingChildrenGuard is backstop",
        ),
        (
            "src/discovery/engine_tests.rs",
            11040,
            27,
            "std::process::Command::new(&fixtures.plain)",
            "run_capture",
            "short-lived plain child: runs to completion via wait_with_output; ExitMappingChildrenGuard is backstop",
        ),
        (
            "src/discovery/engine_tests.rs",
            11046,
            30,
            "std::process::Command::new(&fixtures.threaded)",
            "run_capture",
            "short-lived threaded mapper: runs to completion via wait_with_output; ExitMappingChildrenGuard is backstop",
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            59,
            17,
            "Command::new(std::env::current_exe().unwrap())",
            "run_workload_worker",
            "moved into WorkloadWorker (Drop kills the process group and reaps); only infallible .id() between",
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            380,
            21,
            "Command::new(/bin/sleep)",
            "build",
            "pushed into Children (Drop kills+waits); the if/else only selects the spawn, no fallible step",
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            387,
            17,
            "Command::new(/bin/sleep)",
            "build",
            "pushed into Children (Drop kills+waits); the if/else only selects the spawn, no fallible step",
        ),
        (
            "src/discovery/engine_tests.rs",
            10240,
            21,
            "std::process::Command::new(sleep)",
            "exit_mapping_spawn_guards_reap_dropped_children",
            "map-collect into ExitMappingChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            10302,
            21,
            "std::process::Command::new(sleep)",
            "exit_mapping_children_guard_reaps_remainder_after_mid_reap_panic",
            "map-collect into ExitMappingChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            15781,
            17,
            "std::process::Command::new(sleep)",
            "initial_scan_zombie_member_is_silent_like_a_reaped_exit",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            15881,
            17,
            "std::process::Command::new(sleep)",
            "max_scan_pids_bounds_initial_scan_and_refresh",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            16128,
            17,
            "std::process::Command::new(sleep)",
            "zero_cap_refresh_short_circuits_the_sweep_to_empty",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            16230,
            17,
            "std::process::Command::new(sleep)",
            "ordinary_over_cap_refresh_performs_no_maps_sweep",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            16914,
            17,
            "std::process::Command::new(sleep)",
            "reconcile_pass_rereads_maps_rarity_selects_and_advances_cursor",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            17306,
            17,
            "std::process::Command::new(sleep)",
            "reconcile_waiter_outside_slice_settles_within_one_sweep",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            17419,
            17,
            "std::process::Command::new(sleep)",
            "reconcile_quantum_zero_defers_the_whole_slice",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            17552,
            17,
            "std::process::Command::new(sleep)",
            "refresh_newcomer_zombie_is_silent_like_a_reaped_exit",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            17648,
            17,
            "std::process::Command::new(sleep)",
            "refresh_requests_survive_allocation_exhaustion",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            70740,
            9,
            "std::process::Command::new(sleep)",
            "peer_census_alignment_respawns_a_mismatched_peer",
            "pushed directly into LoadedSeedProvider.peers (Drop kills+waits); spawn feeds push in one expression",
        ),
        (
            "src/discovery/engine_tests.rs",
            34197,
            17,
            "std::process::Command::new(sleep)",
            "newcomer_dead_and_live_arrive_together_dead_silent_live_admitted",
            "map-collect into ChildrenGuard (Drop kills+reaps); mid-collect spawn-failure stranding is die_with_parent-bounded",
        ),
        (
            "src/discovery/engine_tests.rs",
            21672,
            17,
            "std::process::Command::new(&runner)",
            "loaded_twin_provider",
            "moved into LoadedSeedProvider (Drop kills+waits); only infallible moves between",
        ),
    ];
    // Ownership rows (file, line, column, token, enclosing fn,
    // reason): every forget/replace/swap/ManuallyDrop occurrence
    // (those never auto-pass). There are NO rows for into_inner
    // releases: received-or-unrowable, decided by the allowlist.
    // Same exact-correspondence rule as EXEMPT.
    const TRANSFER: [(&str, usize, usize, &str, &str, &str); 7] = [
        (
            "src/discovery/engine_tests.rs",
            24618,
            19,
            "forget:self",
            "into_inner",
            "inside into_inner: forgets the emptied shell; the returned child is the single owner",
        ),
        (
            "src/discovery/engine_tests.rs",
            36418,
            19,
            "forget:child",
            "fd_inheritor_dies_with_spawning_thread",
            "non-Child forget: FdInheritor (raw fork struct) deliberately forgotten; reaped in-test via waitpid with SIGKILL-cause proof",
        ),
        (
            "src/discovery/engine_tests.rs",
            41243,
            27,
            "replace:&mut engine.pinned",
            "an_ended_pid_retirement_keeping_a_grouped_slot_deactivates_it",
            "non-custody: PinnedObjects swap; old value moves into the new struct, still owned",
        ),
        (
            "src/discovery/engine_tests.rs",
            41348,
            27,
            "replace:&mut engine.pinned",
            "an_ended_pid_retirement_closes_over_the_disturbed_group_only",
            "non-custody: PinnedObjects swap; old value moves into the new struct, still owned",
        ),
        (
            "src/discovery/engine_tests.rs",
            41437,
            27,
            "replace:&mut engine.pinned",
            "an_ended_pid_retirement_retiring_nothing_keeps_every_grouped_slot",
            "non-custody: PinnedObjects swap; old value moves into the new struct, still owned",
        ),
        (
            "src/discovery/engine_tests.rs",
            48367,
            19,
            "swap:&mut survivor",
            "a_foreign_exit_during_arming_requests_the_newcomer_it_left_unarmed",
            "non-release: swaps two SystemScopeChildGuard owners; both stay owned, nothing dropped",
        ),
        (
            "src/discovery/engine_tests.rs",
            59311,
            23,
            "manuallydrop:first",
            "review_metadata_unmap_releases_omitted_provider_pins_after_memory_rescan",
            "non-Child: provider module struct; the moved-out dir guard keeps its Drop, no double dlclose",
        ),
    ];
    let files: [(&str, &str); 8] = [
        (
            "src/discovery/engine_tests.rs",
            include_str!("../engine_tests.rs"),
        ),
        (
            "src/discovery/exit_proof_tests.rs",
            crate::test_support::split_sources::read("src/discovery/exit_proof_tests.rs"),
        ),
        (
            "src/discovery/engine_tests/exe_generation_tail.rs",
            crate::test_support::split_sources::read(
                "src/discovery/engine_tests/exe_generation_tail.rs",
            ),
        ),
        (
            "src/discovery/async_global_tests.rs",
            crate::test_support::split_sources::read("src/discovery/async_global_tests.rs"),
        ),
        (
            "src/inventory/cgroup_runtime_tests.rs",
            crate::test_support::split_sources::read("src/inventory/cgroup_runtime_tests.rs"),
        ),
        (
            "src/discovery/test_subject.rs",
            crate::test_support::split_sources::read("src/discovery/test_subject.rs"),
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            crate::test_support::split_sources::read("src/discovery/trace_system_seed_tests.rs"),
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            crate::test_support::split_sources::read("src/discovery/inventory_workload_tests.rs"),
        ),
    ];
    assert_eq!(files.len(), 8, "the lane touches 8 test files");
    let mut bare: Vec<(String, usize, usize, String)> = Vec::new();
    let mut transfer_bare: Vec<(String, usize, usize, String)> = Vec::new();
    let mut transfer_unrowable: Vec<(String, usize, usize, String)> = Vec::new();
    let mut transfer_defs: Vec<(String, usize)> = Vec::new();
    let mut splits: Vec<(String, usize)> = Vec::new();
    let mut guarded_total = 0usize;
    let mut guarded_lines: Vec<(String, usize)> = Vec::new();
    let mut split_lines: Vec<(String, usize)> = Vec::new();
    let mut other = 0usize;
    let mut waited = 0usize;
    let mut received: Vec<(String, usize)> = Vec::new();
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
            splits.push((name.to_string(), line));
            split_lines.push((name.to_string(), line));
        }
        let transfers = custody_classify_transfers(source);
        for line in transfers.received {
            received.push((name.to_string(), line));
        }
        for (line, col, token) in transfers.bare {
            transfer_bare.push((name.to_string(), line, col, token));
        }
        for line in transfers.defs {
            transfer_defs.push((name.to_string(), line));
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
    custody_rows_cover_exactly("bare spawn", &bare, &EXEMPT);
    custody_rows_cover_exactly("bare transfer", &transfer_bare, &TRANSFER);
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
            ("src/discovery/engine_tests.rs".to_string(), 24761),
            ("src/discovery/engine_tests.rs".to_string(), 35830),
            ("src/discovery/engine_tests.rs".to_string(), 35848),
            ("src/discovery/engine_tests.rs".to_string(), 83671),
            ("src/discovery/engine_tests.rs".to_string(), 84144),
            ("src/discovery/engine_tests.rs".to_string(), 84235),
            ("src/discovery/engine_tests.rs".to_string(), 84415),
            ("src/discovery/engine_tests.rs".to_string(), 84738),
            ("src/discovery/engine_tests.rs".to_string(), 84772),
            ("src/discovery/engine_tests.rs".to_string(), 85127),
            ("src/discovery/engine_tests.rs".to_string(), 85439),
            ("src/discovery/engine_tests.rs".to_string(), 85525),
            ("src/discovery/engine_tests.rs".to_string(), 85599),
            ("src/discovery/engine_tests.rs".to_string(), 85633),
            ("src/discovery/engine_tests.rs".to_string(), 85764),
            ("src/discovery/engine_tests.rs".to_string(), 86458),
            ("src/discovery/engine_tests.rs".to_string(), 86812),
            ("src/discovery/engine_tests.rs".to_string(), 87405),
            ("src/discovery/engine_tests.rs".to_string(), 87661),
            ("src/discovery/engine_tests.rs".to_string(), 88213),
            ("src/discovery/engine_tests.rs".to_string(), 88904),
            ("src/discovery/engine_tests.rs".to_string(), 90058),
        ],
        "unexpected received-transfer set: {received:?}"
    );
    // Exactly one release definition exists, at its pinned site.
    assert_eq!(
        transfer_defs,
        [("src/discovery/engine_tests.rs".to_string(), 24613)],
        "unexpected release-definition set: {transfer_defs:?}"
    );
    // Each allowlisted constructor is defined where its entry says.
    for (name, file, line, snippet) in CUSTODY_RECEIVING_CTORS {
        let source = files
            .iter()
            .find(|(entry, _)| *entry == file)
            .unwrap_or_else(|| panic!("allowlist names an unscanned file: {file}"))
            .1;
        let rows: Vec<&str> = source.lines().collect();
        assert!(
            rows.get(line - 1)
                .is_some_and(|text| text.contains(snippet)),
            "allowlist drifted: {name} is not defined at {file}:{line}"
        );
    }
    // Split halves (pure builder, orphan spawn, or malformed call):
    // each is pinned exactly, with its custody evidence in
    // SPLIT_GUARDS below. A new split hides a spawn from the program
    // analysis, so the set fails loudly on any change.
    assert_eq!(
        splits,
        [
            ("src/discovery/engine_tests.rs".to_string(), 24232),
            ("src/discovery/engine_tests.rs".to_string(), 24243),
            ("src/discovery/engine_tests.rs".to_string(), 24593),
            ("src/discovery/engine_tests.rs".to_string(), 62613),
            ("src/discovery/trace_system_seed_tests.rs".to_string(), 104),
            ("src/discovery/trace_system_seed_tests.rs".to_string(), 378),
            ("src/discovery/trace_system_seed_tests.rs".to_string(), 878),
            (
                "src/discovery/inventory_workload_tests.rs".to_string(),
                1979
            ),
            (
                "src/discovery/inventory_workload_tests.rs".to_string(),
                1995
            ),
        ],
        "unexpected split-half configuration: {splits:?}"
    );
    // Per-split custody needles: (file, split line, guard statement
    // that must appear within `window` lines below, dangerous ops
    // that must not appear between the split and the guard).
    // Pure builders (23799, trace:104, wl:1986) construct no `Child`,
    // so they carry no needle; their spawn halves do.
    const SPLIT_GUARDS: [(&str, usize, &str, usize, &[&str]); 5] = [
        (
            "src/discovery/engine_tests.rs",
            24243,
            "child: Some(child),",
            12,
            &[],
        ),
        (
            "src/discovery/engine_tests.rs",
            24593,
            "child: Some(child),",
            6,
            &[],
        ),
        (
            "src/discovery/trace_system_seed_tests.rs",
            378,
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
            878,
            "capture._children.0.push(child);",
            6,
            &["ProviderFixture::ready", "ProcessView::open"],
        ),
        (
            "src/discovery/inventory_workload_tests.rs",
            1995,
            "ChildReaper(child);",
            8,
            &["wait_for("],
        ),
    ];
    for (file, line, guard, window, forbidden) in SPLIT_GUARDS {
        let source = files
            .iter()
            .find(|(name, _)| *name == file)
            .unwrap_or_else(|| panic!("split guard names an unscanned file: {file}"))
            .1;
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
    for (file, line, col, token, enclosing, why) in EXEMPT {
        let source = files
            .iter()
            .find(|(name, _)| *name == file)
            .unwrap_or_else(|| panic!("exemption names an unscanned file: {file}"))
            .1;
        let lines: Vec<&str> = source.lines().collect();
        let text = lines
            .get(line - 1)
            .unwrap_or_else(|| panic!("exemption {file}:{line} drifted past end of file ({why})"));
        assert!(
            custody_new_occurrences(text).iter().any(|occ| {
                occ.at == col - 1
                    && custody_is_command_new(&occ.name)
                    && custody_occurrence_token(occ) == *token
            }),
            "exemption {file}:{line}:{col} drifted: no spawn there anymore ({why})"
        );
        let key = format!("fn {enclosing}(");
        assert!(
            lines[..line.min(lines.len())]
                .iter()
                .rev()
                .take(300)
                .any(|above| above.contains(&key)),
            "exemption {file}:{line}:{col} retargeted: not inside {enclosing}() anymore ({why})"
        );
    }
    for (file, line, col, token, enclosing, why) in TRANSFER {
        let source = files
            .iter()
            .find(|(name, _)| *name == file)
            .unwrap_or_else(|| panic!("transfer names an unscanned file: {file}"))
            .1;
        let lines: Vec<&str> = source.lines().collect();
        let text = lines
            .get(line - 1)
            .unwrap_or_else(|| panic!("transfer {file}:{line} drifted past end of file ({why})"));
        let line_chars: Vec<char> = text.chars().collect();
        assert!(
            custody_transfer_ops(text).iter().any(|op| {
                op.at == col - 1 && custody_transfer_token(&line_chars, op) == *token
            }),
            "transfer {file}:{line}:{col} drifted: no transfer op there anymore ({why})"
        );
        let key = format!("fn {enclosing}(");
        assert!(
            lines[..line.min(lines.len())]
                .iter()
                .rev()
                .take(300)
                .any(|above| above.contains(&key)),
            "transfer {file}:{line}:{col} retargeted: not inside {enclosing}() anymore ({why})"
        );
    }
}
