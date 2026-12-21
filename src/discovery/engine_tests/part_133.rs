
/// Needle: every stop-then-read site settles its child before SIGSTOP, and
/// every census/shape consumer parks its children before the scan — in
/// source order, matched as whole statements. Reverting any site to an
/// exe-link-only (or no) wait fails here deterministically; the live-child
/// race itself is far too rare to kill reliably in-suite. Covers the 6
/// `wait_sleep_exec_row` sites, the 6 bare settled stops, the shared
/// `stopped_member_with_row` helper, the 8 parked pre-discover sites, the
/// 7 spawn-anchored parked groups, the 28 constructor-ordered guard
/// sites, the 60 settle-before-open groups, the 19 quantum pins, the 6
/// `sh` tree-kill sites, the 189 custody-presence rows, the seed READY
/// handshake, the 12 fixture-lifetime bans, the teardown freshness
/// clause, and the alien census site; plus global bans on exe-link-only
/// exe polls.
#[test]
fn stop_then_read_sites_settle_before_sigstop() {
    let source = crate::test_support::split_sources::read("src/discovery/engine_tests.rs");
    let exec_row_sites = [
        "member_stop_clears_non_provider_files_and_resumes_at_once",
        "member_stop_clears_the_kernel_key_when_maps_show_another_device",
        "member_stop_leaves_an_overlay_inode_mismatch_unproven",
        "member_stop_leaves_a_process_outside_the_run_tree_untouched",
        "member_stop_intake_is_bounded_per_pass",
        "member_stop_never_proves_a_fuse_backed_file",
    ];
    assert_eq!(
        exec_row_sites.len(),
        6,
        "the class table names 6 exec-row sites"
    );
    for name in exec_row_sites {
        let body = needle_fn_body(source, name);
        let settle = needle_stmt_line(body, "let exe = wait_sleep_exec_row(pid);")
            .unwrap_or_else(|| panic!("{name}: no settle statement"));
        let stop = needle_stmt_line(body, "stop_member_for_test(pid);")
            .unwrap_or_else(|| panic!("{name}: no stop statement"));
        assert!(settle < stop, "{name}: settle must precede the stop");
    }
    let bare_sites = [
        (
            "member_stop_resume_keeps_the_row_without_signal_authority",
            "wait_sleep_child_settled(pid);",
            "stop_member_for_test(pid);",
        ),
        (
            "member_stop_bound_never_signals_a_process_born_after_the_stop",
            "wait_sleep_child_settled(pid);",
            "stop_member_for_test(pid);",
        ),
        (
            "member_stop_unreadable_exit_state_never_abandons_a_held_member",
            "wait_sleep_child_settled(pid);",
            "stop_member_for_test(pid);",
        ),
        (
            "member_stop_unknown_stop_instant_is_doubt",
            "wait_sleep_child_settled(pid);",
            "stop_member_for_test(pid);",
        ),
        (
            "member_stop_member_stays_stopped_without_a_service_pass",
            "wait_sleep_child_settled(pid);",
            "stop_member_for_test(pid);",
        ),
        (
            "member_stop_release_resumes_held_and_untaken_members",
            "wait_sleep_child_settled(other_pid);",
            "stop_member_for_test(other_pid);",
        ),
    ];
    assert_eq!(
        bare_sites.len(),
        6,
        "the class table names 6 bare settled stops"
    );
    for (name, settle_stmt, stop_stmt) in bare_sites {
        let body = needle_fn_body(source, name);
        let settle = needle_stmt_line(body, settle_stmt)
            .unwrap_or_else(|| panic!("{name}: no settle statement"));
        let stop = needle_stmt_line(body, stop_stmt)
            .unwrap_or_else(|| panic!("{name}: no stop statement"));
        assert!(settle < stop, "{name}: settle must precede the stop");
    }
    // The shared helper all 17 `stopped_member_with_row` calls funnel through.
    let helper = needle_fn_body(source, "stopped_member_with_row");
    let settle =
        needle_stmt_line(helper, "wait_sleep_child_settled(pid);").expect("helper settles");
    let stop = needle_stmt_line(helper, "stop_member_for_test(pid);").expect("helper stops");
    assert!(settle < stop, "helper: settle must precede the stop");
    // The 8 parked pre-discover sites: the parked wait precedes the scan.
    // (`id_exhaustion` parks in its guard constructor; see `ctor_order`.)
    let parked_sites: [(&str, &str); 8] = [
        (
            "initial_scan_zombie_member_is_silent_like_a_reaped_exit",
            "wait_sleep_child_parked(pid);",
        ),
        (
            "max_scan_pids_bounds_initial_scan_and_refresh",
            "wait_sleep_child_parked(child.id());",
        ),
        (
            "zero_cap_refresh_short_circuits_the_sweep_to_empty",
            "wait_sleep_child_parked(child.id());",
        ),
        (
            "ordinary_over_cap_refresh_performs_no_maps_sweep",
            "wait_sleep_child_parked(child.id());",
        ),
        (
            "reconcile_pass_rereads_maps_rarity_selects_and_advances_cursor",
            "wait_sleep_child_parked(child.id());",
        ),
        (
            "reconcile_waiter_outside_slice_settles_within_one_sweep",
            "wait_sleep_child_parked(child.id());",
        ),
        (
            "reconcile_quantum_zero_defers_the_whole_slice",
            "wait_sleep_child_parked(child.id());",
        ),
        (
            "refresh_requests_survive_allocation_exhaustion",
            "wait_sleep_child_parked(child.id());",
        ),
    ];
    for (name, stmt) in parked_sites {
        let body = needle_fn_body(source, name);
        let settle =
            needle_stmt_line(body, stmt).unwrap_or_else(|| panic!("{name}: no parked statement"));
        let discover = body
            .lines()
            .position(|line| {
                line.split_once("//")
                    .map_or(line, |(code, _)| code)
                    .contains("Engine::discover(")
            })
            .unwrap_or_else(|| panic!("{name}: no discover call"));
        assert!(settle < discover, "{name}: park must precede the scan");
    }
    // Census/shape consumers with explicit park calls: (test, (parked
    // statement, spawn marker) pairs, scan anchor). Each park must sit
    // strictly between its own spawn and the first scan that can consume
    // that child: scans before the spawn cannot, so anchoring on the
    // park alone would accept a park moved below the first consuming
    // scan. Guard-constructed sites live in `ctor_order` below instead.
    type ParkedGroup = (
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static str,
    );
    let parked_groups: [ParkedGroup; 10] = [
        (
            "refresh_newcomer_zombie_is_silent_like_a_reaped_exit",
            &[(
                "wait_sleep_child_parked(*pid);",
                "let mut children = ChildrenGuard(",
            )],
            "Engine::discover(",
        ),
        (
            "closed_tick_with_provider_free_newcomer_marks_no_additions_blocked",
            &[(
                "wait_sleep_child_parked(sleep.pid());",
                "let sleep = SystemScopeChildGuard::new(",
            )],
            "u07_tick(",
        ),
        (
            "stopped_tick_with_provider_newcomer_marks_unobserved_calls",
            &[(
                "wait_sleep_child_parked(anchor.pid());",
                "let anchor = SystemScopeChildGuard::new(",
            )],
            "u07_tick(",
        ),
        (
            "stopped_tick_with_provider_free_newcomer_marks_no_unobserved_calls",
            &[(
                "wait_sleep_child_parked(anchor.pid());",
                "let anchor = SystemScopeChildGuard::new(",
            )],
            "u07_tick(",
        ),
        (
            "stopped_tick_with_provider_free_newcomer_marks_no_unobserved_calls",
            &[(
                "wait_sleep_child_parked(newcomer.pid());",
                "let newcomer = SystemScopeChildGuard::new(",
            )],
            "u07_name_members(",
        ),
        (
            "stopped_tick_without_newcomer_marks_no_unobserved_calls",
            &[(
                "wait_sleep_child_parked(anchor.pid());",
                "let anchor = SystemScopeChildGuard::new(",
            )],
            "u07_tick(",
        ),
        (
            "probationary_probe_refuses_without_a_complete_scan",
            &[(
                "wait_sleep_child_parked(head_pid);",
                "let head = SystemScopeChildGuard::new(",
            )],
            "refresh_inventory_once(",
        ),
        (
            "poisoned_newcomer_is_held_back_and_a_healthy_late_process_is_admitted",
            &[
                (
                    "wait_sleep_child_parked(poison.pid());",
                    "let poison = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_parked(healthy.pid());",
                    "let healthy = ParkedSleep::spawn_unparked",
                ),
            ],
            "apply_ordinary_batch(",
        ),
        (
            "held_back_process_is_forgotten_when_it_exits",
            &[(
                "wait_sleep_child_parked(poison.pid());",
                "let poison = ParkedSleep::spawn_unparked",
            )],
            "apply_ordinary_batch(",
        ),
        (
            "persistently_poisoned_tick_stops_blocking_newcomers",
            &[(
                "wait_sleep_child_parked(newcomer.pid());",
                "let newcomer = ParkedSleep::spawn_unparked",
            )],
            "apply_ordinary_batch(",
        ),
    ];
    for (name, pairs, anchor) in parked_groups {
        let body = needle_fn_body(source, name);
        for (stmt, spawn) in pairs {
            // The spawn marker must be unambiguous: a marker matching
            // twice (or never) fails the needle instead of silently
            // anchoring the wrong child.
            let spawned: Vec<usize> = body
                .lines()
                .enumerate()
                .filter_map(|(idx, line)| {
                    line.split_once("//")
                        .map_or(line, |(code, _)| code)
                        .contains(spawn)
                        .then_some(idx)
                })
                .collect();
            assert_eq!(
                spawned.len(),
                1,
                "{name}: spawn marker {spawn:?} must occur exactly once"
            );
            let park_lines = body
                .lines()
                .filter(|line| {
                    line.split_once("//").map_or(*line, |(code, _)| code).trim() == *stmt
                })
                .count();
            assert_eq!(
                park_lines, 1,
                "{name}: park statement {stmt:?} must occur exactly once"
            );
            let settle =
                needle_stmt_line(body, stmt).unwrap_or_else(|| panic!("{name}: no {stmt}"));
            // Anchored on the spawn, not on the park: a scan before the
            // spawn cannot consume this child, and moving the park below
            // the first consuming scan fails here.
            let scan = body
                .lines()
                .enumerate()
                .position(|(idx, line)| {
                    idx > spawned[0]
                        && line
                            .split_once("//")
                            .map_or(line, |(code, _)| code)
                            .contains(anchor)
                })
                .unwrap_or_else(|| panic!("{name}: no {anchor} call after the spawn"));
            assert!(spawned[0] < settle, "{name}: spawn must precede the park");
            assert!(settle < scan, "{name}: park must precede the first scan");
        }
    }
    // Guard-constructed scan sites with upfront spawns: (test,
    // constructor markers, scan anchor). Construction proves readiness
    // atomically (spawn plus park), and the first scan in the body is
    // the first scan that can consume the child, so each marker must
    // precede it: moving construction below that scan fails here.
    // Mid-test spawns keep explicit parks in the quad table instead
    // (a floating after-marker anchor could not kill their reorders).
    // Markers are unambiguous (exactly-once).
    let ctor_order: [(&str, &[&str], &str); 28] = [
        (
            "owned_tree_watch_tracks_unseen_members_and_scans_newest_plus_oldest",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_skips_retained_prunes_exited_and_aged_members",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_backs_off_unproductive_members",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_repeat_over_unchanged_member_reads_no_provider_metadata",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_telemetry_scans_keep_the_loader_plan_cache",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_prunes_members_that_gain_retained_views",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_rotation_reaches_the_middle_member",
            &[
                "let first_sleeper = ParkedSleep::spawn_parked",
                "let second_sleeper = ParkedSleep::spawn_parked",
            ],
            "owned_tree_watch(",
        ),
        (
            "owned_tree_watch_spent_budget_scans_exactly_one_member_per_run",
            &[
                "let first_sleeper = ParkedSleep::spawn_parked",
                "let second_sleeper = ParkedSleep::spawn_parked",
            ],
            "owned_tree_watch(",
        ),
        (
            "dropped_apply_keeps_earlier_data_and_names_gap",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "dropped_first_candidate_keeps_earlier_data",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "dropped_final_candidate_keeps_earlier_data",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "healthy_twin_has_no_dropped_pass_gap",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "real_merge_ordinal_mismatch_drops_pass_with_gap",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "repeated_drops_publish_exactly_one_fixed_gap",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "drops_with_different_errors_share_the_one_fixed_gap",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "idle_tick_resets_the_consecutive_drop_chain",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "healthy_tick_resets_the_consecutive_drop_chain",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "third_consecutive_drop_completes_serviced_requests",
            &["let child = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "poisoned_newcomer_is_held_back_and_a_healthy_late_process_is_admitted",
            &["let kept = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "held_back_process_is_forgotten_when_it_exits",
            &["let kept = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "persistently_poisoned_tick_stops_blocking_newcomers",
            &["let poison = ParkedSleep::spawn_parked"],
            "apply_ordinary_batch(",
        ),
        (
            "capacity_with_evictable_view_admits_waiter_without_capacity_gap",
            &[
                "let a = ParkedSleep::spawn_parked",
                "let b = ParkedSleep::spawn_parked",
                "let c = ParkedSleep::spawn_parked",
            ],
            "refresh_inventory_once(",
        ),
        (
            "owned_tree_watch_keeps_cheap_members_at_the_watch_cadence",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "watch_scans_over(",
        ),
        (
            "owned_tree_watch_backs_off_expensive_members_over_the_same_window",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "watch_scans_over(",
        ),
        (
            "owned_tree_watch_repeat_in_foreign_mount_ns_skips_consult",
            &["let sleeper = ParkedSleep::spawn_parked"],
            "owned_tree_watch(",
        ),
        (
            "id_exhaustion_publishes_skip_instead_of_failing",
            &["ParkedSleep::spawn_parked"],
            "Engine::discover(",
        ),
        (
            "probationary_probe_completes_provider_free_newcomer_at_capacity",
            &["let head = ParkedSleep::spawn_parked"],
            "refresh_inventory_once(",
        ),
        (
            "owned_tree_watch_exec_restarts_the_backoff_streak",
            &["ParkedSleep::adopt_proven"],
            "watch_scans_over(",
        ),
    ];
    for (name, markers, anchor) in ctor_order {
        let body = needle_fn_body(source, name);
        for marker in markers {
            let built: Vec<usize> = body
                .lines()
                .enumerate()
                .filter_map(|(idx, line)| {
                    line.split_once("//")
                        .map_or(line, |(code, _)| code)
                        .contains(marker)
                        .then_some(idx)
                })
                .collect();
            assert_eq!(
                built.len(),
                1,
                "{name}: constructor marker {marker:?} must occur exactly once"
            );
            let scan = body
                .lines()
                .position(|line| {
                    line.split_once("//")
                        .map_or(line, |(code, _)| code)
                        .contains(anchor)
                })
                .unwrap_or_else(|| panic!("{name}: no {anchor} call"));
            assert!(
                built[0] < scan,
                "{name}: construction must precede the first scan"
            );
        }
    }
    // Spawner helpers delegate parking to the guard constructor: a
    // helper that silently returned an unparked child would unpin every
    // caller at once.
    for helper in ["spawn_sleep", "sleeping_child"] {
        let body = needle_fn_body(source, helper);
        assert!(
            body.lines().any(|line| {
                line.split_once("//")
                    .map_or(line, |(code, _)| code)
                    .contains("ParkedSleep::spawn_parked")
            }),
            "{helper}: no parking construction"
        );
    }
    // Settling helpers keep their exact settle call: every caller
    // inherits readiness from it, so deleting it unpins them all at
    // once while each caller still looks guarded.
    for helper in [
        "spawn_execed_sleep",
        "counted_leader_exit_loss",
        "reuse_id_for_new_process",
    ] {
        let body = needle_fn_body(source, helper);
        assert!(
            needle_stmt_line(body, "wait_sleep_child_settled(child.pid());").is_some(),
            "{helper}: no settle call"
        );
    }
    // The nested two-view builder (an `impl` block, not addressable per
    // test) keeps both custody transfers: globally unique lines.
    for stmt in [
        "let first_guard = SystemScopeChildGuard::new(child.into_inner());",
        "_second: SystemScopeChildGuard::new(child.into_inner()),",
    ] {
        assert!(
            needle_stmt_line(source, stmt).is_some(),
            "two-view builder lost its custody line {stmt:?}"
        );
    }
    // Guard constructors stay proved through custody-first methods:
    // `spawn_inner`/`spawn_parked` construct, then call
    // `prove_tree`/`prove_parked`, which wait and record. Deleting a
    // call or a wait leaves every other needle green while
    // reintroducing the scan-after-spawn race, so these whole-statement
    // pins kill those reverts (M19a-M19d).
    let sh_spawn = needle_fn_body(source, "spawn_inner");
    assert!(
        needle_stmt_line(sh_spawn, "this.prove_tree();").is_some(),
        "sh guard: constructor never proves its tree"
    );
    let sh_prove = needle_fn_body(source, "prove_tree");
    assert!(
        needle_stmt_line(
            sh_prove,
            "let observed = wait_sh_wrapped_sleep_spawned(self.pid);"
        )
        .is_some(),
        "sh guard: no grandchild wait in the proof"
    );
    let sh_wait = needle_fn_body(source, "wait_sh_wrapped_sleep_spawned");
    assert!(
        needle_stmt_line(
            sh_wait,
            "panic!(\"sh member {pid} never spawned its sleep\");"
        )
        .is_some(),
        "sh wait: no fail-loud bound"
    );
    let parked_spawn = needle_fn_body(source, "spawn_parked");
    assert!(
        needle_stmt_line(parked_spawn, "this.prove_parked();").is_some(),
        "direct guard: constructor never proves its park"
    );
    let parked_prove = needle_fn_body(source, "prove_parked");
    assert!(
        needle_stmt_line(parked_prove, "wait_sleep_child_parked(self.pid);").is_some(),
        "direct guard: no park in the proof"
    );
    // The sh guard records its grandchild set in the proof and both
    // `close` and the `Drop` fallback kill the verified-recorded
    // union: deleting the record or the union strands a zombie shell's
    // reparented sleep with every other test still green.
    for stmt in [
        ".expect(\"ShWrappedSleep prove records its grandchild\");",
        "let recorded = verified_recorded_sh_sleep_grandchildren(&self.grandchildren);",
        "kill_sh_sleep_grandchildren(&recorded);",
    ] {
        assert!(
            needle_stmt_line(source, stmt).is_some(),
            "sh guard lost its recorded-set statement {stmt:?}"
        );
    }
    // Both `close` methods kill while the child is still inside the
    // guard and take only to wait: taking first would disarm `Drop`
    // before the fail-closed kill (M20a/M20b).
    for (kill, take) in [
        (
            ".expect(\"kill wrapped shell\");",
            "let mut child = self.child.take().expect(\"ShWrappedSleep closed twice\");",
        ),
        (
            ".expect(\"kill parked sleeper\");",
            "let mut child = self.child.take().expect(\"ParkedSleep closed twice\");",
        ),
    ] {
        let kill_at = needle_stmt_line(source, kill).unwrap_or_else(|| panic!("no {kill:?}"));
        let take_at = needle_stmt_line(source, take).unwrap_or_else(|| panic!("no {take:?}"));
        assert!(
            kill_at < take_at,
            "close must kill before it takes custody out: {kill:?} at {kill_at}, {take:?} at {take_at}"
        );
    }
    // Custody presence per converted site: (test, constructor marker,
    // exact occurrences). Reverting any site to a bare spawn deletes
    // its marker and fails here; multi-child tests pin every child.
    let guard_ctors: [(&str, &str, usize); 189] = [
        (
            "member_stop_clears_non_provider_files_and_resumes_at_once",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_clears_the_kernel_key_when_maps_show_another_device",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_leaves_an_overlay_inode_mismatch_unproven",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_leaves_a_process_outside_the_run_tree_untouched",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_intake_is_bounded_per_pass",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_never_proves_a_fuse_backed_file",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_resume_keeps_the_row_without_signal_authority",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_bound_never_signals_a_process_born_after_the_stop",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_unreadable_exit_state_never_abandons_a_held_member",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_unknown_stop_instant_is_doubt",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_member_stays_stopped_without_a_service_pass",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "member_stop_release_resumes_held_and_untaken_members",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "parked_sleep_has_a_stable_full_census",
            "ParkedSleep::adopt_proven",
            1,
        ),
        (
            "stable_refresh_reuses_the_first_candidate_and_matches_the_full_twin",
            "spawn_sleep()",
            1,
        ),
        (
            "changed_inputs_between_builds_disable_candidate_reuse",
            "spawn_sleep()",
            1,
        ),
        (
            "between_builds_pinned_latch_disables_candidate_reuse",
            "spawn_sleep()",
            1,
        ),
        (
            "candidate_reuse_matches_full_rebuild_over_random_delta_sequences",
            "spawn_sleep()",
            1,
        ),
        (
            "same_pass_isolation_admits_the_healthy_newcomer_and_holds_the_broken_one",
            "sleeping_child()",
            3,
        ),
        (
            "held_back_process_is_retried_and_admitted_once_healthy",
            "sleeping_child()",
            2,
        ),
        (
            "isolation_baseline_uses_the_full_rebuild",
            "sleeping_child()",
            2,
        ),
        (
            "isolation_trials_stop_when_the_pass_budget_is_spent",
            "sleeping_child()",
            4,
        ),
        (
            "held_back_pid_reuse_does_not_inherit_the_hold",
            "sleeping_child()",
            2,
        ),
        (
            "held_back_pid_reuse_is_detected_above_the_view_cap",
            "sleeping_child()",
            2,
        ),
        (
            "member_stop_unpinnable_member_resumes_at_the_bound",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_unverified_member_resumes_at_the_bound",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_resume_signals_before_it_withdraws_the_row",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_failed_resume_signal_keeps_the_row",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_resumes_a_stopped_member_moved_out_of_the_run_tree",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_unreadable_maps_resume_files_the_first_use_row",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_unproven_stopping_file_resume_files_the_first_use_row",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_watchdog_loss_resumes_unpinnable_and_pending_members",
            "stopped_member_with_row(&mut",
            2,
        ),
        (
            "member_stop_row_after_watchdog_loss_is_resumed",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_release_after_watchdog_loss_resumes_an_unreadable_member",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_release_after_watchdog_loss_resumes_an_unpinnable_member",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_release_without_a_grace_period_settles_and_rescans",
            "stopped_member_with_row(&mut",
            3,
        ),
        (
            "member_stop_loss_release_without_a_grace_period_settles_each_member",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "member_stop_failed_deactivate_settles_each_member",
            "stopped_member_with_row(&mut",
            1,
        ),
        (
            "closed_tick_with_provider_free_newcomer_marks_no_additions_blocked",
            ".die_with_parent()",
            1,
        ),
        (
            "stopped_tick_with_provider_newcomer_marks_unobserved_calls",
            ".die_with_parent()",
            1,
        ),
        (
            "stopped_tick_with_provider_free_newcomer_marks_no_unobserved_calls",
            ".die_with_parent()",
            2,
        ),
        (
            "stopped_tick_without_newcomer_marks_no_unobserved_calls",
            ".die_with_parent()",
            1,
        ),
        (
            "probationary_probe_refuses_without_a_complete_scan",
            ".die_with_parent()",
            1,
        ),
        (
            "max_scan_pids_bounds_initial_scan_and_refresh",
            "ChildrenGuard",
            3,
        ),
        (
            "zero_cap_refresh_short_circuits_the_sweep_to_empty",
            "ChildrenGuard",
            3,
        ),
        (
            "ordinary_over_cap_refresh_performs_no_maps_sweep",
            "ChildrenGuard",
            3,
        ),
        (
            "reconcile_pass_rereads_maps_rarity_selects_and_advances_cursor",
            "ChildrenGuard",
            3,
        ),
        (
            "reconcile_waiter_outside_slice_settles_within_one_sweep",
            "ChildrenGuard",
            3,
        ),
        (
            "reconcile_quantum_zero_defers_the_whole_slice",
            "ChildrenGuard",
            3,
        ),
        (
            "refresh_requests_survive_allocation_exhaustion",
            "ChildrenGuard",
            3,
        ),
        (
            "refresh_newcomer_zombie_is_silent_like_a_reaped_exit",
            "ChildrenGuard",
            3,
        ),
        (
            "initial_scan_zombie_member_is_silent_like_a_reaped_exit",
            "ChildrenGuard",
            3,
        ),
        (
            "tick_does_not_remark_lingering_zombie_of_tracked_generation",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "tick_does_not_remark_unreadable_pid_with_pending_view",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "tick_does_not_remark_unreadable_pid_with_settled_view",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "tick_still_marks_reused_pid_with_pending_view",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "engine_retains_pid_reports_live_views_only",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "view_owns_provider_pins_the_exploration_predicate",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "owned_child_arm_priority_moves_the_scheduled_child_first",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "learn_owned_proofs_stages_a_scan_proven_file_once",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "learn_owned_proofs_records_whether_the_proving_view_was_retained",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "learn_owned_proofs_stages_the_proofs_stored_loader_naming",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "learned_staging_rescans_owned_members_and_views_promptly",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "owned_proof_loader_name_names_the_live_loader_through_its_pidfd",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "owned_proof_loader_name_is_unknown_once_the_loader_exits",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "publish_deferral_matches_full_publication_step_for_step",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "pid_target_exec_ignores_execs_against_a_dead_view",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "loader_exhaustion_names_once_and_watch_still_stages",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "loader_reserve_holds_contexts_for_the_owned_child",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "loader_reserve_refuses_member_arms_but_arms_the_child",
            "ParkedSleep::spawn_unparked",
            2,
        ),
        (
            "idle_inventory_tick_at_view_capacity_rebuilds_no_candidates",
            "ParkedSleep::spawn_unparked",
            4,
        ),
        (
            "admitted_pid_counts_match_views_after_admit_close_churn",
            "ParkedSleep::spawn_unparked",
            2,
        ),
        (
            "a_view_retired_after_its_group_exited_is_not_a_link_loss",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "a_view_retired_while_its_group_lives_is_still_a_link_loss",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "terminal_drain_withdraws_a_counted_loss_whose_group_exited",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "terminal_drain_prunes_a_pending_assessment_whose_group_exited",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "terminal_drain_keeps_a_counted_loss_whose_group_lives",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "terminal_drain_keeps_a_pending_assessment_observed_after_the_exit",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "terminal_drain_keeps_a_loss_whose_exit_order_is_unknown",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        ("counted_leader_exit_loss", "ParkedSleep::spawn_unparked", 1),
        ("reuse_id_for_new_process", "ParkedSleep::spawn_unparked", 1),
        (
            "cgroup_exec_rejects_a_stale_retained_generation",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "batch_exit_dominates_exec_before_dead_pin_promotion",
            "ParkedSleep::spawn_unparked",
            3,
        ),
        (
            "a_named_target_that_provably_exited_ends_the_capture_rather_than_failing_it",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "a_generation_change_a_pin_proves_was_an_exit_is_not_a_loss",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "a_candidate_naming_only_live_views_marks_no_generation_gap",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "a_candidate_stale_only_by_exited_views_marks_no_generation_gap",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "a_dead_stale_view_beside_a_live_newcomer_target_stays_loud",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "stale_views_all_dead_fails_closed_on_any_live_or_unknown_view",
            "ParkedSleep::spawn_unparked",
            3,
        ),
        (
            "a_capture_refresh_ends_on_a_proven_exit_instead_of_failing",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "expected_exit_waits_for_the_original_process_pin",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "candidate_admission_keeps_exact_retained_and_local_stale_view_ids",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "pressure_service_pass_evicts_exploratory_view_to_admit_selected_at_capacity",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "pressure_service_pass_without_evictable_view_rules_out_after_refusing_probe",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "pressure_service_pass_never_evicts_parked_head_view",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "collected_finish_pressure_head_disposes_without_refresh",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "owned_run_under_cgroup_scope_ignores_descendant_exec",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "named_pid_scan_failure_after_exit_gaps_instead_of_aborting",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "named_pid_with_live_view_still_discovers",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "late_holder_relief_preserves_protected_requests_and_bound",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "scan_refusal_on_a_group_ended_before_its_scan_files_no_gap",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "scan_child_with_forced_ending",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "mid_scan_exit_race_goes_silent_but_counted",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "mid_scan_exit_race_with_live_group_stays_loud",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "mid_scan_proven_exit_keeps_non_exit_refusals_loud",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "mid_scan_exit_proof_exhausted_budget_proves_nothing",
            "ParkedSleep::spawn_unparked",
            2,
        ),
        (
            "mid_scan_exit_race_with_unreaped_exit_goes_silent_but_counted",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "ending_scan_that_set_a_capture_stop_excuses_nothing",
            "ParkedSleep::spawn_unparked",
            1,
        ),
        (
            "a_closure_after_admission_requests_the_newcomer_it_left_unarmed",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "a_foreign_exit_retired_in_the_same_tick_does_not_strand_a_newcomer",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "a_generation_lost_before_attach_leaves_a_refreshed_views_new_targets_retryable",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "a_generation_lost_before_replacement_leaves_the_detached_targets_inactive",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "a_generation_lost_during_a_newcomers_attach_leaves_no_orphaned_publication",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "handles_deferred_pid_attempted_first_in_window",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "library_handle_deferral_marks_handles_first_and_retries",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "named_target_exit_during_inventory_preflight_ends_the_capture_not_fails_it",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "refresh_releases_view_ids_at_the_post_retirement_preflight_exits",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "refresh_releases_view_ids_when_a_new_generation_ends_before_admission",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "refresh_releases_view_ids_when_the_target_preflight_refuses",
            "spawn_execed_sleep()",
            1,
        ),
        (
            "tick_with_release_and_pending_handles_owes_frame",
            "spawn_execed_sleep()",
            2,
        ),
        (
            "a_conservative_replay_closes_the_tick_only_on_ownership_uncertainty",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_conservative_replay_that_cannot_be_applied_closes_the_tick",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_conservative_replay_that_cannot_be_rebuilt_closes_the_tick",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_conservative_replay_whose_detach_fails_before_mutation_closes_the_tick",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_generation_lost_before_replacement_leaves_the_detached_targets_inactive",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_history_preparation_failure_never_enters_the_link_mutation",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_post_mutation_retirement_is_not_an_accepted_candidate",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_refused_conservative_replay_closes_the_tick",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_retired_conservative_replay_closes_the_tick",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_finish_nonempty_rejection_keeps_actual_collision_until_disposition",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_finish_pending_graph_retains_actual_view_and_id",
            "engine_with_one_accepted_provider(",
            2,
        ),
        (
            "collected_finish_terminal_batch_respects_one_action",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_barrier_fences_records_and_assessments",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_empty_selection_finishes_without_copy",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_exec_refresh_is_disposed_once",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_native_error_is_contained",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_reclaim_refusal_retains_and_finishes",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_rejection_only_requests_graph",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_unready_intent_is_disposed_once_at_q",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_wedged_native_poll_reaches_finite_incomplete_stop",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_graph_wedged_owed_cancel_reaches_finite_incomplete_stop",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "collected_session_requires_original_q",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "ending_loader_arm_failure_naming_a_budget_stop_keeps_its_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "ending_loader_pin_skip_keeps_budget_stops_and_other_skips",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "engine_with_ready_graph_intent",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "export_attach_without_context_on_a_group_in_final_exit_files_no_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "export_attach_without_context_on_a_live_group_still_files_the_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "export_generation_change_is_silent_only_for_an_ending_group",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "facts_two_provider_engine",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "failed_attach_rebuild_report_reactivates_surviving_sibling",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "failed_replacement_with_detach_failure_still_records_loader_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "generation_change_on_a_group_in_final_exit_files_no_loss",
            "engine_with_one_accepted_provider(",
            2,
        ),
        (
            "generation_change_retirement_on_an_ending_group_files_no_generation_loss",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "generation_loss_cleanup_finishes_after_one_failed_detach",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "loader_arm_failure_on_a_group_in_final_exit_files_no_loader_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "loader_arm_failure_on_a_live_group_still_files_the_loader_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "loader_arm_gap_is_silent_only_for_an_ending_group",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "loader_pin_skip_is_silent_only_for_an_ending_group",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "lost_generation_after_a_failed_arm_records_nothing_only_for_an_ending_group",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "new_slot_cleanup_detach_failure_still_records_loader_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "post_mutation_generation_loss_never_owns_the_cell_it_allocated",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "postponement_check_shares_one_final_exit_budget",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "queue_retirement_reports_the_real_enqueue_line",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "queued_retirement_postpones_only_ending_cleanup_exactly",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "replacement_detach_failure_still_records_loader_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "retired_slot_rebuild_report_reactivates_surviving_sibling",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "scanned_module_copy_is_exact",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "selection_bindings_isolate_provider_attribution_and_refusal",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "sibling_closed_tick_still_defers_loader_arm_without_recording",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "sibling_loud_abort_still_records_the_loader_gap",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "sibling_silent_abort_defers_loader_arm_without_recording",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "slot_copy_is_exact",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "stale_batch_shares_one_final_exit_budget",
            "engine_with_one_accepted_provider(",
            1,
        ),
        (
            "a_later_process_on_a_reused_id_cannot_withdraw_an_earlier_real_loss",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "a_pid_bound_session_under_system_scope_never_withdraws",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "a_reused_id_keeps_each_process_judged_on_its_own_proof",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "a_system_batch_record_after_removal_keeps_the_removed_loss",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "dropped_function_list_records_never_let_a_leader_exit_loss_be_withdrawn",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "lost_discovery_records_never_let_a_leader_exit_loss_be_withdrawn",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "pid_scope_never_withdraws_a_leader_exit_loss",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "terminal_drain_keeps_a_loss_whose_group_was_observed_after_the_leader_exit",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "terminal_drain_keeps_a_loss_whose_view_was_removed_while_live",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "terminal_drain_keeps_a_removed_loss_whose_group_ran_after_the_exit",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "terminal_drain_withdraws_a_loss_whose_exited_view_was_removed",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "terminal_drain_withdraws_a_loss_whose_group_was_only_observed_before_the_exit",
            "counted_leader_exit_loss(",
            1,
        ),
        (
            "a_later_process_on_a_reused_id_cannot_withdraw_an_earlier_real_loss",
            "reuse_id_for_new_process(",
            1,
        ),
        (
            "a_reused_id_keeps_each_process_judged_on_its_own_proof",
            "reuse_id_for_new_process(",
            1,
        ),
        (
            "conservative_replays_under_churn_never_burn_capacity",
            "ChildReaper",
            1,
        ),
        (
            "named_reserve_ignores_failed_attaches_across_conservative_replays",
            "ChildReaper",
            3,
        ),
        (
            "multi_process_start_retires_views_that_went_stale_during_attach_live",
            "ChildReaper",
            1,
        ),
    ];
    for (name, marker, expected) in guard_ctors {
        let body = needle_fn_body(source, name);
        let found = body
            .lines()
            .filter(|line| {
                line.split_once("//")
                    .map_or(*line, |(code, _)| code)
                    .contains(marker)
            })
            .count();
        assert_eq!(
            found, expected,
            "{name}: custody marker {marker:?} occurs {found}x, want {expected}x"
        );
    }
    // Settle-before-open sites: (test, (settle statement, spawn
    // marker) pairs). Each settle must sit strictly between its own
    // spawn and the first `ProcessView::open` that can consume that
    // child — the same spawn-anchored shape as the parked quads, for
    // settled (not parked) fixtures. Custody is pinned separately
    // in `guard_ctors`; order here pins readiness.
    let settle_opens: [ParkedGroup; 60] = [
        (
            "tick_does_not_remark_lingering_zombie_of_tracked_generation",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "tick_does_not_remark_unreadable_pid_with_pending_view",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "tick_does_not_remark_unreadable_pid_with_settled_view",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "tick_still_marks_reused_pid_with_pending_view",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "admitted_pid_counts_match_views_after_admit_close_churn",
            &[
                (
                    "wait_sleep_child_settled(first.pid());",
                    "first = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(second.pid());",
                    "second = ParkedSleep::spawn_unparked",
                ),
            ],
            "ProcessView::open",
        ),
        (
            "a_view_retired_after_its_group_exited_is_not_a_link_loss",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "a_view_retired_while_its_group_lives_is_still_a_link_loss",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "terminal_drain_withdraws_a_counted_loss_whose_group_exited",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "terminal_drain_prunes_a_pending_assessment_whose_group_exited",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "terminal_drain_keeps_a_counted_loss_whose_group_lives",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "counted_leader_exit_loss",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "terminal_drain_keeps_a_pending_assessment_observed_after_the_exit",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "terminal_drain_keeps_a_loss_whose_exit_order_is_unknown",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "reuse_id_for_new_process",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "cgroup_exec_rejects_a_stale_retained_generation",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "batch_exit_dominates_exec_before_dead_pin_promotion",
            &[
                (
                    "wait_sleep_child_settled(child1.pid());",
                    "child1 = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(child2.pid());",
                    "child2 = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(child3.pid());",
                    "child3 = ParkedSleep::spawn_unparked",
                ),
            ],
            "ProcessView::open",
        ),
        (
            "a_named_target_that_provably_exited_ends_the_capture_rather_than_failing_it",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "a_generation_change_a_pin_proves_was_an_exit_is_not_a_loss",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "a_candidate_naming_only_live_views_marks_no_generation_gap",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "a_candidate_stale_only_by_exited_views_marks_no_generation_gap",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "a_dead_stale_view_beside_a_live_newcomer_target_stays_loud",
            &[(
                "wait_sleep_child_settled(dead.pid());",
                "dead = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "stale_views_all_dead_fails_closed_on_any_live_or_unknown_view",
            &[
                (
                    "wait_sleep_child_settled(live.pid());",
                    "live = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(dead.pid());",
                    "dead = ParkedSleep::spawn_unparked",
                ),
            ],
            "ProcessView::open",
        ),
        (
            "a_capture_refresh_ends_on_a_proven_exit_instead_of_failing",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "expected_exit_waits_for_the_original_process_pin",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "engine_retains_pid_reports_live_views_only",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "view_owns_provider_pins_the_exploration_predicate",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "owned_child_arm_priority_moves_the_scheduled_child_first",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "learn_owned_proofs_stages_a_scan_proven_file_once",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "learn_owned_proofs_records_whether_the_proving_view_was_retained",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "learn_owned_proofs_stages_the_proofs_stored_loader_naming",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "learned_staging_rescans_owned_members_and_views_promptly",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "owned_proof_loader_name_names_the_live_loader_through_its_pidfd",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "owned_proof_loader_name_is_unknown_once_the_loader_exits",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "engine_with_one_accepted_provider",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "idle_inventory_tick_at_view_capacity_rebuilds_no_candidates",
            &[
                (
                    "wait_sleep_child_settled(first.pid());",
                    "first = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(second.pid());",
                    "second = ParkedSleep::spawn_unparked",
                ),
            ],
            "ProcessView::open",
        ),
        (
            "publish_deferral_matches_full_publication_step_for_step",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "candidate_admission_keeps_exact_retained_and_local_stale_view_ids",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "pressure_service_pass_evicts_exploratory_view_to_admit_selected_at_capacity",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "pressure_service_pass_without_evictable_view_rules_out_after_refusing_probe",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "pressure_service_pass_never_evicts_parked_head_view",
            &[(
                "wait_sleep_child_settled(headpeer.pid());",
                "headpeer = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "collected_finish_nonempty_rejection_keeps_actual_collision_until_disposition",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "collected_finish_pressure_head_disposes_without_refresh",
            &[(
                "wait_sleep_child_settled(headpeer.pid());",
                "headpeer = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "owned_run_under_cgroup_scope_ignores_descendant_exec",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "pid_target_exec_ignores_execs_against_a_dead_view",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "named_pid_scan_failure_after_exit_gaps_instead_of_aborting",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "named_pid_with_live_view_still_discovers",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "late_holder_relief_preserves_protected_requests_and_bound",
            &[(
                "wait_sleep_child_settled(reaped.pid());",
                "reaped = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "loader_exhaustion_names_once_and_watch_still_stages",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "loader_reserve_holds_contexts_for_the_owned_child",
            &[(
                "wait_sleep_child_settled(sleeper.pid());",
                "sleeper = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "loader_reserve_refuses_member_arms_but_arms_the_child",
            &[
                (
                    "wait_sleep_child_settled(first_sleeper.pid());",
                    "first_sleeper = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(second_sleeper.pid());",
                    "let second_sleeper =",
                ),
            ],
            "ProcessView::open",
        ),
        (
            "scan_refusal_on_a_group_ended_before_its_scan_files_no_gap",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "scan_child_with_forced_ending",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "mid_scan_exit_race_goes_silent_but_counted",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "mid_scan_exit_race_with_live_group_stays_loud",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "mid_scan_proven_exit_keeps_non_exit_refusals_loud",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "mid_scan_exit_proof_exhausted_budget_proves_nothing",
            &[
                (
                    "wait_sleep_child_settled(child.pid());",
                    "child = ParkedSleep::spawn_unparked",
                ),
                (
                    "wait_sleep_child_settled(live.pid());",
                    "live = ParkedSleep::spawn_unparked",
                ),
            ],
            "ProcessView::open",
        ),
        (
            "mid_scan_exit_race_with_unreaped_exit_goes_silent_but_counted",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "stale_batch_shares_one_final_exit_budget",
            &[(
                "wait_sleep_child_settled(second.pid());",
                "second = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "postponement_check_shares_one_final_exit_budget",
            &[(
                "wait_sleep_child_settled(second.pid());",
                "second = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
        (
            "ending_scan_that_set_a_capture_stop_excuses_nothing",
            &[(
                "wait_sleep_child_settled(child.pid());",
                "child = ParkedSleep::spawn_unparked",
            )],
            "ProcessView::open",
        ),
    ];
    for (name, pairs, anchor) in settle_opens {
        let body = needle_fn_body(source, name);
        for (stmt, spawn) in pairs {
            let spawned: Vec<usize> = body
                .lines()
                .enumerate()
                .filter_map(|(idx, line)| {
                    line.split_once("//")
                        .map_or(line, |(code, _)| code)
                        .contains(spawn)
                        .then_some(idx)
                })
                .collect();
            assert_eq!(
                spawned.len(),
                1,
                "{name}: spawn marker {spawn:?} must occur exactly once"
            );
            let settle =
                needle_stmt_line(body, stmt).unwrap_or_else(|| panic!("{name}: no {stmt}"));
            let open = body
                .lines()
                .enumerate()
                .position(|(idx, line)| {
                    idx > spawned[0]
                        && line
                            .split_once("//")
                            .map_or(line, |(code, _)| code)
                            .contains(anchor)
                })
                .unwrap_or_else(|| panic!("{name}: no {anchor} call after the spawn"));
            assert!(spawned[0] < settle, "{name}: spawn must precede the settle");
            assert!(settle < open, "{name}: settle must precede the first open");
        }
    }
    // Tests pinning exact per-tick outcomes pin the wall tick quantum, so
    // the pins measure logic, not scheduler wall time under parallel load.
    let quantum_pins: [(&str, &str); 19] = [
        (
            "reconcile_quantum_zero_defers_the_whole_slice",
            "refresh_inventory_once(",
        ),
        (
            "max_scan_pids_bounds_initial_scan_and_refresh",
            "refresh_inventory_once(",
        ),
        (
            "refresh_requests_survive_allocation_exhaustion",
            "refresh_inventory_once(",
        ),
        (
            "id_exhaustion_publishes_skip_instead_of_failing",
            "refresh_inventory_once(",
        ),
        (
            "e06_shared_inode_control_stays_covered_across_rotation",
            "refresh_inventory_once(",
        ),
        (
            "e06_unique_provider_reached_within_bounded_frames",
            "refresh_inventory_once(",
        ),
        (
            "changed_inputs_between_builds_disable_candidate_reuse",
            "apply_ordinary_batch(",
        ),
        (
            "late_provider_keeps_single_active_slots_across_refreshes",
            "refresh_inventory_once(",
        ),
        (
            "ordinary_over_cap_refresh_performs_no_maps_sweep",
            "refresh_inventory_once(",
        ),
        (
            "refresh_newcomer_zombie_is_silent_like_a_reaped_exit",
            "refresh_inventory_once(",
        ),
        (
            "generic_terminal_assembly_discloses_late_discovery_window",
            "refresh_inventory_once(",
        ),
        (
            "lifecycle_exit_before_discovery_service_stays_explicitly_uncorroborated",
            "refresh_inventory_once(",
        ),
        (
            "exploratory_rotation_never_evicts_owned_views",
            "refresh_inventory_once(",
        ),
        (
            "exploratory_rotation_respects_per_pass_eviction_bound",
            "refresh_inventory_once(",
        ),
        (
            "pressure_all_blocked_fifo_refuses_once_then_advances",
            "refresh_inventory_once(",
        ),
        (
            "probationary_probe_completes_provider_free_newcomer_at_capacity",
            "refresh_inventory_once(",
        ),
        (
            "probationary_probe_keeps_provider_bearing_newcomer_queued_at_capacity",
            "refresh_inventory_once(",
        ),
        (
            "probationary_probe_refuses_without_a_complete_scan",
            "refresh_inventory_once(",
        ),
        (
            "lifecycle_completed_discovery_agreement_survives_real_child_exit",
            "refresh_inventory_once(",
        ),
    ];
    for (name, anchor) in quantum_pins {
        let body = needle_fn_body(source, name);
        let pin = needle_stmt_line(
            body,
            "engine.scheduler.set_tick_quantum_ns_for_test(u64::MAX);",
        )
        .unwrap_or_else(|| panic!("{name}: no tick-quantum pin"));
        // Anchored on the test's first tick, not on a later one:
        // moving the pin below the first controlled tick fails here.
        let tick = body
            .lines()
            .position(|line| {
                line.split_once("//")
                    .map_or(line, |(code, _)| code)
                    .contains(anchor)
            })
            .unwrap_or_else(|| panic!("{name}: no {anchor} call"));
        assert!(pin < tick, "{name}: pin must precede the first tick");
    }
    // `sh -c` wrapped members are reaped with their sleep grandchild: a
    // bare shell kill orphans a 600 s sleep that pollutes system-wide
    // enumerations. The guard's constructor waits for the grandchild, so
    // construction must precede the first scan; teardown pins the exact
    // loud `close` plus absence of the bare kill pair.
    for name in [
        "owned_tree_watch_repeat_after_file_overwrite_rereads_the_file",
        "owned_tree_watch_repeat_with_hook_bearing_hit_still_reproves",
        "owned_tree_watch_repeat_after_file_replace_by_rename_misses",
        "owned_tree_watch_repeat_getter_match_takes_full_path",
        "owned_tree_watch_repeat_over_unchanged_member_reads_no_file_bytes",
        "owned_tree_watch_repeat_counts_its_hits",
    ] {
        let body = needle_fn_body(source, name);
        assert!(
            needle_stmt_line(body, "sleeper.close();").is_some(),
            "{name}: no tree-kill statement"
        );
        assert!(
            needle_stmt_line(body, "sleeper.kill().expect(\"kill sleeper\");").is_none(),
            "{name}: bare shell kill is back"
        );
        let built = body
            .lines()
            .position(|line| {
                line.split_once("//")
                    .map_or(line, |(code, _)| code)
                    .contains("ShWrappedSleep::spawn")
            })
            .unwrap_or_else(|| panic!("{name}: no guard construction"));
        let scan = body
            .lines()
            .position(|line| {
                line.split_once("//")
                    .map_or(line, |(code, _)| code)
                    .contains("owned_tree_watch(")
            })
            .unwrap_or_else(|| panic!("{name}: no scan call"));
        assert!(
            built < scan,
            "{name}: guard construction must precede the first scan"
        );
    }
    // The guard's loud path stays loud: softening `close` to `let _`
    // would still reap via `Drop`, so only these whole-statement pins
    // kill that mutant.
    for stmt in [
        ".expect(\"ShWrappedSleep close lists its grandchild\");",
        ".expect(\"kill wrapped shell\");",
        "\"ShWrappedSleep close orphaned its sleep grandchild {pid}\"",
    ] {
        assert!(
            needle_stmt_line(source, stmt).is_some(),
            "close lost its loud statement {stmt:?}"
        );
    }
    // The peer wait requires the runner's cooperative READY report
    // (written past `dlopen`, so the loader is done); stability and
    // wchan inferences are gone. The window-hit helper rejects stale
    // hits: the kill starts the ~160 ms teardown window, so a late hit
    // is near its end.
    // The window-hit acceptance pins the whole `&& fresh` condition:
    // deleting the freshness clause fails here.
    let window = needle_fn_body(source, "teardown_spawn_until_window_hit");
    assert!(
        needle_stmt_line(
            window,
            "if pidfd_unready && kill_succeeds && census_unproven && still_window && fresh {"
        )
        .is_some(),
        "window-hit helper: no freshness clause"
    );
    // The seed handshake pins both joints: the waiter's exact READY
    // report check and the runner template's exact report print.
    // Deleting either fails here (the behavioral tests would only time
    // out after 10 s).
    let peer = needle_fn_body(source, "wait_loaded_seed_peer");
    assert!(
        needle_stmt_line(
            peer,
            "if std::fs::read_to_string(ready).is_ok_and(|report| report == \"READY\\n\") {"
        )
        .is_some(),
        "peer wait: no READY report check"
    );
    let template = needle_fn_body(source, "loaded_seed_provider_with_seed_table");
    assert!(
        template.contains("fputs(\"READY\\n\", ready)"),
        "seed runner template: no READY report"
    );
    // The backoff-restart member proves settled-shell before its scans:
    // the shell prints READY past its own startup, and the test asserts
    // the exact bytes before the first scan driver.
    let restart = needle_fn_body(source, "owned_tree_watch_exec_restarts_the_backoff_streak");
    assert!(
        needle_stmt_line(
            restart,
            "assert_eq!(&ready, b\"READY\", \"the member printed READY past startup\");"
        )
        .is_some(),
        "exec-restart member: no READY proof"
    );
    // The fd-inheritor test proves the death cause, not just
    // disappearance: a natural sleep expiry must fail it loudly.
    let inheritor = needle_fn_body(source, "fd_inheritor_dies_with_spawning_thread");
    assert!(
        needle_stmt_line(
            inheritor,
            "assert_fd_inheritor_killed_by_parent_death(status);"
        )
        .is_some(),
        "fd-inheritor test: no death-cause proof"
    );
    // The static-sleeper spawner parks every child it returns.
    let opus = needle_fn_body(source, "opus_spawn_static_sleeps");
    assert!(
        needle_stmt_line(opus, "wait_sleep_child_parked(guard.pid());").is_some(),
        "opus: no parked statement"
    );
    // Ban needles, built at runtime so this needle's own source never
    // matches them.
    let banned_basename = ["name", "==", "\"sleep\""].join(" ");
    let ends_with_sleep = ["ends_with(", "\"sleep\")"].concat();
    let target_not_self = ["target", "!=", "self_exe"].join(" ");
    assert!(
        !opus.contains(&target_not_self),
        "opus: exe-link-only loop is back"
    );
    // The alien census site parks before its first census read (no SIGSTOP).
    let alien = needle_fn_body(source, "peer_census_alignment_respawns_a_mismatched_peer");
    let settle = needle_stmt_line(alien, "wait_sleep_child_parked(alien_pid);")
        .expect("alien: no parked statement");
    let census = alien
        .lines()
        .position(|line| line.contains("peer_maps_census(alien_pid)"))
        .expect("alien: no census read");
    assert!(settle < census, "alien: park must precede the census");
    assert!(
        !alien.contains(&ends_with_sleep),
        "alien: exe-link-only poll is back"
    );
    // Global bans: no basename-only exe poll loop may reappear anywhere;
    // the only ends_with poll left is the post-settle assertion in the
    // loader-name twin; the only target-not-self loop left is the
    // additionally guarded e06 spawner; the image-gated spelling appears
    // only in the settled helper.
    let image_gated = ["image", "!=", "this_image"].join(" ");
    assert!(
        !source.contains(&banned_basename),
        "a basename-only exe poll loop is back"
    );
    assert_eq!(
        source.matches(&ends_with_sleep).count(),
        1,
        "an exe-link-only ends_with poll is back (want only the loader-name assert)"
    );
    assert_eq!(
        source.matches(&target_not_self).count(),
        1,
        "an exe-link-only readiness loop is back (want only the e06 guarded site)"
    );
    assert_eq!(
        source.matches(&image_gated).count(),
        1,
        "an ungated exe comparison is back (want only the settled helper)"
    );
    // Fixture lifetimes: no short sleep may reappear. A 30 s child can
    // genuinely exit mid-test when its thread stalls under parallel load,
    // which the pin path then reports as an exited generation. Every ban
    // carries its trailing delimiter, so the 600 s replacements never
    // match.
    for (parts, what) in [
        (&[".arg(\"", "30\")"][..], "short sleep arg"),
        (&[".arg(\"", "60\")"][..], "short sleep arg"),
        (&[".arg(\"", "120\")"][..], "short sleep arg"),
        (&["sleep ", "30\""][..], "short shell sleep"),
        (&["sleep ", "60\""][..], "short shell sleep"),
        (&["\"sleep\", \"", "30\""][..], "short list sleep"),
        (&["\"sleep\", \"", "60\""][..], "short list sleep"),
        (&["[\"", "60\"]"][..], "short fallback sleep"),
        (&["CString::new(\"", "30\")"][..], "short raw-exec sleep"),
        (&["CString::new(\"", "60\")"][..], "short raw-exec sleep"),
        (&["tv_sec: ", "30,"][..], "short raw nanosleep"),
        (&["tv_sec: ", "60,"][..], "short raw nanosleep"),
    ] {
        let banned = parts.concat();
        assert!(!source.contains(&banned), "{what} is back: {banned:?}");
    }
}
