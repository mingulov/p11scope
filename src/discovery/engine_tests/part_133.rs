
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
    stopped_members_settle_before_the_stop(source);
    parked_children_wait_before_discovery(source);
    parked_children_wait_between_spawn_and_scan(source);
    guards_are_built_before_the_scan(source);
    guard_constructors_prove_readiness(source);
    guard_teardown_kills_before_it_waits(source);
    every_converted_site_keeps_its_guard(source);
    settled_children_wait_between_spawn_and_open(source);
    tick_outcome_tests_pin_the_quantum(source);
    shell_members_are_closed_by_their_guard(source);
    teardown_and_seed_handshakes_stay_exact(source);
    no_exe_link_only_wait_returns(source);
    no_short_lived_sleep_returns(source);
}

/// Every stop follows the settle of the same child.
fn stopped_members_settle_before_the_stop(source: &str) {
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
}

/// The parked wait precedes the scan.
fn parked_children_wait_before_discovery(source: &str) {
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
}

/// One consumer: test, (wait statement, spawn marker) pairs, scan anchor.
type ParkedGroup = (
    &'static str,
    &'static [(&'static str, &'static str)],
    &'static str,
);

/// Each park sits between its own spawn and the first scan that can see it.
fn parked_children_wait_between_spawn_and_scan(source: &str) {
    // Census/shape consumers with explicit park calls: (test, (parked
    // statement, spawn marker) pairs, scan anchor). Each park must sit
    // strictly between its own spawn and the first scan that can consume
    // that child: scans before the spawn cannot, so anchoring on the
    // park alone would accept a park moved below the first consuming
    // scan. Guard-constructed sites live in `ctor_order` below instead.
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
}
