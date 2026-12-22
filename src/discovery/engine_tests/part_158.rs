
/// Tests of exact per-tick outcomes pin the tick quantum.
fn tick_outcome_tests_pin_the_quantum(source: &str) {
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
}

/// Shell members are built and closed through their guard.
fn shell_members_are_closed_by_their_guard(source: &str) {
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
}

/// The window, seed, restart, inheritor and static-sleeper waits stay exact.
fn teardown_and_seed_handshakes_stay_exact(source: &str) {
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
}

/// No wait may accept a child by its exe link alone.
fn no_exe_link_only_wait_returns(source: &str) {
    // Ban needles, built at runtime so this needle's own source never
    // matches them.
    let banned_basename = ["name", "==", "\"sleep\""].join(" ");
    let ends_with_sleep = ["ends_with(", "\"sleep\")"].concat();
    let target_not_self = ["target", "!=", "self_exe"].join(" ");
    let opus = needle_fn_body(source, "opus_spawn_static_sleeps");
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
}

/// Every fixture outlives its test.
fn no_short_lived_sleep_returns(source: &str) {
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
