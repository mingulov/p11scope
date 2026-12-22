
/// Guard construction precedes the first scan.
fn guards_are_built_before_the_scan(source: &str) {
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
}

/// Spawners and guard constructors wait for the child they return.
fn guard_constructors_prove_readiness(source: &str) {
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
}

/// The guards kill what they recorded before they wait.
fn guard_teardown_kills_before_it_waits(source: &str) {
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
}
