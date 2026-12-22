
/// Each settle sits between its own spawn and the first open that can see it.
fn settled_children_wait_between_spawn_and_open(source: &str) {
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
}
