use std::path::{Path, PathBuf};

/// Compile one real native unit for host through its harness. Returns the
/// work dir (for cleanup) and the scenario binary.
fn compile_harness(source_file: &str, tag: &str, scenario: &str) -> (PathBuf, PathBuf) {
    let native = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("crates/ebpf/native");
    let source = if source_file.contains('/') {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(source_file)
    } else {
        native.join(source_file)
    };
    assert!(
        source.is_file(),
        "harness source {} must exist",
        source.display()
    );
    let work = std::env::temp_dir().join(format!(
        "p11scope-loader-gate-{tag}-{scenario}-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&work).expect("harness work dir");
    let binary = work.join("harness");
    let cwd = std::env::current_dir().expect("cwd");
    let compiler = clang_resolve::resolve_executable_in(
        "clang-18",
        &std::env::var_os("PATH").unwrap_or_default(),
        &cwd,
    )
    .expect("host harness needs an executable clang-18 on PATH");
    let mut command = std::process::Command::new(&compiler);
    command
        .args([
            "-O1",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unknown-attributes",
            "-pthread",
        ])
        .arg("-I")
        .arg(&native)
        .arg(&source)
        .arg("-o")
        .arg(&binary);
    if tag == "owner-gate" || tag == "tickets" || tag == "tickets-hook" {
        command.arg("-DP11SCOPE_LOADER_GATE");
    }
    if tag == "gate-hook" {
        command.arg("-DGATE_HOST_CAS_HOOK");
    }
    if tag == "tickets-hook" {
        command.arg("-DIMAGE_HOST_CAS_HOOK");
    }
    let compile = command.output().expect("spawn host cc for the harness");
    assert!(
        compile.status.success(),
        "harness must compile -Werror-clean: {}",
        String::from_utf8_lossy(&compile.stderr)
    );
    (work, binary)
}

/// Run one harness scenario: the binary exits nonzero on any failed check,
/// and the ASSERT lines below pin the evidence shape so a vacuous PASS
/// cannot slip through.
fn run_scenario(binary: &Path, scenario: &str, asserts: &[&str]) {
    let run = std::process::Command::new(binary)
        .arg(scenario)
        .output()
        .expect("run harness scenario");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "harness scenario {scenario} must pass:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains(&format!("SCENARIO {scenario} PASS")),
        "scenario {scenario} must print PASS:\n{stdout}"
    );
    for needle in asserts {
        assert!(
            stdout.contains(needle),
            "scenario {scenario} must show {needle}:\n{stdout}"
        );
    }
}

fn drive_gate(scenario: &str, asserts: &[&str]) {
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate", scenario);
    run_scenario(&binary, scenario, asserts);
    let _ = std::fs::remove_dir_all(&work);
}

fn drive_gate_hook(scenario: &str, asserts: &[&str]) {
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate-hook", scenario);
    run_scenario(&binary, scenario, asserts);
    let _ = std::fs::remove_dir_all(&work);
}

fn drive_tickets(scenario: &str, asserts: &[&str]) {
    let (work, binary) = compile_harness(
        "tests/fixtures/image-identity/ticket_query_tests.c",
        "tickets",
        scenario,
    );
    run_scenario(&binary, scenario, asserts);
    let _ = std::fs::remove_dir_all(&work);
}

fn drive_tickets_hook(scenario: &str, asserts: &[&str]) {
    let (work, binary) = compile_harness(
        "tests/fixtures/image-identity/ticket_query_tests.c",
        "tickets-hook",
        scenario,
    );
    run_scenario(&binary, scenario, asserts);
    let _ = std::fs::remove_dir_all(&work);
}

/// T-L2c healthy twin: a generation-1 adapter token admits and resolves.
#[test]
fn loader_gate_harness_admit_lookup_healthy() {
    drive_gate(
        "admit-lookup-healthy",
        &[
            "ASSERT admit_slot5_gen1_zero",
            "ASSERT lookup_token_resolves_slot5",
            "ASSERT row5_armed",
            "ASSERT admitted_counted_once",
            "ASSERT no_diag_cells",
        ],
    );
}

/// T-L2c failure twins: stale, foreign, burned, malformed and oversized
/// cookies refuse closed with counted refusals.
#[test]
fn loader_gate_harness_refuse_twins() {
    drive_gate(
        "refuse-twins",
        &[
            "ASSERT burned_gen1_refuses",
            "ASSERT future_gen3_refuses",
            "ASSERT foreign_slot_refuses",
            "ASSERT zero_refuses",
            "ASSERT over_40_bits_refuses",
            "ASSERT nine_refusals_counted",
        ],
    );
}

/// Old-format cookies fail closed at lookup after the atomic cutover.
#[test]
fn loader_gate_harness_old_format_after_cutover() {
    drive_gate(
        "old-format-after-cutover",
        &[
            "ASSERT old_absent_refuses",
            "ASSERT old_delta_refuses",
            "ASSERT twin_slot_empty_refuses",
            "ASSERT four_refusals_counted",
        ],
    );
}

/// The twin hazard at the native seam: a delta-0 old-format cookie is
/// indistinguishable from its generation-1 token.
#[test]
fn loader_gate_harness_old_format_twin_requires_quiescence() {
    drive_gate(
        "old-format-twin-requires-quiescence",
        &["ASSERT twin_resolves_indistinguishable"],
    );
}

/// Every old-format absent cookie is a generation-2 twin of its case slot.
#[test]
fn loader_gate_harness_old_absent_gen2_resolves() {
    drive_gate(
        "old-absent-gen2-resolves",
        &[
            "ASSERT absent_ctx1_resolves_slot0",
            "ASSERT absent_ctx3_resolves_slot2",
            "ASSERT twins_refuse_nothing",
        ],
    );
}

/// Every old-format present cookie with 0 <= d < 2^31 is a
/// generation-2d+1 twin of its case slot.
#[test]
fn loader_gate_harness_old_delta1_gen3_resolves() {
    drive_gate(
        "old-delta1-gen3-resolves",
        &[
            "ASSERT delta1_ctx1_resolves_slot0",
            "ASSERT delta5_ctx3_resolves_slot2",
            "ASSERT twins_refuse_nothing",
        ],
    );
}

/// Every START-removal reason retires with its owned end report; no
/// identity recycles before acknowledgement.
#[test]
fn loader_gate_harness_retire_no_recycle() {
    drive_gate(
        "retire-no-recycle",
        &[
            "ASSERT row_retired_owned",
            "ASSERT retired_lookup_refuses",
            "ASSERT same_gen_no_recycle",
            "ASSERT next_gen_no_recycle",
            "ASSERT three_retired_counted",
        ],
    );
}

/// Reason mapping is exact; unknown reasons never retire a row.
#[test]
fn loader_gate_harness_reason_map() {
    drive_gate(
        "reason-map",
        &[
            "ASSERT return_maps_end",
            "ASSERT collision_maps_no_end",
            "ASSERT exec_exit_maps_abandon",
            "ASSERT reason99_maps_none",
            "ASSERT unknown_reason_refuses",
            "ASSERT row_stays_armed",
            "ASSERT end_owned",
        ],
    );
}

/// Prepared-cancellation debt is preserved: an admitted row with no
/// producer stays armed and occupied.
#[test]
fn loader_gate_harness_admit_without_producer_keeps_debt() {
    drive_gate(
        "admit-without-producer-keeps-debt",
        &[
            "ASSERT armed_resolves",
            "ASSERT double_admit_untracked",
            "ASSERT row_still_armed",
            "ASSERT armed_past_cutover",
        ],
    );
}

/// The cutover is a one-way latch with strict post-cutover accounting.
#[test]
fn loader_gate_harness_cutover_latch() {
    drive_gate(
        "cutover-latch",
        &[
            "ASSERT pre_cutover_untracked",
            "ASSERT second_cutover_refuses",
            "ASSERT latch_holds",
            "ASSERT post_cutover_counted",
        ],
    );
}

/// Malformed control fails closed without touching rows: a zero
/// limit, a wrong row format, a missing control map and a missing
/// acknowledgement map all refuse, and restoring the maps recovers.
#[test]
fn loader_gate_harness_bad_control() {
    drive_gate(
        "bad-control",
        &[
            "ASSERT bad_limit_admit_refuses",
            "ASSERT row_untouched",
            "ASSERT bad_format_admit_refuses",
            "ASSERT bad_format_hit_refuses",
            "ASSERT bad_format_latch_refuses",
            "ASSERT missing_ctl_refuses",
            "ASSERT missing_ack_hit_refuses",
            "ASSERT missing_ack_ack_refuses",
            "ASSERT missing_ack_both_counted",
            "ASSERT ack_restored_recovers",
        ],
    );
}

/// Ticket-query healthy twin: per-task queries observe factual issuance;
/// the watermark tracks every spent ticket including burns.
#[test]
fn loader_ticket_harness_query_healthy() {
    drive_tickets(
        "ticket-query-healthy",
        &[
            "ASSERT watermark_tracks_burns",
            "ASSERT burned_ticket_never_issues",
            "ASSERT tickets_strictly_increasing",
        ],
    );
}

/// Ticket-query failure twins: malformed inputs refuse with exact
/// statuses and spend nothing.
#[test]
fn loader_ticket_harness_query_failures() {
    drive_tickets(
        "ticket-query-failures",
        &[
            "ASSERT null_inputs_bad_task",
            "ASSERT no_control_refuses_quiet",
            "ASSERT bad_config_spends_nothing_readonly",
            "ASSERT zero_cell_and_quota_exact",
        ],
    );
}

/// G17-shaped crossing: issuance reaches exactly 262,144, then refuses.
#[test]
fn loader_ticket_harness_crosses_262144() {
    drive_tickets(
        "ticket-crosses-262144",
        &[
            "ASSERT watermark_reaches_262144",
            "ASSERT next_attempt_quota",
        ],
    );
}

/// The ticket query never reads self_exec_id (no-access page proof).
#[test]
fn loader_ticket_harness_ignores_exec_id() {
    drive_tickets(
        "ticket-ignores-exec-id",
        &["ASSERT ticket_query_ignores_exec_id"],
    );
}

/// L4b loader cells: arms count admits, retained charges live and
/// retired-unacknowledged rows until the acknowledged reclaim, the peak
/// is monotonic across retire/reclaim cycles.
#[test]
fn loader_gate_harness_l4b_counters() {
    drive_gate(
        "l4b-counters",
        &[
            "ASSERT arms_counted",
            "ASSERT retained_tracks_live",
            "ASSERT peak_tracks_max",
            "ASSERT reclaims_counted",
            "ASSERT peak_never_falls",
        ],
    );
}

/// Every counting cell saturates at the ceiling (2^32 below the u64
/// maximum) and never wraps; the verdict never depends on the count.
/// The retained gauge drains exactly through acknowledge cycles.
#[test]
fn loader_gate_harness_counter_saturation() {
    drive_gate(
        "counter-saturation",
        &[
            "ASSERT ceiling_pinned",
            "ASSERT admitted_saturates",
            "ASSERT admitted_never_wraps",
            "ASSERT refusals_saturate",
            "ASSERT retired_saturates",
            "ASSERT reclaims_saturate",
            "ASSERT retained_drains_exact",
            "ASSERT corrupt_saturates",
            "ASSERT corrupt_never_wraps",
            "ASSERT corrupt_row_untouched",
        ],
    );
}

/// A retired row refuses until the userspace acknowledgement lands for
/// its generation; exactly one successor generation admits after.
/// Ack-pending answers the third -2 (never counted) at any cutover
/// state, while wrong-state, wrong-generation and corrupt rows refuse
/// counted.
#[test]
fn loader_gate_harness_native_ack() {
    drive_gate(
        "native-ack",
        &[
            "ASSERT retired_refuses_until_ack",
            "ASSERT ack_pending_uncounted_post_cutover",
            "ASSERT ack_reclaims_exact_row",
            "ASSERT row_burned",
            "ASSERT successor_admits_once",
            "ASSERT successor_resolves",
            "ASSERT empty_slot_counted",
            "ASSERT armed_ack_refuses_counted",
            "ASSERT gen_mismatch_refuses",
            "ASSERT corrupt_word_refuses",
            "ASSERT corrupt_counted",
            "ASSERT ack_refusals_counted",
            "ASSERT bad_format_ack_refuses",
        ],
    );
}

/// G17-shaped cut: with B prepared, the 262,145th birth cuts to B
/// exactly once; B quota refuses honestly with counted refusals.
#[test]
fn loader_ticket_harness_bank_cut_once() {
    drive_tickets(
        "bank-cut-once",
        &[
            "ASSERT cut_flips_to_b_once",
            "ASSERT total_crosses_262144",
            "ASSERT b_quota_honest",
            "ASSERT bank_refusals_saturate",
        ],
    );
}

/// Retained routes: a pre-cut ticket still resolves from its bank
/// after the cut, and A storage is undisturbed by B traffic.
#[test]
fn loader_ticket_harness_bank_query_routes() {
    drive_tickets(
        "bank-query-routes",
        &[
            "ASSERT pre_cut_ticket_retained",
            "ASSERT post_cut_new_bank_b",
            "ASSERT a_storage_undisturbed",
        ],
    );
}

/// Probe-hit transaction through the exact producer call sequence:
/// healthy and pending hits keep refusals zero, genuine rejections
/// count exactly once.
#[test]
fn loader_gate_harness_hit_transaction() {
    drive_gate(
        "hit-transaction",
        &[
            "ASSERT hit_admits_fresh",
            "ASSERT hit_peer_resolves",
            "ASSERT hit_pending_uncounted",
            "ASSERT hit_reuse_admits_successor",
            "ASSERT hit_refusals_exact",
            "ASSERT hit_pre_cutover_admits",
        ],
    );
}

/// Stale floor: a retired generation never resurrects on its burned
/// row, and the successor admits over the floor. Mixed-shape words
/// are corruption, never verdicts.
#[test]
fn loader_gate_harness_hit_stale_floor() {
    drive_gate(
        "hit-stale-floor",
        &[
            "ASSERT floor_burned",
            "ASSERT stale_refused_after_reclaim",
            "ASSERT stale_row_stays_burned",
            "ASSERT successor_admits_over_floor",
            "ASSERT floor_one_refusal",
            "ASSERT gen0_live_refuses",
            "ASSERT gen0_live_counted_corrupt",
            "ASSERT gen0_live_untouched",
            "ASSERT gen5_virgin_refuses",
            "ASSERT gen5_virgin_counted_corrupt",
            "ASSERT gen5_virgin_untouched",
            "ASSERT mixed_shapes_both_counted",
        ],
    );
}

/// Eight threads race one token: all resolve, one admission counts.
#[test]
fn loader_gate_harness_hit_concurrent_same_token() {
    drive_gate(
        "hit-concurrent-same-token",
        &[
            "ASSERT same_token_all_resolve",
            "ASSERT same_token_admitted_once",
            "ASSERT same_token_no_refusals",
            "ASSERT same_token_gauge_once",
            "ASSERT same_token_no_loss",
            "ASSERT same_token_no_diag",
        ],
    );
}

/// Four threads race a successor generation: all resolve, one reclaim
/// and one admission count.
#[test]
fn loader_gate_harness_hit_successor_race() {
    drive_gate(
        "hit-successor-race",
        &[
            "ASSERT successor_all_resolve",
            "ASSERT successor_admitted_once",
            "ASSERT successor_reclaim_once",
            "ASSERT successor_no_refusals",
            "ASSERT successor_gauge_one",
            "ASSERT successor_no_loss",
            "ASSERT successor_no_diag",
        ],
    );
}

/// Ordered admission/reclaim crossings: the peak equals the true
/// maximum live count in both orders.
#[test]
fn loader_gate_harness_admission_reclaim_interleave() {
    drive_gate(
        "admission-reclaim-interleave",
        &[
            "ASSERT ordered_admit_first_resolves",
            "ASSERT ordered_ack_second_empties",
            "ASSERT ordered_admit_then_ack_peak_two",
            "ASSERT ordered_forward_counts_exact",
            "ASSERT ordered_ack_first_empties",
            "ASSERT ordered_admit_second_resolves",
            "ASSERT ordered_ack_then_admit_peak_one",
        ],
    );
}

/// Sixteen threads drive 64 slots through admit/retire/ack: every
/// count settles exactly; the peak is bounded and a short peak is
/// always reported through update_losses.
#[test]
fn loader_gate_harness_gauge_contention() {
    drive_gate(
        "gauge-contention",
        &[
            "ASSERT contended_admit_all_resolve",
            "ASSERT contended_admitted_exact",
            "ASSERT contended_retained_exact",
            "ASSERT contended_peak_bounded",
            "ASSERT contended_losses_bounded",
            "ASSERT contended_peak_or_reported",
            "ASSERT peak_survives_retire",
            "ASSERT contended_reclaim_exact",
            "ASSERT contended_retained_drains",
            "ASSERT contended_peak_frozen",
            "ASSERT contended_no_diag",
        ],
    );
}

/// Saturation under contention: operations take their verdicts while
/// both cells stop within the in-flight bound of the ceiling.
#[test]
fn loader_gate_harness_saturation_contention() {
    drive_gate(
        "saturation-contention",
        &[
            "ASSERT saturated_admit_succeeds",
            "ASSERT admitted_saturates_bounded",
            "ASSERT saturated_refuse_verdicts",
            "ASSERT refusals_saturate_bounded",
            "ASSERT saturation_peak_bounded",
            "ASSERT saturation_losses_bounded",
            "ASSERT saturation_peak_or_reported",
        ],
    );
}

/// Delayed acknowledgement: nine retired rows stay charged with zero
/// live rows, then drain exactly through acknowledged reclaims.
#[test]
fn loader_gate_harness_delayed_ack_retained() {
    drive_gate(
        "delayed-ack-retained",
        &[
            "ASSERT retired_nine_charged",
            "ASSERT peak_nine_despite_zero_armed",
            "ASSERT reuse_pending_uncounted",
            "ASSERT delayed_no_refusals",
            "ASSERT delayed_ack_drains",
            "ASSERT delayed_retained_drains",
            "ASSERT delayed_reclaims_nine",
            "ASSERT delayed_peak_never_falls",
        ],
    );
}

/// Quarantine: retired-never-acknowledged rows stay charged beside
/// live rows; fresh traffic resolves while quarantined reuse waits.
#[test]
fn loader_gate_harness_quarantine_retained() {
    drive_gate(
        "quarantine-retained",
        &[
            "ASSERT quarantine_nine_charged",
            "ASSERT eighteen_retained_nine_armed",
            "ASSERT nine_armed_out_of_range",
            "ASSERT quarantine_pending_forever",
            "ASSERT fresh_unaffected",
            "ASSERT quarantine_no_refusals",
        ],
    );
}

/// The hook binary replays every sequential scenario: identical PASS
/// verdicts plus the monotonic-word check on every attempted
/// transition (any I2 violation fails the scenario from inside).
#[test]
fn loader_gate_hook_binary_replays_sequential_scenarios() {
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate-hook", "sequential");
    for scenario in [
        "admit-lookup-healthy",
        "refuse-twins",
        "old-format-after-cutover",
        "old-format-twin-requires-quiescence",
        "old-absent-gen2-resolves",
        "old-delta1-gen3-resolves",
        "retire-no-recycle",
        "reason-map",
        "admit-without-producer-keeps-debt",
        "cutover-latch",
        "bad-control",
        "l4b-counters",
        "counter-saturation",
        "native-ack",
        "hit-transaction",
        "hit-stale-floor",
        "hit-concurrent-same-token",
        "hit-successor-race",
        "admission-reclaim-interleave",
        "gauge-contention",
        "saturation-contention",
        "delayed-ack-retained",
        "quarantine-retained",
    ] {
        run_scenario(&binary, scenario, &[]);
    }
    let _ = std::fs::remove_dir_all(&work);
}

/// A hit for g in flight across g's acknowledgement, reclaim and a
/// full successor generation refuses counted on the burned row.
#[test]
fn loader_gate_harness_claim_stale_across_cycle() {
    drive_gate_hook(
        "claim-stale-across-cycle",
        &[
            "ASSERT hit_parked_before_cas",
            "ASSERT cycle1_reclaims",
            "ASSERT cycle2_reclaims",
            "ASSERT row_burned_gen2",
            "ASSERT stale_in_flight_refuses",
            "ASSERT one_refusal_counted",
            "ASSERT two_admitted_counted",
            "ASSERT two_reclaimed_counted",
        ],
    );
}

/// A hit parked before its first read while a full cycle burns the
/// row re-reads the burned word and refuses counted.
#[test]
fn loader_gate_harness_stale_read_across_cycle() {
    drive_gate_hook(
        "stale-read-across-cycle",
        &[
            "ASSERT setup_admits_gen1",
            "ASSERT hit_parked_second_load",
            "ASSERT row_burned_under_hit",
            "ASSERT stale_reread_refuses",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// A successor hit reading a row whose retire is parked mid-CAS
/// refuses foreign-live counted; the retire then lands owned.
#[test]
fn loader_gate_harness_hit_admits_while_retire_in_flight() {
    drive_gate_hook(
        "hit-admits-while-retire-in-flight",
        &[
            "ASSERT retire_parked_before_cas",
            "ASSERT successor_refuses_live_row",
            "ASSERT foreign_refusal_counted",
            "ASSERT retire_lands_after_release",
            "ASSERT row_retired_owned",
        ],
    );
}

/// Reuse of a retired-but-unacknowledged row answers the third -2,
/// never counted. The acknowledgement comparison is exact 64-bit.
#[test]
fn loader_gate_harness_pre_ack_hit_sees_unacked_retired() {
    drive_gate_hook(
        "pre-ack-hit-sees-unacked-retired",
        &[
            "ASSERT reuse_pending_unacked",
            "ASSERT pending_never_counted",
            "ASSERT nothing_reclaimed",
            "ASSERT high_bits_still_pending",
            "ASSERT standalone_high_bits_pending",
            "ASSERT high_bits_never_counted",
            "ASSERT exact_ack_fuses",
            "ASSERT fused_counts_exact",
        ],
    );
}

/// A standalone ack racing a parked T4 winner observes the fused word
/// through K1 uncounted; the winner's counts settle on release.
#[test]
fn loader_gate_harness_reuse_count_lag() {
    drive_gate_hook(
        "reuse-count-lag",
        &[
            "ASSERT winner_parked_before_counts",
            "ASSERT fused_word_visible",
            "ASSERT lagging_ack_sees_fused",
            "ASSERT reclaim_lags_visible",
            "ASSERT two_admitted_settled",
            "ASSERT one_reclaim_settled",
            "ASSERT gauge_untouched_by_fuse",
        ],
    );
}

/// A burned generation never re-admits even with the ACK map advanced
/// past it. A second acknowledgement for it is an uncounted no-op.
/// An own-generation retired row answers pending, never reuses.
#[test]
fn loader_gate_harness_burned_generation_never_readmits() {
    drive_gate_hook(
        "burned-generation-never-readmits",
        &[
            "ASSERT own_retired_pending",
            "ASSERT pending_never_counted",
            "ASSERT burned_refuses_past_ack",
            "ASSERT floor_holds",
            "ASSERT counts_stable",
            "ASSERT second_ack_noop",
            "ASSERT reclaim_counted_once",
            "ASSERT refusals_stable",
        ],
    );
}

/// A lookup during a parked T1 winner's count lag resolves; the
/// admission and gauge settle on release. A reclaim drop landing
/// before the matching add reads the gauge as -1 for that moment.
#[test]
fn loader_gate_harness_admit_count_lag() {
    drive_gate_hook(
        "admit-count-lag",
        &[
            "ASSERT winner_parked_before_counts",
            "ASSERT armed_word_visible",
            "ASSERT lookup_resolves_during_lag",
            "ASSERT admission_lags_visible",
            "ASSERT gauge_lags_visible",
            "ASSERT one_admitted_settled",
            "ASSERT gauge_settled",
            "ASSERT phase2_winner_parked",
            "ASSERT phase2_reclaim",
            "ASSERT phase2_gauge_minus_one",
            "ASSERT phase2_two_admitted",
            "ASSERT phase2_two_reclaimed",
            "ASSERT phase2_gauge_settled_zero",
        ],
    );
}

/// A retire landing during a parked T1 winner's count lag owns the
/// row; the winner's admission and gauge add settle after it. A
/// successor then waits unacked and admits once acknowledged.
#[test]
fn loader_gate_harness_retire_during_admit_accounting() {
    drive_gate_hook(
        "retire-during-admit-accounting",
        &[
            "ASSERT winner_parked_before_counts",
            "ASSERT retire_lands_during_lag",
            "ASSERT admission_still_lagging",
            "ASSERT one_admitted_settled",
            "ASSERT row_retired_owned",
            "ASSERT gauge_charges_retired",
            "ASSERT unacked_successor_pending",
            "ASSERT acked_successor_admits",
            "ASSERT successor_armed",
            "ASSERT fuse_counts_exact",
            "ASSERT gauge_holds_live",
        ],
    );
}

/// A standalone ack parked before T3 while a fused hit wins observes
/// the fused word through K1 uncounted; the reclaim counts once.
#[test]
fn loader_gate_harness_ack_races_fused_reuse() {
    drive_gate_hook(
        "ack-races-fused-reuse",
        &[
            "ASSERT ack_parked_before_cas",
            "ASSERT fused_hit_wins_race",
            "ASSERT fused_counts_visible",
            "ASSERT losing_ack_returns_k1",
            "ASSERT reclaim_counted_once",
        ],
    );
}

/// At the maximum floor no generation admits and every hit refuses.
#[test]
fn loader_gate_harness_floor_max_exhausts() {
    drive_gate_hook(
        "floor-max-exhausts",
        &[
            "ASSERT max_gen_burned_refuses",
            "ASSERT gen1_stale_refuses",
            "ASSERT max_gen_admit_refuses",
            "ASSERT four_refusals_counted",
            "ASSERT floor_frozen",
        ],
    );
}
