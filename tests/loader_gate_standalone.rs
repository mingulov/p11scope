//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! T-L2/T-L2c native seam: the real `crates/ebpf/native/loader_gate.c` is
//! compiled for host through `loader_gate_harness.c` with stub map storage
//! and driven through admit/lookup/retire/cutover scenarios, and the real
//! `image_identity.c` ticket-query extends are driven through
//! `tests/fixtures/image-identity/ticket_query_tests.c`. Kernel facts
//! (verifier, load, attach) are proven in later stages, not here.
//! Unprivileged and permanent.

/// Shared by path with the build script and other harnesses, which use the
/// helpers this file does not call; the allowance covers only that module.
#[path = "../build_support/clang_resolve.rs"]
#[allow(dead_code)]
mod clang_resolve;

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

/// Three unacknowledged generations force one hit through four word
/// changes; the fifth step counts undecided and refuses.
#[test]
fn loader_gate_harness_undecided_counted() {
    drive_gate_hook(
        "undecided-counted",
        &[
            "ASSERT three_admitted_unacked",
            "ASSERT nothing_reclaimed",
            "ASSERT hit_parked_before_cas",
            "ASSERT exhausted_hit_refuses",
            "ASSERT one_refusal_counted",
            "ASSERT one_undecided_counted",
            "ASSERT fourth_floor_visible",
        ],
    );
}

/// A hit compare-and-swap against a same-code newer-generation word
/// fails: the compare is generation-exact, not code-only.
#[test]
fn loader_gate_harness_cas_rejects_same_code_newer_generation() {
    drive_gate_hook(
        "cas-rejects-same-code-newer-generation",
        &[
            "ASSERT hit_parked_before_cas",
            "ASSERT peer_fuses_gen2",
            "ASSERT peer_retires_gen2",
            "ASSERT same_code_newer_gen_visible",
            "ASSERT stale_cas_loses_pending",
            "ASSERT retire_stands",
            "ASSERT two_admitted_counted",
            "ASSERT one_reclaim_counted",
        ],
    );
}

/// Three threads race one fused reuse: all resolve, one reclaim and
/// one admission count.
#[test]
fn loader_gate_harness_concurrent_fused_reuse_trio() {
    drive_gate_hook(
        "concurrent-fused-reuse-trio",
        &[
            "ASSERT trio_all_resolve",
            "ASSERT trio_admitted_once",
            "ASSERT trio_reclaim_once",
            "ASSERT trio_no_refusals",
            "ASSERT trio_gauge_one",
        ],
    );
}

/// A hit parked across three full generations fails its
/// compare-and-swap on the newer word and refuses stale, counted.
#[test]
fn loader_gate_harness_claim_stale_across_two_cycles() {
    drive_gate_hook(
        "claim-stale-across-two-cycles",
        &[
            "ASSERT hit_parked_before_cas",
            "ASSERT cycle3_reclaims",
            "ASSERT row_burned_gen3",
            "ASSERT stale_two_cycles_refuses",
            "ASSERT one_refusal_counted",
            "ASSERT three_admitted_counted",
            "ASSERT three_reclaimed_counted",
            "ASSERT gauge_settled_zero",
        ],
    );
}

/// Two concurrent admits for one slot: one winner, the loser refuses
/// counted.
#[test]
fn loader_gate_harness_admit_concurrent_one_winner() {
    drive_gate_hook(
        "admit-concurrent-one-winner",
        &[
            "ASSERT admit_parked_before_cas",
            "ASSERT peer_admits_first",
            "ASSERT row_armed",
            "ASSERT loser_refuses",
            "ASSERT one_admitted_counted",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// Two retires for one live row: one winner, the loser refuses counted
/// on the untouched retired row.
#[test]
fn loader_gate_harness_retire_double_one_winner() {
    drive_gate_hook(
        "retire-double-one-winner",
        &[
            "ASSERT retire_parked_before_cas",
            "ASSERT peer_retires_first",
            "ASSERT row_retired",
            "ASSERT loser_refuses",
            "ASSERT retired_row_untouched",
            "ASSERT one_retired_counted",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// A successor hit landing in the unacknowledged retire window stays
/// pending uncounted; the retire then completes owned.
#[test]
fn loader_gate_harness_retire_window_unacked_pending() {
    drive_gate_hook(
        "retire-window-unacked-pending",
        &[
            "ASSERT retire_parked_after_cas",
            "ASSERT retired_word_visible",
            "ASSERT successor_pending_in_window",
            "ASSERT successor_still_pending",
            "ASSERT pending_never_counted",
            "ASSERT retire_completes_after_release",
            "ASSERT one_retired_counted",
        ],
    );
}

/// A retire parked while the slot moves to a successor refuses counted
/// on release; the successor word is untouched.
#[test]
fn loader_gate_harness_retire_stale_across_cycle() {
    drive_gate_hook(
        "retire-stale-across-cycle",
        &[
            "ASSERT retire_parked_before_cas",
            "ASSERT peer_reclaims",
            "ASSERT successor_admits",
            "ASSERT successor_armed",
            "ASSERT stale_retire_refuses",
            "ASSERT successor_untouched",
            "ASSERT one_refusal_counted",
        ],
    );
}

/// Two acknowledgements racing one retired row: one reclaim counts,
/// both return 0, nothing refuses.
#[test]
fn loader_gate_harness_ack_concurrent_one_winner() {
    drive_gate_hook(
        "ack-concurrent-one-winner",
        &[
            "ASSERT ack_parked_before_cas",
            "ASSERT peer_reclaims_first",
            "ASSERT row_burned",
            "ASSERT loser_reads_burned_zero",
            "ASSERT one_reclaim_counted",
            "ASSERT no_refusals",
        ],
    );
}

/// An acknowledgement parked across a successor cycle returns 0
/// through K1 uncounted; the successor's own acknowledgement later
/// succeeds on the untouched row.
#[test]
fn loader_gate_harness_ack_stale_across_cycle() {
    drive_gate_hook(
        "ack-stale-across-cycle",
        &[
            "ASSERT ack_parked_before_cas",
            "ASSERT peer_reclaims_gen1",
            "ASSERT successor_retired_visible",
            "ASSERT stale_ack_reads_past_zero",
            "ASSERT successor_stays_retired",
            "ASSERT successor_ack_succeeds",
            "ASSERT two_reclaimed_counted",
        ],
    );
}

/// An acknowledgement before userspace stored its generation answers
/// -2, uncounted, with the row untouched.
#[test]
fn loader_gate_harness_ack_pending() {
    drive_gate_hook(
        "ack-pending",
        &[
            "ASSERT ack_pending_unacked",
            "ASSERT pending_never_counted",
            "ASSERT row_untouched",
            "ASSERT nothing_reclaimed",
        ],
    );
}

/// A fused-reuse hit losing its compare-and-swap twice resolves on
/// its third read.
#[test]
fn loader_gate_harness_hit_reuse_loses_twice() {
    drive_gate_hook(
        "hit-reuse-loses-twice",
        &[
            "ASSERT hit_parked_first_cas",
            "ASSERT peer_reclaims_first",
            "ASSERT hit_parked_second_cas",
            "ASSERT peer_admits_gen2",
            "ASSERT held_hit_resolves_third_read",
            "ASSERT two_admitted_counted",
            "ASSERT one_reclaim_counted",
        ],
    );
}

/// Every invalid word shape at every entry point refuses -1 with the
/// row untouched; the reading entries also count corrupt.
#[test]
fn loader_gate_harness_corrupt_word_refuses() {
    drive_gate_hook(
        "corrupt-word-refuses",
        &[
            "ASSERT hit_refuses_corrupt",
            "ASSERT hit_corrupt_counted",
            "ASSERT admit_refuses_corrupt",
            "ASSERT admit_corrupt_counted",
            "ASSERT lookup_refuses_corrupt",
            "ASSERT lookup_corrupt_untouched",
            "ASSERT retire_refuses_corrupt",
            "ASSERT retire_corrupt_untouched",
            "ASSERT ack_refuses_corrupt",
            "ASSERT ack_corrupt_counted",
            "ASSERT no_undecided",
        ],
    );
}

/// Lookup resolves only the exact live word: retired, burned and
/// successor words under an admitted cookie refuse.
#[test]
fn loader_gate_harness_lookup_exact_word() {
    drive_gate_hook(
        "lookup-exact-word",
        &[
            "ASSERT live_resolves",
            "ASSERT retired_refuses",
            "ASSERT burned_refuses",
            "ASSERT stale_gen_refuses",
            "ASSERT live_successor_resolves",
            "ASSERT three_refusals_counted",
        ],
    );
}

/// A wrong acknowledgement value on either consuming path reads
/// pending; only the exact generation fuses.
#[test]
fn loader_gate_harness_ack_word_mismatch_pending() {
    drive_gate_hook(
        "ack-word-mismatch-pending",
        &[
            "ASSERT wrong_ack_hit_pending",
            "ASSERT wrong_ack_ack_pending",
            "ASSERT mismatch_row_untouched",
            "ASSERT pending_never_counted",
            "ASSERT exact_ack_fuses",
            "ASSERT successor_armed",
        ],
    );
}

/// The C row-word codec agrees with the ebpf-common codec on every
/// golden vector: encodings match, validity matches, emptiness
/// matches. Pins the two sides to each other, not to prose.
#[test]
fn loader_gate_row_word_codec_matches_rust() {
    use p11scope_ebpf_common::{LoaderGateCode, loader_gate_decode, loader_gate_encode};
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate", "codec-golden");
    let run = std::process::Command::new(&binary)
        .arg("codec-golden")
        .output()
        .expect("run codec-golden scenario");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "codec-golden must pass:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains("SCENARIO codec-golden PASS"),
        "codec-golden must print PASS:\n{stdout}"
    );
    let mut encodes = 0u32;
    let mut valids = 0u32;
    let mut empties = 0u32;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("ENCODE ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().expect("u64 field"))
                .collect();
            assert_eq!(fields.len(), 3, "ENCODE line shape: {line}");
            let generation = u32::try_from(fields[0]).expect("u32 generation");
            let code = u32::try_from(fields[1]).expect("u32 code");
            let rust = loader_gate_encode(
                generation,
                LoaderGateCode::from_raw(code).expect("known code"),
            );
            assert_eq!(rust, fields[2], "C and Rust encode {generation}:{code}");
            encodes += 1;
        } else if let Some(rest) = line.strip_prefix("VALID ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().expect("u64 field"))
                .collect();
            assert_eq!(fields.len(), 2, "VALID line shape: {line}");
            assert_eq!(
                loader_gate_decode(fields[0]).is_ok(),
                fields[1] == 1,
                "C and Rust validity of {:#018x}",
                fields[0]
            );
            valids += 1;
        } else if let Some(rest) = line.strip_prefix("EMPTY ") {
            let fields: Vec<u64> = rest
                .split_whitespace()
                .map(|f| f.parse().expect("u64 field"))
                .collect();
            assert_eq!(fields.len(), 2, "EMPTY line shape: {line}");
            let code = fields[0] as u32;
            assert_eq!(
                code == LoaderGateCode::Virgin.raw() || code == LoaderGateCode::Burned.raw(),
                fields[1] == 1,
                "C and Rust emptiness of {:#018x}",
                fields[0]
            );
            empties += 1;
        }
    }
    assert_eq!(
        (encodes, valids, empties),
        (9, 14, 14),
        "golden line counts"
    );
    let _ = std::fs::remove_dir_all(&work);
}

/// Bank-qualified identity: A holds its identity while B reissues
/// the local ticket; identities stay distinct and stable.
#[test]
fn loader_ticket_harness_identity_distinct() {
    drive_tickets(
        "identity-distinct",
        &[
            "ASSERT identity_a_legacy_cookie",
            "ASSERT identity_b_disjoint",
            "ASSERT identity_a_survives_cut",
            "ASSERT identity_b_requery_stable",
            "ASSERT identity_ticket_stays_local",
            "ASSERT identity_watermark_monotonic",
        ],
    );
}

/// Full bank lifecycle: stale-cut refusal, exactly-once fold,
/// re-prepare under a fresh incarnation, reissue without repeats.
#[test]
fn loader_ticket_harness_bank_fold_lifecycle() {
    drive_tickets(
        "bank-fold-lifecycle",
        &[
            "ASSERT stale_cut_refuses_until_folded",
            "ASSERT fold_claim_retires_once",
            "ASSERT fold_never_repeats",
            "ASSERT reprepare_cuts_back_fresh",
            "ASSERT reissue_never_repeats_cookie",
            "ASSERT watermark_monotonic_across_incarnations",
        ],
    );
}

/// Eight threads race the fold claim and the re-prepare: each
/// applies once and reissued tickets stay distinct and disjoint.
#[test]
fn loader_ticket_harness_bank_reprepare_race() {
    drive_tickets(
        "bank-reprepare-race",
        &[
            "ASSERT concurrent_fold_once",
            "ASSERT concurrent_reprepare_once",
            "ASSERT concurrent_reissue_disjoint",
        ],
    );
}

/// Exec/return isolation at the seam: each bank's exec invalidates
/// only its own rows, returns join only identical identities.
#[test]
fn loader_ticket_harness_exec_return_isolation() {
    drive_tickets(
        "exec-return-isolation",
        &[
            "ASSERT exec_invalidates_only_own_bank",
            "ASSERT exec_isolation_symmetric",
            "ASSERT return_mismatches_across_banks",
        ],
    );
}

/// Forced CAS exhaustion: settled updates land through the fallback
/// and every unsettled update reports through update_losses.
#[test]
fn loader_ticket_harness_identity_cas_exhaustion() {
    drive_tickets_hook(
        "identity-cas-exhaustion",
        &[
            "ASSERT identity_fallback_settles",
            "ASSERT identity_skip_reports",
            "ASSERT identity_bank_refusal_settles",
            "ASSERT identity_folded_saturates",
            "ASSERT identity_watermark_saturates",
        ],
    );
}

/// Incarnation guard: the top incarnation still issues a qualified
/// identity; one past the 48-bit range refuses without wrapping.
#[test]
fn loader_ticket_harness_bank_incarnation_guard() {
    drive_tickets(
        "incarnation-guard",
        &[
            "ASSERT incarnation_top_issues",
            "ASSERT incarnation_overflow_refuses",
        ],
    );
}

/// Empty slots never fold: admissions leave fold marks alone when the
/// unprepared bank has no issuance to retire.
#[test]
fn loader_ticket_harness_bank_fold_skips_empty() {
    drive_tickets("fold-skips-empty", &["ASSERT fold_skips_empty"]);
}

/// EXEC binding stays local: the current-task cookie returns the
/// per-bank ticket on both banks, never the qualified identity.
#[test]
fn loader_ticket_harness_bank_binding_stays_local() {
    drive_tickets(
        "binding-stays-local",
        &[
            "ASSERT binding_b_stays_local",
            "ASSERT binding_a_stays_local",
        ],
    );
}

/// Bank-variant witness neutrality: failures through the EXEC witness
/// (`p11_link_current_cookie`, count=0) leave the shared health cells
/// flat in a bank build, while the ticket path still counts.
#[test]
fn loader_ticket_harness_bank_witness_neutrality() {
    drive_tickets(
        "bank-witness-neutrality",
        &[
            "ASSERT witness_healthy_flat",
            "ASSERT witness_quota_flat",
            "ASSERT witness_zero_cell_flat",
            "ASSERT witness_create_flat",
            "ASSERT witness_bad_config_flat",
            "ASSERT witness_retry_flat",
            "ASSERT witness_refusals_flat",
            "ASSERT ticket_refusals_count",
            "ASSERT ticket_quota_counts",
            "ASSERT ticket_create_counts",
            "ASSERT ticket_retry_counts",
        ],
    );
}

/// Pending-fold watermark: a healthy admission folds the claimed
/// bank, the retired count is excluded while pending, the retired
/// epoch still serves, and re-prepare completes without cutting.
#[test]
fn loader_ticket_harness_bank_fold_pending_excludes() {
    drive_tickets(
        "fold-pending-excludes",
        &[
            "ASSERT fold_runs_on_healthy_admission",
            "ASSERT pending_fold_excluded_from_watermark",
            "ASSERT retired_epoch_still_serves",
            "ASSERT reprepare_without_cut_stays",
        ],
    );
}

/// The incarnation guard refuses before spending a ticket.
#[test]
fn loader_ticket_harness_bank_guard_spends_nothing() {
    drive_tickets("guard-spends-nothing", &["ASSERT guard_spends_nothing"]);
}

/// A corrupt retained cell charges its owning bank, not the current one.
#[test]
fn loader_ticket_harness_bank_retained_zero_charges_source() {
    drive_tickets(
        "retained-zero-charges-source",
        &["ASSERT retained_zero_charges_source"],
    );
}

/// A retained re-query validates the source domain before serving.
#[test]
fn loader_ticket_harness_bank_retained_validates_source() {
    drive_tickets(
        "retained-validates-source",
        &["ASSERT retained_validates_source"],
    );
}

/// A quota never cuts into a prepared target with a corrupt epoch.
#[test]
fn loader_ticket_harness_bank_cut_refuses_corrupt_target() {
    drive_tickets(
        "cut-refuses-corrupt-target",
        &["ASSERT cut_refuses_corrupt_target"],
    );
}

/// Fold help runs even when the current bank refuses as corrupt.
#[test]
fn loader_ticket_harness_bank_fold_despite_corrupt_current() {
    drive_tickets(
        "fold-despite-corrupt-current",
        &["ASSERT fold_despite_corrupt_current"],
    );
}

/// Re-queries from an overflowed epoch refuse on both entries.
#[test]
fn loader_ticket_harness_bank_hit_overflow_refuses() {
    drive_tickets("hit-overflow-refuses", &["ASSERT hit_overflow_refuses"]);
}

/// Domain before row: the epoch guard fires before the zero-cell check.
#[test]
fn loader_ticket_harness_bank_guard_before_zero_cell() {
    drive_tickets("guard-before-zero-cell", &["ASSERT guard_before_zero_cell"]);
}

/// W2 publication twin: gate-1 issuance without the published select
/// word refuses BAD_CONFIG and spends nothing; the exact pinned
/// image issues ticket 1.
#[test]
fn loader_ticket_harness_select_publication_issues() {
    drive_tickets(
        "select-publication-issues",
        &[
            "ASSERT unpublished_select_word_refuses_bad_config",
            "ASSERT pinned_select_image_exact",
            "ASSERT published_select_word_issues_ticket",
        ],
    );
}

/// Selection validation: unpublished, corrupt or missing SELECT
/// refuses new issues; cut validates its target and prepared bit.
#[test]
fn loader_ticket_harness_bank_select_validation() {
    drive_tickets(
        "bank-select-validation",
        &[
            "ASSERT unpublished_select_refuses",
            "ASSERT missing_select_refuses",
            "ASSERT cut_flips_once_ready",
            "ASSERT bad_select_counted",
        ],
    );
}

/// The gate unit lowers to BPF bitcode warning-free under the exact BPF
/// object flags, so the host-only unit can never rot. Host-only; emits
/// LLVM bitcode to a temp dir, no BPF load, no attach. It then scores
/// the touched-function LLVM size against the stated tripwire bound.
#[test]
fn loader_gate_unit_compiles_to_bpf_bitcode() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let temporary = tempfile::tempdir().expect("loader gate modes directory");
    let target = if cfg!(target_endian = "big") {
        "bpfeb"
    } else {
        "bpfel"
    };
    let prefix = format!("-ffile-prefix-map={manifest}=/p11scope");
    for unit in ["loader_gate", "task_owner", "image_identity"] {
        let output_name = format!("{unit}-loader-gate.bc");
        let output_path = temporary.path().join(&output_name);
        let source = format!("{manifest}/crates/ebpf/native/{unit}.c");
        let output = std::process::Command::new("clang-18")
            .current_dir(temporary.path())
            .args([
                "-target",
                target,
                "-O2",
                "-g",
                "-gno-record-gcc-switches",
                "-fdebug-compilation-dir=/p11scope/native",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-emit-llvm",
                "-c",
            ])
            .arg(&prefix)
            .arg(&source)
            .arg("-DP11SCOPE_LOADER_GATE")
            .arg("-I")
            .arg(format!("{manifest}/crates/ebpf/native"))
            .arg("-o")
            .arg(&output_name)
            .output()
            .expect("compile loader gate unit");
        assert!(
            output.status.success(),
            "native {unit} gate compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output_path.exists(), "native {unit} gate bitcode emitted");
    }
    // The same units compile without the gate define: the gate-off
    // production flavors must never rot behind the new guarded code.
    for unit in ["loader_gate", "task_owner", "image_identity"] {
        let output_name = format!("{unit}-loader-gate-off.bc");
        let output_path = temporary.path().join(&output_name);
        let source = format!("{manifest}/crates/ebpf/native/{unit}.c");
        let output = std::process::Command::new("clang-18")
            .current_dir(temporary.path())
            .args([
                "-target",
                target,
                "-O2",
                "-g",
                "-gno-record-gcc-switches",
                "-fdebug-compilation-dir=/p11scope/native",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-emit-llvm",
                "-c",
            ])
            .arg(&prefix)
            .arg(&source)
            .arg("-I")
            .arg(format!("{manifest}/crates/ebpf/native"))
            .arg("-o")
            .arg(&output_name)
            .output()
            .expect("compile loader gate unit without the define");
        assert!(
            output.status.success(),
            "native {unit} gate-off compile: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output_path.exists(),
            "native {unit} gate-off bitcode emitted"
        );
    }
    assert_loader_producer_size_tripwire(temporary.path());
    assert_loader_gate_atomic_shape(temporary.path());
}

/// Split disassembled bitcode into (function, body) pairs: SSA names
/// repeat across functions, so every use-check below stays inside one
/// body.
fn split_llvm_functions(disassembly: &str) -> Vec<(String, String)> {
    let mut functions = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for line in disassembly.lines() {
        if line.starts_with("define ") {
            let name = line
                .split('@')
                .nth(1)
                .and_then(|rest| rest.split('(').next())
                .expect("define names a function")
                .to_owned();
            current = Some((name, vec![line.to_owned()]));
        } else if let Some((_, body)) = current.as_mut() {
            body.push(line.to_owned());
            if line == "}" {
                let (name, body) = current.take().expect("open function");
                functions.push((name, body.join("\n")));
            }
        }
    }
    functions
}

/// Count the boundary-delimited occurrences of one SSA name in a body:
/// `%29` must not match inside `%129`.
fn ssa_uses(body: &str, name: &str) -> usize {
    fn is_ident(char: char) -> bool {
        char.is_ascii_alphanumeric() || matches!(char, '_' | '.' | '$' | '-')
    }
    let mut count = 0usize;
    let mut rest = body;
    while let Some(pos) = rest.find(name) {
        let before = rest[..pos].chars().next_back();
        let after = rest[pos + name.len()..].chars().next();
        if before.is_none_or(|char| !is_ident(char)) && after.is_none_or(|char| !is_ident(char)) {
            count += 1;
        }
        rest = &rest[pos + name.len()..];
    }
    count
}

/// V2 atomic-shape check on the compiled BPF bitcode (the scrub
/// suite's object half): gate memory is mutated only by cmpxchg and
/// by result-unused atomicrmw-add (a discarded result is what lets
/// LLVM emit the non-fetch STX form stop_gate.h requires), and the
/// userspace acknowledgement map is loaded but never stored or
/// mutated by BPF.
fn assert_loader_gate_atomic_shape(bitcode_dir: &Path) {
    let bitcode = bitcode_dir.join("loader_gate-loader-gate.bc");
    let disassembly = std::process::Command::new("llvm-dis-18")
        .arg(&bitcode)
        .arg("-o")
        .arg("-")
        .output()
        .expect("disassemble gate bitcode for the shape check");
    assert!(
        disassembly.status.success(),
        "gate shape disassembly: {}",
        String::from_utf8_lossy(&disassembly.stderr)
    );
    let text = String::from_utf8(disassembly.stdout).expect("llvm disassembly is utf-8");
    let functions = split_llvm_functions(&text);
    for entry in [
        "p11_loader_gate_admit",
        "p11_loader_gate_lookup",
        "p11_loader_gate_note_producer_end",
        "p11_loader_gate_cutover",
        "p11_loader_gate_ack",
        "p11_loader_gate_cutover_latched",
        "p11_loader_gate_hit",
    ] {
        assert!(
            functions.iter().any(|(name, _)| name == entry),
            "gate entry {entry} must be present"
        );
    }
    // Closed atomic set: every atomicrmw is an add with a discarded
    // result; no other atomic mnemonic appears.
    let mut adds = 0u32;
    for (name, body) in &functions {
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.contains("atomicrmw") {
                let (_, rest) = trimmed
                    .split_once(" = atomicrmw ")
                    .expect("atomicrmw defines a result");
                let op = rest.split_whitespace().next().expect("atomicrmw op");
                assert_eq!(op, "add", "{name}: atomicrmw must be add: {trimmed}");
                let result = trimmed
                    .split_once(" = atomicrmw ")
                    .expect("atomicrmw result")
                    .0;
                assert_eq!(
                    ssa_uses(body, result),
                    1,
                    "{name}: atomicrmw result {result} must be discarded"
                );
                adds += 1;
            }
            if trimmed.contains("cmpxchg") {
                assert!(
                    trimmed.contains("= cmpxchg ptr "),
                    "{name}: unexpected cmpxchg shape: {trimmed}"
                );
            }
        }
    }
    assert!(adds > 0, "the scan observes atomicrmw-add sites");
    // Every mutating entry carries its compare-and-swap: hit, admit,
    // retire, ack and cutover (lookup and the latch read only).
    for entry in [
        "p11_loader_gate_hit",
        "p11_loader_gate_admit",
        "p11_loader_gate_note_producer_end",
        "p11_loader_gate_ack",
        "p11_loader_gate_cutover",
    ] {
        let body = functions
            .iter()
            .find(|(name, _)| name == entry)
            .expect("entry present")
            .1
            .clone();
        assert!(
            body.contains("= cmpxchg "),
            "{entry} must carry a compare-and-swap"
        );
    }
    // Acknowledgement provenance: every BPF use of a LOADER_GATE_ACK
    // cell address is a load. Lookups and pointer casts seed the
    // tainted set in SSA order; any store or atomic through it fails.
    let mut roots = 0u32;
    let mut loads = 0u32;
    let mut stores = 0u32;
    let mut atomics = 0u32;
    for (_, body) in &functions {
        let mut tainted: Vec<String> = Vec::new();
        for line in body.lines() {
            let trimmed = line.trim();
            if trimmed.contains("call ") && trimmed.contains("@LOADER_GATE_ACK") {
                let result = trimmed
                    .split_once(" = call ")
                    .expect("lookup call defines a result")
                    .0;
                tainted.push(result.to_owned());
                roots += 1;
                continue;
            }
            if let Some((result, rhs)) = trimmed.split_once(" = ")
                && [
                    "bitcast ",
                    "getelementptr ",
                    "inttoptr ",
                    "ptrtoint ",
                    "addrspacecast ",
                ]
                .iter()
                .any(|cast| rhs.starts_with(cast))
                && tainted.iter().any(|name| ssa_uses(trimmed, name) > 0)
            {
                tainted.push(result.to_owned());
                continue;
            }
            if !trimmed.contains(", ptr %") {
                continue;
            }
            let pointer = trimmed
                .rsplit(", ptr %")
                .next()
                .expect("pointer operand")
                .split([',', ' '])
                .next()
                .expect("pointer name");
            let pointer = format!("%{pointer}");
            if !tainted.iter().any(|name| name == &pointer) {
                continue;
            }
            if trimmed.contains("= load ") {
                loads += 1;
            } else if trimmed.contains("store ") {
                stores += 1;
            } else if trimmed.contains("atomicrmw") || trimmed.contains("cmpxchg") {
                atomics += 1;
            }
        }
    }
    assert!(roots > 0, "the scan observes acknowledgement lookups");
    assert_eq!(
        loads, roots,
        "every acknowledgement lookup feeds exactly its volatile read"
    );
    assert_eq!(stores, 0, "BPF never stores the acknowledgement map");
    assert_eq!(atomics, 0, "BPF never mutates the acknowledgement map");
}

/// Count LLVM instructions in one named function of disassembled
/// bitcode: indented non-comment lines in its define body, excluding
/// debug intrinsics (they lower to nothing). Returns None when the
/// function is absent.
fn llvm_function_insns(disassembly: &str, name: &str) -> Option<usize> {
    let mut in_body = false;
    let mut count = 0usize;
    let mut found = false;
    let define_needle = format!("@{name}(");
    for line in disassembly.lines() {
        if !in_body {
            if line.starts_with("define ") && line.contains(&define_needle) {
                in_body = true;
                found = true;
            }
            continue;
        }
        if line == "}" {
            break;
        }
        let trimmed = line.trim_start();
        if line.len() == trimmed.len() {
            continue; // label or unindented directive
        }
        let trimmed = trimmed.trim_end();
        if trimmed.is_empty() || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.contains("@llvm.dbg.") {
            continue;
        }
        count += 1;
    }
    found.then_some(count)
}

/// F1: the loader producer selects its path before reserving.
/// `dl_debug_state_impl` holds no ring reservation across the
/// token/legacy branch: the token arm returns before any reserve, and
/// each arm reserves inside its own emitter. The old shape reserved a
/// legacy entry and leaked it on every token hit (neither submitted nor
/// discarded). This pins the source shape in CI; the compiled cfg-on
/// shape is proven by the repeatable MIR procedure in the P1 repair
/// evidence (dump the impl's MIR and show it holds no reserve call;
/// the LLVM link of that procedure failed in the toolchain), and the
/// cfg-on root enters the later verifier lane before activation.
#[test]
fn cfgon_producer_selects_path_before_reserving() {
    let manifest = env!("CARGO_MANIFEST_DIR");
    let source = std::fs::read_to_string(format!("{manifest}/crates/ebpf/src/main.rs"))
        .expect("BPF producer source must exist");
    let marker = "fn dl_debug_state_impl(ctx: ProbeContext) -> u32 {";
    let mut occurrences = source.match_indices(marker);
    let (start, _) = occurrences.next().expect("producer impl must exist");
    assert!(
        occurrences.next().is_none(),
        "producer impl marker must be unique"
    );
    let body = brace_matched_body(&source[start + marker.len() - 1..]);
    assert!(
        body.contains("loader_gate_latched_for_producer"),
        "impl must select the token path on the latch:\n{body}"
    );
    assert!(
        !body.contains("reserve_discovery"),
        "impl must hold no reservation across the branch:\n{body}"
    );
}

/// Extract one brace-matched `{...}` body, skipping line comments, block
/// comments and string literals so braces inside them cannot miscount.
/// Fails closed on char-literal braces and unterminated input: the test
/// must break loudly, never miscount silently.
fn brace_matched_body(text: &str) -> String {
    let bytes = text.as_bytes();
    assert!(
        !bytes.is_empty() && bytes[0] == b'{',
        "body must open a brace"
    );
    let mut depth = 0usize;
    let mut end = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let next = bytes.get(index + 1).copied().unwrap_or(0);
        if byte == b'/' && next == b'/' {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if byte == b'/' && next == b'*' {
            index += 2;
            while index + 1 < bytes.len() && !(bytes[index] == b'*' && bytes[index + 1] == b'/') {
                index += 1;
            }
            assert!(index + 1 < bytes.len(), "unterminated block comment");
            index += 2;
            continue;
        }
        if byte == b'"' {
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index += 2;
                    continue;
                }
                if bytes[index] == b'"' {
                    break;
                }
                index += 1;
            }
            assert!(index < bytes.len(), "unterminated string literal");
            index += 1;
            continue;
        }
        if byte == b'\'' {
            panic!("char literal in producer body: extend the matcher");
        }
        if byte == b'{' {
            depth += 1;
        } else if byte == b'}' {
            depth -= 1;
            if depth == 0 {
                end = Some(index + 1);
                break;
            }
        }
        index += 1;
    }
    let end = end.expect("producer body must close its brace");
    text[..end].to_owned()
}

/// LLVM size tripwire for the loader/image producer: disassemble the
/// gate-enabled unit bitcode, count LLVM instructions in the touched
/// BPF functions, and score the total against a stated self-baseline.
/// THIS IS A SIZE TRIPWIRE, NOT A VERIFIER BUDGET: it catches gross
/// code-size blowups in CI without a kernel. Verifier budgets for the
/// gate-1 roots are the `detailed-gate1/<root>` rows in
/// `tests/bpf-verifier-budgets.json`, measured from real kernel loads.
/// Baseline: touched total 9039 LLVM insns, measured on the tree that
/// fixed the gate-1 `p11_return` stack overflow (link frame 112 down to
/// 64 or below with the select and cut leaves inlined, so the return
/// path fits 512 with the link as its deepest frame); bound 9491 =
/// ceil(9039 x 1.05), the >=5% headroom rule. The ticket helper carries
/// the inlined cut step once per unrolled attempt, which is why the
/// baseline sits above the pre-fix sum. Do not raise this bound to
/// quiet the test: a breach means a touched function grew; shrink the
/// growth or re-baseline with a stated reason.
/// The v2 row protocol deleted `p11_loader_gate_row_generation`, so
/// the touched set drops it here; the total falls with it. The
/// downward re-baseline to the measured v2 total lands with the
/// verifier-budget commit.
fn assert_loader_producer_size_tripwire(bitcode_dir: &Path) {
    const BASELINE_TOTAL: u64 = 9039;
    const BOUND: u64 = 9491; // ceil(9039 x 1.05): the >=5% headroom rule
    // Compile-time pin: the bound keeps >=5% headroom over the baseline.
    // A breach fails the build, never the test run.
    const {
        assert!(BOUND * 100 >= BASELINE_TOTAL * 105);
    }
    let touched: &[(&str, &[&str])] = &[
        (
            "loader_gate",
            &[
                "p11_loader_gate_ack",
                "p11_loader_gate_cutover_latched",
                "p11_loader_gate_admit",
                "p11_loader_gate_note_producer_end",
                "p11_loader_gate_hit",
            ],
        ),
        (
            "image_identity",
            &[
                "p11_image_bank_select",
                "p11_image_bank_cut",
                "p11_link_task_ticket",
                "p11_image_identity_issued",
            ],
        ),
    ];
    let mut total = 0usize;
    for (unit, functions) in touched {
        let bitcode = bitcode_dir.join(format!("{unit}-loader-gate.bc"));
        let disassembly = std::process::Command::new("llvm-dis-18")
            .arg(&bitcode)
            .arg("-o")
            .arg("-")
            .output()
            .expect("disassemble loader gate bitcode");
        assert!(
            disassembly.status.success(),
            "native {unit} disassembly: {}",
            String::from_utf8_lossy(&disassembly.stderr)
        );
        let text = String::from_utf8(disassembly.stdout).expect("llvm disassembly is utf-8");
        for name in *functions {
            let count = llvm_function_insns(&text, name)
                .unwrap_or_else(|| panic!("touched BPF function {name} must be present"));
            println!("size tripwire: {unit}::{name} = {count} llvm insns");
            total += count;
        }
    }
    println!("size tripwire: touched total = {total} llvm insns, bound = {BOUND}");
    assert!(
        tripwire_scores_pass(total as u64, BOUND),
        "touched loader producer {total} llvm insns exceed the size-tripwire bound {BOUND} (baseline {BASELINE_TOTAL}); this is a size tripwire, not a verifier budget"
    );
    // Twin: the scorer must fail a grown total, so a passing probe
    // always has teeth. A lowered-bound run of this same test is the
    // live twin: it must fail on the unchanged tree.
    assert!(
        tripwire_scores_pass(BOUND, BOUND),
        "scorer passes at the bound"
    );
    assert!(
        !tripwire_scores_pass(BOUND + 1, BOUND),
        "scorer fails a grown total"
    );
}

/// Pure scorer for the size tripwire, so the twin exercises the exact
/// pass/fail boundary without bitcode.
fn tripwire_scores_pass(total: u64, bound: u64) -> bool {
    total <= bound
}

/// Pinned schedule counts: (explore name, SCHEDULES). Every pin is
/// nonzero; the driver asserts the observed count equals the pin.
const EXPLORE_PINS: &[(&str, u64)] = &[
    ("explore-pair-hit1-hit1-at-virgin", 102),
    ("explore-pair-hit1-hit1-at-armed1", 6),
    ("explore-pair-hit1-hit1-at-retired1-unacked", 6),
    ("explore-pair-hit1-hit1-at-retired1-acked", 6),
    ("explore-pair-hit1-hit1-at-burned1", 6),
    ("explore-pair-hit1-hit1-at-armed2", 6),
    ("explore-pair-hit1-hit1-at-retired2-ack1", 6),
    ("explore-pair-hit1-hit1-at-retired2-ack2", 6),
    ("explore-pair-hit1-hit1-at-burned2", 6),
    ("explore-pair-hit1-hit2-at-virgin", 102),
    ("explore-pair-hit1-hit2-at-armed1", 6),
    ("explore-pair-hit1-hit2-at-retired1-unacked", 10),
    ("explore-pair-hit1-hit2-at-retired1-acked", 21),
    ("explore-pair-hit1-hit2-at-burned1", 15),
    ("explore-pair-hit1-hit2-at-armed2", 6),
    ("explore-pair-hit1-hit2-at-retired2-ack1", 6),
    ("explore-pair-hit1-hit2-at-retired2-ack2", 6),
    ("explore-pair-hit1-hit2-at-burned2", 6),
    ("explore-pair-hit1-retire1-at-virgin", 34),
    ("explore-pair-hit1-retire1-at-armed1", 10),
    ("explore-pair-hit1-retire1-at-retired1-unacked", 6),
    ("explore-pair-hit1-retire1-at-retired1-acked", 6),
    ("explore-pair-hit1-retire1-at-burned1", 6),
    ("explore-pair-hit1-retire1-at-armed2", 6),
    ("explore-pair-hit1-retire1-at-retired2-ack1", 6),
    ("explore-pair-hit1-retire1-at-retired2-ack2", 6),
    ("explore-pair-hit1-retire1-at-burned2", 6),
    ("explore-pair-hit1-ack1-at-virgin", 21),
    ("explore-pair-hit1-ack1-at-armed1", 6),
    ("explore-pair-hit1-ack1-at-retired1-unacked", 10),
    ("explore-pair-hit1-ack1-at-retired1-acked", 21),
    ("explore-pair-hit1-ack1-at-burned1", 6),
    ("explore-pair-hit1-ack1-at-armed2", 6),
    ("explore-pair-hit1-ack1-at-retired2-ack1", 6),
    ("explore-pair-hit1-ack1-at-retired2-ack2", 6),
    ("explore-pair-hit1-ack1-at-burned2", 6),
    ("explore-pair-hit1-ustore1-at-virgin", 6),
    ("explore-pair-hit1-ustore1-at-armed1", 3),
    ("explore-pair-hit1-ustore1-at-retired1-unacked", 3),
    ("explore-pair-hit1-ustore1-at-retired1-acked", 3),
    ("explore-pair-hit1-ustore1-at-burned1", 3),
    ("explore-pair-hit1-ustore1-at-armed2", 3),
    ("explore-pair-hit1-ustore1-at-retired2-ack1", 3),
    ("explore-pair-hit1-ustore1-at-retired2-ack2", 3),
    ("explore-pair-hit1-ustore1-at-burned2", 3),
    ("explore-pair-hit2-hit1-at-virgin", 102),
    ("explore-pair-hit2-hit1-at-armed1", 6),
    ("explore-pair-hit2-hit1-at-retired1-unacked", 10),
    ("explore-pair-hit2-hit1-at-retired1-acked", 21),
    ("explore-pair-hit2-hit1-at-burned1", 15),
    ("explore-pair-hit2-hit1-at-armed2", 6),
    ("explore-pair-hit2-hit1-at-retired2-ack1", 6),
    ("explore-pair-hit2-hit1-at-retired2-ack2", 6),
    ("explore-pair-hit2-hit1-at-burned2", 6),
    ("explore-pair-hit2-hit2-at-virgin", 102),
    ("explore-pair-hit2-hit2-at-armed1", 6),
    ("explore-pair-hit2-hit2-at-retired1-unacked", 20),
    ("explore-pair-hit2-hit2-at-retired1-acked", 222),
    ("explore-pair-hit2-hit2-at-burned1", 54),
    ("explore-pair-hit2-hit2-at-armed2", 6),
    ("explore-pair-hit2-hit2-at-retired2-ack1", 6),
    ("explore-pair-hit2-hit2-at-retired2-ack2", 6),
    ("explore-pair-hit2-hit2-at-burned2", 6),
    ("explore-pair-hit2-retire1-at-virgin", 21),
    ("explore-pair-hit2-retire1-at-armed1", 13),
    ("explore-pair-hit2-retire1-at-retired1-unacked", 10),
    ("explore-pair-hit2-retire1-at-retired1-acked", 21),
    ("explore-pair-hit2-retire1-at-burned1", 15),
    ("explore-pair-hit2-retire1-at-armed2", 6),
    ("explore-pair-hit2-retire1-at-retired2-ack1", 6),
    ("explore-pair-hit2-retire1-at-retired2-ack2", 6),
    ("explore-pair-hit2-retire1-at-burned2", 6),
    ("explore-pair-hit2-ack1-at-virgin", 21),
    ("explore-pair-hit2-ack1-at-armed1", 6),
    ("explore-pair-hit2-ack1-at-retired1-unacked", 20),
    ("explore-pair-hit2-ack1-at-retired1-acked", 327),
    ("explore-pair-hit2-ack1-at-burned1", 15),
    ("explore-pair-hit2-ack1-at-armed2", 6),
    ("explore-pair-hit2-ack1-at-retired2-ack1", 6),
    ("explore-pair-hit2-ack1-at-retired2-ack2", 6),
    ("explore-pair-hit2-ack1-at-burned2", 6),
    ("explore-pair-hit2-ustore1-at-virgin", 6),
    ("explore-pair-hit2-ustore1-at-armed1", 3),
    ("explore-pair-hit2-ustore1-at-retired1-unacked", 4),
    ("explore-pair-hit2-ustore1-at-retired1-acked", 6),
    ("explore-pair-hit2-ustore1-at-burned1", 5),
    ("explore-pair-hit2-ustore1-at-armed2", 3),
    ("explore-pair-hit2-ustore1-at-retired2-ack1", 3),
    ("explore-pair-hit2-ustore1-at-retired2-ack2", 3),
    ("explore-pair-hit2-ustore1-at-burned2", 3),
    ("explore-pair-retire1-hit1-at-virgin", 34),
    ("explore-pair-retire1-hit1-at-armed1", 10),
    ("explore-pair-retire1-hit1-at-retired1-unacked", 6),
    ("explore-pair-retire1-hit1-at-retired1-acked", 6),
    ("explore-pair-retire1-hit1-at-burned1", 6),
    ("explore-pair-retire1-hit1-at-armed2", 6),
    ("explore-pair-retire1-hit1-at-retired2-ack1", 6),
    ("explore-pair-retire1-hit1-at-retired2-ack2", 6),
    ("explore-pair-retire1-hit1-at-burned2", 6),
    ("explore-pair-retire1-hit2-at-virgin", 21),
    ("explore-pair-retire1-hit2-at-armed1", 13),
    ("explore-pair-retire1-hit2-at-retired1-unacked", 10),
    ("explore-pair-retire1-hit2-at-retired1-acked", 21),
    ("explore-pair-retire1-hit2-at-burned1", 15),
    ("explore-pair-retire1-hit2-at-armed2", 6),
    ("explore-pair-retire1-hit2-at-retired2-ack1", 6),
    ("explore-pair-retire1-hit2-at-retired2-ack2", 6),
    ("explore-pair-retire1-hit2-at-burned2", 6),
    ("explore-pair-retire1-retire1-at-virgin", 6),
    ("explore-pair-retire1-retire1-at-armed1", 14),
    ("explore-pair-retire1-retire1-at-retired1-unacked", 6),
    ("explore-pair-retire1-retire1-at-retired1-acked", 6),
    ("explore-pair-retire1-retire1-at-burned1", 6),
    ("explore-pair-retire1-retire1-at-armed2", 6),
    ("explore-pair-retire1-retire1-at-retired2-ack1", 6),
    ("explore-pair-retire1-retire1-at-retired2-ack2", 6),
    ("explore-pair-retire1-retire1-at-burned2", 6),
    ("explore-pair-retire1-ack1-at-virgin", 6),
    ("explore-pair-retire1-ack1-at-armed1", 13),
    ("explore-pair-retire1-ack1-at-retired1-unacked", 10),
    ("explore-pair-retire1-ack1-at-retired1-acked", 21),
    ("explore-pair-retire1-ack1-at-burned1", 6),
    ("explore-pair-retire1-ack1-at-armed2", 6),
    ("explore-pair-retire1-ack1-at-retired2-ack1", 6),
    ("explore-pair-retire1-ack1-at-retired2-ack2", 6),
    ("explore-pair-retire1-ack1-at-burned2", 6),
    ("explore-pair-retire1-ustore1-at-virgin", 3),
    ("explore-pair-retire1-ustore1-at-armed1", 4),
    ("explore-pair-retire1-ustore1-at-retired1-unacked", 3),
    ("explore-pair-retire1-ustore1-at-retired1-acked", 3),
    ("explore-pair-retire1-ustore1-at-burned1", 3),
    ("explore-pair-retire1-ustore1-at-armed2", 3),
    ("explore-pair-retire1-ustore1-at-retired2-ack1", 3),
    ("explore-pair-retire1-ustore1-at-retired2-ack2", 3),
    ("explore-pair-retire1-ustore1-at-burned2", 3),
    ("explore-pair-ack1-hit1-at-virgin", 21),
    ("explore-pair-ack1-hit1-at-armed1", 6),
    ("explore-pair-ack1-hit1-at-retired1-unacked", 10),
    ("explore-pair-ack1-hit1-at-retired1-acked", 21),
    ("explore-pair-ack1-hit1-at-burned1", 6),
    ("explore-pair-ack1-hit1-at-armed2", 6),
    ("explore-pair-ack1-hit1-at-retired2-ack1", 6),
    ("explore-pair-ack1-hit1-at-retired2-ack2", 6),
    ("explore-pair-ack1-hit1-at-burned2", 6),
    ("explore-pair-ack1-hit2-at-virgin", 21),
    ("explore-pair-ack1-hit2-at-armed1", 6),
    ("explore-pair-ack1-hit2-at-retired1-unacked", 20),
    ("explore-pair-ack1-hit2-at-retired1-acked", 327),
    ("explore-pair-ack1-hit2-at-burned1", 15),
    ("explore-pair-ack1-hit2-at-armed2", 6),
    ("explore-pair-ack1-hit2-at-retired2-ack1", 6),
    ("explore-pair-ack1-hit2-at-retired2-ack2", 6),
    ("explore-pair-ack1-hit2-at-burned2", 6),
    ("explore-pair-ack1-retire1-at-virgin", 6),
    ("explore-pair-ack1-retire1-at-armed1", 13),
    ("explore-pair-ack1-retire1-at-retired1-unacked", 10),
    ("explore-pair-ack1-retire1-at-retired1-acked", 21),
    ("explore-pair-ack1-retire1-at-burned1", 6),
    ("explore-pair-ack1-retire1-at-armed2", 6),
    ("explore-pair-ack1-retire1-at-retired2-ack1", 6),
    ("explore-pair-ack1-retire1-at-retired2-ack2", 6),
    ("explore-pair-ack1-retire1-at-burned2", 6),
    ("explore-pair-ack1-ack1-at-virgin", 6),
    ("explore-pair-ack1-ack1-at-armed1", 6),
    ("explore-pair-ack1-ack1-at-retired1-unacked", 20),
    ("explore-pair-ack1-ack1-at-retired1-acked", 222),
    ("explore-pair-ack1-ack1-at-burned1", 6),
    ("explore-pair-ack1-ack1-at-armed2", 6),
    ("explore-pair-ack1-ack1-at-retired2-ack1", 6),
    ("explore-pair-ack1-ack1-at-retired2-ack2", 6),
    ("explore-pair-ack1-ack1-at-burned2", 6),
    ("explore-pair-ack1-ustore1-at-virgin", 3),
    ("explore-pair-ack1-ustore1-at-armed1", 3),
    ("explore-pair-ack1-ustore1-at-retired1-unacked", 4),
    ("explore-pair-ack1-ustore1-at-retired1-acked", 6),
    ("explore-pair-ack1-ustore1-at-burned1", 3),
    ("explore-pair-ack1-ustore1-at-armed2", 3),
    ("explore-pair-ack1-ustore1-at-retired2-ack1", 3),
    ("explore-pair-ack1-ustore1-at-retired2-ack2", 3),
    ("explore-pair-ack1-ustore1-at-burned2", 3),
    ("explore-pair-ustore1-hit1-at-virgin", 6),
    ("explore-pair-ustore1-hit1-at-armed1", 3),
    ("explore-pair-ustore1-hit1-at-retired1-unacked", 3),
    ("explore-pair-ustore1-hit1-at-retired1-acked", 3),
    ("explore-pair-ustore1-hit1-at-burned1", 3),
    ("explore-pair-ustore1-hit1-at-armed2", 3),
    ("explore-pair-ustore1-hit1-at-retired2-ack1", 3),
    ("explore-pair-ustore1-hit1-at-retired2-ack2", 3),
    ("explore-pair-ustore1-hit1-at-burned2", 3),
    ("explore-pair-ustore1-hit2-at-virgin", 6),
    ("explore-pair-ustore1-hit2-at-armed1", 3),
    ("explore-pair-ustore1-hit2-at-retired1-unacked", 4),
    ("explore-pair-ustore1-hit2-at-retired1-acked", 6),
    ("explore-pair-ustore1-hit2-at-burned1", 5),
    ("explore-pair-ustore1-hit2-at-armed2", 3),
    ("explore-pair-ustore1-hit2-at-retired2-ack1", 3),
    ("explore-pair-ustore1-hit2-at-retired2-ack2", 3),
    ("explore-pair-ustore1-hit2-at-burned2", 3),
    ("explore-pair-ustore1-retire1-at-virgin", 3),
    ("explore-pair-ustore1-retire1-at-armed1", 4),
    ("explore-pair-ustore1-retire1-at-retired1-unacked", 3),
    ("explore-pair-ustore1-retire1-at-retired1-acked", 3),
    ("explore-pair-ustore1-retire1-at-burned1", 3),
    ("explore-pair-ustore1-retire1-at-armed2", 3),
    ("explore-pair-ustore1-retire1-at-retired2-ack1", 3),
    ("explore-pair-ustore1-retire1-at-retired2-ack2", 3),
    ("explore-pair-ustore1-retire1-at-burned2", 3),
    ("explore-pair-ustore1-ack1-at-virgin", 3),
    ("explore-pair-ustore1-ack1-at-armed1", 3),
    ("explore-pair-ustore1-ack1-at-retired1-unacked", 4),
    ("explore-pair-ustore1-ack1-at-retired1-acked", 6),
    ("explore-pair-ustore1-ack1-at-burned1", 3),
    ("explore-pair-ustore1-ack1-at-armed2", 3),
    ("explore-pair-ustore1-ack1-at-retired2-ack1", 3),
    ("explore-pair-ustore1-ack1-at-retired2-ack2", 3),
    ("explore-pair-ustore1-ack1-at-burned2", 3),
    ("explore-pair-ustore1-ustore1-at-virgin", 2),
    ("explore-pair-ustore1-ustore1-at-armed1", 2),
    ("explore-pair-ustore1-ustore1-at-retired1-unacked", 2),
    ("explore-pair-ustore1-ustore1-at-retired1-acked", 2),
    ("explore-pair-ustore1-ustore1-at-burned1", 2),
    ("explore-pair-ustore1-ustore1-at-armed2", 2),
    ("explore-pair-ustore1-ustore1-at-retired2-ack1", 2),
    ("explore-pair-ustore1-ustore1-at-retired2-ack2", 2),
    ("explore-pair-ustore1-ustore1-at-burned2", 2),
    ("explore-triple-hit2-hit2-ack1", 5040),
    ("explore-triple-hit1-retire1-hit2", 11872),
    ("explore-triple-ack1-ack1-hit2", 756),
];

/// One parsed SCHED transcript line.
struct ExploreSched {
    id: u64,
    ops: Vec<u32>,
    path: String,
    word: u64,
    ack: u64,
    admitted: u64,
    reclaims: u64,
    retained: u64,
    refusals: u64,
    undecided: u64,
    corrupt: u64,
    verdicts: Vec<i64>,
}

fn explore_op_int(token: &str) -> u32 {
    match token {
        "hit1" | "hit2" => 0,
        "retire1" => 2,
        "ack1" => 3,
        "ustore1" => 4,
        other => panic!("unknown explore op token {other}"),
    }
}

/// Strictly parse one SCHED line; every token is consumed.
fn parse_explore_sched(line: &str, nthreads: usize) -> ExploreSched {
    // SCHED id OPS o.. PATH p FINAL word= ack= adm= rec= rtn= ref= und= cor= V v..
    let mut it = line.split_whitespace();
    let mut take = || {
        it.next()
            .unwrap_or_else(|| panic!("truncated sched: {line}"))
    };
    assert_eq!(take(), "SCHED", "sched tag: {line}");
    let id: u64 = take()
        .parse()
        .unwrap_or_else(|e| panic!("sched id in {line}: {e}"));
    assert_eq!(take(), "OPS", "sched ops tag: {line}");
    let mut ops = Vec::new();
    for _ in 0..nthreads {
        ops.push(
            take()
                .parse()
                .unwrap_or_else(|e| panic!("sched op in {line}: {e}")),
        );
    }
    assert_eq!(take(), "PATH", "sched path tag: {line}");
    let path = take().to_string();
    assert_eq!(take(), "FINAL", "sched final tag: {line}");
    let mut cells = [0u64; 8];
    for (k, cell) in ["word", "ack", "adm", "rec", "rtn", "ref", "und", "cor"]
        .iter()
        .zip(cells.iter_mut())
    {
        let tok = take();
        let (kk, vv) = tok
            .split_once('=')
            .unwrap_or_else(|| panic!("k=v cell in {line}"));
        assert_eq!(kk, *k, "cell key: {line}");
        *cell = vv
            .parse()
            .unwrap_or_else(|e| panic!("cell value in {line}: {e}"));
    }
    assert_eq!(take(), "V", "sched verdicts tag: {line}");
    let mut verdicts = Vec::new();
    for _ in 0..nthreads {
        verdicts.push(
            take()
                .parse()
                .unwrap_or_else(|e| panic!("verdict in {line}: {e}")),
        );
    }
    assert_eq!(it.next(), None, "trailing tokens: {line}");
    ExploreSched {
        id,
        ops,
        path,
        word: cells[0],
        ack: cells[1],
        admitted: cells[2],
        reclaims: cells[3],
        retained: cells[4],
        refusals: cells[5],
        undecided: cells[6],
        corrupt: cells[7],
        verdicts,
    }
}

/// Re-verify one transcript line from scratch (independent of the C leaf).
fn check_explore_sched(sched: &ExploreSched, expect_ops: &[u32], start_ack: u64) {
    assert_eq!(sched.ops, expect_ops, "transcript ops match the spec");
    for ch in sched.path.chars() {
        assert!(
            ch == 'A' || ch == 'B' || ch == 'C',
            "path char in range: {}",
            sched.path
        );
    }
    let code = sched.word as u32;
    let live: u64 = if (1..=4).contains(&code) { 1 } else { 0 };
    assert!(
        sched.admitted >= sched.reclaims,
        "i8 counts sane: adm={} rec={}",
        sched.admitted,
        sched.reclaims
    );
    assert_eq!(
        sched.admitted - sched.reclaims,
        live,
        "i8 adm-rec==live word={}",
        sched.word
    );
    assert_eq!(sched.retained, live, "i8 retained==live");
    assert_eq!(sched.undecided, 0, "leaf no undecided");
    assert_eq!(sched.corrupt, 0, "leaf no corrupt");
    let expect_ref = sched.verdicts.iter().filter(|v| **v == -1).count() as u64;
    assert_eq!(sched.refusals, expect_ref, "i7 refusals exact");
    let expect_ack = if expect_ops.contains(&4) {
        1
    } else {
        start_ack
    };
    assert_eq!(sched.ack, expect_ack, "ack cell exact");
    assert_eq!(sched.verdicts.len(), expect_ops.len());
    for (v, op) in sched.verdicts.iter().zip(expect_ops.iter()) {
        let ok = match op {
            0 | 3 => *v == 0 || *v == -1 || *v == -2,
            2 => *v == 0 || *v == -1,
            4 => *v == 0,
            other => panic!("unknown op int {other}"),
        };
        assert!(ok, "verdict {v} in op {op} codomain");
    }
}

fn explore_start_ack(start: &str, name: &str) -> u64 {
    match start {
        "virgin" | "armed1" | "retired1-unacked" => 0,
        "retired1-acked" | "burned1" | "armed2" | "retired2-ack1" => 1,
        "retired2-ack2" | "burned2" => 2,
        other => panic!("unknown explore start {other} in {name}"),
    }
}

fn drive_explore(binary: &Path, name: &str, pin: u64) {
    assert_ne!(pin, 0, "explore pin is nonzero for {name}");
    let (expect_ops, nthreads, start_ack) = if let Some(rest) = name.strip_prefix("explore-pair-") {
        // o1-o2-at-start; the start may itself contain '-'.
        let (ops, start) = rest
            .rsplit_once("-at-")
            .unwrap_or_else(|| panic!("pair -at- in {name}"));
        let (o1, o2) = ops
            .split_once('-')
            .unwrap_or_else(|| panic!("pair ops in {name}"));
        assert!(!o1.contains('-') && !o2.contains('-'), "pair shape: {name}");
        (
            vec![explore_op_int(o1), explore_op_int(o2)],
            2,
            explore_start_ack(start, name),
        )
    } else if let Some(rest) = name.strip_prefix("explore-triple-") {
        let parts: Vec<&str> = rest.split('-').collect();
        assert_eq!(parts.len(), 3, "triple shape: {name}");
        (parts.iter().map(|p| explore_op_int(p)).collect(), 3, 0)
    } else {
        panic!("explore name shape: {name}");
    };
    let run = std::process::Command::new(binary)
        .arg(name)
        .output()
        .expect("run explore");
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    assert!(
        run.status.success(),
        "explore {name} must pass:\n{stdout}\n{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        stdout.contains(&format!("SCENARIO {name} PASS")),
        "explore {name} must print PASS:\n{stdout}"
    );
    assert!(
        stdout.contains("ASSERT explore_op_encoding"),
        "explore {name} must pin the op encoding:\n{stdout}"
    );
    assert!(
        stdout.contains("ASSERT explore_nonempty"),
        "explore {name} must prove nonempty:\n{stdout}"
    );
    let mut schedules: Option<u64> = None;
    let mut sched_lines = 0u64;
    for line in stdout.lines() {
        if line.starts_with("SCHED ") {
            let sched = parse_explore_sched(line, nthreads);
            assert_eq!(sched.id, sched_lines, "sched ids sequential in {name}");
            check_explore_sched(&sched, &expect_ops, start_ack);
            sched_lines += 1;
        } else if let Some(n) = line.strip_prefix("SCHEDULES ") {
            assert!(schedules.is_none(), "one SCHEDULES line in {name}");
            schedules = Some(
                n.parse()
                    .unwrap_or_else(|e| panic!("schedules count in {name}: {e}")),
            );
        } else if line.starts_with("ASSERT ") || line == format!("SCENARIO {name} PASS") {
            // Evidence noise + pass line.
        } else {
            panic!("unexpected explore output line in {name}: {line}");
        }
    }
    let n = schedules.expect("SCHEDULES line present");
    assert_eq!(n, sched_lines, "schedules == transcript lines in {name}");
    assert_eq!(n, pin, "schedules == pin in {name}");
}

/// 4.3 layer 2: every pair explore from every reachable start word,
/// plus the three triples from VIRGIN, enumerates a pinned nonzero
/// schedule count, and every transcript line re-verifies.
#[test]
fn loader_gate_explore_schedules_exhaustively() {
    let (work, binary) = compile_harness("loader_gate_harness.c", "gate-hook", "explore");
    let ops = ["hit1", "hit2", "retire1", "ack1", "ustore1"];
    let starts = [
        "virgin",
        "armed1",
        "retired1-unacked",
        "retired1-acked",
        "burned1",
        "armed2",
        "retired2-ack1",
        "retired2-ack2",
        "burned2",
    ];
    let pins: std::collections::HashMap<&str, u64> = EXPLORE_PINS.iter().copied().collect();
    assert_eq!(pins.len(), 228, "one pin per explore");
    let mut names = Vec::new();
    for o1 in ops {
        for o2 in ops {
            for s in starts {
                names.push(format!("explore-pair-{o1}-{o2}-at-{s}"));
            }
        }
    }
    for t in [
        ("hit2", "hit2", "ack1"),
        ("hit1", "retire1", "hit2"),
        ("ack1", "ack1", "hit2"),
    ] {
        names.push(format!("explore-triple-{}-{}-{}", t.0, t.1, t.2));
    }
    assert_eq!(names.len(), 228);
    for name in &names {
        let pin = pins
            .get(name.as_str())
            .unwrap_or_else(|| panic!("pin for {name}"));
        drive_explore(&binary, name, *pin);
    }
    let _ = std::fs::remove_dir_all(&work);
}

/// 4.5 stress-lifecycle smoke: 200 phase-locked generations over 4
/// slots with 4 hitters looping over all slots, exact
/// per-generation counters. The full 1e6-generation cell runs
/// directly (see the lane report), not in the suite.
#[test]
fn loader_gate_stress_lifecycle_quick() {
    drive_gate(
        "stress-lifecycle-quick",
        &[
            "ASSERT stress_no_refusals",
            "ASSERT stress_admitted_all_issued",
            "ASSERT stress_lifecycle_complete",
        ],
    );
}
