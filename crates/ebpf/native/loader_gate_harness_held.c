/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Scenarios that hold a gate entry between two of its accesses. Included by loader_gate_harness.c. */

/* One worker for every held gate entry: the scenario picks the op and
 * the hold parks the worker inside it. */
struct gate_op_arg {
    enum gate_op op;
    u32 slot;
    u64 gen_or_cookie;
    u32 reason;
    long result;
};

static void *gate_op_worker(void *arg_raw)
{
    struct gate_op_arg *arg = arg_raw;
    switch (arg->op) {
    case GATE_OP_HIT:
        arg->result = p11_loader_gate_hit(arg->slot, arg->gen_or_cookie);
        break;
    case GATE_OP_ADMIT:
        arg->result = p11_loader_gate_admit(arg->slot, arg->gen_or_cookie);
        break;
    case GATE_OP_RETIRE:
        arg->result = p11_loader_gate_note_producer_end(arg->gen_or_cookie, arg->reason);
        break;
    case GATE_OP_ACK:
        arg->result = p11_loader_gate_ack(arg->gen_or_cookie);
        break;
    case GATE_OP_USTORE:
        user_ack(arg->slot, arg->gen_or_cookie);
        arg->result = 0;
        break;
    }
    return 0;
}

/* A hit for g still executing while g is acknowledged, reclaimed and
 * a full successor generation turns: the released hit fails its
 * compare-and-swap on the newer word and refuses counted on the
 * burned row. The A1 quiescence guard exists to keep this shape out
 * of production; the protocol still answers it exactly. */
static int claim_stale_across_cycle(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_arm_hold(0, GS_HIT_CAS, 1);
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 1;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "hit_parked_before_cas");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "cycle1_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "cycle1_retires");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "cycle1_reclaims");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "cycle2_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0, "cycle2_retires");
    user_ack(0, 2);
    CHECK(p11_loader_gate_ack(TOKEN(2, 0)) == 0, "cycle2_reclaims");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_BURNED), "row_burned_gen2");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "stale_in_flight_refuses");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.admitted == 2, "two_admitted_counted");
    CHECK(gate_ctl.reclaims == 2, "two_reclaimed_counted");
    CHECK(gate_ctl.retired == 2, "two_retired_counted");
    CHECK(gate_ctl.retained == 0, "gauge_settled_zero");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* A hit admitted (1,ARMED) by the setup, then parked before its own
 * first read while a full cycle burns the row: the released hit
 * re-reads (1,BURNED) and refuses counted. The setup hit consumes the
 * first load occurrence; the worker parks on the second. */
static int stale_read_across_cycle(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_arm_hold(0, GS_HIT_LOAD, 2);
    CHECK(p11_loader_gate_hit(0, 1) == 0, "setup_admits_gen1");
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 1;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "hit_parked_second_load");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "cycle_retires");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "cycle_reclaims");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_BURNED), "row_burned_under_hit");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "stale_reread_refuses");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.admitted == 1, "setup_admitted_once");
    CHECK(gate_ctl.undecided == 0, "no_undecided");
    return 0;
}

/* A retire parked before its compare-and-swap while a successor hit
 * reads the still-armed row: the hit refuses foreign-live counted,
 * then the retire lands and owns the row. */
static int hit_admits_while_retire_in_flight(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    gate_arm_hold(0, GS_RETIRE_CAS, 1);
    arg.op = GATE_OP_RETIRE;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.reason = 0;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "retire_parked_before_cas");
    CHECK(p11_loader_gate_hit(0, 2) == -1, "successor_refuses_live_row");
    CHECK(gate_ctl.refusals == 1, "foreign_refusal_counted");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "retire_lands_after_release");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END), "row_retired_owned");
    CHECK(gate_ctl.retired == 1, "one_retired_counted");
    CHECK(gate_ctl.admitted == 1, "one_admitted_counted");
    return 0;
}

/* A retired row userspace has not acknowledged yet answers reuse with
 * the third -2 (never counted) at any cutover state. The
 * acknowledgement comparison is exact 64-bit: high bits set above the
 * generation still read as unacknowledged. Sequential: no hold, the
 * verdict needs no race. */
static int pre_ack_hit_sees_unacked_retired(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    CHECK(p11_loader_gate_hit(0, 2) == -2, "reuse_pending_unacked");
    CHECK(gate_ctl.refusals == 0, "pending_never_counted");
    CHECK(gate_ctl.reclaims == 0, "nothing_reclaimed");
    CHECK(gate_ctl.admitted == 1, "one_admitted_counted");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    user_ack(0, ((u64)1 << 32) | 1);
    CHECK(p11_loader_gate_hit(0, 2) == -2, "high_bits_still_pending");
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == -2, "standalone_high_bits_pending");
    CHECK(gate_ctl.refusals == 0, "high_bits_never_counted");
    user_ack(0, 1);
    CHECK(p11_loader_gate_hit(0, 2) == 0, "exact_ack_fuses");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_armed");
    CHECK(gate_ctl.admitted == 2 && gate_ctl.reclaims == 1, "fused_counts_exact");
    return 0;
}

/* A T4 winner parked between its compare-and-swap and its counts
 * while a standalone ack for its predecessor runs: the ack observes
 * the fused (2,ARMED) word and returns 0 through K1, uncounted; the
 * admission and the reclaim settle when the winner's counts land. */
static int reuse_count_lag(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    user_ack(0, 1);
    gate_arm_hold(0, GS_HIT_COUNT, 1);
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 2;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "winner_parked_before_counts");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "fused_word_visible");
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "lagging_ack_sees_fused");
    CHECK(gate_ctl.reclaims == 0, "reclaim_lags_visible");
    CHECK(gate_ctl.admitted == 1, "admission_lags_visible");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "winner_resolves_after_release");
    CHECK(gate_ctl.admitted == 2, "two_admitted_settled");
    CHECK(gate_ctl.reclaims == 1, "one_reclaim_settled");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_armed");
    CHECK(gate_ctl.retained == 1, "gauge_untouched_by_fuse");
    CHECK(gate_ctl.undecided == 0, "no_undecided");
    return 0;
}

/* A burned generation never re-admits, even with the ACK map advanced
 * past it: the floor, not the acknowledgement, decides. Sequential. */
static int burned_generation_never_readmits(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    CHECK(p11_loader_gate_hit(0, 1) == -2, "own_retired_pending");
    CHECK(gate_ctl.refusals == 0, "pending_never_counted");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "setup_reclaims");
    user_ack(0, 5);
    CHECK(p11_loader_gate_hit(0, 1) == -1, "burned_refuses_past_ack");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_BURNED), "floor_holds");
    CHECK(gate_ctl.admitted == 1 && gate_ctl.reclaims == 1, "counts_stable");
    /* A second acknowledgement for the burned generation is a no-op
     * through K3: 0 returned, nothing counted twice. */
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "second_ack_noop");
    CHECK(gate_ctl.reclaims == 1, "reclaim_counted_once");
    CHECK(gate_ctl.refusals == 1, "refusals_stable");
    return 0;
}

/* A T1 winner parked between its compare-and-swap and its counts
 * while a lookup for its token runs: the lookup resolves (the row is
 * armed); the admission and the gauge settle on release. */
static int admit_count_lag(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_arm_hold(0, GS_ADMIT_COUNT, 1);
    arg.op = GATE_OP_ADMIT;
    arg.slot = 0;
    arg.gen_or_cookie = 1;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "winner_parked_before_counts");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_ARMED), "armed_word_visible");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 0)) == 0, "lookup_resolves_during_lag");
    CHECK(gate_ctl.admitted == 0, "admission_lags_visible");
    CHECK(gate_ctl.retained == 0, "gauge_lags_visible");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "winner_zero_after_release");
    CHECK(gate_ctl.admitted == 1, "one_admitted_settled");
    CHECK(gate_ctl.retained == 1 && gate_ctl.retained_peak == 1, "gauge_settled");
    /* Phase 2: a reclaim drop landing before the matching T1 add reads
     * the gauge as -1 for that moment; the winner's add settles it. */
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "phase2_cutover");
    CHECK(p11_loader_gate_hit(0, 1) == 0, "phase2_seed_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0,
          "phase2_seed_retires");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "phase2_seed_reclaims");
    gate_arm_hold(0, GS_ADMIT_COUNT, 1);
    arg.op = GATE_OP_ADMIT;
    arg.slot = 0;
    arg.gen_or_cookie = 2;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "phase2_spawn");
    CHECK(gate_wait_held(0) == 0, "phase2_winner_parked");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "phase2_armed_visible");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0, "phase2_retire");
    user_ack(0, 2);
    CHECK(p11_loader_gate_ack(TOKEN(2, 0)) == 0, "phase2_reclaim");
    CHECK((long)gate_ctl.retained == -1, "phase2_gauge_minus_one");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "phase2_join");
    CHECK(arg.result == 0, "phase2_winner_zero");
    CHECK(gate_ctl.admitted == 2, "phase2_two_admitted");
    CHECK(gate_ctl.reclaims == 2, "phase2_two_reclaimed");
    CHECK(gate_ctl.retained == 0, "phase2_gauge_settled_zero");
    CHECK(gate_ctl.refusals == 0, "phase2_no_refusals");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "phase2_no_diag");
    return 0;
}

/* A retire landing while the T1 winner's counts are still parked: the
 * row retires under the winner, and the winner's admission and gauge
 * add settle after the retire (retired rows stay charged). */
static int retire_during_admit_accounting(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_arm_hold(0, GS_ADMIT_COUNT, 1);
    arg.op = GATE_OP_ADMIT;
    arg.slot = 0;
    arg.gen_or_cookie = 1;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "winner_parked_before_counts");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0,
          "retire_lands_during_lag");
    CHECK(gate_ctl.retired == 1, "one_retired_counted");
    CHECK(gate_ctl.admitted == 0, "admission_still_lagging");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "winner_zero_after_release");
    CHECK(gate_ctl.admitted == 1, "one_admitted_settled");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END), "row_retired_owned");
    CHECK(gate_ctl.retained == 1, "gauge_charges_retired");
    CHECK(gate_ctl.retained_peak == 1, "peak_settled");
    CHECK(p11_loader_gate_hit(0, 2) == -2, "unacked_successor_pending");
    user_ack(0, 1);
    CHECK(p11_loader_gate_hit(0, 2) == 0, "acked_successor_admits");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_armed");
    CHECK(gate_ctl.admitted == 2 && gate_ctl.reclaims == 1, "fuse_counts_exact");
    CHECK(gate_ctl.retained == 1, "gauge_holds_live");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    return 0;
}

/* A standalone ack parked before its T3 compare-and-swap while a
 * fused hit for the successor wins: the released ack observes
 * (2,ARMED) and returns 0 through K1, uncounted; the fused reclaim
 * counts exactly once. */
static int ack_races_fused_reuse(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    user_ack(0, 1);
    gate_arm_hold(0, GS_ACK_CAS, 1);
    arg.op = GATE_OP_ACK;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "ack_parked_before_cas");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "fused_hit_wins_race");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "fused_word_visible");
    CHECK(gate_ctl.admitted == 2 && gate_ctl.reclaims == 1, "fused_counts_visible");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "losing_ack_returns_k1");
    CHECK(gate_ctl.reclaims == 1, "reclaim_counted_once");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_ctl.undecided == 0, "no_undecided");
    CHECK(gate_ctl.retained == 1, "gauge_stable");
    return 0;
}

/* At the maximum floor no admissible generation remains: hits refuse
 * stale or burned, admits refuse, the row never moves. Sequential. */
static int floor_max_exhausts(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_rows[0].word = WORD(0xffffffffU, LOADER_GATE_BURNED);
    CHECK(p11_loader_gate_hit(0, 0xffffffffULL) == -1, "max_gen_burned_refuses");
    CHECK(p11_loader_gate_hit(0, 1) == -1, "gen1_stale_refuses");
    CHECK(p11_loader_gate_admit(0, 0xffffffffULL) == -1, "max_gen_admit_refuses");
    CHECK(p11_loader_gate_admit(0, 1) == -1, "gen1_admit_refuses");
    CHECK(gate_ctl.refusals == 4, "four_refusals_counted");
    CHECK(gate_rows[0].word == WORD(0xffffffffU, LOADER_GATE_BURNED), "floor_frozen");
    CHECK(gate_ctl.admitted == 0, "nothing_admitted");
    CHECK(gate_ctl.undecided == 0, "no_undecided");
    return 0;
}

/* Bounded retries report instead of hanging: three generations
 * admitted without acknowledgement (a userspace protocol fault, forged
 * here by direct word writes: userspace can never write rows, so the
 * forge stands for floors rising under a hit faster than it can
 * settle) force one hit through four word changes; the fifth step
 * counts undecided and refuses. No acknowledgement store runs in the
 * whole scenario. */
static int undecided_counted(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;
    unsigned i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "fault_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "fault_retires_gen1");
    gate_rows[0].word = WORD(1, LOADER_GATE_BURNED);
    CHECK(p11_loader_gate_admit(0, 2) == 0, "fault_admits_gen2");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0, "fault_retires_gen2");
    gate_rows[0].word = WORD(2, LOADER_GATE_BURNED);
    CHECK(p11_loader_gate_admit(0, 3) == 0, "fault_admits_gen3");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(3, 0), 0) == 0, "fault_retires_gen3");
    gate_rows[0].word = WORD(3, LOADER_GATE_BURNED);
    CHECK(gate_ctl.admitted == 3, "three_admitted_unacked");
    CHECK(gate_ctl.reclaims == 0, "nothing_reclaimed");
    CHECK(gate_ctl.retained == 3, "three_charged_unacked");
    /* The hit's generation stays above every staged floor, so every
     * re-read is non-terminal and every compare-and-swap fails. */
    for (i = 0; i < 4; i++)
        gate_arm_hold(i, GS_HIT_CAS, i + 1);
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 9;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    for (i = 0; i < 4; i++) {
        CHECK(gate_wait_held(i) == 0, "hit_parked_before_cas");
        gate_rows[0].word = WORD(4 + i, LOADER_GATE_BURNED);
        gate_release_hold(i);
    }
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "exhausted_hit_refuses");
    CHECK(gate_ctl.admitted == 3, "admitted_stable");
    CHECK(gate_ctl.reclaims == 0, "reclaims_stable");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.undecided == 1, "one_undecided_counted");
    CHECK(gate_rows[0].word == WORD(7, LOADER_GATE_BURNED), "fourth_floor_visible");
    return 0;
}

/* The compare-and-swap is generation-exact, not code-only: a hit
 * parked after reading (1,RETIRED_END) while the slot moves to
 * (2,RETIRED_END) must fail its compare-and-swap (same code, newer
 * generation) and answer -2 for its own retired generation. A
 * code-only compare would win and resurrect generation 2 over its
 * owned retire. */
static int cas_rejects_same_code_newer_generation(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires_gen1");
    user_ack(0, 1);
    gate_arm_hold(0, GS_HIT_CAS, 1);
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 2;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "hit_parked_before_cas");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "peer_fuses_gen2");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0, "peer_retires_gen2");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_RETIRED_END),
          "same_code_newer_gen_visible");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -2, "stale_cas_loses_pending");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_RETIRED_END), "retire_stands");
    CHECK(gate_ctl.admitted == 2, "two_admitted_counted");
    CHECK(gate_ctl.reclaims == 1, "one_reclaim_counted");
    CHECK(gate_ctl.retired == 2, "two_retired_counted");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_ctl.undecided == 0, "no_undecided");
    return 0;
}

/* Three threads race the fused reuse of one retired-and-acknowledged
 * row: all resolve, one reclaim and one admission count, refusals
 * stay zero. Nondeterministic interleaving, deterministic outcome. */
static int concurrent_fused_reuse_trio(const char *scenario)
{
    enum { N = 3 };
    pthread_barrier_t barrier;
    pthread_t threads[N];
    struct hit_thread_arg args[N];
    int i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_hit(0, 1) == 0, "trio_seed_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "trio_seed_retires");
    user_ack(0, 1);
    CHECK(pthread_barrier_init(&barrier, 0, N) == 0, "barrier_init");
    for (i = 0; i < N; i++) {
        args[i].slot = 0;
        args[i].gen = 2;
        args[i].result = -99;
        args[i].barrier = &barrier;
        CHECK(pthread_create(&threads[i], 0, hit_thread, &args[i]) == 0,
              "thread_spawn");
    }
    for (i = 0; i < N; i++)
        CHECK(pthread_join(threads[i], 0) == 0, "thread_join");
    CHECK(pthread_barrier_destroy(&barrier) == 0, "barrier_destroy");
    for (i = 0; i < N; i++)
        CHECK(args[i].result == 0, "trio_all_resolve");
    CHECK(gate_ctl.admitted == 2, "trio_admitted_once");
    CHECK(gate_ctl.reclaims == 1, "trio_reclaim_once");
    CHECK(gate_ctl.refusals == 0, "trio_no_refusals");
    CHECK(gate_ctl.retained == 1, "trio_gauge_one");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "trio_no_diag");
    return 0;
}

/* A hit parked between its read and its compare-and-swap while three
 * full generations turn: the released compare-and-swap fails on the
 * newer word and the re-read refuses stale, counted once. */
static int claim_stale_across_two_cycles(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_arm_hold(0, GS_HIT_CAS, 1);
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 1;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "hit_parked_before_cas");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "cycle1_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "cycle1_retires");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "cycle1_reclaims");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "cycle2_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0, "cycle2_retires");
    user_ack(0, 2);
    CHECK(p11_loader_gate_ack(TOKEN(2, 0)) == 0, "cycle2_reclaims");
    CHECK(p11_loader_gate_hit(0, 3) == 0, "cycle3_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(3, 0), 0) == 0, "cycle3_retires");
    user_ack(0, 3);
    CHECK(p11_loader_gate_ack(TOKEN(3, 0)) == 0, "cycle3_reclaims");
    CHECK(gate_rows[0].word == WORD(3, LOADER_GATE_BURNED), "row_burned_gen3");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "stale_two_cycles_refuses");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.admitted == 3, "three_admitted_counted");
    CHECK(gate_ctl.reclaims == 3, "three_reclaimed_counted");
    CHECK(gate_ctl.retired == 3, "three_retired_counted");
    CHECK(gate_ctl.retained == 0, "gauge_settled_zero");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* Two concurrent admits for one slot: the peer wins while the worker
 * is parked before its compare-and-swap, and the released loser
 * refuses counted. Same-slot concurrent admits stay a caller fault. */
static int admit_concurrent_one_winner(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_arm_hold(0, GS_ADMIT_CAS, 1);
    arg.op = GATE_OP_ADMIT;
    arg.slot = 0;
    arg.gen_or_cookie = 1;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "admit_parked_before_cas");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "peer_admits_first");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_ARMED), "row_armed");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "loser_refuses");
    CHECK(gate_ctl.admitted == 1, "one_admitted_counted");
    CHECK(gate_ctl.retained == 1 && gate_ctl.retained_peak == 1, "gauge_settled");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* Two retires for one live row: the peer wins while the worker is
 * parked before its compare-and-swap, and the released loser refuses
 * counted on the untouched retired row. */
static int retire_double_one_winner(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    gate_arm_hold(0, GS_RETIRE_CAS, 1);
    arg.op = GATE_OP_RETIRE;
    arg.slot = 0;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.reason = 0;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "retire_parked_before_cas");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0,
          "peer_retires_first");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END), "row_retired");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "loser_refuses");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END),
          "retired_row_untouched");
    CHECK(gate_ctl.retired == 1, "one_retired_counted");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* A successor hit landing in the retire window - the row retired but
 * its counts not yet added, with no userspace acknowledgement - stays
 * pending uncounted: the single-word retire publishes state and
 * disposition atomically, so there is no torn view to join. */
static int retire_window_unacked_pending(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    gate_arm_hold(0, GS_RETIRE_COUNT, 1);
    arg.op = GATE_OP_RETIRE;
    arg.slot = 0;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.reason = 0;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "retire_parked_after_cas");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END),
          "retired_word_visible");
    CHECK(p11_loader_gate_hit(0, 2) == -2, "successor_pending_in_window");
    CHECK(p11_loader_gate_hit(0, 2) == -2, "successor_still_pending");
    CHECK(gate_ctl.refusals == 0, "pending_never_counted");
    CHECK(gate_ctl.admitted == 1, "one_admitted_counted");
    CHECK(gate_ctl.reclaims == 0, "nothing_reclaimed");
    CHECK(gate_ctl.update_losses == 0, "no_update_loss");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "retire_completes_after_release");
    CHECK(gate_ctl.retired == 1, "one_retired_counted");
    CHECK(gate_ctl.retained == 1, "gauge_charges_retired");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* A retire parked before its compare-and-swap while the slot moves to
 * a successor: the released retire fails its whole-word compare and
 * refuses counted, and the successor word is untouched. */
static int retire_stale_across_cycle(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    gate_arm_hold(0, GS_RETIRE_CAS, 1);
    arg.op = GATE_OP_RETIRE;
    arg.slot = 0;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.reason = 0;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "retire_parked_before_cas");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "peer_retires");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "peer_reclaims");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "successor_admits");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_armed");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == -1, "stale_retire_refuses");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_untouched");
    CHECK(gate_ctl.retired == 1, "one_retired_counted");
    CHECK(gate_ctl.admitted == 2, "two_admitted_counted");
    CHECK(gate_ctl.reclaims == 1, "one_reclaim_counted");
    CHECK(gate_ctl.refusals == 1, "one_refusal_counted");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* Two acknowledgements racing one retired row: the peer reclaims while
 * the worker is parked before its compare-and-swap, and the released
 * loser reads the burned row and returns 0 uncounted. */
static int ack_concurrent_one_winner(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    user_ack(0, 1);
    gate_arm_hold(0, GS_ACK_CAS, 1);
    arg.op = GATE_OP_ACK;
    arg.slot = 0;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "ack_parked_before_cas");
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "peer_reclaims_first");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_BURNED), "row_burned");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "loser_reads_burned_zero");
    CHECK(gate_ctl.reclaims == 1, "one_reclaim_counted");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_ctl.retained == 0, "gauge_settled_zero");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* An acknowledgement parked between its acknowledgement read and its
 * compare-and-swap while the slot moves to a retired successor: the
 * released compare-and-swap fails the whole-word compare and the
 * re-read returns 0 through K1, uncounted. The successor's own
 * acknowledgement later succeeds on the untouched row. */
static int ack_stale_across_cycle(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    user_ack(0, 1);
    gate_arm_hold(0, GS_ACK_CAS, 1);
    arg.op = GATE_OP_ACK;
    arg.slot = 0;
    arg.gen_or_cookie = TOKEN(1, 0);
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "ack_parked_before_cas");
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "peer_reclaims_gen1");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "successor_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0,
          "successor_retires");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_RETIRED_END),
          "successor_retired_visible");
    gate_release_hold(0);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "stale_ack_reads_past_zero");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_RETIRED_END),
          "successor_stays_retired");
    user_ack(0, 2);
    CHECK(p11_loader_gate_ack(TOKEN(2, 0)) == 0, "successor_ack_succeeds");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_BURNED), "successor_burned");
    CHECK(gate_ctl.admitted == 2, "two_admitted_counted");
    CHECK(gate_ctl.reclaims == 2, "two_reclaimed_counted");
    CHECK(gate_ctl.retired == 2, "two_retired_counted");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_ctl.retained == 0, "gauge_settled_zero");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* An acknowledgement for a retired row whose generation userspace has
 * not stored yet answers -2, uncounted, with the row untouched. */
static int ack_pending(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == -2, "ack_pending_unacked");
    CHECK(gate_ctl.refusals == 0, "pending_never_counted");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END), "row_untouched");
    CHECK(gate_ctl.reclaims == 0, "nothing_reclaimed");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* A fused-reuse hit that loses its compare-and-swap twice - first to
 * a standalone reclaim, then to a same-generation peer - resolves on
 * its third read. Two pre-armed compare-and-swap windows stage the
 * losses; the peer's own compare-and-swap passes between them. */
static int hit_reuse_loses_twice(const char *scenario)
{
    pthread_t worker;
    struct gate_op_arg arg;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    user_ack(0, 1);
    gate_arm_hold(0, GS_HIT_CAS, 1);
    gate_arm_hold(1, GS_HIT_CAS, 2);
    arg.op = GATE_OP_HIT;
    arg.slot = 0;
    arg.gen_or_cookie = 2;
    arg.result = -99;
    CHECK(pthread_create(&worker, 0, gate_op_worker, &arg) == 0, "thread_spawn");
    CHECK(gate_wait_held(0) == 0, "hit_parked_first_cas");
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "peer_reclaims_first");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_BURNED), "row_burned_first");
    gate_release_hold(0);
    CHECK(gate_wait_held(1) == 0, "hit_parked_second_cas");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "peer_admits_gen2");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_armed");
    gate_release_hold(1);
    CHECK(pthread_join(worker, 0) == 0, "thread_join");
    CHECK(arg.result == 0, "held_hit_resolves_third_read");
    CHECK(gate_ctl.admitted == 2, "two_admitted_counted");
    CHECK(gate_ctl.reclaims == 1, "one_reclaim_counted");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_ctl.retained == 1, "gauge_holds_live");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* Every invalid word shape at every entry point: hit, admit and the
 * standalone acknowledgement read the word and refuse counted in both
 * cells; lookup and the retire compare without reading, so they
 * refuse counted in refusals only. No entry touches the row. */
static int corrupt_word_refuses(const char *scenario)
{
    static const u64 words[] = {
        6,
        0xff,
        0x100,
        1, 2, 3, 4, 5,
        (1ULL << 32),
    };
    unsigned i;
    u64 refusals_before;
    u64 corrupt_before;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    for (i = 0; i < sizeof(words) / sizeof(words[0]); i++) {
        gate_rows[0].word = words[i];
        refusals_before = gate_ctl.refusals;
        corrupt_before = gate_ctl.corrupt;
        CHECK(p11_loader_gate_hit(0, 1) == -1, "hit_refuses_corrupt");
        CHECK(gate_rows[0].word == words[i], "hit_row_untouched");
        CHECK(gate_ctl.corrupt == corrupt_before + 1, "hit_corrupt_counted");
        CHECK(gate_ctl.refusals == refusals_before + 1, "hit_refusal_counted");

        gate_rows[0].word = words[i];
        refusals_before = gate_ctl.refusals;
        corrupt_before = gate_ctl.corrupt;
        CHECK(p11_loader_gate_admit(0, 1) == -1, "admit_refuses_corrupt");
        CHECK(gate_rows[0].word == words[i], "admit_row_untouched");
        CHECK(gate_ctl.corrupt == corrupt_before + 1, "admit_corrupt_counted");
        CHECK(gate_ctl.refusals == refusals_before + 1, "admit_refusal_counted");

        gate_rows[0].word = words[i];
        refusals_before = gate_ctl.refusals;
        corrupt_before = gate_ctl.corrupt;
        CHECK(p11_loader_gate_lookup(TOKEN(1, 0)) == -1, "lookup_refuses_corrupt");
        CHECK(gate_rows[0].word == words[i], "lookup_row_untouched");
        CHECK(gate_ctl.corrupt == corrupt_before, "lookup_corrupt_untouched");
        CHECK(gate_ctl.refusals == refusals_before + 1, "lookup_refusal_counted");

        gate_rows[0].word = words[i];
        refusals_before = gate_ctl.refusals;
        corrupt_before = gate_ctl.corrupt;
        CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == -1,
              "retire_refuses_corrupt");
        CHECK(gate_rows[0].word == words[i], "retire_row_untouched");
        CHECK(gate_ctl.corrupt == corrupt_before, "retire_corrupt_untouched");
        CHECK(gate_ctl.refusals == refusals_before + 1, "retire_refusal_counted");

        gate_rows[0].word = words[i];
        refusals_before = gate_ctl.refusals;
        corrupt_before = gate_ctl.corrupt;
        CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == -1, "ack_refuses_corrupt");
        CHECK(gate_rows[0].word == words[i], "ack_row_untouched");
        CHECK(gate_ctl.corrupt == corrupt_before + 1, "ack_corrupt_counted");
        CHECK(gate_ctl.refusals == refusals_before + 1, "ack_refusal_counted");
    }
    CHECK(gate_ctl.undecided == 0, "no_undecided");
    return 0;
}

/* Lookup resolves only the exact live word: a retired, burned or
 * successor word under an admitted generation's cookie refuses. */
static int lookup_exact_word(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 0)) == 0, "live_resolves");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 0)) == -1, "retired_refuses");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "setup_reclaims");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 0)) == -1, "burned_refuses");
    CHECK(p11_loader_gate_hit(0, 2) == 0, "successor_admits");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 0)) == -1, "stale_gen_refuses");
    CHECK(p11_loader_gate_lookup(TOKEN(2, 0)) == 0, "live_successor_resolves");
    CHECK(gate_ctl.refusals == 3, "three_refusals_counted");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}

/* The acknowledgement comparison is exact 64-bit equality on both
 * consuming paths: one above, high bits set, or zero all read
 * pending, and only the exact generation fuses. */
static int ack_word_mismatch_pending(const char *scenario)
{
    static const u64 bad[] = { 2, ((u64)1 << 32) | 1, 0 };
    unsigned i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(0, 1) == 0, "setup_admits_gen1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "setup_retires");
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        user_ack(0, bad[i]);
        CHECK(p11_loader_gate_hit(0, 2) == -2, "wrong_ack_hit_pending");
        CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == -2, "wrong_ack_ack_pending");
        CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END),
              "mismatch_row_untouched");
    }
    CHECK(gate_ctl.refusals == 0, "pending_never_counted");
    CHECK(gate_ctl.reclaims == 0, "nothing_reclaimed");
    user_ack(0, 1);
    CHECK(p11_loader_gate_hit(0, 2) == 0, "exact_ack_fuses");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "successor_armed");
    CHECK(gate_ctl.undecided == 0 && gate_ctl.corrupt == 0, "no_diag_cells");
    return 0;
}
