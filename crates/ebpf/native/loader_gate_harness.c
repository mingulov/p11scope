/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* T-L2/T-L2c host harness, single-word row protocol (v2): executes the
 * real loader_gate.c with stub map storage and drives producer-shaped
 * admit/lookup/retire/acknowledge/cutover scenarios. Only the map
 * helpers are stubbed; there is no second gate algorithm. Under
 * GATE_HOST_CAS_HOOK the gate calls back into gate_yield before every
 * shared access, and the harness implements hold-at-(site, occurrence)
 * requests for deterministic interleavings plus the monotonic-word
 * check on every attempted transition. The explore mode instead uses
 * gate_yield as a scheduler trap and enumerates every schedule by
 * re-execution (4.3 layer 2). */
#include "loader_gate.h"
#include "loader_gate.c"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef GATE_HOST_CAS_HOOK
#include <time.h>
#endif

unsigned char LOADER_GATE, LOADER_GATE_CTL, LOADER_GATE_ACK;
static struct loader_gate_row gate_rows[LOADER_GATE_SLOTS];
static u64 gate_ack[LOADER_GATE_SLOTS];
static struct loader_gate_control gate_ctl;
static int ctl_present = 1;
static int ack_present = 1;

static void *gate_lookup(void *map, const void *key)
{
    if (map == &LOADER_GATE_CTL)
        return ctl_present ? &gate_ctl : (void *)0;
    if (map == &LOADER_GATE) {
        u32 slot;
        memcpy(&slot, key, sizeof(slot));
        return slot < LOADER_GATE_SLOTS ? &gate_rows[slot] : (void *)0;
    }
    if (map == &LOADER_GATE_ACK) {
        u32 slot;
        memcpy(&slot, key, sizeof(slot));
        return slot < LOADER_GATE_SLOTS && ack_present ? &gate_ack[slot] : (void *)0;
    }
    return (void *)0;
}

static void gate_reset(void)
{
    memset(gate_rows, 0, sizeof(gate_rows));
    memset(gate_ack, 0, sizeof(gate_ack));
    memset(&gate_ctl, 0, sizeof(gate_ctl));
    gate_ctl.limit = LOADER_GATE_SLOTS;
    gate_ctl.format = LOADER_GATE_ROW_FORMAT;
    ctl_present = 1;
    ack_present = 1;
    loader_gate_map_lookup = gate_lookup;
}

/* The T5 userspace acknowledgement store, modelled single-threaded in
 * scenario setup: userspace alone writes the ACK map, after the T-L3
 * acknowledgement completes and before the successor token issues. */
static void user_ack(u32 slot, u64 generation)
{
    gate_ack[slot] = generation;
}

#define CHECK(cond, name) do { \
    if (!(cond)) { \
        printf("SCENARIO %s FAIL " name "\n", scenario); \
        return 1; \
    } \
    printf("ASSERT " name "\n"); \
} while (0)

#define TOKEN(gen, slot) ((((u64)(gen)) << 8) | (u64)(slot))
#define WORD(gen, code) ((((u64)(gen)) << 32) | (u64)(code))

#ifdef GATE_HOST_CAS_HOOK
#include "loader_gate_harness_schedule.c"
#endif
#include "loader_gate_harness_scenarios.c"
#include "loader_gate_harness_stress.c"
#ifdef GATE_HOST_CAS_HOOK
#include "loader_gate_harness_held.c"
#endif

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*run)(const char *scenario);
    } scenarios[] = {
        { "admit-lookup-healthy", admit_lookup_healthy },
        { "refuse-twins", refuse_twins },
        { "old-format-after-cutover", old_format_after_cutover },
        { "old-format-twin-requires-quiescence", old_format_twin_requires_quiescence },
        { "old-absent-gen2-resolves", old_absent_gen2_resolves },
        { "old-delta1-gen3-resolves", old_delta1_gen3_resolves },
        { "retire-no-recycle", retire_no_recycle },
        { "reason-map", reason_map },
        { "admit-without-producer-keeps-debt", admit_without_producer_keeps_debt },
        { "cutover-latch", cutover_latch },
        { "bad-control", bad_control },
        { "l4b-counters", l4b_counters },
        { "counter-saturation", counter_saturation },
        { "native-ack", native_ack },
        { "hit-transaction", hit_transaction },
        { "hit-stale-floor", hit_stale_floor },
        { "hit-concurrent-same-token", hit_concurrent_same_token },
        { "hit-successor-race", hit_successor_race },
        { "admission-reclaim-interleave", admission_reclaim_interleave },
        { "gauge-contention", gauge_contention },
        { "saturation-contention", saturation_contention },
        { "delayed-ack-retained", delayed_ack_retained },
        { "quarantine-retained", quarantine_retained },
        { "codec-golden", codec_golden },
        { "stress-lifecycle-quick", stress_lifecycle_quick },
        { "stress-lifecycle", stress_lifecycle },
#ifdef GATE_HOST_CAS_HOOK
        { "claim-stale-across-cycle", claim_stale_across_cycle },
        { "stale-read-across-cycle", stale_read_across_cycle },
        { "hit-admits-while-retire-in-flight", hit_admits_while_retire_in_flight },
        { "pre-ack-hit-sees-unacked-retired", pre_ack_hit_sees_unacked_retired },
        { "reuse-count-lag", reuse_count_lag },
        { "burned-generation-never-readmits", burned_generation_never_readmits },
        { "admit-count-lag", admit_count_lag },
        { "retire-during-admit-accounting", retire_during_admit_accounting },
        { "ack-races-fused-reuse", ack_races_fused_reuse },
        { "floor-max-exhausts", floor_max_exhausts },
        { "undecided-counted", undecided_counted },
        { "concurrent-fused-reuse-trio", concurrent_fused_reuse_trio },
        { "cas-rejects-same-code-newer-generation", cas_rejects_same_code_newer_generation },
        { "claim-stale-across-two-cycles", claim_stale_across_two_cycles },
        { "admit-concurrent-one-winner", admit_concurrent_one_winner },
        { "retire-double-one-winner", retire_double_one_winner },
        { "retire-window-unacked-pending", retire_window_unacked_pending },
        { "retire-stale-across-cycle", retire_stale_across_cycle },
        { "ack-concurrent-one-winner", ack_concurrent_one_winner },
        { "ack-stale-across-cycle", ack_stale_across_cycle },
        { "ack-pending", ack_pending },
        { "hit-reuse-loses-twice", hit_reuse_loses_twice },
        { "corrupt-word-refuses", corrupt_word_refuses },
        { "lookup-exact-word", lookup_exact_word },
        { "ack-word-mismatch-pending", ack_word_mismatch_pending },
#endif
    };
    unsigned i;

    loader_gate_map_lookup = gate_lookup;
    if (argc != 2)
        return 2;
#ifdef GATE_HOST_CAS_HOOK
    gate_scenario_current = argv[1];
#endif
#ifdef GATE_HOST_CAS_HOOK
    if (!strncmp(argv[1], "explore-", 8)) {
        if (explore_actor_set(argv[1]))
            return 1;
        printf("SCENARIO %s PASS\n", argv[1]);
        return 0;
    }
#endif
    for (i = 0; i < sizeof(scenarios) / sizeof(scenarios[0]); i++) {
        if (!strcmp(argv[1], scenarios[i].name)) {
            if (scenarios[i].run(argv[1]))
                return 1;
            printf("SCENARIO %s PASS\n", argv[1]);
            return 0;
        }
    }
    return 2;
}
