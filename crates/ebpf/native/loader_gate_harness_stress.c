/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Lifecycle stress. Included by loader_gate_harness.c. */

/* 4.5 stress-lifecycle: T hitter threads loop over S slots doing hits
 * for the live token while a per-slot producer retires; userspace
 * follows U1-U3 with the A1 guard and issues successors. Phases
 * rendezvous on a barrier, so every generation boundary is quiescent
 * and the main thread asserts exact counter deltas per generation.
 * The barrier IS the A1 quiescence mechanism here: a hitter at the
 * barrier holds no hit in flight, so the ACK store never strands
 * one - including a hit still executing in BPF, which by definition
 * has not reached the barrier. Refusals must stay zero throughout:
 * any counted refusal fails the run with its generation number. Fuse
 * and admit generations alternate, so both the T4-fuse race and the
 * T1-admit race run. */
#define GATE_STRESS_SLOTS 4
#define GATE_STRESS_QUICK_GENS 200
#define GATE_STRESS_FULL_GENS 1000000UL
#define GATE_STRESS_HITS 4

struct gate_stress_shared {
    const char *scenario;
    unsigned long gens;
    pthread_barrier_t *barrier;
};

struct gate_stress_ctx {
    struct gate_stress_shared *shared;
    unsigned slot;
};

static void gate_stress_fail(struct gate_stress_shared *shared, const char *name,
                             unsigned long gen)
{
    printf("SCENARIO %s FAIL %s gen=%lu\n", shared->scenario, name, gen);
    fflush(stdout);
    exit(1);
}

static void *gate_stress_hitter_main(void *arg_raw)
{
    struct gate_stress_shared *shared = arg_raw;
    unsigned long gen;
    unsigned s;
    unsigned k;

    for (gen = 1; gen <= shared->gens; gen++) {
        /* LIVE: resolve before the retire, pending after; never a
         * counted refusal. */
        for (s = 0; s < GATE_STRESS_SLOTS; s++) {
            for (k = 0; k < GATE_STRESS_HITS; k++) {
                long v = p11_loader_gate_hit(s, gen);
                if (v != (long)s && v != -2)
                    gate_stress_fail(shared, "stress_live_verdict", gen);
            }
        }
        pthread_barrier_wait(shared->barrier);
        /* LATE: the retire has landed and the row is unacked. */
        for (s = 0; s < GATE_STRESS_SLOTS; s++) {
            for (k = 0; k < GATE_STRESS_HITS; k++) {
                long v = p11_loader_gate_hit(s, gen);
                if (v != -2)
                    gate_stress_fail(shared, "stress_late_verdict", gen);
            }
        }
        pthread_barrier_wait(shared->barrier);
        /* ACK phase: userspace owns the row; hitters wait. */
        pthread_barrier_wait(shared->barrier);
        /* FUSE: race the successor admit; every verdict resolves. */
        if (gen < shared->gens) {
            for (s = 0; s < GATE_STRESS_SLOTS; s++) {
                for (k = 0; k < GATE_STRESS_HITS; k++) {
                    long v = p11_loader_gate_hit(s, gen + 1);
                    if (v != (long)s)
                        gate_stress_fail(shared, "stress_fuse_verdict", gen);
                }
            }
        }
        pthread_barrier_wait(shared->barrier);
        /* Post-assert rendezvous: the main thread checks exact
         * counters while every worker waits here. */
        pthread_barrier_wait(shared->barrier);
    }
    return 0;
}

static void *gate_stress_producer_main(void *arg_raw)
{
    struct gate_stress_ctx *ctx = arg_raw;
    struct gate_stress_shared *shared = ctx->shared;
    unsigned long gen;

    for (gen = 1; gen <= shared->gens; gen++) {
        /* Stagger the retire inside the LIVE window; it still races
         * the hammering hitters. */
        volatile unsigned spin;
        unsigned bound = (ctx->slot * 31u + (unsigned)gen * 7u) % 64u;
        long v;

        for (spin = 0; spin < bound; spin++) {
        }
        v = p11_loader_gate_note_producer_end(TOKEN(gen, ctx->slot), 0);
        if (v != 0)
            gate_stress_fail(shared, "stress_retire", gen);
        pthread_barrier_wait(shared->barrier);
        pthread_barrier_wait(shared->barrier);
        pthread_barrier_wait(shared->barrier);
        pthread_barrier_wait(shared->barrier);
        pthread_barrier_wait(shared->barrier);
    }
    return 0;
}

static int gate_stress_run(const char *scenario, unsigned hitters,
                           unsigned long gens)
{
    pthread_barrier_t barrier;
    struct gate_stress_shared shared;
    struct gate_stress_ctx slot_ctx[GATE_STRESS_SLOTS];
    pthread_t *hitter_ids;
    pthread_t producers[GATE_STRESS_SLOTS];
    unsigned s;
    unsigned t;
    unsigned long gen;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "stress_cutover");
    for (s = 0; s < GATE_STRESS_SLOTS; s++)
        CHECK(p11_loader_gate_hit(s, 1) == (long)s, "stress_seed_admits");
    hitter_ids = calloc(hitters, sizeof(*hitter_ids));
    if (hitters == 0 || !hitter_ids) {
        free(hitter_ids);
        printf("SCENARIO %s FAIL stress_spawn_alloc\n", scenario);
        return 1;
    }
    shared.scenario = scenario;
    shared.gens = gens;
    shared.barrier = &barrier;
    CHECK(pthread_barrier_init(&barrier, 0, hitters + GATE_STRESS_SLOTS + 1) == 0,
          "stress_barrier_init");
    for (t = 0; t < hitters; t++) {
        if (pthread_create(&hitter_ids[t], 0, gate_stress_hitter_main,
                           &shared) != 0) {
            printf("SCENARIO %s FAIL stress_spawn\n", scenario);
            return 1;
        }
    }
    for (s = 0; s < GATE_STRESS_SLOTS; s++) {
        slot_ctx[s].shared = &shared;
        slot_ctx[s].slot = s;
        if (pthread_create(&producers[s], 0, gate_stress_producer_main,
                           &slot_ctx[s]) != 0) {
            printf("SCENARIO %s FAIL stress_spawn\n", scenario);
            return 1;
        }
    }
    for (gen = 1; gen <= gens; gen++) {
        pthread_barrier_wait(&barrier);
        pthread_barrier_wait(&barrier);
        /* ACK phase: the barrier above drained every in-flight hit,
         * so this store is A1-quiet by construction. */
        for (s = 0; s < GATE_STRESS_SLOTS; s++)
            user_ack(s, gen);
        if (gen % 2 == 1 || gen == gens) {
            for (s = 0; s < GATE_STRESS_SLOTS; s++) {
                if (p11_loader_gate_ack(TOKEN(gen, s)) != 0) {
                    printf("SCENARIO %s FAIL stress_ack gen=%lu\n",
                           scenario, gen);
                    return 1;
                }
            }
        }
        pthread_barrier_wait(&barrier);
        pthread_barrier_wait(&barrier);
        /* Exact per-generation deltas; the run fails on the first
         * deviating generation. Workers wait at the fifth barrier. */
        if (gate_ctl.refusals != 0 || gate_ctl.corrupt != 0 ||
            gate_ctl.undecided != 0) {
            printf("SCENARIO %s FAIL stress_iter_diag gen=%lu ref=%llu cor=%llu und=%llu\n",
                   scenario, gen, gate_ctl.refusals, gate_ctl.corrupt,
                   gate_ctl.undecided);
            return 1;
        }
        if (gate_ctl.admitted != (gen < gens ? gen + 1 : gen) * GATE_STRESS_SLOTS ||
            gate_ctl.reclaims != gen * GATE_STRESS_SLOTS ||
            gate_ctl.retired != gen * GATE_STRESS_SLOTS ||
            gate_ctl.retained != (gen < gens ? GATE_STRESS_SLOTS : 0)) {
            printf("SCENARIO %s FAIL stress_iter_counts gen=%lu adm=%llu rec=%llu rtd=%llu rtn=%llu\n",
                   scenario, gen, gate_ctl.admitted, gate_ctl.reclaims,
                   gate_ctl.retired, gate_ctl.retained);
            return 1;
        }
        if (gen % 100000 == 0)
            printf("PROGRESS %lu\n", gen);
        pthread_barrier_wait(&barrier);
    }
    for (t = 0; t < hitters; t++)
        pthread_join(hitter_ids[t], 0);
    for (s = 0; s < GATE_STRESS_SLOTS; s++)
        pthread_join(producers[s], 0);
    pthread_barrier_destroy(&barrier);
    free(hitter_ids);
    CHECK(gate_ctl.refusals == 0, "stress_no_refusals");
    CHECK(gate_ctl.corrupt == 0, "stress_no_corrupt");
    CHECK(gate_ctl.undecided == 0, "stress_no_undecided");
    CHECK(gate_ctl.admitted == gens * GATE_STRESS_SLOTS, "stress_admitted_all_issued");
    CHECK(gate_ctl.reclaims == gens * GATE_STRESS_SLOTS, "stress_reclaimed_all");
    CHECK(gate_ctl.retained == 0, "stress_retained_drained");
    CHECK(gate_ctl.retained == gate_ctl.admitted - gate_ctl.reclaims,
          "stress_i8_quiescent");
    printf("STRESS gens=%lu slots=%u hitters=%u admitted=%llu reclaims=%llu\n",
           gens, GATE_STRESS_SLOTS, hitters, gate_ctl.admitted,
           gate_ctl.reclaims);
    CHECK(1, "stress_lifecycle_complete");
    return 0;
}

static int stress_lifecycle_quick(const char *scenario)
{
    return gate_stress_run(scenario, 4, GATE_STRESS_QUICK_GENS);
}

static int stress_lifecycle(const char *scenario)
{
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    unsigned t = (nproc > 0) ? (unsigned)nproc : 4;

    return gate_stress_run(scenario, t, GATE_STRESS_FULL_GENS);
}
