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
/* Current scenario for the monotonic-word failure line. Set by main
 * before the run; read-only while threads run. */
static const char *gate_scenario_current = "?";

/* I2 hook check: every attempted T1-T4 transition strictly increases
 * the word. A violation fails the scenario with a typed line. */
void gate_cas_check(u64 old_word, u64 new_word)
{
    if (new_word > old_word)
        return;
    printf("SCENARIO %s FAIL i2_monotonic_word\n", gate_scenario_current);
    printf("I2-VIOLATION old=%llu new=%llu\n", old_word, new_word);
    fflush(stdout);
    exit(1);
}

/* Armed holds: each slot parks the occurrence-th arrival at its site
 * until the main thread releases it; every other arrival passes
 * through. Occurrences count every arrival at the site since arming,
 * on any thread, so a scenario audits main-thread arrivals at held
 * sites when it picks occurrence numbers. Most scenarios arm one
 * slot; the undecided scenario stages four sequential compare-and-swap
 * windows on four pre-armed slots (re-arming one slot between windows
 * would race the freed thread). All state under the lock; a parked
 * thread waits on the cond. */
#define GATE_HOLD_SLOTS 4
struct gate_hold_slot {
    int armed;
    enum gate_site site;
    unsigned occurrence;
    unsigned arrivals;
    int held;
    int release;
};
static pthread_mutex_t gate_hold_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_hold_cond = PTHREAD_COND_INITIALIZER;
static struct gate_hold_slot gate_holds[GATE_HOLD_SLOTS];

/* Worker opcodes, shared by the hold twins and the schedule explorer. */
enum gate_op { GATE_OP_HIT, GATE_OP_ADMIT, GATE_OP_RETIRE, GATE_OP_ACK, GATE_OP_USTORE };

/* 4.3 layer-2 schedule explorer: the scheduler runs exactly one
 * worker at a time (pick -> run-to-next-trap -> observe) and the
 * depth-first search enumerates every schedule by re-execution.
 * Only registered explore workers trap in gate_yield; the main
 * thread and setup pass through to the hold logic (no arms during
 * explore). At most one worker runs outside the scheduler lock, and
 * every handoff (spawn, pick, trap, finish, join) orders under it,
 * so the plain userspace-store write needs no atomics. */
enum gate_explore_state { GX_NOTSTARTED, GX_RUNNING, GX_IDLE, GX_DONE };
#define GATE_EXPLORE_MAX_THREADS 3
struct gate_explore_worker {
    int id;
    enum gate_op op;
    u32 slot;
    u64 gen_or_cookie;
    u32 reason;
    long result;
    enum gate_explore_state state;
    unsigned seq;
    int go;
    pthread_t thread;
};
static pthread_mutex_t gate_explore_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_explore_cond = PTHREAD_COND_INITIALIZER;
static int gate_explore_enabled = 0;
static int gate_explore_picked = -1;
static int gate_explore_abort = 0;
static struct gate_explore_worker gate_explore_workers[GATE_EXPLORE_MAX_THREADS];
static __thread int gate_explore_is_worker = 0;
static __thread struct gate_explore_worker *gate_explore_self = 0;

static void *gate_explore_worker_main(void *arg_raw)
{
    struct gate_explore_worker *self = arg_raw;

    gate_explore_is_worker = 1;
    gate_explore_self = self;
    pthread_mutex_lock(&gate_explore_lock);
    while (!gate_explore_abort &&
           (gate_explore_picked != self->id || !self->go))
        pthread_cond_wait(&gate_explore_cond, &gate_explore_lock);
    if (!gate_explore_abort) {
        self->go = 0;
        self->state = GX_RUNNING;
        pthread_mutex_unlock(&gate_explore_lock);
        switch (self->op) {
        case GATE_OP_HIT:
            self->result = p11_loader_gate_hit(self->slot, self->gen_or_cookie);
            break;
        case GATE_OP_RETIRE:
            self->result = p11_loader_gate_note_producer_end(self->gen_or_cookie,
                                                             self->reason);
            break;
        case GATE_OP_ACK:
            self->result = p11_loader_gate_ack(self->gen_or_cookie);
            break;
        case GATE_OP_USTORE:
            user_ack(self->slot, self->gen_or_cookie);
            self->result = 0;
            break;
        default:
            self->result = -99;
            break;
        }
        pthread_mutex_lock(&gate_explore_lock);
        self->state = GX_DONE;
        pthread_cond_broadcast(&gate_explore_cond);
        pthread_mutex_unlock(&gate_explore_lock);
    } else {
        pthread_mutex_unlock(&gate_explore_lock);
    }
    return 0;
}

/* Pick worker id (IDLE or NOTSTARTED) and run it to its next trap
 * or finish. Each pick grants one run quantum (go); the worker
 * consumes it when starting, so a trap always blocks for the next
 * pick even though the worker is still the picked one. Fail-closed:
 * a worker picked in the wrong state or a scheduler timeout is a
 * harness bug, never a hang. */
static void gate_explore_pick(const char *scenario, int id)
{
    struct timespec deadline;
    unsigned seq_before;

    pthread_mutex_lock(&gate_explore_lock);
    if (gate_explore_workers[id].state != GX_IDLE &&
        gate_explore_workers[id].state != GX_NOTSTARTED) {
        pthread_mutex_unlock(&gate_explore_lock);
        printf("SCENARIO %s FAIL explore_pick_state\n", scenario);
        fflush(stdout);
        exit(1);
    }
    seq_before = gate_explore_workers[id].seq;
    gate_explore_picked = id;
    gate_explore_workers[id].go = 1;
    pthread_cond_broadcast(&gate_explore_cond);
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 10;
    for (;;) {
        enum gate_explore_state state = gate_explore_workers[id].state;
        unsigned seq = gate_explore_workers[id].seq;
        if (state == GX_DONE || (state == GX_IDLE && seq != seq_before))
            break;
        if (pthread_cond_timedwait(&gate_explore_cond, &gate_explore_lock,
                                   &deadline) != 0) {
            pthread_mutex_unlock(&gate_explore_lock);
            printf("SCENARIO %s FAIL explore_pick_timeout\n", scenario);
            fflush(stdout);
            exit(1);
        }
    }
    pthread_mutex_unlock(&gate_explore_lock);
}

/* Start states for pair explores (row word + ACK cell). These are
 * exactly the reachable (slot 0, generations 1..2) states: a
 * retired gen-2 row always shows ACK 1 or 2 (gen 2 is unreachable
 * without the gen-1 acknowledgement store), and a retired gen-1
 * row never shows ACK 2 (storing 2 needs gen 2 admitted). */
enum gate_explore_start {
    GX_START_VIRGIN,
    GX_START_ARMED1,
    GX_START_RETIRED1_UNACKED,
    GX_START_RETIRED1_ACKED,
    GX_START_BURNED1,
    GX_START_ARMED2,
    GX_START_RETIRED2_ACK1,
    GX_START_RETIRED2_ACK2,
    GX_START_BURNED2,
};

static int gate_explore_setup(const char *scenario, enum gate_explore_start start)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "explore_cutover");
    if (start == GX_START_VIRGIN) {
        CHECK(gate_rows[0].word == WORD(0, LOADER_GATE_VIRGIN), "explore_start_ok");
        return 0;
    }
    CHECK(p11_loader_gate_hit(0, 1) == 0, "explore_setup_admit1");
    if (start == GX_START_ARMED1) {
        CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_ARMED), "explore_start_ok");
        return 0;
    }
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0,
          "explore_setup_retire1");
    if (start == GX_START_RETIRED1_UNACKED) {
        CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END),
              "explore_start_ok");
        return 0;
    }
    user_ack(0, 1);
    if (start == GX_START_RETIRED1_ACKED) {
        CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_RETIRED_END),
              "explore_start_ok");
        return 0;
    }
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "explore_setup_reclaim1");
    if (start == GX_START_BURNED1) {
        CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_BURNED), "explore_start_ok");
        return 0;
    }
    CHECK(p11_loader_gate_hit(0, 2) == 0, "explore_setup_admit2");
    if (start == GX_START_ARMED2) {
        CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_ARMED), "explore_start_ok");
        return 0;
    }
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0,
          "explore_setup_retire2");
    if (start == GX_START_RETIRED2_ACK1) {
        CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_RETIRED_END),
              "explore_start_ok");
        return 0;
    }
    user_ack(0, 2);
    if (start == GX_START_RETIRED2_ACK2) {
        CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_RETIRED_END),
              "explore_start_ok");
        return 0;
    }
    CHECK(p11_loader_gate_ack(TOKEN(2, 0)) == 0, "explore_setup_reclaim2");
    CHECK(gate_rows[0].word == WORD(2, LOADER_GATE_BURNED), "explore_start_ok");
    return 0;
}

struct gate_explore_spec {
    int nthreads;
    enum gate_op ops[GATE_EXPLORE_MAX_THREADS];
    u64 args[GATE_EXPLORE_MAX_THREADS];
    u32 reasons[GATE_EXPLORE_MAX_THREADS];
    enum gate_explore_start start;
};

#define GATE_EXPLORE_MAX_DEPTH 200
#define GATE_EXPLORE_MAX_SCHEDULES 1000000UL
static unsigned long gate_explore_schedules = 0;

/* Execute one prefix from scratch; snapshot the ready set (1 =
 * unfinished) and verdicts. Teardown always joins: at teardown no
 * worker is RUNNING (a pick only returns at a trap or finish), so
 * every worker is IDLE, NOTSTARTED or DONE and the abort broadcast
 * releases it. */
static int gate_explore_execute(const char *scenario,
                                const struct gate_explore_spec *spec,
                                const int *prefix, int plen,
                                int *ready, long *verdicts)
{
    int i;

    if (gate_explore_setup(scenario, spec->start))
        return 1;
    pthread_mutex_lock(&gate_explore_lock);
    gate_explore_picked = -1;
    gate_explore_abort = 0;
    for (i = 0; i < spec->nthreads; i++) {
        gate_explore_workers[i].id = i;
        gate_explore_workers[i].op = spec->ops[i];
        gate_explore_workers[i].slot = 0;
        gate_explore_workers[i].gen_or_cookie = spec->args[i];
        gate_explore_workers[i].reason = spec->reasons[i];
        gate_explore_workers[i].result = -99;
        gate_explore_workers[i].state = GX_NOTSTARTED;
        gate_explore_workers[i].seq = 0;
        gate_explore_workers[i].go = 0;
        if (pthread_create(&gate_explore_workers[i].thread, 0,
                           gate_explore_worker_main,
                           &gate_explore_workers[i]) != 0) {
            pthread_mutex_unlock(&gate_explore_lock);
            printf("SCENARIO %s FAIL explore_spawn\n", scenario);
            fflush(stdout);
            exit(1);
        }
    }
    pthread_mutex_unlock(&gate_explore_lock);
    for (i = 0; i < plen; i++)
        gate_explore_pick(scenario, prefix[i]);
    pthread_mutex_lock(&gate_explore_lock);
    for (i = 0; i < spec->nthreads; i++) {
        ready[i] = gate_explore_workers[i].state != GX_DONE;
        verdicts[i] = gate_explore_workers[i].result;
    }
    pthread_mutex_unlock(&gate_explore_lock);
    pthread_mutex_lock(&gate_explore_lock);
    gate_explore_abort = 1;
    pthread_cond_broadcast(&gate_explore_cond);
    pthread_mutex_unlock(&gate_explore_lock);
    for (i = 0; i < spec->nthreads; i++)
        pthread_join(gate_explore_workers[i].thread, 0);
    return 0;
}

/* Leaf checks after one complete schedule: I8 over slot 0, verdicts
 * in their entry point's codomain, no undecided, no corrupt. I2
 * rides the hook's per-CAS new > old assert on every schedule. */
static int gate_explore_leaf_ok(const char *scenario,
                                const struct gate_explore_spec *spec,
                                const long *verdicts)
{
    u64 word = gate_rows[0].word;
    u32 code = (u32)word;
    u64 live = (code >= 1 && code <= 4) ? 1 : 0;
    int i;

    CHECK(gate_ctl.admitted >= gate_ctl.reclaims, "i8_counts_sane");
    CHECK(gate_ctl.admitted - gate_ctl.reclaims == live, "i8_adm_rec_live");
    CHECK(gate_ctl.retained == live, "i8_retained_live");
    CHECK(gate_ctl.undecided == 0, "leaf_no_undecided");
    CHECK(gate_ctl.corrupt == 0, "leaf_no_corrupt");
    {
        u64 expect_ref = 0;
        u64 expect_ack = 0;

        /* I7-exact: every -1 verdict counted exactly one refusal. */
        for (i = 0; i < spec->nthreads; i++)
            if (verdicts[i] == -1)
                expect_ref++;
        CHECK(gate_ctl.refusals == expect_ref, "leaf_refusals_exact");
        /* The ACK cell shows the start's value unless a userspace
         * store ran (BPF never writes it). */
        switch (spec->start) {
        case GX_START_VIRGIN:
        case GX_START_ARMED1:
        case GX_START_RETIRED1_UNACKED:
            expect_ack = 0;
            break;
        case GX_START_RETIRED1_ACKED:
        case GX_START_BURNED1:
        case GX_START_ARMED2:
        case GX_START_RETIRED2_ACK1:
            expect_ack = 1;
            break;
        case GX_START_RETIRED2_ACK2:
        case GX_START_BURNED2:
            expect_ack = 2;
            break;
        }
        for (i = 0; i < spec->nthreads; i++)
            if (spec->ops[i] == GATE_OP_USTORE)
                expect_ack = 1;
        CHECK(gate_ack[0] == expect_ack, "leaf_ack_exact");
    }
    for (i = 0; i < spec->nthreads; i++) {
        long v = verdicts[i];
        switch (spec->ops[i]) {
        case GATE_OP_HIT:
        case GATE_OP_ACK:
            CHECK(v == 0 || v == -1 || v == -2, "leaf_verdict_codomain");
            break;
        case GATE_OP_RETIRE:
            CHECK(v == 0 || v == -1, "leaf_verdict_codomain");
            break;
        case GATE_OP_USTORE:
            CHECK(v == 0, "leaf_verdict_codomain");
            break;
        default:
            CHECK(0, "leaf_verdict_codomain");
            break;
        }
    }
    return 0;
}

static int gate_explore_dfs(const char *scenario,
                            const struct gate_explore_spec *spec,
                            int *prefix, int plen)
{
    int ready[GATE_EXPLORE_MAX_THREADS];
    long verdicts[GATE_EXPLORE_MAX_THREADS];
    int i;
    int any_ready = 0;

    if (plen > GATE_EXPLORE_MAX_DEPTH) {
        printf("SCENARIO %s FAIL explore_depth_cap\n", scenario);
        return 1;
    }
    if (gate_explore_execute(scenario, spec, prefix, plen, ready, verdicts))
        return 1;
    for (i = 0; i < spec->nthreads; i++)
        any_ready |= ready[i];
    if (!any_ready) {
        if (gate_explore_schedules >= GATE_EXPLORE_MAX_SCHEDULES) {
            printf("SCENARIO %s FAIL explore_schedule_cap\n", scenario);
            return 1;
        }
        if (gate_explore_leaf_ok(scenario, spec, verdicts))
            return 1;
        printf("SCHED %lu OPS", gate_explore_schedules);
        for (i = 0; i < spec->nthreads; i++)
            printf(" %d", (int)spec->ops[i]);
        printf(" PATH ");
        for (i = 0; i < plen; i++)
            printf("%c", 'A' + prefix[i]);
        printf(" FINAL word=%llu ack=%llu adm=%llu rec=%llu rtn=%llu ref=%llu und=%llu cor=%llu V",
               gate_rows[0].word, gate_ack[0], gate_ctl.admitted,
               gate_ctl.reclaims, gate_ctl.retained, gate_ctl.refusals,
               gate_ctl.undecided, gate_ctl.corrupt);
        for (i = 0; i < spec->nthreads; i++)
            printf(" %ld", verdicts[i]);
        printf("\n");
        gate_explore_schedules++;
        return 0;
    }
    for (i = 0; i < spec->nthreads; i++) {
        if (!ready[i])
            continue;
        prefix[plen] = i;
        if (gate_explore_dfs(scenario, spec, prefix, plen + 1))
            return 1;
    }
    return 0;
}

/* Parse one op token: hit1 hit2 retire1 ack1 ustore1. */
static int gate_explore_parse_op(const char *token, enum gate_op *op,
                                 u64 *arg, u32 *reason)
{
    if (!strcmp(token, "hit1")) { *op = GATE_OP_HIT; *arg = 1; *reason = 0; return 0; }
    if (!strcmp(token, "hit2")) { *op = GATE_OP_HIT; *arg = 2; *reason = 0; return 0; }
    if (!strcmp(token, "retire1")) {
        *op = GATE_OP_RETIRE; *arg = TOKEN(1, 0); *reason = 0; return 0;
    }
    if (!strcmp(token, "ack1")) {
        *op = GATE_OP_ACK; *arg = TOKEN(1, 0); *reason = 0; return 0;
    }
    if (!strcmp(token, "ustore1")) { *op = GATE_OP_USTORE; *arg = 1; *reason = 0; return 0; }
    return 1;
}

static int gate_explore_parse_start(const char *token, enum gate_explore_start *start)
{
    if (!strcmp(token, "virgin")) { *start = GX_START_VIRGIN; return 0; }
    if (!strcmp(token, "armed1")) { *start = GX_START_ARMED1; return 0; }
    if (!strcmp(token, "retired1-unacked")) { *start = GX_START_RETIRED1_UNACKED; return 0; }
    if (!strcmp(token, "retired1-acked")) { *start = GX_START_RETIRED1_ACKED; return 0; }
    if (!strcmp(token, "burned1")) { *start = GX_START_BURNED1; return 0; }
    if (!strcmp(token, "armed2")) { *start = GX_START_ARMED2; return 0; }
    if (!strcmp(token, "retired2-ack1")) { *start = GX_START_RETIRED2_ACK1; return 0; }
    if (!strcmp(token, "retired2-ack2")) { *start = GX_START_RETIRED2_ACK2; return 0; }
    if (!strcmp(token, "burned2")) { *start = GX_START_BURNED2; return 0; }
    return 1;
}

/* explore-pair-<o1>-<o2>-at-<start> (225) and
 * explore-triple-<o1>-<o2>-<o3> from VIRGIN (3). */
static int explore_actor_set(const char *scenario)
{
    struct gate_explore_spec spec;
    int prefix[GATE_EXPLORE_MAX_DEPTH + 1];
    char buf[128];
    char *parts[6];
    unsigned nparts = 1;
    unsigned ncuts = 0;
    unsigned i;
    int rc;

    CHECK(GATE_OP_HIT == 0 && GATE_OP_RETIRE == 2 && GATE_OP_ACK == 3 &&
          GATE_OP_USTORE == 4, "explore_op_encoding");
    if (strlen(scenario) >= sizeof(buf)) {
        printf("SCENARIO %s FAIL explore_bad_spec\n", scenario);
        return 1;
    }
    strcpy(buf, scenario);
    parts[0] = buf;
    /* Split on '-', at most 5 cuts: the tail keeps its dashes so a
     * start word like retired1-unacked survives whole. */
    for (i = 0; buf[i] && ncuts < 5; i++) {
        if (buf[i] == '-') {
            buf[i] = 0;
            parts[nparts++] = &buf[i + 1];
            ncuts++;
        }
    }
    if (nparts > 1 && !strcmp(parts[1], "pair")) {
        if (nparts != 6 || strcmp(parts[4], "at") ||
            gate_explore_parse_op(parts[2], &spec.ops[0], &spec.args[0],
                                  &spec.reasons[0]) ||
            gate_explore_parse_op(parts[3], &spec.ops[1], &spec.args[1],
                                  &spec.reasons[1]) ||
            gate_explore_parse_start(parts[5], &spec.start)) {
            printf("SCENARIO %s FAIL explore_bad_spec\n", scenario);
            return 1;
        }
        spec.nthreads = 2;
    } else if (nparts > 1 && !strcmp(parts[1], "triple")) {
        if (nparts != 5 ||
            gate_explore_parse_op(parts[2], &spec.ops[0], &spec.args[0],
                                  &spec.reasons[0]) ||
            gate_explore_parse_op(parts[3], &spec.ops[1], &spec.args[1],
                                  &spec.reasons[1]) ||
            gate_explore_parse_op(parts[4], &spec.ops[2], &spec.args[2],
                                  &spec.reasons[2])) {
            printf("SCENARIO %s FAIL explore_bad_spec\n", scenario);
            return 1;
        }
        spec.nthreads = 3;
        spec.start = GX_START_VIRGIN;
    } else {
        printf("SCENARIO %s FAIL explore_bad_spec\n", scenario);
        return 1;
    }
    gate_explore_schedules = 0;
    gate_explore_enabled = 1;
    rc = gate_explore_dfs(scenario, &spec, prefix, 0);
    gate_explore_enabled = 0;
    if (rc)
        return 1;
    printf("SCHEDULES %lu\n", gate_explore_schedules);
    CHECK(gate_explore_schedules > 0, "explore_nonempty");
    return 0;
}

void gate_yield(enum gate_site site)
{
    unsigned i;

    if (gate_explore_enabled && gate_explore_is_worker) {
        struct gate_explore_worker *me = gate_explore_self;

        if (!me) {
            printf("SCENARIO %s FAIL explore_unregistered_worker\n",
                   gate_scenario_current);
            fflush(stdout);
            exit(1);
        }
        pthread_mutex_lock(&gate_explore_lock);
        me->state = GX_IDLE;
        me->seq++;
        pthread_cond_broadcast(&gate_explore_cond);
        while (!gate_explore_abort &&
               (gate_explore_picked != me->id || !me->go))
            pthread_cond_wait(&gate_explore_cond, &gate_explore_lock);
        if (!gate_explore_abort) {
            me->go = 0;
            me->state = GX_RUNNING;
        }
        pthread_mutex_unlock(&gate_explore_lock);
        return;
    }

    pthread_mutex_lock(&gate_hold_lock);
    for (i = 0; i < GATE_HOLD_SLOTS; i++) {
        struct gate_hold_slot *hold = &gate_holds[i];
        if (!hold->armed || site != hold->site || hold->held)
            continue;
        hold->arrivals++;
        if (hold->arrivals == hold->occurrence) {
            hold->held = 1;
            pthread_cond_signal(&gate_hold_cond);
            while (!hold->release)
                pthread_cond_wait(&gate_hold_cond, &gate_hold_lock);
            hold->held = 0;
        }
    }
    pthread_mutex_unlock(&gate_hold_lock);
}

static void gate_arm_hold(unsigned slot, enum gate_site site, unsigned occurrence)
{
    pthread_mutex_lock(&gate_hold_lock);
    gate_holds[slot].armed = 1;
    gate_holds[slot].site = site;
    gate_holds[slot].occurrence = occurrence;
    gate_holds[slot].arrivals = 0;
    gate_holds[slot].held = 0;
    gate_holds[slot].release = 0;
    pthread_mutex_unlock(&gate_hold_lock);
}

/* Wait for the slot's parked thread, 0 held. The bounded wait fails
 * closed: a hold nothing reaches is a scenario bug, never a hang. */
static int gate_wait_held(unsigned slot)
{
    struct timespec deadline;
    int rc = 0;

    if (slot >= GATE_HOLD_SLOTS)
        return 1;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 10;
    pthread_mutex_lock(&gate_hold_lock);
    while (!gate_holds[slot].held && rc == 0)
        rc = pthread_cond_timedwait(&gate_hold_cond, &gate_hold_lock, &deadline);
    rc = gate_holds[slot].held ? 0 : 1;
    pthread_mutex_unlock(&gate_hold_lock);
    return rc;
}

static void gate_release_hold(unsigned slot)
{
    pthread_mutex_lock(&gate_hold_lock);
    gate_holds[slot].release = 1;
    gate_holds[slot].armed = 0;
    pthread_cond_signal(&gate_hold_cond);
    pthread_mutex_unlock(&gate_hold_lock);
}
#endif

/* Healthy twin: a generation-1 adapter token admits and resolves. */
static int admit_lookup_healthy(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(5, 1) == 0, "admit_slot5_gen1_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 5)) == 5, "lookup_token_resolves_slot5");
    CHECK(gate_rows[5].word == WORD(1, LOADER_GATE_ARMED), "row5_armed");
    CHECK(gate_ctl.admitted == 1, "admitted_counted_once");
    CHECK(gate_ctl.refusals == 0, "no_refusals");
    CHECK(gate_ctl.corrupt == 0 && gate_ctl.undecided == 0, "no_diag_cells");
    return 0;
}

/* Failure twins after the cutover: stale, foreign, burned, malformed and
 * oversized cookies all refuse closed with counted refusals. */
static int refuse_twins(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(7, 2) == 0, "admit_slot7_gen2_zero");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(2, 7)) == 7, "live_token_resolves");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 7)) == -1, "burned_gen1_refuses");
    CHECK(p11_loader_gate_lookup(TOKEN(3, 7)) == -1, "future_gen3_refuses");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 9)) == -1, "foreign_slot_refuses");
    CHECK(p11_loader_gate_lookup(0) == -1, "zero_refuses");
    CHECK(p11_loader_gate_lookup(5) == -1, "gen0_refuses");
    CHECK(p11_loader_gate_lookup(0xff) == -1, "gen0_wide_refuses");
    CHECK(p11_loader_gate_lookup(0x10000000000ULL) == -1, "over_40_bits_refuses");
    CHECK(p11_loader_gate_lookup(0xffffffffffffffffULL) == -1, "u64max_refuses");
    CHECK(p11_loader_gate_lookup(0xffffffffffULL) == -1, "unadmitted_widest_refuses");
    CHECK(gate_rows[7].word == WORD(2, LOADER_GATE_ARMED), "live_row_stays_armed");
    CHECK(gate_ctl.refusals == 9, "nine_refusals_counted");
    return 0;
}

/* Old-format cookies fail closed at lookup after the atomic cutover. */
static int old_format_after_cutover(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(1, 1) == 0, "admit_slot1_gen1_zero");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 1)) == 1, "token_still_resolves");
    /* Old-format absent cookie for context 1: (1 << 9) | 0. */
    CHECK(p11_loader_gate_lookup(0x200) == -1, "old_absent_refuses");
    /* Old-format present cookie, delta 5, context 1: (5 << 9) | 0x100. */
    CHECK(p11_loader_gate_lookup(0xb00) == -1, "old_delta_refuses");
    /* Old-format absent cookie for context 2: (1 << 9) | 1. */
    CHECK(p11_loader_gate_lookup(0x201) == -1, "old_absent_ctx2_refuses");
    /* Delta-0 present cookie for context 1 is the numeric twin of token
     * (gen 1, slot 0); slot 0 is empty here, so it refuses as foreign. */
    CHECK(p11_loader_gate_lookup(0x100) == -1, "twin_slot_empty_refuses");
    CHECK(gate_ctl.refusals == 4, "four_refusals_counted");
    return 0;
}

/* The twin hazard, pinned at the native seam: a delta-0 old-format cookie
 * is indistinguishable from its generation-1 token, so the cutover
 * requires every old-format producer to drain first. */
static int old_format_twin_requires_quiescence(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(0, 1) == 0, "admit_slot0_gen1_zero");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_lookup(0x100) == 0, "twin_resolves_indistinguishable");
    return 0;
}

/* Every old-format absent cookie is a generation-2 twin: (1<<9)|(c-1)
 * reads as token (gen 2, slot c-1) and resolves while that row is armed. */
static int old_absent_gen2_resolves(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(0, 2) == 0, "admit_slot0_gen2_zero");
    CHECK(p11_loader_gate_admit(2, 2) == 0, "admit_slot2_gen2_zero");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    /* Old-format absent cookie for context 1: (1 << 9) | 0. */
    CHECK(p11_loader_gate_lookup(0x200) == 0, "absent_ctx1_resolves_slot0");
    /* Old-format absent cookie for context 3: (1 << 9) | 2. */
    CHECK(p11_loader_gate_lookup(0x202) == 2, "absent_ctx3_resolves_slot2");
    CHECK(gate_ctl.refusals == 0, "twins_refuse_nothing");
    return 0;
}

/* Every old-format present cookie with 0 <= d < 2^31 is a generation-2d+1
 * twin: (d<<9)|(1<<8)|(c-1) reads as token (gen 2d+1, slot c-1). */
static int old_delta1_gen3_resolves(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(0, 3) == 0, "admit_slot0_gen3_zero");
    CHECK(p11_loader_gate_admit(2, 11) == 0, "admit_slot2_gen11_zero");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    /* Old-format present cookie, delta 1, context 1: (1 << 9) | 0x100. */
    CHECK(p11_loader_gate_lookup(0x300) == 0, "delta1_ctx1_resolves_slot0");
    /* Old-format present cookie, delta 5, context 3: (5 << 9) | 0x102. */
    CHECK(p11_loader_gate_lookup(0xb02) == 2, "delta5_ctx3_resolves_slot2");
    CHECK(gate_ctl.refusals == 0, "twins_refuse_nothing");
    return 0;
}

/* Every START-removal reason retires with its owned end report, and no
 * token or map identity recycles before acknowledgement. */
static int retire_no_recycle(const char *scenario)
{
    static const u32 reasons[3] = { 0, 1, 6 };
    static const u32 codes[3] = {
        LOADER_GATE_RETIRED_END, LOADER_GATE_RETIRED_NO_END,
        LOADER_GATE_RETIRED_ABANDON
    };
    unsigned i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    for (i = 0; i < 3; i++) {
        u32 slot = 10 + i;
        u64 cookie = TOKEN(1, slot);
        CHECK(p11_loader_gate_admit(slot, 1) == 0, "retire_admit_zero");
        CHECK(p11_loader_gate_note_producer_end(cookie, reasons[i]) == 0,
              "retire_report_zero");
        CHECK(gate_rows[slot].word == WORD(1, codes[i]), "row_retired_owned");
        CHECK(p11_loader_gate_lookup(cookie) == -1, "retired_lookup_refuses");
        CHECK(p11_loader_gate_admit(slot, 1) == -1, "same_gen_no_recycle");
        CHECK(p11_loader_gate_admit(slot, 2) == -1, "next_gen_no_recycle");
    }
    CHECK(gate_ctl.retired == 3, "three_retired_counted");
    CHECK(gate_ctl.admitted == 3, "three_admitted_counted");
    return 0;
}

/* Reason mapping is exact; unknown reasons never retire a row. */
static int reason_map(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_end_report_for_reason(0) == 1, "return_maps_end");
    CHECK(p11_loader_gate_end_report_for_reason(1) == 2, "collision_maps_no_end");
    CHECK(p11_loader_gate_end_report_for_reason(6) == 3, "exec_exit_maps_abandon");
    CHECK(p11_loader_gate_end_report_for_reason(2) == 0, "reason2_maps_none");
    CHECK(p11_loader_gate_end_report_for_reason(5) == 0, "reason5_maps_none");
    CHECK(p11_loader_gate_end_report_for_reason(7) == 0, "reason7_maps_none");
    CHECK(p11_loader_gate_end_report_for_reason(99) == 0, "reason99_maps_none");
    CHECK(p11_loader_gate_admit(4, 1) == 0, "admit_slot4_gen1_zero");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 4), 99) == -1,
          "unknown_reason_refuses");
    CHECK(gate_rows[4].word == WORD(1, LOADER_GATE_ARMED), "row_stays_armed");
    CHECK(gate_ctl.retired == 0, "nothing_retired");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 4), 0) == 0,
          "owned_end_after_refusal_zero");
    CHECK(gate_rows[4].word == WORD(1, LOADER_GATE_RETIRED_END), "end_owned");
    return 0;
}

/* Prepared-cancellation debt is preserved: an admitted row with no producer
 * stays armed and occupied; no cancel path frees it silently. */
static int admit_without_producer_keeps_debt(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(9, 1) == 0, "admit_slot9_gen1_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 9)) == 9, "armed_resolves");
    CHECK(p11_loader_gate_admit(9, 1) == -2, "double_admit_untracked");
    CHECK(gate_rows[9].word == WORD(1, LOADER_GATE_ARMED), "row_still_armed");
    CHECK(gate_ctl.admitted == 1, "admitted_once");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 9)) == 9, "armed_past_cutover");
    return 0;
}

/* The cutover is a one-way latch; pre-cutover unknowns are uncounted (-2),
 * post-cutover unknowns are counted refusals (-1). */
static int cutover_latch(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_lookup(TOKEN(1, 12)) == -2, "pre_cutover_untracked");
    CHECK(gate_ctl.refusals == 0, "pre_cutover_uncounted");
    CHECK(p11_loader_gate_cutover() == 0, "first_cutover_zero");
    CHECK(p11_loader_gate_cutover() == -1, "second_cutover_refuses");
    CHECK(gate_ctl.cutover == 1, "latch_holds");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 12)) == -1, "post_cutover_refusal");
    CHECK(gate_ctl.refusals == 1, "post_cutover_counted");
    CHECK(p11_loader_gate_admit(12, 1) == 0, "admit_past_cutover_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 12)) == 12, "armed_resolves");
    return 0;
}

/* Malformed control fails closed without touching rows: a zero limit,
 * a wrong format, a missing control map and a missing acknowledgement
 * map all refuse, and restoring the maps recovers. */
static int bad_control(const char *scenario)
{
    gate_reset();
    gate_ctl.limit = 0;
    CHECK(p11_loader_gate_admit(2, 1) == -1, "bad_limit_admit_refuses");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 2)) == -1, "bad_limit_lookup_refuses");
    CHECK(p11_loader_gate_cutover() == -1, "bad_limit_cutover_refuses");
    CHECK(gate_rows[2].word == WORD(0, LOADER_GATE_VIRGIN), "row_untouched");
    gate_ctl.limit = LOADER_GATE_SLOTS;
    gate_ctl.format = 0;
    CHECK(p11_loader_gate_admit(2, 1) == -1, "bad_format_admit_refuses");
    CHECK(p11_loader_gate_hit(2, 1) == -1, "bad_format_hit_refuses");
    CHECK(p11_loader_gate_ack(TOKEN(1, 2)) == -1, "bad_format_ack_refuses");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 2)) == -1, "bad_format_lookup_refuses");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 2), 0) == -1,
          "bad_format_retire_refuses");
    CHECK(p11_loader_gate_cutover() == -1, "bad_format_cutover_refuses");
    CHECK(p11_loader_gate_cutover_latched() == -1, "bad_format_latch_refuses");
    CHECK(gate_rows[2].word == WORD(0, LOADER_GATE_VIRGIN), "row_untouched_format");
    gate_ctl.format = LOADER_GATE_ROW_FORMAT;
    ctl_present = 0;
    CHECK(p11_loader_gate_lookup(TOKEN(1, 2)) == -1, "missing_ctl_refuses");
    CHECK(p11_loader_gate_cutover() == -1, "missing_ctl_cutover_refuses");
    ctl_present = 1;
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_admit(2, 1) == 0, "ack_setup_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 2), 0) == 0, "ack_setup_retires");
    user_ack(2, 1);
    ack_present = 0;
    CHECK(p11_loader_gate_hit(2, 2) == -1, "missing_ack_hit_refuses");
    CHECK(p11_loader_gate_ack(TOKEN(1, 2)) == -1, "missing_ack_ack_refuses");
    CHECK(gate_rows[2].word == WORD(1, LOADER_GATE_RETIRED_END),
          "missing_ack_row_untouched");
    CHECK(gate_ctl.refusals == 2, "missing_ack_both_counted");
    ack_present = 1;
    CHECK(p11_loader_gate_hit(2, 2) == 2, "ack_restored_recovers");
    return 0;
}

/* L4b loader cells: arms count admits, retained charges live and
 * retired-unacknowledged rows until the acknowledged reclaim (final
 * occupancy is arms minus reclaims), the peak is monotonic across
 * retire/reclaim cycles. */
static int l4b_counters(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_admit(0, 1) == 0, "admit_slot0");
    CHECK(p11_loader_gate_admit(1, 1) == 0, "admit_slot1");
    CHECK(p11_loader_gate_admit(2, 1) == 0, "admit_slot2");
    CHECK(gate_ctl.admitted == 3, "arms_counted");
    CHECK(gate_ctl.retained == 3, "retained_tracks_live");
    CHECK(gate_ctl.retained_peak == 3, "peak_tracks_max");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "retire_slot0");
    CHECK(gate_ctl.retired == 1, "retired_counted");
    CHECK(gate_ctl.retained == 3, "retained_tracks_retire");
    CHECK(gate_ctl.retained_peak == 3, "peak_survives_retire");
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "ack_slot0");
    CHECK(gate_ctl.reclaims == 1, "reclaims_counted");
    CHECK(gate_rows[0].word == WORD(1, LOADER_GATE_BURNED), "row_burned");
    CHECK(p11_loader_gate_admit(0, 2) == 0, "successor_admits");
    CHECK(gate_ctl.retained == 3, "retained_tracks_readmit");
    CHECK(gate_ctl.retained_peak == 3, "peak_survives_cycles");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 1), 1) == 0, "retire_slot1");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 2), 6) == 0, "retire_slot2");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(2, 0), 0) == 0, "retire_slot0_gen2");
    CHECK(gate_ctl.retired == 4, "retired_counts_all");
    CHECK(gate_ctl.retained == 3, "retained_charges_unacked");
    user_ack(0, 2);
    user_ack(1, 1);
    user_ack(2, 1);
    CHECK(p11_loader_gate_ack(TOKEN(2, 0)) == 0, "ack_slot0_gen2");
    CHECK(p11_loader_gate_ack(TOKEN(1, 1)) == 0, "ack_slot1");
    CHECK(p11_loader_gate_ack(TOKEN(1, 2)) == 0, "ack_slot2");
    CHECK(gate_ctl.reclaims == 4, "reclaims_count_all");
    CHECK(gate_ctl.retained == 0, "retained_drains");
    CHECK(gate_ctl.retained_peak == 3, "peak_never_falls");
    return 0;
}

/* Every counting cell saturates at the ceiling and never wraps; the
 * verdict never depends on the count. The retained gauge drains
 * exactly through acknowledge cycles. */
static int counter_saturation(const char *scenario)
{
    gate_reset();
    CHECK(GATE_COUNT_CEILING == ~0ULL - (1ULL << 32), "ceiling_pinned");
    gate_ctl.admitted = GATE_COUNT_CEILING - 1;
    CHECK(p11_loader_gate_admit(0, 1) == 0, "admit_at_ceiling");
    CHECK(gate_ctl.admitted == GATE_COUNT_CEILING, "admitted_saturates");
    CHECK(p11_loader_gate_admit(1, 1) == 0, "admit_past_ceiling");
    CHECK(gate_ctl.admitted == GATE_COUNT_CEILING, "admitted_never_wraps");
    gate_ctl.refusals = GATE_COUNT_CEILING - 1;
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_lookup(TOKEN(9, 9)) == -1, "refuse_at_ceiling");
    CHECK(gate_ctl.refusals == GATE_COUNT_CEILING, "refusals_saturate");
    CHECK(p11_loader_gate_lookup(TOKEN(9, 9)) == -1, "refuse_past_ceiling");
    CHECK(gate_ctl.refusals == GATE_COUNT_CEILING, "refusals_never_wrap");
    gate_ctl.retired = GATE_COUNT_CEILING - 1;
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 0), 0) == 0, "retire_at_ceiling");
    CHECK(gate_ctl.retired == GATE_COUNT_CEILING, "retired_saturates");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 1), 0) == 0, "retire_past_ceiling");
    CHECK(gate_ctl.retired == GATE_COUNT_CEILING, "retired_never_wraps");
    gate_ctl.reclaims = GATE_COUNT_CEILING - 1;
    user_ack(0, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 0)) == 0, "ack_at_ceiling");
    CHECK(gate_ctl.reclaims == GATE_COUNT_CEILING, "reclaims_saturate");
    user_ack(1, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 1)) == 0, "ack_past_ceiling");
    CHECK(gate_ctl.reclaims == GATE_COUNT_CEILING, "reclaims_never_wrap");
    CHECK(gate_ctl.retained == 0, "retained_drains_exact");
    gate_ctl.corrupt = GATE_COUNT_CEILING - 1;
    gate_rows[3].word = 6;
    CHECK(p11_loader_gate_hit(3, 1) == -1, "corrupt_at_ceiling");
    CHECK(gate_ctl.corrupt == GATE_COUNT_CEILING, "corrupt_saturates");
    CHECK(p11_loader_gate_hit(3, 1) == -1, "corrupt_past_ceiling");
    CHECK(gate_ctl.corrupt == GATE_COUNT_CEILING, "corrupt_never_wraps");
    CHECK(gate_rows[3].word == 6, "corrupt_row_untouched");
    return 0;
}

/* A retired row refuses until the userspace acknowledgement lands for
 * its generation; exactly one successor generation admits after.
 * Ack-pending answers the third -2 (never counted) at any cutover
 * state, while wrong-state, wrong-generation and corrupt rows refuse
 * counted. */
static int native_ack(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover_latched() == 0, "latch_reads_unlatched");
    CHECK(p11_loader_gate_admit(4, 1) == 0, "admit_slot4");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 4), 0) == 0, "retire_slot4");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 4)) == -2, "retired_lookup_refuses_pre_cutover");
    CHECK(p11_loader_gate_admit(4, 2) == -2, "readmit_refuses_pre_ack");
    CHECK(gate_ctl.refusals == 0, "retired_refuses_until_ack");
    CHECK(p11_loader_gate_ack(TOKEN(1, 4)) == -2, "ack_pending_pre_cutover");
    CHECK(gate_ctl.refusals == 0, "ack_pending_untracked");
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_ack(TOKEN(1, 4)) == -2, "ack_pending_post_cutover");
    CHECK(gate_ctl.refusals == 0, "ack_pending_uncounted_post_cutover");
    user_ack(4, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 4)) == 0, "ack_reclaims_exact_row");
    CHECK(gate_rows[4].word == WORD(1, LOADER_GATE_BURNED), "row_burned");
    CHECK(gate_ctl.reclaims == 1, "reclaim_counted");
    CHECK(p11_loader_gate_admit(4, 2) == 0, "successor_admits_once");
    CHECK(p11_loader_gate_lookup(TOKEN(2, 4)) == 4, "successor_resolves");
    CHECK(p11_loader_gate_lookup(TOKEN(1, 6)) == -1, "empty_slot_refuses");
    CHECK(gate_ctl.refusals == 1, "empty_slot_counted");
    CHECK(p11_loader_gate_cutover_latched() == 1, "latch_reads_latched");
    CHECK(p11_loader_gate_admit(4, 3) == -1, "double_admit_refuses");
    CHECK(gate_ctl.refusals == 2, "double_admit_counted");
    CHECK(p11_loader_gate_admit(5, 1) == 0, "admit_slot5");
    user_ack(5, 1);
    CHECK(p11_loader_gate_ack(TOKEN(1, 5)) == -1, "armed_ack_refuses_counted");
    CHECK(gate_rows[5].word == WORD(1, LOADER_GATE_ARMED), "armed_row_untouched");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 5), 0) == 0, "retire_slot5");
    CHECK(p11_loader_gate_ack(TOKEN(2, 5)) == -1, "gen_mismatch_refuses");
    CHECK(gate_rows[5].word == WORD(1, LOADER_GATE_RETIRED_END),
          "retired_row_untouched");
    gate_rows[5].word = 6;
    CHECK(p11_loader_gate_ack(TOKEN(1, 5)) == -1, "corrupt_word_refuses");
    CHECK(gate_ctl.corrupt == 1, "corrupt_counted");
    CHECK(gate_ctl.refusals == 5, "ack_refusals_counted");
    gate_ctl.limit = 0;
    CHECK(p11_loader_gate_ack(TOKEN(1, 5)) == -1, "bad_control_ack_refuses");
    CHECK(gate_rows[5].word == 6, "corrupt_row_untouched");
    CHECK(p11_loader_gate_cutover_latched() == -1, "latch_bad_control");
    gate_ctl.limit = LOADER_GATE_SLOTS;
    gate_ctl.format = 0;
    CHECK(p11_loader_gate_ack(TOKEN(1, 5)) == -1, "bad_format_ack_refuses");
    CHECK(p11_loader_gate_cutover_latched() == -1, "latch_bad_format");
    return 0;
}

/* Probe-hit transaction: fresh admission, peer resolve, foreign
 * refusal, pending reuse and armed successor reuse through the exact
 * producer call sequence. Healthy and pending hits keep refusals at
 * zero; only genuine rejections count, exactly once. */
static int hit_transaction(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_hit(5, 1) == 5, "hit_admits_fresh");
    CHECK(gate_rows[5].word == WORD(1, LOADER_GATE_ARMED), "hit_row_armed");
    CHECK(gate_ctl.admitted == 1, "hit_admitted_once");
    CHECK(gate_ctl.refusals == 0, "hit_fresh_no_refusals");
    CHECK(p11_loader_gate_hit(5, 1) == 5, "hit_peer_resolves");
    CHECK(gate_ctl.admitted == 1, "hit_peer_uncounted");
    CHECK(p11_loader_gate_hit(5, 9) == -1, "hit_foreign_counted");
    CHECK(gate_ctl.refusals == 1, "hit_one_refusal");
    CHECK(gate_rows[5].word == WORD(1, LOADER_GATE_ARMED), "hit_row_undisturbed");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 5), 0) == 0, "hit_retire_zero");
    CHECK(p11_loader_gate_hit(5, 1) == -2, "hit_pending_uncounted");
    CHECK(gate_ctl.refusals == 1, "hit_pending_no_count");
    user_ack(5, 1);
    CHECK(p11_loader_gate_hit(5, 2) == 5, "hit_reuse_admits_successor");
    CHECK(gate_rows[5].word == WORD(2, LOADER_GATE_ARMED), "hit_successor_armed");
    CHECK(gate_ctl.admitted == 2, "hit_two_admitted");
    CHECK(gate_ctl.reclaims == 1, "hit_one_reclaim");
    CHECK(gate_ctl.refusals == 1, "hit_reuse_no_new_refusal");
    CHECK(p11_loader_gate_hit(300, 1) == -1, "hit_bad_slot_counted");
    CHECK(p11_loader_gate_hit(6, 0) == -1, "hit_gen0_counted");
    CHECK(gate_ctl.refusals == 3, "hit_refusals_exact");
    gate_reset();
    CHECK(p11_loader_gate_hit(7, 1) == 7, "hit_pre_cutover_admits");
    CHECK(p11_loader_gate_hit(7, 9) == -2, "hit_pre_cutover_untracked");
    CHECK(gate_ctl.refusals == 0, "hit_pre_cutover_uncounted");
    return 0;
}

/* Stale floor: a retired generation never resurrects on its burned
 * row, and the successor admits over the floor. */
static int hit_stale_floor(const char *scenario)
{
    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_hit(3, 5) == 3, "floor_admit_gen5");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(5, 3), 0) == 0, "floor_retire");
    user_ack(3, 5);
    CHECK(p11_loader_gate_ack(TOKEN(5, 3)) == 0, "floor_ack");
    CHECK(gate_rows[3].word == WORD(5, LOADER_GATE_BURNED), "floor_burned");
    CHECK(p11_loader_gate_hit(3, 5) == -1, "stale_refused_after_reclaim");
    CHECK(gate_rows[3].word == WORD(5, LOADER_GATE_BURNED), "stale_row_stays_burned");
    CHECK(p11_loader_gate_hit(3, 6) == 3, "successor_admits_over_floor");
    CHECK(gate_ctl.refusals == 1, "floor_one_refusal");
    /* Mixed-shape words are corruption, never verdicts in flight: a
     * live code with generation 0, and VIRGIN with a nonzero
     * generation, both refuse counted with the row untouched. */
    gate_rows[3].word = WORD(0, LOADER_GATE_ARMED);
    CHECK(p11_loader_gate_hit(3, 5) == -1, "gen0_live_refuses");
    CHECK(gate_ctl.corrupt == 1, "gen0_live_counted_corrupt");
    CHECK(gate_rows[3].word == WORD(0, LOADER_GATE_ARMED), "gen0_live_untouched");
    gate_rows[3].word = WORD(5, LOADER_GATE_VIRGIN);
    CHECK(p11_loader_gate_hit(3, 5) == -1, "gen5_virgin_refuses");
    CHECK(gate_ctl.corrupt == 2, "gen5_virgin_counted_corrupt");
    CHECK(gate_rows[3].word == WORD(5, LOADER_GATE_VIRGIN), "gen5_virgin_untouched");
    CHECK(gate_ctl.refusals == 3, "mixed_shapes_both_counted");
    return 0;
}

/* Thread plumbing: each thread records its own verdict slot (joined
 * before any read, so no atomics); barrier starts make the races real
 * while final counts stay deterministic under exactly-once. */
struct hit_thread_arg {
    u32 slot;
    u64 gen;
    long result;
    pthread_barrier_t *barrier;
};

static void *hit_thread(void *arg_raw)
{
    struct hit_thread_arg *arg = arg_raw;
    (void)pthread_barrier_wait(arg->barrier);
    arg->result = p11_loader_gate_hit(arg->slot, arg->gen);
    return 0;
}

/* Eight threads race one token: all resolve, exactly one admission
 * counts, refusals stay zero, the gauge counts once. */
static int hit_concurrent_same_token(const char *scenario)
{
    enum { N = 8 };
    pthread_barrier_t barrier;
    pthread_t threads[N];
    struct hit_thread_arg args[N];
    int i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(pthread_barrier_init(&barrier, 0, N) == 0, "barrier_init");
    for (i = 0; i < N; i++) {
        args[i].slot = 11;
        args[i].gen = 1;
        args[i].result = -99;
        args[i].barrier = &barrier;
        CHECK(pthread_create(&threads[i], 0, hit_thread, &args[i]) == 0,
              "thread_spawn");
    }
    for (i = 0; i < N; i++)
        CHECK(pthread_join(threads[i], 0) == 0, "thread_join");
    CHECK(pthread_barrier_destroy(&barrier) == 0, "barrier_destroy");
    for (i = 0; i < N; i++)
        CHECK(args[i].result == 11, "same_token_all_resolve");
    CHECK(gate_ctl.admitted == 1, "same_token_admitted_once");
    CHECK(gate_ctl.refusals == 0, "same_token_no_refusals");
    CHECK(gate_ctl.retained == 1 && gate_ctl.retained_peak == 1,
          "same_token_gauge_once");
    CHECK(gate_ctl.update_losses == 0, "same_token_no_loss");
    CHECK(gate_ctl.corrupt == 0 && gate_ctl.undecided == 0, "same_token_no_diag");
    return 0;
}

/* Four threads race the successor generation of a retired-and-acked
 * row: all resolve, one reclaim and one admission count, refusals
 * stay zero. */
static int hit_successor_race(const char *scenario)
{
    enum { N = 4 };
    pthread_barrier_t barrier;
    pthread_t threads[N];
    struct hit_thread_arg args[N];
    int i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_hit(13, 1) == 13, "successor_seed_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 13), 0) == 0,
          "successor_seed_retires");
    user_ack(13, 1);
    CHECK(pthread_barrier_init(&barrier, 0, N) == 0, "barrier_init");
    for (i = 0; i < N; i++) {
        args[i].slot = 13;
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
        CHECK(args[i].result == 13, "successor_all_resolve");
    CHECK(gate_ctl.admitted == 2, "successor_admitted_once");
    CHECK(gate_ctl.reclaims == 1, "successor_reclaim_once");
    CHECK(gate_ctl.refusals == 0, "successor_no_refusals");
    CHECK(gate_ctl.retained == 1, "successor_gauge_one");
    CHECK(gate_ctl.update_losses == 0, "successor_no_loss");
    CHECK(gate_ctl.corrupt == 0 && gate_ctl.undecided == 0, "successor_no_diag");
    return 0;
}

/* Ordered admission/reclaim crossings: the flag orders the pair, so the
 * peak must equal the true maximum live count in both orders. The
 * flag is a real atomic: the harness stays race-clean under TSan. */
static atomic_int interleave_go;

struct admit_signal_arg {
    u32 slot;
    u64 gen;
    long result;
};

struct wait_ack_arg {
    u64 cookie;
    long result;
};

static void *admit_then_signal(void *arg_raw)
{
    struct admit_signal_arg *arg = arg_raw;
    arg->result = p11_loader_gate_hit(arg->slot, arg->gen);
    atomic_store(&interleave_go, 1);
    return 0;
}

static void *wait_then_ack(void *arg_raw)
{
    struct wait_ack_arg *arg = arg_raw;
    while (!atomic_load(&interleave_go))
        ;
    arg->result = p11_loader_gate_ack(arg->cookie);
    return 0;
}

struct ack_signal_arg {
    u64 cookie;
    long result;
};

struct wait_admit_arg {
    u32 slot;
    u64 gen;
    long result;
};

static void *ack_then_signal(void *arg_raw)
{
    struct ack_signal_arg *arg = arg_raw;
    arg->result = p11_loader_gate_ack(arg->cookie);
    atomic_store(&interleave_go, 1);
    return 0;
}

static void *wait_then_admit(void *arg_raw)
{
    struct wait_admit_arg *arg = arg_raw;
    while (!atomic_load(&interleave_go))
        ;
    arg->result = p11_loader_gate_hit(arg->slot, arg->gen);
    return 0;
}

static int admission_reclaim_interleave(const char *scenario)
{
    pthread_t first, second;
    struct admit_signal_arg admit_arg;
    struct wait_ack_arg ack_arg;
    struct ack_signal_arg ack_arg2;
    struct wait_admit_arg admit_arg2;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    CHECK(p11_loader_gate_hit(50, 1) == 50, "interleave_setup_admits");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 50), 0) == 0,
          "interleave_setup_retires");
    user_ack(50, 1);
    CHECK(gate_ctl.retained == 1 && gate_ctl.retained_peak == 1,
          "interleave_setup_gauge_one");
    atomic_store(&interleave_go, 0);
    admit_arg.slot = 51;
    admit_arg.gen = 1;
    admit_arg.result = -99;
    ack_arg.cookie = TOKEN(1, 50);
    ack_arg.result = -99;
    CHECK(pthread_create(&first, 0, admit_then_signal, &admit_arg) == 0,
          "thread_spawn");
    CHECK(pthread_create(&second, 0, wait_then_ack, &ack_arg) == 0,
          "thread_spawn");
    CHECK(pthread_join(first, 0) == 0, "thread_join");
    CHECK(pthread_join(second, 0) == 0, "thread_join");
    CHECK(admit_arg.result == 51, "ordered_admit_first_resolves");
    CHECK(ack_arg.result == 0, "ordered_ack_second_empties");
    CHECK(gate_ctl.retained == 1 && gate_ctl.retained_peak == 2,
          "ordered_admit_then_ack_peak_two");
    CHECK(gate_ctl.admitted == 2 && gate_ctl.reclaims == 1 &&
              gate_ctl.refusals == 0 && gate_ctl.update_losses == 0,
          "ordered_forward_counts_exact");

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero_again");
    CHECK(p11_loader_gate_hit(52, 1) == 52, "interleave_setup_admits_again");
    CHECK(p11_loader_gate_note_producer_end(TOKEN(1, 52), 0) == 0,
          "interleave_setup_retires_again");
    user_ack(52, 1);
    atomic_store(&interleave_go, 0);
    ack_arg2.cookie = TOKEN(1, 52);
    ack_arg2.result = -99;
    admit_arg2.slot = 53;
    admit_arg2.gen = 1;
    admit_arg2.result = -99;
    CHECK(pthread_create(&first, 0, ack_then_signal, &ack_arg2) == 0,
          "thread_spawn");
    CHECK(pthread_create(&second, 0, wait_then_admit, &admit_arg2) == 0,
          "thread_spawn");
    CHECK(pthread_join(first, 0) == 0, "thread_join");
    CHECK(pthread_join(second, 0) == 0, "thread_join");
    CHECK(ack_arg2.result == 0, "ordered_ack_first_empties");
    CHECK(admit_arg2.result == 53, "ordered_admit_second_resolves");
    CHECK(gate_ctl.retained == 1 && gate_ctl.retained_peak == 1,
          "ordered_ack_then_admit_peak_one");
    return 0;
}

struct bulk_arg {
    u32 base;
    long failed;
};

static void *bulk_admit(void *arg_raw)
{
    struct bulk_arg *arg = arg_raw;
    u32 s;
    arg->failed = 0;
    for (s = 0; s < 4; s++) {
        if (p11_loader_gate_hit(arg->base + s, 1) != (long)(arg->base + s))
            arg->failed = 1;
    }
    return 0;
}

static void *bulk_retire(void *arg_raw)
{
    struct bulk_arg *arg = arg_raw;
    u32 s;
    arg->failed = 0;
    for (s = 0; s < 4; s++) {
        if (p11_loader_gate_note_producer_end(TOKEN(1, arg->base + s), 0))
            arg->failed = 1;
    }
    return 0;
}

static void *bulk_ack(void *arg_raw)
{
    struct bulk_arg *arg = arg_raw;
    u32 s;
    arg->failed = 0;
    for (s = 0; s < 4; s++) {
        if (p11_loader_gate_ack(TOKEN(1, arg->base + s)))
            arg->failed = 1;
    }
    return 0;
}

/* Sixteen threads drive 64 slots through admit/retire/ack phases (join
 * separated): every count settles exactly with no update loss, and
 * retired rows stay charged until their acknowledged reclaim. */
static int gauge_contention(const char *scenario)
{
    enum { N = 16 };
    pthread_t threads[N];
    struct bulk_arg args[N];
    int i;
    u32 s;
    u64 peak_after_admit = 0;

    int join_failed = 0;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    for (i = 0; i < N; i++) {
        args[i].base = (u32)(4 * i);
        args[i].failed = 0;
        CHECK(pthread_create(&threads[i], 0, bulk_admit, &args[i]) == 0,
              "thread_spawn");
    }
    /* Join every thread before any failing check: an early return with
     * live joinable threads races process teardown and segfaults. */
    for (i = 0; i < N; i++) {
        if (pthread_join(threads[i], 0))
            join_failed = 1;
    }
    CHECK(!join_failed, "thread_join");
    for (i = 0; i < N; i++)
        CHECK(!args[i].failed, "contended_admit_all_resolve");
    CHECK(gate_ctl.admitted == 64, "contended_admitted_exact");
    CHECK(gate_ctl.retained == 64, "contended_retained_exact");
    /* Peak under contention: bounded above by the live count, losses
     * bounded by one per admission, and a short peak always reported
     * (a raise that cannot settle is a legitimate outcome, counted in
     * update_losses, never a silent understatement). */
    CHECK(gate_ctl.retained_peak <= 64, "contended_peak_bounded");
    CHECK(gate_ctl.update_losses <= 64, "contended_losses_bounded");
    CHECK(gate_ctl.retained_peak == 64 || gate_ctl.update_losses > 0,
          "contended_peak_or_reported");
    peak_after_admit = gate_ctl.retained_peak;
    for (i = 0; i < N; i++) {
        args[i].failed = 0;
        CHECK(pthread_create(&threads[i], 0, bulk_retire, &args[i]) == 0,
              "thread_spawn");
    }
    join_failed = 0;
    for (i = 0; i < N; i++) {
        if (pthread_join(threads[i], 0))
            join_failed = 1;
    }
    CHECK(!join_failed, "thread_join");
    for (i = 0; i < N; i++)
        CHECK(!args[i].failed, "contended_retire_all_zero");
    CHECK(gate_ctl.retired == 64, "contended_retired_exact");
    CHECK(gate_ctl.retained == 64, "retired_stays_charged");
    CHECK(gate_ctl.retained_peak == peak_after_admit, "peak_survives_retire");
    for (s = 0; s < 64; s++)
        user_ack(s, 1);
    for (i = 0; i < N; i++) {
        args[i].failed = 0;
        CHECK(pthread_create(&threads[i], 0, bulk_ack, &args[i]) == 0,
              "thread_spawn");
    }
    join_failed = 0;
    for (i = 0; i < N; i++) {
        if (pthread_join(threads[i], 0))
            join_failed = 1;
    }
    CHECK(!join_failed, "thread_join");
    for (i = 0; i < N; i++)
        CHECK(!args[i].failed, "contended_ack_all_zero");
    CHECK(gate_ctl.reclaims == 64, "contended_reclaim_exact");
    CHECK(gate_ctl.retained == 0, "contended_retained_drains");
    CHECK(gate_ctl.retained_peak == peak_after_admit, "contended_peak_frozen");
    CHECK(gate_ctl.update_losses <= 64, "contended_losses_still_bounded");
    CHECK(gate_ctl.corrupt == 0 && gate_ctl.undecided == 0, "contended_no_diag");
    return 0;
}

/* Saturation under contention: eight threads admit at the admitted
 * ceiling and refuse at the refusals ceiling; operations still take
 * their verdicts while both cells stop exactly at the maximum. */
static int saturation_contention(const char *scenario)
{
    enum { N = 8 };
    pthread_barrier_t barrier;
    pthread_t threads[N];
    struct hit_thread_arg args[N];
    int i;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    gate_ctl.admitted = GATE_COUNT_CEILING - 1;
    CHECK(pthread_barrier_init(&barrier, 0, N) == 0, "barrier_init");
    for (i = 0; i < N; i++) {
        args[i].slot = (u32)(30 + i);
        args[i].gen = 1;
        args[i].result = -99;
        args[i].barrier = &barrier;
        CHECK(pthread_create(&threads[i], 0, hit_thread, &args[i]) == 0,
              "thread_spawn");
    }
    for (i = 0; i < N; i++)
        CHECK(pthread_join(threads[i], 0) == 0, "thread_join");
    CHECK(pthread_barrier_destroy(&barrier) == 0, "barrier_destroy");
    for (i = 0; i < N; i++)
        CHECK(args[i].result == 30 + i, "saturated_admit_succeeds");
    /* At the ceiling, in-flight adds can overshoot by at most their own
     * count (eight here); the cell stops within that bound and the
     * verdicts never depend on it. */
    CHECK(gate_ctl.admitted >= GATE_COUNT_CEILING &&
              gate_ctl.admitted <= GATE_COUNT_CEILING + N,
          "admitted_saturates_bounded");
    gate_ctl.refusals = GATE_COUNT_CEILING - 1;
    CHECK(pthread_barrier_init(&barrier, 0, N) == 0, "barrier_init");
    for (i = 0; i < N; i++) {
        args[i].slot = (u32)(30 + i);
        args[i].gen = 9;
        args[i].result = -99;
        args[i].barrier = &barrier;
        CHECK(pthread_create(&threads[i], 0, hit_thread, &args[i]) == 0,
              "thread_spawn");
    }
    for (i = 0; i < N; i++)
        CHECK(pthread_join(threads[i], 0) == 0, "thread_join");
    CHECK(pthread_barrier_destroy(&barrier) == 0, "barrier_destroy");
    for (i = 0; i < N; i++)
        CHECK(args[i].result == -1, "saturated_refuse_verdicts");
    CHECK(gate_ctl.refusals >= GATE_COUNT_CEILING &&
              gate_ctl.refusals <= GATE_COUNT_CEILING + N,
          "refusals_saturate_bounded");
    CHECK(gate_ctl.retained_peak <= N, "saturation_peak_bounded");
    CHECK(gate_ctl.update_losses <= N, "saturation_losses_bounded");
    CHECK(gate_ctl.retained_peak == N || gate_ctl.update_losses > 0,
          "saturation_peak_or_reported");
    return 0;
}

/* Delayed acknowledgement: nine retired-unacknowledged rows stay
 * charged with zero live rows, reuse waits uncounted, and the
 * acknowledged reclaims drain the gauge exactly. */
static int delayed_ack_retained(const char *scenario)
{
    u32 s;
    u32 armed = 0;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    for (s = 0; s < 9; s++) {
        CHECK(p11_loader_gate_admit(s, 1) == 0, "delayed_setup_admits");
        CHECK(p11_loader_gate_note_producer_end(TOKEN(1, s), 0) == 0,
              "delayed_setup_retires");
    }
    CHECK(gate_ctl.retained == 9, "retired_nine_charged");
    CHECK(gate_ctl.retained_peak == 9, "peak_nine_despite_zero_armed");
    for (s = 0; s < 9; s++) {
        if (gate_rows[s].word == WORD(1, LOADER_GATE_ARMED))
            armed++;
    }
    CHECK(armed == 0, "zero_armed_while_charged");
    for (s = 0; s < 9; s++)
        CHECK(p11_loader_gate_hit(s, 2) == -2, "reuse_pending_uncounted");
    CHECK(gate_ctl.refusals == 0, "delayed_no_refusals");
    for (s = 0; s < 9; s++) {
        user_ack(s, 1);
        CHECK(p11_loader_gate_ack(TOKEN(1, s)) == 0, "delayed_ack_drains");
    }
    CHECK(gate_ctl.retained == 0, "delayed_retained_drains");
    CHECK(gate_ctl.reclaims == 9, "delayed_reclaims_nine");
    CHECK(gate_ctl.retained_peak == 9, "delayed_peak_never_falls");
    return 0;
}

/* Quarantine: nine retired-never-acknowledged rows stay charged beside
 * nine live rows; quarantined reuse waits forever while fresh traffic
 * resolves, all without refusals. */
static int quarantine_retained(const char *scenario)
{
    u32 s;
    u32 armed = 0;

    gate_reset();
    CHECK(p11_loader_gate_cutover() == 0, "cutover_zero");
    for (s = 10; s < 19; s++) {
        CHECK(p11_loader_gate_admit(s, 1) == 0, "quarantine_setup_admits");
        CHECK(p11_loader_gate_note_producer_end(TOKEN(1, s), 0) == 0,
              "quarantine_setup_retires");
    }
    CHECK(gate_ctl.retained == 9, "quarantine_nine_charged");
    for (s = 20; s < 29; s++)
        CHECK(p11_loader_gate_admit(s, 1) == 0, "quarantine_fresh_admits");
    CHECK(gate_ctl.retained == 18, "eighteen_retained_nine_armed");
    for (s = 10; s < 29; s++) {
        if (gate_rows[s].word == WORD(1, LOADER_GATE_ARMED))
            armed++;
    }
    CHECK(armed == 9, "nine_armed_out_of_range");
    for (s = 10; s < 19; s++)
        CHECK(p11_loader_gate_hit(s, 2) == -2, "quarantine_pending_forever");
    for (s = 20; s < 29; s++)
        CHECK(p11_loader_gate_hit(s, 1) == (long)s, "fresh_unaffected");
    CHECK(gate_ctl.refusals == 0, "quarantine_no_refusals");
    return 0;
}

/* Codec golden vectors: the Rust test parses these lines and recomputes
 * each one through the ebpf-common codec, pinning the C and Rust
 * encodings to each other. Typed integers, exact line count. */
static int codec_golden(const char *scenario)
{
    static const struct {
        u32 gen;
        u32 code;
    } encodes[] = {
        { 0, LOADER_GATE_VIRGIN },
        { 1, LOADER_GATE_ARMED },
        { 1, LOADER_GATE_RETIRED_END },
        { 1, LOADER_GATE_RETIRED_NO_END },
        { 1, LOADER_GATE_RETIRED_ABANDON },
        { 1, LOADER_GATE_BURNED },
        { 2, LOADER_GATE_ARMED },
        { 0xffffffffU, LOADER_GATE_ARMED },
        { 0xffffffffU, LOADER_GATE_BURNED },
    };
    static const u64 words[] = {
        0, 1, 2, 3, 4, 5, 6, 0xff,
        ((u64)1 << 32), (((u64)1 << 32) | 1), (((u64)1 << 32) | 5),
        (((u64)1 << 32) | 6), 0xffffffffffffffffULL,
        (((u64)0xffffffff << 32) | 1),
    };
    unsigned i;

    gate_reset();
    for (i = 0; i < sizeof(encodes) / sizeof(encodes[0]); i++)
        printf("ENCODE %u %u %llu\n", encodes[i].gen, encodes[i].code,
               WORD(encodes[i].gen, encodes[i].code));
    for (i = 0; i < sizeof(words) / sizeof(words[0]); i++)
        printf("VALID %llu %d\n", words[i], gate_word_valid(words[i]));
    for (i = 0; i < sizeof(words) / sizeof(words[0]); i++)
        printf("EMPTY %llu %d\n", words[i], gate_word_empty(words[i]));
    CHECK(gate_word_valid(0) && !gate_word_valid(6), "codec_sanity");
    return 0;
}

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

#ifdef GATE_HOST_CAS_HOOK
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
