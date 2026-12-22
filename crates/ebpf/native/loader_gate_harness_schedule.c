/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Holds at gate accesses, and the exhaustive schedule explorer. Included by loader_gate_harness.c. */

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
