/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Host regression for the proof-only bank query cover's trip
 * causes (image_bank_proof.c): visits/deadline exhaustion records
 * its own cause, the first recorded cause wins, every other
 * refusal stays generic, and a failed row or END write records
 * the generic stream fault. Helpers are scripted; the production
 * entry point is called directly. */
#include "image_bank_proof.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>

unsigned char TASK_COOKIE, COOKIE_CTL, IMAGE_CONTINUITY, IMAGE_TGID_INDEX;
unsigned char IMAGE_QUERY_REQUESTS, IMAGE_QUERY_CTL, START;
static struct image_query_control control;
static struct image_query_request row0;
static struct image_query_request bank_req;
static struct image_query_row written;
static int write_calls;
static long write_rc;
static u64 now;
static u64 stored_cookie;
/* Scripted cookie/incarnation for the row-emission scenarios: the
 * task-storage cell reports this cookie, row 0 publishes it as bank
 * A's incarnation, and bank_req carries the matching slot. */
#define BANK_SCRIPT_COOKIE 7ULL
#define BANK_SCRIPT_INC 7ULL

static long emit(void *seq, const void *row, u32 size)
{
    (void)seq;
    assert(size == sizeof(struct image_query_row));
    memcpy(&written, row, sizeof(written));
    write_calls++;
    return write_rc;
}
static u64 clock_now(void) { return now; }
static u64 *scripted_storage(void *map, struct task_struct *task, u64 *value, u64 flags)
{
    (void)map; (void)task; (void)value; (void)flags;
    return &stored_cookie;
}
static struct task_struct *no_current(void) { return 0; }
static void *lookup(void *map, const void *key)
{
    if (map == &IMAGE_QUERY_CTL) {
        assert(*(u32 *)key == 0 || *(u64 *)key == 0);
        return &control;
    }
    if (map == &IMAGE_QUERY_REQUESTS) {
        if (*(u64 *)key == 0)
            return &row0;
        /* Valid-cookie request keys (either bank's high word). */
        if ((*(u64 *)key & 0xffffffffULL) == BANK_SCRIPT_COOKIE)
            return &bank_req;
        return 0;
    }
    return 0;
}

static struct task_struct task;
static struct bank_iter_meta meta;
static struct bank_iter_task ctx;

static void reset(void)
{
    memset(&control, 0, sizeof(control));
    control.generation = 1;
    control.deadline_ns = 1000;
    control.visit_limit = 10;
    control.count = 1;
    memset(&row0, 0, sizeof(row0));
    row0.generation = BANK_ROW0_GENERATION;
    row0.cookie = BANK_SCRIPT_COOKIE; /* bank A incarnation (inc_a) */
    /* Bank B's incarnation (inc_b is the low word of row0.slot): the
     * scripted bank_req slot carries the matching incarnation, so
     * the bank-bit guard is the one that skips bank B below. */
    row0.slot = BANK_SCRIPT_INC;
    memset(&bank_req, 0, sizeof(bank_req));
    bank_req.generation = 1;
    bank_req.cookie = BANK_SCRIPT_COOKIE;
    bank_req.slot = BANK_SCRIPT_INC << BANK_ROW_INCARNATION_SHIFT;
    stored_cookie = 0;
    memset(&written, 0, sizeof(written));
    write_calls = 0;
    write_rc = 0;
    now = 100;
    task.group_leader = &task;
    meta.seq = (void *)1;
    ctx.meta = &meta;
    ctx.task = &task;
}

int main(void)
{
    bpf_map_lookup_elem = lookup;
    bpf_task_storage_get = scripted_storage;
    bpf_get_current_task_btf = no_current;
    bank_ktime = clock_now;
    bank_seq_write = emit;

    /* Visits exhaustion records IMG_FAIL_VISITS (literal 2). */
    reset();
    control.visits = 10;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == IMG_FAIL_VISITS && control.failed == 2);

    /* Deadline exhaustion records IMG_FAIL_DEADLINE (literal 3). */
    reset();
    now = 1000;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == IMG_FAIL_DEADLINE && control.failed == 3);

    /* First cause wins: a recorded cause is never overwritten by
     * the invalid-control generic store or a later budget arm.
     * Distinct causes per arm, so dropping the recorded-cause
     * term of the top guard (which would let the arm overwrite
     * with its own cause) is observable. */
    reset();
    control.failed = 3;
    control.count = 0;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == 3); /* recorded deadline cause survives invalid control */
    reset();
    control.failed = 3;
    control.visits = 99;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == 3); /* recorded deadline cause survives visits arm */
    reset();
    control.failed = 2;
    now = 1000;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == 2); /* recorded visits cause survives deadline arm */

    /* Real iterator sequence: a task-callback trip followed by
     * the terminal callback keeps the recorded cause. */
    reset();
    control.visits = 10;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == IMG_FAIL_VISITS && control.failed == 2);
    ctx.task = 0;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == 2); /* terminal callback does not overwrite the trip */

    /* Malformed control with no recorded cause stays generic (1). */
    reset();
    control.count = 0;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == IMG_FAIL_GENERIC && control.failed == 1);

    /* Terminal callback with unemitted rows stays generic (1). */
    reset();
    ctx.task = 0;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == IMG_FAIL_GENERIC && control.failed == 1);

    /* Terminal callback after a complete emission writes END. */
    reset();
    ctx.task = 0;
    control.emitted = 1;
    assert(p11_bank_query_cover(&ctx) == 0);
    assert(control.failed == 0);
    assert(write_calls == 1 && written.status == IMG_ROW_END);

    /* Terminal END write failure records the generic stream
     * fault (literal 1); the callback still returns 0. */
    reset();
    ctx.task = 0;
    control.emitted = 1;
    write_rc = -1;
    assert(p11_bank_query_cover(&ctx) == 0);
    assert(control.failed == IMG_FAIL_GENERIC && control.failed == 1);
    assert(write_calls == 1 && written.status == IMG_ROW_END);

    /* Row emission reaches the write for a valid scripted
     * cookie/request/incarnation (twin: write succeeds, the row
     * counts as emitted). No continuity record is scripted, so
     * the row is UNKNOWN; bank B's cookie key carries the wrong
     * bank bit in the slot and is skipped. */
    reset();
    stored_cookie = BANK_SCRIPT_COOKIE;
    assert(p11_bank_query_cover(&ctx) == 0);
    assert(control.failed == 0);
    assert(control.visits == 1 && control.emitted == 1);
    assert(write_calls == 1 && written.cookie == BANK_SCRIPT_COOKIE &&
           written.status == IMG_ROW_UNKNOWN);

    /* Row write failure records the generic stream fault and
     * stops without counting the row as emitted. */
    reset();
    stored_cookie = BANK_SCRIPT_COOKIE;
    write_rc = -1;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == IMG_FAIL_GENERIC && control.failed == 1);
    assert(control.visits == 1 && control.emitted == 0);
    assert(write_calls == 1 && written.cookie == BANK_SCRIPT_COOKIE);

    printf("bank query cover trip causes verified\n");
    return 0;
}
