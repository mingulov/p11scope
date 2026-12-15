/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Host regression for the proof-only bank query cover's trip
 * causes (image_bank_proof.c): visits/deadline exhaustion records
 * its own cause, the first recorded cause wins, and every other
 * refusal stays generic. Helpers are scripted; the production
 * entry point is called directly. */
#include "image_bank_proof.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>

unsigned char TASK_COOKIE, COOKIE_CTL, IMAGE_CONTINUITY, IMAGE_TGID_INDEX;
unsigned char IMAGE_QUERY_REQUESTS, IMAGE_QUERY_CTL, START;
static struct image_query_control control;
static struct image_query_request row0;
static struct image_query_row written;
static int write_calls;
static long write_rc;
static u64 now;

static long emit(void *seq, const void *row, u32 size)
{
    (void)seq;
    assert(size == sizeof(struct image_query_row));
    memcpy(&written, row, sizeof(written));
    write_calls++;
    return write_rc;
}
static u64 clock_now(void) { return now; }
static u64 *no_storage(void *map, struct task_struct *task, u64 *value, u64 flags)
{
    (void)map; (void)task; (void)value; (void)flags;
    return 0;
}
static struct task_struct *no_current(void) { return 0; }
static void *lookup(void *map, const void *key)
{
    if (map == &IMAGE_QUERY_CTL) {
        assert(*(u32 *)key == 0 || *(u64 *)key == 0);
        return &control;
    }
    if (map == &IMAGE_QUERY_REQUESTS)
        return *(u64 *)key == 0 ? &row0 : 0;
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
    bpf_task_storage_get = no_storage;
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
     * the invalid-control generic store or a later budget arm. */
    reset();
    control.failed = 3;
    control.count = 0;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == 3); /* recorded deadline cause survives invalid control */
    reset();
    control.failed = 2;
    control.visits = 99;
    assert(p11_bank_query_cover(&ctx) == 1);
    assert(control.failed == 2); /* recorded visits cause survives later arms */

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

    printf("bank query cover trip causes verified\n");
    return 0;
}
