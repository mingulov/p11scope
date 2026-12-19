/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* Unselected format2 Counts bridge:16x512 cells, START16384/RV65536.
 * Legacy STATS512 remains separate and unused by these roots. Real Session
 * preparation/reader support and useful population are separately gated. */
typedef unsigned int u32;
typedef unsigned long long u64;
#define SEC(name) __attribute__((section(name), used))
#define INLINE inline __attribute__((always_inline))
#define UINT(name, value) int (*name)[value]
#define TYPE(name, value) typeof(value) *name
#define ARRAY(name, value) typeof(value) *name[]
#define READ_ONLY_PROG (1U << 7)
#define BANK_ROUTE_FAULT 1ULL
/* Bit 1 is retired (reserved): a START admission refusal counts a
 * per-item start-insert failure, and a START custody removal failure
 * counts an unmatched return, instead of latching a fault, so this
 * bit is never set and the reader ignores it. The value stays
 * reserved. */
#define BANK_START_FAULT 2ULL
#define BANK_RV_FAULT 4ULL
/* Bit 3 is retired (reserved): a scope loss counts an unmatched
 * return instead of latching a fault, so this bit is never set and
 * the reader ignores it. The value stays reserved. */
#define BANK_SCOPE_FAULT 8ULL
/* Exact fixed layout/capacity binding, not a collection generation. */
#define BANK_CONFIG 0x0200001800100200ULL

struct bank_counts { u64 entered; u64 returned; u64 errors; };
struct counts_bank_route {
    u64 transaction;
    u32 first, end, bank, cell, inner_id, reserved_zero;
};
struct counts_bank_commit { u32 first, end; u64 configuration; };
_Static_assert(sizeof(struct counts_bank_route) == 32, "format2 route ABI");
_Static_assert(__builtin_offsetof(struct counts_bank_route, transaction) == 0, "route transaction");
_Static_assert(__builtin_offsetof(struct counts_bank_route, first) == 8, "route first");
_Static_assert(__builtin_offsetof(struct counts_bank_route, end) == 12, "route end");
_Static_assert(__builtin_offsetof(struct counts_bank_route, bank) == 16, "route bank");
_Static_assert(__builtin_offsetof(struct counts_bank_route, cell) == 20, "route cell");
_Static_assert(__builtin_offsetof(struct counts_bank_route, inner_id) == 24, "route inner ID");
_Static_assert(__builtin_offsetof(struct counts_bank_route, reserved_zero) == 28, "route reserved");
_Static_assert(sizeof(struct counts_bank_commit) == 16, "format2 commit ABI");
_Static_assert(__builtin_offsetof(struct counts_bank_commit, first) == 0, "commit first");
_Static_assert(__builtin_offsetof(struct counts_bank_commit, end) == 4, "commit end");
_Static_assert(__builtin_offsetof(struct counts_bank_commit, configuration) == 8, "commit configuration");
struct owner_start_key { u64 pid_tgid; u32 slot; u32 pad; };
struct bank_rv_key { u32 slot; u32 pad; u64 rv; };
_Static_assert(sizeof(struct bank_counts) == 24, "Counts ABI");
_Static_assert(__builtin_offsetof(struct bank_counts, entered) == 0, "Counts entered");
_Static_assert(__builtin_offsetof(struct bank_counts, returned) == 8, "Counts returned");
_Static_assert(__builtin_offsetof(struct bank_counts, errors) == 16, "Counts errors");
_Static_assert(sizeof(struct owner_start_key) == 16, "existing START key ABI");
_Static_assert(sizeof(struct bank_rv_key) == 16, "existing full-width RV key ABI");
_Static_assert(__builtin_offsetof(struct owner_start_key, slot) == 8, "START logical slot");
_Static_assert(__builtin_offsetof(struct owner_start_key, pad) == 12, "START zero padding");
_Static_assert(__builtin_offsetof(struct bank_rv_key, rv) == 8, "full-width RV position");

/* `values` is a zero-length pointer array describing the inner template;
 * no initialized entry publishes a bank or allocates a real bank. */
struct bank_inner_template {
    UINT(type, 6); /* PERCPU_ARRAY */
    UINT(max_entries, 512);
    TYPE(key, u32);
    TYPE(value, struct bank_counts);
};
struct {
    UINT(type, 13); /* HASH_OF_MAPS */
    UINT(max_entries, 16);
    UINT(map_flags, READ_ONLY_PROG);
    TYPE(key, u32);
    ARRAY(values, struct bank_inner_template);
} COUNTER_BANKS SEC(".maps");
struct {
    UINT(type, 1);
    UINT(max_entries, 8192);
    UINT(map_flags, READ_ONLY_PROG);
    TYPE(key, u32);
    TYPE(value, struct counts_bank_route);
} COUNTER_BANK_META SEC(".maps");
struct {
    UINT(type, 1);
    UINT(max_entries, 8192);
    UINT(map_flags, READ_ONLY_PROG);
    TYPE(key, u64);
    TYPE(value, struct counts_bank_commit);
} COUNTER_BANK_COMMIT SEC(".maps");
struct {
    UINT(type, 6);
    UINT(max_entries, 1);
    TYPE(key, u32);
    TYPE(value, u64);
} COUNTER_BANK_FAULT SEC(".maps");

extern unsigned char COUNTER_HEALTH;
extern unsigned char RV_COUNTS;
/* Kernel evidence cells this bridge counts into, mirroring
 * crates/ebpf-common/src/lib.rs (EVIDENCE_*). The object_journal producer
 * already spells indices literally; these defines keep the two bank
 * bridges and their host harness on one spelling. */
#define BANK_EVIDENCE_START_INSERT_FAILURES 1U
#define BANK_EVIDENCE_UNMATCHED_RETURNS 2U
#define BANK_EVIDENCE_RV_UPDATE_FAILURES 3U
extern unsigned char EVIDENCE;
extern u32 p11_owner_start_aggregate(const struct owner_start_key *, u64);
extern void *p11_owner_start_get(const struct owner_start_key *, u32);
extern long p11_owner_start_remove(const struct owner_start_key *, u32);
static void *(*lookup)(void *, const void *) = (void *)1;
static long (*update)(void *, const void *, const void *, u64) = (void *)2;

static INLINE void fault(u64 reason)
{
    u32 zero = 0;
    u64 *cell = lookup(&COUNTER_BANK_FAULT, &zero);
    if (cell)
        __sync_fetch_and_or(cell, reason);
}

/* Per-item kernel evidence, mirroring bump_evidence: saturating, and a
 * missing cell is never a fault (some harnesses stub no evidence map). */
static INLINE void bump_evidence(u32 index)
{
    u64 *cell = lookup(&EVIDENCE, &index);
    if (cell && *(volatile u64 *)cell != ~0ULL)
        __sync_fetch_and_add(cell, 1);
}

static INLINE void unhealthy(u32 disposition)
{
    u64 *cell = lookup(&COUNTER_HEALTH, &disposition);
    if (cell)
        *(volatile u64 *)cell = 1;
}

/* The same bounded saturating-one policy as counter_policy::add_counter_with:
 * eight CAS attempts, no wrap, independent saturated/contended sticky cells. */
static INLINE void increment(u64 *cell)
{
#pragma unroll
    for (u32 attempt = 0; attempt < 8; attempt++) {
        u64 before = *(volatile u64 *)cell;
        u64 after = before == ~0ULL ? before : before + 1;
        if (__sync_val_compare_and_swap(cell, before, after) == before) {
            if (before == ~0ULL)
                unhealthy(0);
            return;
        }
    }
    unhealthy(1);
}

/* Publication is append-only and immutable in the later owning controller.
 * Each route names its original transaction; there is no latest-txn gate.
 * A commit activates only its complete immutable logical extent. */
static INLINE struct bank_counts *route(u32 slot, u32 *inactive)
{
    *inactive = 0;
    if (slot >= 8192)
        return (void *)0;
    struct counts_bank_route *meta = lookup(&COUNTER_BANK_META, &slot);
    if (!meta) {
        *inactive = 1;
        return (void *)0;
    }
    u64 transaction = meta->transaction;
    u32 first = meta->first, end = meta->end;
    u32 bank = slot >> 9, cell = slot & 511;
    if (!transaction || !meta->inner_id || meta->reserved_zero || first >= end ||
        slot < first || slot >= end || end > 8192 ||
        meta->bank != bank || meta->cell != cell)
        return (void *)0;
    struct counts_bank_commit *commit = lookup(&COUNTER_BANK_COMMIT, &transaction);
    if (!commit) {
        *inactive = 1;
        return (void *)0;
    }
    if (commit->first != first || commit->end != end || commit->configuration != BANK_CONFIG)
        return (void *)0;
    void *inner = lookup(&COUNTER_BANKS, &bank);
    if (!inner)
        return (void *)0;
    return lookup(inner, &cell);
}

/* Scalar-only BTF boundary. Inactive staging (the attach-to-commit
 * window) counts one start-insert loss per call; it never calls START or
 * touches STATS. The existing owner constructor supplies all
 * admission/rollback debt.
 * `open_start` zero counts the entry without a START: an untracked tail-jump
 * wrapper never returns, so its START could only orphan. */
__attribute__((noinline)) u32 p11_bank_enter(u32 slot, u64 pid_tgid, u32 open_start)
{
    u32 inactive;
    struct bank_counts *counts = route(slot, &inactive);
    if (!counts) {
        if (!inactive)
            fault(BANK_ROUTE_FAULT);
        else
            bump_evidence(BANK_EVIDENCE_START_INSERT_FAILURES);
        return 0;
    }
    increment(&counts->entered);
    if (!open_start)
        return 0;
    struct owner_start_key key = { .pid_tgid = pid_tgid, .slot = slot, .pad = 0 };
    if (p11_owner_start_aggregate(&key, 0) != 1)
        bump_evidence(BANK_EVIDENCE_START_INSERT_FAILURES);
    return 0;
}

static INLINE void completed_rv(u32 slot, u64 rv)
{
    struct bank_rv_key key = { .slot = slot, .pad = 0, .rv = rv };
    u64 *cell = lookup(&RV_COUNTS, &key);
    if (cell) {
        increment(cell);
        return;
    }
    u64 one = 1;
    if (!update(&RV_COUNTS, &key, &one, 1)) /* BPF_NOEXIST */
        return;
    /* A failed insert usually lost a race: the winner's row is already
     * readable, so count into it. Only a re-lookup miss is a real loss,
     * latched and counted per item like the legacy rv_count_add. */
    cell = lookup(&RV_COUNTS, &key);
    if (cell)
        increment(cell);
    else {
        fault(BANK_RV_FAULT);
        bump_evidence(BANK_EVIDENCE_RV_UPDATE_FAILURES);
    }
}

__attribute__((noinline)) u32 p11_bank_complete(u32 slot, u64 pid_tgid,
                                               u64 rv, u32 account)
{
    struct owner_start_key key = { .pid_tgid = pid_tgid, .slot = slot, .pad = 0 };
    unsigned char *start = p11_owner_start_get(&key, 0);
    /* Optional absence is not settlement: no remove/refund/counter/health
     * success certificate. A lost admitted START retains its owner debt,
     * which mandatory exec/exit cleanup detects without a false refund. */
    if (!start)
        return 0;
    u64 marker = *(u64 *)(start + 264); /* existing CallStart.object_required */
    u32 inactive;
    struct bank_counts *counts = route(key.slot, &inactive);
    /* Retire real custody before any routing poison. No START pointer or
     * CallStart.slot_id is used after removal or as routing authority. */
    if (p11_owner_start_remove(&key, 1)) {
        bump_evidence(BANK_EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    if (!counts || marker) {
        fault(BANK_ROUTE_FAULT);
        return 0;
    }
    /* Bit0 is the account gate (scoped with a readable return layout);
     * bit1 repeats layout_ok so a scope-only loss counts an unmatched
     * return, like a legacy mid-call migration, while a refused layout
     * (already counted as an ABI refusal by the roots) neither latches a
     * scope fault nor double-counts here. */
    if (!(account & 1U)) {
        if ((account >> 1) & 1U)
            bump_evidence(BANK_EVIDENCE_UNMATCHED_RETURNS);
        return 0;
    }
    increment(&counts->returned);
    if (rv != 0 && rv != 0x204)
        increment(&counts->errors);
    completed_rv(key.slot, rv);
    return 0;
}
