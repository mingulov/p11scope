/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
/* T-L2c token-keyed loader gate, single-word row protocol (v2; see
 * loader_gate.h). One BPF-owned 64-bit word per row, (generation <<
 * 32) | code; admit, retire, reclaim and reuse are each one whole-word
 * compare-and-swap, and every transition strictly increases the word,
 * so no value recurs and a stale compare-and-swap fails. The
 * userspace acknowledgement is a userspace-owned mmapable map the BPF
 * side only reads for exact equality, never clears. Reuse is one fused
 * reclaim-plus-admit compare-and-swap guarded by that acknowledgement.
 * Counting cells saturate through one loop-free wait-free add; the
 * retained gauge is exact whenever no gate call is in flight. */
#include "loader_gate.h"

/* Bounded outcome: each compare-and-swap failure means the word
 * changed under the caller. Under the userspace rules at most one
 * generation per slot is unreclaimed at a time, so a hit sees at most
 * two word changes before a terminal read; the fourth try is spare.
 * Exhaustion needs a userspace protocol fault and is counted. */
#define GATE_TRIES 4
/* Counting cells saturate this far below the u64 maximum: an overshoot
 * would need 2^32 tasks inside one add. */
#define GATE_COUNT_CEILING (~0ULL - (1ULL << 32))

#ifdef GATE_HOST_CAS_HOOK
/* Host-only monotonic-word check, implemented by the harness: fails
 * the scenario unless the attempted transition strictly increases the
 * word. Every T1-T4 attempt satisfies it by construction. */
void gate_cas_check(u64 old_word, u64 new_word);
/* Host loads are relaxed atomics (TSan-clean) behind the yield hook;
 * BPF loads are single volatile reads. */
#define GATE_LOAD(site, p) (gate_yield(site), __atomic_load_n((u64 *)(p), __ATOMIC_RELAXED))
#define GATE_CAS(site, p, o, n) \
    (gate_yield(site), gate_cas_check((u64)(o), (u64)(n)), \
     __sync_val_compare_and_swap((p), (o), (n)))
/* Counter-cell reads take no holds: adds commute and no verdict
 * branches on a counter, so the hook and the schedule explorer skip
 * them. Still atomic on host for TSan. */
#define GATE_COUNT_LOAD(p) __atomic_load_n((u64 *)(p), __ATOMIC_RELAXED)
#else
#define GATE_LOAD(site, p) (*(volatile const u64 *)(p))
#define GATE_CAS(site, p, o, n) __sync_val_compare_and_swap((p), (o), (n))
#define GATE_COUNT_LOAD(p) (*(volatile u64 *)(p))
#endif

/* Row-word codec, mirroring the ebpf-common functions: VIRGIN is valid
 * only with generation 0, every other code only with a nonzero
 * generation. */
static __always_inline int gate_word_valid(u64 word)
{
    u32 code = (u32)word;
    u32 gen = (u32)(word >> 32);

    if (code > LOADER_GATE_BURNED)
        return 0;
    return (gen == 0) == (code == LOADER_GATE_VIRGIN);
}

static __always_inline int gate_word_empty(u64 word)
{
    u32 code = (u32)word;

    return code == LOADER_GATE_VIRGIN || code == LOADER_GATE_BURNED;
}

static __always_inline u32 gate_word_gen(u64 word)
{
    return (u32)(word >> 32);
}

static __always_inline u32 gate_word_code(u64 word)
{
    return (u32)word;
}

/* Saturating increment: exact, wait-free, loop-free. Below the ceiling
 * the non-fetch atomic add is the whole update (its result stays
 * discarded: BPF selects no fetch form at the link CPU); at the
 * ceiling the add is skipped and the cell holds. */
static __always_inline void gate_add(u64 *cell)
{
    if (GATE_COUNT_LOAD(cell) < GATE_COUNT_CEILING)
        __sync_fetch_and_add(cell, 1);
}

static __always_inline struct loader_gate_control *gate_control(void)
{
    u32 key = 0;
    struct loader_gate_control *ctl = loader_gate_map_lookup(&LOADER_GATE_CTL, &key);
    if (!ctl)
        return (void *)0;
    if (ctl->limit != LOADER_GATE_SLOTS)
        return (void *)0;
    if (ctl->format != LOADER_GATE_ROW_FORMAT)
        return (void *)0;
    return ctl;
}

/* Strict refusal accounting: -1 and counted after the cutover, -2 and
 * uncounted before it. */
static __always_inline long gate_refuse(struct loader_gate_control *ctl)
{
    if (GATE_COUNT_LOAD(&ctl->cutover)) {
        gate_add(&ctl->refusals);
        return -1;
    }
    return -2;
}

/* Corrupt-word refusal: the damage is always counted, the refusal
 * follows the strict rule. The row is untouched. */
static __always_inline long gate_corrupt(struct loader_gate_control *ctl)
{
    gate_add(&ctl->corrupt);
    return gate_refuse(ctl);
}

/* Retained add with peak tracking: after its add, the T1 winner reads
 * the gauge; if it is in 1..=256 and above the peak, it raises the
 * peak with at most 4 compare-and-swap tries. A raise that cannot
 * settle reports through update_losses. In production the gauge only
 * ever rises (reuse is fused and does not touch it), so the peak is
 * exact there. */
static __always_inline void gate_retained_add(struct loader_gate_control *ctl)
{
    u64 live;
    int tries;

    /* The gauge step is a wrapping add, not the saturating counter
     * add: a drop that landed first reads -1, and only a wrapping
     * add settles it back to exact. */
    __sync_fetch_and_add(&ctl->retained, 1);
    live = GATE_COUNT_LOAD(&ctl->retained);
    if (live == 0 || live > LOADER_GATE_SLOTS)
        return;
    for (tries = 0; tries < GATE_TRIES; tries++) {
        u64 peak = GATE_COUNT_LOAD(&ctl->retained_peak);
        if (peak >= live)
            return;
        if (GATE_CAS(GS_PEAK_CAS, &ctl->retained_peak, peak, live) == peak)
            return;
    }
    gate_add(&ctl->update_losses);
}

__attribute__((noinline)) long p11_loader_gate_admit(u32 slot, u64 generation)
{
    struct loader_gate_control *ctl = gate_control();
    struct loader_gate_row *row;
    u32 key;
    u32 gen;
    u64 word;
    u64 want;

    if (!ctl)
        return -1;
    /* Generation 0 is never issued and the token must fit 40 bits, so the
     * generation fits 32 bits. */
    if (slot >= LOADER_GATE_SLOTS || !generation || generation > 0xffffffffULL)
        return gate_refuse(ctl);
    key = slot;
    row = loader_gate_map_lookup(&LOADER_GATE, &key);
    if (!row)
        return gate_refuse(ctl);
    /* T1: one read, one whole-word compare-and-swap on an empty row
     * strictly below the generation. Any failure refuses: concurrent
     * same-slot admits are a caller protocol fault. */
    gen = (u32)generation;
    word = GATE_LOAD(GS_ADMIT_LOAD, &row->word);
    if (!gate_word_valid(word))
        return gate_corrupt(ctl);
    if (!gate_word_empty(word) || gate_word_gen(word) >= gen)
        return gate_refuse(ctl);
    want = ((u64)gen << 32) | LOADER_GATE_ARMED;
    if (GATE_CAS(GS_ADMIT_CAS, &row->word, word, want) != word)
        return gate_refuse(ctl);
    gate_yield(GS_ADMIT_COUNT);
    gate_add(&ctl->admitted);
    gate_retained_add(ctl);
    return 0;
}

__attribute__((noinline)) long p11_loader_gate_lookup(u64 cookie)
{
    struct loader_gate_control *ctl = gate_control();
    struct loader_gate_row *row;
    u64 generation;
    u32 slot;
    u64 want;

    if (!ctl)
        return -1;
    if (!cookie || cookie > LOADER_GATE_TOKEN_MAX)
        return gate_refuse(ctl);
    generation = cookie >> 8;
    if (!generation)
        return gate_refuse(ctl);
    slot = (u32)(cookie & 0xff);
    row = loader_gate_map_lookup(&LOADER_GATE, &slot);
    if (!row)
        return gate_refuse(ctl);
    /* One read: the whole word must equal exactly this generation
     * armed. Retired, burned, stale and corrupt rows all refuse. */
    want = (generation << 32) | LOADER_GATE_ARMED;
    if (GATE_LOAD(GS_LOOKUP_LOAD, &row->word) != want)
        return gate_refuse(ctl);
    return (long)slot;
}

__attribute__((noinline)) long p11_loader_gate_note_producer_end(u64 cookie, u32 reason)
{
    struct loader_gate_control *ctl = gate_control();
    struct loader_gate_row *row;
    u64 generation;
    u32 slot;
    u32 report;
    u64 armed;

    if (!ctl)
        return -1;
    report = p11_loader_gate_end_report_for_reason(reason);
    /* Unknown reasons never retire: the end report is unowned. */
    if (!report)
        return gate_refuse(ctl);
    if (!cookie || cookie > LOADER_GATE_TOKEN_MAX)
        return gate_refuse(ctl);
    generation = cookie >> 8;
    if (!generation)
        return gate_refuse(ctl);
    slot = (u32)(cookie & 0xff);
    row = loader_gate_map_lookup(&LOADER_GATE, &slot);
    if (!row)
        return gate_refuse(ctl);
    /* T2: one compare-and-swap built from the cookie, no read. The
     * retired code is ARMED plus the end report (1..3), so adding the
     * report to the armed word cannot carry into the generation.
     * Double retire, stale, foreign, burned and corrupt rows all fail
     * the compare-and-swap and refuse; the row is untouched unless 0
     * returns. */
    armed = (generation << 32) | LOADER_GATE_ARMED;
    if (GATE_CAS(GS_RETIRE_CAS, &row->word, armed, armed + report) != armed)
        return gate_refuse(ctl);
    gate_yield(GS_RETIRE_COUNT);
    gate_add(&ctl->retired);
    return 0;
}

__attribute__((noinline)) long p11_loader_gate_cutover(void)
{
    struct loader_gate_control *ctl = gate_control();

    if (!ctl)
        return -1;
    return GATE_CAS(GS_CUTOVER_CAS, &ctl->cutover, 0, 1) == 0 ? 0 : -1;
}

__attribute__((noinline)) long p11_loader_gate_ack(u64 cookie)
{
    struct loader_gate_control *ctl = gate_control();
    struct loader_gate_row *row;
    const u64 *ack_cell;
    u32 slot;
    u64 generation;
    u32 gen;
    int tries;

    if (!ctl)
        return -1;
    if (!cookie || cookie > LOADER_GATE_TOKEN_MAX || (cookie >> 8) == 0)
        return gate_refuse(ctl);
    /* The slot is 8 cookie bits, so always in range. */
    slot = (u32)(cookie & 0xff);
    row = loader_gate_map_lookup(&LOADER_GATE, &slot);
    if (!row)
        return gate_refuse(ctl);
    generation = cookie >> 8;
    gen = (u32)generation;
    for (tries = 0; tries < GATE_TRIES; tries++) {
        u64 word = GATE_LOAD(GS_ACK_LOAD, &row->word);
        u32 seen;
        u32 code;

        if (!gate_word_valid(word))
            return gate_corrupt(ctl);
        seen = gate_word_gen(word);
        code = gate_word_code(word);
        /* K1 row moved past g: already reclaimed, uncounted. */
        if (seen > gen)
            return 0;
        /* K2 future generation. */
        if (seen < gen)
            return gate_refuse(ctl);
        /* K3 a peer reclaimed g: uncounted. */
        if (code == LOADER_GATE_BURNED)
            return 0;
        /* K4 wrong state. */
        if (code == LOADER_GATE_ARMED)
            return gate_refuse(ctl);
        /* T3 needs the userspace acknowledgement for exactly g. */
        ack_cell = loader_gate_map_lookup(&LOADER_GATE_ACK, &slot);
        if (!ack_cell)
            return gate_refuse(ctl);
        /* K5 pending, uncounted. */
        if (GATE_LOAD(GS_ACK_ACK_LOAD, ack_cell) != generation)
            return -2;
        if (GATE_CAS(GS_ACK_CAS, &row->word, word,
                     ((u64)gen << 32) | LOADER_GATE_BURNED) == word) {
            gate_yield(GS_ACK_COUNT);
            gate_add(&ctl->reclaims);
            __sync_fetch_and_add(&ctl->retained, (u64)-1);
            return 0;
        }
    }
    gate_add(&ctl->undecided);
    return gate_refuse(ctl);
}

__attribute__((noinline)) long p11_loader_gate_cutover_latched(void)
{
    struct loader_gate_control *ctl = gate_control();

    if (!ctl)
        return -1;
    return GATE_COUNT_LOAD(&ctl->cutover) ? 1 : 0;
}

__attribute__((noinline)) long p11_loader_gate_hit(u32 slot, u64 generation)
{
    struct loader_gate_control *ctl = gate_control();
    struct loader_gate_row *row;
    const u64 *ack_cell;
    u32 key;
    u32 gen;
    u64 want;
    int tries;

    if (!ctl)
        return -1;
    if (slot >= LOADER_GATE_SLOTS || !generation || generation > 0xffffffffULL)
        return gate_refuse(ctl);
    key = slot;
    row = loader_gate_map_lookup(&LOADER_GATE, &key);
    if (!row)
        return gate_refuse(ctl);
    gen = (u32)generation;
    want = ((u64)gen << 32) | LOADER_GATE_ARMED;
    for (tries = 0; tries < GATE_TRIES; tries++) {
        u64 word = GATE_LOAD(GS_HIT_LOAD, &row->word);
        u32 seen;
        u32 code;
        int fused;

        /* H1 resolve. */
        if (word == want)
            return (long)slot;
        /* H2 corrupt, counted. */
        if (!gate_word_valid(word))
            return gate_corrupt(ctl);
        seen = gate_word_gen(word);
        code = gate_word_code(word);
        /* H3 own generation retired: pending, uncounted. */
        if (seen == gen && code != LOADER_GATE_BURNED)
            return -2;
        /* H4 burned (seen == gen) or stale (seen > gen). */
        if (seen >= gen)
            return gate_refuse(ctl);
        /* H5 foreign live predecessor. */
        if (code == LOADER_GATE_ARMED)
            return gate_refuse(ctl);
        fused = 0;
        /* Retired predecessor below g: reuse needs its generation
         * acknowledged (T4); empty rows admit directly (T1). */
        if (code != LOADER_GATE_VIRGIN && code != LOADER_GATE_BURNED) {
            ack_cell = loader_gate_map_lookup(&LOADER_GATE_ACK, &key);
            if (!ack_cell)
                return gate_refuse(ctl);
            /* H6 predecessor not acknowledged: pending. */
            if (GATE_LOAD(GS_HIT_ACK_LOAD, ack_cell) != seen)
                return -2;
            fused = 1;
        }
        if (GATE_CAS(GS_HIT_CAS, &row->word, word, want) == word) {
            gate_yield(GS_HIT_COUNT);
            gate_add(&ctl->admitted);
            if (fused)
                gate_add(&ctl->reclaims);
            else
                gate_retained_add(ctl);
            return (long)slot;
        }
    }
    /* H7 bounded-retry exhaustion: counted, plus the strict refusal. */
    gate_add(&ctl->undecided);
    return gate_refuse(ctl);
}
