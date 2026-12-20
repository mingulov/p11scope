/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
#ifndef P11SCOPE_LOADER_GATE_H
#define P11SCOPE_LOADER_GATE_H
/* T-L2c token-keyed loader gate, single-word row protocol (v2): the
 * BPF/native side of the cookie contract pinned in
 * src/discovery/loader_lifetime.rs (`loader_attach_cookie` is exactly
 * the 40-bit token bits). Each row is ONE BPF-owned 64-bit word,
 * (generation << 32) | code. Admit, retire, reclaim and reuse are each
 * one whole-word compare-and-swap, and every transition strictly
 * increases the word, so no value recurs on a slot and a stale
 * compare-and-swap can never succeed. There is no publish step, no
 * pre-clear, no helping and no settle loop: a reuse hit performs
 * reclaim and admission as one fused compare-and-swap.
 *
 * The userspace acknowledgement lives in its own userspace-owned
 * mmapable map: LOADER_GATE_ACK[slot] holds the acknowledged
 * generation. BPF only reads it, compares it for exact equality and
 * never clears it; the ACK cell pointer below is const so the compiler
 * rejects any BPF write. Reuse of a retired row needs the row's own
 * generation acknowledged first. An unacknowledged retired row answers
 * -2 (never counted) at any cutover state: the third -2, alongside the
 * absent no-op and the pre-cutover refusal.
 *
 * Any invalid word (a code above BURNED, VIRGIN with a nonzero
 * generation, or a live code with generation 0) is corruption, never a
 * verdict in flight: a peer mid-transition is invisible, because the
 * word is either its old complete state or its new one. Corrupt words
 * refuse counted (the `corrupt` cell) with the row untouched. Every
 * entry point finishes in at most GATE_TRIES reads and
 * compare-and-swaps; exhausting them needs a userspace protocol fault
 * and is counted in `undecided` plus the ordinary strict refusal.
 *
 * The cutover is a one-way latch, not a format detector: several
 * old-format cookies are numerically identical to live tokens, and no code
 * at this seam can tell the formats apart. Read as 40-bit tokens
 * `(generation << 8) | slot`, the full collision set is: every old-format
 * absent cookie is a generation-2 token for its case slot
 * (`(1<<9)|(c-1)` == `(2<<8)|(c-1)`); every old-format present cookie with
 * `0 <= delta < 2^31` is a generation-`2*delta+1` token for its case slot
 * (delta 0 / generation 1 is just the first of these); negative or
 * `>= 2^31` deltas overflow 40 bits and refuse. Even generations >= 4
 * have no old twin. The atomic cutover is therefore only safe after every
 * old-format producer has drained through an owned end report (proved by
 * the twin harnesses, required by activation): under-scoping the drain
 * set to delta-0 producers strands live twins.
 *
 * Not yet compiled into any BPF object and not yet consulted by any
 * producer: activation wires the maps and call sites. Host harnesses
 * execute this unit with stub map storage. */

typedef unsigned int u32;
typedef unsigned long long u64;
#define __always_inline inline __attribute__((always_inline))

/* Loader storage slots. Must equal the production registry bound and the
 * model bound: reuse recycles storage, never identity. */
#define LOADER_GATE_SLOTS 256U
/* Tokens are nonzero 40-bit `(generation << 8) | slot` values. */
#define LOADER_GATE_TOKEN_MAX 0xffffffffffULL

/* Row codes: the low 32 bits of the row word. Shared with the
 * ebpf-common codec (`LoaderGateCode`); the golden harness pins both
 * sides to each other. The retired codes are ARMED plus the owned
 * end-report number (1 end, 2 no end, 3 abandonment), so the retire
 * step adds that number to the armed word with no carry out of the
 * low 32 bits. */
#define LOADER_GATE_VIRGIN 0U
#define LOADER_GATE_ARMED 1U
#define LOADER_GATE_RETIRED_END 2U
#define LOADER_GATE_RETIRED_NO_END 3U
#define LOADER_GATE_RETIRED_ABANDON 4U
#define LOADER_GATE_BURNED 5U
/* Row-format version, published in the control `format` cell by the
 * loader and checked together with `limit`. Shared with ebpf-common
 * (`LOADER_GATE_ROW_FORMAT`). */
#define LOADER_GATE_ROW_FORMAT 2U

/* START-removal reasons consumed from task_owner.h. That header is the
 * single source of truth: when it precedes this one, the literals below
 * static-assert against it; otherwise the pinned literals stand alone. */
#define P11_LOADER_START_REASON_RETURN 0U
#define P11_LOADER_START_REASON_COLLISION 1U
#define P11_LOADER_START_REASON_EXEC_EXIT 6U
#ifdef P11SCOPE_TASK_OWNER_H
_Static_assert(P11_OWNER_START_REASON_RETURN == P11_LOADER_START_REASON_RETURN,
               "gate RETURN reason must match task_owner.h");
_Static_assert(P11_OWNER_START_REASON_COLLISION == P11_LOADER_START_REASON_COLLISION,
               "gate COLLISION reason must match task_owner.h");
_Static_assert(P11_OWNER_START_REASON_EXEC_EXIT == P11_LOADER_START_REASON_EXEC_EXIT,
               "gate EXEC_EXIT reason must match task_owner.h");
#endif

/* One loader gate row: the whole generation, state, end report and
 * floor in one BPF-owned word. Userspace never writes rows; the
 * acknowledgement travels through LOADER_GATE_ACK instead. */
struct loader_gate_row {
    u64 word;
};
/* Loader publishes limit=256, format=2, all other fields zero, before
 * links, then freezes userspace mutation. BPF alone mutates while
 * linked; no reset. The L4b loader cells are admitted (arms), reclaims,
 * retained_peak and refusals; retired stays an end-report diagnostic.
 * Counting cells saturate 2^32 below the u64 maximum (reaching it
 * would need 2^32 tasks inside one add), never wrap. `corrupt` counts
 * invalid row words observed, `undecided` bounded-retry exhaustions;
 * both also count in `refusals` after the cutover. `retained` is a
 * two's-complement gauge the userspace reader interprets as i64 and
 * clamps to 0..=256: exact whenever no gate call is in flight, equal
 * to admitted minus reclaims then. `update_losses` counts peak raises
 * that could not settle in 4 tries. Contention-free operation never
 * increments it. */
struct loader_gate_control {
    u64 limit;
    u64 cutover;
    u64 admitted;
    u64 refusals;
    u64 retired;
    u64 reclaims;
    u64 retained;
    u64 retained_peak;
    u64 update_losses;
    u64 corrupt;
    u64 undecided;
    u64 format;
};
_Static_assert(sizeof(struct loader_gate_row) == 8, "gate row ABI");
_Static_assert(__builtin_offsetof(struct loader_gate_row, word) == 0, "gate word");
_Static_assert(sizeof(struct loader_gate_control) == 96, "gate control ABI");
_Static_assert(__builtin_offsetof(struct loader_gate_control, limit) == 0, "gate limit");
_Static_assert(__builtin_offsetof(struct loader_gate_control, cutover) == 8, "gate cutover");
_Static_assert(__builtin_offsetof(struct loader_gate_control, admitted) == 16, "gate admitted");
_Static_assert(__builtin_offsetof(struct loader_gate_control, refusals) == 24, "gate refusals");
_Static_assert(__builtin_offsetof(struct loader_gate_control, retired) == 32, "gate retired");
_Static_assert(__builtin_offsetof(struct loader_gate_control, reclaims) == 40, "gate reclaims");
_Static_assert(__builtin_offsetof(struct loader_gate_control, retained) == 48, "gate retained");
_Static_assert(__builtin_offsetof(struct loader_gate_control, retained_peak) == 56, "gate peak");
_Static_assert(__builtin_offsetof(struct loader_gate_control, update_losses) == 64, "gate losses");
_Static_assert(__builtin_offsetof(struct loader_gate_control, corrupt) == 72, "gate corrupt");
_Static_assert(__builtin_offsetof(struct loader_gate_control, undecided) == 80, "gate undecided");
_Static_assert(__builtin_offsetof(struct loader_gate_control, format) == 88, "gate format");

/* Future real Rust map symbols; only their addresses enter map helpers.
 * The Rust maps land with activation; until then the host harnesses
 * define these bytes and route lookups to stub storage. */
extern unsigned char LOADER_GATE;
extern unsigned char LOADER_GATE_CTL;
extern unsigned char LOADER_GATE_ACK;

static void *(*loader_gate_map_lookup)(void *, const void *) = (void *)1;

/* Host-only interleave hook, one per shared access. The harness arms
 * "hold at (site, nth occurrence)" requests; LOOKUP, CUTOVER and PEAK
 * sites exist so every access shares the hook, although no scenario
 * holds there (single reads and uncontended transitions). BPF builds
 * see the no-op inline below and emit nothing. */
enum gate_site {
    GS_HIT_LOAD,
    GS_HIT_ACK_LOAD,
    GS_HIT_CAS,
    GS_HIT_COUNT,
    GS_RETIRE_CAS,
    GS_RETIRE_COUNT,
    GS_ACK_LOAD,
    GS_ACK_ACK_LOAD,
    GS_ACK_CAS,
    GS_ACK_COUNT,
    GS_ADMIT_LOAD,
    GS_ADMIT_CAS,
    GS_ADMIT_COUNT,
    GS_LOOKUP_LOAD,
    GS_CUTOVER_CAS,
    GS_PEAK_CAS
};
#ifdef GATE_HOST_CAS_HOOK
/* Implemented by the harness. Called immediately before the access. */
void gate_yield(enum gate_site site);
#else
static __always_inline void gate_yield(enum gate_site site)
{
    (void)site;
}
#endif

/* Exact START-removal reason to end-report mapping: 1 for a producer
 * end, 2 without one, 3 for abandonment. The retire step adds the
 * report to the armed word to form the retired code. Unknown reasons
 * map to 0: the caller must refuse, never retire. */
static __always_inline u32 p11_loader_gate_end_report_for_reason(u32 reason)
{
    if (reason == P11_LOADER_START_REASON_RETURN)
        return 1;
    if (reason == P11_LOADER_START_REASON_COLLISION)
        return 2;
    if (reason == P11_LOADER_START_REASON_EXEC_EXIT)
        return 3;
    return 0;
}

/* Admit one slot for a nonzero 32-bit generation. 0 admitted, -1
 * strict refusal (counted), -2 pre-cutover refusal (uncounted).
 * Sequentially, only an empty row strictly below the generation
 * admits; concurrent same-slot admits are a caller protocol fault
 * (single-owner proof obligation). */
long p11_loader_gate_admit(u32 slot, u64 generation);
/* Resolve a token cookie to its slot: the row word must equal exactly
 * `(generation << 32) | ARMED`. Negative on every refusal. */
long p11_loader_gate_lookup(u64 cookie);
/* Record the owned producer end report and retire the row with one
 * compare-and-swap. 0 retired, negative on every refusal; the row is
 * untouched unless 0 returns. */
long p11_loader_gate_note_producer_end(u64 cookie, u32 reason);
/* Latch the atomic cutover. 0 on the flip, -1 once already cut. */
long p11_loader_gate_cutover(void);
/* Reclaim exactly the acknowledged RETIRED row (standalone; no
 * production caller today). 0 reclaimed or already past (K1/K3,
 * uncounted); -2 when the row is retired but userspace has not stored
 * the acknowledgement yet (never counted, at any cutover state); the
 * strict refusal rule for malformed, future-generation, wrong-state
 * and corrupt cookies; -1 on a missing or malformed control. The row
 * is untouched unless 0 returns. */
long p11_loader_gate_ack(u64 cookie);
/* Read the cutover latch for the producer's decode selection: 1 once
 * latched, 0 before, -1 on a missing or malformed control. The hit
 * path decodes old-format cookies before the latch and tokens after;
 * nothing admits before the latch. */
long p11_loader_gate_cutover_latched(void);
/* Probe-hit transaction: resolve-or-admit-or-reuse with exactly-once
 * accounting. Returns the slot (>= 0) when this hit resolves: freshly
 * admitted, admitted by a same-generation peer, or admitted by the
 * fused reclaim of an acknowledged retired predecessor. Returns -2
 * when the slot holds this generation retired, or a retired
 * predecessor userspace has not acknowledged yet
 * (acknowledgement-pending, never counted, at any cutover state).
 * Otherwise the strict refusal rule applies (-1 counted after the
 * cutover, -2 uncounted before it): malformed slot/generation, a
 * stale generation at or under the floor, a foreign live row, a burned
 * generation and a corrupt row all refuse. Concurrent same-token and
 * successor-generation hits serialize on the one whole-word
 * compare-and-swap; only one winner counts each admission and each
 * reclaim, so healthy and pending hits keep refusals at zero. */
long p11_loader_gate_hit(u32 slot, u64 generation);
#endif
