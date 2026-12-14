/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com> */
#include "vma_identity.h"

/* Kernel-only anchor maps: observer fds are `BPF_F_WRONLY`, so syscall reads
 * fail with `EPERM` while the programs keep hash access (F3, I6). Inode
 * addresses never leave these two maps: records carry slots, never pointers. */
struct {
    __uint(type, P11_IDENT_MAP_HASH);
    __uint(map_flags, P11_IDENT_F_WRONLY);
    __uint(max_entries, P11_IDENT_ANCHOR_SLOTS);
    __type(key, u64);
    __type(value, struct p11_anchor_entry);
} anchors SEC(".maps");

struct {
    __uint(type, P11_IDENT_MAP_ARRAY);
    __uint(map_flags, P11_IDENT_F_WRONLY);
    __uint(max_entries, P11_IDENT_ANCHOR_SLOTS);
    __type(key, u32);
    __type(value, u64);
} anchor_slots SEC(".maps");

/* Per-slot last-observed generation marker: `gen + 1` of the pass that last
 * observed the slot (`OK`, `DUP`, or `FULL`), or 0 for never observed
 * (the `+ 1` keeps generation 0 working). Written only by the anchor
 * program, alongside `anchor_slots`; no `AnchorMaps` handle exists (the
 * WRONLY map stays user-writable, but userspace is trusted here). Lets a
 * replay distinguish a same-pass slot change (contested) from stale
 * previous-pass bookkeeping (a legitimate reinstall). Generation
 * freshness is a caller obligation (W3-2 mints a fresh generation per
 * pass): same-address reuse returns `OK`; only changed-inode reuse `CONFLICT`s. */
struct {
    __uint(type, P11_IDENT_MAP_ARRAY);
    __uint(map_flags, P11_IDENT_F_WRONLY);
    __uint(max_entries, P11_IDENT_ANCHOR_SLOTS);
    __type(key, u32);
    __type(value, u64);
} anchor_observed SEC(".maps");

struct {
    __uint(type, P11_IDENT_MAP_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct p11_identity_config);
} config SEC(".maps");

struct {
    __uint(type, P11_IDENT_MAP_ARRAY);
    __uint(map_flags, P11_IDENT_F_MMAPABLE);
    __uint(max_entries, P11_IDENT_SCOPE_WORDS);
    __type(key, u32);
    __type(value, u64);
} scope_bitmap SEC(".maps");

static __always_inline struct p11_identity_config *ident_config(void)
{
    u32 key = 0;
    return p11_map_lookup(&config, &key);
}

static __always_inline void *ident_seq(struct p11_iter_task_vma *ctx)
{
    if (!ctx->meta)
        return (void *)0;
    return ctx->meta->seq;
}

/* Field-by-field init: the record has no padding, so every byte is set. */
static __always_inline void emit(struct p11_iter_task_vma *ctx, u8 kind, u32 a, u64 start,
                                 u64 end, u32 verdict, u32 gen)
{
    struct p11_vma_identity_record record;
    void *seq = ident_seq(ctx);
    if (!seq)
        return;
    record.magic = P11_IDENT_MAGIC;
    record.version = P11_IDENT_VERSION;
    record.kind = kind;
    record.a = a;
    record.start = start;
    record.end = end;
    record.verdict = verdict;
    record.gen = gen;
    /* The return is ignored on purpose: a full buffer discards this show and
     * the kernel replays the object (F4). A nonzero program return would turn
     * into `-EAGAIN` and fail the read instead. */
    p11_seq_write(seq, &record, P11_IDENT_RECORD_LEN);
}

static __always_inline void emit_end(struct p11_iter_task_vma *ctx)
{
    struct p11_identity_config *cfg = ident_config();
    /* Without config the gen cannot match and the parser rejects the run;
     * that is the fail-closed path for an unconfigured object. */
    u32 gen = cfg ? (u32)cfg->gen : 0;
    emit(ctx, P11_IDENT_KIND_END, 0, 0, 0, 0, gen);
}

static __always_inline int is_leader(struct task_struct *task)
{
    int pid = 0;
    int tgid = 0;
    P11_READ(pid, task->pid);
    P11_READ(tgid, task->tgid);
    /* A negative tgid is impossible; comparing first keeps the verifier from
     * seeing a negative-to-unsigned contradiction on the bitmap index. */
    if (tgid < 0 || pid != tgid)
        return 0;
    return 1;
}

/* Anchor run (§3.4): once per pass over the observer's own arena. Idempotent
 * under F4 replays: a replayed call finds its own current-gen entry and
 * re-emits `OK`, while the discarded show keeps the stream single. */
SEC("iter/task_vma")
int p11_anchor_vma(struct p11_iter_task_vma *ctx)
{
    struct p11_identity_config *cfg;
    struct vm_area_struct *vma = ctx->vma;
    struct task_struct *task = ctx->task;
    struct file *vm_file = (void *)0;
    unsigned long start = 0;
    unsigned long end = 0;
    u64 addr = 0;
    u64 off;
    u64 old;
    u64 *slot_cell;
    u64 *observed_cell;
    u64 base;
    u64 len;
    u64 gen;
    u32 slots;
    u32 slot;

    if (!vma) {
        emit_end(ctx);
        return 0;
    }
    if (!task || !is_leader(task))
        return 0;
    cfg = ident_config();
    if (!cfg)
        return 0;
    /* Observer binding: the anchor run is per-pid on the observer. Any
     * other task (a wrong-scope walk) is skipped before it can install.
     * A zero `observer_tgid` skips the match (see the header): the
     * pidfd-bound iterator already walks exactly one task. */
    {
        int tgid = 0;
        P11_READ(tgid, task->tgid);
        if (tgid < 0 || (cfg->observer_tgid != 0 && (u32)tgid != cfg->observer_tgid))
            return 0;
    }
    base = cfg->arena_base;
    len = cfg->arena_len;
    slots = cfg->slots;
    gen = cfg->gen;
    P11_READ(start, vma->vm_start);
    P11_READ(end, vma->vm_end);
    if (start < base || start >= base + len)
        return 0;
    P11_READ(vm_file, vma->vm_file);
    if (!vm_file)
        return 0;
    /* `vm_start` identifies the slot exactly: even pages hold anchors, odd
     * pages are anonymous guard. A misaligned or oversized file VMA inside
     * the reservation, one past the installed slots, or one extending past
     * the reservation end is `BAD_SHAPE`, never a silent slot alias. */
    off = start - base;
    /* Compared in 64 bits before narrowing: a corrupt oversized arena must
     * report `BAD_SHAPE`, never alias a truncated slot. The diagnostic
     * slot saturates instead of truncating, so an unrepresentable
     * quotient lands outside the valid-slot namespace (validated configs
     * keep it under 1024; this is defense in depth for the rest). */
    {
#ifdef P11_IDENT_DERIVE_STRIDE
        /* aarch64 only (build.rs defines this from the observer
         * target arch): stride/page derive from the installed
         * config. The reservation is exactly `slots` stride-spaced
         * pages (userspace validates the exact shape), so a zero
         * slot count, an indivisible length, or a non-power-of-two
         * page is a corrupt config and every VMA is BAD_SHAPE. */
        u64 stride = slots ? len / slots : 0;
        u64 page = stride / 2;
        u64 bad_stride = !slots || (len % slots) != 0 || page < 4096 ||
                         (page & (page - 1)) != 0 || stride != 2 * page;
        u64 q = bad_stride ? 0 : off / stride;
        if (bad_stride || end - start != page || off % stride != 0 ||
            q >= slots || end > base + len) {
#else
        u64 q = off / P11_IDENT_ANCHOR_STRIDE;
        if (end - start != P11_IDENT_PAGE || off % P11_IDENT_ANCHOR_STRIDE != 0 ||
            q >= slots || end > base + len) {
#endif
            u32 diag = q > 0xFFFFFFFFUL ? 0xFFFFFFFFU : (u32)q;
            emit(ctx, P11_IDENT_KIND_ANCHOR, diag, 0, 0, P11_IDENT_ANCHOR_BAD_SHAPE,
                 (u32)gen);
            return 0;
        }
        slot = (u32)q;
    }
    P11_READ(addr, vm_file->f_inode);
    if (!addr) {
        emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_BAD_SHAPE, (u32)gen);
        return 0;
    }
    slot_cell = p11_map_lookup(&anchor_slots, &slot);
    if (!slot_cell) {
        emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_BAD_SHAPE, (u32)gen);
        return 0;
    }
    observed_cell = p11_map_lookup(&anchor_observed, &slot);
    if (!observed_cell) {
        emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_BAD_SHAPE, (u32)gen);
        return 0;
    }
    /* Mid-pass change detection first: the slot was already observed this
     * pass (an `OK`, `DUP`, or `FULL` whose side effects the kernel kept
     * even if its emission overflowed) with a different address — the
     * anchor page was remapped during the walk, or an overflow-discarded
     * `DUP` is replaying with a new inode. Emit `CONFLICT` (never a
     * second `OK`) and install nothing — the slot is contested. A
     * first observation this pass skips this check even for a live `DUP`
     * alias address: that is a legitimate between-passes reinstall.
     * Below, clear stale: only a previous generation's entry may go; a
     * current-gen entry under another slot is a live `DUP` alias, never
     * garbage. A current-gen entry still owned by THIS slot for a
     * different inode on a first observation is inconsistent bookkeeping:
     * `CONFLICT` as well, fail closed. */
    old = *slot_cell;
    if (*observed_cell == gen + 1 && old != addr) {
        emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_CONFLICT,
             (u32)gen);
        return 0;
    }
    if (old != 0 && old != addr) {
        struct p11_anchor_entry *stale = p11_map_lookup(&anchors, &old);
        if (stale && stale->gen == gen && stale->slot == slot) {
            emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_CONFLICT,
                 (u32)gen);
            return 0;
        }
        if (stale && stale->gen != gen)
            p11_map_delete(&anchors, &old);
    }
    {
        struct p11_anchor_entry *found = p11_map_lookup(&anchors, &addr);
        if (found && found->gen == gen && found->slot != slot) {
            emit(ctx, P11_IDENT_KIND_ANCHOR, slot, found->slot, 0, P11_IDENT_ANCHOR_DUP,
                 (u32)gen);
        } else {
            struct p11_anchor_entry value;
            value.slot = slot;
            value.pad = 0;
            value.gen = gen;
            if (p11_map_update(&anchors, &addr, &value, P11_IDENT_UPDATE_ANY) == 0) {
                emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_OK,
                     (u32)gen);
            } else {
                emit(ctx, P11_IDENT_KIND_ANCHOR, slot, 0, 0, P11_IDENT_ANCHOR_FULL,
                     (u32)gen);
            }
        }
    }
    *slot_cell = addr;
    *observed_cell = gen + 1;
    return 0;
}

/* Target run (§4): leaders in this pass's scope bitmap with a file VMA. No
 * map writes, so replays are free. */
SEC("iter/task_vma")
int p11_identity_vma(struct p11_iter_task_vma *ctx)
{
    struct p11_identity_config *cfg;
    struct vm_area_struct *vma = ctx->vma;
    struct task_struct *task = ctx->task;
    struct p11_anchor_entry *found;
    struct file *vm_file = (void *)0;
    unsigned long start = 0;
    unsigned long end = 0;
    u64 addr = 0;
    u64 *word_cell;
    u64 gen;
    int tgid = 0;
    int pid = 0;
    u32 tgid_u;
    u32 word;
    u32 verdict;

    if (!vma) {
        emit_end(ctx);
        return 0;
    }
    if (!task)
        return 0;
    P11_READ(pid, task->pid);
    P11_READ(tgid, task->tgid);
    if (tgid < 0)
        return 0;
    /* The config selects the run kind: a nonzero `target_tid` runs the
     * exact retained survivor (never the scope bitmap); anything else
     * takes the ordinary leader-gated, scope-checked path. */
    cfg = ident_config();
    if (!cfg)
        return 0;
    if (cfg->target_tid != 0) {
        if ((u32)pid != cfg->target_tid || (u32)tgid != cfg->target_tgid)
            return 0;
    } else {
        if (pid != tgid)
            return 0;
    }
    tgid_u = (u32)tgid;
    if (cfg->target_tid == 0) {
        word = tgid_u >> 6;
        if (word >= P11_IDENT_SCOPE_WORDS)
            return 0;
        word_cell = p11_map_lookup(&scope_bitmap, &word);
        if (!word_cell || !(*word_cell & (1ULL << (tgid_u & 63))))
            return 0;
    }
    P11_READ(vm_file, vma->vm_file);
    if (!vm_file)
        return 0;
    /* The `VM_EXEC` test only shrinks the stream; without the field (the
     * CO-RE fallback) every file VMA is emitted and userspace still picks
     * the ranges (I7). */
    if (p11_field_exists(vma->vm_flags)) {
        unsigned long flags = 0;
        P11_READ(flags, vma->vm_flags);
        if (!(flags & P11_IDENT_VM_EXEC))
            return 0;
    }
    gen = cfg->gen;
    P11_READ(addr, vm_file->f_inode);
    if (!addr)
        return 0;
    found = p11_map_lookup(&anchors, &addr);
    verdict = (found && found->gen == gen) ? found->slot : P11_IDENT_NONE;
    P11_READ(start, vma->vm_start);
    P11_READ(end, vma->vm_end);
    emit(ctx, P11_IDENT_KIND_VMA, tgid_u, start, end, verdict, (u32)gen);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
