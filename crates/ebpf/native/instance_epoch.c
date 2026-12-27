/* SPDX-License-Identifier: GPL-2.0-only */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* Task 3 Stage A load-instance continuity witness (Detailed and journal).
 *
 * Every file-VMA lifecycle transition passes through the kernel's uprobe
 * bookkeeping: uprobe_mmap (creation, post-adjust), uprobe_munmap (removal,
 * zap, pre-adjust, teardown) and copy_vma (move, including MREMAP_DONTUNMAP,
 * whose old VMA sees no uprobe_munmap; hooked at exit on its new VMA). A change of a watched provider file
 * bumps that process's per-file epoch; anything not localizable bumps the
 * file's global epoch; an unrecoverable condition bumps the fault generation.
 * Stamps taken at call entry and return carry the three low words, and
 * userspace joins a call to a load instance only when both stamps equal a
 * stable scan. All writes are non-fetch adds or bounded compare-exchanges
 * (F1). The hooks read kernel metadata only and emit nothing. */
#include "instance_epoch.h"
#include "image_identity_query.h"
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
#include "journal_marker.h"
/* Shared loss/birth admission row. GAP alone never enables exec birth. */
extern unsigned char JOURNAL_MARKER_CTL;
#endif
#ifdef P11SCOPE_JOURNAL_MARKER
/* PID-scope birth identity witness (main.rs), published with PID_FILTER. */
extern unsigned char PID_START_TICK;
#endif

#ifndef P11SCOPE_INSTANCE_HOST_TEST
#define INST_BTF __attribute__((preserve_access_index))
#else
#define INST_BTF
#endif

/* Minimal CO-RE shapes: field names, never fixed target offsets. The
 * `___p11inst` flavor keeps them distinct from every other native unit's
 * same-named partial shape after bitcode linking (an unflavored second
 * `task_struct` would let BTF dedup resolve `mm` against another unit's
 * field list); CO-RE matching strips the flavor. */
struct task_struct; /* the typed fork hook's opaque child */
struct super_block___p11inst {
    u32 s_dev;
} INST_BTF;
struct inode___p11inst {
    unsigned long i_ino;
    struct super_block___p11inst *i_sb;
} INST_BTF;
struct file___p11inst {
    struct inode___p11inst *f_inode;
} INST_BTF;
typedef struct {
    int counter;
} inst_atomic_t;
struct mm_struct___p11inst {
    inst_atomic_t mm_users;
} INST_BTF;
struct vm_area_struct___p11inst {
    unsigned long vm_start;
    struct mm_struct___p11inst *vm_mm;
    struct file___p11inst *vm_file;
    unsigned long vm_flags;
} INST_BTF;
struct signal_struct___p11inst {
    inst_atomic_t live;
} INST_BTF;

struct task_struct___p11inst {
    struct mm_struct___p11inst *mm;
    struct signal_struct___p11inst *signal;
    struct task_struct___p11inst *group_leader;
    unsigned int flags;
    int tgid;
    /* The thread-group start time. It names a process whose number is used
     * again; for I4 PID-scope birth identity it is read at exec only for the
     * in-kernel admission comparison. */
    u64 start_boottime;
#ifdef P11SCOPE_JOURNAL_MARKER
    /* H8-D birth marker: the leader's exec generation, read at exec
     * only. Detailed/journal only, so counter bytes stay identical. */
    u64 self_exec_id;
#endif
} INST_BTF;

struct {
    INST_UINT(type, 1); /* HASH */
    INST_UINT(map_flags, 1U << 7); /* BPF_F_RDONLY_PROG: userspace writes only */
    INST_UINT(max_entries, INST_FILE_SLOTS);
    INST_TYPE(key, struct instance_file_key);
    INST_TYPE(value, u32);
} WATCHED_FILES INST_SEC(".maps");

struct {
    INST_UINT(type, 2); /* ARRAY */
    INST_UINT(map_flags, 1U << 7);
    INST_UINT(max_entries, P11SCOPE_INSTANCE_SLOT_BOUND);
    INST_TYPE(key, u32);
    INST_TYPE(value, u32);
} SLOT_FILE INST_SEC(".maps");

struct {
    INST_UINT(type, 29); /* TASK_STORAGE */
    INST_UINT(map_flags, 1); /* BPF_F_NO_PREALLOC */
    INST_UINT(max_entries, 0);
    INST_TYPE(key, int);
    INST_TYPE(value, struct instance_record);
} PROC_EPOCH INST_SEC(".maps");

/* Forked sharers whose record the kernel refused or whose mark was lost, by
 * process number, with their start time in nanoseconds. Only the sharer itself
 * takes its note away, at its exec or with its last thread. If the kernel skips
 * that hook the note stays; the start time then keeps it from a later process
 * with the same number. */
struct {
    INST_UINT(type, 1); /* HASH: a full one refuses, it never forgets */
    INST_UINT(max_entries, INST_UNMARKED_SHARERS);
    INST_TYPE(key, u32);
    INST_TYPE(value, u64);
} UNMARKED_SHARER INST_SEC(".maps");

/* How many notes there are, at least: raised before one is written, lowered
 * after it is gone. While it is 0 nobody has to ask for one. A sharer cannot
 * read a 0 beside its own note: both were written before its fork ended, and
 * nobody else takes the note away. */
struct {
    INST_UINT(type, 2);
    INST_UINT(max_entries, 1);
    INST_TYPE(key, u32);
    INST_TYPE(value, u64);
} SHARER_NOTES INST_SEC(".maps");

struct {
    INST_UINT(type, 2);
    INST_UINT(max_entries, INST_FILE_SLOTS);
    INST_TYPE(key, u32);
    INST_TYPE(value, u64);
} G_EPOCH INST_SEC(".maps");

struct {
    INST_UINT(type, 2);
    INST_UINT(map_flags, 1024); /* BPF_F_MMAPABLE */
    INST_UINT(max_entries, INST_GEN_CELLS);
    INST_TYPE(key, u32);
    INST_TYPE(value, u64);
} INSTANCE_GEN INST_SEC(".maps");

/* The entry half of each in-flight call's continuity, keyed like START.
 * LRU: an entry orphaned by a call that never returns (thread exit, START
 * cleanup) is reclaimed by the kernel; an evicted live entry reads as absent
 * at return, which never joins. */
struct {
    INST_UINT(type, 9); /* LRU_HASH */
    INST_UINT(max_entries, INST_START_ENTRIES);
    INST_TYPE(key, struct instance_start_key);
    INST_TYPE(value, struct instance_entry);
} INSTANCE_START INST_SEC(".maps");

struct {
    INST_UINT(type, 2);
    INST_UINT(max_entries, 1);
    INST_TYPE(key, u32);
    INST_TYPE(value, struct instance_calib);
} INSTANCE_CALIB INST_SEC(".maps");

struct {
    INST_UINT(type, 2);
    INST_UINT(max_entries, 1);
    INST_TYPE(key, u32);
    INST_TYPE(value, struct instance_counters);
} INSTANCE_COUNT INST_SEC(".maps");

static void *(*inst_map_lookup)(void *map, const void *key) = (void *)1;
static long (*inst_map_update)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*inst_map_delete)(void *map, const void *key) = (void *)3;
static u64 (*inst_pid_tgid)(void) = (void *)14;
static long (*inst_probe_read_kernel)(void *dst, u32 size, const void *src) = (void *)113;
static struct instance_record *(*inst_storage_get)(void *map, void *task, void *value,
                                                   u64 flags) = (void *)156;
static void *(*inst_current_task)(void) = (void *)158;
/* bpf_get_func_ret: the fexit return value on any arity (helper 184,
 * 5.17+). Writes the return through the out-pointer, returns 0; the
 * verifier inlines the call. */
static long (*inst_get_func_ret)(void *ctx, u64 *value) = (void *)184;

/* Stores LLVM must not merge into a memset call: the Rust `memset` is a
 * global function that 5.15 refuses a stack pointer argument from here. */
#define INST_PUT(lvalue, value) (*(volatile typeof(lvalue) *)&(lvalue) = (value))

#ifndef P11SCOPE_INSTANCE_HOST_TEST
#define INST_READ(dst, src) \
    inst_probe_read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(&(src)))
#else
#define INST_READ(dst, src) inst_probe_read_kernel(&(dst), sizeof(dst), &(src))
#endif

/* Discarded result: lowers to a non-fetch BPF atomic add (F1). */
static INST_INLINE void inst_add(u64 *cell)
{
    __sync_fetch_and_add(cell, 1);
}

static INST_INLINE struct instance_counters *inst_counters(void)
{
    u32 key = 0;
    return inst_map_lookup(&INSTANCE_COUNT, &key);
}

static INST_INLINE void inst_count(u64 *cell)
{
    if (cell)
        inst_add(cell);
}

/* The first value outside the u32 stamp representation is permanent refusal.
 * Never increment it again or wrap a wider value into an earlier fault era. */
static INST_INLINE void inst_fault(struct instance_counters *counters)
{
    u32 key = INST_GEN_FAULT;
    u64 *gen = inst_map_lookup(&INSTANCE_GEN, &key);

    if (counters)
        inst_add(&counters->faults);
    if (!gen)
        return;
#pragma unroll
    for (int i = 0; i < INST_CAS_TRIES; i++) {
        u64 seen = *(volatile u64 *)gen;
        if (seen > 0xffffffffULL)
            return;
        if (__sync_val_compare_and_swap(gen, seen, seen + 1) == seen)
            return;
    }
}

/* Sticky capture-wide refusal bits, raised with a bounded CAS. */
static INST_INLINE void inst_sticky(u64 bits)
{
    u32 key = INST_GEN_STICKY;
    u64 *cell = inst_map_lookup(&INSTANCE_GEN, &key);

    if (!cell)
        return;
#pragma unroll
    for (int i = 0; i < INST_CAS_TRIES; i++) {
        u64 seen = *(volatile u64 *)cell;
        if ((seen & bits) == bits)
            return;
        if (__sync_val_compare_and_swap(cell, seen, seen | bits) == seen)
            return;
    }
}

/* The per-file global epoch: every mutation of a watched file that cannot be
 * attributed to one process record lands here and ends that file's
 * incarnations in every process. */
static INST_INLINE void inst_global(u32 slot, struct instance_counters *counters)
{
    u64 *cell = inst_map_lookup(&G_EPOCH, &slot);

    if (!cell) {
        inst_fault(counters);
        return;
    }
    inst_add(cell);
    if (counters)
        inst_add(&counters->global_bumps);
}

/* Sets record flag bits with a bounded CAS; exhaustion means the caller must
 * fall back to the global epoch (returns 0). */
static INST_INLINE int inst_set_flags(struct instance_record *rec, u64 bits)
{
#pragma unroll
    for (int i = 0; i < INST_CAS_TRIES; i++) {
        u64 seen = *(volatile u64 *)&rec->flags;
        if ((seen & bits) == bits)
            return 1;
        if (__sync_val_compare_and_swap(&rec->flags, seen, seen | bits) == seen)
            return 1;
    }
    return 0;
}

static INST_INLINE u64 *inst_note_count(void)
{
    u32 key = 0;
    return inst_map_lookup(&SHARER_NOTES, &key);
}

static INST_INLINE int inst_drop_note(void)
{
    u32 tgid = (u32)(inst_pid_tgid() >> 32);
    u64 *count = inst_note_count();

    if (!count || !*(volatile u64 *)count || inst_map_delete(&UNMARKED_SHARER, &tgid))
        return 0;
    __sync_fetch_and_add(count, -1ULL);
    return 1;
}

/* Whether the current process was forked into another one's memory and has run
 * no program of its own since. The record says so, or the note of its fork: the
 * note is asked with or without a record, because any hook may have made the
 * record later. Who the parent is does not matter. In doubt, 1. */
static INST_INLINE int inst_is_sharer(struct task_struct___p11inst *leader,
                                      struct instance_record *rec)
{
    u32 tgid = (u32)(inst_pid_tgid() >> 32);
    u64 started = 0;
    u64 *note;

    if (rec && (*(volatile u64 *)&rec->flags & INST_RECORD_SHARED_MM))
        return 1;
    note = inst_note_count();
    if (note && !*(volatile u64 *)note)
        return 0; /* what every ordinary call pays */
    note = inst_map_lookup(&UNMARKED_SHARER, &tgid);
    return note && (INST_READ(started, leader->start_boottime) || *(volatile u64 *)note == started);
}

/* Index of `slot` in the record, claiming a free cell with CAS 0->slot+1.
 * Returns INST_RECORD_SLOTS when the record has no room. */
static INST_INLINE u32 inst_claim(struct instance_record *rec, u32 slot)
{
    u64 want = (u64)slot + 1;
#pragma unroll
    for (u32 i = 0; i < INST_RECORD_SLOTS; i++) {
        u64 seen = *(volatile u64 *)&rec->slot_plus1[i];
        if (seen == want)
            return i;
        if (seen == 0) {
            seen = __sync_val_compare_and_swap(&rec->slot_plus1[i], 0, want);
            if (seen == 0 || seen == want)
                return i;
        }
    }
    return INST_RECORD_SLOTS;
}

static INST_INLINE void inst_calibrate(u64 vma_addr, u64 dev, u64 ino,
                                       struct instance_counters *counters)
{
    u32 key = 0;
    struct instance_calib *calib = inst_map_lookup(&INSTANCE_CALIB, &key);
    struct vm_area_struct___p11inst *vma = (struct vm_area_struct___p11inst *)vma_addr;
    unsigned long start = 0;

    if (!calib)
        return;
    if (!*(volatile u32 *)&calib->tid || *(volatile u32 *)&calib->tid != (u32)inst_pid_tgid())
        return;
    if (*(volatile u64 *)&calib->hits)
        return;
    if (INST_READ(start, vma->vm_start))
        return;
    calib->vm_start = start;
    calib->dev = dev;
    calib->ino = ino;
    inst_add(&calib->hits);
    if (counters)
        inst_add(&counters->calib_hits);
}

#ifdef P11SCOPE_INSTANCE_HOST_TEST
#define INST_FIELD_EXISTS(field) (!field_missing)
#else
#define INST_FIELD_EXISTS(field) __builtin_preserve_field_info(field, 2)
#endif

/* The observer's record when this change is its own and cannot reach another
 * process: a marked task, no shared writable mapping. No child inherits task
 * storage, no reused pid finds it, exec clears the mark. In doubt, 0. The
 * record notes the change, so a load of the observer's own still ends. */
static INST_INLINE struct instance_record *
inst_observer_private(struct task_struct___p11inst *leader, struct vm_area_struct___p11inst *vma)
{
    struct instance_record *rec = inst_storage_get(&PROC_EPOCH, leader, 0, 0);
    unsigned long vm_flags = 0;
    u64 flags;

    if (!rec)
        return 0;
    flags = *(volatile u64 *)&rec->flags;
    if (!(flags & INST_RECORD_OBSERVER) || (flags & INST_RECORD_SHARED_MM))
        return 0;
    if (!INST_FIELD_EXISTS(vma->vm_flags) || INST_READ(vm_flags, vma->vm_flags))
        return 0;
    return vm_flags & INST_VM_SHARED ? 0 : rec;
}

/* One file-VMA lifecycle transition. `calibrate` only on creation. */
static INST_INLINE int inst_note_vma(u64 vma_addr, int calibrate)
{
    struct vm_area_struct___p11inst *vma = (struct vm_area_struct___p11inst *)vma_addr;
    struct instance_counters *counters;
    struct instance_file_key key = { 0, 0 };
    struct instance_record *rec;
    struct task_struct___p11inst *current;
    struct task_struct___p11inst *leader;
    struct file___p11inst *file = 0;
    struct inode___p11inst *inode = 0;
    struct super_block___p11inst *sb = 0;
    struct mm_struct___p11inst *mm = 0;
    struct mm_struct___p11inst *current_mm = 0;
    unsigned long ino = 0;
    u32 dev = 0;
    unsigned int task_flags = 0;
    int users = 0;
    u32 *slotp;
    u32 slot;
    u32 index;

    if (!vma_addr)
        return 0;
    if (INST_READ(file, vma->vm_file) || !file)
        return 0;
    if (INST_READ(inode, file->f_inode) || !inode)
        return 0;
    if (INST_READ(sb, inode->i_sb) || !sb)
        return 0;
    if (INST_READ(dev, sb->s_dev) || INST_READ(ino, inode->i_ino))
        return 0;
    key.dev = dev;
    key.ino = ino;
    counters = inst_counters();
    if (calibrate)
        inst_calibrate(vma_addr, key.dev, key.ino, counters);
    slotp = inst_map_lookup(&WATCHED_FILES, &key);
    if (!slotp)
        return 0;
    slot = *slotp;
    if (slot >= INST_FILE_SLOTS) {
        inst_fault(counters);
        return 0;
    }
    inst_count(counters ? &counters->watched_hits : 0);
    if (INST_READ(mm, vma->vm_mm) || !mm) {
        inst_global(slot, counters);
        return 0;
    }
    if (INST_READ(users, mm->mm_users.counter)) {
        inst_global(slot, counters);
        return 0;
    }
    /* exit_mmap or old-mm teardown after exec: no task can run in this mm. */
    if (users == 0) {
        inst_count(counters ? &counters->teardown_skips : 0);
        return 0;
    }
    current = inst_current_task();
    if (!current) {
        inst_global(slot, counters);
        return 0;
    }
    if (INST_READ(task_flags, current->flags) || (task_flags & INST_PF_KTHREAD)) {
        /* A kernel thread — possibly borrowing this mm through
         * kthread_use_mm, which sets task->mm without an mm_users
         * reference — or unreadable flags: not localizable. */
        inst_count(counters ? &counters->remote : 0);
        inst_global(slot, counters);
        return 0;
    }
    if (INST_READ(current_mm, current->mm) || current_mm != mm) {
        /* Remote zap/truncate: not localizable. */
        inst_count(counters ? &counters->remote : 0);
        inst_global(slot, counters);
        return 0;
    }
    leader = current->group_leader;
    if (!leader) {
        inst_global(slot, counters);
        return 0;
    }
    rec = inst_observer_private(leader, vma);
    if (rec) {
        index = inst_claim(rec, slot);
        if (index < INST_RECORD_SLOTS) {
            inst_add(&rec->epoch[index & (INST_RECORD_SLOTS - 1)]);
            inst_count(counters ? &counters->local_bumps : 0);
            return 0;
        }
        if (inst_set_flags(rec, INST_RECORD_OVERFLOW))
            return 0;
        inst_global(slot, counters);
        return 0;
    }
    /* Pre-attachment sharers carry no SHARED_MM mark: marking happens on
     * forks observed after attachment. Localize only when the single
     * mm_users read above returned 1; any other count globalizes.
     * Ownership proof. mm_users counts every user task with task->mm ==
     * this mm (exactly one reference each, taken at fork, dropped in
     * exit_mm) plus transient kernel mmget holders, who only inflate the
     * count. The PF_KTHREAD check above proved current is a user task and
     * the current_mm check proved current is one of those users; current
     * cannot exit while it runs this hook — so an observed 1 is current's
     * own reference, and no other user-task reference exists at the
     * instant of the read:
     * - Zombies and exiting tasks: a task past exit_mm holds no reference
     *   and can never mutate or stamp again (it has no mm); a task still
     *   before exit_mm holds one and would have been counted. The
     *   exit_mm-before-release window (a zombie leader still counted in
     *   nr_threads) cannot mask a live sharer: zombies hold no reference,
     *   and nr_threads is not consulted at all.
     * - Concurrent fork/share: a new mm user can only be created by
     *   clone/fork from an existing user (CLONE_VM shares the caller's
     *   mm). At the read instant the only user is current, which is
     *   executing this hook rather than a clone — so no new user can
     *   appear before the mutation is decided. Preemption changes nothing:
     *   a new user still needs a clone from an existing user, and the only
     *   one is current. A clone that completed before the read is already
     *   counted (and a post-attachment CLONE_VM non-thread child is
     *   SHARED_MM-marked, or noted, anyway); a thread created after the
     *   read shares this same leader record and sees the bump.
     * - Kthread borrow (kthread_use_mm/use_mm) takes an mm_count
     *   reference, never mm_users — but it DOES set the borrower's
     *   task->mm to the borrowed mm, so a borrower passes the
     *   current-mm check while the sole mm_users reference belongs to
     *   another group. (The old "borrowers have task->mm == NULL"
     *   premise was false.) Borrowers are kernel threads, so the
     *   PF_KTHREAD check above globalizes them — and any task whose
     *   flags cannot be read — before the count is consulted. A
     *   borrower's mutation therefore always lands in the global
     *   epoch, never in a user record and never in a stamp. Only user
     *   tasks with task->mm == mm can reach this point, and each of
     *   those holds one mm_users.
     * - Transient mmget (mmget_not_zero, e.g. a concurrent /proc
     *   reader): such references CAN appear asynchronously after the
     *   read — the old "no async references" assumption was false —
     *   but they change nothing. A bare mmget holder runs no hook in
     *   this mm's context and takes no stamp, so it can neither
     *   execute a localizable mutation nor witness one. Only tasks
     *   that mutate through this mm matter — users (only current, at
     *   the read instant) and borrowers (excluded above) — while
     *   remote zappers take the remote path. A transient holder
     *   present AT the read only inflates the count into a spurious
     *   (conservative) globalization.
     * So the mutation is observable only within current's thread group —
     * single live thread, no external sharer — and the group-leader record
     * is complete. There is no second read to race: one atomic count, one
     * decision. Cost: multi-threaded processes and transient mmget holders
     * (a concurrent /proc reader) globalize spuriously — conservative, and
     * the fork mark below stays as defense in depth. */
    if (users != 1) {
        inst_count(counters ? &counters->shared : 0);
        inst_global(slot, counters);
        return 0;
    }
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 1 /* F_CREATE */);
    if (!rec) {
        inst_count(counters ? &counters->storage_null : 0);
        inst_global(slot, counters);
        return 0;
    }
    if (inst_is_sharer(leader, rec)) {
        /* A CLONE_VM sharer: its mm is another process's too. */
        inst_count(counters ? &counters->shared : 0);
        inst_global(slot, counters);
        return 0;
    }
    index = inst_claim(rec, slot);
    if (index >= INST_RECORD_SLOTS) {
        inst_count(counters ? &counters->overflow : 0);
        if (!inst_set_flags(rec, INST_RECORD_OVERFLOW))
            inst_fault(counters);
        inst_global(slot, counters);
        return 0;
    }
    inst_add(&rec->epoch[index & (INST_RECORD_SLOTS - 1)]);
    inst_count(counters ? &counters->local_bumps : 0);
    return 0;
}

INST_SEC("fentry/uprobe_mmap")
int p11_inst_vma_map(u64 *ctx)
{
    return inst_note_vma(ctx[0], 1);
}

INST_SEC("fentry/uprobe_munmap")
int p11_inst_vma_unmap(u64 *ctx)
{
    return inst_note_vma(ctx[0], 0);
}

/* copy_vma(struct vm_area_struct **vmap, addr, len, pgoff, bool *need_rmap_locks)
 * returns the new VMA (same vm_file, same vm_mm), or NULL when nothing was
 * created. The kernel admits no pointer-to-pointer fentry argument, so this
 * is an fexit on the return slot (ctx[5]); it still runs under mremap's mmap
 * write lock, before any locked maps reader can see the move. This slot is
 * right only for the 5-argument shape: longer prototypes verify fine (the
 * slot exists) but hand an argument to the VMA reader instead of the
 * return, so the resolver selects this program only for the exact
 * 5-argument BTF shape, the ret-based program below for the exact
 * 6/7-argument shapes, and refuses the hooks on anything else. */
INST_SEC("fexit/copy_vma")
int p11_inst_vma_copy(u64 *ctx)
{
    return inst_note_vma(ctx[5], 0);
}

/* copy_vma on 6/7-argument kernels: the stable backports of 838bb60dc215
 * append keep_source, 7.3 adds anon_pgoff too, and the fexit return slot
 * moves with the arity (ctx[6], ctx[7]). bpf_get_func_ret reads the
 * returned new VMA on any arity. Same note as the legacy hook above; a
 * separate program so the legacy bytes never move. A nonzero helper
 * return (only a wrong attach type) is a fault, never a silent no-op. */
INST_SEC("fexit/copy_vma")
int p11_inst_vma_retcopy(u64 *ctx)
{
    u64 ret = 0;
    if (inst_get_func_ret(ctx, &ret) != 0) {
        inst_fault(inst_counters());
        return 0;
    }
    return inst_note_vma(ret, 0);
}

static INST_INLINE int inst_note_sharer(struct task_struct___p11inst *child)
{
    u64 *count = inst_note_count();
    u64 started = 0;
    int tgid = 0;

    if (!count || INST_READ(tgid, child->tgid) || INST_READ(started, child->start_boottime))
        return 0;
    inst_add(count);
    if (!inst_map_update(&UNMARKED_SHARER, &tgid, &started, 0 /* BPF_ANY */))
        return 1;
    __sync_fetch_and_add(count, -1ULL);
    return 0;
}

/* Fork: a CLONE_VM child that is not a thread shares its parent's mm, so
 * its own mutations must not be localized to its record. A non-exported
 * noinline subprogram of the typed task_newtask root: bpf-linker internalizes
 * it, so the verifier checks it in the caller's context (the child stays a
 * trusted task) while the root's own lowering stays separate.
 *
 * The record can fail in ordinary use: before Linux 7.0 the kernel refuses to
 * create task storage while another task on the same CPU is interrupted inside
 * a storage call, which full preemption allows; a retry here cannot outlast
 * that task. UNMARKED_SHARER, an ordinary map, then keeps the mark. Without
 * either the fault generation rises: never an unmarked sharer silently. */
__attribute__((noinline)) u32 p11_instance_fork(struct task_struct *child, u64 clone_flags)
{
    struct instance_record init;
    struct instance_record *rec;

    if (!(clone_flags & INST_CLONE_VM) || (clone_flags & INST_CLONE_THREAD))
        return 0;
#pragma unroll
    for (int i = 0; i < INST_RECORD_SLOTS; i++) {
        INST_PUT(init.slot_plus1[i], 0);
        INST_PUT(init.epoch[i], 0);
    }
    INST_PUT(init.exec_attach_gen, 0);
    INST_PUT(init.journal_bootstrap, 0);
    INST_PUT(init.flags, INST_RECORD_SHARED_MM);
    rec = child ? inst_storage_get(&PROC_EPOCH, child, &init, 1) : 0;
    if (rec && inst_set_flags(rec, INST_RECORD_SHARED_MM))
        return 1;
    if (child && inst_note_sharer((struct task_struct___p11inst *)child))
        return 0;
    /* An unmarked sharer would localize mutations of another process's
     * mm to its own record for the rest of its life: no later epoch can
     * repair that, so routing is disabled for the capture. */
    inst_sticky(INST_STICKY_FORK_UNMARKED);
    inst_fault(inst_counters());
    return 0;
}

/* Exec: a new mm. Clear SHARED_MM and its note (a vfork child that exec'd owns
 * its own mm again) and OBSERVER (a new program), and stamp the attach
 * generation for Stage B bootstrap. Never creates a record: absent means
 * epoch 0. */
__attribute__((noinline)) u32 p11_instance_exec(void)
{
    struct task_struct___p11inst *current = inst_current_task();
    struct task_struct___p11inst *leader;
    struct instance_record *rec;
    u32 key = INST_GEN_ATTACH;
    u64 *attach;

    inst_drop_note();
    if (!current)
        return 0;
    leader = current->group_leader;
    if (!leader)
        return 0;
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 0);
    if (!rec)
        return 0;
#pragma unroll
    for (int i = 0; i < INST_CAS_TRIES; i++) {
        u64 seen = *(volatile u64 *)&rec->flags;
        if (!(seen & (INST_RECORD_SHARED_MM | INST_RECORD_OBSERVER)))
            break;
        if (__sync_val_compare_and_swap(&rec->flags, seen,
                                        seen & ~(INST_RECORD_SHARED_MM | INST_RECORD_OBSERVER)) == seen)
            break;
    }
    attach = inst_map_lookup(&INSTANCE_GEN, &key);
    if (attach)
        *(volatile u64 *)&rec->exec_attach_gen = *(volatile u64 *)attach;
    return 1;
}

/* The end of a thread. The last one takes the process's note away: before this
 * hook the kernel has counted it out of `live`, so nothing of the program runs
 * any more. A leader can end before its threads, whose calls still need it. */
__attribute__((noinline)) u32 p11_instance_exit(void)
{
    struct task_struct___p11inst *current = inst_current_task();
    struct signal_struct___p11inst *signal = 0;
    u64 *count = inst_note_count();
    int live = 1;

    if (!count || !*(volatile u64 *)count || !current || INST_READ(signal, current->signal) ||
        !signal || INST_READ(live, signal->live.counter) || live)
        return 0;
    return inst_drop_note();
}

/* Exit summary: a no-create read of the leader record for the kind-7 exit
 * record, mirroring p11_instance_exec's lookup. Copies the eight slot+1
 * cells and ORs the record flags into the caller's word; an absent record
 * contributes at most the noted SHARED_MM, a missing task/leader or null out
 * nothing, and all three return 0.
 * Reads kernel VMA/file/mm metadata only, like every hook in this unit. */
__attribute__((noinline)) u32 p11_instance_exit_summary(struct instance_exit_summary *out)
{
    struct task_struct___p11inst *current;
    struct task_struct___p11inst *leader;
    struct instance_record *rec;

    if (!out)
        return 0;
#pragma unroll
    for (int i = 0; i < INST_RECORD_SLOTS; i++)
        out->slot_plus1[i] = 0;
    current = inst_current_task();
    if (!current)
        return 0;
    leader = current->group_leader;
    if (!leader)
        return 0;
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 0);
    if (inst_is_sharer(leader, rec))
        out->flags |= INST_RECORD_SHARED_MM;
    if (!rec)
        return 0;
#pragma unroll
    for (int i = 0; i < INST_RECORD_SLOTS; i++)
        out->slot_plus1[i] = *(volatile u64 *)&rec->slot_plus1[i];
    out->flags |= *(volatile u64 *)&rec->flags;
    return 1;
}

#ifdef P11SCOPE_JOURNAL_MARKER
/* Exec-ID read for the birth marker: the established volatile CO-RE
 * deref (image_identity.c). The host harness counts reads through
 * this seam to prove the gap path never reads one. */
#ifndef INST_MARKER_EXEC_ID
#define INST_MARKER_EXEC_ID(leader) (*(volatile u64 *)&(leader)->self_exec_id)
#endif
#endif

#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
/* Sticky failure latch: `failed` is only ever 0->1, so an exchange trips
 * it exactly once and never needs a retry. */
static INST_INLINE void marker_latch(struct journal_admission_control *ctl)
{
    if (!ctl)
        return;
    __sync_lock_test_and_set(&ctl->failed, 1);
}
#endif

#ifdef P11SCOPE_JOURNAL_MARKER
/* I4 PID-scope birth identity: PID scope admits the exec hook by tgid
 * number, which a later process can reuse. Under PID scope (`pid_scope_tgid`
 * nonzero) the marker births only the scope target itself: its
 * thread-group leader's kernel start time in USER_HZ ticks
 * (start_boottime / 10000000, the /proc/PID/stat field 22 userspace
 * published into PID_START_TICK) must equal the published witness. Exec
 * keeps it and de_thread exchanges it to the surviving leader, so the
 * target's own exec matches, while a process that reused the number
 * (born later, in another tick) does not. Cgroup and system scopes pass
 * 0 and are unchanged. A missing entry, an unreadable task or a mismatch
 * refuses without a latch, a charge or an exec-ID read: that process is
 * simply never born. In-kernel comparison only; never exported. */
static INST_INLINE u32 marker_pid_witness_matches(struct task_struct___p11inst *current,
                                                  u32 pid_scope_tgid)
{
    struct task_struct___p11inst *leader;
    u64 *expected;

    if (!pid_scope_tgid)
        return 1;
    expected = inst_map_lookup(&PID_START_TICK, &pid_scope_tgid);
    if (!expected || !current)
        return 0;
    leader = current->group_leader;
    if (!leader)
        return 0;
    return *(volatile u64 *)&leader->start_boottime / 10000000ULL == *(volatile u64 *)expected;
}

/* H8-D post-attach birth marker, exec half (Detailed/journal):
 * publish READY(self_exec_id) after closure on the leader row.
 * p11_instance_exec stays unchanged and runs first; this only marks.
 * `pid_scope_tgid` is the PID scope target's tgid, 0 under cgroup and
 * system scope (see marker_pid_witness_matches).
 * Returns 1 when the marker is READY for this exec, 0 when gated (a
 * PID-scope witness mismatch included), sticky-DIRTY, latched, or left
 * rowless by a task-storage NULL.
 * Failures latch the control row and never raise the fault: no
 * provider body runs at the exec root, and a fault there would wreck
 * S1 continuity for the whole session. A storage NULL is not a
 * failure: no row means no READY, which can never birth. */
__attribute__((noinline)) u32 p11_instance_exec_birth(u32 pid_scope_tgid)
{
    struct task_struct___p11inst *current = inst_current_task();
    struct task_struct___p11inst *leader;
    struct instance_record *rec;
    struct journal_admission_control *ctl;
    u32 key = INST_GEN_ATTACH;
    u32 ctl_key = 0;
    u64 *attach;
    u64 gen;
    u64 word;
    u64 exec;
    int reserved = 0;

    attach = inst_map_lookup(&INSTANCE_GEN, &key);
    if (!attach)
        return 0;
    gen = *(volatile u64 *)attach;
    if (!gen)
        return 0;
    ctl = inst_map_lookup(&JOURNAL_MARKER_CTL, &ctl_key);
    if (!ctl)
        return 0;
    if (*(volatile u64 *)&ctl->failed != 0)
        return 0;
    /* After the generation and control gates, before any write. */
    if (!marker_pid_witness_matches(current, pid_scope_tgid))
        return 0;
    if (!current)
        goto latch;
    leader = current->group_leader;
    if (!leader || leader != current)
        goto latch;
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 0);
    if (!rec) {
        if (!p11_journal_marker_reserve(ctl))
            return 0;
        rec = inst_storage_get(&PROC_EPOCH, leader, 0, 1);
        if (!rec) {
            /* A task-storage NULL (spurious 5.15 busy or a real
             * failure) means no row, hence no READY and no birth:
             * return with no latch, no refund and no fault, and
             * without touching the storage-null continuity count. */
            return 0;
        }
        /* A CREATE after a spurious lookup NULL may return an
         * existing row: the checks below apply to it with the
         * reservation held, so it is never charged again. */
        reserved = 1;
    }
    if (*(volatile u64 *)&rec->flags & INST_RECORD_SHARED_MM)
        goto latch;
    word = *(volatile u64 *)&rec->journal_bootstrap;
    if (word == P11_JOURNAL_MARKER_UNPUBLISHED) {
        if (!reserved && !p11_journal_marker_reserve(ctl))
            return 0;
    } else if (word == P11_JOURNAL_MARKER_DIRTY) {
        return 0;
    } else if ((word & P11_JOURNAL_MARKER_STATE_MASK) != P11_JOURNAL_MARKER_READY_STATE) {
        goto latch;
    }
    /* READY(old): republish below without charging. */
    exec = INST_MARKER_EXEC_ID(leader);
    if (exec >= (1ULL << 62))
        goto latch;
    *(volatile u64 *)&rec->exec_attach_gen = gen;
    if (p11_journal_marker_publish(rec, exec))
        return 1;
    word = *(volatile u64 *)&rec->journal_bootstrap;
    if (word == P11_JOURNAL_MARKER_DIRTY)
        return 0;
latch:
    marker_latch(ctl);
    return 0;
}
#endif

#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
/* H8-D scope gap (Detailed and journal): a watched call refused for
 * scope or ABI dirties the leader's marker, so a later exec cannot
 * claim the uncaptured prefix as born. Reads no argument, user memory, path,
 * name, or exec ID. Returns 1 when the row is DIRTY at return
 * (marked, or already), 0 when gated, latched, or failed. Gap
 * failures latch and fault; later gaps no-op on the latch without
 * faulting again. */
__attribute__((noinline)) u32 p11_instance_scope_gap(void)
{
    struct task_struct___p11inst *current = inst_current_task();
    struct task_struct___p11inst *leader;
    struct instance_record *rec;
    struct journal_admission_control *ctl;
    u32 key = INST_GEN_ATTACH;
    u32 ctl_key = 0;
    u64 *attach;
    u64 gen;
    u64 word;

    attach = inst_map_lookup(&INSTANCE_GEN, &key);
    if (!attach)
        return 0;
    gen = *(volatile u64 *)attach;
    if (!gen)
        return 0;
    ctl = inst_map_lookup(&JOURNAL_MARKER_CTL, &ctl_key);
    if (!ctl)
        return 0;
    if (*(volatile u64 *)&ctl->failed != 0)
        return 0;
    if (!current)
        goto latch_fault;
    leader = current->group_leader;
    if (!leader)
        goto latch_fault;
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 0);
    if (rec) {
        word = *(volatile u64 *)&rec->journal_bootstrap;
        if (word == P11_JOURNAL_MARKER_DIRTY)
            return 1;
        if (word == P11_JOURNAL_MARKER_UNPUBLISHED && !p11_journal_marker_reserve(ctl)) {
            /* The latch is set; the gap below still marks. */
        }
        p11_journal_marker_dirty(rec);
        return 1;
    }
    if (!p11_journal_marker_reserve(ctl)) {
        inst_fault(inst_counters());
        return 0;
    }
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 1);
    if (!rec)
        goto latch_fault;
    p11_journal_marker_dirty(rec);
    return 1;
latch_fault:
    marker_latch(ctl);
    inst_fault(inst_counters());
    return 0;
}
#endif

/* The continuity stamp for the caller of endpoint `endpoint_slot`; reads
 * only map cells and the caller's record, except that it stores a mark that
 * the fork could only note. Inlined into the two helpers so no call chain grows
 * below the probes' frames. */
static INST_INLINE u32 inst_stamp(u32 endpoint_slot, struct instance_stamp *out)
{
    struct task_struct___p11inst *current;
    struct task_struct___p11inst *leader;
    struct instance_record *rec;
    u32 key = INST_GEN_FAULT;
    u32 *file;
    u64 *cell;
    u32 slot;
    u32 want;
    u64 flags;

    if (!out)
        return 0;
    INST_PUT(out->epoch, 0);
    INST_PUT(out->global, 0);
    INST_PUT(out->fault, 0);
    INST_PUT(out->file_slot_plus1, 0);
    INST_PUT(out->flags, INST_STAMP_VALID);
    if (endpoint_slot >= P11SCOPE_INSTANCE_SLOT_BOUND) {
        out->flags |= INST_STAMP_NO_FILE;
        return 1;
    }
    file = inst_map_lookup(&SLOT_FILE, &endpoint_slot);
    if (!file) {
        out->flags |= INST_STAMP_NO_FILE;
        return 1;
    }
    want = *(volatile u32 *)file;
    if (want == 0 || want > INST_FILE_SLOTS) {
        out->flags |= INST_STAMP_NO_FILE;
        return 1;
    }
    slot = want - 1;
    out->file_slot_plus1 = (u16)want;
    cell = inst_map_lookup(&INSTANCE_GEN, &key);
    if (cell)
        out->fault = (u32) * (volatile u64 *)cell;
    else
        out->flags |= INST_STAMP_LOCAL_FAULT;
    cell = inst_map_lookup(&G_EPOCH, &slot);
    if (cell)
        out->global = (u32) * (volatile u64 *)cell;
    else
        out->flags |= INST_STAMP_LOCAL_FAULT;
    current = inst_current_task();
    if (!current) {
        out->flags |= INST_STAMP_NO_TASK;
        return 1;
    }
    leader = current->group_leader;
    if (!leader) {
        out->flags |= INST_STAMP_NO_TASK;
        return 1;
    }
    rec = inst_storage_get(&PROC_EPOCH, leader, 0, 0);
    if (inst_is_sharer(leader, rec)) {
        /* The stamp says so whatever the record holds. The record gets the
         * mark too, for a scan of this process; if that fails, the next call
         * tries again. */
        out->flags |= INST_STAMP_SHARED_MM;
        if (!rec)
            rec = inst_storage_get(&PROC_EPOCH, leader, 0, 1 /* F_CREATE */);
        if (rec)
            inst_set_flags(rec, INST_RECORD_SHARED_MM);
    }
    if (!rec)
        return 1; /* never mutated a watched file: local epoch 0 */
    flags = *(volatile u64 *)&rec->flags & INST_RECORD_FLAG_MASK;
    out->flags |= (u16)flags;
#pragma unroll
    for (u32 i = 0; i < INST_RECORD_SLOTS; i++) {
        if (*(volatile u64 *)&rec->slot_plus1[i] == want) {
            out->epoch = (u32) * (volatile u64 *)&rec->epoch[i];
            break;
        }
    }
    return 1;
}

static INST_INLINE void inst_copy_key(struct instance_start_key *dst,
                                      const struct instance_start_key *src)
{
    INST_PUT(dst->pid_tgid, src->pid_tgid);
    INST_PUT(dst->slot, src->slot);
    INST_PUT(dst->pad, src->pad);
}

/* Entry half: record the private probed address and the entry stamp under
 * the call's START key (whose `slot` is the endpoint slot). A failed update
 * deletes any stale entry for the key, so the return sees absence. */
__attribute__((noinline)) u32 p11_instance_entry(const struct instance_start_key *key, u64 ip,
                                               u64 cookie, u64 exec_id)
{
    if (!key)
        return 0;
    /* Gate scratch expires before either own-stack map key or stamp starts.
     * The original caller key remains immutable throughout this invocation. */
    u32 image_ready = p11_image_entry(key->pid_tgid >> 32, cookie, exec_id);
    struct instance_start_key k;
    /* A global function's pointer argument is generic memory; 5.15 map
     * helpers take keys only from the stack (or a map value). */
    inst_copy_key(&k, key);
    if (!image_ready) {
        inst_map_delete(&INSTANCE_START, &k);
        return 0;
    }
    struct instance_entry entry;
    entry.entry_ip = ip;
    inst_stamp(k.slot, &entry.entry_stamp);
    if (inst_map_update(&INSTANCE_START, &k, &entry, 0 /* BPF_ANY */)) {
        inst_map_delete(&INSTANCE_START, &k);
        return 0;
    }
    return 1;
}

/* Return half: fill the reserved record's private tail completely (every
 * byte, on every path), consuming the call's INSTANCE_START entry. */
__attribute__((noinline)) u32 p11_instance_return(const struct instance_start_key *key,
                                                  struct instance_continuity *out)
{
    struct instance_start_key k;
    struct instance_entry *entry;

    if (!out)
        return 0;
    INST_PUT(out->entry_ip, 0);
    INST_PUT(out->entry_stamp.epoch, 0);
    INST_PUT(out->entry_stamp.global, 0);
    INST_PUT(out->entry_stamp.fault, 0);
    INST_PUT(out->entry_stamp.file_slot_plus1, 0);
    INST_PUT(out->entry_stamp.flags, 0);
    if (!key) {
        inst_stamp(P11SCOPE_INSTANCE_SLOT_BOUND, &out->return_stamp);
        return 0;
    }
    inst_copy_key(&k, key);
    inst_stamp(k.slot, &out->return_stamp);
    entry = inst_map_lookup(&INSTANCE_START, &k);
    if (!entry)
        return 0;
    out->entry_ip = entry->entry_ip;
    out->entry_stamp.epoch = entry->entry_stamp.epoch;
    out->entry_stamp.global = entry->entry_stamp.global;
    out->entry_stamp.fault = entry->entry_stamp.fault;
    out->entry_stamp.file_slot_plus1 = entry->entry_stamp.file_slot_plus1;
    out->entry_stamp.flags = entry->entry_stamp.flags;
    inst_map_delete(&INSTANCE_START, &k);
    return 1;
}

/* H7 slice B object custody: the narrow fault leaf. Probe roots call it
 * sequentially after an owner/custody failure; it advances the existing
 * checked fault cell without inventing a counter. Never nested inside an
 * owner helper. */
__attribute__((noinline)) void p11_object_fault(void)
{
    inst_fault(inst_counters());
}
