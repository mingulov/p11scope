/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Denis Mingulov */
/* Host regression harness for the real birth wrapper and instance epoch hooks.
 * Every external helper is scripted; every assertion is on production code.
 * Include the wrapper before the scripted epoch CAS: stop-gate atomics stay real. */
#include "image_identity_fork.c"
#include <assert.h>
#include <stdio.h>
#include <string.h>

#define P11SCOPE_INSTANCE_HOST_TEST 1
/* Scripted compare-exchange: the next `cas_lose` rounds are lost races. */
static int cas_lose;
static unsigned long long cas_calls;
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
#include "journal_marker.h"
static unsigned exec_id_reads;
#endif
#ifdef P11SCOPE_JOURNAL_MARKER
/* The birth marker counts exec-ID reads through the production seam:
 * the gap path must never read one. */
#define INST_MARKER_EXEC_ID(leader) (exec_id_reads++, (leader)->self_exec_id)
/* A scripted scope gap landing between the birth's gen store and its
 * publication CAS: the victim cell is dirtied, so our compare fails. */
static int dirty_interleave_armed;
static unsigned long long *dirty_interleave_cell;
#endif
#define __sync_val_compare_and_swap(cell, old, replacement) \
    test_cas((unsigned long long *)(cell), (old), (replacement))
static unsigned long long test_cas(unsigned long long *cell, unsigned long long old,
                                   unsigned long long replacement)
{
    unsigned long long seen = *cell;
    cas_calls++;
#ifdef P11SCOPE_JOURNAL_MARKER
    if (dirty_interleave_armed && cell == dirty_interleave_cell) {
        dirty_interleave_armed = 0;
        *cell = P11_JOURNAL_MARKER_DIRTY;
        return old + 1;
    }
#endif
    if (cas_lose > 0) {
        cas_lose--;
        return seen + 1 == old ? seen + 2 : seen + 1; /* never `old` */
    }
    if (seen == old)
        *cell = replacement;
    return seen;
}
static int field_missing;
#include "instance_epoch.c"
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
/* The real marker leaves over a host control cell served by the
 * scripted lookup below; the BPF map definition stays out. */
#define P11SCOPE_JOURNAL_MARKER_NO_MAPS
#include "journal_marker.c"
unsigned char JOURNAL_MARKER_CTL;
static struct journal_admission_control marker_ctl_cell;
static int marker_ctl_missing;
#endif
#ifdef P11SCOPE_JOURNAL_MARKER
/* The PID-scope witness map: one scripted entry, every lookup counted. */
unsigned char PID_START_TICK;
static u32 pid_start_key = 77;
static u64 pid_start_tick;
static int pid_start_present;
static unsigned pid_start_lookups;
#endif

/* The image-continuity unit's result at the authentic entry boundary.
 * The epoch unit must withhold and erase stamps when this authority refuses. */
static int image_entry_ok = 1;
static u64 pid_tgid = (77ULL << 32) | 78;
u32 p11_image_entry(u64 tgid, u64 cookie, u64 exec_id)
{
    assert(tgid == pid_tgid >> 32 && cookie == 1 && exec_id == 0);
    return image_entry_ok;
}

/* F5: small-state must shrink INSTANCE_START (LRU-eviction injection);
 * the default capacity is unchanged. */
#ifdef P11SCOPE_SMALL_STATE_MAPS
_Static_assert(INST_START_ENTRIES == 1, "small-state INSTANCE_START capacity");
#else
_Static_assert(INST_START_ENTRIES == 16384, "default INSTANCE_START capacity");
#endif

static u32 watched_slot = 5;
static int watched_present = 1;
static struct instance_file_key watched_key = { 0x00800025, 4242 };
static u32 slot_file[P11SCOPE_INSTANCE_SLOT_BOUND];
static u64 g_epoch[INST_FILE_SLOTS];
static int g_epoch_missing;
static u64 gen[INST_GEN_CELLS];
static int gen_missing;
static struct instance_calib calib;
static struct instance_counters counters;
static struct instance_record records[4];
static int record_present[4];
static int storage_fail;
static int storage_lookup_fail_once;
static int storage_creates;
static int read_fail_at = -1;
static int reads;
unsigned char STOP_GATE;
static u64 stop_gate_cell;
static int root_calls;
static int scope_calls;
static int identity_calls;
static int emit_calls;

static struct super_block___p11inst sb = { 0x00800025 };
static struct inode___p11inst inode = { 4242, &sb };
static struct inode___p11inst other_inode = { 9999, &sb };
static struct file___p11inst file = { &inode };
static struct file___p11inst other_file = { &other_inode };
static struct mm_struct___p11inst mm = { { 1 } };
static struct mm_struct___p11inst other_mm = { { 1 } };
static struct signal_struct___p11inst alive;
static struct task_struct___p11inst leader;
static struct task_struct___p11inst thread = { .mm = &mm, .group_leader = &leader, .flags = 0 };
static struct task_struct___p11inst child;
static struct task_struct___p11inst borrower;
static struct task_struct___p11inst *current_task = &thread;
static struct vm_area_struct___p11inst vma = { 0x7f0000001000UL, &mm, &file, 0 };
static struct vm_area_struct___p11inst other_vma = { 0x7f0000009000UL, &mm, &other_file, 0 };

static struct instance_start_key start_keys[4];
static struct instance_entry start_values[4];
static int start_used[4];
static int start_update_fail;
static int start_deletes;
/* UNMARKED_SHARER with room for one note. */
static u32 note_key;
static u64 note_value;
static int note_present;
static int note_full;
static unsigned note_lookups;
static u64 notes;
static int notes_missing;

u32 p11_root_propagate_thread(struct task_struct *forked, u64 clone_flags)
{
    assert(forked == (struct task_struct *)&child);
    assert(clone_flags == 0 || clone_flags == INST_CLONE_VM ||
           clone_flags == (INST_CLONE_VM | INST_CLONE_THREAD));
    assert(stop_gate_cell == 1 && !scope_calls);
    root_calls++;
    return 0;
}

u32 p11_link_fork_allowed(void)
{
    assert(stop_gate_cell == 1);
    scope_calls++;
    return 0;
}

static struct task_struct *birth_current_task(void)
{
    identity_calls++;
    return 0;
}

u32 p11_link_task_identity(struct task_struct *value, struct image_identity *out)
{
    (void)value;
    (void)out;
    identity_calls++;
    return COOKIE_STATUS_BAD_TASK;
}

u32 p11_link_emit_fork(u32 child_tgid, u64 clone_flags,
                       const struct image_identity *parent_identity,
                       const struct image_identity *child_identity)
{
    (void)child_tgid;
    (void)clone_flags;
    (void)parent_identity;
    (void)child_identity;
    emit_calls++;
    return 0;
}

static long update(void *map, const void *key, const void *value, u64 flags)
{
    if (map == &UNMARKED_SHARER) {
        assert(flags == 0);
        assert(notes && "counted before it is written");
        if (note_full)
            return -7;
        memcpy(&note_key, key, sizeof(note_key));
        memcpy(&note_value, value, sizeof(note_value));
        note_present = 1;
        return 0;
    }
    assert(map == &INSTANCE_START && flags == 0);
    if (start_update_fail)
        return -12;
    int slot = -1;
    for (int i = 0; i < 4; i++)
        if (start_used[i] && !memcmp(&start_keys[i], key, sizeof(start_keys[i])))
            slot = i;
    for (int i = 0; slot < 0 && i < 4; i++)
        if (!start_used[i])
            slot = i;
    assert(slot >= 0);
    start_used[slot] = 1;
    memcpy(&start_keys[slot], key, sizeof(start_keys[slot]));
    memcpy(&start_values[slot], value, sizeof(start_values[slot]));
    return 0;
}

static long delete(void *map, const void *key)
{
    if (map == &UNMARKED_SHARER) {
        if (!note_present || note_key != *(const u32 *)key)
            return -2;
        note_present = 0;
        return 0;
    }
    assert(map == &INSTANCE_START);
    start_deletes++;
    for (int i = 0; i < 4; i++)
        if (start_used[i] && !memcmp(&start_keys[i], key, sizeof(start_keys[i]))) {
            start_used[i] = 0;
            return 0;
        }
    return -2;
}

static void *lookup(void *map, const void *key)
{
    u32 index = *(const u32 *)key;
    if (map == &STOP_GATE) {
        assert(index == 0);
        return &stop_gate_cell;
    }
    if (map == &WATCHED_FILES) {
        const struct instance_file_key *k = key;
        return watched_present && k->dev == watched_key.dev && k->ino == watched_key.ino
                   ? &watched_slot : 0;
    }
    if (map == &SLOT_FILE)
        return index < P11SCOPE_INSTANCE_SLOT_BOUND ? &slot_file[index] : 0;
    if (map == &UNMARKED_SHARER) {
        note_lookups++;
        return note_present && index == note_key ? &note_value : 0;
    }
    if (map == &SHARER_NOTES)
        return !notes_missing && index == 0 ? &notes : 0;
    if (map == &G_EPOCH)
        return !g_epoch_missing && index < INST_FILE_SLOTS ? &g_epoch[index] : 0;
    if (map == &INSTANCE_GEN)
        return !gen_missing && index < INST_GEN_CELLS ? &gen[index] : 0;
    if (map == &INSTANCE_CALIB)
        return index == 0 ? &calib : 0;
    if (map == &INSTANCE_COUNT)
        return index == 0 ? &counters : 0;
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
    if (map == &JOURNAL_MARKER_CTL)
        return !marker_ctl_missing && index == 0 ? &marker_ctl_cell : 0;
#endif
#ifdef P11SCOPE_JOURNAL_MARKER
    if (map == &PID_START_TICK) {
        pid_start_lookups++;
        return pid_start_present && index == pid_start_key ? &pid_start_tick : 0;
    }
#endif
    if (map == &INSTANCE_START) {
        const struct instance_start_key *k = key;
        for (int i = 0; i < 4; i++)
            if (start_used[i] && !memcmp(&start_keys[i], k, sizeof(*k)))
                return &start_values[i];
        return 0;
    }
    assert(!"unexpected map");
    return 0;
}

static int task_index(void *task)
{
    if (task == &leader)
        return 0;
    if (task == &child)
        return 1;
    if (task == &thread)
        return 2;
    if (task == &borrower)
        return 3;
    assert(!"storage on an unexpected task");
    return -1;
}

static struct instance_record *storage(void *map, void *task, void *init, u64 flags)
{
    int index = task_index(task);
    assert(map == &PROC_EPOCH);
    assert(index != 2 && "records live on the group leader only");
    if (!flags && storage_lookup_fail_once) {
        /* A scripted spurious lookup NULL: the later CREATE still
         * returns the existing row. */
        storage_lookup_fail_once = 0;
        return 0;
    }
    if (record_present[index])
        return &records[index];
    if (!flags || storage_fail)
        return 0;
    storage_creates++;
    record_present[index] = 1;
    if (init)
        memcpy(&records[index], init, sizeof(records[index]));
    else
        memset(&records[index], 0, sizeof(records[index]));
    return &records[index];
}

static int interleave_armed;
static long probe(void *dst, u32 size, const void *src)
{
    if (reads++ == read_fail_at) {
        memset(dst, 0, size);
        return -14;
    }
    memcpy(dst, src, size);
    /* A scripted concurrent clone landing after the single mm_users read
     * (index 6): actual users 3->4. There is no second read to race, so
     * the decision made on the observed count must stand. */
    if (interleave_armed && reads == 7) {
        mm.mm_users.counter = 4;
        interleave_armed = 0;
    }
    return 0;
}

static u64 tgid(void) { return pid_tgid; }
static void *task(void) { return current_task; }

/* Scripted bpf_get_func_ret: the ret-based copy hook reads the created
 * VMA through the helper's out-pointer, whatever the arity. */
static u64 func_ret_value;
static unsigned func_ret_calls;
static long func_ret_rc;
static long func_ret(void *ctx, u64 *value)
{
    (void)ctx;
    func_ret_calls++;
    if (func_ret_rc)
        return func_ret_rc; /* the kernel writes nothing on refusal */
    *value = func_ret_value;
    return 0;
}

static void reset(void)
{
    memset(g_epoch, 0, sizeof(g_epoch));
    memset(gen, 0, sizeof(gen));
    memset(&calib, 0, sizeof(calib));
    memset(&counters, 0, sizeof(counters));
    memset(records, 0, sizeof(records));
    memset(record_present, 0, sizeof(record_present));
    memset(slot_file, 0, sizeof(slot_file));
    memset(start_used, 0, sizeof(start_used));
    start_update_fail = 0;
    note_present = note_full = notes_missing = 0;
    note_lookups = 0;
    notes = 0;
    alive.live.counter = 1;
    leader.signal = thread.signal = child.signal = &alive;
    pid_tgid = (77ULL << 32) | 78;
    leader.tgid = thread.tgid = 77;
    child.tgid = 88;
    leader.start_boottime = 0;
    child.start_boottime = 5000;
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
    memset(&marker_ctl_cell, 0, sizeof(marker_ctl_cell));
    marker_ctl_missing = 0;
    exec_id_reads = 0;
#endif
#ifdef P11SCOPE_JOURNAL_MARKER
    dirty_interleave_armed = 0;
    dirty_interleave_cell = 0;
    leader.self_exec_id = 0;
    leader.start_boottime = 0;
    pid_start_tick = 0;
    pid_start_present = 0;
    pid_start_lookups = 0;
#endif
    watched_slot = 5;
    watched_present = 1;
    g_epoch_missing = gen_missing = storage_fail = storage_creates = 0;
    storage_lookup_fail_once = 0;
    cas_lose = 0;
    read_fail_at = -1;
    reads = 0;
    interleave_armed = 0;
    mm.mm_users.counter = 1;
    thread.mm = &mm;
    thread.group_leader = &leader;
    thread.flags = 0;
    leader.flags = 0;
    child.flags = 0;
    child.mm = &mm;
    child.group_leader = &child;
    borrower.mm = 0;
    borrower.group_leader = 0;
    borrower.flags = 0;
    current_task = &thread;
    image_entry_ok = 1;
    stop_gate_cell = 0;
    root_calls = scope_calls = identity_calls = emit_calls = 0;
    func_ret_value = 0;
    func_ret_calls = 0;
    func_ret_rc = 0;
}

static void map_hook(struct vm_area_struct___p11inst *v)
{
    u64 ctx[1] = { (u64)(unsigned long)v };
    assert(p11_inst_vma_map(ctx) == 0);
}

static void unmap_hook(struct vm_area_struct___p11inst *v)
{
    u64 ctx[3] = { (u64)(unsigned long)v, 0, 0 };
    assert(p11_inst_vma_unmap(ctx) == 0);
}

static void copy_hook(struct vm_area_struct___p11inst *created)
{
    /* fexit context: five arguments, then the returned new VMA. */
    u64 ctx[6] = { 0xdead, 1, 2, 3, 4, (u64)(unsigned long)created };
    assert(p11_inst_vma_copy(ctx) == 0);
}

static void copy_ret_hook(struct vm_area_struct___p11inst *created)
{
    /* The ret-based hook ignores every fixed slot: the created VMA
     * arrives through the scripted helper, whatever the arity. */
    u64 ctx[8] = { 0xdead, 1, 2, 3, 4, 5, 6, 7 };
    func_ret_value = (u64)(unsigned long)created;
    assert(p11_inst_vma_retcopy(ctx) == 0);
}

/* The stamp as the return half writes it into a reserved record tail. */
static struct instance_stamp stamp(u32 endpoint)
{
    struct instance_continuity out;
    struct instance_start_key absent = { 0xdeadULL, endpoint, 0 };
    memset(&out, 0xa5, sizeof(out));
    assert(p11_instance_return(&absent, &out) == 0);
    assert(out.entry_ip == 0 && out.entry_stamp.flags == 0 && out.entry_stamp.epoch == 0);
    return out.return_stamp;
}

static void run_as(struct task_struct___p11inst *task, u32 process)
{
    current_task = task;
    pid_tgid = ((u64)process << 32) | process;
}

/* A child that shares memory and whose mark the kernel refused at its fork. */
static void refuse_the_mark(void)
{
    reset();
    slot_file[3] = 6;
    mm.mm_users.counter = 2;
    storage_fail = 1;
    assert(p11_instance_fork((struct task_struct *)&child, INST_CLONE_VM) == 0);
    storage_fail = 0;
    assert(!record_present[1] && !gen[INST_GEN_STICKY] && !gen[INST_GEN_FAULT]);
}

/* Its calls are refused by name whoever its parent is: nothing here tells the
 * hooks of a creator that ended or that made it a sibling (CLONE_PARENT). */
static void check_unmarked_sharer(void)
{
    const u16 refused = INST_STAMP_VALID | INST_STAMP_SHARED_MM;

    refuse_the_mark();
    record_present[0] = 1;
    records[0].slot_plus1[0] = 6;
    records[0].epoch[0] = 4;
    storage_fail = 1;
    run_as(&child, 88);
    assert(stamp(3).flags == refused && !record_present[1]);
    /* The program it shares with goes on, and sees what the child maps. */
    run_as(&thread, 77);
    struct instance_stamp of_program = stamp(3);
    assert(of_program.flags == INST_STAMP_VALID && of_program.epoch == 4);
    run_as(&child, 88);
    map_hook(&vma);
    run_as(&thread, 77);
    assert(stamp(3).global == of_program.global + 1 && !counters.local_bumps);

    /* With storage again the record gets the mark, for a scan. */
    storage_fail = 0;
    run_as(&child, 88);
    assert(stamp(3).flags == refused);
    assert(record_present[1] && records[1].flags == INST_RECORD_SHARED_MM);

    /* A mapping hook makes the record before the first call. */
    refuse_the_mark();
    run_as(&child, 88);
    mm.mm_users.counter = 1;
    map_hook(&vma);
    assert(record_present[1] && !counters.local_bumps && counters.shared == 1);
    assert(stamp(3).flags == refused);

#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
    /* A call outside the scope makes the record before the first call. */
    refuse_the_mark();
    run_as(&child, 88);
    gen[INST_GEN_ATTACH] = 7;
    assert(p11_instance_scope_gap() == 1 && record_present[1]);
    assert(stamp(3).flags == refused);
#endif

    /* A mark lost to other writers is noted as well. */
    reset();
    slot_file[3] = 6;
    record_present[1] = 1;
    cas_lose = INST_CAS_TRIES;
    assert(p11_instance_fork((struct task_struct *)&child, INST_CLONE_VM) == 0);
    assert(!cas_lose && !gen[INST_GEN_STICKY] && !gen[INST_GEN_FAULT]);
    run_as(&child, 88);
    assert(stamp(3).flags == refused);

    /* Its end says so too. */
    struct instance_exit_summary out = { 0 };
    refuse_the_mark();
    run_as(&child, 88);
    assert(p11_instance_exit_summary(&out) == 0 && out.flags == INST_RECORD_SHARED_MM);

    /* An unreadable start time is refused; another process that got the
     * number later is not. */
    read_fail_at = reads;
    assert(stamp(3).flags == refused);
    read_fail_at = -1;
    records[1].flags = 0;
    child.start_boottime++;
    assert(stamp(3).flags == INST_STAMP_VALID);

    /* Nor is the child once it runs a program of its own. */
    refuse_the_mark();
    assert(notes == 1);
    run_as(&child, 88);
    assert(p11_instance_exec() == 0 && !record_present[1]);
    assert(stamp(3).flags == INST_STAMP_VALID && !record_present[1]);
    assert(!note_present && !notes);

    /* A note goes with the last thread: a leader can end before the others,
     * and their calls are still refused. */
    refuse_the_mark();
    run_as(&child, 88);
    assert(p11_instance_exit() == 0 && note_present);
    assert(stamp(3).flags == refused);
    alive.live.counter = 0;
    read_fail_at = reads + 1;
    assert(p11_instance_exit() == 0 && note_present && notes == 1);
    read_fail_at = -1;
    assert(p11_instance_exit() == 1 && !note_present && !notes);
    assert(p11_instance_exit() == 0 && !notes);
    /* Another process's end takes nothing away. */
    refuse_the_mark();
    alive.live.counter = 0;
    assert(p11_instance_exit() == 0 && note_present && notes == 1);

    /* Without a note nobody asks the map, neither at a call nor at a mapping,
     * a program change or an end. */
    reset();
    slot_file[3] = 6;
    alive.live.counter = 0;
    assert(stamp(3).flags == INST_STAMP_VALID);
    map_hook(&vma);
    assert(p11_instance_exec() == 1 && p11_instance_exit() == 0);
    assert(!note_lookups);
    /* If the count cannot be read, the map is asked. */
    notes_missing = 1;
    assert(stamp(3).flags == INST_STAMP_VALID && note_lookups);

    /* No room for the note, or no count of it: the whole capture is refused,
     * by name. */
    for (int missing = 0; missing < 2; missing++) {
        reset();
        storage_fail = note_full = 1;
        notes_missing = missing;
        assert(p11_instance_fork((struct task_struct *)&child, INST_CLONE_VM) == 0);
        assert(gen[INST_GEN_STICKY] == INST_STICKY_FORK_UNMARKED && gen[INST_GEN_FAULT] == 1);
        assert(!notes);
    }
}

static void denied_scope_shared_mm_birth(void)
{
    /* No wrapper task-shape read may follow denied scope. The opaque child
     * pointer still identifies the very same real epoch storage record. */
    u64 ctx[2] = { (u64)(unsigned long)&child, INST_CLONE_VM };
    reset();
    mm.mm_users.counter = 2;
    assert(task_newtask(ctx) == 0);
    assert(root_calls == 1 && scope_calls == 1 && !identity_calls && !emit_calls);
    assert(storage_creates == 1 && record_present[1]);
    assert(records[1].flags == INST_RECORD_SHARED_MM && !stop_gate_cell);
    assert(!gen[INST_GEN_FAULT] && !gen[INST_GEN_STICKY]);

    /* Parent exits: an observed single mm user must not erase the birth's
     * shared-mm history and authorize child-local provider mutations. */
    mm.mm_users.counter = 1;
    current_task = &child;
    map_hook(&vma);
    assert(counters.shared == 1 && counters.global_bumps == 1 && g_epoch[5] == 1);
    assert(!counters.local_bumps && storage_creates == 1);
    for (int i = 0; i < INST_RECORD_SLOTS; i++)
        assert(!records[1].slot_plus1[i] && !records[1].epoch[i]);

    /* Ordinary fork is not a sharer; its sole-user mutation localizes. */
    reset();
    ctx[1] = 0;
    assert(task_newtask(ctx) == 0);
    assert(root_calls == 1 && scope_calls == 1 && !identity_calls && !emit_calls);
    assert(!storage_creates && !record_present[1] && !stop_gate_cell);
    current_task = &child;
    map_hook(&vma);
    assert(counters.local_bumps == 1 && !g_epoch[5] && !counters.shared);
    assert(records[1].slot_plus1[0] == 6 && records[1].epoch[0] == 1);
    assert(!records[1].flags && !gen[INST_GEN_FAULT] && !gen[INST_GEN_STICKY]);

    /* A thread needs no distinct child mark and skips semantic filtering. */
    reset();
    ctx[1] = INST_CLONE_VM | INST_CLONE_THREAD;
    assert(task_newtask(ctx) == 0);
    assert(root_calls == 1 && !scope_calls && !identity_calls && !emit_calls);
    assert(!storage_creates && !record_present[1] && !stop_gate_cell);
    assert(!gen[INST_GEN_FAULT] && !gen[INST_GEN_STICKY]);

    /* The same birth when the kernel refuses the child's storage: the mark
     * is noted beside it and nothing else is refused. */
    reset();
    ctx[1] = INST_CLONE_VM;
    storage_fail = 1;
    assert(task_newtask(ctx) == 0);
    assert(root_calls == 1 && scope_calls == 1 && !identity_calls && !emit_calls);
    assert(!storage_creates && !record_present[1] && !stop_gate_cell);
    assert(!gen[INST_GEN_STICKY] && !gen[INST_GEN_FAULT] && !counters.faults);

    reset();
    record_present[1] = 1;
    cas_lose = INST_CAS_TRIES;
    assert(task_newtask(ctx) == 0);
    assert(root_calls == 1 && scope_calls == 1 && !identity_calls && !emit_calls);
    assert(!records[1].flags && !storage_creates && !stop_gate_cell);
    assert(!gen[INST_GEN_STICKY] && !gen[INST_GEN_FAULT] && !counters.faults && !cas_lose);

    /* The actual stop gate precedes all root/epoch/scope/identity accesses. */
    reset();
    stop_gate_cell = P11_STOP_GATE_STOP;
    assert(task_newtask(ctx) == 0);
    assert(!root_calls && !scope_calls && !identity_calls && !emit_calls);
    assert(!storage_creates && !record_present[1]);
    assert(!gen[INST_GEN_FAULT] && !gen[INST_GEN_STICKY]);
    assert(stop_gate_cell == P11_STOP_GATE_STOP);
}

#ifdef P11SCOPE_JOURNAL_MARKER
/* This test's leader shape: the exec'ing thread is the leader. */
static void birth_ready(void)
{
    current_task = &leader;
}

static void check_exec_birth(void)
{
    /* Closure gate: gen 0 writes nothing, charges nothing, reads no exec ID. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 0;
    leader.self_exec_id = 5;
    assert(p11_instance_exec_birth(0) == 0);
    assert(!storage_creates && !marker_ctl_cell.spent && !marker_ctl_cell.failed);
    assert(!exec_id_reads);
    /* A missing control row cannot latch: nothing is allocated. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    marker_ctl_missing = 1;
    assert(p11_instance_exec_birth(0) == 0);
    assert(!storage_creates && !record_present[0]);
    /* A latched control refuses without spending. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    marker_ctl_cell.failed = 1;
    assert(p11_instance_exec_birth(0) == 0);
    assert(!storage_creates && !marker_ctl_cell.spent);

    /* No row: exactly one CREATE, spent 1, READY(exec), gen stamped. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    assert(p11_instance_exec_birth(0) == 1);
    assert(storage_creates == 1 && record_present[0]);
    assert(marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == ((5ULL << 2) | 2ULL));
    assert(records[0].exec_attach_gen == 7);
    assert(exec_id_reads == 1);

    /* Existing word 0: charge 1, publish. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    assert(p11_instance_exec_birth(0) == 1);
    assert(!storage_creates && marker_ctl_cell.spent == 1);
    assert(records[0].journal_bootstrap == ((5ULL << 2) | 2ULL));
    assert(records[0].exec_attach_gen == 7);

    /* READY(old): republish without charging; same exec twice is idempotent. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    records[0].journal_bootstrap = ((4ULL << 2) | 2ULL);
    assert(p11_instance_exec_birth(0) == 1);
    assert(!marker_ctl_cell.spent);
    assert(records[0].journal_bootstrap == ((5ULL << 2) | 2ULL));
    assert(p11_instance_exec_birth(0) == 1);
    assert(!marker_ctl_cell.spent);
    assert(records[0].journal_bootstrap == ((5ULL << 2) | 2ULL));
    assert(exec_id_reads == 2);

    /* DIRTY: sticks, no latch, no charge, no exec-ID read. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    records[0].journal_bootstrap = P11_JOURNAL_MARKER_DIRTY;
    assert(p11_instance_exec_birth(0) == 0);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);
    assert(!marker_ctl_cell.spent && !marker_ctl_cell.failed);
    assert(!records[0].exec_attach_gen && !exec_id_reads);

    /* Invalid words latch without charging. */
    for (int shape = 0; shape < 2; shape++) {
        reset();
        birth_ready();
        gen[INST_GEN_ATTACH] = 7;
        leader.self_exec_id = 5;
        record_present[0] = 1;
        records[0].journal_bootstrap = (u64)(shape ? 4 : 3);
        assert(p11_instance_exec_birth(0) == 0);
        assert(marker_ctl_cell.failed == 1 && !marker_ctl_cell.spent);
        assert(records[0].journal_bootstrap == (u64)(shape ? 4 : 3));
    }

    /* CREATE NULL: no row, no READY, no latch, no refund, no fault.
     * The storage-null counter (the continuity gate) stays 0. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    storage_fail = 1;
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(!record_present[0] && !gen[INST_GEN_FAULT] && !counters.faults);
    assert(!counters.storage_null && !records[0].journal_bootstrap);
    assert(!records[0].exec_attach_gen && !exec_id_reads);

    /* A lookup NULL followed by a CREATE that returns an existing
     * READY row: republish with no second charge. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    records[0].journal_bootstrap = ((4ULL << 2) | 2ULL);
    storage_lookup_fail_once = 1;
    assert(p11_instance_exec_birth(0) == 1);
    assert(!storage_lookup_fail_once && !storage_creates);
    assert(marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == ((5ULL << 2) | 2ULL));
    assert(records[0].exec_attach_gen == 7);

    /* The same spurious lookup NULL on a DIRTY row: the word rules
     * apply, so it stays DIRTY with no exec-ID read and no store. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    records[0].journal_bootstrap = P11_JOURNAL_MARKER_DIRTY;
    storage_lookup_fail_once = 1;
    assert(p11_instance_exec_birth(0) == 0);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);
    assert(marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(!records[0].exec_attach_gen && !exec_id_reads);

    /* A CREATE-returned row with SHARED_MM set: no READY, latch. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    records[0].flags = INST_RECORD_SHARED_MM;
    storage_lookup_fail_once = 1;
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.failed == 1 && marker_ctl_cell.spent == 1);
    assert(!records[0].journal_bootstrap && !records[0].exec_attach_gen);
    assert(!exec_id_reads && !gen[INST_GEN_FAULT]);

    /* An unrepresentable exec ID latches after reserving. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 1ULL << 62;
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.spent == 1 && marker_ctl_cell.failed == 1);
    assert(!records[0].journal_bootstrap && !records[0].exec_attach_gen);

    /* A non-leader exec transition latches without charging. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    assert(current_task == &thread && thread.group_leader == &leader);
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.failed == 1 && !marker_ctl_cell.spent);
    assert(!storage_creates);
    /* No current task, or no leader, latches the same way. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    current_task = 0;
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.failed == 1);
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.group_leader = 0;
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.failed == 1);
    leader.group_leader = &leader;

    /* SHARED_MM left set by a lost clear: no READY, latch. */
    reset();
    birth_ready();
    record_present[0] = 1;
    records[0].flags = INST_RECORD_SHARED_MM;
    gen[INST_GEN_ATTACH] = 7;
    cas_lose = INST_CAS_TRIES;
    assert(p11_instance_exec() == 1);
    assert(!cas_lose && (records[0].flags & INST_RECORD_SHARED_MM));
    leader.self_exec_id = 5;
    assert(p11_instance_exec_birth(0) == 0);
    assert(marker_ctl_cell.failed == 1 && !marker_ctl_cell.spent);
    assert(!records[0].journal_bootstrap && records[0].exec_attach_gen == 7);

    /* A scope gap racing the publication: never READY, word DIRTY, no latch. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    record_present[0] = 1;
    dirty_interleave_cell = &records[0].journal_bootstrap;
    dirty_interleave_armed = 1;
    assert(p11_instance_exec_birth(0) == 0);
    assert(!dirty_interleave_armed);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);
    assert(records[0].exec_attach_gen == 7);
    assert(marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);

    /* Cgroup and system scope (0) never consult the PID witness. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    assert(p11_instance_exec_birth(0) == 1);
    assert(!pid_start_lookups);

    /* PID scope, the target itself: its start tick (USER_HZ ticks of
     * start_boottime, ns / 10000000) matches the witness, so it is born
     * exactly like an unscoped exec. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    leader.start_boottime = 4200ULL * 10000000ULL + 9999999ULL;
    pid_start_present = 1;
    pid_start_tick = 4200;
    assert(p11_instance_exec_birth(77) == 1);
    assert(pid_start_lookups == 1);
    assert(storage_creates == 1 && marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == ((5ULL << 2) | 2ULL));
    assert(records[0].exec_attach_gen == 7 && exec_id_reads == 1);

    /* PID reuse: a later process holding the number carries another
     * start tick. It is never born: no row, no charge, no latch, no
     * generation stamp, no exec-ID read. */
    for (int shape = 0; shape < 3; shape++) {
        reset();
        birth_ready();
        gen[INST_GEN_ATTACH] = 7;
        leader.self_exec_id = 5;
        leader.start_boottime = 4201ULL * 10000000ULL;
        pid_start_present = 1;
        pid_start_tick = 4200;
        if (shape == 1)
            pid_start_present = 0; /* no published witness: fail closed */
        if (shape == 2)
            pid_start_key = 78;    /* published for another tgid */
        assert(p11_instance_exec_birth(77) == 0);
        pid_start_key = 77;
        assert(pid_start_lookups == 1);
        assert(!storage_creates && !record_present[0]);
        assert(!marker_ctl_cell.spent && !marker_ctl_cell.failed);
        assert(!records[0].journal_bootstrap && !records[0].exec_attach_gen);
        assert(!exec_id_reads && !gen[INST_GEN_FAULT] && !counters.faults);
    }
    /* An existing READY row of a reuser is not republished either. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    leader.self_exec_id = 5;
    leader.start_boottime = 4201ULL * 10000000ULL;
    record_present[0] = 1;
    records[0].journal_bootstrap = ((4ULL << 2) | 2ULL);
    pid_start_present = 1;
    pid_start_tick = 4200;
    assert(p11_instance_exec_birth(77) == 0);
    assert(records[0].journal_bootstrap == ((4ULL << 2) | 2ULL));
    assert(!records[0].exec_attach_gen && !exec_id_reads && !marker_ctl_cell.spent);

    /* The witness runs after the generation and control gates: a
     * pre-closure or latched session never consults it. */
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 0;
    pid_start_present = 1;
    assert(p11_instance_exec_birth(77) == 0);
    assert(!pid_start_lookups);
    reset();
    birth_ready();
    gen[INST_GEN_ATTACH] = 7;
    marker_ctl_cell.failed = 1;
    pid_start_present = 1;
    assert(p11_instance_exec_birth(77) == 0);
    assert(!pid_start_lookups);

    /* No current task under PID scope refuses without a latch. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    current_task = 0;
    pid_start_present = 1;
    assert(p11_instance_exec_birth(77) == 0);
    assert(!marker_ctl_cell.failed && !marker_ctl_cell.spent);
}

#endif

#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
static void check_scope_gap(void)
{
    /* Closure gate: gen 0 writes nothing, charges nothing, faults nothing. */
    reset();
    gen[INST_GEN_ATTACH] = 0;
    assert(p11_instance_scope_gap() == 0);
    assert(!storage_creates && !marker_ctl_cell.spent && !marker_ctl_cell.failed);
    assert(!gen[INST_GEN_FAULT] && !exec_id_reads);
    reset();
    gen_missing = 1;
    assert(p11_instance_scope_gap() == 0);
    assert(!storage_creates && !marker_ctl_cell.spent && !marker_ctl_cell.failed);
    assert(!gen[INST_GEN_FAULT] && !counters.faults && !exec_id_reads);
    /* A missing control row cannot latch: nothing is allocated. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    marker_ctl_missing = 1;
    assert(p11_instance_scope_gap() == 0);
    assert(!storage_creates);
    /* A latched control refuses without spending or faulting again. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    marker_ctl_cell.failed = 1;
    assert(p11_instance_scope_gap() == 0);
    assert(!storage_creates && !marker_ctl_cell.spent);
    assert(!gen[INST_GEN_FAULT] && !counters.faults);
    /* No current task, or no leader: latch plus one fault. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    current_task = 0;
    assert(p11_instance_scope_gap() == 0);
    assert(marker_ctl_cell.failed == 1);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);
    reset();
    gen[INST_GEN_ATTACH] = 7;
    thread.group_leader = 0;
    assert(p11_instance_scope_gap() == 0);
    assert(marker_ctl_cell.failed == 1);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);
    thread.group_leader = &leader;

    /* Absent row: one CREATE, spent 1, DIRTY, no exec-ID read. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    assert(p11_instance_scope_gap() == 1);
    assert(storage_creates == 1 && record_present[0]);
    assert(marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);
    assert(!gen[INST_GEN_FAULT] && !exec_id_reads);
    assert(p11_instance_scope_gap() == 1);
    assert(storage_creates == 1 && marker_ctl_cell.spent == 1 && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);
    assert(!gen[INST_GEN_FAULT] && !counters.faults);

    /* Existing word 0: charge, DIRTY. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    record_present[0] = 1;
    assert(p11_instance_scope_gap() == 1);
    assert(!storage_creates && marker_ctl_cell.spent == 1);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);

    /* Existing READY: DIRTY, no charge. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    record_present[0] = 1;
    records[0].journal_bootstrap = ((9ULL << 2) | 2ULL);
    assert(p11_instance_scope_gap() == 1);
    assert(!marker_ctl_cell.spent && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);

    /* Already DIRTY: no charge, no latch. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    record_present[0] = 1;
    records[0].journal_bootstrap = P11_JOURNAL_MARKER_DIRTY;
    assert(p11_instance_scope_gap() == 1);
    assert(!marker_ctl_cell.spent && !marker_ctl_cell.failed);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);

    /* Exhausted budget on an absent row: latch plus one fault, no row. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    marker_ctl_cell.spent = P11_JOURNAL_MARKER_ADMIT_CAP;
    assert(p11_instance_scope_gap() == 0);
    assert(marker_ctl_cell.failed == 1);
    assert(marker_ctl_cell.spent == P11_JOURNAL_MARKER_ADMIT_CAP);
    assert(!record_present[0] && !storage_creates);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);
    /* Exhausted budget on word 0: latch set, still marked, no fault. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    record_present[0] = 1;
    marker_ctl_cell.spent = P11_JOURNAL_MARKER_ADMIT_CAP;
    assert(p11_instance_scope_gap() == 1);
    assert(marker_ctl_cell.failed == 1);
    assert(records[0].journal_bootstrap == P11_JOURNAL_MARKER_DIRTY);
    assert(!gen[INST_GEN_FAULT] && !counters.faults);

    /* CREATE failure: the reservation stands, latch plus one fault. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    storage_fail = 1;
    assert(p11_instance_scope_gap() == 0);
    assert(marker_ctl_cell.spent == 1 && marker_ctl_cell.failed == 1);
    assert(!record_present[0]);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);
    assert(p11_instance_scope_gap() == 0);
    assert(marker_ctl_cell.spent == 1 && marker_ctl_cell.failed == 1);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);

    /* After the latch: no-op with no further fault. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
    record_present[0] = 1;
    marker_ctl_cell.failed = 1;
    assert(p11_instance_scope_gap() == 0);
    assert(!marker_ctl_cell.spent && !storage_creates);
    assert(!gen[INST_GEN_FAULT] && !counters.faults);
    assert(!records[0].journal_bootstrap);

    /* The gap path never reads the exec ID. */
    reset();
    gen[INST_GEN_ATTACH] = 7;
#ifdef P11SCOPE_JOURNAL_MARKER
    leader.self_exec_id = 0xdeadbeef;
#endif
    assert(p11_instance_scope_gap() == 1);
    record_present[0] = 1;
    records[0].journal_bootstrap = ((9ULL << 2) | 2ULL);
    assert(p11_instance_scope_gap() == 1);
    assert(!exec_id_reads && !reads);
}
#endif

/* Packet 6.14 (Option A): the exit-summary struct and helper come from
 * instance_epoch.h/.c via the include above. */
static void check_exit_summary(void)
{
    struct instance_exit_summary out;
    /* Exit context: the exiting thread is the leader in every case
     * below except the deliberate no-current-task refusal. reset()
     * restores a non-leader child, so each case re-arms the leader. */
    /* No record: a no-create read contributes zero slots and no flags. */
    reset();
    current_task = &leader;
    memset(&out, 0xa5, sizeof(out));
    out.flags = 0x40; /* caller pre-seed survives: flags are ORed, never cleared */
    assert(p11_instance_exit_summary(&out) == 0);
    for (int i = 0; i < INST_RECORD_SLOTS; i++)
        assert(out.slot_plus1[i] == 0);
    assert(out.flags == 0x40);
    assert(!storage_creates);
    /* Present record: copies all eight slot+1 cells, ORs the record flags. */
    reset();
    current_task = &leader;
    record_present[0] = 1;
    records[0].slot_plus1[0] = 6;
    records[0].slot_plus1[7] = 1024;
    records[0].flags = INST_RECORD_OVERFLOW;
    memset(&out, 0xa5, sizeof(out));
    out.flags = 0x40;
    assert(p11_instance_exit_summary(&out) == 1);
    assert(out.slot_plus1[0] == 6 && out.slot_plus1[7] == 1024);
    for (int i = 1; i < 7; i++)
        assert(out.slot_plus1[i] == 0);
    assert(out.flags == (0x40 | INST_RECORD_OVERFLOW));
    assert(!storage_creates);
    /* No current task, or no leader: zero slots, pre-seed kept, returns 0. */
    reset();
    record_present[0] = 1;
    current_task = 0;
    memset(&out, 0xa5, sizeof(out));
    out.flags = 0x40;
    assert(p11_instance_exit_summary(&out) == 0);
    for (int i = 0; i < INST_RECORD_SLOTS; i++)
        assert(out.slot_plus1[i] == 0);
    assert(out.flags == 0x40);
    reset();
    record_present[0] = 1;
    current_task = &leader;
    leader.group_leader = 0;
    memset(&out, 0xa5, sizeof(out));
    out.flags = 0x40;
    assert(p11_instance_exit_summary(&out) == 0);
    for (int i = 0; i < INST_RECORD_SLOTS; i++)
        assert(out.slot_plus1[i] == 0);
    assert(out.flags == 0x40);
    leader.group_leader = &leader;
    /* A null out pointer refuses without touching storage. */
    reset();
    current_task = &leader;
    record_present[0] = 1;
    assert(p11_instance_exit_summary(0) == 0);
    assert(!storage_creates);
}

int main(int argc, char **argv)
{
    stop_gate_map_lookup = lookup;
    bpf_get_current_task_btf = birth_current_task;
    inst_map_lookup = lookup;
    inst_map_update = update;
    inst_map_delete = delete;
    inst_pid_tgid = tgid;
    inst_probe_read_kernel = probe;
    inst_storage_get = storage;
    inst_current_task = task;
    inst_get_func_ret = func_ret;
    leader.group_leader = &leader;
    leader.mm = &mm;
    if (argc != 1) {
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
        if (argc == 2 && !strcmp(argv[1], "scope-gap")) {
            check_scope_gap();
            puts("instance scope gap: retained DIRTY/latch controls verified");
            return 0;
        }
#else
        (void)argv;
#endif
        fputs("unknown instance fixture selector\n", stderr);
        return 2;
    }
    denied_scope_shared_mm_birth();
    check_exit_summary();

    /* A disabled/poisoned image may never leave a joinable entry stamp. */
    reset();
    struct instance_start_key refused_call = { (77ULL << 32) | 78, 3, 0 };
    image_entry_ok = 0;
    assert(p11_instance_entry(&refused_call, 0x1230, 1, 0) == 0);
    assert(!start_used[0] && start_deletes == 1);
    reset();

    /* Unwatched file: nothing moves, nothing is created. */
    reset();
    map_hook(&other_vma);
    unmap_hook(&other_vma);
    assert(!storage_creates && !counters.watched_hits && !g_epoch[5]);

    /* Own mm, watched file: the leader's per-file epoch moves, locally. */
    reset();
    map_hook(&vma);
    assert(storage_creates == 1 && record_present[0]);
    assert(records[0].slot_plus1[0] == 6 && records[0].epoch[0] == 1);
    unmap_hook(&vma);
    copy_hook(&vma);
    assert(records[0].epoch[0] == 3 && counters.local_bumps == 3 && counters.watched_hits == 3);
    copy_hook(0); /* copy_vma failed: nothing was created */
    assert(records[0].epoch[0] == 3 && counters.watched_hits == 3);
    assert(!g_epoch[5] && !gen[INST_GEN_FAULT]);

    /* The ret-based copy hook notes the helper-returned VMA exactly like
     * the fixed-slot hook, reading no fixed slot (all slots are junk). */
    reset();
    map_hook(&vma);
    copy_ret_hook(&vma);
    assert(func_ret_calls == 1);
    assert(records[0].slot_plus1[0] == 6 && records[0].epoch[0] == 2);
    assert(counters.local_bumps == 2 && counters.watched_hits == 2);
    copy_ret_hook(0); /* copy_vma failed: nothing was created */
    assert(func_ret_calls == 2);
    assert(records[0].epoch[0] == 2 && counters.watched_hits == 2);
    assert(!g_epoch[5] && !gen[INST_GEN_FAULT]);

    /* A refused helper (wrong attach type) is a fault, never a silent
     * no-op: the epoch stays and the fault generation moves. */
    reset();
    map_hook(&vma);
    func_ret_rc = -95; /* -EOPNOTSUPP */
    copy_ret_hook(&vma);
    assert(func_ret_calls == 1);
    assert(records[0].epoch[0] == 1 && counters.watched_hits == 1);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);

    /* Teardown (mm_users == 0): skipped, never a bump. */
    reset();
    mm.mm_users.counter = 0;
    unmap_hook(&vma);
    assert(counters.teardown_skips == 1 && !storage_creates && !g_epoch[5]);

    /* Remote mm: the global epoch moves. */
    reset();
    thread.mm = &other_mm;
    unmap_hook(&vma);
    assert(counters.remote == 1 && g_epoch[5] == 1 && counters.global_bumps == 1 && !storage_creates);
    thread.mm = 0;
    unmap_hook(&vma);
    assert(counters.remote == 2 && g_epoch[5] == 2);

    /* A kthread_use_mm borrower: task->mm is this mm (borrowed) while the
     * single mm_users reference belongs to another group — so it passes
     * the current-mm check and must still globalize via PF_KTHREAD. The
     * owner's record and stamps are untouched; the global epoch carries
     * the mutation. */
    reset();
    borrower.mm = &mm;
    borrower.group_leader = &borrower;
    borrower.flags = INST_PF_KTHREAD;
    record_present[0] = 1;
    records[0].slot_plus1[0] = 6;
    records[0].epoch[0] = 1;
    slot_file[3] = 6;
    struct instance_stamp before = stamp(3);
    current_task = &borrower;
    unmap_hook(&vma);
    assert(counters.remote == 1 && g_epoch[5] == 1 && counters.global_bumps == 1);
    assert(!record_present[3] && !counters.local_bumps && !storage_creates);
    assert(records[0].epoch[0] == 1);
    current_task = &thread;
    struct instance_stamp after = stamp(3);
    assert(before.epoch == 1 && after.epoch == 1);
    assert(before.global == 0 && after.global == 1);
    /* A borrower without the kthread bit is indistinguishable from the
     * owner by shape alone: the flags field is the whole exclusion. */
    reset();
    borrower.mm = &mm;
    borrower.group_leader = &borrower;
    current_task = &borrower;
    map_hook(&vma);
    assert(counters.local_bumps == 1 && !g_epoch[5]);
    current_task = &thread;

    /* No current task, no leader, storage failure: global, never silent. */
    reset();
    current_task = 0;
    map_hook(&vma);
    assert(g_epoch[5] == 1);
    current_task = &thread;
    thread.group_leader = 0;
    map_hook(&vma);
    assert(g_epoch[5] == 2);
    thread.group_leader = &leader;
    storage_fail = 1;
    map_hook(&vma);
    assert(g_epoch[5] == 3 && counters.storage_null == 1);

    /* Unreadable vm_mm/mm_users/task flags/current-mm: global. Unreadable
     * file metadata: no identity, so no watched file can be named (reads
     * 0..4 are file side, 5 is vm_mm, 6 mm_users, 7 flags, 8 current-mm). */
    for (int at = 0; at < 9; at++) {
        reset();
        read_fail_at = at;
        map_hook(&vma);
        if (at < 5)
            assert(!g_epoch[5] && !counters.watched_hits);
        else
            assert(g_epoch[5] == 1 && !storage_creates);
    }

    /* A slot past the file bound, or a missing G_EPOCH cell: fault. */
    reset();
    watched_slot = INST_FILE_SLOTS;
    map_hook(&vma);
    assert(gen[INST_GEN_FAULT] == 1 && counters.faults == 1);
    reset();
    thread.mm = &other_mm;
    g_epoch_missing = 1;
    map_hook(&vma);
    assert(gen[INST_GEN_FAULT] == 1);

    /* A CLONE_VM sharer's mutations never localize. */
    reset();
    record_present[0] = 1;
    records[0].flags = INST_RECORD_SHARED_MM;
    map_hook(&vma);
    assert(counters.shared == 1 && g_epoch[5] == 1 && !records[0].slot_plus1[0]);

    /* Ownership is a single mm_users read: 1 localizes, anything else
     * globalizes. A pre-attachment sharer (2 users), the zombie-equality
     * values (2 users behind a zombie leader), and the interleaved-clone
     * actuals (4 users) never localize, with or without the
     * post-attachment mark. */
    for (int users = 2; users <= 4; users++) {
        reset();
        mm.mm_users.counter = users;
        map_hook(&vma);
        assert(counters.shared == 1 && g_epoch[5] == 1 && !records[0].slot_plus1[0]);
        assert(!storage_creates);
    }
    /* A concurrent clone landing after the single read cannot localize:
     * the decision was already made on the observed count. */
    reset();
    mm.mm_users.counter = 3;
    interleave_armed = 1;
    map_hook(&vma);
    assert(counters.shared == 1 && g_epoch[5] == 1 && !storage_creates);
    /* An unreadable ownership count fails closed (read 6 is also covered
     * by the loop above; pinned again here for the message). So do
     * unreadable task flags (read 7): borrowers fail closed too. */
    reset();
    read_fail_at = 6;
    map_hook(&vma);
    assert(g_epoch[5] == 1 && !storage_creates);
    reset();
    read_fail_at = 7;
    map_hook(&vma);
    assert(g_epoch[5] == 1 && counters.remote == 1 && !storage_creates);

    /* The observer, marked by userspace, with several threads: its private
     * mapping notes itself and moves no shared epoch. */
    reset();
    mm.mm_users.counter = 9;
    record_present[0] = 1;
    records[0].flags = INST_RECORD_OBSERVER;
    map_hook(&vma);
    unmap_hook(&vma);
    assert(!g_epoch[5] && !counters.global_bumps && counters.watched_hits == 2);
    assert(records[0].slot_plus1[0] == 6 && records[0].epoch[0] == 2);
    assert(counters.local_bumps == 2 && !counters.shared && !storage_creates);
    assert(!(stamp(3).flags & (1U << 8)));
    /* A shared and writable one moves the epoch; so do unreadable or missing
     * flags, a kernel thread, another mm and a shared mm. */
    vma.vm_flags = INST_VM_SHARED;
    map_hook(&vma);
    assert(g_epoch[5] == 1 && counters.shared == 1);
    vma.vm_flags = 0;
    field_missing = 1;
    map_hook(&vma);
    assert(g_epoch[5] == 2);
    field_missing = 0;
    reads = 0;
    read_fail_at = 9;
    map_hook(&vma);
    assert(g_epoch[5] == 3);
    read_fail_at = -1;
    thread.flags = INST_PF_KTHREAD;
    map_hook(&vma);
    assert(g_epoch[5] == 4);
    thread.flags = 0;
    thread.mm = &other_mm;
    map_hook(&vma);
    assert(g_epoch[5] == 5);
    thread.mm = &mm;
    records[0].flags |= INST_RECORD_SHARED_MM;
    map_hook(&vma);
    assert(g_epoch[5] == 6 && records[0].epoch[0] == 2);
    /* A ninth file has no cell: only the observer's own stamps stop. */
    records[0].flags = INST_RECORD_OBSERVER;
    for (u32 s = 0; s < INST_RECORD_SLOTS; s++) {
        watched_slot = 100 + s;
        map_hook(&vma);
    }
    assert(records[0].flags & INST_RECORD_OVERFLOW);
    assert(g_epoch[5] == 6 && counters.global_bumps == 6);
    watched_slot = 200;
    records[0].flags = INST_RECORD_OBSERVER;
    cas_lose = INST_CAS_TRIES;
    map_hook(&vma);
    assert(!cas_lose && g_epoch[200] == 1);
    /* Exec runs another program: the mark goes. */
    assert(p11_instance_exec() == 1);
    assert(!(records[0].flags & INST_RECORD_OBSERVER));

    /* Record overflow: 8 files fit; the 9th goes global and marks OVERFLOW. */
    reset();
    for (u32 s = 0; s < INST_RECORD_SLOTS; s++) {
        watched_slot = 100 + s;
        map_hook(&vma);
    }
    watched_slot = 200;
    map_hook(&vma);
    assert(counters.overflow == 1 && g_epoch[200] == 1);
    assert(records[0].flags & INST_RECORD_OVERFLOW);
    for (u32 s = 0; s < INST_RECORD_SLOTS; s++)
        assert(records[0].slot_plus1[s] == 101 + s && records[0].epoch[s] == 1);
    /* ...and if OVERFLOW cannot be recorded, the fault generation moves. */
    records[0].flags = 0;
    cas_lose = INST_CAS_TRIES;
    map_hook(&vma);
    assert(counters.faults == 1 && gen[INST_GEN_FAULT] == 1 && g_epoch[200] == 2);

    /* Calibration: only the armed tid, only once, only on creation. */
    reset();
    watched_present = 0;
    calib.tid = 78;
    unmap_hook(&vma);
    assert(!calib.hits);
    map_hook(&vma);
    assert(calib.hits == 1 && calib.vm_start == vma.vm_start);
    assert(calib.dev == 0x00800025 && calib.ino == 4242 && counters.calib_hits == 1);
    calib.vm_start = 0;
    map_hook(&vma);
    assert(calib.hits == 1 && calib.vm_start == 0);
    reset();
    calib.tid = 79;
    map_hook(&vma);
    assert(!calib.hits);

    /* Fork: a CLONE_VM non-thread child is marked; others are not. */
    reset();
    assert(p11_instance_fork((struct task_struct *)&child, INST_CLONE_VM) == 1);
    assert(record_present[1] && records[1].flags == INST_RECORD_SHARED_MM);
    reset();
    assert(p11_instance_fork((struct task_struct *)&child, INST_CLONE_VM | INST_CLONE_THREAD) == 0);
    assert(p11_instance_fork((struct task_struct *)&child, 0) == 0);
    assert(!storage_creates && !gen[INST_GEN_STICKY]);
    /* No child to mark or to note: sticky + fault. */
    reset();
    assert(p11_instance_fork(0, INST_CLONE_VM) == 0);
    assert(gen[INST_GEN_STICKY] == INST_STICKY_FORK_UNMARKED && gen[INST_GEN_FAULT] == 1);
    check_unmarked_sharer();

    /* Exec: clears SHARED_MM, stamps the attach generation, creates nothing. */
    reset();
    assert(p11_instance_exec() == 0 && !storage_creates);
    record_present[0] = 1;
    records[0].flags = INST_RECORD_SHARED_MM | INST_RECORD_OVERFLOW;
    gen[INST_GEN_ATTACH] = 9;
    assert(p11_instance_exec() == 1);
    assert(records[0].flags == INST_RECORD_OVERFLOW && records[0].exec_attach_gen == 9);
#ifdef P11SCOPE_JOURNAL_MARKER
    check_exec_birth();
#endif
#if defined(P11SCOPE_JOURNAL_MARKER) || defined(P11SCOPE_JOURNAL_GAP)
    check_scope_gap();
#endif

    /* Stamps. */
    reset();
    struct instance_stamp s = stamp(P11SCOPE_INSTANCE_SLOT_BOUND);
    assert(s.flags == (INST_STAMP_VALID | INST_STAMP_NO_FILE) && !s.epoch && !s.file_slot_plus1);
    s = stamp(3);
    assert(s.flags == (INST_STAMP_VALID | INST_STAMP_NO_FILE));
    slot_file[3] = INST_FILE_SLOTS + 1;
    s = stamp(3);
    assert(s.flags == (INST_STAMP_VALID | INST_STAMP_NO_FILE));
    slot_file[3] = 6;
    gen[INST_GEN_FAULT] = 0x100000002ULL; /* low words only */
    g_epoch[5] = 7;
    s = stamp(3);
    assert(s.flags == INST_STAMP_VALID && s.file_slot_plus1 == 6);
    assert(s.fault == 2 && s.global == 7 && s.epoch == 0 && !storage_creates);
    /* Another watched file claims record cell 0 first: the stamp must read
     * the cell of this endpoint's file, never just the first one. */
    watched_slot = 9;
    map_hook(&vma);
    map_hook(&vma);
    map_hook(&vma);
    watched_slot = 5;
    map_hook(&vma);
    map_hook(&vma);
    assert(records[0].slot_plus1[0] == 10 && records[0].slot_plus1[1] == 6);
    s = stamp(3);
    assert(s.epoch == 2 && s.flags == INST_STAMP_VALID);
    records[0].flags |= INST_RECORD_SHARED_MM;
    s = stamp(3);
    assert(s.flags == (INST_STAMP_VALID | INST_STAMP_SHARED_MM));
    records[0].flags = 0;
    gen_missing = 1;
    s = stamp(3);
    assert(s.flags & INST_STAMP_LOCAL_FAULT);
    gen_missing = 0;
    g_epoch_missing = 1;
    s = stamp(3);
    assert(s.flags & INST_STAMP_LOCAL_FAULT);
    g_epoch_missing = 0;
    current_task = 0;
    s = stamp(3);
    assert(s.flags == (INST_STAMP_VALID | INST_STAMP_NO_TASK));
    current_task = &thread;
    struct instance_continuity tail_none;
    assert(p11_instance_return(0, 0) == 0);
    memset(&tail_none, 0xa5, sizeof(tail_none));
    assert(p11_instance_return(0, &tail_none) == 0);
    assert(tail_none.entry_ip == 0 && (tail_none.return_stamp.flags & INST_STAMP_NO_FILE));

    /* Entry/return halves: the return copies exactly the entry's private
     * address and stamp, adds its own stamp, and consumes the entry. */
    reset();
    slot_file[3] = 6;
    map_hook(&vma); /* epoch 1 */
    struct instance_start_key call = { (77ULL << 32) | 78, 3, 0 };
    assert(p11_instance_entry(&call, 0x7f0000001230ULL, 1, 0) == 1);
    assert(start_used[0] && start_values[0].entry_ip == 0x7f0000001230ULL);
    assert(start_values[0].entry_stamp.epoch == 1);
    struct instance_continuity tail;
    memset(&tail, 0xa5, sizeof(tail));
    assert(p11_instance_return(&call, &tail) == 1);
    assert(tail.entry_ip == 0x7f0000001230ULL && tail.entry_stamp.epoch == 1);
    assert(tail.entry_stamp.flags == INST_STAMP_VALID && tail.return_stamp.epoch == 1);
    assert(!memcmp(&tail.entry_stamp, &tail.return_stamp, sizeof(tail.entry_stamp)));
    assert(!start_used[0]);
    /* A mutation during the call: the halves differ (a straddle). */
    assert(p11_instance_entry(&call, 0x7f0000001230ULL, 1, 0) == 1);
    unmap_hook(&vma);
    assert(p11_instance_return(&call, &tail) == 1);
    assert(tail.entry_stamp.epoch == 1 && tail.return_stamp.epoch == 2);
    /* A failed entry update removes any stale entry for the key. */
    assert(p11_instance_entry(&call, 0x1111, 1, 0) == 1);
    start_update_fail = 1;
    start_deletes = 0;
    assert(p11_instance_entry(&call, 0x2222, 1, 0) == 0);
    assert(start_deletes == 1 && !start_used[0]);
    start_update_fail = 0;
    memset(&tail, 0xa5, sizeof(tail));
    assert(p11_instance_return(&call, &tail) == 0);
    assert(tail.entry_ip == 0 && tail.entry_stamp.flags == 0);
    assert(tail.return_stamp.flags == INST_STAMP_VALID && tail.return_stamp.epoch == 2);
    assert(p11_instance_entry(0, 1, 1, 0) == 0);

    /* BEGIN loss: the kernel evicts a live entry (LRU pressure on a full
     * table) between the halves; the return faults instead of settling. */
    reset();
    slot_file[3] = 6;
    map_hook(&vma); /* epoch 1 */
    struct instance_start_key victim = { (77ULL << 32) | 78, 3, 0 };
    assert(p11_instance_entry(&victim, 0x7f0000001230ULL, 1, 0) == 1);
    assert(start_used[0] && start_values[0].entry_ip == 0x7f0000001230ULL);
    /* The harness plays the kernel's eviction role: the slot is reclaimed
     * out from under the in-flight call. */
    start_used[0] = 0;
    start_deletes = 0;
    memset(&tail, 0xa5, sizeof(tail));
    assert(p11_instance_return(&victim, &tail) == 0);
    assert(tail.entry_ip == 0 && tail.entry_stamp.flags == 0);
    assert(tail.entry_stamp.epoch == 0 && tail.entry_stamp.fault == 0);
    assert(start_deletes == 0);
    assert(tail.return_stamp.flags == INST_STAMP_VALID && tail.return_stamp.epoch == 1);

    /* The fault raise retries a lost race, and stays bounded. */
    reset();
    cas_calls = 0;
    cas_lose = 1;
    inst_fault(&counters);
    assert(cas_calls == 2 && gen[INST_GEN_FAULT] == 1 && counters.faults == 1);
    cas_calls = 0;
    cas_lose = 1000;
    inst_fault(&counters);
    assert(cas_calls == INST_CAS_TRIES && gen[INST_GEN_FAULT] == 1);
    cas_lose = 0;

    /* Fault identity has only a u32 transport representation. The first
     * unrepresentable value is a permanent refusal, never another era that
     * can increment through u64 wrap and alias an earlier stamp. */
    reset();
    gen[INST_GEN_FAULT] = 0xffffffffULL;
    inst_fault(&counters);
    assert(gen[INST_GEN_FAULT] == 0x100000000ULL);
    inst_fault(&counters);
    assert(gen[INST_GEN_FAULT] == 0x100000000ULL);
    gen[INST_GEN_FAULT] = ~0ULL;
    inst_fault(&counters);
    assert(gen[INST_GEN_FAULT] == ~0ULL);

    puts("instance epoch hooks: local/global/fault/sticky/calibration/stamp paths verified");
    return 0;
}
