//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: crates/ebpf-common/src/lib.rs
//!
//! Private discovery records, loader state words, interface continuations and
//! the member-stop shapes.

use super::*;

pub const DISCOVERY_KIND_FUNCTION_LIST_RETURN: u8 = 1;
pub const DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN: u8 = 2;
pub const DISCOVERY_KIND_LOADER: u8 = 3;
pub const DISCOVERY_KIND_INTERFACE_RETURN: u8 = 4;
pub const DISCOVERY_KIND_EXEC: u8 = 5;
pub const DISCOVERY_KIND_LEADER_EXIT: u8 = 6;
/// Leader exit with an instance-epoch mapping summary: `pointers[0..8]`
/// carry the leader record's eight slot+1 cells (0 = empty, else the
/// watched-file slot + 1, at most `instance::FILE_SLOTS`), and
/// `status_flags` projects the record refusal bits below. Kind 6 stays
/// byte-identical; inventory-only builds keep emitting it.
///
/// Landed with 6.14 Option A: the Detailed BPF exit hook emits kind
/// 7 in extensive captures (kind 6 elsewhere and in every other
/// flavor), and the engine routes it as a leader exit. Producer and
/// consumer landed atomically: emitting without the consumer would
/// turn every leader exit into recorded loss.
pub const DISCOVERY_KIND_LEADER_EXIT_MAPPINGS: u8 = 7;
/// A call of `C_GetInterfaceList` (or its `NSC_`/`FC_` form) that returned
/// CKR_OK with a NULL list pointer: it asked only for the size of the list
/// and was handed nothing. The record carries the process, the time and the
/// hook symbol only: no count is read, no list content and no pointer value
/// leaves the kernel, and nothing is paused. Producer and consumer landed
/// atomically: emitting without the consumer would turn every size question
/// into recorded loss.
pub const DISCOVERY_KIND_INTERFACE_LIST_SIZE: u8 = 8;

/// Private EXEC classification: candidacy alone never proves paired links.
pub const DISCOVERY_EXEC_UNKNOWN: u8 = 0;
pub const DISCOVERY_EXEC_SAME_TASK_CANDIDATE: u8 = 1;
pub const DISCOVERY_EXEC_TASK_REPLACED: u8 = 2;

fn valid_exec_leader(pid_tgid: u64) -> bool {
    let tid = pid_tgid as u32;
    tid != 0 && tid <= i32::MAX as u32 && tid == (pid_tgid >> 32) as u32
}

/// The raw old_pid argument must be checked before narrowing. The native
/// predicate is finite: only an exact checked 1 authorizes candidacy.
pub fn classify_exec_task(old_pid: u64, pid_tgid: u64, user_dumpable: u32) -> u8 {
    if old_pid == 0 || old_pid > i32::MAX as u64 || !valid_exec_leader(pid_tgid) {
        DISCOVERY_EXEC_UNKNOWN
    } else if old_pid != u64::from(pid_tgid as u32) {
        DISCOVERY_EXEC_TASK_REPLACED
    } else if user_dumpable == 1 {
        DISCOVERY_EXEC_SAME_TASK_CANDIDATE
    } else {
        DISCOVERY_EXEC_UNKNOWN
    }
}

pub const DISCOVERY_NAME_NA: u8 = 0;
pub const DISCOVERY_NAME_EXACT_STANDARD: u8 = 1;
pub const DISCOVERY_NAME_OTHER: u8 = 2;
pub const DISCOVERY_NAME_NULL: u8 = 3;
pub const DISCOVERY_NAME_UNREADABLE: u8 = 4;

pub const DISCOVERY_VERSION_NULL: u8 = 0;
pub const DISCOVERY_VERSION_UNREADABLE: u8 = 1;
pub const DISCOVERY_VERSION_V2_40: u8 = 2;
pub const DISCOVERY_VERSION_V3_0: u8 = 3;
pub const DISCOVERY_VERSION_V3_1: u8 = 4;
pub const DISCOVERY_VERSION_V3_2: u8 = 5;
pub const DISCOVERY_VERSION_OTHER: u8 = 6;

pub const DISCOVERY_STATUS_READ_FAILURE: u8 = 0x01;
pub const DISCOVERY_STATUS_COALESCED_NO_HELPER: u8 = 0x02;
pub const DISCOVERY_STATUS_LOADER_CONTEXT_INVALID: u8 = 0x04;
/// Kind 7 only: the leader record carried SHARED_MM, so the summary is
/// not localizable to the exiting process (`unknown`, never negative).
pub const DISCOVERY_STATUS_EXIT_MAP_SHARED_MM: u8 = 0x08;
/// Kind 7 only: the leader record overflowed; named slots still count,
/// but the set may be partial.
pub const DISCOVERY_STATUS_EXIT_MAP_OVERFLOW: u8 = 0x10;
/// Kind 7 only: a local fault was recorded for the exiting process.
pub const DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT: u8 = 0x20;
/// Kind 7 only: instance hooks were refused or off in this session, so
/// an empty summary is `unknown`, never a watched-provider negative.
pub const DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED: u8 = 0x40;
/// Kind 3 only: the loader hit names a token whose slot is retired but
/// userspace has not armed reuse yet. The binding word carries the
/// token; the record waits for the acknowledgement instead of resolving.
pub const DISCOVERY_STATUS_LOADER_ACK_PENDING: u8 = 0x80;

pub const DISCOVERY_COUNTER_RING_LOSS: u32 = 0;
pub const DISCOVERY_COUNTER_EXPORT_STATE_FAILURES: u32 = 1;
pub const DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES: u32 = 2;
pub const DISCOVERY_COUNTER_LOADER_HITS: u32 = 3;
pub const DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES: u32 = 4;
pub const DISCOVERY_COUNTER_CELLS: u32 = 5;

/// Per-ring submitted records, in their own `PRODUCED` per-CPU map — the
/// kernel half of the ring cross-check, incremented on every successful
/// ring submit. Deliberately not a cell of `COUNTERS`/`EVIDENCE`: those
/// maps are failure evidence with all-zero-healthy checks, and a success
/// counter there would break every one of them.
pub const PRODUCED_DISCOVERY: u32 = 0;
pub const PRODUCED_EVENTS: u32 = 1;
/// Keymeta Task 7 (spec §17.4): submitted INFO records.
pub const PRODUCED_INFO: u32 = 2;
pub const PRODUCED_CELLS: u32 = 3;

pub const PAUSE_ARMED: u64 = 1;
pub const PAUSE_REQUESTED: u64 = 2;
pub const COALESCED_NO_HELPER_RC: i64 = i64::MIN;

pub const DISCOVERY_POINTERS: usize = 104;
pub const DISCOVERY_INTERFACES: u8 = 16;
pub const TAIL_CALLS_INTERFACE_WORKER_SLOT: u32 = 0;
/// Retired continuation slot: the template-pair continuation used to live in
/// TAIL_CALLS slot 1, but the pair loads for uprobe-multi while TAIL_CALLS is
/// owned by the plainly loaded programs (CVE-2025-40123), so the continuation
/// moved to PAIR_CALLS. No program tail-calls this slot; userspace asserts it
/// reads back empty before freezing TAIL_CALLS.
pub const TAIL_CALLS_TEMPLATE_SECOND_SLOT: u32 = 1;
/// Slots in the TAIL_CALLS program array.
pub const TAIL_CALLS_ENTRIES: u32 = 2;
/// A program-array index no slot can have: a tail call with it always falls
/// through. Uprobe programs issue one so the verifier keeps them on the task's
/// kernel stack (see `keep_kernel_stack` in the BPF crate).
pub const TAIL_CALLS_NO_PRIVATE_STACK_INDEX: u32 = u32::MAX;
/// Slots in STACK_GUARD, the never-populated program array that the endpoint
/// programs loaded for uprobe-multi use for that opt-out. A program array is
/// owned by one expected attach type (CVE-2025-40123), so those programs
/// cannot share TAIL_CALLS with the plainly loaded ones.
pub const STACK_GUARD_ENTRIES: u32 = 1;
/// The pair program's continuation slot in PAIR_CALLS, the feature-only
/// program array that carries the pair-to-second tail call. The pair and its
/// continuation load with the same expected attach type in each backend, so
/// this array keeps one owner where TAIL_CALLS could not.
pub const PAIR_CALLS_SECOND_SLOT: u32 = 0;
/// Slots in PAIR_CALLS.
pub const PAIR_CALLS_ENTRIES: u32 = 1;
const _: () = assert!(
    TAIL_CALLS_INTERFACE_WORKER_SLOT < TAIL_CALLS_ENTRIES
        && TAIL_CALLS_TEMPLATE_SECOND_SLOT < TAIL_CALLS_ENTRIES
        && TAIL_CALLS_ENTRIES < TAIL_CALLS_NO_PRIVATE_STACK_INDEX
        && STACK_GUARD_ENTRIES < TAIL_CALLS_NO_PRIVATE_STACK_INDEX
        && PAIR_CALLS_SECOND_SLOT < PAIR_CALLS_ENTRIES
        && PAIR_CALLS_ENTRIES < TAIL_CALLS_NO_PRIVATE_STACK_INDEX
);
/// The Detailed flavors' lifecycle (DISCOVERY) ring: 2 MiB holds about
/// 2,260 records of 920 B plus an 8 B header. Every scope loads this
/// size; shared scopes already did (RB-2 load-time sizing), and pid
/// scope joins them here. Locked kernel memory: 2 MiB per capture.
#[cfg(not(feature = "small-discovery-ring"))]
pub const DISCOVERY_BYTES: u32 = 2 * 1024 * 1024;
#[cfg(feature = "small-discovery-ring")]
pub const DISCOVERY_BYTES: u32 = 4_096;
/// The Inventory flavors' lifecycle (DISCOVERY) ring: 8 MiB holds about
/// 9,100 records of 920 B plus an 8 B header, about 4.3 s of headroom at
/// 1,000 execs/s (two records each). Startup spans the semantic lane's
/// load and the first pass, and under heavy churn 2 MiB lost about 18,000
/// records there even with the startup drain; the userspace held bound
/// absorbs the rest. Locked kernel memory: 8 MiB per Inventory capture.
/// The Detailed path keeps [`DISCOVERY_BYTES`]; the `small-discovery-ring`
/// feature shrinks this constant to 4 KiB, as before, for the induced-loss
/// leg.
#[cfg(not(feature = "small-discovery-ring"))]
pub const INVENTORY_DISCOVERY_BYTES: u32 = 8 * 1024 * 1024;
#[cfg(feature = "small-discovery-ring")]
pub const INVENTORY_DISCOVERY_BYTES: u32 = 4_096;
/// Keymeta Task 7 (spec §17.4): the Inventory flavors' INFO ring —
/// 64 KiB holds about 370 records of 176 B, ample for cold info
/// calls at application poll rates. Locked kernel memory: 64 KiB per
/// Inventory capture. The `small-discovery-ring` feature leaves this
/// ring alone (the induced-loss leg targets DISCOVERY).
pub const INVENTORY_INFO_BYTES: u32 = 64 * 1024;

pub const LOADER_CONTEXT_ID_MASK: u64 = 0xff;
pub const LOADER_STATE_PRESENT: u64 = 1 << 8;
pub const LOADER_STATE_SHIFT: u32 = 9;
pub const LOADER_STATE_PAYLOAD_MASK: u64 = (1u64 << 55) - 1;
pub const LOADER_STATE_ABSENT_SENTINEL: u64 = 1;
pub const R_STATE_OFFSET: u64 = 24;
pub const STATE_DOMAIN_EXPORT: u64 = 1;
pub const STATE_DOMAIN_SELECTION: u64 = 2;

/// Bound acquisition by the getter's ABI. Version bytes may hint at known
/// interface extensions, but never erase the common ordinal catalog.
pub const fn discovery_table_slots(kind: u8, version_major: u8, version_minor: u8) -> u8 {
    match kind {
        DISCOVERY_KIND_FUNCTION_LIST_RETURN => 68,
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN | DISCOVERY_KIND_INTERFACE_RETURN => {
            match (version_major, version_minor) {
                (3, 0 | 1) => 92,
                (3, 2..) => 104,
                _ => 68,
            }
        }
        _ => 0,
    }
}

pub const fn discovery_version_class(major: u8, minor: u8) -> u8 {
    match (major, minor) {
        (2, 40) => DISCOVERY_VERSION_V2_40,
        (3, 0) => DISCOVERY_VERSION_V3_0,
        (3, 1) => DISCOVERY_VERSION_V3_1,
        (3, 2) => DISCOVERY_VERSION_V3_2,
        _ => DISCOVERY_VERSION_OTHER,
    }
}

/// Complete pointer words remain observations after a later read fails. The
/// producer carries that failure separately in its status and loss counter.
pub const fn discovery_usable_prefix(_read_failed: bool, completed: u8) -> u8 {
    completed
}

pub const fn valid_loader_cookie(cookie: u64) -> bool {
    let state_present = cookie & LOADER_STATE_PRESENT != 0;
    let payload = cookie >> LOADER_STATE_SHIFT;
    cookie != 0 && (state_present || payload == LOADER_STATE_ABSENT_SENTINEL)
}

/// Widest 40-bit loader token: 32 generation bits over 8 slot bits.
/// Mirrors the native gate's token ceiling.
pub const LOADER_TOKEN_MAX: u64 = 0xffffffffff;

/// A token cookie names a nonzero generation in 40 bits. Old-format
/// cookies that coincide numerically stay valid under their own rule;
/// only the cutover latch tells the producer which reading applies.
pub const fn valid_loader_token(cookie: u64) -> bool {
    cookie != 0 && cookie <= LOADER_TOKEN_MAX && cookie >> 8 != 0
}

/// The kind-3 binding word: zero on records the old producer wrote, a
/// valid old-format cookie before the latch, or the full token after.
pub const fn valid_loader_binding(binding: u64) -> bool {
    binding == 0 || valid_loader_cookie(binding) || valid_loader_token(binding)
}

pub const fn discovery_pause_enabled(eligible: bool, flags: u64, generation_token: u64) -> bool {
    eligible && flags & FLAG_PAUSE_ENABLED != 0 && generation_token != 0
}

pub const fn discovery_pause_coalesced(previous: u64, won: bool) -> bool {
    !won && previous == PAUSE_REQUESTED
}

pub const fn discovery_state_take_failed(state_present: bool, removed: bool) -> bool {
    !state_present || !removed
}

pub const fn discovery_state_take_scope_lost(
    state_present: bool,
    removed: bool,
    scoped: bool,
) -> bool {
    state_present && removed && !scoped
}

/// Pack the export identity, bounded interface-list count, and index.
/// Values above the ABI's u32 count saturate. Zero and oversized symbol IDs
/// fail closed because only 24 bits remain after the count and index.
pub const fn interface_continuation_pack(
    announced_count: u64,
    index: u8,
    symbol_id: u32,
) -> Option<u64> {
    if symbol_id == 0 || symbol_id > 0x00ff_ffff {
        return None;
    }
    let saturated_count = if announced_count > u32::MAX as u64 {
        u32::MAX
    } else {
        announced_count as u32
    };
    Some(((symbol_id as u64) << 40) | ((saturated_count as u64) << 8) | index as u64)
}

/// Decode a continuation only when its identity and finite bounds hold.
pub const fn interface_continuation_unpack(value: u64) -> Option<(u32, u8, u32)> {
    let symbol_id = (value >> 40) as u32;
    if symbol_id == 0 {
        return None;
    }
    let announced_count = ((value >> 8) & u32::MAX as u64) as u32;
    let index = value as u8;
    let active_count = if announced_count < DISCOVERY_INTERFACES as u32 {
        announced_count
    } else {
        DISCOVERY_INTERFACES as u32
    };
    if index >= DISCOVERY_INTERFACES || index as u32 >= active_count {
        None
    } else {
        Some((announced_count, index, symbol_id))
    }
}

/// Advance a valid continuation, or finish after its last bounded interface.
pub const fn interface_continuation_next(value: u64) -> Option<u64> {
    let Some((announced_count, index, symbol_id)) = interface_continuation_unpack(value) else {
        return None;
    };
    let next = index + 1;
    let active_count = if announced_count < DISCOVERY_INTERFACES as u32 {
        announced_count
    } else {
        DISCOVERY_INTERFACES as u32
    };
    if next as u32 >= active_count {
        None
    } else {
        interface_continuation_pack(announced_count as u64, next, symbol_id)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DiscoveryRecord {
    pub hook_ts_ns: u64,
    pub pid_tgid: u64,
    pub table_ptr: u64,
    pub interface_flags: u64,
    pub pointers: [u64; DISCOVERY_POINTERS],
    pub kind: u8,
    pub case_id: u8,
    pub interface_index: u8,
    pub name_class: u8,
    pub status_flags: u8,
    pub usable_n: u8,
    pub pointers_attempted: u8,
    pub completed_prefix: u8,
    pub version_major: u8,
    pub version_minor: u8,
    pub selection_version_class: u8,
    pub reserved_zero: [u8; 1],
    pub symbol_id: u32,
    pub announced_count: u32,
    pub reserved_tail_zero: [u8; 4],
    pub send_signal_rc: i64,
    /// Full CK_RV for kind 4; zero is the successful outcome.
    pub return_rv: u64,
    /// Full request CK_FLAGS for kind 4.
    pub request_flags: u64,
    /// Full-width private selection binding id for kind4. For kind5 only,
    /// the original producer's group-leader TASK_COOKIE ticket (zero means
    /// unavailable). For kind3, the loader cookie word: the full token
    /// once the gate latches, a valid old-format cookie before, or zero
    /// on records the old producer wrote. Every other kind keeps this
    /// word zero. None of these values is a public identity or proof of
    /// an exact executable image.
    pub binding_id: u64,
}

impl DiscoveryRecord {
    /// The bounded original task ticket carried by an EXEC, if available.
    /// Record decoding separately validates every other kind-owned field.
    pub const fn exec_task_ticket(&self) -> Option<u64> {
        if self.kind == DISCOVERY_KIND_EXEC
            && self.binding_id != 0
            && self.binding_id <= IMAGE_IDENTITY_TICKET_LIMIT
        {
            Some(self.binding_id)
        } else {
            None
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct StateKey {
    pub pid_tgid: u64,
    pub attach_cookie: u64,
    pub domain: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct StartState {
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct PauseKey {
    pub tgid: u32,
    pub pad: u32,
    pub generation_token: u64,
}

/// Run-tree first-map stops: pending stops, one row per stopped tgid.
/// The kernel inserts a row (no-overwrite) and sends one SIGSTOP when a
/// member of an owned run maps an executable file it has
/// not seen cleared; userspace inspects the file, attaches any provider
/// it proves, clears the file, removes the row and resumes the member.
pub const MEMBER_STOP_ENTRIES: u32 = 1024;
/// Executable files cleared for every later mapping of this capture:
/// non-providers, and providers whose probes are attached. An LRU, so a
/// full table forgets the oldest clearance (one more stop) instead of
/// stopping every later mapper.
pub const MEMBER_CLEARED_ENTRIES: u32 = 16_384;
/// Member-stop counters (per-CPU, summed by userspace).
pub const MEMBER_STOP_COUNTERS: u32 = 4;
/// Stops requested (a row inserted and the helper accepted SIGSTOP).
pub const MEMBER_STOP_COUNTER_REQUESTED: u32 = 0;
/// Mappings that needed a stop but found the pending table full: those
/// members ran on unprotected (a counted named gap).
pub const MEMBER_STOP_COUNTER_TABLE_FULL: u32 = 1;
/// Stops the helper refused (the row was withdrawn): unprotected.
pub const MEMBER_STOP_COUNTER_SIGNAL_FAILED: u32 = 2;
/// Executable mappings whose file identity could not be read: no stop,
/// unprotected.
pub const MEMBER_STOP_COUNTER_IDENTITY_UNREAD: u32 = 3;

/// Kernel identity of one mapped file: the superblock device and inode
/// number exactly as the kernel stores them. Userspace never derives a
/// key from `stat`: it copies the kernel's pending rows or the
/// kernel-written `maps` device and inode of the same file. The two can
/// differ on overlayfs, where the hook reads the backing file's own inode
/// and superblock and `maps` prints the overlay's: the pending row's key,
/// found by its exact range, is the one cleared for the stopping file.
#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct MemberFileKey {
    pub dev: u64,
    pub ino: u64,
}

/// The member-stop object's one config row: `active` gates every stop;
/// `exempt_tgid` is the owned child, whose own pause chain owns it.
/// `ask_tid` is the observer's thread while it asks for a [`MemberFileAnswer`],
/// else 0.
#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct MemberStopConfig {
    pub active: u32,
    pub exempt_tgid: u32,
    pub ask_tid: u32,
}

/// The key a stop on a file would carry, as the hook read it when the observer
/// mapped that file at `vm_start`. All zero while nothing was answered.
#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct MemberFileAnswer {
    pub file: MemberFileKey,
    pub vm_start: u64,
    /// Of the file system that has the file.
    pub fs_magic: u64,
}

/// One pending member stop: the file whose mapping requested it, the
/// kernel time of the request (`CLOCK_MONOTONIC`) and the new mapping's
/// exact range, which names its `maps` row whatever inode or device the
/// row prints (overlayfs).
#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct MemberStop {
    pub file: MemberFileKey,
    pub hook_ts_ns: u64,
    pub vm_start: u64,
    pub vm_end: u64,
}

fn zero_discovery_payload(record: &DiscoveryRecord) -> bool {
    record.binding_id == 0 && zero_discovery_payload_except_binding(record)
}

fn zero_discovery_scalar_payload(record: &DiscoveryRecord) -> bool {
    record.table_ptr == 0
        && record.interface_flags == 0
        && record.interface_index == 0
        && record.name_class == DISCOVERY_NAME_NA
        && record.usable_n == 0
        && record.pointers_attempted == 0
        && record.completed_prefix == 0
        && record.version_major == 0
        && record.version_minor == 0
        && record.selection_version_class == 0
        && record.symbol_id == 0
        && record.return_rv == 0
        && record.request_flags == 0
}

fn zero_discovery_payload_except_binding(record: &DiscoveryRecord) -> bool {
    zero_discovery_scalar_payload(record) && record.pointers.iter().all(|pointer| *pointer == 0)
}

/// 6.14 Option B: EXEC payload shape. `pointers[0..2]` carry the raw
/// exe `(s_dev, i_ino)` data pair when extensive mode is armed and
/// stay zero otherwise; the pair is data, so any value validates.
/// The tail always stays zero. `(0, 0)` means absent.
fn zero_discovery_exec_tail(record: &DiscoveryRecord) -> bool {
    zero_discovery_scalar_payload(record)
        && record.pointers[2..].iter().all(|pointer| *pointer == 0)
}

fn zero_selection_payload(record: &DiscoveryRecord) -> bool {
    record.return_rv == 0
        && record.request_flags == 0
        && record.binding_id == 0
        && record.selection_version_class == 0
}

fn valid_export_prefix(record: &DiscoveryRecord) -> bool {
    let pointer_limit = if record.kind == DISCOVERY_KIND_FUNCTION_LIST_RETURN {
        68
    } else {
        DISCOVERY_POINTERS
    };
    if record.pointers_attempted as usize > pointer_limit
        || record.completed_prefix > record.pointers_attempted
        || record.usable_n != record.completed_prefix
    {
        return false;
    }
    record.pointers[record.completed_prefix as usize..]
        .iter()
        .all(|pointer| *pointer == 0)
}

/// Returned interface flags (`CK_INTERFACE.flags`) leave the probe only as
/// this finite class. The word is read through caller-writable memory
/// (`*ppInterface`, or a list element), so publishing it verbatim would turn
/// any 8 bytes a caller aims that pointer at into output. ZERO and FORK_SAFE
/// keep their CK_FLAGS values (`CKF_INTERFACE_FORK_SAFE` is 1), so
/// flag-based selection authority is unchanged; every other word is OTHER.
pub const DISCOVERY_INTERFACE_FLAGS_ZERO: u64 = 0;
pub const DISCOVERY_INTERFACE_FLAGS_FORK_SAFE: u64 = 1;
pub const DISCOVERY_INTERFACE_FLAGS_OTHER: u64 = 2;

/// Reduce a returned interface flags word to its finite class (see above).
#[inline(always)]
pub const fn interface_flags_class(flags: u64) -> u64 {
    if flags > DISCOVERY_INTERFACE_FLAGS_FORK_SAFE {
        DISCOVERY_INTERFACE_FLAGS_OTHER
    } else {
        flags
    }
}

/// Structural validation owned by the raw transport. Loader registry and
/// process-generation agreement remain Task 6 responsibilities.
pub fn valid_discovery_record(record: &DiscoveryRecord) -> bool {
    // Only a class ever crosses the ring: a raw flags word is ABI drift.
    if record.interface_flags > DISCOVERY_INTERFACE_FLAGS_OTHER {
        return false;
    }
    if record.reserved_zero != [0; 1]
        || record.reserved_tail_zero != [0; 4]
        || (record.status_flags & DISCOVERY_STATUS_COALESCED_NO_HELPER != 0)
            != (record.send_signal_rc == COALESCED_NO_HELPER_RC)
        || (record.send_signal_rc != COALESCED_NO_HELPER_RC
            && record.send_signal_rc != i64::from(record.send_signal_rc as i32))
    {
        return false;
    }

    match record.kind {
        DISCOVERY_KIND_FUNCTION_LIST_RETURN => {
            record.status_flags <= 0x03
                && record.case_id == 0
                && record.interface_index == 0
                && record.name_class == DISCOVERY_NAME_NA
                && record.interface_flags == 0
                && record.symbol_id != 0
                && record.announced_count == 0
                && (record.table_ptr != 0
                    || record.status_flags & DISCOVERY_STATUS_READ_FAILURE != 0)
                && zero_selection_payload(record)
                && valid_export_prefix(record)
        }
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => {
            record.status_flags <= 0x03
                && record.case_id == 0
                && record.interface_index < DISCOVERY_INTERFACES
                && record.announced_count > u32::from(record.interface_index)
                && matches!(
                    record.name_class,
                    DISCOVERY_NAME_EXACT_STANDARD
                        | DISCOVERY_NAME_OTHER
                        | DISCOVERY_NAME_NULL
                        | DISCOVERY_NAME_UNREADABLE
                )
                && record.symbol_id != 0
                && zero_selection_payload(record)
                && valid_export_prefix(record)
                && (record.name_class == DISCOVERY_NAME_EXACT_STANDARD
                    || (record.usable_n == 0
                        && record.pointers_attempted == 0
                        && record.completed_prefix == 0
                        && record.version_major == 0
                        && record.version_minor == 0))
        }
        DISCOVERY_KIND_LOADER => {
            record.interface_flags == 0
                && record.pointers.iter().all(|pointer| *pointer == 0)
                && record.interface_index == 0
                && record.name_class == DISCOVERY_NAME_NA
                && record.usable_n == 0
                && record.pointers_attempted == 0
                && record.completed_prefix == 0
                && record.version_major == 0
                && record.version_minor == 0
                && record.symbol_id == 0
                && record.return_rv == 0
                && record.request_flags == 0
                && valid_loader_binding(record.binding_id)
                && record.selection_version_class == 0
                && match record.status_flags {
                    0 | DISCOVERY_STATUS_COALESCED_NO_HELPER => {
                        record.table_ptr != 0 && record.announced_count <= 2
                    }
                    DISCOVERY_STATUS_LOADER_CONTEXT_INVALID => {
                        record.table_ptr == 0
                            && record.case_id == 0
                            && record.announced_count == 0
                            && record.send_signal_rc == 0
                            && record.binding_id == 0
                    }
                    DISCOVERY_STATUS_LOADER_ACK_PENDING => {
                        record.table_ptr != 0
                            && record.announced_count == 0
                            && valid_loader_token(record.binding_id)
                    }
                    _ => false,
                }
        }
        DISCOVERY_KIND_INTERFACE_RETURN => {
            record.status_flags <= 0x03
                && matches!(
                    record.case_id,
                    DISCOVERY_NAME_EXACT_STANDARD
                        | DISCOVERY_NAME_OTHER
                        | DISCOVERY_NAME_NULL
                        | DISCOVERY_NAME_UNREADABLE
                )
                && record.interface_index <= DISCOVERY_VERSION_OTHER
                && record.symbol_id == 0
                && record.binding_id != 0
                && record.announced_count == 0
                && record.version_major == 0
                && record.version_minor == 0
                && record.selection_version_class <= DISCOVERY_VERSION_OTHER
                && valid_export_prefix(record)
                && if record.return_rv != 0 {
                    record.status_flags == 0
                        && record.table_ptr == 0
                        && record.interface_flags == 0
                        && record.pointers.iter().all(|pointer| *pointer == 0)
                        && record.name_class == DISCOVERY_NAME_NA
                        && record.selection_version_class == DISCOVERY_VERSION_NULL
                        && record.usable_n == 0
                        && record.pointers_attempted == 0
                        && record.completed_prefix == 0
                } else {
                    matches!(
                        record.name_class,
                        DISCOVERY_NAME_EXACT_STANDARD
                            | DISCOVERY_NAME_OTHER
                            | DISCOVERY_NAME_NULL
                            | DISCOVERY_NAME_UNREADABLE
                    ) && (record.name_class == DISCOVERY_NAME_EXACT_STANDARD
                        || (record.usable_n == 0
                            && record.pointers_attempted == 0
                            && record.completed_prefix == 0))
                        && (record.name_class != DISCOVERY_NAME_UNREADABLE
                            || record.status_flags & DISCOVERY_STATUS_READ_FAILURE != 0)
                        && (record.selection_version_class > DISCOVERY_VERSION_NULL
                            || (record.status_flags & DISCOVERY_STATUS_READ_FAILURE != 0
                                && record.table_ptr == 0))
                        && (record.selection_version_class == DISCOVERY_VERSION_NULL
                            || record.selection_version_class == DISCOVERY_VERSION_UNREADABLE
                            || record.table_ptr != 0)
                        && (record.selection_version_class != DISCOVERY_VERSION_UNREADABLE
                            || record.status_flags & DISCOVERY_STATUS_READ_FAILURE != 0)
                }
        }
        DISCOVERY_KIND_EXEC => {
            matches!(
                record.status_flags,
                0 | DISCOVERY_STATUS_COALESCED_NO_HELPER
            ) && matches!(
                record.case_id,
                DISCOVERY_EXEC_UNKNOWN
                    | DISCOVERY_EXEC_SAME_TASK_CANDIDATE
                    | DISCOVERY_EXEC_TASK_REPLACED
            ) && valid_exec_leader(record.pid_tgid)
                && record.announced_count == 0
                && record.binding_id <= IMAGE_IDENTITY_TICKET_LIMIT
                && zero_discovery_exec_tail(record)
        }
        DISCOVERY_KIND_LEADER_EXIT => {
            record.status_flags == 0
                && record.case_id == 0
                && record.announced_count == 0
                && record.send_signal_rc == 0
                && zero_discovery_payload(record)
        }
        // Kind 8: a size question carries the process, the time and the
        // hook symbol only. Every other payload word stays zero: in
        // particular no count, no table address and no list content.
        DISCOVERY_KIND_INTERFACE_LIST_SIZE => {
            record.status_flags == 0
                && record.send_signal_rc == 0
                && record.case_id == 0
                && record.interface_index == 0
                && record.name_class == DISCOVERY_NAME_NA
                && record.interface_flags == 0
                && record.table_ptr == 0
                && record.symbol_id != 0
                && record.announced_count == 0
                && record.usable_n == 0
                && record.pointers_attempted == 0
                && record.completed_prefix == 0
                && record.version_major == 0
                && record.version_minor == 0
                && zero_selection_payload(record)
                && record.pointers.iter().all(|pointer| *pointer == 0)
        }
        // Kind 7 (6.14 Option A): the payload rules below are the
        // producer/consumer contract; producer and consumer landed
        // atomically, see the constant docs.
        DISCOVERY_KIND_LEADER_EXIT_MAPPINGS => {
            record.status_flags
                & !(DISCOVERY_STATUS_EXIT_MAP_SHARED_MM
                    | DISCOVERY_STATUS_EXIT_MAP_OVERFLOW
                    | DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT
                    | DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED)
                == 0
                && record.case_id == 0
                && record.announced_count == 0
                && record.send_signal_rc == 0
                && record.binding_id == 0
                && record.pointers[..instance::RECORD_SLOTS]
                    .iter()
                    .all(|cell| *cell <= u64::from(instance::FILE_SLOTS))
                && record.pointers[instance::RECORD_SLOTS..]
                    .iter()
                    .all(|cell| *cell == 0)
                && zero_discovery_scalar_payload(record)
        }
        _ => false,
    }
}
