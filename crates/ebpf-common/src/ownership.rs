//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/lib.rs
//!
//! Thread owners, image and instance identity, START rows and event records.

use super::*;

/// Concurrent current-physical-task reservations, not image lifetime tickets.
pub const THREAD_OWNER_LIMIT: u64 = START_ENTRIES as u64 + 64;

pub const ROOT_AFFILIATION_LIMIT_NORMAL: u64 = 16_384;
pub const ROOT_AFFILIATION_LIMIT_SMALL: u64 = 3;
#[cfg(not(feature = "small-state-maps"))]
pub const ROOT_AFFILIATION_LIMIT: u64 = ROOT_AFFILIATION_LIMIT_NORMAL;
#[cfg(feature = "small-state-maps")]
pub const ROOT_AFFILIATION_LIMIT: u64 = ROOT_AFFILIATION_LIMIT_SMALL;
pub const ROOT_AFFILIATION_UNKNOWN: u64 = 0;
pub const ROOT_AFFILIATION_POSITIVE: u64 = 1;

/// Private root leases and root-only sticky failure evidence. No pairing health.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub struct RootAffiliationControl {
    pub affiliation_reserved: u64,
    pub failure_flags: u64,
    pub admission_failures: u64,
    pub create_failures: u64,
    pub malformed_failures: u64,
    pub classifier_failures: u64,
    pub delete_failures: u64,
    pub refund_failures: u64,
}
pub const ROOT_BAD_CONTROL: u64 = 1;
pub const ROOT_CAPACITY: u64 = 2;
pub const ROOT_RESERVE_CAS: u64 = 4;
pub const ROOT_CREATE_FAILED: u64 = 8;
pub const ROOT_EXISTING_CHILD: u64 = 16;
pub const ROOT_BAD_CELL: u64 = 32;
pub const ROOT_EXIT_CLASSIFIER: u64 = 64;
pub const ROOT_EXIT_DELETE: u64 = 128;
pub const ROOT_REFUND_FAILED: u64 = 256;

#[cfg(feature = "user")]
unsafe impl aya::Pod for RootAffiliationControl {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ThreadOwner {
    pub original_pid_tgid: u64,
    pub discovery_cookies: [u64; 64],
    pub occupied: u64,
    pub selection_domains: u64,
    pub start_count: u32,
    pub flags: u32,
}

/// OWNER_CTL[0]: initialize limit=THREAD_OWNER_LIMIT and other fields zero,
/// freeze userspace mutation before links. Poison is terminal for these maps.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ThreadOwnerControl {
    pub limit: u64,
    pub outstanding: u64,
    pub poison: u64,
    pub admission_failures: u64,
    pub reclamation_failures: u64,
    pub abandoned_start: u64,
    pub abandoned_discovery: u64,
}

pub const OWNER_BAD_CONTROL: u64 = 1;
pub const OWNER_LOOKUP_UNKNOWN: u64 = 2;
pub const OWNER_BAD_RECORD: u64 = 4;
pub const OWNER_DELETE_FAILED: u64 = 8;
pub const OWNER_BOOKKEEPING_FAILED: u64 = 16;
pub const OWNER_REFUND_FAILED: u64 = 32;
pub const OWNER_CLASSIFIER_FAILED: u64 = 64;
pub const OWNER_STATE_DELETE_FAILED: u64 = 128;
/// Which bookkeeping invariant failed; always set with [`OWNER_BOOKKEEPING_FAILED`].
pub const OWNER_START_KEY_MISMATCH: u64 = 256;
pub const OWNER_START_COUNT_MISMATCH: u64 = 512;
pub const OWNER_START_ROW_MISSING: u64 = 1024;
pub const OWNER_DIRECTORY_MISMATCH: u64 = 2048;

#[cfg(feature = "user")]
unsafe impl aya::Pod for ThreadOwner {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ThreadOwnerControl {}

/// Lifetime ticket budget for one production capture. Distinct from concurrent
/// owner/affiliation reservations. Tickets are never reset or reused.
pub const IMAGE_IDENTITY_TICKET_LIMIT: u64 = 262_144;

/// Private producer transport identity. Zero cookie is unavailable; exec ID zero is valid.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ImageIdentity {
    pub task_cookie: u64,
    pub exec_id: u64,
}

#[inline(always)]
pub const fn image_pair_matches(saved: ImageIdentity, current: ImageIdentity) -> bool {
    saved.task_cookie != 0
        && current.task_cookie != 0
        && saved.task_cookie == current.task_cookie
        && saved.exec_id == current.exec_id
}

/// COOKIE_CTL[0], shared with native/image_identity.h. Before links, the loader
/// must publish limit=IMAGE_IDENTITY_TICKET_LIMIT and all other fields zero.
/// During capture only BPF mutates this cell. Never reset next_ticket or reuse
/// this control with retained task storage. Counters saturate (best effort).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ImageIdentityControl {
    pub limit: u64,
    pub next_ticket: u64,
    pub unavailable: u64,
    pub create_failures: u64,
    pub retry_exhausted: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for ImageIdentityControl {}

/// T-L2c loader gate slots, shared with native `loader_gate.h`
/// (`LOADER_GATE_SLOTS`). Reuse recycles storage, never identity.
pub const LOADER_GATE_SLOTS: u32 = 256;

/// One v2 loader gate row, shared with native `struct loader_gate_row`.
/// BPF owns the word; userspace never writes rows (the acknowledgement
/// travels through the separate `LOADER_GATE_ACK` map). Userspace never
/// reads rows into output (privacy); the BPF map needs the value type.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoaderGateRow {
    pub word: u64,
}

/// LOADER_GATE_CTL[0], shared with native `struct loader_gate_control`.
/// Before links, the loader publishes limit=LOADER_GATE_SLOTS,
/// format=LOADER_GATE_ROW_FORMAT and all other fields zero, then
/// freezes userspace mutation. While linked, BPF alone mutates.
/// Counting cells saturate, never wrap. `retained` is a
/// two's-complement gauge: readers interpret it as `i64` and clamp to
/// `0..=256`; it is exact whenever no gate call is in flight.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoaderGateControl {
    pub limit: u64,
    pub cutover: u64,
    pub admitted: u64,
    pub refusals: u64,
    pub retired: u64,
    pub reclaims: u64,
    pub retained: u64,
    pub retained_peak: u64,
    pub update_losses: u64,
    pub corrupt: u64,
    pub undecided: u64,
    pub format: u64,
}

/// IMAGE_BANK_SELECT[0], shared with native `struct image_bank_select`.
/// Single-word bank flip plus the L4b image cells. The loader publishes
/// bank=0, prepared={1,0} and zero counts before links. Counting cells
/// saturate, never wrap.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageBankSelect {
    pub bank: u64,
    pub prepared: [u64; 2],
    pub cuts: u64,
    pub refusals: u64,
    pub incarnation: [u64; 2],
    pub folded: [u64; 2],
    pub folds: u64,
    pub folded_issued: u64,
    pub update_losses: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for LoaderGateRow {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for LoaderGateControl {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ImageBankSelect {}

/// Task 3 Stage A: kernel-side load-instance continuity witness.
///
/// The hooks read only kernel VMA/file/mm metadata (never syscall arguments,
/// user addresses or memory contents). Every value here is private transport:
/// stamps and the entry IP never reach a renderer (proposed allowlist-v3).
pub mod instance {
    use super::InstanceStamp;

    /// Watched provider files per capture (`WATCHED_FILES`, `G_EPOCH`).
    pub const FILE_SLOTS: u32 = 1_024;
    /// Watched files one process record can localize before `OVERFLOW`.
    pub const RECORD_SLOTS: usize = 8;
    /// Bounded compare-exchange attempts for claims and sticky flags.
    pub const CAS_TRIES: u32 = 8;

    /// The stamp function ran; absence means the call was never stamped.
    pub const STAMP_VALID: u16 = 1 << 15;
    /// The endpoint slot has no watched file (not calibrated or refused).
    pub const STAMP_NO_FILE: u16 = 1 << 0;
    /// No current task or leader was available.
    pub const STAMP_NO_TASK: u16 = 1 << 1;
    /// The caller's process shares its mm without being a thread.
    pub const STAMP_SHARED_MM: u16 = 1 << 2;
    /// The caller's record could not localize a watched file.
    pub const STAMP_OVERFLOW: u16 = 1 << 3;
    /// A local fault was recorded for the caller's process.
    pub const STAMP_LOCAL_FAULT: u16 = 1 << 4;

    /// `InstanceRecord::flags` bits; equal to the matching stamp bits.
    pub const RECORD_SHARED_MM: u64 = 1 << 2;
    pub const RECORD_OVERFLOW: u64 = 1 << 3;
    pub const RECORD_LOCAL_FAULT: u64 = 1 << 4;
    /// The observer's own process: its private and read-only mappings of a
    /// watched file move no other process's epoch. Never in a stamp.
    pub const RECORD_OBSERVER: u64 = 1 << 8;

    /// `INSTANCE_GEN` cells.
    pub const GEN_FAULT: u32 = 0;
    pub const GEN_ATTACH: u32 = 1;
    pub const GEN_STICKY: u32 = 2;
    /// Image continuity is Disabled=0, Enabled=1 or permanently Failed=2.
    pub const GEN_IMAGE_COVERAGE: u32 = 3;
    pub const GEN_CELLS: u32 = 4;
    /// `INSTANCE_GEN[GEN_IMAGE_COVERAGE]` values. Mirror of the native
    /// `IMG_DISABLED`/`IMG_ENABLED`/`IMG_FAILED` (`image_identity_query.h`).
    /// Disabled means never-active (prepare refused: LTO-unverifiable
    /// kernels, aggregate sessions); only a mid-run failure moves to
    /// Failed. The join-refusal accounting consults exactly this split.
    pub const COVERAGE_DISABLED: u64 = 0;
    pub const COVERAGE_ENABLED: u64 = 1;
    pub const COVERAGE_FAILED: u64 = 2;
    /// `INSTANCE_GEN[GEN_STICKY]`: a CLONE_VM child could not be marked.
    pub const STICKY_FORK_UNMARKED: u64 = 1;

    const BLOCKING: u16 =
        STAMP_NO_FILE | STAMP_NO_TASK | STAMP_SHARED_MM | STAMP_OVERFLOW | STAMP_LOCAL_FAULT;

    /// The entry half of the join rule: the entry stamp was recorded
    /// (valid, unblocked, naming a watched file). A refused join with a
    /// recorded entry is a genuine straddle; without one it is unstamped,
    /// which the coverage state classifies (never-active vs failed).
    #[inline(always)]
    pub(crate) const fn entry_recorded(entry: InstanceStamp) -> bool {
        entry.flags & STAMP_VALID != 0 && entry.flags & BLOCKING == 0 && entry.file_slot_plus1 != 0
    }

    /// The per-call half of the join rule: both stamps were taken, are equal
    /// (no straddle), name a watched file, and carry no refusal flag. The
    /// scan half (a stable observation with this epoch triple) is userspace's.
    #[inline(always)]
    pub const fn stamp_joinable(entry: InstanceStamp, ret: InstanceStamp) -> bool {
        entry_recorded(entry)
            && entry.epoch == ret.epoch
            && entry.global == ret.global
            && entry.fault == ret.fault
            && entry.file_slot_plus1 == ret.file_slot_plus1
            && entry.flags == ret.flags
    }
}

/// One continuity stamp (16 bytes), shared with `native/instance_epoch.h`.
/// Low 32 bits of the caller's local epoch for the endpoint's file, of
/// `G_EPOCH[file]` and of `FAULT_GEN`. No `Debug`: private epoch keys must not
/// reach logs or output.
#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct InstanceStamp {
    pub epoch: u32,
    pub global: u32,
    pub fault: u32,
    pub file_slot_plus1: u16,
    pub flags: u16,
}

/// `INSTANCE_START` value: what the entry probe's native helper records for
/// one in-flight call (keyed by the call's `StartKey`). Kept out of
/// `CallStart` so the entry program's stack does not grow (the 5.15
/// combined-stack limit is exactly met by the base frame).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InstanceEntry {
    /// Private probed runtime address (uprobe `bp_vaddr`, target width).
    pub entry_ip: u64,
    pub entry_stamp: InstanceStamp,
}

/// The private continuity tail of an `EventRecord`, written in place by the
/// return probe's native helper. An absent entry leaves an all-zero (invalid)
/// entry stamp, which never joins. No `Debug`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InstanceContinuity {
    pub entry_ip: u64,
    pub entry_stamp: InstanceStamp,
    pub return_stamp: InstanceStamp,
}

/// `PROC_EPOCH` task-storage value on the thread-group leader. 64-bit cells
/// only: the BPF toolchain lowers 64-bit compare-exchange, not 32-bit (F1).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct InstanceRecord {
    pub slot_plus1: [u64; instance::RECORD_SLOTS],
    pub epoch: [u64; instance::RECORD_SLOTS],
    pub flags: u64,
    pub exec_attach_gen: u64,
    /// H8-D atomic birth marker (`journal_marker.h` encoding): 0
    /// unpublished, 1 DIRTY, else READY naming an exec generation.
    pub journal_bootstrap: u64,
}

/// H8-D atomic birth marker encoding (mirrors
/// `crates/ebpf/native/journal_marker.h`; pinned by layout test).
pub mod journal_marker {
    /// Unpublished marker word: fresh storage.
    pub const MARKER_UNPUBLISHED: u64 = 0;
    /// DIRTY marker word: a scope gap poisoned the marker path.
    pub const MARKER_DIRTY: u64 = 1;
    /// Low two bits carry the marker state.
    pub const MARKER_STATE_MASK: u64 = 3;
    /// READY state bits.
    pub const MARKER_READY_STATE: u64 = 2;
    /// Admission control cap: spent permits before the failed latch trips.
    pub const MARKER_ADMIT_CAP: u64 = 1 << 24;

    /// A validated marker readback.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MarkerRead {
        /// Fresh storage: nothing was ever published.
        Unpublished,
        /// READY naming this exec generation.
        Ready(u64),
        /// A scope gap poisoned the marker path.
        Dirty,
        /// Not a marker word: fails closed.
        Invalid,
    }

    /// Encode READY naming `exec`.
    pub const fn ready_word(exec: u64) -> u64 {
        (exec << 2) | MARKER_READY_STATE
    }

    /// Validate one marker word read back from a PROC_EPOCH row.
    pub const fn read_word(word: u64) -> MarkerRead {
        if word == MARKER_UNPUBLISHED {
            MarkerRead::Unpublished
        } else if word == MARKER_DIRTY {
            MarkerRead::Dirty
        } else if word & MARKER_STATE_MASK == MARKER_READY_STATE {
            MarkerRead::Ready(word >> 2)
        } else {
            MarkerRead::Invalid
        }
    }
}

/// `JOURNAL_MARKER_CTL[0]`: Detailed-only admission control row, spent
/// permits plus the failed latch. Initialized once (zero) before
/// links; userspace never writes it.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct JournalAdmissionControl {
    pub spent: u64,
    pub failed: u64,
}

/// `WATCHED_FILES` key: the kernel's `vm_file->f_inode` identity
/// (`i_sb->s_dev`, `i_ino`), learned by calibration, never from `stat()`.
#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd, Debug, Hash)]
pub struct InstanceFileKey {
    pub dev: u64,
    pub ino: u64,
}

/// `INSTANCE_CALIB[0]`: the observer arms `tid`; the `uprobe_mmap` hook
/// records the first matching mapping's start and kernel file identity.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct InstanceCalib {
    pub tid: u32,
    pub _pad: u32,
    pub vm_start: u64,
    pub dev: u64,
    pub ino: u64,
    pub hits: u64,
}

/// `INSTANCE_COUNT[0]`: saturating-in-practice diagnostic counts.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct InstanceCounters {
    pub watched_hits: u64,
    pub local_bumps: u64,
    pub global_bumps: u64,
    pub remote: u64,
    pub shared: u64,
    pub storage_null: u64,
    pub overflow: u64,
    pub teardown_skips: u64,
    pub faults: u64,
    pub calib_hits: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceStamp {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceRecord {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceEntry {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceContinuity {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for EventRecord {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceFileKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceCalib {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for InstanceCounters {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for JournalAdmissionControl {}

/// Immutable seed for native construction of one owned START row. The original
/// timestamp remains S1's duration origin and the future native BEGIN time.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CallStartSeed {
    pub ts_ns: u64,
    pub image: ImageIdentity,
    pub object_required: u64,
}

const _: [(); 32] = [(); core::mem::size_of::<CallStartSeed>()];
const _: () = assert!(core::mem::align_of::<CallStartSeed>() == 8);
const _: () = assert!(core::mem::offset_of!(CallStartSeed, ts_ns) == 0);
const _: () = assert!(core::mem::offset_of!(CallStartSeed, image) == 8);
const _: () = assert!(core::mem::offset_of!(CallStartSeed, object_required) == 24);

/// What the entry probe stashes until the matching return. Replaces the
/// bare timestamp Phase 1b stored.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CallStart {
    pub ts_ns: u64,
    pub session: u64,
    pub slot_id: u64,
    pub mechanism: u64,
    /// Transient entry-time `pMechanism`; never copied to `Event`.
    pub mechanism_ptr: u64,
    pub flags: u64,
    /// `phSession` for C_OpenSession; 0 otherwise. Read only at return.
    pub out_ptr: u64,
    pub user_type: LoginUserType,
    /// Parameter shape decoded at entry (Phase 3), or `shape::NONE`.
    /// Decode happens in `p11_entry` since `pMechanism` is only live then;
    /// these fields carry the result to the return probe that builds
    /// `Event`.
    pub shape: u32,
    pub p0: u64,
    pub p1: u64,
    pub p2: u64,
    /// Async result/id scalar. Never rendered; only the state machine reads it.
    pub async_value: u64,
    /// Template attribute *types* only (never values), captured at entry
    /// since `pTemplate` is only guaranteed live then. See `Event` for the
    /// field-by-field meaning; these mirror it verbatim to the return probe.
    pub attr_types: [u64; MAX_ATTRS],
    pub attr_count: u32,
    pub attr_total: u32,
    pub attr_bools: u32,
    pub attr_bools_seen: u32,
    pub attr_types1: [u64; MAX_ATTRS],
    pub attr_count1: u32,
    pub attr_total1: u32,
    pub attr_bools1: u32,
    pub attr_bools_seen1: u32,
    pub capture: u32,
    pub target_function: u32,
    /// Finite required-object marker (H7): zero is ordinary, otherwise
    /// `descriptor_index + 1` (see `object_wire::validate_start_marker`).
    pub object_required: u64,
    pub image: ImageIdentity,
}

/// One completed call. Emitted at return only: a call with no return is
/// visible as in-flight in the aggregate maps, never as a partial event.
///
/// ## Decoded mechanism parameters
///
/// For mechanism shapes decoded in this phase, `shape` holds the shape code
/// (from the `shape` module) and `p0`, `p1`, `p2` hold shape-specific scalar
/// parameters:
///
/// - `RSA_PKCS_PSS`: p0 = hashAlg, p1 = mgf, p2 = sLen
/// - `GCM_V220`/`GCM_V240`: p0 = ulIvLen, p1 = ulAADLen, p2 = ulTagBits
///   (the shape code itself says which `CK_GCM_PARAMS` layout the decode
///   used; plain `GCM` never appears here, see the `shape` module docs)
///
/// For unknown or unhandled shapes, `shape` is `shape::NONE` and the `p*`
/// fields are meaningless.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Event {
    pub ts_ns: u64,
    pub duration_ns: u64,
    pub pid_tgid: u64,
    pub cgroup_id: u64,
    /// Raw handle. Pseudonymized in userspace; never written to output.
    pub session: u64,
    pub slot_id: u64,
    pub mechanism: u64,
    pub flags: u64,
    pub rv: u64,
    pub p0: u64,
    pub p1: u64,
    pub p2: u64,
    /// Async result/id scalar. Never rendered; only the state machine reads it.
    pub async_value: u64,
    pub slot: u32,
    pub target_function: u32,
    pub user_type: u32,
    pub shape: u32,
    pub attr_types: [u64; MAX_ATTRS],
    pub attr_count: u32,
    pub attr_total: u32,
    pub attr_bools: u32,
    pub attr_bools_seen: u32,
    pub attr_types1: [u64; MAX_ATTRS],
    pub attr_count1: u32,
    pub attr_total1: u32,
    pub attr_bools1: u32,
    pub attr_bools_seen1: u32,
    pub capture: u32,
    pub event_type: u32,
    pub image: ImageIdentity,
    pub child_image: ImageIdentity,
    /// Private current physical affiliation: 0 UNKNOWN, 1 positive original root.
    pub root_affiliation: u64,
}

/// One `EVENTS` ring record (Task 3 Stage A): the unchanged `Event` followed
/// by its private load-instance continuity. Kernel and userspace exchange
/// only this shape; every consumer that renders or reduces receives the bare
/// `Event`, so the continuity cannot reach a renderer by construction.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct EventRecord {
    pub event: Event,
    pub continuity: InstanceContinuity,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for CallStart {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for Event {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FunctionNameKey {}
