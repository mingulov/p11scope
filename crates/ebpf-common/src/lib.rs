//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Wire types and pure policies shared between the BPF programs and userspace.
//! Map wire types use `#[repr(C)]` so both sides read the same bytes. Pure
//! policy types, including `object_policy`, are not map or event layouts.
#![no_std]

/// Raw target words (handles, pointers, lengths) must not reach a log or a
/// report: implementing the trait for a listed type stops compiling, and so
/// does deriving it on any envelope that holds one.
#[macro_export]
macro_rules! never_implements {
    ($bound:path: $($type:ty),+ $(,)?) => {$(
        const _: () = {
            trait Unless<Marker> {
                fn holds() {}
            }
            impl<T: ?Sized> Unless<()> for T {}
            struct Implemented;
            impl<T: ?Sized + $bound> Unless<Implemented> for T {}
            let _ = <$type as Unless<_>>::holds;
        };
    )+};
}

pub mod counter_policy;
pub mod evidence_table;
pub mod inventory_callers;
pub mod inventory_info;
pub mod le_bytes;
#[cfg(test)]
mod live_drain_model;
pub mod loader_gate;
pub mod nest;
pub mod object_capture;
pub mod object_flow;
pub mod object_journal;
pub mod object_policy;
pub mod object_wire;

pub use counter_policy::CounterMode;
pub use pkcs11_module::layout::LinuxLayout;

/// Target-word reader for the shared object adapters.
///
/// BPF passes a zero-sized reader whose always-inlined method dissolves
/// into the adapter: no closure, no `FnMut::call_mut` shim, and no
/// 16-byte `Result` crossing a subprogram boundary (the 7.4 verifier
/// rejects the caller-stack out-pointer such a return leaves in R2).
/// Host tests wrap closures in `FnReader`. The `subprog_return_shape`
/// test enforces the BPF side.
pub trait WordReader {
    // `()` error is the established reader protocol: failure distinct
    // from any value including zero. A custom error type would ripple
    // through every adapter and spy for no benefit.
    #[allow(clippy::result_unit_err)]
    fn read_word(&mut self, addr: u64, layout: LinuxLayout) -> Result<u64, ()>;
}

/// Closure-backed reader for host tests (a concrete type, so it never
/// overlaps the `&mut R` impl below).
pub struct FnReader<F>(pub F);

impl<F> WordReader for FnReader<F>
where
    F: FnMut(u64, LinuxLayout) -> Result<u64, ()>,
{
    #[inline(always)]
    #[allow(clippy::result_unit_err)]
    fn read_word(&mut self, addr: u64, layout: LinuxLayout) -> Result<u64, ()> {
        (self.0)(addr, layout)
    }
}

impl<R> WordReader for &mut R
where
    R: WordReader,
{
    #[inline(always)]
    #[allow(clippy::result_unit_err)]
    fn read_word(&mut self, addr: u64, layout: LinuxLayout) -> Result<u64, ()> {
        (**self).read_word(addr, layout)
    }
}

/// Target byte-range reader for the shared info adapter (spec
/// §17.1): one bounded userspace copy per struct range. Like
/// [`WordReader`], BPF passes a zero-sized reader whose always-inlined
/// method dissolves into the adapter, and host tests wrap closures in
/// [`FnByteReader`].
pub trait InfoByteReader {
    // `()` error is the established reader protocol: failure distinct
    // from any value including zero.
    #[allow(clippy::result_unit_err)]
    fn read_bytes(&mut self, addr: u64, layout: LinuxLayout, out: &mut [u8]) -> Result<(), ()>;
}

/// Closure-backed byte reader for host tests (a concrete type, so it
/// never overlaps the `&mut R` impl below).
pub struct FnByteReader<F>(pub F);

impl<F> InfoByteReader for FnByteReader<F>
where
    F: FnMut(u64, LinuxLayout, &mut [u8]) -> Result<(), ()>,
{
    #[inline(always)]
    #[allow(clippy::result_unit_err)]
    fn read_bytes(&mut self, addr: u64, layout: LinuxLayout, out: &mut [u8]) -> Result<(), ()> {
        (self.0)(addr, layout, out)
    }
}

impl<R> InfoByteReader for &mut R
where
    R: InfoByteReader,
{
    #[inline(always)]
    #[allow(clippy::result_unit_err)]
    fn read_bytes(&mut self, addr: u64, layout: LinuxLayout, out: &mut [u8]) -> Result<(), ()> {
        (**self).read_bytes(addr, layout, out)
    }
}

/// Conventional x86 userspace code selectors accepted by the observer.
/// Exact equality is intentional: masking or narrowing would authorize an
/// ABI-dependent read for an unqualified selector.
#[inline(always)]
pub const fn target_layout_from_cs(cs: u64) -> Option<LinuxLayout> {
    match cs {
        0x33 => Some(LinuxLayout::Lp64),
        0x23 => Some(LinuxLayout::Ilp32),
        _ => None,
    }
}

#[inline(always)]
pub const fn normalize_target_word(value: u64, layout: LinuxLayout) -> u64 {
    match layout {
        LinuxLayout::Lp64 => value,
        LinuxLayout::Ilp32 => value as u32 as u64,
    }
}

/// Validate the complete target word span and return its inclusive end.
#[inline(always)]
pub fn target_word_end(address: u64, layout: LinuxLayout) -> Option<u64> {
    match layout {
        LinuxLayout::Lp64 => address.checked_add(7),
        LinuxLayout::Ilp32 if address <= u32::MAX as u64 - 3 => Some(address + 3),
        LinuxLayout::Ilp32 => None,
    }
}

pub const IA32_ARG_READ_FAILURE: u64 = 1u64 << 32;

/// Owner cleanup outcome for a healthy settle that abandoned at least one
/// live START: `P11_OWNER_CLEANUP_ABANDONED_START` in task_owner.h, which
/// the native owner fixture asserts at compile time. Only 1 is failure.
pub const OWNER_CLEANUP_ABANDONED_START: u32 = 2;

/// Address of one ia32 argument after the four-byte return address.
#[inline(always)]
pub fn ia32_arg_address(stack_pointer: u64, index: u32) -> Option<u64> {
    if index > 6 {
        return None;
    }
    let stack_pointer = stack_pointer & u32::MAX as u64;
    let offset = (u64::from(index) + 1).checked_mul(4)?;
    let address = stack_pointer.checked_add(offset)?;
    target_word_end(address, LinuxLayout::Ilp32)?;
    Some(address)
}

/// Execute the ia32 argument-read policy with a caller-supplied four-byte read.
#[inline(always)]
pub fn read_ia32_arg_with<F>(stack_pointer: u64, index: u32, read: F) -> u64
where
    F: FnOnce(u64) -> Result<u32, ()>,
{
    let Some(address) = ia32_arg_address(stack_pointer, index) else {
        return IA32_ARG_READ_FAILURE;
    };
    match read(address) {
        Ok(value) => u64::from(value),
        Err(()) => IA32_ARG_READ_FAILURE,
    }
}

/// Address of an ABI stack argument. LP64 places only argument seven here;
/// ILP32 places all seven supported arguments after the return address.
#[inline(always)]
pub fn target_stack_arg_address(stack_pointer: u64, index: u8, layout: LinuxLayout) -> Option<u64> {
    if layout == LinuxLayout::Ilp32 {
        return ia32_arg_address(stack_pointer, u32::from(index));
    }
    let offset = if index == 6 { 8 } else { return None };
    let address = normalize_target_word(stack_pointer, layout).checked_add(offset)?;
    target_word_end(address, layout)?;
    Some(address)
}

/// Attach slots. One slot per unique {object, file_offset} target, not
/// per function name — aliased names share a slot by construction.
/// The wide build is the release profile: an explicit, finite Detailed
/// qualification envelope, default since v0.7.0. The 512 build stays
/// available via `--no-default-features` as the comparison build.
/// Inventory selects its own checked pre-load endpoint capacity.
#[cfg(not(feature = "wide-detailed-2112"))]
pub const MAX_SLOTS: u32 = 512;
#[cfg(feature = "wide-detailed-2112")]
pub const MAX_SLOTS: u32 = 2_112;

/// Experimental slot-count candidate for the Package G (E11) dense/sparse
/// storage comparison. This is NEVER a sufficiency claim and NEVER gates
/// admission: production stays at MAX_SLOTS until a reviewed contract
/// qualifies a broader envelope.
pub const EXPERIMENTAL_SLOT_CANDIDATE: u32 = 8_192;

/// Native task-owner slot bound shared with `native/task_owner.c`. The
/// lookup checks, start-count bound and exec/exit cleanup loop all pin this
/// literal; they move together or not at all.
pub const NATIVE_OWNER_SLOT_BOUND: u32 = MAX_SLOTS;

/// Fixed static policy descriptors: count-only plus the 104 canonical
/// PKCS#11 function-table entries.
pub const MAX_DESCRIPTORS: u32 = 105;

/// Encode one static-slot attachment cookie. The low word remains the slot so
/// STATS, RV_COUNTS, START, and Event.slot keep their existing ABI.
pub const fn attach_cookie(slot: u32, descriptor: u32) -> u64 {
    slot as u64 | ((descriptor as u64) << 32)
}

/// Decode the aggregate slot from a static-slot attachment cookie.
pub const fn cookie_slot(cookie: u64) -> u32 {
    cookie as u32
}

/// Decode the fixed descriptor index from a static-slot attachment cookie.
pub const fn cookie_descriptor(cookie: u64) -> u32 {
    (cookie >> 32) as u32
}

const EXPORT_HOOK_ID_MASK: u32 = 0x00ff_ffff;

/// Encode one dynamic export attachment identity. Object and loader context
/// distinguish equal export sites; the low 24 bits remain the emitted hook id.
pub const fn export_attach_cookie(
    object_id: u32,
    context_case_id: u8,
    hook_id: u32,
) -> Option<u64> {
    if hook_id == 0 || hook_id > EXPORT_HOOK_ID_MASK {
        return None;
    }
    Some(((object_id as u64) << 32) | ((context_case_id as u64) << 24) | hook_id as u64)
}

/// Decode only a valid dynamic export attachment identity.
pub const fn decode_export_attach_cookie(cookie: u64) -> Option<(u32, u8, u32)> {
    let hook_id = cookie as u32 & EXPORT_HOOK_ID_MASK;
    if hook_id == 0 {
        return None;
    }
    Some(((cookie >> 32) as u32, (cookie >> 24) as u8, hook_id))
}

/// No argument is captured for this descriptor field.
pub const ARG_NONE: u8 = u8::MAX;

/// Per-slot capture and state-machine description. Every byte is fixed
/// userspace policy; BPF only follows these allowlisted indices.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotSemantics {
    pub operations: u16,
    pub transition: u8,
    pub lifecycle: u8,
    pub direct: u8,
    pub semantic_flags: u8,
    pub session_arg: u8,
    pub slot_arg: u8,
    pub mechanism_arg: u8,
    pub output_arg: u8,
    pub flags_arg: u8,
    pub user_type_arg: u8,
    pub template0_arg: u8,
    pub template_count0_arg: u8,
    pub template1_arg: u8,
    pub template_count1_arg: u8,
    pub async_name_arg: u8,
    pub async_value_arg: u8,
}

impl SlotSemantics {
    pub const COUNT_ONLY: Self = Self {
        operations: 0,
        transition: transition::NONE,
        lifecycle: lifecycle::NONE,
        direct: direct::NONE,
        semantic_flags: 0,
        session_arg: ARG_NONE,
        slot_arg: ARG_NONE,
        mechanism_arg: ARG_NONE,
        output_arg: ARG_NONE,
        flags_arg: ARG_NONE,
        user_type_arg: ARG_NONE,
        template0_arg: ARG_NONE,
        template_count0_arg: ARG_NONE,
        template1_arg: ARG_NONE,
        template_count1_arg: ARG_NONE,
        async_name_arg: ARG_NONE,
        async_value_arg: ARG_NONE,
    };

    #[cfg(feature = "user")]
    pub fn argument_indices(&self) -> impl Iterator<Item = u8> {
        [
            self.session_arg,
            self.slot_arg,
            self.mechanism_arg,
            self.output_arg,
            self.flags_arg,
            self.user_type_arg,
            self.template0_arg,
            self.template_count0_arg,
            self.template1_arg,
            self.template_count1_arg,
            self.async_name_arg,
            self.async_value_arg,
        ]
        .into_iter()
        .filter(|index| *index != ARG_NONE)
    }
}

pub mod operation {
    pub const DIGEST: u16 = 1 << 0;
    pub const SIGN: u16 = 1 << 1;
    pub const VERIFY: u16 = 1 << 2;
    pub const ENCRYPT: u16 = 1 << 3;
    pub const DECRYPT: u16 = 1 << 4;
    pub const SIGN_RECOVER: u16 = 1 << 5;
    pub const VERIFY_RECOVER: u16 = 1 << 6;
    pub const MESSAGE_ENCRYPT: u16 = 1 << 7;
    pub const MESSAGE_DECRYPT: u16 = 1 << 8;
    pub const MESSAGE_SIGN: u16 = 1 << 9;
    pub const MESSAGE_VERIFY: u16 = 1 << 10;
}

pub mod transition {
    pub const NONE: u8 = 0;
    pub const INITIALIZE: u8 = 1;
    pub const CONTINUE: u8 = 2;
    pub const UPDATE_WITH_OUTPUT: u8 = 3;
    pub const FINISH_WITH_OUTPUT: u8 = 4;
    pub const FINISH_ALWAYS: u8 = 5;
    pub const RETAIN_ALWAYS: u8 = 6;
    pub const FINISH_ON_SUCCESS: u8 = 7;
}

pub mod lifecycle {
    pub const NONE: u8 = 0;
    pub const OPEN_SESSION: u8 = 1;
    pub const CLOSE_SESSION: u8 = 2;
    pub const CLOSE_ALL_SESSIONS: u8 = 3;
    pub const FINALIZE: u8 = 4;
    pub const LOGIN: u8 = 5;
    pub const LOGOUT: u8 = 6;
    pub const FIND_INIT: u8 = 7;
    pub const FIND_FINAL: u8 = 8;
    pub const SESSION_CANCEL: u8 = 9;
    pub const SET_OPERATION_STATE: u8 = 10;
    pub const ASYNC_COMPLETE: u8 = 11;
    pub const ASYNC_GET_ID: u8 = 12;
    pub const ASYNC_JOIN: u8 = 13;
    /// C_FindObjects while a search is active; success keeps it active.
    pub const FIND_OPERATION: u8 = 14;
    /// C_Initialize: initialization-era boundary (P4, owner 2026-10-29).
    /// Appended; no existing value renumbered. Distinct from
    /// `transition::INITIALIZE` (operation initialization).
    pub const CRYPTOKI_INITIALIZE: u8 = 15;
}

pub mod direct {
    pub const NONE: u8 = 0;
    pub const GENERATE_KEY: u8 = 1;
    pub const GENERATE_KEY_PAIR: u8 = 2;
    pub const WRAP: u8 = 3;
    pub const UNWRAP: u8 = 4;
    pub const DERIVE: u8 = 5;
    pub const ENCAPSULATE: u8 = 6;
    pub const DECAPSULATE: u8 = 7;
    pub const WRAP_AUTHENTICATED: u8 = 8;
    pub const UNWRAP_AUTHENTICATED: u8 = 9;
}

pub mod semantic_flags {
    /// A successful NULL pMechanism cancels the named operation.
    pub const NULL_MECHANISM_CANCEL: u8 = 1 << 0;
    /// Template values are outputs; capture attribute types only.
    pub const TEMPLATE0_TYPES_ONLY: u8 = 1 << 1;
}

/// Log2 latency buckets: bucket i holds durations in [2^(i-1), 2^i) ns,
/// bucket 0 holds 0ns, bucket 31 is a catch-all for >= 2^30 ns (~1.07s).
pub const LATENCY_BUCKETS: usize = 32;

/// CONFIG map indices.
pub const CFG_FLAGS: u32 = 0;
/// Packed `task_newtask` field offsets, present only for cgroup event capture.
/// The low CONFIG cell remains the sole scope/policy owner.
pub const CFG_TASK_NEWTASK_OFFSETS: u32 = 1;
/// Bit shift of the packed child PID field offset.
pub const CFG_TASK_NEWTASK_PID_OFFSET: u32 = 0;
/// Bit shift of the packed clone flags field offset.
pub const CFG_TASK_NEWTASK_CLONE_FLAGS_OFFSET: u32 = 16;
const CFG_TASK_NEWTASK_OFFSET_MASK: u64 = u16::MAX as u64;
const CFG_TASK_NEWTASK_OFFSETS_VALID: u64 = 1 << 32;
const CFG_TASK_NEWTASK_OFFSETS_KNOWN: u64 = CFG_TASK_NEWTASK_OFFSETS_VALID
    | (CFG_TASK_NEWTASK_OFFSET_MASK << CFG_TASK_NEWTASK_PID_OFFSET)
    | (CFG_TASK_NEWTASK_OFFSET_MASK << CFG_TASK_NEWTASK_CLONE_FLAGS_OFFSET);

/// Pack checked tracepoint offsets into the second CONFIG cell.
pub const fn pack_task_newtask_offsets(pid: u16, clone_flags: u16) -> u64 {
    CFG_TASK_NEWTASK_OFFSETS_VALID
        | ((pid as u64) << CFG_TASK_NEWTASK_PID_OFFSET)
        | ((clone_flags as u64) << CFG_TASK_NEWTASK_CLONE_FLAGS_OFFSET)
}

/// Decode a packed task_newtask offset cell, rejecting absence and unknown bits.
pub const fn unpack_task_newtask_offsets(value: u64) -> Option<(usize, usize)> {
    if value & CFG_TASK_NEWTASK_OFFSETS_VALID == 0 || value & !CFG_TASK_NEWTASK_OFFSETS_KNOWN != 0 {
        return None;
    }
    Some((
        ((value >> CFG_TASK_NEWTASK_PID_OFFSET) & CFG_TASK_NEWTASK_OFFSET_MASK) as usize,
        ((value >> CFG_TASK_NEWTASK_CLONE_FLAGS_OFFSET) & CFG_TASK_NEWTASK_OFFSET_MASK) as usize,
    ))
}

/// CONFIG flag bits.
pub const FLAG_PID_FILTER: u64 = 1 << 0;
pub const FLAG_CGROUP_FILTER: u64 = 1 << 1;
pub const FLAG_SYSTEM_FILTER: u64 = 1 << 6;
pub const FLAG_POLICY_ALLOWLISTED: u64 = 1 << 2;
pub const FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA: u64 = 1 << 3;
pub const FLAG_POLICY_AGGREGATE: u64 = 1 << 4;
pub const FLAG_PAUSE_ENABLED: u64 = 1 << 5;
/// Dedicated compact inventory object. Detailed objects deliberately reject it.
pub const FLAG_POLICY_INVENTORY: u64 = 1 << 7;
/// 6.14 Option B: extensive mode arms the exec-time exe-identity word
/// in EXEC records (`--track-short-lived`, default off). Detailed
/// objects arm it per capture; inventory objects accept it beside one
/// scope, and userspace arms it only where the (ticket, exe) join is
/// possible (the Callers flavor outside PID scope).
pub const FLAG_TRACK_SHORT_LIVED: u64 = 1 << 8;
/// In-place count-only downgrades may occur in this capture: the
/// Detailed entry reads the slot's `SLOT_COUNT_ONLY` cell only when
/// this bit is set, so unarmed sessions pay zero switch lookups.
/// Published once at load (CONFIG freezes right after); userspace
/// arms only sessions that may downgrade, and downgrade refuses
/// when unarmed. Inventory objects refuse it (no switch there).
pub const FLAG_COUNT_ONLY_ARMED: u64 = 1 << 9;

/// Inventory accepts one external scope and its own policy, without detail or pause.
/// Exe identity for unidentified callers: the bit rides beside one scope in the
/// Callers flavor only (uniform validator; the publisher arms selectively, mirroring
/// Detailed aggregate-plus-bit). The Callers in-kernel `scope_auth` and the userspace
/// publisher share this gate; every other inventory build keeps the exact gate below.
pub const fn valid_inventory_config(flags: u64) -> bool {
    let base = flags & !FLAG_TRACK_SHORT_LIVED;
    base == (FLAG_POLICY_INVENTORY | FLAG_PID_FILTER)
        || base == (FLAG_POLICY_INVENTORY | FLAG_CGROUP_FILTER)
        || base == (FLAG_POLICY_INVENTORY | FLAG_SYSTEM_FILTER)
}

/// The exact inventory gate for non-Callers builds: one scope plus the
/// inventory policy, compared exactly, with no exe-identity bit. The
/// Callers flavor is the only inventory build that ever arms the bit,
/// so every other inventory object keeps byte-identical codegen on
/// this gate. `const`, like its sibling, so both inline into `scope_auth`
/// without leaving a symbol.
pub const fn valid_inventory_config_exact(flags: u64) -> bool {
    flags == (FLAG_POLICY_INVENTORY | FLAG_PID_FILTER)
        || flags == (FLAG_POLICY_INVENTORY | FLAG_CGROUP_FILTER)
        || flags == (FLAG_POLICY_INVENTORY | FLAG_SYSTEM_FILTER)
}

pub const INVENTORY_COOKIE_TAG: u32 = 0x5055_5347;
pub const INVENTORY_USAGE_VERSION: u32 = 1;
pub const INVENTORY_OWNER_LIMIT: u64 = 64;
pub const USAGE_EVIDENCE_INVALID_CONFIG: u32 = 0;
pub const USAGE_EVIDENCE_INVALID_COOKIE: u32 = 1;
pub const USAGE_EVIDENCE_INVALID_STATE: u32 = 2;
pub const USAGE_EVIDENCE_CELLS: u32 = 3;

/// Loader publishes the checked runtime capacity before any links. USAGE map
/// metadata must independently agree; this value does not allocate or budget it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InventoryUsageConfig {
    pub version: u32,
    pub endpoint_capacity: u32,
}

impl InventoryUsageConfig {
    pub const fn is_valid(self) -> bool {
        self.version == INVENTORY_USAGE_VERSION && self.endpoint_capacity != 0
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for InventoryUsageConfig {}

/// The low word denotes a physical endpoint only after the exact tag and the
/// approved runtime bound match. Zero is never an inventory cookie.
pub const fn inventory_cookie_endpoint(cookie: u64, capacity: u32) -> Option<u32> {
    let endpoint = cookie as u32;
    if cookie >> 32 != INVENTORY_COOKIE_TAG as u64 || endpoint >= capacity {
        None
    } else {
        Some(endpoint)
    }
}

/// Shared monotonic decision with target-specific atomic operations supplied by
/// the caller. `load` must be an aligned atomic load; `set_if_zero` must return
/// the previous value from an atomic compare-exchange of exactly 0 to 1.
/// No cell may be reset/reused within a retained session. A positive bit says
/// an attached endpoint executed, without caller or provider-instance attribution.
#[inline(always)]
pub fn inventory_mark_used_with(
    load: impl FnOnce() -> u64,
    set_if_zero: impl FnOnce() -> u64,
) -> bool {
    match load() {
        0 => matches!(set_if_zero(), 0 | 1),
        1 => true,
        _ => false,
    }
}

pub const STOP_GATE_STOP: u64 = 1 << 63;
pub const STOP_GATE_COUNT_MASK: u64 = STOP_GATE_STOP - 1;

/// Stop-gate admission (plan 2026-09-23 Task 1). `read` must be an atomic
/// compare-exchange read of the shared word (CAS(p, 0, 0)); `add` must be a
/// non-fetch atomic add whose result is never consumed. Returns true when the
/// caller is admitted and MUST call `add(-1)` exactly once when its guarded
/// body has finished all capture accesses.
#[inline(always)]
pub fn stop_gate_admit_with(mut read: impl FnMut() -> u64, mut add: impl FnMut(i64)) -> bool {
    if read() & STOP_GATE_STOP != 0 {
        return false;
    }
    add(1);
    if read() & STOP_GATE_STOP != 0 {
        add(-1);
        return false;
    }
    true
}

/// A loaded program may observe only an explicitly selected scope under one
/// immutable capture policy. Unknown and multi-bit configurations fail closed.
/// Pause rides beside PID scope, or beside a cgroup scope carrying the
/// owned child's PID_FILTER row (run-tree sessions); system scope never
/// pauses, since no one process owns a machine-wide receipt.
pub const fn valid_config(flags: u64) -> bool {
    let scope = flags & (FLAG_PID_FILTER | FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER);
    let policy = flags
        & (FLAG_POLICY_ALLOWLISTED
            | FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA
            | FLAG_POLICY_AGGREGATE);
    let known = FLAG_PID_FILTER
        | FLAG_CGROUP_FILTER
        | FLAG_SYSTEM_FILTER
        | FLAG_POLICY_ALLOWLISTED
        | FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA
        | FLAG_POLICY_AGGREGATE
        | FLAG_PAUSE_ENABLED
        | FLAG_TRACK_SHORT_LIVED
        | FLAG_COUNT_ONLY_ARMED;
    matches!(
        scope,
        FLAG_PID_FILTER | FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER
    ) && matches!(
        policy,
        FLAG_POLICY_ALLOWLISTED | FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA | FLAG_POLICY_AGGREGATE
    ) && flags & !known == 0
        && (flags & FLAG_PAUSE_ENABLED == 0
            || scope == FLAG_PID_FILTER
            || scope == FLAG_CGROUP_FILTER)
}

mod discovery;
pub use discovery::*;

/// Per-slot aggregates. `entered - returned` is the in-flight count;
/// they are separate counters precisely so a call that never returns is
/// visible rather than silently absent.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SlotStats {
    pub entered: u64,
    pub returned: u64,
    pub errors: u64,
    pub total_ns: u64,
    pub max_ns: u64,
    pub buckets: [u64; LATENCY_BUCKETS],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CountStats {
    pub entered: u64,
    pub returned: u64,
    pub errors: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TimestampStats {
    pub entered: u64,
    pub returned: u64,
    pub errors: u64,
    pub total_ns: u64,
    pub max_ns: u64,
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for CountStats {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for TimestampStats {}

impl SlotStats {
    pub const ZERO: Self = Self {
        entered: 0,
        returned: 0,
        errors: 0,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; LATENCY_BUCKETS],
    };
}

/// Key for the in-flight start-timestamp map. `pid_tgid` is the raw
/// `bpf_get_current_pid_tgid()` value: distinct threads calling the same
/// function concurrently get distinct entries.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StartKey {
    pub pid_tgid: u64,
    pub slot: u32,
    pub _pad: u32,
}

/// Key for the CK_RV distribution map.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RvKey {
    pub slot: u32,
    pub _pad: u32,
    pub rv: u64,
}

/// Independent per-CPU evidence cells. No lossy path shares a counter.
pub const EVIDENCE_RING_LOSS: u32 = 0;
pub const EVIDENCE_START_INSERT_FAILURES: u32 = 1;
pub const EVIDENCE_UNMATCHED_RETURNS: u32 = 2;
pub const EVIDENCE_RV_UPDATE_FAILURES: u32 = 3;
pub const EVIDENCE_CGROUP_SCOPE_FAILURES: u32 = 4;
pub const EVIDENCE_SEMANTIC_CAPTURE_FAILURES: u32 = 5;
pub const EVIDENCE_TEMPLATE_TAIL_FAILURES: u32 = 6;
pub const EVIDENCE_UNREGISTERED_MECHANISMS: u32 = 7;
pub const EVIDENCE_ABI_REFUSALS: u32 = 8;
/// Length stash insert failures (spec §8.2): the `EVIDENCE_START`
/// insert failed (full map), so the call runs without retention.
pub const EVIDENCE_LENGTH_INSERT_FAILURES: u32 = 9;
/// Length stash mismatches (spec §8.2): the return's START stamp or
/// layout disagreed with the retained row; deleted and counted, never
/// a guessed length.
pub const EVIDENCE_LENGTH_STASH_MISMATCHES: u32 = 10;
/// Same-object nested entries suppressed as internal (v081): the
/// wrapper -> inner second probe firing of one application call. The
/// outer call still counts; this cell counts the suppressed inners.
pub const EVIDENCE_NEST_SUPPRESSED: u32 = 11;
/// Entries counted normally because nesting was untracked (v081):
/// the thread stack was full, the NEST insert failed, or the
/// stuck-frame breaker tripped (an untracked tail-jump wrapper,
/// which never returns, also opens no `START`). Kernel-written
/// only (BPF atomic adds);
/// SLOT_OBJECT publication failures are retained userspace-side
/// and derived into the published value at the read seams, never
/// written to this cell: a mixed nesting-gap unit, never a pure
/// entry count. A nonzero cell means some same-object nesting
/// may still be double-counted and seals PARTIAL.
pub const EVIDENCE_NEST_UNTRACKED: u32 = 12;
pub const EVIDENCE_CELLS: u32 = 13;

/// Keymeta Task 7 (spec §17.4): the `INFO_EVIDENCE` cells — insert
/// failures, unmatched returns, nested overwrites, stash
/// mismatches, INFO ring losses (a full ring submits nothing,
/// so the loss counts here, never in the shared ring-loss
/// counter) and abandoned in-flight calls (rows the exit/exec
/// drain retires for threads that never returned). Never silent,
/// never folded into `EVIDENCE`.
pub const INFO_EVIDENCE_INSERT_FAILURES: u32 = 0;
pub const INFO_EVIDENCE_UNMATCHED_RETURNS: u32 = 1;
pub const INFO_EVIDENCE_NESTED_OVERWRITES: u32 = 2;
pub const INFO_EVIDENCE_STASH_MISMATCHES: u32 = 3;
pub const INFO_EVIDENCE_RING_LOSS: u32 = 4;
pub const INFO_EVIDENCE_ABANDONED_CALLS: u32 = 5;
pub const INFO_EVIDENCE_CELLS: u32 = 6;

/// Hash-map capacities. The opt-in induced-gap build shrinks both maps so
/// their independent failure counters can be exercised deterministically.
#[cfg(not(feature = "small-state-maps"))]
pub const START_ENTRIES: u32 = 16_384;
#[cfg(feature = "small-state-maps")]
pub const START_ENTRIES: u32 = 1;
#[cfg(all(not(feature = "small-state-maps"), not(feature = "wide-detailed-2112")))]
pub const RV_ENTRIES: u32 = 4_096;
#[cfg(all(not(feature = "small-state-maps"), feature = "wide-detailed-2112"))]
pub const RV_ENTRIES: u32 = 8_192;
#[cfg(feature = "small-state-maps")]
pub const RV_ENTRIES: u32 = 1;

/// Bucket index for a duration. Saturates into the last bucket so a
/// pathologically long call is still counted, never dropped.
pub const fn bucket_of(ns: u64) -> u32 {
    if ns == 0 {
        return 0;
    }
    let idx = 64 - ns.leading_zeros();
    if idx as usize >= LATENCY_BUCKETS {
        (LATENCY_BUCKETS - 1) as u32
    } else {
        idx
    }
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for SlotStats {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for StartKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for RvKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for SlotSemantics {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for DiscoveryRecord {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for StateKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for StartState {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PauseKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for MemberFileKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for MemberStop {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for MemberStopConfig {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for MemberFileAnswer {}

mod event_vocabulary;
pub use event_vocabulary::*;

mod ownership;
pub use ownership::*;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod safe_capture;

#[cfg(test)]
mod inventory_tests;
#[cfg(test)]
mod stop_gate_tests;
