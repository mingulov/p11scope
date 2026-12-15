//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Wire types and pure policies shared between the BPF programs and userspace.
//! Map wire types use `#[repr(C)]` so both sides read the same bytes. Pure
//! policy types, including `object_policy`, are not map or event layouts.
#![no_std]

pub mod counter_policy;
pub mod evidence_table;
pub mod inventory_callers;
pub mod inventory_info;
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
#[repr(C)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct MemberStopConfig {
    pub active: u32,
    pub exempt_tgid: u32,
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
pub const EVIDENCE_CELLS: u32 = 11;

/// Keymeta Task 7 (spec §17.4): the `INFO_EVIDENCE` cells — insert
/// failures, unmatched returns, nested overwrites, stash
/// mismatches and INFO ring losses (a full ring submits nothing,
/// so the loss counts here, never in the shared ring-loss
/// counter). Never silent, never folded into `EVIDENCE`.
pub const INFO_EVIDENCE_INSERT_FAILURES: u32 = 0;
pub const INFO_EVIDENCE_UNMATCHED_RETURNS: u32 = 1;
pub const INFO_EVIDENCE_NESTED_OVERWRITES: u32 = 2;
pub const INFO_EVIDENCE_STASH_MISMATCHES: u32 = 3;
pub const INFO_EVIDENCE_RING_LOSS: u32 = 4;
pub const INFO_EVIDENCE_CELLS: u32 = 5;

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

/// Mechanism parameter shape codes. Userspace maps the registry's shape
/// string to one of these and publishes it into MECH_SHAPE, keyed by
/// mechanism id; only shapes this phase decodes get a non-NONE code, and
/// an absent/unrecognized shape degrades to NONE (decode nothing) — the
/// Unknown shapes degrade to no parameter capture.
///
/// `GCM` is the *registry-level* code only: it is what `MECH_SHAPE` maps a
/// GCM-capable mechanism id to (`shapes::code_for`), and what
/// `decode_params` looks up to decide "attempt a GCM decode for this
/// mechanism." It is never the code an actual decoded `Event` carries —
/// `CK_GCM_PARAMS` has two incompatible struct layouts in the wild (see
/// `GCM_V220`/`GCM_V240`), and which one applied is only known once
/// `ulParameterLen` is read at decode time, so the decode result is
/// tagged with the specific layout, not the generic `GCM` code.
pub mod shape {
    pub const NONE: u32 = 0;
    pub const RSA_PKCS_PSS: u32 = 1;
    pub const GCM: u32 = 2;
    /// A `CK_GCM_PARAMS` decoded per the legacy PKCS#11 v2.20 layout:
    /// `pIv`@0 `ulIvLen`@8 `pAAD`@16 `ulAADLen`@24 `ulTagBits`@32, 40 bytes
    /// total (`ulParameterLen == 40`).
    pub const GCM_V220: u32 = 3;
    /// A `CK_GCM_PARAMS` decoded per the current v2.40/OASIS layout, which
    /// inserts `ulIvBits` at offset 16 and pushes the rest out: `pIv`@0
    /// `ulIvLen`@8 `ulIvBits`@16 `pAAD`@24 `ulAADLen`@32 `ulTagBits`@40, 48
    /// bytes total (`ulParameterLen == 48`) — what `cryptoki_sys::CK_GCM_PARAMS`
    /// actually is.
    pub const GCM_V240: u32 = 4;
}

/// MECH_SHAPE map capacity. 336 mechanisms are registered upstream today;
/// this covers that several times over.
pub const MAX_MECH_SHAPES: u32 = 1024;

/// Bit positions for policy-allowlisted boolean attributes in attr_bools bitmask.
/// Each bit represents whether that attribute was observed as true.
pub mod attr_bool {
    pub const TYPES_AND_BITS: [(u32, u32); 11] = [
        (0x01, 0),
        (0x02, 1),
        (0x103, 2),
        (0x104, 3),
        (0x105, 4),
        (0x106, 5),
        (0x107, 6),
        (0x108, 7),
        (0x10A, 8),
        (0x10C, 9),
        (0x162, 10),
    ];
    /// CKA_TOKEN (PKCS#11 type 0x01) — bit 0
    pub const TOKEN: u32 = 1 << 0;
    /// CKA_PRIVATE (PKCS#11 type 0x02) — bit 1
    pub const PRIVATE: u32 = 1 << 1;
    /// CKA_SENSITIVE (PKCS#11 type 0x103) — bit 2
    pub const SENSITIVE: u32 = 1 << 2;
    /// CKA_ENCRYPT (PKCS#11 type 0x104) — bit 3
    pub const ENCRYPT: u32 = 1 << 3;
    /// CKA_DECRYPT (PKCS#11 type 0x105) — bit 4
    pub const DECRYPT: u32 = 1 << 4;
    /// CKA_WRAP (PKCS#11 type 0x106) — bit 5
    pub const WRAP: u32 = 1 << 5;
    /// CKA_UNWRAP (PKCS#11 type 0x107) — bit 6
    pub const UNWRAP: u32 = 1 << 6;
    /// CKA_SIGN (PKCS#11 type 0x108) — bit 7
    pub const SIGN: u32 = 1 << 7;
    /// CKA_VERIFY (PKCS#11 type 0x10A) — bit 8
    pub const VERIFY: u32 = 1 << 8;
    /// CKA_DERIVE (PKCS#11 type 0x10C) — bit 9
    pub const DERIVE: u32 = 1 << 9;
    /// CKA_EXTRACTABLE (PKCS#11 type 0x162) — bit 10
    pub const EXTRACTABLE: u32 = 1 << 10;

    /// Map a PKCS#11 attribute type to its bit position, if allowlisted.
    /// Returns Some(bit_position) for recognized attributes, None otherwise.
    pub const fn bit_for_attr_type(attr_type: u64) -> Option<u32> {
        if attr_type > u32::MAX as u64 {
            return None;
        }
        let attr_type = attr_type as u32;
        let mut index = 0;
        while index < TYPES_AND_BITS.len() {
            if TYPES_AND_BITS[index].0 == attr_type {
                return Some(TYPES_AND_BITS[index].1);
            }
            index += 1;
        }
        None
    }
}

/// Sentinels. Zero is a legal PKCS#11 value for some of these, so absence
/// gets its own out-of-band marker.
pub const MECH_NONE: u64 = u64::MAX;
pub const SESSION_NONE: u64 = u64::MAX;
pub const USER_TYPE_NONE: u32 = u32::MAX;
pub const FUNCTION_NONE: u32 = u32::MAX;

/// Preserve only exact CKU_SO, CKU_USER and CKU_CONTEXT_SPECIFIC values.
/// Validate the complete target word before narrowing so an unknown LP64
/// value cannot alias a recognized login type or its semantic exemption.
#[inline(always)]
pub const fn finite_login_user_type(raw: u64) -> u32 {
    match raw {
        0..=2 => raw as u32,
        _ => USER_TYPE_NONE,
    }
}

/// Longest published standard function name in the 3.2 table.
pub const FUNCTION_NAME_MAX_BYTES: usize = 27;

/// Exact bounded C-string key for the immutable standard async catalog.
/// The extra zero byte avoids implicit tail padding in the 32-byte map key.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct FunctionNameKey {
    pub len: u32,
    pub bytes: [u8; FUNCTION_NAME_MAX_BYTES + 1],
}

impl FunctionNameKey {
    pub fn from_bytes(snapshot: &[u8]) -> Option<Self> {
        if snapshot.len() > FUNCTION_NAME_MAX_BYTES + 2 {
            return None;
        }
        let len = snapshot.iter().position(|byte| *byte == 0)?;
        if len > FUNCTION_NAME_MAX_BYTES {
            return None;
        }
        let mut key = Self {
            len: len as u32,
            ..Self::default()
        };
        key.bytes[..len].copy_from_slice(&snapshot[..len]);
        Some(key)
    }
}

/// Only immediate success or pending means the provider accepted enough of a
/// mechanism-bearing request for safe return-time membership capture.
pub const fn return_allows_mechanism(rv: u64) -> bool {
    matches!(rv, 0 | 0x204)
}

pub mod event_type {
    pub const CALL: u32 = 0;
    pub const FORK: u32 = 1;
    /// Process creation with `CLONE_INTO_CGROUP`; the private marker carries
    /// no clone flags or other task data across the Event ABI.
    pub const FORK_INTO_CGROUP: u32 = 2;
}

pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// Classify task_newtask without carrying clone flags through the Event ABI.
pub const fn classify_task_newtask(clone_flags: u64) -> Option<u32> {
    if clone_flags & CLONE_THREAD != 0 {
        None
    } else if clone_flags & CLONE_INTO_CGROUP != 0 {
        Some(event_type::FORK_INTO_CGROUP)
    } else {
        Some(event_type::FORK)
    }
}

/// Capture-state bits stored in CallStart/Event. Pointer values themselves
/// never cross the boundary except C_OpenSession's temporary out-pointer.
pub mod capture {
    pub const MECHANISM_MASK: u32 = 0b11;
    pub const MECHANISM_NONE: u32 = 0;
    pub const MECHANISM_NULL: u32 = 1;
    pub const MECHANISM_UNREADABLE: u32 = 2;
    pub const MECHANISM_VALUE: u32 = 3;

    pub const OUTPUT_SHIFT: u32 = 2;
    pub const OUTPUT_MASK: u32 = 0b11 << OUTPUT_SHIFT;
    pub const OUTPUT_NONE: u32 = 0 << OUTPUT_SHIFT;
    pub const OUTPUT_NULL: u32 = 1 << OUTPUT_SHIFT;
    pub const OUTPUT_NON_NULL: u32 = 2 << OUTPUT_SHIFT;
    pub const OUTPUT_UNREADABLE: u32 = 3 << OUTPUT_SHIFT;

    pub const ARG_READ_FAILURE: u32 = 1 << 4;
    pub const ASYNC_SESSION: u32 = 1 << 5;
    pub const ASYNC_VALUE_UNREADABLE: u32 = 1 << 6;
    /// The published mechanism id is outside `MECH_SHAPE` (no registry
    /// membership, no parameter shape). Set by the Detailed return path
    /// only (the journal lane keeps withholding), beside
    /// `MECHANISM_VALUE`: the id and its call/error counts are
    /// published, parameters stay undecoded, and the
    /// `EVIDENCE_UNREGISTERED_MECHANISMS` total still counts every
    /// occurrence in both lanes. Orthogonal to the state enums above:
    /// masked comparisons are unaffected. Set at entry only by the
    /// unsafe diagnostic arm (whose builds never carry the journal
    /// object); the frozen journal BEGIN `CAPTURE_MASK` refuses it.
    /// Never cleared.
    pub const MECHANISM_UNREGISTERED: u32 = 1 << 7;

    /// The slot's `SLOT_COUNT_ONLY` bit as the entry saw it,
    /// stored in `CallStart.capture` for the return. Transport-only:
    /// outside every capture state and flag (all masked comparisons
    /// keep working with it set) and outside the frozen H7 capture
    /// mask (a switched call Skips or Gaps in `begin_action`, never
    /// Call, so the native BEGIN capture check never sees it). The
    /// return resolves this stored bit and masks it from the emitted
    /// capture word, so a userspace flip between entry and return
    /// cannot split the call.
    pub const COUNT_ONLY_SWITCHED: u32 = 1 << 8;

    /// The stored-bit contribution for an entry that observed
    /// `switched`: the transport bit, or zero.
    pub const fn switched_flag(switched: bool) -> u32 {
        if switched {
            COUNT_ONLY_SWITCHED
        } else {
            0
        }
    }

    /// Whether the entry observed the slot switched.
    pub const fn switched_at_entry(capture: u32) -> bool {
        capture & COUNT_ONLY_SWITCHED != 0
    }

    /// The emitted capture word: the transport bit cleared.
    pub const fn without_switch_bit(capture: u32) -> u32 {
        capture & !COUNT_ONLY_SWITCHED
    }
}

/// Ring buffer capacity in bytes. Must be a power of two and page-aligned.
/// 32 MiB holds 89,240 current 368-byte event records (+8 header bytes each),
/// about 170 ms of observer stall at the fastest measured hosted-runner rate
/// (about 528k calls/s, one record per call) and about 470 ms at 190k
/// calls/s, which covers the 166-672 ms drain stalls seen on a loaded host
/// for all but the worst. The 4 MiB default held 11,155 (about 21 ms) and
/// overflowed on a fast runner during a 24 ms drain gap; the 256 KiB
/// default before it held 780 (audit F1). One ring per capture session,
/// shared by all CPUs, charged as locked kernel memory (about 33.7 MB). The
/// `small-ring` feature (off by default; the default build is unaffected)
/// shrinks this to one page so the induced-gap test (Task 7,
/// `scripts/verify-induced-gaps.sh`) can force ring-buffer loss
/// deliberately with a high call rate.
#[cfg(not(feature = "small-ring"))]
pub const RING_BYTES: u32 = 32 * 1024 * 1024;
#[cfg(feature = "small-ring")]
pub const RING_BYTES: u32 = 4096;

/// EVENTS capacity for a capture whose journal (Joint key-operations)
/// lane is active, sized at load; every other capture keeps
/// [`RING_BYTES`]. A journaled call writes a 224 B START and a 632 B END
/// (648 B with `--key-sizes`, when the length trailer rides along),
/// so 4 MiB holds about 0.45 s at 10,000 calls/s, less than one large
/// quantum's seal; 16 MiB holds about 1.9 s and 32 MiB about 3.9 s. Since
/// the default ring grew to 32 MiB this equals [`RING_BYTES`] (never
/// smaller), so the lane adds no locked kernel memory over the default.
pub const JOINT_RING_BYTES: u32 = 32 * 1024 * 1024;
const _: () = assert!(JOINT_RING_BYTES.is_power_of_two() && JOINT_RING_BYTES >= RING_BYTES);

/// Maximum template attributes captured per event.
pub const MAX_ATTRS: usize = 8;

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

/// One loader gate row, shared with native `struct loader_gate_row`.
/// BPF owns every field; userspace sets `acked` once per retired
/// generation after its T-L3 acknowledgement completes. Userspace never
/// reads rows into output (privacy); the BPF map needs the value type.
/// `state` is 64 bits: the BPF backend selects compare-and-swap only
/// at 64 bits, and claim/retire each need exactly one CAS winner.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoaderGateRow {
    pub generation: u64,
    pub state: u64,
    pub disposition: u32,
    pub acked: u32,
    pub last_gen: u32,
}

/// LOADER_GATE_CTL[0], shared with native `struct loader_gate_control`.
/// Before links, the loader publishes limit=LOADER_GATE_SLOTS and all
/// other fields zero, then freezes userspace mutation. While linked,
/// BPF alone mutates. Counting cells saturate, never wrap.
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
    pub user_type: u32,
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    fn ia32_oracle(stack_pointer: u64, index: u32) -> Option<u64> {
        if index > 6 {
            return None;
        }
        let base = u128::from(stack_pointer & 0xffff_ffff);
        let address = base + (u128::from(index) + 1) * 4;
        (address + 3 <= 0xffff_ffff).then_some(address as u64)
    }

    #[test]
    fn ia32_argument_reader_matches_literal_address_and_value_oracle() {
        for stack_pointer in [0x1000, 0xaaaa_aaaa_0000_1000, u32::MAX as u64 - 31] {
            for index in 0..=6 {
                let expected_address = ia32_oracle(stack_pointer, index);
                let calls = Cell::new(0);
                let actual = read_ia32_arg_with(stack_pointer, index, |address| {
                    calls.set(calls.get() + 1);
                    assert_eq!(Some(address), expected_address);
                    Ok(if index == 0 { 0 } else { u32::MAX })
                });
                assert_eq!(actual, if index == 0 { 0 } else { u32::MAX as u64 });
                assert_eq!(calls.get(), 1);
            }
        }
    }

    #[test]
    fn ia32_argument_reader_refuses_without_read_and_uses_exact_sentinel() {
        for (stack_pointer, index) in [
            (0x1000, 7),
            (0x1000, u32::MAX),
            (u32::MAX as u64 - 30, 6),
            (0xffff_ffff_ffff_ffff, 0),
        ] {
            let calls = Cell::new(0);
            let actual = read_ia32_arg_with(stack_pointer, index, |_| {
                calls.set(calls.get() + 1);
                Ok(0)
            });
            assert_eq!(actual, IA32_ARG_READ_FAILURE);
            assert_eq!(calls.get(), 0);
            assert_eq!(ia32_oracle(stack_pointer, index), None);
        }
    }

    #[test]
    fn ia32_argument_reader_propagates_read_failure_as_exact_sentinel() {
        let calls = Cell::new(0);
        let actual = read_ia32_arg_with(0x1000, 3, |address| {
            calls.set(calls.get() + 1);
            assert_eq!(address, 0x1010);
            Err(())
        });
        assert_eq!(actual, IA32_ARG_READ_FAILURE);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn target_layout_accepts_only_exact_conventional_selectors() {
        assert_eq!(target_layout_from_cs(0x33), Some(LinuxLayout::Lp64));
        assert_eq!(target_layout_from_cs(0x23), Some(LinuxLayout::Ilp32));
        for refused in [0, 0x2b, 0x32, 0x34, 0x1_0000_0023, 0x1_0000_0033] {
            assert_eq!(
                target_layout_from_cs(refused),
                None,
                "selector {refused:#x}"
            );
        }
    }

    #[test]
    fn target_words_and_stack_addresses_respect_the_selected_width() {
        assert_eq!(
            normalize_target_word(0xfeed_face_8000_0005, LinuxLayout::Ilp32),
            0x8000_0005
        );
        assert_eq!(
            normalize_target_word(0xfeed_face_8000_0005, LinuxLayout::Lp64),
            0xfeed_face_8000_0005
        );
        assert_eq!(
            target_word_end(u32::MAX as u64 - 3, LinuxLayout::Ilp32),
            Some(u32::MAX as u64)
        );
        assert_eq!(
            target_word_end(u32::MAX as u64 - 2, LinuxLayout::Ilp32),
            None
        );
        assert_eq!(target_word_end(u64::MAX, LinuxLayout::Ilp32), None);
        assert_eq!(
            target_word_end(u64::MAX - 7, LinuxLayout::Lp64),
            Some(u64::MAX)
        );
        assert_eq!(target_word_end(u64::MAX - 6, LinuxLayout::Lp64), None);
        assert_eq!(target_word_end(u64::MAX, LinuxLayout::Lp64), None);

        for index in 0..=6 {
            assert_eq!(
                target_stack_arg_address(0xaaaa_aaaa_0000_1000, index, LinuxLayout::Ilp32),
                Some(0x1004 + u64::from(index) * 4),
            );
        }
        assert_eq!(
            target_stack_arg_address(0x1000, 7, LinuxLayout::Ilp32),
            None
        );
        assert_eq!(
            target_stack_arg_address(u32::MAX as u64 - 31, 6, LinuxLayout::Ilp32),
            Some(u32::MAX as u64 - 3)
        );
        assert_eq!(
            target_stack_arg_address(u32::MAX as u64 - 30, 6, LinuxLayout::Ilp32),
            None
        );
        assert_eq!(
            target_stack_arg_address(u64::MAX - 15, 6, LinuxLayout::Lp64),
            Some(u64::MAX - 7)
        );
        assert_eq!(
            target_stack_arg_address(u64::MAX - 14, 6, LinuxLayout::Lp64),
            None
        );
        assert_eq!(target_stack_arg_address(0x1000, 5, LinuxLayout::Lp64), None);
    }

    /// Structural pin for the BPF crate's per-architecture argument
    /// mapping (the BPF bin has no host test target, so the mapping
    /// is pinned at its source seam, like the uretprobe-hazard
    /// source pins): `arg_u64` keeps explicit cases 0..=6 on both
    /// architectures (privacy allowlist v1) — registers 0..=5 common,
    /// arg 6 register on aarch64 / stack on SysV — arg 7 is read only
    /// by the dedicated `arg7_register_value` retention helper, and
    /// arguments 8+ refuse (no range arm). Each body is pinned
    /// separately with its exact ordered case table, so a mutation
    /// in either body alone (wrong register for a case, arg 6 moved
    /// between register and stack) fails here even when the other
    /// body still supplies every substring.
    #[test]
    fn bpf_arg_mapping_matches_allowlist_cases() {
        extern crate std;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let source = std::fs::read_to_string(root.join("../ebpf/src/main.rs"))
            .expect("read BPF main source");
        let sysv_header =
            "#[cfg(not(bpf_target_arch = \"aarch64\"))]\n#[inline(always)]\nfn arg_u64";
        let arm_header = "#[cfg(bpf_target_arch = \"aarch64\")]\n#[inline(always)]\nfn arg_u64";
        let sysv_start = source.find(sysv_header).expect("SysV arg_u64 present");
        let arm_start = source.find(arm_header).expect("aarch64 arg_u64 present");
        assert!(
            sysv_start < arm_start,
            "the SysV arg_u64 body precedes the aarch64 body"
        );
        let helper_start = source[arm_start..]
            .find("fn arg7_register_value")
            .expect("arg7 helper follows arg_u64")
            + arm_start;
        let sysv_end = source[sysv_start..]
            .find("\n}\n")
            .expect("SysV arg_u64 body ends")
            + 3;
        let sysv_body = &source[sysv_start..sysv_start + sysv_end];
        assert!(
            sysv_start + sysv_end <= arm_start,
            "the SysV arg_u64 body must end before the aarch64 body"
        );
        let arm_body = &source[arm_start..helper_start];
        // Exact ordered case table per body: every case present, in
        // order, with the case label bound to its own register.
        let assert_ordered = |body: &str, cases: &[&str], arch: &str| {
            let mut pos = 0;
            for case in cases {
                let at = body[pos..]
                    .find(case)
                    .unwrap_or_else(|| panic!("{arch} arg_u64 must keep case in order: {case}"))
                    + pos;
                pos = at + case.len();
            }
        };
        assert_ordered(
            sysv_body,
            &[
                "0 => ctx.arg::<u64>(0).ok_or(())",
                "1 => ctx.arg::<u64>(1).ok_or(())",
                "2 => ctx.arg::<u64>(2).ok_or(())",
                "3 => ctx.arg::<u64>(3).ok_or(())",
                "4 => ctx.arg::<u64>(4).ok_or(())",
                "5 => ctx.arg::<u64>(5).ok_or(())",
                "6 => {",
            ],
            "SysV",
        );
        assert!(
            sysv_body.contains("target_stack_arg_address(rsp, index, layout)"),
            "SysV arg 6 must stay the stack case"
        );
        assert!(
            !sysv_body.contains("6 => ctx.arg::<u64>(6)"),
            "SysV arg 6 must not become a register case"
        );
        assert_ordered(
            arm_body,
            &[
                "0 => Ok(unsafe { p11_aarch64_arg_register0(ctx.regs) })",
                "1 => Ok(unsafe { p11_aarch64_arg_register1(ctx.regs) })",
                "2 => Ok(unsafe { p11_aarch64_arg_register2(ctx.regs) })",
                "3 => Ok(unsafe { p11_aarch64_arg_register3(ctx.regs) })",
                "4 => Ok(unsafe { p11_aarch64_arg_register4(ctx.regs) })",
                "5 => Ok(unsafe { p11_aarch64_arg_register5(ctx.regs) })",
                "6 => Ok(unsafe { p11_aarch64_arg_register6(ctx.regs) })",
            ],
            "aarch64",
        );
        assert!(
            !arm_body.contains("target_stack_arg_address") && !arm_body.contains("ctx.arg::<"),
            "aarch64 arg 6 must stay the x6 register case through the fixed-offset \
             readers, never the SysV stack case or an inlined ctx.arg switch (the \
             merged ctx.arg tail modifying the ctx pointer is verifier-rejected)"
        );
        // Complete arm sequence per body: exactly cases 0..=6 in order
        // followed by one trailing wildcard. A duplicate case, an
        // early wildcard (refusing every argument), or an added
        // arg-7/8+ arm changes the sequence and fails here.
        let arm_labels = |body: &str, arch: &str| -> std::vec::Vec<std::string::String> {
            let mut labels = std::vec::Vec::new();
            for line in body.lines() {
                let trimmed = line.trim_start();
                for label in [
                    "0 =>", "1 =>", "2 =>", "3 =>", "4 =>", "5 =>", "6 =>", "7 =>", "8 =>", "_ =>",
                ] {
                    if trimmed.starts_with(label) {
                        labels.push(std::string::String::from(label.trim_end_matches(" =>")));
                        break;
                    }
                }
            }
            assert_eq!(
                labels,
                ["0", "1", "2", "3", "4", "5", "6", "_"]
                    .iter()
                    .map(|s| std::string::String::from(*s))
                    .collect::<std::vec::Vec<_>>(),
                "{arch} arg_u64 must keep exactly the ordered cases 0..=6 plus one \
                 trailing wildcard"
            );
            labels
        };
        arm_labels(sysv_body, "SysV");
        arm_labels(arm_body, "aarch64");
        for (body, arch) in [(sysv_body, "SysV"), (arm_body, "aarch64")] {
            assert!(
                !body.contains("ctx.arg::<u64>(7)") && !body.contains("p11_aarch64_arg_register7"),
                "{arch} arg 7 must not become an arg_u64 case (allowlist 0..=6)"
            );
            assert!(
                !body.contains("8..="),
                "{arch} arg 8+ must refuse in arg_u64 (no modeled descriptor)"
            );
        }
        // The fixed-offset readers: one exported noinline subprogram
        // per register, invoked with its own index (a swapped index
        // matrix, a widened field read, or an inlined generic helper
        // loses the exact invocation/body text and fails here).
        assert!(
            source.contains(
                "pub extern \"C\" fn $name(regs: *mut aya_ebpf::bindings::pt_regs) -> u64"
            ),
            "aarch64 register readers must take the ctx regs pointer"
        );
        // The exported-noinline shape is load-bearing (see the macro
        // comment in the BPF source): pin the exact cfg/export/noinline
        // attribute sequence above the signature so removing any one
        // attribute fails here, not only at the ARM verifier.
        assert!(
            source.contains(concat!(
                "#[cfg(bpf_target_arch = \"aarch64\")]\n",
                "        #[unsafe(no_mangle)]\n",
                "        #[inline(never)]\n",
                "        pub extern \"C\" fn $name(regs: *mut aya_ebpf::bindings::pt_regs) -> u64"
            )),
            "aarch64 register readers must be cfg-gated exported noinline subprograms"
        );
        assert!(
            source.contains("unsafe { (*regs).regs[$index] }"),
            "aarch64 register readers must load their own fixed field"
        );
        for index in 0..=7usize {
            let invocation =
                std::format!("aarch64_arg_register!(p11_aarch64_arg_register{index}, {index});");
            assert!(
                source.contains(&invocation),
                "aarch64 register reader {index} must be generated with its own index"
            );
        }
        let helper = &source[helper_start..];
        let helper_end = helper.find("\n}\n").expect("helper body ends") + 3;
        assert_eq!(
            &helper[..helper_end],
            "fn arg7_register_value(ctx: &ProbeContext) -> Option<u64> {\n    \
             Some(unsafe { p11_aarch64_arg_register7(ctx.regs) })\n}\n",
            "the retention-only helper must return the x7 register value (never None)"
        );
    }

    /// Structural pin for the BPF crate's per-architecture layout
    /// selectors and arg-7 retention helper, plus the shared KEM
    /// adapter's aarch64 register cell (the BPF bin and the cfg'd
    /// adapter arms have no default host gate, so these bodies are
    /// pinned at their source seams in the default suite): aarch64
    /// `probe_layout`/`ret_probe_layout` return `Some(Lp64)` with no
    /// selector read, the SysV bodies read `cs`, `result_arg7_value`
    /// guards on the descriptor predicate before delegating to the
    /// x7 helper, and the KEM aarch64 arm retains the register value
    /// with the predicate guard and no target read. A mutant in any
    /// one body fails here.
    #[test]
    fn bpf_layout_and_arg7_helpers_pinned_per_arch() {
        extern crate std;
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let source = std::fs::read_to_string(root.join("../ebpf/src/main.rs"))
            .expect("read BPF main source");
        let arm_layout =
            "#[cfg(bpf_target_arch = \"aarch64\")]\n#[inline(always)]\nfn probe_layout";
        let sysv_layout =
            "#[cfg(not(bpf_target_arch = \"aarch64\"))]\n#[inline(always)]\nfn probe_layout";
        let arm_at = source
            .find(arm_layout)
            .expect("aarch64 probe_layout present");
        let sysv_at = source.find(sysv_layout).expect("SysV probe_layout present");
        let arm_body = &source[arm_at..sysv_at];
        assert!(
            arm_body.contains("Some(LinuxLayout::Lp64)"),
            "aarch64 probe_layout must return Some(Lp64)"
        );
        assert!(
            !arm_body.contains("target_layout_from_cs"),
            "aarch64 probe_layout must not read a selector"
        );
        let sysv_end = source[sysv_at..]
            .find("#[cfg(bpf_target_arch = \"aarch64\")]")
            .expect("ret_probe_layout follows probe_layout")
            + sysv_at;
        let sysv_body = &source[sysv_at..sysv_end];
        assert!(
            sysv_body.contains("target_layout_from_cs(unsafe { (*ctx.regs).cs as u64 })"),
            "SysV probe_layout must keep the cs selector read"
        );
        // Both ret_probe_layout arms, sliced independently (the
        // probe_layout slices above end before these bodies): the
        // aarch64 arm returns Some(Lp64) with no selector read, the
        // SysV arm keeps the cs read.
        let ret_arm_header =
            "#[cfg(bpf_target_arch = \"aarch64\")]\n#[inline(always)]\nfn ret_probe_layout";
        let ret_sysv_header =
            "#[cfg(not(bpf_target_arch = \"aarch64\"))]\n#[inline(always)]\nfn ret_probe_layout";
        let ret_arm_at = source
            .find(ret_arm_header)
            .expect("aarch64 ret_probe_layout present");
        let ret_sysv_at = source
            .find(ret_sysv_header)
            .expect("SysV ret_probe_layout present");
        assert!(
            ret_arm_at < ret_sysv_at,
            "aarch64 ret_probe_layout precedes SysV"
        );
        let ret_arm_body = &source[ret_arm_at..ret_sysv_at];
        assert_eq!(
            ret_arm_body.trim_end_matches(['\n', ' ']).lines().last(),
            Some("}"),
            "aarch64 ret_probe_layout slice must be exactly one body"
        );
        assert!(
            ret_arm_body.contains("Some(LinuxLayout::Lp64)"),
            "aarch64 ret_probe_layout must return Some(Lp64)"
        );
        assert!(
            !ret_arm_body.contains("Ilp32")
                && !ret_arm_body.contains("target_layout_from_cs")
                && !ret_arm_body.contains(".cs"),
            "aarch64 ret_probe_layout must not select Ilp32 or read a selector"
        );
        let ret_sysv_end = source[ret_sysv_at..]
            .find("\n}\n")
            .expect("SysV ret_probe_layout body ends")
            + 3;
        let ret_sysv_body = &source[ret_sysv_at..ret_sysv_at + ret_sysv_end];
        assert!(
            ret_sysv_body.contains("target_layout_from_cs(unsafe { (*ctx.regs).cs as u64 })"),
            "SysV ret_probe_layout must keep the cs selector read"
        );
        // The aarch64 pt_regs field helpers: sp/pc only, no SysV fields.
        for (name, field, wrong) in [
            ("regs_stack_pointer", "(*ctx.regs).sp as u64", ".rsp"),
            ("regs_instruction_pointer", "(*ctx.regs).pc as u64", ".rip"),
        ] {
            let at = source
                .find(&std::format!(
                    "#[cfg(bpf_target_arch = \"aarch64\")]\n#[inline(always)]\nfn {name}"
                ))
                .unwrap_or_else(|| panic!("aarch64 {name} present"));
            let end = source[at..].find("\n}\n").expect("helper body ends") + 3;
            let body = &source[at..at + end];
            assert!(body.contains(field), "aarch64 {name} must read {field}");
            assert!(
                !body.contains(wrong),
                "aarch64 {name} must not read the SysV field {wrong}"
            );
        }
        // loader_runtime_ip fallback: SysV reads rip directly (base
        // text), aarch64 reads pc through the helper, behind the
        // non-zero helper-ip gate.
        let loader_at = source
            .find("fn loader_runtime_ip")
            .expect("loader_runtime_ip present");
        let loader_end = source[loader_at..]
            .find("\n}\n")
            .expect("loader_runtime_ip ends")
            + 3;
        let loader = &source[loader_at..loader_at + loader_end];
        assert!(
            loader.contains("bpf_get_func_ip(ctx.as_ptr())")
                && loader.contains("if helper_ip != 0"),
            "loader_runtime_ip must keep the helper-ip gate"
        );
        let loader_sysv = loader
            .find("#[cfg(not(bpf_target_arch = \"aarch64\"))]")
            .expect("loader SysV arm");
        let loader_arm = loader
            .find("#[cfg(bpf_target_arch = \"aarch64\")]")
            .expect("loader aarch64 arm");
        assert!(
            loader[loader_sysv..loader_arm].contains("unsafe { (*ctx.regs).rip as u64 }"),
            "loader_runtime_ip SysV fallback must keep the direct rip read"
        );
        assert!(
            loader[loader_arm..].contains("regs_instruction_pointer(ctx)")
                && !loader[loader_arm..].contains(".rip"),
            "loader_runtime_ip aarch64 fallback must read pc through the helper"
        );
        // entry_ip: same split, normalized to the target width.
        let entry_ip_at = source
            .find("fn entry_ip(ctx: &ProbeContext")
            .expect("entry_ip present");
        let entry_ip_end = source[entry_ip_at..].find("\n}\n").expect("entry_ip ends") + 3;
        let entry_ip = &source[entry_ip_at..entry_ip_at + entry_ip_end];
        let entry_sysv = entry_ip
            .find("#[cfg(not(bpf_target_arch = \"aarch64\"))]")
            .expect("entry_ip SysV arm");
        let entry_arm = entry_ip
            .find("#[cfg(bpf_target_arch = \"aarch64\")]")
            .expect("entry_ip aarch64 arm");
        assert!(
            entry_ip[entry_sysv..entry_arm].contains("let ip = unsafe { (*ctx.regs).rip as u64 };"),
            "entry_ip SysV arm must keep the direct rip read"
        );
        assert!(
            entry_ip[entry_arm..].contains("let ip = regs_instruction_pointer(ctx);"),
            "entry_ip aarch64 arm must read pc through the helper"
        );
        assert!(
            entry_ip.contains("normalize_target_word(ip, layout)"),
            "entry_ip must normalize the probed ip to the target width"
        );
        // The production arg-7 dispatch in object_entry_results: the
        // aarch64 arm delegates to result_arg7_value and refuses on
        // None; the SysV arm keeps the stack-cell read. A constant-0
        // or arg_u64 substitution in either arm fails here.
        let dispatch_at = source
            .find("fn object_entry_results")
            .expect("object_entry_results present");
        let dispatch_end = source[dispatch_at..]
            .find(
                "#[cfg(not(feature = \"inventory-only\"))]\n#[inline(never)]\nfn object_entry_find",
            )
            .expect("object_entry_find follows object_entry_results")
            + dispatch_at;
        let dispatch = &source[dispatch_at..dispatch_end];
        let dispatch_sysv = dispatch
            .find("#[cfg(not(bpf_target_arch = \"aarch64\"))]")
            .expect("dispatch SysV arm");
        let dispatch_arm = dispatch
            .find("#[cfg(bpf_target_arch = \"aarch64\")]")
            .expect("dispatch aarch64 arm");
        assert!(
            dispatch_arm < dispatch_sysv,
            "dispatch aarch64 arm precedes SysV arm"
        );
        let dispatch_arm_body = &dispatch[dispatch_arm..dispatch_sysv];
        assert!(
            dispatch_arm_body.contains("match result_arg7_value(ctx, row, layout)")
                && dispatch_arm_body.contains("Some(value) => value")
                && dispatch_arm_body.contains("None => return false"),
            "object_entry_results aarch64 arg-7 arm must delegate to result_arg7_value"
        );
        assert!(
            !dispatch_arm_body.contains("object_result_arg7_address")
                && !dispatch_arm_body.contains("read_word"),
            "object_entry_results aarch64 arg-7 arm must not read a stack cell"
        );
        let dispatch_sysv_body = &dispatch[dispatch_sysv..];
        assert!(
            dispatch_sysv_body.contains("let rsp = unsafe { (*ctx.regs).rsp as u64 };")
                && dispatch_sysv_body.contains("object_result_arg7_address(row, rsp, layout)")
                && dispatch_sysv_body.contains("read_word(addr, layout).ok().unwrap_or(0)"),
            "object_entry_results SysV arg-7 arm must keep the stack-cell read"
        );
        assert!(
            dispatch.contains("arg_u64(ctx, arg, layout).ok().unwrap_or(0)"),
            "object_entry_results non-arg-7 arms must keep the arg_u64 fetch"
        );
        // result_arg7_value: predicate guard, then the x7 helper; no
        // direct register or stack read of its own.
        let helper_at = source
            .find("fn result_arg7_value(")
            .expect("result_arg7_value present");
        let helper_slice = &source[helper_at..];
        let helper_end = helper_slice.find("\n}\n").expect("helper body ends") + 3;
        let helper = &helper_slice[..helper_end];
        assert!(
            helper.contains("descriptor_takes_arg7_result(row)"),
            "result_arg7_value must keep the descriptor predicate guard"
        );
        assert!(
            helper.contains("return None"),
            "result_arg7_value must refuse a descriptor that takes no arg 7"
        );
        assert!(
            helper.contains("arg7_register_value(ctx)"),
            "result_arg7_value must delegate to the x7 register helper"
        );
        assert!(
            !helper.contains("ctx.arg"),
            "result_arg7_value must not read a register directly"
        );
        assert!(
            !helper.contains("read_word") && !helper.contains("object_result_arg7_address"),
            "result_arg7_value must not read a stack cell"
        );
        // The shared KEM adapter's aarch64 register cell: predicate
        // guard on `Some`, `Err(())` on `None`, and no target read in
        // the arm (the SysV twin below it owns the stack read).
        let flow = std::fs::read_to_string(root.join("src/object_flow.rs"))
            .expect("read shared object_flow source");
        let cell_at = flow
            .find("#[cfg(bpf_target_arch = \"aarch64\")]\n    let cell = match _arg7_register")
            .expect("KEM aarch64 register cell present");
        let cell_end = flow[cell_at..]
            .find("#[cfg(not(bpf_target_arch = \"aarch64\"))]")
            .expect("SysV KEM cell follows the aarch64 arm")
            + cell_at;
        let cell = &flow[cell_at..cell_end];
        assert!(
            cell.contains("descriptor_takes_arg7_result(row)"),
            "KEM aarch64 arm must keep the descriptor predicate guard"
        );
        assert!(
            cell.contains("return false"),
            "KEM aarch64 arm must refuse a descriptor that takes no arg 7"
        );
        assert!(
            cell.contains("Ok(value)"),
            "KEM aarch64 arm must retain the register value"
        );
        assert!(
            cell.contains("None => Err(())"),
            "KEM aarch64 arm must refuse a missing register value"
        );
        assert!(
            !cell.contains("read_word"),
            "KEM aarch64 arm must perform no target read"
        );
        // Image-bank observed IP: x86 reads `rip` directly (base
        // text), aarch64 reads `pc` through the helper; the rip read
        // must stay inside the not-aarch64 arm.
        let bank = std::fs::read_to_string(root.join("../ebpf/src/image_bank_proof.rs"))
            .expect("read image-bank proof source");
        let bank_sysv_at = bank
            .find("#[cfg(not(bpf_target_arch = \"aarch64\"))]")
            .expect("SysV bank ip arm present");
        let bank_arm_at = bank[bank_sysv_at..]
            .find("#[cfg(bpf_target_arch = \"aarch64\")]")
            .expect("aarch64 bank ip arm present")
            + bank_sysv_at;
        assert!(
            bank[bank_sysv_at..bank_arm_at].contains("(*ctx.regs).rip"),
            "SysV bank ip must keep the direct rip read"
        );
        let bank_arm_end = bank[bank_arm_at..]
            .find("\n    };")
            .expect("aarch64 bank ip arm ends")
            + bank_arm_at;
        let bank_arm = &bank[bank_arm_at..bank_arm_end];
        assert!(
            bank_arm.contains("regs_instruction_pointer(ctx)"),
            "aarch64 bank ip must read pc through the helper"
        );
        assert!(
            !bank_arm.contains(".rip") && !bank_arm.contains(".rsp"),
            "aarch64 bank ip arm must not read x86 pt_regs fields"
        );
    }

    #[test]
    fn slot_semantics_is_a_padding_free_map_value() {
        assert_eq!(
            MAX_SLOTS,
            if cfg!(feature = "wide-detailed-2112") {
                2_112
            } else {
                512
            }
        );
        assert_eq!(core::mem::size_of::<SlotSemantics>(), 18);
        assert_eq!(core::mem::align_of::<SlotSemantics>(), 2);
        assert_eq!(ARG_NONE, u8::MAX);
    }

    #[test]
    fn package_g_capacity_bounds_share_one_native_slot_literal() {
        assert_eq!(
            MAX_SLOTS,
            if cfg!(feature = "wide-detailed-2112") {
                2_112
            } else {
                512
            }
        );
        assert_eq!(NATIVE_OWNER_SLOT_BOUND, MAX_SLOTS);
        assert_eq!(EXPERIMENTAL_SLOT_CANDIDATE, 8_192);
        assert_ne!(EXPERIMENTAL_SLOT_CANDIDATE, MAX_SLOTS);
        // Locks the Package G storage-model input: 5 u64 counters plus 32
        // u64 latency buckets.
        assert_eq!(core::mem::size_of::<SlotStats>(), 296);
    }

    #[test]
    fn compact_counter_stats_have_exact_layout_and_zero_defaults() {
        use core::mem::{align_of, offset_of, size_of};

        assert_eq!(size_of::<CountStats>(), 24);
        assert_eq!(align_of::<CountStats>(), 8);
        assert_eq!(offset_of!(CountStats, entered), 0);
        assert_eq!(offset_of!(CountStats, returned), 8);
        assert_eq!(offset_of!(CountStats, errors), 16);
        assert_eq!(
            CounterMode::Counts.stats_bytes(),
            size_of::<CountStats>() as u64
        );
        let counts = CountStats::default();
        assert_eq!([counts.entered, counts.returned, counts.errors], [0; 3]);

        assert_eq!(size_of::<TimestampStats>(), 40);
        assert_eq!(align_of::<TimestampStats>(), 8);
        assert_eq!(offset_of!(TimestampStats, entered), 0);
        assert_eq!(offset_of!(TimestampStats, returned), 8);
        assert_eq!(offset_of!(TimestampStats, errors), 16);
        assert_eq!(offset_of!(TimestampStats, total_ns), 24);
        assert_eq!(offset_of!(TimestampStats, max_ns), 32);
        assert_eq!(
            CounterMode::Timestamps.stats_bytes(),
            size_of::<TimestampStats>() as u64
        );
        let timestamps = TimestampStats::default();
        assert_eq!(
            [
                timestamps.entered,
                timestamps.returned,
                timestamps.errors,
                timestamps.total_ns,
                timestamps.max_ns,
            ],
            [0; 5]
        );
        assert_eq!(
            CounterMode::Latency.stats_bytes(),
            size_of::<SlotStats>() as u64
        );

        #[cfg(feature = "user")]
        {
            fn assert_pod<T: aya::Pod>() {}
            assert_pod::<CountStats>();
            assert_pod::<TimestampStats>();
        }
    }

    #[test]
    fn task_newtask_offset_config_cell_is_exact_and_fail_closed() {
        assert_eq!(CFG_TASK_NEWTASK_OFFSETS, 1);
        let packed = pack_task_newtask_offsets(32, 56);
        assert_eq!(packed, (1u64 << 32) | (56u64 << 16) | 32);
        assert_eq!(unpack_task_newtask_offsets(packed), Some((32, 56)));
        assert_eq!(unpack_task_newtask_offsets(packed & !(1u64 << 32)), None);
        assert_eq!(unpack_task_newtask_offsets(packed | (1u64 << 63)), None);
    }

    #[test]
    fn task_newtask_classification_filters_threads_and_hides_clone_flags() {
        assert_eq!(classify_task_newtask(0), Some(event_type::FORK));
        assert_eq!(
            classify_task_newtask(0x2_0000_0000),
            Some(event_type::FORK_INTO_CGROUP)
        );
        assert_eq!(classify_task_newtask(0x2000_0000), Some(event_type::FORK));
        assert_eq!(
            classify_task_newtask(CLONE_INTO_CGROUP),
            Some(event_type::FORK_INTO_CGROUP)
        );
        assert_eq!(classify_task_newtask(CLONE_THREAD), None);
        assert_eq!(
            classify_task_newtask(CLONE_THREAD | CLONE_INTO_CGROUP),
            None
        );
    }

    /// Mutation caught: treating the full cookie as a slot corrupts the
    /// existing aggregate-map keys when a descriptor is selected.
    #[test]
    fn slot_attach_cookie_keeps_slot_and_descriptor_in_separate_words() {
        assert_eq!(attach_cookie(0, 0), 0);
        assert_eq!(cookie_slot(attach_cookie(0, 0)), 0);
        assert_eq!(cookie_descriptor(attach_cookie(0, 0)), 0);

        let cookie = attach_cookie(0x1234_5678, 0x9abc_def0);
        assert_eq!(cookie, 0x9abc_def0_1234_5678);
        assert_eq!(cookie_slot(cookie), 0x1234_5678);
        assert_eq!(cookie_descriptor(cookie), 0x9abc_def0);

        let maximum = attach_cookie(u32::MAX, u32::MAX);
        assert_eq!(cookie_slot(maximum), u32::MAX);
        assert_eq!(cookie_descriptor(maximum), u32::MAX);
    }

    #[test]
    fn rv_and_evidence_abi_preserve_every_failure_class() {
        let key = RvKey {
            slot: 7,
            _pad: 0,
            rv: 0x1_0000_0001,
        };
        assert_eq!(key.rv, 0x1_0000_0001);
        assert_eq!(core::mem::size_of::<RvKey>(), 16);
        assert_eq!(core::mem::offset_of!(RvKey, rv), 8);

        let indices = [
            EVIDENCE_RING_LOSS,
            EVIDENCE_START_INSERT_FAILURES,
            EVIDENCE_UNMATCHED_RETURNS,
            EVIDENCE_RV_UPDATE_FAILURES,
            EVIDENCE_CGROUP_SCOPE_FAILURES,
            EVIDENCE_SEMANTIC_CAPTURE_FAILURES,
            EVIDENCE_TEMPLATE_TAIL_FAILURES,
            EVIDENCE_UNREGISTERED_MECHANISMS,
            EVIDENCE_ABI_REFUSALS,
            EVIDENCE_LENGTH_INSERT_FAILURES,
            EVIDENCE_LENGTH_STASH_MISMATCHES,
        ];
        for (position, index) in indices.iter().enumerate() {
            assert_eq!(*index as usize, position);
        }
        assert_eq!(EVIDENCE_CELLS, indices.len() as u32);
    }

    #[test]
    fn buckets_are_monotonic_and_saturating() {
        assert_eq!(bucket_of(0), 0);
        assert_eq!(bucket_of(1), 1);
        assert_eq!(bucket_of(2), 2);
        assert_eq!(bucket_of(3), 2);
        assert_eq!(bucket_of(4), 3);
        // Monotonic across the whole range.
        let mut prev = 0;
        let mut ns = 1u64;
        while ns < u64::MAX / 2 {
            let b = bucket_of(ns);
            assert!(b >= prev, "bucket went backwards at {ns}");
            prev = b;
            ns *= 2;
        }
        // Saturates, never indexes out of bounds.
        assert_eq!(bucket_of(u64::MAX), (LATENCY_BUCKETS - 1) as u32);
        assert!((bucket_of(u64::MAX) as usize) < LATENCY_BUCKETS);
    }

    #[test]
    fn image_identity_refuses_missing_cookie_and_changed_image() {
        let first = ImageIdentity {
            task_cookie: 7,
            exec_id: 0,
        };
        assert!(image_pair_matches(first, first));
        for other in [
            ImageIdentity::default(),
            ImageIdentity {
                task_cookie: 0,
                exec_id: 1,
            },
            ImageIdentity {
                task_cookie: 8,
                exec_id: 0,
            },
            ImageIdentity {
                task_cookie: 7,
                exec_id: 1,
            },
        ] {
            assert!(!image_pair_matches(first, other));
            assert!(!image_pair_matches(other, first));
        }
        assert!(!image_pair_matches(
            ImageIdentity::default(),
            ImageIdentity::default()
        ));
    }

    #[test]
    fn physical_owner_and_control_have_exact_native_layouts() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<ThreadOwner>(), 544);
        assert_eq!(align_of::<ThreadOwner>(), 8);
        assert_eq!(offset_of!(ThreadOwner, original_pid_tgid), 0);
        assert_eq!(offset_of!(ThreadOwner, discovery_cookies), 8);
        assert_eq!(offset_of!(ThreadOwner, occupied), 520);
        assert_eq!(offset_of!(ThreadOwner, selection_domains), 528);
        assert_eq!(offset_of!(ThreadOwner, start_count), 536);
        assert_eq!(offset_of!(ThreadOwner, flags), 540);
        assert_eq!(size_of::<ThreadOwnerControl>(), 56);
        assert_eq!(offset_of!(ThreadOwnerControl, limit), 0);
        assert_eq!(offset_of!(ThreadOwnerControl, outstanding), 8);
        assert_eq!(offset_of!(ThreadOwnerControl, poison), 16);
        assert_eq!(offset_of!(ThreadOwnerControl, admission_failures), 24);
        assert_eq!(offset_of!(ThreadOwnerControl, reclamation_failures), 32);
        assert_eq!(offset_of!(ThreadOwnerControl, abandoned_start), 40);
        assert_eq!(offset_of!(ThreadOwnerControl, abandoned_discovery), 48);
        assert_eq!(size_of::<StartKey>(), 16);
        assert_eq!(size_of::<StateKey>(), 24);
        assert_eq!(offset_of!(StartKey, slot), 8);
        assert_eq!(offset_of!(StartKey, _pad), 12);
        assert_eq!(offset_of!(StateKey, attach_cookie), 8);
        assert_eq!(offset_of!(StateKey, domain), 16);
        assert_eq!(
            THREAD_OWNER_LIMIT,
            if cfg!(feature = "small-state-maps") {
                65
            } else {
                16448
            }
        );
    }

    #[test]
    fn image_identity_wire_and_control_layout() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<ImageIdentity>(), 16);
        assert_eq!(offset_of!(ImageIdentity, exec_id), 8);
        assert_eq!(size_of::<CallStartSeed>(), 32);
        assert_eq!(core::mem::align_of::<CallStartSeed>(), 8);
        assert_eq!(offset_of!(CallStartSeed, ts_ns), 0);
        assert_eq!(offset_of!(CallStartSeed, image), 8);
        assert_eq!(offset_of!(CallStartSeed, object_required), 24);
        assert_eq!(size_of::<ImageIdentityControl>(), 40);
        assert_eq!(offset_of!(ImageIdentityControl, limit), 0);
        assert_eq!(offset_of!(ImageIdentityControl, next_ticket), 8);
        assert_eq!(offset_of!(ImageIdentityControl, unavailable), 16);
        assert_eq!(offset_of!(ImageIdentityControl, create_failures), 24);
        assert_eq!(offset_of!(ImageIdentityControl, retry_exhausted), 32);
        assert_eq!(offset_of!(CallStart, attr_types), 96);
        assert_eq!(offset_of!(CallStart, attr_types1), 176);
        assert_eq!(offset_of!(CallStart, capture), 256);
        assert_eq!(offset_of!(CallStart, object_required), 264);
        assert_eq!(offset_of!(CallStart, image), 272);
        assert_eq!(offset_of!(Event, image), 288);
        assert_eq!(offset_of!(Event, child_image), 304);
        assert_eq!(offset_of!(Event, root_affiliation), 320);
    }

    #[test]
    fn loader_gate_and_bank_select_have_exact_native_layouts() {
        use core::mem::{offset_of, size_of};
        assert_eq!(LOADER_GATE_SLOTS, 256);
        assert_eq!(size_of::<LoaderGateRow>(), 32);
        assert_eq!(offset_of!(LoaderGateRow, generation), 0);
        assert_eq!(offset_of!(LoaderGateRow, state), 8);
        assert_eq!(offset_of!(LoaderGateRow, disposition), 16);
        assert_eq!(offset_of!(LoaderGateRow, acked), 20);
        assert_eq!(offset_of!(LoaderGateRow, last_gen), 24);
        assert_eq!(size_of::<LoaderGateControl>(), 72);
        assert_eq!(offset_of!(LoaderGateControl, limit), 0);
        assert_eq!(offset_of!(LoaderGateControl, cutover), 8);
        assert_eq!(offset_of!(LoaderGateControl, admitted), 16);
        assert_eq!(offset_of!(LoaderGateControl, refusals), 24);
        assert_eq!(offset_of!(LoaderGateControl, retired), 32);
        assert_eq!(offset_of!(LoaderGateControl, reclaims), 40);
        assert_eq!(offset_of!(LoaderGateControl, retained), 48);
        assert_eq!(offset_of!(LoaderGateControl, retained_peak), 56);
        assert_eq!(offset_of!(LoaderGateControl, update_losses), 64);
        assert_eq!(size_of::<ImageBankSelect>(), 96);
        assert_eq!(offset_of!(ImageBankSelect, bank), 0);
        assert_eq!(offset_of!(ImageBankSelect, prepared), 8);
        assert_eq!(offset_of!(ImageBankSelect, cuts), 24);
        assert_eq!(offset_of!(ImageBankSelect, refusals), 32);
        assert_eq!(offset_of!(ImageBankSelect, incarnation), 40);
        assert_eq!(offset_of!(ImageBankSelect, folded), 56);
        assert_eq!(offset_of!(ImageBankSelect, folds), 72);
        assert_eq!(offset_of!(ImageBankSelect, folded_issued), 80);
        assert_eq!(offset_of!(ImageBankSelect, update_losses), 88);
    }

    #[test]
    fn event_and_callstart_have_no_implicit_padding() {
        // Both cross the kernel/userspace boundary as raw bytes; implicit
        // tail padding would read as uninitialized on one side.
        assert_eq!(core::mem::size_of::<CallStart>(), 288);
        assert_eq!(core::mem::size_of::<Event>(), 328);
        assert_eq!(core::mem::size_of::<EventRecord>(), 368);
        assert_eq!(core::mem::align_of::<CallStart>(), 8);
        assert_eq!(core::mem::align_of::<Event>(), 8);
        assert_eq!(core::mem::align_of::<EventRecord>(), 8);
        let call_start = CallStart::default();
        assert_eq!(
            core::mem::offset_of!(CallStart, image) + core::mem::size_of_val(&call_start.image),
            core::mem::size_of::<CallStart>()
        );
        let event = Event::default();
        assert_eq!(
            core::mem::offset_of!(Event, root_affiliation)
                + core::mem::size_of_val(&event.root_affiliation),
            core::mem::size_of::<Event>()
        );
        let record = EventRecord::default();
        assert_eq!(
            core::mem::offset_of!(EventRecord, continuity)
                + core::mem::size_of_val(&record.continuity),
            core::mem::size_of::<EventRecord>()
        );
    }

    #[test]
    fn instance_continuity_wire_layout_is_exact() {
        use core::mem::{align_of, offset_of, size_of};
        // Task 3 Stage A private transport: `CallStart` and `Event` are
        // unchanged; the continuity tail follows the event in the ring record
        // and the entry half lives in `INSTANCE_START`.
        assert_eq!(size_of::<CallStart>(), 288);
        assert_eq!(offset_of!(Event, root_affiliation), 320);
        assert_eq!(offset_of!(EventRecord, event), 0);
        assert_eq!(offset_of!(EventRecord, continuity), 328);
        assert_eq!(size_of::<InstanceContinuity>(), 40);
        assert_eq!(offset_of!(InstanceContinuity, entry_ip), 0);
        assert_eq!(offset_of!(InstanceContinuity, entry_stamp), 8);
        assert_eq!(offset_of!(InstanceContinuity, return_stamp), 24);
        assert_eq!(size_of::<InstanceEntry>(), 24);
        assert_eq!(offset_of!(InstanceEntry, entry_ip), 0);
        assert_eq!(offset_of!(InstanceEntry, entry_stamp), 8);
        assert_eq!(size_of::<InstanceStamp>(), 16);
        assert_eq!(align_of::<InstanceStamp>(), 4);
        assert_eq!(offset_of!(InstanceStamp, epoch), 0);
        assert_eq!(offset_of!(InstanceStamp, global), 4);
        assert_eq!(offset_of!(InstanceStamp, fault), 8);
        assert_eq!(offset_of!(InstanceStamp, file_slot_plus1), 12);
        assert_eq!(offset_of!(InstanceStamp, flags), 14);
        assert_eq!(size_of::<InstanceRecord>(), 152);
        assert_eq!(offset_of!(InstanceRecord, slot_plus1), 0);
        assert_eq!(offset_of!(InstanceRecord, epoch), 64);
        assert_eq!(offset_of!(InstanceRecord, flags), 128);
        assert_eq!(offset_of!(InstanceRecord, exec_attach_gen), 136);
        assert_eq!(offset_of!(InstanceRecord, journal_bootstrap), 144);
        assert_eq!(size_of::<JournalAdmissionControl>(), 16);
        assert_eq!(offset_of!(JournalAdmissionControl, spent), 0);
        assert_eq!(offset_of!(JournalAdmissionControl, failed), 8);
        assert_eq!(
            journal_marker::read_word(0),
            journal_marker::MarkerRead::Unpublished
        );
        assert_eq!(
            journal_marker::read_word(1),
            journal_marker::MarkerRead::Dirty
        );
        assert_eq!(
            journal_marker::read_word(journal_marker::ready_word(7)),
            journal_marker::MarkerRead::Ready(7)
        );
        assert_eq!(
            journal_marker::read_word(3),
            journal_marker::MarkerRead::Invalid
        );
        assert_eq!(
            journal_marker::read_word(4),
            journal_marker::MarkerRead::Invalid
        );
        assert_eq!(size_of::<InstanceFileKey>(), 16);
        assert_eq!(size_of::<InstanceCalib>(), 40);
        assert_eq!(offset_of!(InstanceCalib, vm_start), 8);
        assert_eq!(offset_of!(InstanceCalib, dev), 16);
        assert_eq!(offset_of!(InstanceCalib, ino), 24);
        assert_eq!(offset_of!(InstanceCalib, hits), 32);
        assert_eq!(size_of::<InstanceCounters>(), 80);
        assert_eq!(instance::FILE_SLOTS, 1_024);
        assert_eq!(instance::RECORD_SLOTS, 8);
        // Flags are disjoint single bits; VALID is distinct from every reason.
        let reasons = [
            instance::STAMP_NO_FILE,
            instance::STAMP_NO_TASK,
            instance::STAMP_SHARED_MM,
            instance::STAMP_OVERFLOW,
            instance::STAMP_LOCAL_FAULT,
        ];
        let mut seen = instance::STAMP_VALID;
        for flag in reasons {
            assert_eq!(flag.count_ones(), 1);
            assert_eq!(seen & flag, 0);
            seen |= flag;
        }
        assert_eq!(
            instance::RECORD_SHARED_MM,
            u64::from(instance::STAMP_SHARED_MM)
        );
        assert_eq!(
            instance::RECORD_OVERFLOW,
            u64::from(instance::STAMP_OVERFLOW)
        );
        assert_eq!(
            instance::RECORD_LOCAL_FAULT,
            u64::from(instance::STAMP_LOCAL_FAULT)
        );
    }

    #[test]
    fn instance_stamp_join_predicate_requires_valid_equal_clean_stamps() {
        let clean = InstanceStamp {
            epoch: 3,
            global: 1,
            fault: 0,
            file_slot_plus1: 2,
            flags: instance::STAMP_VALID,
        };
        assert!(instance::stamp_joinable(clean, clean));
        let mut moved = clean;
        moved.epoch = 4;
        assert!(!instance::stamp_joinable(clean, moved), "straddle");
        assert!(!instance::stamp_joinable(
            InstanceStamp::default(),
            InstanceStamp::default()
        ));
        for reason in [
            instance::STAMP_NO_FILE,
            instance::STAMP_NO_TASK,
            instance::STAMP_SHARED_MM,
            instance::STAMP_OVERFLOW,
            instance::STAMP_LOCAL_FAULT,
        ] {
            let mut flagged = clean;
            flagged.flags |= reason;
            assert!(!instance::stamp_joinable(flagged, flagged), "{reason:#x}");
        }
        let mut other_file = clean;
        other_file.file_slot_plus1 = 0;
        assert!(!instance::stamp_joinable(other_file, other_file));
    }

    #[test]
    fn root_affiliation_control_layout_and_separate_bounds() {
        use core::mem::{align_of, offset_of, size_of};
        assert_eq!(size_of::<RootAffiliationControl>(), 64);
        assert_eq!(align_of::<RootAffiliationControl>(), 8);
        assert_eq!(offset_of!(RootAffiliationControl, affiliation_reserved), 0);
        assert_eq!(offset_of!(RootAffiliationControl, failure_flags), 8);
        assert_eq!(offset_of!(RootAffiliationControl, admission_failures), 16);
        assert_eq!(offset_of!(RootAffiliationControl, create_failures), 24);
        assert_eq!(offset_of!(RootAffiliationControl, malformed_failures), 32);
        assert_eq!(offset_of!(RootAffiliationControl, classifier_failures), 40);
        assert_eq!(offset_of!(RootAffiliationControl, delete_failures), 48);
        assert_eq!(offset_of!(RootAffiliationControl, refund_failures), 56);
        assert_eq!(ROOT_AFFILIATION_LIMIT_NORMAL, 16_384);
        assert_eq!(ROOT_AFFILIATION_LIMIT_SMALL, 3);
        assert_eq!(ROOT_AFFILIATION_UNKNOWN, 0);
        assert_eq!(ROOT_AFFILIATION_POSITIVE, 1);
    }

    #[test]
    fn vendor_attribute_high_bits_cannot_alias_the_boolean_allowlist() {
        assert_eq!(attr_bool::bit_for_attr_type(0x01), Some(0));
        assert_eq!(attr_bool::bit_for_attr_type(0x1_0000_0001), None);
    }

    #[test]
    fn ring_bytes_is_page_aligned_power_of_two() {
        assert!(RING_BYTES.is_power_of_two());
        assert_eq!(RING_BYTES % 4096, 0);
    }

    #[test]
    fn default_ring_bytes_is_32mib() {
        // Pins the default so the small-ring override (Cargo feature,
        // opt-in only) can never change it silently.
        #[cfg(not(feature = "small-ring"))]
        assert_eq!(RING_BYTES, 32 * 1024 * 1024);
    }

    /// Only a journal (Joint) capture loads the joint-sized EVENTS ring
    /// (currently equal to the default).
    #[test]
    fn joint_ring_bytes_is_32mib() {
        assert_eq!(JOINT_RING_BYTES, 32 * 1024 * 1024);
        assert_eq!(JOINT_RING_BYTES % 4096, 0);
    }

    #[test]
    fn induced_gap_capacities_are_explicit() {
        #[cfg(not(feature = "small-state-maps"))]
        assert_eq!(
            (START_ENTRIES, RV_ENTRIES),
            (
                16_384,
                if cfg!(feature = "wide-detailed-2112") {
                    8_192
                } else {
                    4_096
                }
            ),
        );
        #[cfg(feature = "small-ring")]
        assert_eq!(RING_BYTES, 4_096);
        #[cfg(feature = "small-state-maps")]
        assert_eq!((START_ENTRIES, RV_ENTRIES), (1, 1));
    }

    #[test]
    fn sentinels_do_not_collide_with_real_values() {
        // CKM_SHA256 = 0x250, CKU_USER = 1, session handles are small.
        assert_ne!(MECH_NONE, 0x250);
        assert_ne!(USER_TYPE_NONE, 1);
        assert_ne!(SESSION_NONE, 0);
    }

    /// Narrowing before validation would turn an unknown LP64 user type
    /// into an allowed login, including a context-specific login exemption.
    #[test]
    fn finite_login_user_type_checks_full_width_before_narrowing() {
        for (raw, expected) in [
            (0, 0),
            (1, 1),
            (2, 2),
            (3, USER_TYPE_NONE),
            (0x8000_0000, USER_TYPE_NONE),
            (u32::MAX as u64, USER_TYPE_NONE),
            (u64::MAX, USER_TYPE_NONE),
        ] {
            assert_eq!(finite_login_user_type(raw), expected, "user type {raw:#x}");
        }
        for bit in 32..64 {
            for user_type in [0, 1, 2] {
                let raw = (1u64 << bit) | user_type;
                assert_eq!(
                    finite_login_user_type(raw),
                    USER_TYPE_NONE,
                    "high-bit alias {raw:#x}"
                );
            }
        }
    }

    /// Mutation caught: any field reorder, type-width change, or tail reuse
    /// makes host and BPF disagree about the private discovery transport.
    #[test]
    fn discovery_transport_has_the_exact_frozen_layout() {
        assert_eq!(core::mem::size_of::<DiscoveryRecord>(), 920);
        assert_eq!(core::mem::align_of::<DiscoveryRecord>(), 8);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, hook_ts_ns), 0);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, pid_tgid), 8);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, table_ptr), 16);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, interface_flags), 24);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, pointers), 32);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, kind), 864);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, case_id), 865);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, interface_index), 866);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, name_class), 867);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, status_flags), 868);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, usable_n), 869);
        assert_eq!(
            core::mem::offset_of!(DiscoveryRecord, pointers_attempted),
            870
        );
        assert_eq!(
            core::mem::offset_of!(DiscoveryRecord, completed_prefix),
            871
        );
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, version_major), 872);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, version_minor), 873);
        assert_eq!(
            core::mem::offset_of!(DiscoveryRecord, selection_version_class),
            874
        );
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, reserved_zero), 875);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, symbol_id), 876);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, announced_count), 880);
        assert_eq!(
            core::mem::offset_of!(DiscoveryRecord, reserved_tail_zero),
            884
        );
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, send_signal_rc), 888);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, return_rv), 896);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, request_flags), 904);
        assert_eq!(core::mem::offset_of!(DiscoveryRecord, binding_id), 912);

        assert_eq!(core::mem::offset_of!(StateKey, pid_tgid), 0);
        assert_eq!(core::mem::offset_of!(StateKey, attach_cookie), 8);
        assert_eq!(core::mem::offset_of!(StateKey, domain), 16);
        assert_eq!(core::mem::offset_of!(StartState, arg0), 0);
        assert_eq!(core::mem::offset_of!(StartState, arg1), 8);
        assert_eq!(core::mem::offset_of!(StartState, arg2), 16);
        assert_eq!(core::mem::offset_of!(PauseKey, tgid), 0);
        assert_eq!(core::mem::offset_of!(PauseKey, pad), 4);
        assert_eq!(core::mem::offset_of!(PauseKey, generation_token), 8);

        assert_eq!(core::mem::size_of::<StateKey>(), 24);
        assert_eq!(core::mem::size_of::<StartState>(), 24);
        assert_eq!(core::mem::size_of::<PauseKey>(), 16);
        for align in [
            core::mem::align_of::<StateKey>(),
            core::mem::align_of::<StartState>(),
            core::mem::align_of::<PauseKey>(),
        ] {
            assert_eq!(align, 8);
        }
        let key = PauseKey {
            tgid: 7,
            pad: 0,
            generation_token: 9,
        };
        assert_eq!(key.pad, 0);
    }

    /// Packet 6.14 (Option A): kind-7 leader-exit-mapping summaries reuse
    /// `DiscoveryRecord` byte-identical and validate their exact payload
    /// shape: slot+1 cells in `pointers[0..8]`, kind-7 status bits only.
    #[test]
    fn leader_exit_mappings_abi_offsets_unchanged() {
        use core::mem::{offset_of, size_of};
        assert_eq!(size_of::<DiscoveryRecord>(), 920);
        assert_eq!(offset_of!(DiscoveryRecord, pointers), 32);
        assert_eq!(offset_of!(DiscoveryRecord, kind), 864);
        assert_eq!(offset_of!(DiscoveryRecord, status_flags), 868);
        assert_eq!(offset_of!(DiscoveryRecord, binding_id), 912);

        // Guards: nonzero reserved words, wrong kind, oversized slot ids
        // and unknown status bits stay invalid. Slot cells are slot+1, so
        // instance::FILE_SLOTS is the largest encodable value.
        let mut reserved = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        reserved.pointers[8] = 1;
        assert!(!valid_discovery_record(&reserved));
        let mut wrong_kind = discovery_record(8);
        wrong_kind.pointers[0] = 3;
        assert!(!valid_discovery_record(&wrong_kind));
        let mut oversized = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        oversized.pointers[0] = u64::from(instance::FILE_SLOTS) + 1;
        assert!(!valid_discovery_record(&oversized));
        let mut bad_status = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        bad_status.pointers[0] = 3;
        bad_status.status_flags = 0x80; // the remaining free bit
        assert!(!valid_discovery_record(&bad_status));
        let mut foreign_status = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        foreign_status.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        assert!(!valid_discovery_record(&foreign_status));

        // The exact kind-7 payload shape validates.
        let mut summary = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        summary.pointers[0] = 3;
        assert!(valid_discovery_record(&summary));
        let mut boundary = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        boundary.pointers[7] = u64::from(instance::FILE_SLOTS);
        boundary.status_flags =
            DISCOVERY_STATUS_EXIT_MAP_SHARED_MM | DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT;
        assert!(valid_discovery_record(&boundary));
        let mut empty = discovery_record(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS);
        empty.status_flags = DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED;
        assert!(valid_discovery_record(&empty));
    }

    /// 6.14 Option A remap contract: the BPF exit hook projects each
    /// set native record bit to the ABI status bit one position
    /// higher and drops every other bit. The native values are read
    /// from the C header (no literals on either side of the header
    /// comparison); the ABI values are pinned by the value test.
    #[test]
    fn exit_map_native_to_abi_remap_matches_c_header() {
        let header = include_str!("../../ebpf/native/instance_epoch.h");
        let native = |name: &str| -> u64 {
            let line = header
                .lines()
                .find(|line| {
                    line.strip_prefix("#define ").is_some_and(|rest| {
                        rest.starts_with(name) && rest[name.len()..].starts_with(' ')
                    })
                })
                .unwrap_or_else(|| panic!("{name} missing from instance_epoch.h"));
            let shift: u32 = line
                .split("<<")
                .nth(1)
                .expect("native record bit is a left shift")
                .trim()
                .trim_end_matches(')')
                .parse()
                .expect("numeric shift");
            1u64 << shift
        };
        assert_eq!(native("INST_RECORD_SHARED_MM"), instance::RECORD_SHARED_MM);
        assert_eq!(native("INST_RECORD_OVERFLOW"), instance::RECORD_OVERFLOW);
        assert_eq!(
            native("INST_RECORD_LOCAL_FAULT"),
            instance::RECORD_LOCAL_FAULT
        );
        assert_eq!(
            u64::from(DISCOVERY_STATUS_EXIT_MAP_SHARED_MM),
            instance::RECORD_SHARED_MM << 1
        );
        assert_eq!(
            u64::from(DISCOVERY_STATUS_EXIT_MAP_OVERFLOW),
            instance::RECORD_OVERFLOW << 1
        );
        assert_eq!(
            u64::from(DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT),
            instance::RECORD_LOCAL_FAULT << 1
        );
    }

    #[test]
    fn exec_exe_identity_abi_pointers_shape() {
        // 6.14 Option B RED: an EXEC may carry the raw exe (s_dev,
        // i_ino) pair in pointers[0..2] when extensive mode is armed.
        // The pair is data: any value validates, the tail stays zero,
        // and every other EXEC rule is unchanged.
        let mut present = discovery_record(DISCOVERY_KIND_EXEC);
        present.pointers[0] = 0x103_00001;
        present.pointers[1] = 802;
        assert!(valid_discovery_record(&present));
        let mut tail = discovery_record(DISCOVERY_KIND_EXEC);
        tail.pointers[2] = 1;
        assert!(!valid_discovery_record(&tail));
        let absent = discovery_record(DISCOVERY_KIND_EXEC);
        assert!(valid_discovery_record(&absent));
    }

    #[test]
    fn track_short_lived_bit_arms_detailed_scopes_only() {
        // 6.14 Option B RED: the extensive-mode bit is orthogonal to
        // scope and policy on detailed objects, and refused by the
        // inventory-only exact config (Detailed-only arming).
        for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
            for policy in [
                FLAG_POLICY_ALLOWLISTED,
                FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
                FLAG_POLICY_AGGREGATE,
            ] {
                assert!(
                    valid_config(scope | policy | FLAG_TRACK_SHORT_LIVED),
                    "scope {scope:#x}"
                );
            }
        }
        assert!(!valid_inventory_config(
            FLAG_POLICY_INVENTORY | FLAG_TRACK_SHORT_LIVED
        ));
    }

    #[test]
    fn count_only_armed_bit_rides_detailed_configs_only() {
        // Count-only arming: the bit rides every Detailed scope +
        // policy combination (the BPF entry gates its switch read on
        // it), and both inventory gates refuse it (no switch there).
        assert_eq!(FLAG_COUNT_ONLY_ARMED, 1 << 9);
        for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
            for policy in [
                FLAG_POLICY_ALLOWLISTED,
                FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
                FLAG_POLICY_AGGREGATE,
            ] {
                assert!(valid_config(scope | policy), "scope {scope:#x}");
                assert!(
                    valid_config(scope | policy | FLAG_COUNT_ONLY_ARMED),
                    "armed scope {scope:#x}"
                );
            }
            assert!(!valid_inventory_config(
                FLAG_POLICY_INVENTORY | scope | FLAG_COUNT_ONLY_ARMED
            ));
            assert!(!valid_inventory_config_exact(
                FLAG_POLICY_INVENTORY | scope | FLAG_COUNT_ONLY_ARMED
            ));
        }
    }

    #[test]
    fn inventory_config_accepts_exe_identity_bit_with_one_scope() {
        // Unidentified-caller executables: inventory-callers captures arm the extensive bit for
        // the EXEC exe-identity read (the EXEC ticket rides the record
        // already, so the join needs no new kernel state). The bit stays
        // orthogonal to scope; without a scope, or beside an unknown
        // bit, the config still refuses.
        for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
            assert!(
                valid_inventory_config(FLAG_POLICY_INVENTORY | scope | FLAG_TRACK_SHORT_LIVED),
                "scope {scope:#x}"
            );
        }
        assert!(!valid_inventory_config(
            FLAG_POLICY_INVENTORY | FLAG_TRACK_SHORT_LIVED
        ));
        assert!(!valid_inventory_config(
            FLAG_POLICY_INVENTORY
                | FLAG_SYSTEM_FILTER
                | FLAG_TRACK_SHORT_LIVED
                | FLAG_PAUSE_ENABLED
        ));
    }

    #[test]
    fn inventory_config_exact_refuses_exe_identity_bit() {
        // Non-Callers inventory builds keep the exact compares: one
        // scope plus the inventory policy, nothing else. The
        // exe-identity bit never arms there, so it never validates
        // there either — the Callers gate above is its only home.
        for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
            assert!(
                valid_inventory_config_exact(FLAG_POLICY_INVENTORY | scope),
                "scope {scope:#x}"
            );
            assert!(
                !valid_inventory_config_exact(
                    FLAG_POLICY_INVENTORY | scope | FLAG_TRACK_SHORT_LIVED
                ),
                "scope {scope:#x} with the exe-identity bit"
            );
        }
        assert!(!valid_inventory_config_exact(
            FLAG_POLICY_INVENTORY | FLAG_TRACK_SHORT_LIVED
        ));
        assert!(!valid_inventory_config_exact(
            FLAG_POLICY_INVENTORY | FLAG_SYSTEM_FILTER | FLAG_PAUSE_ENABLED
        ));
    }

    #[test]
    fn discovery_producer_decisions_cover_the_finite_edges() {
        assert_eq!(
            discovery_table_slots(DISCOVERY_KIND_FUNCTION_LIST_RETURN, 2, 0),
            68
        );
        assert_eq!(
            discovery_table_slots(DISCOVERY_KIND_FUNCTION_LIST_RETURN, 2, 40),
            68
        );
        assert_eq!(
            discovery_table_slots(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, 3, 1),
            92
        );
        assert_eq!(
            discovery_table_slots(DISCOVERY_KIND_INTERFACE_RETURN, 3, 2),
            104
        );
        assert_eq!(
            discovery_table_slots(DISCOVERY_KIND_INTERFACE_RETURN, 4, 0),
            68
        );
        assert_eq!(discovery_table_slots(DISCOVERY_KIND_EXEC, 3, 2), 0);
        assert_eq!(discovery_usable_prefix(false, 104), 104);
        assert_eq!(discovery_usable_prefix(true, 67), 67);

        assert!(!valid_loader_cookie(0));
        assert!(!valid_loader_cookie(1));
        assert!(valid_loader_cookie((LOADER_STATE_ABSENT_SENTINEL << 9) | 7));
        assert!(valid_loader_cookie(LOADER_STATE_PRESENT | 7));

        assert!(!discovery_pause_enabled(false, FLAG_PAUSE_ENABLED, 7));
        assert!(!discovery_pause_enabled(true, 0, 7));
        assert!(!discovery_pause_enabled(true, FLAG_PAUSE_ENABLED, 0));
        assert!(discovery_pause_enabled(true, FLAG_PAUSE_ENABLED, 7));
        assert!(!discovery_pause_coalesced(PAUSE_ARMED, false));
        assert!(!discovery_pause_coalesced(PAUSE_REQUESTED, true));
        assert!(discovery_pause_coalesced(PAUSE_REQUESTED, false));

        assert!(!discovery_state_take_failed(true, true));
        assert!(discovery_state_take_failed(false, true));
        assert!(discovery_state_take_failed(true, false));
    }

    #[test]
    fn member_stop_shapes_are_fixed() {
        assert_eq!(core::mem::size_of::<MemberFileKey>(), 16);
        assert_eq!(core::mem::size_of::<MemberStop>(), 40);
        assert_eq!(core::mem::offset_of!(MemberStop, hook_ts_ns), 16);
        assert_eq!(core::mem::offset_of!(MemberStop, vm_start), 24);
        assert_eq!(core::mem::offset_of!(MemberStop, vm_end), 32);
        assert_eq!(core::mem::size_of::<MemberStopConfig>(), 8);
        assert_eq!(core::mem::offset_of!(MemberStopConfig, exempt_tgid), 4);
    }

    /// A legacy acquisition describes the common ordinal catalog, independently
    /// of the provider's version bytes, including sparse and empty tables.
    #[test]
    fn discovery_legacy_acquisition_width_ignores_version_metadata() {
        for (major, minor) in [
            (0, 0),
            (2, 0),
            (2, 40),
            (3, 0),
            (3, 1),
            (3, 2),
            (4, 0),
            (255, 255),
        ] {
            assert_eq!(
                discovery_table_slots(DISCOVERY_KIND_FUNCTION_LIST_RETURN, major, minor),
                68,
                "{major}.{minor}"
            );
        }
    }

    /// Unrecognized metadata cannot erase the common prefix of a standard
    /// interface; recognized extension hints stay within the known catalog.
    #[test]
    fn discovery_interface_acquisition_keeps_common_slots_for_unknown_metadata() {
        for (major, minor, expected) in [
            (0, 0, 68),
            (2, 0, 68),
            (2, 40, 68),
            (3, 0, 92),
            (3, 1, 92),
            (3, 2, 104),
            (3, 3, 104),
            (4, 0, 68),
            (255, 255, 68),
        ] {
            for kind in [
                DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
                DISCOVERY_KIND_INTERFACE_RETURN,
            ] {
                assert_eq!(
                    discovery_table_slots(kind, major, minor),
                    expected,
                    "{major}.{minor}"
                );
            }
        }
    }

    #[test]
    fn discovery_state_take_scope_loss_is_counted_only_after_a_successful_take() {
        assert!(discovery_state_take_scope_lost(true, true, false));
        assert!(!discovery_state_take_scope_lost(true, true, true));
        assert!(!discovery_state_take_scope_lost(false, true, false));
        assert!(!discovery_state_take_scope_lost(true, false, false));
    }

    #[test]
    fn interface_continuation_packs_decodes_and_progresses() {
        assert_eq!(TAIL_CALLS_INTERFACE_WORKER_SLOT, 0);
        assert_eq!(TAIL_CALLS_TEMPLATE_SECOND_SLOT, 1);
        assert_eq!(PAIR_CALLS_SECOND_SLOT, 0);
        assert_eq!(PAIR_CALLS_ENTRIES, 1);
        let symbol_id = 0x00ab_cdef;
        assert_eq!(
            interface_continuation_pack(1, 0, symbol_id),
            Some((u64::from(symbol_id) << 40) | (1u64 << 8))
        );
        assert_eq!(
            interface_continuation_pack(16, 15, symbol_id),
            Some((u64::from(symbol_id) << 40) | (16u64 << 8) | 15)
        );
        assert_eq!(
            interface_continuation_pack(17, 0, symbol_id),
            Some((u64::from(symbol_id) << 40) | (17u64 << 8))
        );
        assert_eq!(
            interface_continuation_pack(u64::from(u32::MAX), 0, symbol_id),
            Some((u64::from(symbol_id) << 40) | (u64::from(u32::MAX) << 8))
        );
        assert_eq!(
            interface_continuation_pack(u64::MAX, 15, symbol_id),
            Some((u64::from(symbol_id) << 40) | (u64::from(u32::MAX) << 8) | 15)
        );
        assert_eq!(interface_continuation_pack(1, 0, 0), None);
        assert_eq!(interface_continuation_pack(1, 0, 0x0100_0000), None);

        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(1, 0, symbol_id).unwrap()),
            Some((1, 0, symbol_id))
        );
        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(16, 15, symbol_id).unwrap()),
            Some((16, 15, symbol_id))
        );
        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(17, 15, symbol_id).unwrap()),
            Some((17, 15, symbol_id))
        );
        assert_eq!(
            interface_continuation_unpack(
                interface_continuation_pack(u64::MAX, 15, symbol_id).unwrap()
            ),
            Some((u32::MAX, 15, symbol_id))
        );
        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(1, 15, symbol_id).unwrap()),
            None
        );
        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(16, 16, symbol_id).unwrap()),
            None
        );
        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(0, 0, symbol_id).unwrap()),
            None
        );
        assert_eq!(interface_continuation_unpack(1u64 << 40), None);

        assert_eq!(
            interface_continuation_next(interface_continuation_pack(1, 0, symbol_id).unwrap()),
            None
        );
        assert_eq!(
            interface_continuation_next(interface_continuation_pack(16, 14, symbol_id).unwrap()),
            Some(interface_continuation_pack(16, 15, symbol_id).unwrap())
        );
        assert_eq!(
            interface_continuation_next(interface_continuation_pack(16, 15, symbol_id).unwrap()),
            None
        );
        assert_eq!(
            interface_continuation_next(interface_continuation_pack(17, 15, symbol_id).unwrap()),
            None
        );
    }

    /// Mutation caught: reordering a counter silently assigns one kernel loss
    /// class to the wrong userspace evidence owner.
    #[test]
    fn discovery_counter_and_status_values_are_frozen() {
        assert_eq!(DISCOVERY_KIND_FUNCTION_LIST_RETURN, 1);
        assert_eq!(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN, 2);
        assert_eq!(DISCOVERY_KIND_LOADER, 3);
        assert_eq!(DISCOVERY_KIND_INTERFACE_RETURN, 4);
        assert_eq!(DISCOVERY_KIND_EXEC, 5);
        assert_eq!(DISCOVERY_KIND_LEADER_EXIT, 6);
        assert_eq!(DISCOVERY_KIND_LEADER_EXIT_MAPPINGS, 7);
        assert_eq!(DISCOVERY_NAME_NA, 0);
        assert_eq!(DISCOVERY_NAME_EXACT_STANDARD, 1);
        assert_eq!(DISCOVERY_NAME_OTHER, 2);
        assert_eq!(DISCOVERY_NAME_NULL, 3);
        assert_eq!(DISCOVERY_NAME_UNREADABLE, 4);
        assert_eq!(DISCOVERY_STATUS_READ_FAILURE, 0x01);
        assert_eq!(DISCOVERY_STATUS_COALESCED_NO_HELPER, 0x02);
        assert_eq!(DISCOVERY_STATUS_LOADER_CONTEXT_INVALID, 0x04);
        assert_eq!(DISCOVERY_STATUS_EXIT_MAP_SHARED_MM, 0x08);
        assert_eq!(DISCOVERY_STATUS_EXIT_MAP_OVERFLOW, 0x10);
        assert_eq!(DISCOVERY_STATUS_EXIT_MAP_LOCAL_FAULT, 0x20);
        assert_eq!(DISCOVERY_STATUS_EXIT_MAP_HOOKS_REFUSED, 0x40);
        assert_eq!(PAUSE_ARMED, 1);
        assert_eq!(PAUSE_REQUESTED, 2);
        assert_eq!(COALESCED_NO_HELPER_RC, i64::MIN);
        assert_eq!(DISCOVERY_COUNTER_RING_LOSS, 0);
        assert_eq!(DISCOVERY_COUNTER_EXPORT_STATE_FAILURES, 1);
        assert_eq!(DISCOVERY_COUNTER_EXPORT_BOUNDED_READ_FAILURES, 2);
        assert_eq!(DISCOVERY_COUNTER_LOADER_HITS, 3);
        assert_eq!(DISCOVERY_COUNTER_LOADER_STATE_READ_FAILURES, 4);
        assert_eq!(DISCOVERY_COUNTER_CELLS, 5);
        assert_eq!(PRODUCED_DISCOVERY, 0);
        assert_eq!(PRODUCED_EVENTS, 1);
        assert_eq!(PRODUCED_INFO, 2);
        assert_eq!(PRODUCED_CELLS, 3);
    }

    /// Keymeta Task 7 (spec §17.4): the INFO ring joins the produced
    /// cross-check as cell 2. RED-a: the cell does not exist yet.
    #[test]
    fn produced_cells_count_discovery_events_and_info() {
        assert_eq!(PRODUCED_INFO, 2);
        assert_eq!(PRODUCED_CELLS, 3);
    }

    /// Keymeta Task 7 (spec §17.4): the `INFO_EVIDENCE` cells —
    /// insert failures, unmatched returns, nested overwrites,
    /// stash mismatches and INFO ring losses — never silent, never
    /// folded into EVIDENCE.
    #[test]
    fn info_evidence_cells_pin_the_five_counters() {
        assert_eq!(INFO_EVIDENCE_INSERT_FAILURES, 0);
        assert_eq!(INFO_EVIDENCE_UNMATCHED_RETURNS, 1);
        assert_eq!(INFO_EVIDENCE_NESTED_OVERWRITES, 2);
        assert_eq!(INFO_EVIDENCE_STASH_MISMATCHES, 3);
        assert_eq!(INFO_EVIDENCE_RING_LOSS, 4);
        assert_eq!(INFO_EVIDENCE_CELLS, 5);
    }

    fn discovery_record(kind: u8) -> DiscoveryRecord {
        let mut record: DiscoveryRecord = unsafe { core::mem::zeroed() };
        record.kind = kind;
        record.pid_tgid = (17u64 << 32) | 17;
        record
    }

    fn function_list_record() -> DiscoveryRecord {
        let mut record = discovery_record(DISCOVERY_KIND_FUNCTION_LIST_RETURN);
        record.table_ptr = 0x1000;
        record.symbol_id = 1;
        record
    }

    /// A failed next-word read must not erase words the probe already read,
    /// including an observed NULL between two non-NULL target words.
    #[test]
    fn discovery_failed_read_preserves_completed_pointer_words() {
        for completed in [1, 3, 67, 68, 91, 92, 103] {
            assert_eq!(discovery_usable_prefix(true, completed), completed);
        }
        let mut record = function_list_record();
        record.version_major = 3;
        record.version_minor = 2;
        record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        record.pointers_attempted = 4;
        record.completed_prefix = 3;
        record.usable_n = 3;
        record.pointers[0] = 0x2000;
        record.pointers[2] = 0x3000;
        assert!(valid_discovery_record(&record));
        assert_eq!(record.pointers[1], 0, "the middle NULL was read");

        for usable in [0, 1, 2, 4] {
            record.usable_n = usable;
            assert!(!valid_discovery_record(&record), "usable={usable}");
        }
        record.usable_n = 3;
        record.pointers[3] = 0x4000;
        assert!(
            !valid_discovery_record(&record),
            "an unread trailing word cannot be transported as observed"
        );
    }

    /// Interface classification still bounds the carried data: partial standard
    /// tables survive, while a nonstandard name cannot acquire a raw prefix.
    #[test]
    fn discovery_failed_interface_read_keeps_prefix_and_name_guards() {
        let mut listed = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
        listed.symbol_id = 2;
        listed.announced_count = 1;
        listed.table_ptr = 0x1000;
        listed.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        listed.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        listed.version_major = 3;
        listed.version_minor = 2;
        listed.pointers_attempted = 69;
        listed.completed_prefix = 68;
        listed.usable_n = 68;
        listed.pointers[67] = 0x2000;
        assert!(valid_discovery_record(&listed));
        listed.name_class = DISCOVERY_NAME_OTHER;
        assert!(!valid_discovery_record(&listed));

        let mut selected = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        selected.binding_id = 9;
        selected.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        selected.interface_index = DISCOVERY_VERSION_NULL;
        selected.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        selected.selection_version_class = DISCOVERY_VERSION_OTHER;
        selected.table_ptr = 0x1000;
        selected.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        selected.pointers_attempted = 4;
        selected.completed_prefix = 3;
        selected.usable_n = 3;
        selected.pointers[2] = 0x2000;
        assert!(valid_discovery_record(&selected));
        selected.name_class = DISCOVERY_NAME_OTHER;
        assert!(!valid_discovery_record(&selected));
    }

    /// A legacy record cannot carry more words than its producer can acquire;
    /// interface records retain their larger transport capacity.
    #[test]
    fn discovery_export_prefix_respects_acquisition_capacity() {
        for (words, expected) in [(68, true), (69, false), (104, false)] {
            let mut record = function_list_record();
            record.version_major = 255;
            record.version_minor = 255;
            record.pointers_attempted = words;
            record.completed_prefix = words;
            record.usable_n = words;
            record.pointers[usize::from(words) - 1] = 0x2000;
            assert_eq!(valid_discovery_record(&record), expected, "legacy {words}");
        }

        let mut record = function_list_record();
        record.pointers_attempted = 69;
        record.completed_prefix = 68;
        record.usable_n = 68;
        record.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        record.pointers[67] = 0x2000;
        assert!(!valid_discovery_record(&record), "attempted-only overflow");

        record.kind = DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN;
        record.symbol_id = 2;
        record.announced_count = 1;
        record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        record.status_flags = 0;
        record.pointers_attempted = 104;
        record.completed_prefix = 104;
        record.usable_n = 104;
        record.pointers[103] = 0x3000;
        assert!(valid_discovery_record(&record), "full interface capacity");
        record.pointers_attempted = 105;
        assert!(
            !valid_discovery_record(&record),
            "interface capacity overflow"
        );
    }

    /// A finite native candidacy value must survive decoding without making
    /// any other lifecycle payload admissible.
    #[test]
    fn exec_task_decoder_accepts_only_finite_classes_and_valid_leader_ids() {
        let mut record = discovery_record(DISCOVERY_KIND_EXEC);
        record.hook_ts_ns = 10;
        record.pid_tgid = (17u64 << 32) | 17;
        record.case_id = 1;
        assert!(
            valid_discovery_record(&record),
            "checked same-task EXEC candidacy must be decoded"
        );
        for class in [0, 1, 2] {
            record.case_id = class;
            assert!(valid_discovery_record(&record), "finite EXEC class {class}");
        }
        for class in 3..=u8::MAX {
            record.case_id = class;
            assert!(
                !valid_discovery_record(&record),
                "invalid EXEC class {class}"
            );
        }
        for ids in [0, 17, 17u64 << 32, (17u64 << 32) | 18, u64::MAX] {
            record.case_id = 1;
            record.pid_tgid = ids;
            assert!(!valid_discovery_record(&record), "invalid EXEC IDs {ids}");
        }
    }

    /// Literal wide boundaries (ADR identity-design P1.1): the old budget is
    /// interior now; quota sits past 262,144, never at 16,384.
    #[test]
    fn exec_binding_id_accepts_literal_wide_boundaries() {
        for ticket in [16_385, 262_144] {
            let mut record = discovery_record(DISCOVERY_KIND_EXEC);
            record.binding_id = ticket;
            assert!(
                valid_discovery_record(&record),
                "literal accept ticket={ticket}"
            );
            assert_eq!(record.exec_task_ticket(), Some(ticket));
        }
        for ticket in [262_145, 1 << 32, u64::MAX] {
            let mut record = discovery_record(DISCOVERY_KIND_EXEC);
            record.binding_id = ticket;
            assert!(
                !valid_discovery_record(&record),
                "literal refuse ticket={ticket}"
            );
            assert_eq!(record.exec_task_ticket(), None);
        }
    }

    /// A bounded original task ticket is private EXEC transport, independent
    /// of its finite same-task class; it never relaxes another payload field.
    #[test]
    fn exec_generation_ticket_is_bounded_and_kind_specific() {
        for class in 0..=2 {
            for ticket in [0, 1, IMAGE_IDENTITY_TICKET_LIMIT] {
                let mut record = discovery_record(DISCOVERY_KIND_EXEC);
                record.case_id = class;
                record.binding_id = ticket;
                assert!(
                    valid_discovery_record(&record),
                    "class={class} ticket={ticket}"
                );
                assert_eq!(record.exec_task_ticket(), (ticket != 0).then_some(ticket));
                record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
                record.send_signal_rc = COALESCED_NO_HELPER_RC;
                assert!(valid_discovery_record(&record));
                record.send_signal_rc = 0;
                assert!(!valid_discovery_record(&record));
            }
        }
        for ticket in [IMAGE_IDENTITY_TICKET_LIMIT + 1, 1 << 32, u64::MAX] {
            let mut record = discovery_record(DISCOVERY_KIND_EXEC);
            record.binding_id = ticket;
            assert!(
                !valid_discovery_record(&record),
                "noncanonical ticket={ticket}"
            );
            assert_eq!(record.exec_task_ticket(), None);
        }
        for kind in [DISCOVERY_KIND_LEADER_EXIT, DISCOVERY_KIND_LOADER] {
            let mut record = discovery_record(kind);
            record.binding_id = 1;
            assert!(!valid_discovery_record(&record), "wrong kind={kind}");
            assert_eq!(record.exec_task_ticket(), None);
        }
        let mut selection = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        selection.binding_id = IMAGE_IDENTITY_TICKET_LIMIT + 1;
        assert_eq!(
            selection.exec_task_ticket(),
            None,
            "kind4 is not an EXEC ticket"
        );
    }

    #[test]
    fn exec_task_classification_requires_checked_equal_leader_and_user_dumpability() {
        let leader = (17u64 << 32) | 17;
        let maximum = i32::MAX as u64;
        for (old, current, dumpable, expected) in [
            (17, leader, 1, 1),
            (maximum, (maximum << 32) | maximum, 1, 1),
            (17, leader, 0, 0),
            (17, leader, 2, 0),
            (17, leader, u32::MAX, 0),
            (18, leader, 0, 2),
            (18, leader, 1, 2),
            (0, leader, 1, 0),
            (u64::MAX, leader, 1, 0),
            (1u64 << 32 | 17, leader, 1, 0),
            (i32::MAX as u64 + 1, leader, 1, 0),
            (17, 0, 1, 0),
            (17, 17, 1, 0),
            (17, 17u64 << 32, 1, 0),
            (17, (17u64 << 32) | 18, 1, 0),
            (17, (1u64 << 63) | (1u64 << 31), 1, 0),
            (u32::MAX as u64, u64::MAX, 1, 0),
        ] {
            assert_eq!(
                classify_exec_task(old, current, dumpable),
                expected,
                "old={old} current={current} dumpable={dumpable}"
            );
        }
    }

    #[test]
    fn exec_task_decoder_retains_zero_payload_reserved_and_pause_contract() {
        let mutations: &[fn(&mut DiscoveryRecord)] = &[
            |r| r.table_ptr = 1,
            |r| r.interface_flags = 1,
            // 6.14 Option B (ratified Row A, owner 2026-10-29 item 5):
            // pointers[0..2] are the exe (s_dev, i_ino) data pair, not
            // reserved; the reserved tail starts at pointers[2].
            |r| r.pointers[2] = 1,
            |r| r.pointers[DISCOVERY_POINTERS - 1] = 1,
            |r| r.interface_index = 1,
            |r| r.name_class = 1,
            |r| r.status_flags = DISCOVERY_STATUS_READ_FAILURE,
            |r| r.usable_n = 1,
            |r| r.pointers_attempted = 1,
            |r| r.completed_prefix = 1,
            |r| r.version_major = 1,
            |r| r.version_minor = 1,
            |r| r.selection_version_class = 1,
            |r| r.reserved_zero[0] = 1,
            |r| r.symbol_id = 1,
            |r| r.announced_count = 1,
            |r| r.reserved_tail_zero[3] = 1,
            |r| r.return_rv = 1,
            |r| r.request_flags = 1,
            |r| r.binding_id = IMAGE_IDENTITY_TICKET_LIMIT + 1,
            |r| r.send_signal_rc = COALESCED_NO_HELPER_RC,
            |r| r.send_signal_rc = i64::MAX,
        ];
        for class in [0, 1, 2] {
            let mut record = discovery_record(DISCOVERY_KIND_EXEC);
            record.case_id = class;
            for mutate in mutations {
                let mut bad = record;
                mutate(&mut bad);
                assert!(!valid_discovery_record(&bad));
            }
            record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
            record.send_signal_rc = COALESCED_NO_HELPER_RC;
            assert!(valid_discovery_record(&record));
            record.send_signal_rc = 0;
            assert!(!valid_discovery_record(&record));
        }
        for class in 1..=u8::MAX {
            let mut exit = discovery_record(DISCOVERY_KIND_LEADER_EXIT);
            exit.case_id = class;
            assert!(!valid_discovery_record(&exit));
        }
    }

    /// Mutation caught: a malformed private value or phase-owned field reaches
    /// Task 6 as if it were a structurally valid discovery fact.
    #[test]
    fn discovery_record_validation_is_finite_and_phase_local() {
        let mut export = function_list_record();
        export.version_major = 3;
        export.version_minor = 2;
        export.pointers[0] = 0x2000;
        export.usable_n = 1;
        export.pointers_attempted = 1;
        export.completed_prefix = 1;
        assert!(valid_discovery_record(&export));

        export.status_flags = DISCOVERY_STATUS_READ_FAILURE | DISCOVERY_STATUS_COALESCED_NO_HELPER;
        export.send_signal_rc = COALESCED_NO_HELPER_RC;
        assert!(valid_discovery_record(&export));
        export.send_signal_rc = 0;
        assert!(!valid_discovery_record(&export));
        export.send_signal_rc = COALESCED_NO_HELPER_RC;
        export.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        assert!(!valid_discovery_record(&export));

        let mut non_loader_case = discovery_record(DISCOVERY_KIND_EXEC);
        non_loader_case.case_id = 3;
        assert!(!valid_discovery_record(&non_loader_case));

        let mut invalid_loader = discovery_record(DISCOVERY_KIND_LOADER);
        invalid_loader.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
        assert!(valid_discovery_record(&invalid_loader));
        invalid_loader.case_id = 1;
        assert!(!valid_discovery_record(&invalid_loader));

        let mut wrong_count = discovery_record(DISCOVERY_KIND_FUNCTION_LIST_RETURN);
        wrong_count.symbol_id = 1;
        wrong_count.announced_count = 1;
        assert!(!valid_discovery_record(&wrong_count));

        let mut interface = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
        interface.symbol_id = 2;
        interface.name_class = DISCOVERY_NAME_OTHER;
        interface.interface_index = 4;
        interface.announced_count = 4;
        assert!(!valid_discovery_record(&interface));
        interface.announced_count = 5;
        assert!(valid_discovery_record(&interface));

        let mut loader = discovery_record(DISCOVERY_KIND_LOADER);
        loader.table_ptr = 0x3000;
        loader.announced_count = 2;
        assert!(valid_discovery_record(&loader));
        loader.announced_count = 3;
        assert!(!valid_discovery_record(&loader));
    }

    /// The loader token word: zero (pre-existing records), 40-bit tokens
    /// and old-format cookies all cross; garbage never does.
    #[test]
    fn loader_binding_accepts_zero_token_and_old_cookie_shapes() {
        let mut base = discovery_record(DISCOVERY_KIND_LOADER);
        base.table_ptr = 0x3000;
        for binding in [
            0,
            0x100,            // twin: delta-0 old cookie and gen-1 token coincide
            0x201,            // old absent cookie, context 2
            0x0080_0000_0000, // wide token-only: generation 2^31, slot 0
            0xffffffffff,     // widest token: generation 2^32 - 1, slot 255
            0xb00,            // old present cookie, delta 5
        ] {
            base.binding_id = binding;
            assert!(valid_discovery_record(&base), "binding={binding:#x}");
        }
    }

    #[test]
    fn loader_binding_rejects_garbage_and_invalid_arm_pins_zero() {
        let mut base = discovery_record(DISCOVERY_KIND_LOADER);
        base.table_ptr = 0x3000;
        for binding in [0x1, 0xff, 0x1_0000_0000_0000, 0x0100_0000_0000] {
            base.binding_id = binding;
            assert!(!valid_discovery_record(&base), "binding={binding:#x}");
        }
        let mut invalid = discovery_record(DISCOVERY_KIND_LOADER);
        invalid.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
        assert!(valid_discovery_record(&invalid));
        invalid.binding_id = 0x100;
        assert!(!valid_discovery_record(&invalid));
    }

    #[test]
    fn loader_pending_status_carries_a_token_shaped_word() {
        let mut pending = discovery_record(DISCOVERY_KIND_LOADER);
        pending.table_ptr = 0x3000;
        // 0x80 is DISCOVERY_STATUS_LOADER_ACK_PENDING, defined with the impl.
        pending.status_flags = 0x80;
        pending.binding_id = 0x100;
        assert!(valid_discovery_record(&pending));
        pending.binding_id = 0x1;
        assert!(!valid_discovery_record(&pending));
    }

    /// Mutation caught: an arbitrary 64-bit private value is accepted as a
    /// helper return even though bpf_send_signal returns a signed 32-bit int.
    #[test]
    fn discovery_private_result_is_zero_sentinel_or_sign_extended_i32() {
        let mut record = function_list_record();
        for rc in [0, 1, -1, i64::from(i32::MAX), i64::from(i32::MIN)] {
            record.send_signal_rc = rc;
            assert!(valid_discovery_record(&record), "rc={rc}");
        }
        record.send_signal_rc = i64::from(i32::MAX) + 1;
        assert!(!valid_discovery_record(&record));
        record.send_signal_rc = i64::from(i32::MIN) - 1;
        assert!(!valid_discovery_record(&record));
        record.send_signal_rc = COALESCED_NO_HELPER_RC;
        assert!(!valid_discovery_record(&record));
        record.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
        assert!(valid_discovery_record(&record));
    }

    #[test]
    fn selection_transport_round_trips_failures() {
        assert_eq!(
            [
                DISCOVERY_VERSION_NULL,
                DISCOVERY_VERSION_UNREADABLE,
                DISCOVERY_VERSION_V2_40,
                DISCOVERY_VERSION_V3_0,
                DISCOVERY_VERSION_V3_1,
                DISCOVERY_VERSION_V3_2,
                DISCOVERY_VERSION_OTHER,
            ],
            [0, 1, 2, 3, 4, 5, 6]
        );
        assert_eq!(discovery_version_class(3, 2), DISCOVERY_VERSION_V3_2);
        assert_eq!(discovery_version_class(0, 0), DISCOVERY_VERSION_OTHER);
        assert_eq!(discovery_version_class(9, 9), DISCOVERY_VERSION_OTHER);
        for request_name in [
            DISCOVERY_NAME_EXACT_STANDARD,
            DISCOVERY_NAME_OTHER,
            DISCOVERY_NAME_NULL,
            DISCOVERY_NAME_UNREADABLE,
        ] {
            for request_version in 0..=DISCOVERY_VERSION_OTHER {
                let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
                record.binding_id = u64::MAX;
                record.case_id = request_name;
                record.interface_index = request_version;
                record.request_flags = u64::MAX;
                record.return_rv = u64::MAX;
                assert!(valid_discovery_record(&record));
            }
        }

        for result_name in [
            DISCOVERY_NAME_EXACT_STANDARD,
            DISCOVERY_NAME_OTHER,
            DISCOVERY_NAME_NULL,
            DISCOVERY_NAME_UNREADABLE,
        ] {
            let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
            record.binding_id = u64::MAX;
            record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
            record.interface_index = DISCOVERY_VERSION_V3_0;
            record.name_class = result_name;
            record.interface_flags = DISCOVERY_INTERFACE_FLAGS_OTHER;
            record.table_ptr = 0x1000;
            record.selection_version_class = DISCOVERY_VERSION_V3_0;
            record.status_flags = if result_name == DISCOVERY_NAME_UNREADABLE {
                DISCOVERY_STATUS_READ_FAILURE
            } else {
                0
            };
            if result_name == DISCOVERY_NAME_UNREADABLE {
                record.selection_version_class = DISCOVERY_VERSION_UNREADABLE;
            }
            assert!(valid_discovery_record(&record));
        }

        for result_version in 0..=DISCOVERY_VERSION_OTHER {
            let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
            record.binding_id = u64::MAX;
            record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
            record.interface_index = DISCOVERY_VERSION_V3_0;
            record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
            record.table_ptr = if result_version == DISCOVERY_VERSION_NULL {
                0
            } else {
                0x1000
            };
            record.selection_version_class = result_version;
            record.status_flags = if matches!(
                result_version,
                DISCOVERY_VERSION_NULL | DISCOVERY_VERSION_UNREADABLE
            ) {
                DISCOVERY_STATUS_READ_FAILURE
            } else {
                0
            };
            assert!(valid_discovery_record(&record));
        }

        let mut record = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        record.binding_id = u64::MAX;
        record.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        record.interface_index = DISCOVERY_VERSION_V3_0;
        record.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        record.table_ptr = 0x1000;
        record.selection_version_class = DISCOVERY_VERSION_V3_0;
        record.version_major = 3;
        record.version_minor = 0;
        assert!(!valid_discovery_record(&record));

        record.binding_id = 0;
        assert!(!valid_discovery_record(&record));

        let mut walked = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        walked.binding_id = 1;
        walked.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        walked.interface_index = DISCOVERY_VERSION_V3_0;
        walked.name_class = DISCOVERY_NAME_EXACT_STANDARD;
        walked.table_ptr = 0x2000;
        walked.selection_version_class = DISCOVERY_VERSION_V3_0;
        walked.pointers_attempted = 92;
        walked.completed_prefix = 92;
        walked.usable_n = 92;
        for (index, pointer) in walked.pointers[..92].iter_mut().enumerate() {
            *pointer = 0x3000 + index as u64;
        }
        assert!(valid_discovery_record(&walked));

        let mut bad = walked;
        bad.return_rv = 1;
        assert!(!valid_discovery_record(&bad));
        bad = walked;
        bad.return_rv = 1;
        bad.name_class = DISCOVERY_NAME_OTHER;
        assert!(!valid_discovery_record(&bad));
        bad = walked;
        bad.name_class = DISCOVERY_NAME_UNREADABLE;
        assert!(!valid_discovery_record(&bad));
        bad = walked;
        bad.selection_version_class = DISCOVERY_VERSION_UNREADABLE;
        assert!(!valid_discovery_record(&bad));
        bad.status_flags = 0;
        bad.selection_version_class = DISCOVERY_VERSION_V3_0;
        bad.table_ptr = 0;
        assert!(!valid_discovery_record(&bad));
        bad = walked;
        bad.symbol_id = 1;
        assert!(!valid_discovery_record(&bad));
    }

    #[test]
    fn state_key_domains_separate_equal_pid_and_cookie() {
        let export = StateKey {
            pid_tgid: 7,
            attach_cookie: u64::MAX,
            domain: STATE_DOMAIN_EXPORT,
        };
        let selection = StateKey {
            domain: STATE_DOMAIN_SELECTION,
            ..export
        };
        assert_ne!(export, selection);
    }

    #[test]
    fn export_cookies_separate_state_owners_and_preserve_the_hook_id() {
        let first = export_attach_cookie(7, 0, 0x00ab_cdef).unwrap();
        let other_object = export_attach_cookie(8, 0, 0x00ab_cdef).unwrap();
        let other_context = export_attach_cookie(7, 1, 0x00ab_cdef).unwrap();
        assert_eq!(
            decode_export_attach_cookie(first),
            Some((7, 0, 0x00ab_cdef))
        );
        assert_ne!(first, other_object);
        assert_ne!(first, other_context);
        let key = |attach_cookie| StateKey {
            pid_tgid: 9,
            attach_cookie,
            domain: STATE_DOMAIN_EXPORT,
        };
        assert_ne!(key(first), key(other_object));
        assert_ne!(key(first), key(other_context));
        assert_eq!(
            export_attach_cookie(0, u8::MAX, 1),
            Some(0x0000_0000_ff00_0001)
        );
        assert_eq!(
            export_attach_cookie(u32::MAX, u8::MAX, 0x00ff_ffff),
            Some(u64::MAX)
        );
        assert_eq!(export_attach_cookie(7, 0, 0), None);
        assert_eq!(export_attach_cookie(7, 0, 0x0100_0000), None);
        assert_eq!(decode_export_attach_cookie(0), None);
        assert_eq!(decode_export_attach_cookie(1u64 << 32), None);
        let (_, _, symbol_id) = decode_export_attach_cookie(first).unwrap();
        assert_eq!(
            interface_continuation_unpack(interface_continuation_pack(1, 0, symbol_id).unwrap()),
            Some((1, 0, 0x00ab_cdef))
        );
    }

    /// Mutation caught: a producer-owned field, finite status, prefix bound,
    /// or required zero is silently accepted for the wrong record kind.
    #[test]
    fn discovery_kind_fields_and_bounds_are_structurally_exact() {
        let mut record = function_list_record();
        for status in [
            0,
            DISCOVERY_STATUS_READ_FAILURE,
            DISCOVERY_STATUS_COALESCED_NO_HELPER,
            DISCOVERY_STATUS_READ_FAILURE | DISCOVERY_STATUS_COALESCED_NO_HELPER,
        ] {
            record.status_flags = status;
            record.send_signal_rc = if status & DISCOVERY_STATUS_COALESCED_NO_HELPER != 0 {
                COALESCED_NO_HELPER_RC
            } else {
                0
            };
            record.usable_n = 0;
            assert!(valid_discovery_record(&record), "status={status:#x}");
        }
        record.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
        record.send_signal_rc = 0;
        assert!(!valid_discovery_record(&record));

        let mut malformed = function_list_record();
        malformed.reserved_zero[0] = 1;
        assert!(!valid_discovery_record(&malformed));
        malformed = function_list_record();
        malformed.reserved_tail_zero[3] = 1;
        assert!(!valid_discovery_record(&malformed));
        // Hostile result flags: every word outside {0, FORK_SAFE} is one class,
        // and a record carrying the raw word is refused.
        assert_eq!(interface_flags_class(0), DISCOVERY_INTERFACE_FLAGS_ZERO);
        assert_eq!(
            interface_flags_class(1),
            DISCOVERY_INTERFACE_FLAGS_FORK_SAFE
        );
        assert_eq!(interface_flags_class(2), DISCOVERY_INTERFACE_FLAGS_OTHER);
        for hostile in [3, 0x5345_4352_4554_2121, 1 << 63, u64::MAX] {
            assert_eq!(
                interface_flags_class(hostile),
                DISCOVERY_INTERFACE_FLAGS_OTHER
            );
            let mut raw = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
            raw.symbol_id = 2;
            raw.name_class = DISCOVERY_NAME_OTHER;
            raw.announced_count = 1;
            raw.interface_flags = hostile;
            assert!(
                !valid_discovery_record(&raw),
                "{hostile:#x} crossed the ring"
            );
            raw.interface_flags = interface_flags_class(hostile);
            assert!(valid_discovery_record(&raw));
        }
        for mutate in [
            |value: &mut DiscoveryRecord| value.case_id = 1,
            |value: &mut DiscoveryRecord| value.interface_index = 1,
            |value: &mut DiscoveryRecord| value.name_class = DISCOVERY_NAME_OTHER,
            |value: &mut DiscoveryRecord| value.interface_flags = 1,
            |value: &mut DiscoveryRecord| value.symbol_id = 0,
            |value: &mut DiscoveryRecord| value.announced_count = 1,
        ] {
            let mut value = function_list_record();
            mutate(&mut value);
            assert!(!valid_discovery_record(&value));
        }
        malformed = function_list_record();
        malformed.table_ptr = 0;
        assert!(!valid_discovery_record(&malformed));
        malformed.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        assert!(valid_discovery_record(&malformed));

        malformed = function_list_record();
        malformed.pointers_attempted = 105;
        assert!(!valid_discovery_record(&malformed));
        malformed = function_list_record();
        malformed.pointers_attempted = 1;
        malformed.completed_prefix = 2;
        assert!(!valid_discovery_record(&malformed));
        malformed = function_list_record();
        malformed.pointers_attempted = 1;
        malformed.completed_prefix = 1;
        malformed.usable_n = 2;
        assert!(!valid_discovery_record(&malformed));
        malformed = function_list_record();
        malformed.pointers[1] = 7;
        assert!(!valid_discovery_record(&malformed));
        malformed = function_list_record();
        malformed.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        malformed.usable_n = 0;
        malformed.pointers_attempted = 1;
        malformed.completed_prefix = 1;
        malformed.pointers[0] = 7;
        assert!(!valid_discovery_record(&malformed));

        let mut listed = discovery_record(DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN);
        listed.symbol_id = 2;
        listed.name_class = DISCOVERY_NAME_OTHER;
        listed.interface_index = 15;
        listed.announced_count = 16;
        listed.interface_flags = 7;
        assert!(
            !valid_discovery_record(&listed),
            "a raw flags word never crosses the ring"
        );
        listed.interface_flags = DISCOVERY_INTERFACE_FLAGS_OTHER;
        assert!(valid_discovery_record(&listed));
        listed.interface_index = 16;
        assert!(!valid_discovery_record(&listed));
        listed.interface_index = 15;
        listed.announced_count = 15;
        assert!(!valid_discovery_record(&listed));

        let mut direct = discovery_record(DISCOVERY_KIND_INTERFACE_RETURN);
        direct.symbol_id = 0;
        direct.binding_id = 1;
        direct.case_id = DISCOVERY_NAME_EXACT_STANDARD;
        direct.interface_index = DISCOVERY_VERSION_NULL;
        direct.name_class = DISCOVERY_NAME_NULL;
        direct.interface_flags = 9;
        direct.status_flags = DISCOVERY_STATUS_READ_FAILURE;
        assert!(
            !valid_discovery_record(&direct),
            "a raw flags word never crosses the ring"
        );
        direct.interface_flags = DISCOVERY_INTERFACE_FLAGS_OTHER;
        assert!(valid_discovery_record(&direct));
        direct.interface_index = DISCOVERY_VERSION_OTHER + 1;
        assert!(!valid_discovery_record(&direct));
        direct.interface_index = 0;
        direct.announced_count = 1;
        assert!(!valid_discovery_record(&direct));

        let mut loader = discovery_record(DISCOVERY_KIND_LOADER);
        loader.table_ptr = 0x3000;
        loader.case_id = u8::MAX;
        for r_state in 0..=2 {
            loader.announced_count = r_state;
            assert!(valid_discovery_record(&loader));
        }
        loader.announced_count = 3;
        assert!(!valid_discovery_record(&loader));
        loader.announced_count = 0;
        loader.interface_flags = 1;
        assert!(!valid_discovery_record(&loader));

        let mut invalid_loader = discovery_record(DISCOVERY_KIND_LOADER);
        invalid_loader.status_flags = DISCOVERY_STATUS_LOADER_CONTEXT_INVALID;
        assert!(valid_discovery_record(&invalid_loader));
        for mutate in [
            |value: &mut DiscoveryRecord| value.table_ptr = 1,
            |value: &mut DiscoveryRecord| value.case_id = 1,
            |value: &mut DiscoveryRecord| value.announced_count = 1,
            |value: &mut DiscoveryRecord| value.send_signal_rc = 1,
        ] {
            let mut value = invalid_loader;
            mutate(&mut value);
            assert!(!valid_discovery_record(&value));
        }

        let mut exec = discovery_record(DISCOVERY_KIND_EXEC);
        assert!(valid_discovery_record(&exec));
        exec.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
        exec.send_signal_rc = COALESCED_NO_HELPER_RC;
        assert!(valid_discovery_record(&exec));
        exec.table_ptr = 1;
        assert!(!valid_discovery_record(&exec));

        let mut exit = discovery_record(DISCOVERY_KIND_LEADER_EXIT);
        assert!(valid_discovery_record(&exit));
        exit.status_flags = DISCOVERY_STATUS_COALESCED_NO_HELPER;
        exit.send_signal_rc = COALESCED_NO_HELPER_RC;
        assert!(!valid_discovery_record(&exit));

        assert!(!valid_discovery_record(&discovery_record(0)));
        assert!(!valid_discovery_record(&discovery_record(8)));
    }

    /// Mutation caught: pause can be enabled for system scope or without
    /// the scope filter that supplies the exact nonzero generation token.
    /// (A cgroup scope supplies it through the owned child's PID_FILTER
    /// row; see `pause_accepts_cgroup_beside_pid_while_system_stays_refused`.)
    #[test]
    fn pause_config_is_pid_or_cgroup_only() {
        assert!(valid_config(
            FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(valid_config(
            FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(!valid_config(
            FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(!valid_config(FLAG_PAUSE_ENABLED | FLAG_POLICY_ALLOWLISTED));
    }

    /// Mutation caught: one test-only ring feature accidentally shrinks the
    /// unrelated production event ring.
    #[test]
    fn discovery_ring_feature_changes_only_discovery() {
        #[cfg(not(feature = "small-discovery-ring"))]
        assert_eq!(DISCOVERY_BYTES, 2 * 1024 * 1024);
        #[cfg(feature = "small-discovery-ring")]
        {
            assert_eq!(DISCOVERY_BYTES, 4_096);
            assert_eq!(RING_BYTES, 32 * 1024 * 1024);
        }
    }

    /// The Inventory flavors compile an 8 MiB lifecycle ring (4 KiB under
    /// the small-ring feature); Detailed keeps its 2 MiB constant above.
    #[test]
    fn inventory_lifecycle_ring_is_eight_mebibytes() {
        #[cfg(not(feature = "small-discovery-ring"))]
        assert_eq!(INVENTORY_DISCOVERY_BYTES, 8 * 1024 * 1024);
        #[cfg(feature = "small-discovery-ring")]
        assert_eq!(INVENTORY_DISCOVERY_BYTES, 4_096);
    }
}

#[cfg(test)]
mod safe_capture {
    use super::*;

    #[test]
    fn mechanism_capture_is_allowed_only_after_ok_or_pending() {
        assert!(return_allows_mechanism(0));
        assert!(return_allows_mechanism(0x204));
        assert!(!return_allows_mechanism(0x7));
        assert!(!return_allows_mechanism(u64::MAX));
    }

    #[test]
    fn function_name_key_is_exact_zero_filled_and_bounded() {
        let expected = FunctionNameKey {
            len: 9,
            bytes: [
                b'C', b'_', b'E', b'n', b'c', b'r', b'y', b'p', b't', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        };
        assert_eq!(FunctionNameKey::from_bytes(b"C_Encrypt\0"), Some(expected));
        assert_eq!(FunctionNameKey::from_bytes(b"\0").unwrap().len, 0);
        assert_eq!(FunctionNameKey::from_bytes(b"C_Encrypt"), None);
        assert_eq!(
            FunctionNameKey::from_bytes(b"1234567890123456789012345678\0"),
            None
        );
        assert_eq!(core::mem::size_of::<FunctionNameKey>(), 32);
        assert_eq!(core::mem::align_of::<FunctionNameKey>(), 4);
    }

    #[test]
    fn exact_catalog_key_rejects_unknown_name_even_with_a_shared_candidate_id() {
        let exact = FunctionNameKey::from_bytes(b"C_Encrypt\0").unwrap();
        let unknown = FunctionNameKey::from_bytes(b"C_EncryptX\0").unwrap();
        let same_length_unknown = FunctionNameKey::from_bytes(b"C_Encrypu\0").unwrap();
        let catalog = [(exact, 30u32)];

        assert_eq!(
            catalog.iter().find(|(key, _)| *key == exact).map(|x| x.1),
            Some(30)
        );
        assert_eq!(
            catalog.iter().find(|(key, _)| *key == unknown).map(|x| x.1),
            None
        );
        assert_eq!(
            catalog
                .iter()
                .find(|(key, _)| *key == same_length_unknown)
                .map(|x| x.1),
            None
        );
    }

    #[test]
    fn valid_config_accepts_exactly_one_of_three_scopes_with_one_policy() {
        for scope in [FLAG_PID_FILTER, FLAG_CGROUP_FILTER, FLAG_SYSTEM_FILTER] {
            for policy in [
                FLAG_POLICY_ALLOWLISTED,
                FLAG_POLICY_UNSAFE_UNVALIDATED_METADATA,
                FLAG_POLICY_AGGREGATE,
            ] {
                assert!(valid_config(scope | policy), "scope {scope:#x}");
            }
        }
        for invalid in [
            0,
            FLAG_SYSTEM_FILTER,
            FLAG_POLICY_ALLOWLISTED,
            FLAG_PID_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
            FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
            FLAG_PID_FILTER | FLAG_CGROUP_FILTER | FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED,
            FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_POLICY_AGGREGATE,
            FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | (1 << 63),
        ] {
            assert!(
                !valid_config(invalid),
                "accepted invalid CONFIG {invalid:#x}"
            );
        }
    }

    /// Run-tree sessions pause only the owned child while the cgroup
    /// admits its descendants: PAUSE rides beside CGROUP_FILTER with
    /// the child's PID_FILTER row as the token. System scope still
    /// refuses pause: no one process owns a machine-wide receipt.
    #[test]
    fn pause_accepts_cgroup_beside_pid_while_system_stays_refused() {
        assert!(valid_config(
            FLAG_PID_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(valid_config(
            FLAG_CGROUP_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(!valid_config(
            FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(!valid_config(FLAG_PAUSE_ENABLED | FLAG_POLICY_ALLOWLISTED));
    }

    /// The system-scope half of the pause matrix, kept beside the
    /// run-tree acceptance test so a regression names its scope.
    #[test]
    fn pause_stays_off_system_scope() {
        assert!(!valid_config(
            FLAG_SYSTEM_FILTER | FLAG_POLICY_ALLOWLISTED | FLAG_PAUSE_ENABLED
        ));
        assert!(!valid_config(
            FLAG_SYSTEM_FILTER | FLAG_POLICY_AGGREGATE | FLAG_PAUSE_ENABLED
        ));
    }

    #[test]
    fn full_width_mechanism_uses_capture_state_not_the_numeric_sentinel() {
        let event = Event {
            mechanism: u64::MAX,
            capture: capture::MECHANISM_VALUE,
            ..Event::default()
        };
        assert_eq!(event.mechanism, u64::MAX);
        assert_eq!(
            event.capture & capture::MECHANISM_MASK,
            capture::MECHANISM_VALUE
        );
    }

    #[test]
    fn mechanism_unregistered_bit_sits_outside_every_capture_state() {
        // The unregistered flag is orthogonal to the mechanism/output
        // state enums: every existing masked comparison keeps working
        // with the bit set.
        assert_eq!(
            capture::MECHANISM_UNREGISTERED
                & (capture::MECHANISM_MASK
                    | capture::OUTPUT_MASK
                    | capture::ARG_READ_FAILURE
                    | capture::ASYNC_SESSION
                    | capture::ASYNC_VALUE_UNREADABLE),
            0
        );
        assert_eq!(
            (capture::MECHANISM_VALUE | capture::MECHANISM_UNREGISTERED) & capture::MECHANISM_MASK,
            capture::MECHANISM_VALUE
        );
    }

    #[test]
    fn count_only_switch_bit_is_disjoint_transport() {
        // The entry-stored count-only bit is transport-only: outside
        // every capture state and flag, so every existing masked
        // comparison keeps working with the bit set, and outside the
        // frozen H7 capture mask, so a switched call never reaches
        // the native BEGIN capture check (switched calls Skip or Gap
        // in `begin_action`, never Call).
        assert_eq!(capture::COUNT_ONLY_SWITCHED, 1 << 8);
        assert_eq!(
            capture::COUNT_ONLY_SWITCHED
                & (capture::MECHANISM_MASK
                    | capture::OUTPUT_MASK
                    | capture::ARG_READ_FAILURE
                    | capture::ASYNC_SESSION
                    | capture::ASYNC_VALUE_UNREADABLE
                    | capture::MECHANISM_UNREGISTERED),
            0
        );
        assert_eq!(
            (capture::MECHANISM_VALUE | capture::COUNT_ONLY_SWITCHED) & capture::MECHANISM_MASK,
            capture::MECHANISM_VALUE
        );
    }

    #[test]
    fn switch_flag_helpers_round_trip_exactly_one_bit() {
        fn check(word: u32) {
            let stored = capture::switched_at_entry(word);
            assert_eq!(stored, word & capture::COUNT_ONLY_SWITCHED != 0);
            assert_eq!(
                capture::switched_flag(stored),
                word & capture::COUNT_ONLY_SWITCHED
            );
            // Masking clears exactly the transport bit: the emitted
            // capture word never carries it.
            assert_eq!(
                capture::without_switch_bit(word),
                word & !capture::COUNT_ONLY_SWITCHED
            );
            assert_eq!(
                capture::without_switch_bit(word) | capture::switched_flag(stored),
                word
            );
        }
        for word in [
            0u32,
            u32::MAX,
            capture::MECHANISM_VALUE | capture::OUTPUT_NON_NULL | capture::ASYNC_SESSION,
            capture::MECHANISM_UNREADABLE | capture::ARG_READ_FAILURE,
        ] {
            check(word);
        }
        for bit in 0..32 {
            check(1 << bit);
        }
    }

    /// Entry/return pairing twin (C_OpenSession): the return resolves
    /// the slot's count-only bit from the entry's stored bit, never a
    /// live re-read. The cell flips between entry and return in both
    /// directions; the resolved lifecycle follows the entry in all
    /// four cells, so a successful open keeps its session-handle read
    /// exactly when the entry saw the slot unswitched. The BPF wiring
    /// (store at entry, resolve at return) is pinned by the
    /// count-only contract suite; this pins the pairing invariant on
    /// the production bit helpers.
    #[test]
    fn open_session_return_follows_the_entry_bit_across_a_flip() {
        for entry_cell in [0u32, 1u32] {
            for live_cell in [0u32, 1u32] {
                // Entry stores its observed bit (the mock cell stands
                // in for the SLOT_COUNT_ONLY map cell).
                let capture = capture::MECHANISM_NONE
                    | capture::OUTPUT_NONE
                    | capture::switched_flag(entry_cell != 0);
                // The userspace flip lands between entry and return;
                // the return ignores the live cell.
                if live_cell != entry_cell {
                    assert_ne!(
                        capture::switched_at_entry(capture),
                        live_cell != 0,
                        "the flip must not move the return"
                    );
                }
                let stored = capture::switched_at_entry(capture);
                assert_eq!(stored, entry_cell != 0);
                let lifecycle = if stored {
                    SlotSemantics::COUNT_ONLY.lifecycle
                } else {
                    lifecycle::OPEN_SESSION
                };
                assert_eq!(
                    lifecycle,
                    if entry_cell != 0 {
                        lifecycle::NONE
                    } else {
                        lifecycle::OPEN_SESSION
                    },
                    "entry cell {entry_cell}, live cell {live_cell}"
                );
            }
        }
    }

    /// Entry/return pairing twin (C_GetAsyncID): the same flip in
    /// both directions; the resolved lifecycle follows the entry, so
    /// the async-id scalar read runs exactly when the entry saw the
    /// slot unswitched.
    #[test]
    fn async_get_id_return_follows_the_entry_bit_across_a_flip() {
        for entry_cell in [0u32, 1u32] {
            for live_cell in [0u32, 1u32] {
                let capture = capture::MECHANISM_NONE
                    | capture::OUTPUT_NONE
                    | capture::switched_flag(entry_cell != 0);
                if live_cell != entry_cell {
                    assert_ne!(
                        capture::switched_at_entry(capture),
                        live_cell != 0,
                        "the flip must not move the return"
                    );
                }
                let stored = capture::switched_at_entry(capture);
                assert_eq!(stored, entry_cell != 0);
                let lifecycle = if stored {
                    SlotSemantics::COUNT_ONLY.lifecycle
                } else {
                    lifecycle::ASYNC_GET_ID
                };
                assert_eq!(
                    lifecycle,
                    if entry_cell != 0 {
                        lifecycle::NONE
                    } else {
                        lifecycle::ASYNC_GET_ID
                    },
                    "entry cell {entry_cell}, live cell {live_cell}"
                );
            }
        }
    }
}

#[cfg(test)]
mod inventory_tests;
#[cfg(test)]
mod stop_gate_tests;
