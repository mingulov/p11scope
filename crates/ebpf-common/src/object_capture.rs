//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded object read protocols: shared production core (H7 slice C).
//!
//! Pure `core`-only implementations of the entry/return protocols from the
//! object-producer brief ("Exact producer protocols") and proposed privacy
//! allowlist v3. Host unit tests execute these exact functions with injected
//! readers; BPF adapters (a follow-up step) supply probe reads against the
//! same signatures. There is intentionally no second model.
//!
//! Conventions:
//! - Every target-memory access goes through caller-supplied `FnMut`
//!   readers: `reader.read_word(addr, layout)` reads one target word (`W` bytes,
//!   zero-extended) and `read_bytes(addr, buf)` reads exactly `buf.len()`
//!   bytes. `Err(())` is a failed read, distinct from any value including
//!   zero. Value readers are invoked at most once per eligible slot; the streamed
//!   production path may reread bounded headers for alias checks. Nothing
//!   is read speculatively.
//! - Ownership, teardown, phase and S1 evidence arrive as data parameters
//!   (`ReturnAuthority`, retained pointers/state, RV, mechanism status).
//!   This core consults no maps and keeps no shared-mutable walker state
//!   across calls; per-call retained state is plain caller-owned data.
//! - Span arithmetic is checked before any access: full claimed spans with
//!   checked multiply/add, inclusive last bytes, LP64 no-wrap, ia32 `u32`
//!   range. Null, unreadable and out-of-range inputs yield finite statuses,
//!   never values.
//! - Raw target words (pointers, handles, lengths) travel as plain `u64`
//!   data or in explicitly `Debug`-free structs. Verdict types carry only
//!   finite codes and may derive `Debug` for host asserts.

use crate::capture;
use crate::object_policy::{
    classify_attribute_scalar, classify_ec_params, derive_result_protocol, object_descriptor,
    safe_attribute_kind, valid_safe_attribute_length, DeriveResultProtocol, ObjectAction,
    SafeAttributeKind, SafeCurve, ScalarDeriveMechanism,
};
use crate::object_wire::{
    ObjectAttributeListWire, ObjectAttributeWire, OBJECT_DERIVE_CONCAT_BASE_AND_KEY,
    OBJECT_DERIVE_DH_PKCS, OBJECT_DERIVE_ECDH1, OBJECT_DERIVE_ECDH1_COFACTOR,
    OBJECT_DERIVE_HKDF_DATA, OBJECT_DERIVE_HKDF_DERIVE, OBJECT_DERIVE_SHA256,
    OBJECT_DERIVE_UNAVAILABLE,
};
use crate::{instance, target_word_end, InstanceStamp, LinuxLayout, ARG_NONE};

/// `CKR_OK`: the only RV that authorizes result-handle and Find reads.
/// From `cryptoki-sys` 0.5.0 (`CK_RV = 0`).
pub const CKR_OK: u64 = 0;
/// `CKR_ATTRIBUTE_SENSITIVE` (17): GetAttributeValue partial-result RV.
pub const CKR_ATTRIBUTE_SENSITIVE: u64 = 17;
/// `CKR_ATTRIBUTE_TYPE_INVALID` (18): GetAttributeValue partial-result RV.
pub const CKR_ATTRIBUTE_TYPE_INVALID: u64 = 18;
/// `CKR_BUFFER_TOO_SMALL` (336): GetAttributeValue partial-result RV.
pub const CKR_BUFFER_TOO_SMALL: u64 = 336;
/// `CKR_PENDING` (516): no result pointer is ever read on pending.
pub const CKR_PENDING: u64 = 516;

/// At most eight inspected slots per template; at most eight Find handles.
pub const MAX_ATTRIBUTE_SLOTS: u64 = 8;
pub const MAX_FIND_HANDLES: u64 = 8;

/// Finite attribute-cell statuses (brief wire codes 0..=10).
pub mod attr_status {
    pub const ABSENT: u8 = 0;
    pub const VALUE: u8 = 1;
    pub const UNSUPPORTED: u8 = 2;
    pub const UNREADABLE: u8 = 3;
    pub const SIZE_ONLY: u8 = 4;
    pub const UNAVAILABLE: u8 = 5;
    pub const INVALID_LENGTH: u8 = 6;
    pub const CHANGED: u8 = 7;
    pub const ALIAS: u8 = 8;
    pub const INVALID_SPAN: u8 = 9;
    pub const INSUFFICIENT_CAPACITY: u8 = 10;
}

/// Finite handle statuses (brief wire codes 0..=9). This core emits 0..=8;
/// `CHANGED` is reserved: no protocol here rereads a handle word.
pub mod handle_status {
    pub const ABSENT: u8 = 0;
    pub const VALUE: u8 = 1;
    pub const UNREADABLE: u8 = 2;
    pub const INVALID_ZERO: u8 = 3;
    pub const INVALID_SPAN: u8 = 4;
    pub const ALIAS: u8 = 5;
    pub const DUPLICATE: u8 = 6;
    pub const PROTOCOL_UNAVAILABLE: u8 = 7;
    pub const SUPPRESSED: u8 = 8;
    pub const CHANGED: u8 = 9;
}

/// Object-tail flag bits contributed by this core (brief bits 0..=7).
/// Bit 7 (`CAPTURE_UNAVAILABLE`) is adapter-only; this core never sets it.
pub mod object_flag {
    pub const ARG_READ_FAILURE: u32 = 1 << 0;
    pub const UNAVAILABLE_RESULT: u32 = 1 << 1;
    pub const ALIAS: u32 = 1 << 2;
    pub const DUPLICATE_RESULT: u32 = 1 << 3;
    pub const CHANGED_METADATA: u32 = 1 << 4;
    pub const PARTIAL_RESULT: u32 = 1 << 5;
    pub const NULL_MECHANISM_CANCEL: u32 = 1 << 6;
    pub const CAPTURE_UNAVAILABLE: u32 = 1 << 7;
}

/// Find-section flag bits (brief bits 0..=5).
pub mod find_flag {
    pub const TRUNCATED: u8 = 1 << 0;
    pub const CHANGED_COUNT: u8 = 1 << 1;
    pub const INVALID_COUNT: u8 = 1 << 2;
    pub const INVALID_SPAN: u8 = 1 << 3;
    pub const COUNT_ALIAS: u8 = 1 << 4;
    pub const UNREADABLE_ELEMENT: u8 = 1 << 5;
}

/// Attribute-list flag bits (brief bits 0..=3, plus the slice-D
/// uninspected marker bit 4 for lists whose inspection never ran).
pub mod attr_list_flag {
    pub const PRESENT: u8 = 1 << 0;
    pub const TRUNCATED: u8 = 1 << 1;
    pub const HEADER_READ_FAILURE: u8 = 1 << 2;
    pub const INVALID_SPAN: u8 = 1 << 3;
    pub const UNINSPECTED: u8 = 1 << 4;
}

/// Finite attribute kinds (brief codes 0..=7).
pub mod attr_kind {
    pub const ABSENT: u8 = 0;
    pub const CLASS: u8 = 1;
    pub const KEY_TYPE: u8 = 2;
    pub const TOKEN: u8 = 3;
    pub const VALUE_LEN: u8 = 4;
    pub const MODULUS_BITS: u8 = 5;
    pub const EC_PARAMS: u8 = 6;
    /// F16 (7.05 PQC): `CKA_PARAMETER_SET`; the cell value is the raw
    /// `CKP_*` code (`1..=12`), qualified by the key type at label time.
    pub const PARAMETER_SET: u8 = 7;
}

/// One classified attribute cell: finite kind/status plus a classified value.
/// The value is either an approved scalar/curve code or zero; unknown
/// selectors leave an all-zero cell. Policy-only: safe for `Debug`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttrCell {
    pub kind: u8,
    pub status: u8,
    pub value: u16,
}

impl AttrCell {
    /// Adapter convenience: exact wire encoding of this classified cell.
    pub fn to_wire(self) -> ObjectAttributeWire {
        ObjectAttributeWire {
            kind: self.kind,
            status: self.status,
            value: self.value,
        }
    }
}

/// One eight-cell attribute list: creation-request observations or
/// GetAttributeValue results. Requested and result lists never mix: creation
/// inspection yields request lists, Get return yields the result list. Both
/// mirror template slots: cell `i` describes template slot `i`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AttributeListOutcome {
    pub cells: [AttrCell; 8],
    pub inspected: u8,
    pub flags: u8,
    pub object_flags: u32,
}

impl AttributeListOutcome {
    /// Adapter convenience: exact wire encoding (reserved words zeroed).
    pub fn to_wire(self) -> ObjectAttributeListWire {
        let mut cells = [ObjectAttributeWire {
            kind: 0,
            status: 0,
            value: 0,
        }; 8];
        let mut i = 0;
        while i < 8 {
            cells[i] = self.cells[i].to_wire();
            i += 1;
        }
        ObjectAttributeListWire {
            cells,
            inspected: self.inspected,
            flags: self.flags,
            reserved: 0,
        }
    }
}

/// Entry-time Derive result-protocol evidence: the accepted finite mechanism
/// or unavailable. Only the enum is retained, never the raw mechanism word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeriveEntry {
    Accepted(ScalarDeriveMechanism),
    Unavailable,
}

impl DeriveEntry {
    /// Finite entry-derive wire code (0..=7).
    pub const fn code(self) -> u8 {
        match self {
            DeriveEntry::Accepted(ScalarDeriveMechanism::DhPkcs) => OBJECT_DERIVE_DH_PKCS,
            DeriveEntry::Accepted(ScalarDeriveMechanism::Sha256) => OBJECT_DERIVE_SHA256,
            DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1) => OBJECT_DERIVE_ECDH1,
            DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1Cofactor) => {
                OBJECT_DERIVE_ECDH1_COFACTOR
            }
            DeriveEntry::Accepted(ScalarDeriveMechanism::HkdfDerive) => OBJECT_DERIVE_HKDF_DERIVE,
            DeriveEntry::Accepted(ScalarDeriveMechanism::HkdfData) => OBJECT_DERIVE_HKDF_DATA,
            DeriveEntry::Accepted(ScalarDeriveMechanism::ConcatBaseAndKey) => {
                OBJECT_DERIVE_CONCAT_BASE_AND_KEY
            }
            DeriveEntry::Unavailable => OBJECT_DERIVE_UNAVAILABLE,
        }
    }
}

/// Full-width mechanism value for one accepted scalar-result mechanism.
pub const fn derive_mechanism_code(mechanism: ScalarDeriveMechanism) -> u64 {
    match mechanism {
        ScalarDeriveMechanism::DhPkcs => 0x21,
        ScalarDeriveMechanism::Sha256 => 0x393,
        ScalarDeriveMechanism::Ecdh1 => 0x1050,
        ScalarDeriveMechanism::Ecdh1Cofactor => 0x1051,
        ScalarDeriveMechanism::HkdfDerive => 0x402a,
        ScalarDeriveMechanism::HkdfData => 0x402b,
        ScalarDeriveMechanism::ConcatBaseAndKey => 0x360,
    }
}

/// Ownership/phase/continuity authority for return processing, as data.
/// Adapters derive this from the live START owner, side binding, phase and
/// the existing instance-continuity join predicate; teardown passes a
/// denied authority and this core then performs no reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnAuthority {
    pub owner_live: bool,
    pub phase_ready: bool,
    pub continuity_joined: bool,
}

impl ReturnAuthority {
    pub const AUTHORIZED: Self = Self {
        owner_live: true,
        phase_ready: true,
        continuity_joined: true,
    };
    pub const fn is_authorized(self) -> bool {
        self.owner_live && self.phase_ready && self.continuity_joined
    }
    /// Authority for one return: live owner, ready phase, and joinable
    /// entry/return continuity stamps. A found entry alone authorizes
    /// nothing; only the full join predicate does.
    pub const fn for_return(
        owner_live: bool,
        phase_ready: bool,
        entry: InstanceStamp,
        ret: InstanceStamp,
    ) -> Self {
        Self {
            owner_live,
            phase_ready,
            continuity_joined: instance::stamp_joinable(entry, ret),
        }
    }
}

/// Entry input-handle verdict: finite codes only. Raw handle words travel in
/// the companion `[u64; 2]` (nonzero only for value statuses).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntryInputVerdict {
    pub supported: bool,
    pub statuses: [u8; 2],
    pub object_flags: u32,
}

/// Return result-handle verdict: finite codes plus flag contributions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReturnHandlesVerdict {
    pub statuses: [u8; 2],
    pub object_flags: u32,
}

/// Find return verdict: per-element codes, bounded length, validity and the
/// Find flag bits. `result_cell` is the constant unavailable cell adapters
/// emit in the single-handle result position (Find carries no single handle;
/// facts live in the Find section, never a pointer word).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FindVerdict {
    pub statuses: [u8; 8],
    pub len: u8,
    pub valid: bool,
    pub flags: u8,
    pub result_cell: (u8, u64),
}

/// One retained GetAttributeValue entry-header slot. Holds raw target words:
/// deliberately no `Debug`. Only selected (known-selector) slots persist.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct GetSlot {
    pub value_ptr: u64,
    pub entry_capacity: u64,
    pub kind: u8,
    pub slot_index: u8,
}

/// Retained GetAttributeValue entry state: template base, inspected-header
/// end and selected header facts. Holds raw target words: no `Debug`.
/// Creation-template pointers are never retained (see `ObjectStart` docs).
#[derive(Clone, Copy, Default)]
pub struct GetEntryState {
    pub template_base: u64,
    pub header_end: u64,
    pub slots: [GetSlot; 8],
    pub slot_count: u8,
    pub inspected: u8,
    pub entry_flags: u8,
}

/// Get entry verdict: finite copy of the retained counts/flags for asserts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GetEntryVerdict {
    pub inspected: u8,
    pub slot_count: u8,
    pub entry_flags: u8,
}

/// Checked `count * 3W` table bytes for `count` `CK_ATTRIBUTE` slots.
#[inline(always)]
pub fn attribute_table_span(count: u64, layout: LinuxLayout) -> Option<u64> {
    // Checked generic multiplication lowers to a wide-overflow intrinsic
    // (__multi3) unsupported by the BPF backend. Keep the full claimed count:
    // prove the exact constant-stride bound, then form 3W using shifts/add.
    match layout {
        LinuxLayout::Lp64 if count <= u64::MAX / 24 => Some((count << 4) + (count << 3)),
        LinuxLayout::Ilp32 if count <= u64::MAX / 12 => Some((count << 3) + (count << 2)),
        _ => None,
    }
}

/// Validate the complete `[base, base+len)` target span, inclusive last byte.
/// Empty spans are valid without touching memory; null bases with nonzero
/// length, LP64 wrap and ia32 range violations refuse. Returns the exclusive
/// end on success, clamped to `u64::MAX` for the single span shape that
/// reaches the top of the address space (its last byte is `u64::MAX`). The
/// end is for bound comparisons only; callers already hold the length.
pub fn validate_target_span(base: u64, len: u64, layout: LinuxLayout) -> Option<u64> {
    if len == 0 {
        return Some(base);
    }
    if base == 0 {
        return None;
    }
    match layout {
        LinuxLayout::Lp64 => {
            base.checked_add(len - 1)?;
            Some(base.saturating_add(len))
        }
        LinuxLayout::Ilp32 => {
            let end = base.checked_add(len)?;
            if base > u64::from(u32::MAX) || end > 0x1_0000_0000 {
                return None;
            }
            Some(end)
        }
    }
}

/// Inclusive-end overlap of two spans. Empty spans never overlap.
pub fn spans_overlap(a_base: u64, a_len: u64, b_base: u64, b_len: u64) -> bool {
    if a_len == 0 || b_len == 0 {
        return false;
    }
    // Saturated ends only over-approximate, which fails safe (alias).
    let a_end = a_base.saturating_add(a_len);
    let b_end = b_base.saturating_add(b_len);
    a_base < b_end && b_base < a_end
}

/// Checked addresses of one header's `{type, pValue, ulValueLen}` words.
// Keep the checked tuple inside scalar capture globals. An outlined sret
// buffer adds both a frame and a call level to the bounded BPF chains.
#[inline(always)]
pub fn attribute_header_addresses(
    base: u64,
    index: u64,
    layout: LinuxLayout,
) -> Option<(u64, u64, u64)> {
    let w = layout.word_bytes() as u64;
    let slot = base.checked_add(attribute_table_span(index, layout)?)?;
    validate_target_span(slot, 3 * w, layout)?;
    let ptr_addr = slot.checked_add(w)?;
    let len_addr = slot.checked_add(2 * w)?;
    Some((slot, ptr_addr, len_addr))
}

/// Width-correct all-ones unavailable length (`CK_UNAVAILABLE_INFORMATION`).
pub const fn unavailable_len(layout: LinuxLayout) -> u64 {
    match layout {
        LinuxLayout::Lp64 => u64::MAX,
        LinuxLayout::Ilp32 => u32::MAX as u64,
    }
}

/// Only these RVs accept per-attribute GetAttributeValue result processing.
pub const fn return_accepts_get_results(rv: u64) -> bool {
    matches!(
        rv,
        CKR_OK | CKR_ATTRIBUTE_SENSITIVE | CKR_ATTRIBUTE_TYPE_INVALID | CKR_BUFFER_TOO_SMALL
    )
}

#[inline(always)]
fn safe_kind_code(kind: SafeAttributeKind) -> u8 {
    match kind {
        SafeAttributeKind::Class => attr_kind::CLASS,
        SafeAttributeKind::KeyType => attr_kind::KEY_TYPE,
        SafeAttributeKind::Token => attr_kind::TOKEN,
        SafeAttributeKind::ValueLen => attr_kind::VALUE_LEN,
        SafeAttributeKind::ModulusBits => attr_kind::MODULUS_BITS,
        SafeAttributeKind::EcParams => attr_kind::EC_PARAMS,
        SafeAttributeKind::ParameterSet => attr_kind::PARAMETER_SET,
    }
}

#[inline(always)]
fn kind_from_code(code: u8) -> Option<SafeAttributeKind> {
    match code {
        attr_kind::CLASS => Some(SafeAttributeKind::Class),
        attr_kind::KEY_TYPE => Some(SafeAttributeKind::KeyType),
        attr_kind::TOKEN => Some(SafeAttributeKind::Token),
        attr_kind::VALUE_LEN => Some(SafeAttributeKind::ValueLen),
        attr_kind::MODULUS_BITS => Some(SafeAttributeKind::ModulusBits),
        attr_kind::EC_PARAMS => Some(SafeAttributeKind::EcParams),
        attr_kind::PARAMETER_SET => Some(SafeAttributeKind::ParameterSet),
        _ => None,
    }
}

/// Slot-kind membership for scans that need selectedness only, not the
/// decoded kind. Codes run consecutive 1..=7 from `attr_kind::CLASS`
/// (pinned by `slot_kind_codes_stay_consecutive_from_class`); 0 marks
/// unused slots and anything above refuses. One subtract-and-compare
/// instead of an eight-arm match.
#[inline(always)]
fn slot_kind_selected(code: u8) -> bool {
    code.wrapping_sub(attr_kind::CLASS) < 7
}

/// The single exact wire selector for a decoded kind (inverse of
/// `safe_attribute_kind`'s injective mapping, pinned by
/// `selector_for_kind_inverts_policy_mapping`). Comparing the reread
/// selector directly avoids redecoding a wide word plus an Option
/// comparison on the streamed return path.
#[inline(always)]
fn selector_for_kind(kind: SafeAttributeKind) -> u64 {
    match kind {
        SafeAttributeKind::Class => 0x0000,
        SafeAttributeKind::KeyType => 0x0100,
        SafeAttributeKind::Token => 0x0001,
        SafeAttributeKind::ValueLen => 0x0161,
        SafeAttributeKind::ModulusBits => 0x0121,
        SafeAttributeKind::EcParams => 0x0180,
        SafeAttributeKind::ParameterSet => 0x061d,
    }
}

fn safe_curve_code(curve: SafeCurve) -> u16 {
    match curve {
        SafeCurve::Secp256r1 => 1,
        SafeCurve::Secp384r1 => 2,
        SafeCurve::Secp521r1 => 3,
        SafeCurve::X25519 => 4,
        SafeCurve::X448 => 5,
        SafeCurve::Ed25519 => 6,
        SafeCurve::Ed448 => 7,
    }
}

/// Smallest exact length that can carry a value: entry capacities below this
/// are insufficient regardless of the returned length.
#[inline(always)]
fn min_exact_len(kind: SafeAttributeKind, layout: LinuxLayout) -> u64 {
    match kind {
        SafeAttributeKind::Token => 1,
        SafeAttributeKind::EcParams => 5,
        _ => layout.word_bytes() as u64,
    }
}

/// Read and classify one established value span. `len` is the exact accepted
/// length (token 1, EC 5/7/10/11, scalar `W`). Returns the classified code or the
/// failure status; unreadable means the read failed, unsupported means the
/// bytes were read but classify to nothing.
#[inline(always)]
fn read_classified_value(
    kind: SafeAttributeKind,
    ptr: u64,
    len: u64,
    layout: LinuxLayout,
    reader: &mut impl crate::WordReader,
    read_bytes: &mut impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> Result<u16, u8> {
    match kind {
        SafeAttributeKind::Token => {
            let mut byte = [0u8; 1];
            read_bytes(ptr, &mut byte).map_err(|()| attr_status::UNREADABLE)?;
            classify_attribute_scalar(kind, u64::from(byte[0])).ok_or(attr_status::UNSUPPORTED)
        }
        SafeAttributeKind::EcParams => {
            if len != 5 && len != 7 && len != 10 && len != 11 {
                return Err(attr_status::INVALID_LENGTH);
            }
            // Keep this fixed initialization in the scalar reader's frame:
            // a synthesized memset adds a level to the BPF return chain.
            let mut storage = core::mem::MaybeUninit::<[u8; 11]>::uninit();
            // SAFETY: the eleven byte stores initialize every array element
            // before a reference is formed; this byte array has no padding.
            let buf = unsafe {
                let bytes = storage.as_mut_ptr().cast::<u8>();
                for index in 0..11 {
                    bytes.add(index).write_volatile(0);
                }
                storage.assume_init_mut()
            };
            let buf = buf
                .get_mut(..len as usize)
                .ok_or(attr_status::INVALID_LENGTH)?;
            read_bytes(ptr, buf).map_err(|()| attr_status::UNREADABLE)?;
            let curve = classify_ec_params(buf).ok_or(attr_status::UNSUPPORTED)?;
            Ok(safe_curve_code(curve))
        }
        _ => {
            let word = reader
                .read_word(ptr, layout)
                .map_err(|()| attr_status::UNREADABLE)?;
            // Width discipline: ia32 readers zero-extend; a high-bit word
            // where ia32 allows none is refused, never narrowed.
            if layout == LinuxLayout::Ilp32 && word > u64::from(u32::MAX) {
                return Err(attr_status::UNSUPPORTED);
            }
            classify_attribute_scalar(kind, word).ok_or(attr_status::UNSUPPORTED)
        }
    }
}

/// Capture scalar entry input handles as data (never pointer reads). Zero is
/// invalid except optional absent `C_SetOperationState` keys; unreadable
/// arguments (`None`) set the argument-read-failure flag. Unknown functions
/// are unsupported with no observations.
pub fn capture_entry_inputs(
    function: u32,
    input_args: [Option<u64>; 2],
    layout: LinuxLayout,
) -> (EntryInputVerdict, [u64; 2]) {
    let Some(descriptor) = object_descriptor(function) else {
        return (
            EntryInputVerdict {
                supported: false,
                statuses: [handle_status::ABSENT; 2],
                object_flags: 0,
            },
            [0, 0],
        );
    };
    let import = descriptor.action == ObjectAction::OperationImport;
    let mut statuses = [handle_status::ABSENT; 2];
    let mut words = [0u64; 2];
    let mut flags = 0u32;
    let mut i = 0;
    while i < 2 {
        if descriptor.input_args[i] == ARG_NONE {
            statuses[i] = handle_status::ABSENT;
        } else {
            match input_args[i] {
                None => {
                    statuses[i] = handle_status::UNREADABLE;
                    flags |= object_flag::ARG_READ_FAILURE;
                }
                Some(0) if import => {
                    statuses[i] = handle_status::ABSENT;
                }
                Some(0) => {
                    statuses[i] = handle_status::INVALID_ZERO;
                }
                Some(word) => {
                    if layout == LinuxLayout::Ilp32 && word > u64::from(u32::MAX) {
                        statuses[i] = handle_status::INVALID_SPAN;
                    } else {
                        statuses[i] = handle_status::VALUE;
                        words[i] = word;
                    }
                }
            }
        }
        i += 1;
    }
    (
        EntryInputVerdict {
            supported: true,
            statuses,
            object_flags: flags,
        },
        words,
    )
}

/// Apply a successful S1 `NULL_MECHANISM_CANCEL` transition (as data) to
/// entry inputs: an eligible observed cancellation suppresses value key
/// facts before that unrelated key is processed, and contributes the
/// cancellation flag. Ordinary accounting is untouched.
pub fn apply_null_mechanism_cancel(
    null_cancel_eligible: bool,
    cancel_observed: bool,
    verdict: EntryInputVerdict,
    words: [u64; 2],
) -> (EntryInputVerdict, [u64; 2]) {
    if !(null_cancel_eligible && cancel_observed) {
        return (verdict, words);
    }
    let mut out = verdict;
    let mut out_words = words;
    let mut i = 0;
    while i < 2 {
        if out.statuses[i] == handle_status::VALUE {
            out.statuses[i] = handle_status::SUPPRESSED;
            out_words[i] = 0;
        }
        i += 1;
    }
    out.object_flags |= object_flag::NULL_MECHANISM_CANCEL;
    (out, out_words)
}

/// Classify Derive membership from exactly one target word at the arg-1
/// mechanism pointer, WITHOUT touching any other argument. Adapters must
/// call this BEFORE acquiring the arg-5 result pointer, so refused
/// mechanisms never read arg 5. Neither `pParameter` nor `ulParameterLen`
/// is addressed.
pub fn classify_derive_mechanism(
    mechanism_ptr: u64,
    layout: LinuxLayout,
    mut reader: impl crate::WordReader,
) -> DeriveEntry {
    if mechanism_ptr == 0 {
        return DeriveEntry::Unavailable;
    }
    if target_word_end(mechanism_ptr, layout).is_none() {
        return DeriveEntry::Unavailable;
    }
    let mechanism = match reader.read_word(mechanism_ptr, layout) {
        Ok(word) => word,
        Err(()) => return DeriveEntry::Unavailable,
    };
    match derive_result_protocol(mechanism) {
        DeriveResultProtocol::ScalarHandle(accepted) => DeriveEntry::Accepted(accepted),
        DeriveResultProtocol::Unavailable => DeriveEntry::Unavailable,
    }
}

/// Derive entry guard: classify the mechanism word and retain the
/// already-acquired arg-5 pointer only for the accepted mechanisms.
/// Null/invalid/unreadable/unlisted mechanisms retain nothing and
/// authorize no template access. Callers that have not acquired arg 5
/// yet must gate that acquisition on the returned membership (see
/// `classify_derive_mechanism`).
pub fn capture_derive_entry(
    mechanism_ptr: u64,
    out5_ptr: u64,
    layout: LinuxLayout,
    reader: impl crate::WordReader,
) -> (DeriveEntry, Option<u64>) {
    let entry = classify_derive_mechanism(mechanism_ptr, layout, reader);
    match entry {
        DeriveEntry::Accepted(_) => (entry, Some(out5_ptr)),
        DeriveEntry::Unavailable => (entry, None),
    }
}

mod handles;
pub use handles::*;

mod template;
pub use template::*;

mod cells;
pub use cells::*;

mod in_place;
pub use in_place::*;

/// Per-slot control flow of the outlined Get-return classifier below.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum GetSlotFlow {
    /// No selected kind at this slot: stop the scan.
    Break,
    /// Slot classified without contribution: advance to the next slot.
    Continue,
    /// Slot classified: advance, merging the returned contributions.
    Done,
}

/// Tag bit for the layout in a packed Get-slot scalar (see below).
const GET_SLOT_LAYOUT_BIT: u64 = 1 << 8;

/// Pack a slot index (<8 from the scan loop) with its layout into the one
/// scalar the outlined classifier takes: BPF subprograms fit five
/// registers, so the index cannot travel as its own argument. Only the
/// low three bits travel, so the decoded index is structurally below 8
/// and needs no checked projection (which would emit a cold panic path
/// into the object and defeat old-verifier bounds tracking).
#[inline(always)]
fn encode_get_slot_layout(slot_index: usize, layout: LinuxLayout) -> u64 {
    let tag = match layout {
        LinuxLayout::Lp64 => 0,
        LinuxLayout::Ilp32 => GET_SLOT_LAYOUT_BIT,
    };
    (slot_index as u64 & 0x07) | tag
}

/// Decode `encode_get_slot_layout`. Total: every input decodes to an
/// in-range index plus a layout.
#[inline(always)]
fn decode_get_slot_layout(code: u64) -> (usize, LinuxLayout) {
    let layout = if code & GET_SLOT_LAYOUT_BIT == 0 {
        LinuxLayout::Lp64
    } else {
        LinuxLayout::Ilp32
    };
    ((code & 0x07) as usize, layout)
}

/// Pack the outlined classifier's `(flow, contributions)` into the one
/// `u64` it returns: the low two bits carry the flow discriminant, the
/// rest the contribution flags. A tuple return would cross the subprogram
/// boundary by hidden out-pointer (sret): the machine args would shift up
/// one register against the BTF prototype, and old kernels, which check
/// static-subprogram arguments against BTF struct types, refuse the
/// misaligned pointers. The scalar keeps BTF and machine code identical.
#[inline(always)]
fn encode_get_slot_result(flow: GetSlotFlow, contributed: u32) -> u64 {
    let tag = match flow {
        GetSlotFlow::Break => 0,
        GetSlotFlow::Continue => 1,
        GetSlotFlow::Done => 2,
    };
    (u64::from(contributed) << 2) | tag
}

/// Decode `encode_get_slot_result`. Total: the unreachable tag fails
/// closed by stopping the scan.
#[inline(always)]
fn decode_get_slot_result(code: u64) -> (GetSlotFlow, u32) {
    let flow = match code & 0x03 {
        0 => GetSlotFlow::Break,
        1 => GetSlotFlow::Continue,
        2 => GetSlotFlow::Done,
        _ => GetSlotFlow::Break,
    };
    (flow, (code >> 2) as u32)
}

/// One retained Get slot's header recheck, status classification and
/// value establishment. Outlined (`#[inline(never)]`) so the verifier
/// explores one slot's states once instead of multiplying them across
/// all eight scan iterations: on 7.4 the inlined walker exceeds the
/// million-instruction budget inside `object_emit_get_attributes`.
/// Reads, order, status priority and contributions are exactly the
/// inlined sequence; the host read-log suites pin them. Returns the
/// packed `encode_get_slot_result` scalar, never a tuple: see there.
#[inline(never)]
fn classify_get_slot<R, B>(
    side: &crate::object_wire::ObjectStart,
    slot_layout: u64,
    out: &mut ObjectAttributeListWire,
    reader: &mut R,
    read_bytes: &mut B,
) -> u64
where
    R: crate::WordReader,
    B: FnMut(u64, &mut [u8]) -> Result<(), ()>,
{
    let (slot_index, layout) = decode_get_slot_layout(slot_layout);
    // Structurally in range: the codec masks to three bits.
    let slot = &side.slots[slot_index];
    let Some(kind) = kind_from_code(slot.kind) else {
        return encode_get_slot_result(GetSlotFlow::Break, 0);
    };
    let n = side.get_inspected.min(8);
    let i = u64::from(slot.slot_index);
    if i >= u64::from(n) {
        return encode_get_slot_result(GetSlotFlow::Continue, 0);
    }
    // Opaque mask: 6.6 does not narrow `i` from the data-dependent
    // `i < n` comparison above (its reg-reg bounds need a constant
    // side), so bound the index structurally. `black_box` keeps LLVM
    // from folding the mask away as redundant (`i < n <= 8` already);
    // the verifier sees `& 7` and bounds every use to [0,7], keeping
    // one ranged state instead of an eight-way branch fan-out.
    let j = core::hint::black_box(i) & 7;
    let Some(cell) = out.cells.get_mut(j as usize) else {
        return encode_get_slot_result(GetSlotFlow::Continue, 0);
    };
    // Preserve the reference protocol's first retained slot per index.
    if cell.kind != 0 {
        return encode_get_slot_result(GetSlotFlow::Continue, 0);
    }
    cell.kind = slot.kind;
    let Some((sel_addr, ptr_addr, len_addr)) =
        attribute_header_addresses(side.get_template_base, i, layout)
    else {
        cell.status = attr_status::INVALID_SPAN;
        return encode_get_slot_result(GetSlotFlow::Continue, 0);
    };
    let header = (
        reader.read_word(sel_addr, layout),
        reader.read_word(ptr_addr, layout),
        reader.read_word(len_addr, layout),
    );
    let (Ok(sel), Ok(ptr), Ok(len)) = header else {
        cell.status = attr_status::UNREADABLE;
        return encode_get_slot_result(GetSlotFlow::Continue, 0);
    };
    if sel != selector_for_kind(kind) {
        cell.status = attr_status::CHANGED;
        return encode_get_slot_result(GetSlotFlow::Done, object_flag::CHANGED_METADATA);
    }
    if slot.value_ptr == 0 {
        cell.status = attr_status::SIZE_ONLY;
        return encode_get_slot_result(GetSlotFlow::Done, 0);
    }
    if ptr != slot.value_ptr {
        cell.status = attr_status::CHANGED;
        return encode_get_slot_result(GetSlotFlow::Done, object_flag::CHANGED_METADATA);
    }
    if len == unavailable_len(layout) {
        cell.status = attr_status::UNAVAILABLE;
        return encode_get_slot_result(GetSlotFlow::Done, 0);
    }
    if slot.entry_capacity < min_exact_len(kind, layout) {
        cell.status = attr_status::INSUFFICIENT_CAPACITY;
        return encode_get_slot_result(GetSlotFlow::Done, 0);
    }
    if len > slot.entry_capacity || !valid_safe_attribute_length(kind, len, layout) {
        cell.status = attr_status::INVALID_LENGTH;
        return encode_get_slot_result(GetSlotFlow::Done, 0);
    }
    if validate_target_span(ptr, len, layout).is_none() {
        cell.status = attr_status::INVALID_SPAN;
        return encode_get_slot_result(GetSlotFlow::Done, 0);
    }
    let mut alias = spans_overlap(
        ptr,
        len,
        side.get_template_base,
        side.inspected_header_end
            .saturating_sub(side.get_template_base),
    );
    let mut j = 0;
    while j < 8 {
        let other = &side.slots[j];
        if !slot_kind_selected(other.kind) {
            break;
        }
        if j != slot_index
            && alias_capacity_hit(ptr, len, other.value_ptr, other.entry_capacity, layout)
        {
            alias = true;
        }
        j += 1;
    }
    if alias {
        cell.status = attr_status::ALIAS;
        return encode_get_slot_result(GetSlotFlow::Done, object_flag::ALIAS);
    }
    let contributed = stable_attribute_cell(
        side.get_template_base,
        i,
        kind,
        ptr,
        len,
        layout,
        cell,
        reader,
        read_bytes,
    );
    encode_get_slot_result(GetSlotFlow::Done, contributed)
}

/// Read-only streamed Get return. Alias checks cover every retained entry
/// capacity, including neighbors whose returned length would be rejected.
/// No mutable reference or returned-length scratch is fabricated from `side`.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn capture_get_return_into(
    side: &crate::object_wire::ObjectStart,
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    out: &mut ObjectAttributeListWire,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u32 {
    use crate::object_wire::{GET_ENTRY_FLAGS_MASK, GET_ENTRY_FLAGS_SHIFT};
    clear_attribute_list(out);
    if !return_accepts_get_results(rv) || !authority.is_authorized() {
        return 0;
    }
    if side.flags & crate::object_wire::GET_ENTRY_UNINSPECTED != 0 {
        out.flags = attr_list_flag::UNINSPECTED;
        return 0;
    }
    let n = side.get_inspected.min(8);
    out.inspected = n;
    out.flags = ((side.flags & GET_ENTRY_FLAGS_MASK) >> GET_ENTRY_FLAGS_SHIFT) as u8;
    if n > 0 {
        out.flags |= attr_list_flag::PRESENT;
    }
    let mut contributed = 0;
    let mut k = 0;
    while k < 8 {
        // Dense selected prefix is produced by entry; do not inspect or read
        // beyond the first unused slot even if stale trailing bytes exist.
        // The per-slot body is outlined (see `classify_get_slot`): the loop
        // here carries only the index and contributions.
        let (flow, contrib) = decode_get_slot_result(classify_get_slot(
            side,
            encode_get_slot_layout(k, layout),
            out,
            &mut reader,
            &mut read_bytes,
        ));
        contributed |= contrib;
        match flow {
            GetSlotFlow::Break => break,
            GetSlotFlow::Continue | GetSlotFlow::Done => k += 1,
        }
    }
    contributed
}

#[cfg(test)]
mod tests;
