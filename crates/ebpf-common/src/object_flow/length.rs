//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_flow.rs
//!
//! Length-evidence stash rows, relay rows and their entry/return adapters.

use super::*;

/// `CKR_SIGNATURE_INVALID` (192, PKCS#11 v2.40): a rejected verify
/// input length is ambiguous evidence (the provider may fail fast on
/// a length mismatch), so it is never admitted (K2).
pub const CKR_SIGNATURE_INVALID: u64 = 192;

/// The `EVIDENCE_START` stash row: one retained length cell or scalar
/// snapshot per in-flight call at a length endpoint (spec §8.2).
/// Exactly 32 bytes; the BPF map and the stop scrub share this shape.
/// Holds raw target words: deliberately no `Debug` (like the other
/// stash rows, it must never be logged verbatim).
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct EvidenceStart {
    /// Retained S-cell pointer or V-scalar snapshot.
    pub ev_cell: u64,
    /// The START row's entry timestamp, snapshotted at entry: the
    /// return binding (fix9 R4 — no native accessor added).
    pub ev_ts_ns: u64,
    /// `LENGTH_KIND_SCELL` or `LENGTH_KIND_VSCALAR`.
    pub ev_kind: u8,
    /// `OBJECT_LAYOUT_LP64` or `OBJECT_LAYOUT_ILP32`.
    pub ev_layout: u8,
    /// Zero on an ordinary endpoint's row. A relay outer's row is
    /// [`EV_FLAG_RELAY_PENDING`] (opened, no kind) until a nested
    /// same-provider inner fills it, then [`EV_FLAG_RELAYED`].
    pub ev_flags: u16,
    /// Reserved, always zero.
    pub reserved: [u8; 12],
}

const _: () = assert!(core::mem::size_of::<EvidenceStart>() == 32);
const _: () = assert!(core::mem::align_of::<EvidenceStart>() == 8);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_cell) == 0);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_ts_ns) == 8);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_kind) == 16);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_layout) == 17);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, ev_flags) == 18);
const _: () = assert!(core::mem::offset_of!(EvidenceStart, reserved) == 20);

/// [`EvidenceStart::ev_flags`]: a relay outer's open row, kind 0 and
/// no value, waiting for the nested same-provider inner's V-scalar.
pub const EV_FLAG_RELAY_PENDING: u16 = 1;
/// [`EvidenceStart::ev_flags`]: a relay outer's row filled by the
/// first accepted nested inner fill (kind V-scalar, the inner's
/// snapshot); a refused fill leaves the row pending.
pub const EV_FLAG_RELAYED: u16 = 2;

/// Open a relay outer's pending row at its length entry (see
/// [`crate::evidence_table::length_relay_kind_for_descriptor`]): no
/// argument fetch and no read, only the START stamp and the layout
/// binding the outer's own return. Refuses (zeroed `out`) for every
/// descriptor that is not a relay outer.
#[inline(always)]
pub fn relay_pending_row(
    out: &mut EvidenceStart,
    descriptor: u32,
    layout: LinuxLayout,
    start_ts_ns: u64,
) -> bool {
    *out = EvidenceStart::default();
    if descriptor >= MAX_DESCRIPTORS || length_relay_kind_for_descriptor(descriptor).is_none() {
        return false;
    }
    out.ev_ts_ns = start_ts_ns;
    out.ev_layout = match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    };
    out.ev_flags = EV_FLAG_RELAY_PENDING;
    true
}

/// Fill a pending relay row from one suppressed nested inner's entry
/// evidence (the inner's own [`adapter_length_entry`] result, bound
/// to the outer's START stamp). Only a pending row takes a fill, so
/// the first accepted fill wins and an ordinary endpoint's row is
/// never touched; only an ordinary V-scalar with the row's layout
/// and stamp fills it. A refused fill leaves the row pending for a
/// later relay source. Returns whether the row changed.
#[inline(always)]
pub fn relay_fill(row: &mut EvidenceStart, inner: &EvidenceStart) -> bool {
    if row.ev_flags != EV_FLAG_RELAY_PENDING || row.ev_kind != 0 {
        return false;
    }
    if inner.ev_kind != LENGTH_KIND_VSCALAR
        || inner.ev_flags != 0
        || inner.ev_layout != row.ev_layout
        || inner.ev_ts_ns != row.ev_ts_ns
    {
        return false;
    }
    row.ev_cell = inner.ev_cell;
    row.ev_kind = LENGTH_KIND_VSCALAR;
    row.ev_flags = EV_FLAG_RELAYED;
    true
}

/// Whether a relay outer's return emits the END+length form: only a
/// row an inner filled. A still-pending row (no nested inner, or the
/// inner carried no evidence) completes in the base form, exactly
/// like a non-nested call at a kindless endpoint.
#[inline(always)]
pub fn relay_row_relayed(row: &EvidenceStart) -> bool {
    row.ev_flags == EV_FLAG_RELAYED && row.ev_kind == LENGTH_KIND_VSCALAR
}

/// Length-evidence return verdicts: a captured length word, an
/// unavailable shape (trailer status 0, zero value), or a stash
/// mismatch (trailer status 0 plus the mismatch count — deleted,
/// never a guessed length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthReturnVerdict {
    Value(u64),
    Unavailable,
    StashMismatch,
}

/// Production length-evidence entry adapter body (spec §5.1, §8.2):
/// retain the S-cell pointer with the entry guards, or snapshot the
/// V-scalar with no dereference. Returns true with `out` filled on
/// retention, false with `out` zeroed on every unavailable shape
/// (fail closed, never a guessed bound). The BPF wrapper inserts on
/// true (overwrite) and deletes on false (a stale row is never
/// trusted); full-map insert failures land in their own evidence
/// counter, never silent.
///
/// `descriptor` is the canonical descriptor (`function + 1`); 0,
/// out-of-range, unlisted and info descriptors retain nothing with
/// zero reads. `start_ts_ns` is the START row's entry timestamp to
/// bind. `fetch_arg` supplies entry argument scalars (probe
/// registers/stack on BPF, a spy on host); `reader` reads one target
/// word: the entry capacity, S-cells only.
///
/// Shared guarded length-argument acquisition (spec §5.1, §8.2):
/// fetch each masked word through `$fetch` into the caller's
/// `$words` slots beside its `$present` mask. The BPF stash invokes
/// this with `arg_u64`, expanding to the literal index calls the
/// verifier requires; host twins invoke it with a spy, so the exact
/// fetch sequence is asserted on the production expression itself.
/// Every index is a compile-time-constant literal under its own
/// mask bit: a dynamic index would become register-offset pt_regs
/// arithmetic (`ctx += reg`), which the verifier rejects
/// ("dereference of modified ctx ptr" on 6.6/6.12/7.0). Index 0 is
/// never an approved length position and is never fetched. A failed
/// fetch leaves its slot zero and its presence bit unset. A zero
/// mask fetches nothing. A macro, not a function: the expansion is
/// the historical inline fetch block verbatim, so the BPF bytes and
/// frames do not move.
#[macro_export]
macro_rules! acquire_length_entry_args {
    ($fetch:path, $ctx:expr, $layout:expr, $mask:expr, $words:ident, $present:ident) => {
        if $mask & 0x02 != 0 {
            if let Ok(word) = $fetch($ctx, 1, $layout) {
                $words[1] = word;
                $present |= 0x02;
            }
        }
        if $mask & 0x04 != 0 {
            if let Ok(word) = $fetch($ctx, 2, $layout) {
                $words[2] = word;
                $present |= 0x04;
            }
        }
        if $mask & 0x08 != 0 {
            if let Ok(word) = $fetch($ctx, 3, $layout) {
                $words[3] = word;
                $present |= 0x08;
            }
        }
        if $mask & 0x10 != 0 {
            if let Ok(word) = $fetch($ctx, 4, $layout) {
                $words[4] = word;
                $present |= 0x10;
            }
        }
        if $mask & 0x20 != 0 {
            if let Ok(word) = $fetch($ctx, 5, $layout) {
                $words[5] = word;
                $present |= 0x20;
            }
        }
        if $mask & 0x40 != 0 {
            if let Ok(word) = $fetch($ctx, 6, $layout) {
                $words[6] = word;
                $present |= 0x40;
            }
        }
    };
}

#[inline(always)]
pub fn adapter_length_entry(
    out: &mut EvidenceStart,
    descriptor: u32,
    layout: LinuxLayout,
    start_ts_ns: u64,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
    mut reader: impl crate::WordReader,
) -> bool {
    *out = EvidenceStart::default();
    if descriptor == 0 || descriptor >= MAX_DESCRIPTORS {
        return false;
    }
    let function = descriptor - 1;
    let Some(row) = evidence_position(function) else {
        return false;
    };
    if row.info {
        return false;
    }
    let word_len = layout.word_bytes() as u64;
    let layout_code = match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    };
    if row.length_cell_arg != ARG_NONE && row.length_scalar_arg == ARG_NONE {
        // S-protocol: retain the cell with the entry guards (null →
        // no retention; entry capacity with the 1 MiB cap; full-span;
        // disjointness against the buffer base on either side, with
        // the explicit null-base rule: a NULL base skips the check
        // and the cell still reads — query shapes read).
        let Some(cell) = fetch_arg(row.length_cell_arg) else {
            return false;
        };
        if cell == 0 {
            return false;
        }
        if target_word_end(cell, layout).is_none() {
            return false;
        }
        let Ok(capacity) = reader.read_word(cell, layout) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && capacity > u64::from(u32::MAX) {
            return false;
        }
        if capacity > LENGTH_CAPACITY_MAX {
            return false;
        }
        let base_arg = length_buffer_base(function);
        if base_arg == ARG_NONE {
            // An S-row without a base is table skew: fail closed,
            // never an unguarded retention.
            return false;
        }
        let Some(base) = fetch_arg(base_arg) else {
            return false;
        };
        if base != 0 {
            if base.checked_add(capacity).is_none() {
                return false;
            }
            if spans_overlap(cell, word_len, base, capacity) {
                return false;
            }
        }
        *out = EvidenceStart {
            ev_cell: cell,
            ev_ts_ns: start_ts_ns,
            ev_kind: LENGTH_KIND_SCELL,
            ev_layout: layout_code,
            ev_flags: 0,
            reserved: [0; 12],
        };
        true
    } else if row.length_scalar_arg != ARG_NONE && row.length_cell_arg == ARG_NONE {
        // V-protocol: snapshot the register/stack word; no
        // dereference, no pointer retention, no read.
        let Some(scalar) = fetch_arg(row.length_scalar_arg) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && scalar > u64::from(u32::MAX) {
            return false;
        }
        *out = EvidenceStart {
            ev_cell: scalar,
            ev_ts_ns: start_ts_ns,
            ev_kind: LENGTH_KIND_VSCALAR,
            ev_layout: layout_code,
            ev_flags: 0,
            reserved: [0; 12],
        };
        true
    } else {
        // A corrupt row (both or neither position set) retains nothing.
        false
    }
}

/// Production length-evidence return adapter body (spec §5.1, §8.2):
/// resolve the retained evidence against the return RV and the owned
/// lifetime. `evidence` is the stash row (the caller holds a copy;
/// the BPF wrapper deletes the row on every path). `start_ts_ns` is
/// the START row's timestamp (`None` when the row is gone). Refused
/// joins, stamp/layout mismatches, failure RVs and unknown kinds
/// resolve without reading; S-cells read once on CKR_OK and
/// CKR_BUFFER_TOO_SMALL (the exact required length, kept as
/// corroboration userspace-side); V-scalars resolve the snapshot on
/// CKR_OK alone. No retry after return.
#[inline(always)]
pub fn adapter_length_return(
    evidence: &EvidenceStart,
    start_ts_ns: Option<u64>,
    rv: u64,
    layout: LinuxLayout,
    joined: bool,
    mut reader: impl crate::WordReader,
) -> LengthReturnVerdict {
    use LengthReturnVerdict::{StashMismatch, Unavailable, Value};
    if !joined {
        return Unavailable;
    }
    let layout_code = match layout {
        LinuxLayout::Lp64 => OBJECT_LAYOUT_LP64,
        LinuxLayout::Ilp32 => OBJECT_LAYOUT_ILP32,
    };
    if evidence.ev_layout != layout_code {
        return StashMismatch;
    }
    if start_ts_ns != Some(evidence.ev_ts_ns) {
        return StashMismatch;
    }
    if evidence.ev_kind == LENGTH_KIND_SCELL {
        // PENDING never reads (a pending result is never a length);
        // failure RVs never read; no retry after return.
        if rv != CKR_OK && rv != CKR_BUFFER_TOO_SMALL {
            return Unavailable;
        }
        let Ok(value) = reader.read_word(evidence.ev_cell, layout) else {
            return Unavailable;
        };
        if layout == LinuxLayout::Ilp32 && value > u64::from(u32::MAX) {
            return Unavailable;
        }
        Value(value)
    } else if evidence.ev_kind == LENGTH_KIND_VSCALAR {
        if rv != CKR_OK {
            return Unavailable;
        }
        Value(evidence.ev_cell)
    } else {
        Unavailable
    }
}
