//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_flow.rs
//!
//! Info-call stash rows, the live set and their entry/return adapters.

use super::*;

/// The `INFO_START` stash row: one retained info pointer plus the
/// snapshotted slot/mechanism scalars per in-flight call at an info
/// endpoint (spec §17.4). Exactly 32 bytes; the BPF map and the stop
/// scrub share this shape. Holds raw target words: deliberately no
/// `Debug` (like the other stash rows, it must never be logged
/// verbatim).
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct InfoStart {
    /// Retained info-struct pointer.
    pub info_ptr: u64,
    /// Snapshotted slot id (0 for `C_GetInfo`).
    pub slot: u64,
    /// Snapshotted mechanism id (0 except `C_GetMechanismInfo`).
    pub mechanism: u64,
    /// `INFO_KIND_*`.
    pub kind: u8,
    /// `INFO_LAYOUT_*`.
    pub layout: u8,
    /// Reserved, always zero.
    pub reserved: [u8; 6],
}

const _: () = assert!(core::mem::size_of::<InfoStart>() == 32);
const _: () = assert!(core::mem::align_of::<InfoStart>() == 8);
const _: () = assert!(core::mem::offset_of!(InfoStart, info_ptr) == 0);
const _: () = assert!(core::mem::offset_of!(InfoStart, slot) == 8);
const _: () = assert!(core::mem::offset_of!(InfoStart, mechanism) == 16);
const _: () = assert!(core::mem::offset_of!(InfoStart, kind) == 24);
const _: () = assert!(core::mem::offset_of!(InfoStart, layout) == 25);
const _: () = assert!(core::mem::offset_of!(InfoStart, reserved) == 26);

/// Maximum tracked in-flight info calls per thread (spec §17.4).
/// The p11-kit proxy nests info calls two deep (proxy into
/// provider); seven is 3.5x headroom over the observed shape, and
/// the 32-byte row keeps the stopped scrub's key/value shape. A
/// deeper nest degrades that call to usage-only with
/// `INFO_EVIDENCE_INSERT_FAILURES` (the kind-0 precedent: loud,
/// never a silent leak).
pub const INFO_LIVE_DEPTH: usize = 7;

/// The `INFO_LIVE` live-set row: the endpoint slots this thread
/// currently has stashed in `INFO_START`, in push order. Exactly
/// 32 bytes; the exit/exec drain replays these slots instead of
/// sweeping the whole endpoint capacity (a runtime-bound sweep
/// costs the verifier ~400k states; this const-bound replay costs
/// a few hundred). Push/pop mirror the stash row lifecycle: push
/// before insert (undone when the insert fails), pop exactly when
/// the return deletes a row. Holds endpoint ids only, never target
/// words, so `Debug` is safe here (unlike the stash rows).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InfoLiveSet {
    /// Live slots in `slots[..len]`; always `<= INFO_LIVE_DEPTH`.
    pub len: u32,
    /// Pushed endpoints in call order; only `..len` is live.
    pub slots: [u32; INFO_LIVE_DEPTH],
}

const _: () = assert!(core::mem::size_of::<InfoLiveSet>() == 32);
const _: () = assert!(core::mem::align_of::<InfoLiveSet>() == 4);
const _: () = assert!(core::mem::offset_of!(InfoLiveSet, len) == 0);
const _: () = assert!(core::mem::offset_of!(InfoLiveSet, slots) == 4);

impl InfoLiveSet {
    /// Record a stashed endpoint; false when the set is full (the
    /// caller must skip the stash and count the refusal).
    /// `get_mut`, never indexing: a bounds check would keep its
    /// panic path in the BPF object, which the object checker
    /// rejects.
    #[inline(always)]
    pub fn push_slot(&mut self, endpoint: u32) -> bool {
        let len = self.len as usize;
        if len >= INFO_LIVE_DEPTH {
            return false;
        }
        let Some(slot) = self.slots.get_mut(len) else {
            return false;
        };
        *slot = endpoint;
        self.len = len as u32 + 1;
        true
    }

    /// Release the innermost stashed endpoint (calls return in
    /// LIFO order, so the return's slot is always the top when its
    /// entry pushed). False — leaving the set untouched — when
    /// empty or when the top is another call's slot (an unpushed
    /// return never disturbs a live ancestor).
    #[inline(always)]
    pub fn pop_top_if(&mut self, endpoint: u32) -> bool {
        let len = self.len as usize;
        if len == 0 || len > INFO_LIVE_DEPTH {
            return false;
        }
        if self.slots.get(len - 1) != Some(&endpoint) {
            return false;
        }
        self.len = len as u32 - 1;
        true
    }

    /// True when no call is tracked (the row may be retired).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Info-evidence return verdicts: packed payload ranges with the
/// exact length, an unreadable struct (status-1 record, joins to
/// nothing), a silent non-OK return (no record), or a stash mismatch
/// (deleted and counted, never a guessed byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InfoReturnVerdict {
    Emit(u8),
    Unavailable,
    Silent,
    StashMismatch,
}

/// Production info-evidence entry adapter body (spec §17.1, §17.4):
/// retain the info-struct pointer with the full-span guard and
/// snapshot the per-kind slot/mechanism scalars. Returns true with
/// `out` filled on retention, false with `out` zeroed on every
/// unavailable shape (fail closed, never a guessed bound). The BPF
/// wrapper inserts on true (overwrite) and deletes on false (a stale
/// row is never trusted); full-map insert failures land in their own
/// evidence counter, never silent.
///
/// `kind` is the endpoint's `INFO_KIND` cell (0, unknown and
/// out-of-range kinds retain nothing with zero reads). The entry
/// reads nothing from the target: no dereference, only retention.
#[inline(always)]
pub fn adapter_info_entry(
    out: &mut InfoStart,
    kind: u8,
    layout: LinuxLayout,
    fetch_arg: &mut impl FnMut(u8) -> Option<u64>,
) -> bool {
    use crate::inventory_info::{
        info_mechanism_arg, info_pointer_arg, info_slot_arg, info_span_size, INFO_LAYOUT_ILP32,
        INFO_LAYOUT_LP64,
    };
    *out = InfoStart::default();
    let Some(pointer_arg) = info_pointer_arg(kind) else {
        return false;
    };
    let Some(span) = info_span_size(kind, layout) else {
        return false;
    };
    let Some(ptr) = fetch_arg(pointer_arg) else {
        return false;
    };
    if ptr == 0 {
        return false;
    }
    if validate_target_span(ptr, u64::from(span), layout).is_none() {
        return false;
    }
    let mut slot = 0u64;
    if let Some(arg) = info_slot_arg(kind) {
        let Some(value) = fetch_arg(arg) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && value > u64::from(u32::MAX) {
            return false;
        }
        slot = value;
    }
    let mut mechanism = 0u64;
    if let Some(arg) = info_mechanism_arg(kind) {
        let Some(value) = fetch_arg(arg) else {
            return false;
        };
        if layout == LinuxLayout::Ilp32 && value > u64::from(u32::MAX) {
            return false;
        }
        mechanism = value;
    }
    *out = InfoStart {
        info_ptr: ptr,
        slot,
        mechanism,
        kind,
        layout: match layout {
            LinuxLayout::Lp64 => INFO_LAYOUT_LP64,
            LinuxLayout::Ilp32 => INFO_LAYOUT_ILP32,
        },
        reserved: [0; 6],
    };
    true
}

/// Production info-evidence return adapter body (spec §17.1, §17.4):
/// resolve the retained pointer against the return RV and the owned
/// layout. `stash` is the stash row (the caller holds a copy; the
/// BPF wrapper deletes the row on every path). Layout skew and
/// unknown kinds mismatch; non-OK returns (including an explicit
/// `BUFFER_TOO_SMALL`: info structs have no query shape) resolve
/// silent with zero reads; `CKR_OK` packs the §17.1 ranges in struct
/// address order into `payload` with zero slack, or resolves
/// unavailable with a zeroed payload when any range is unreadable.
/// No retry after return.
#[inline(always)]
pub fn adapter_info_return(
    stash: &InfoStart,
    rv: u64,
    layout: LinuxLayout,
    payload: &mut [u8; crate::inventory_info::INFO_PAYLOAD_MAX],
    reader: &mut impl crate::InfoByteReader,
) -> InfoReturnVerdict {
    use crate::inventory_info::{
        info_read_ranges, zero_info_payload, INFO_LAYOUT_ILP32, INFO_LAYOUT_LP64,
    };
    use InfoReturnVerdict::{Emit, Silent, StashMismatch, Unavailable};
    let layout_code = match layout {
        LinuxLayout::Lp64 => INFO_LAYOUT_LP64,
        LinuxLayout::Ilp32 => INFO_LAYOUT_ILP32,
    };
    if stash.layout != layout_code {
        return StashMismatch;
    }
    let Some(list) = info_read_ranges(stash.kind, layout) else {
        return StashMismatch;
    };
    if rv != CKR_OK {
        return Silent;
    }
    zero_info_payload(payload);
    let mut dst = 0usize;
    let mut index = 0u8;
    while index < list.count {
        // Explicit guards before every runtime index (the length
        // stash precedent): the verifier sees bounded accesses, and
        // a corrupt table fails closed instead of panicking.
        if index as usize >= list.ranges.len() {
            zero_info_payload(payload);
            return Unavailable;
        }
        let (off, len) = list.ranges[index as usize];
        let len = len as usize;
        let Some(end) = dst.checked_add(len) else {
            zero_info_payload(payload);
            return Unavailable;
        };
        if end > payload.len() {
            zero_info_payload(payload);
            return Unavailable;
        }
        let Some(addr) = stash.info_ptr.checked_add(u64::from(off)) else {
            zero_info_payload(payload);
            return Unavailable;
        };
        if reader
            .read_bytes(addr, layout, &mut payload[dst..end])
            .is_err()
        {
            zero_info_payload(payload);
            return Unavailable;
        }
        dst = end;
        index += 1;
    }
    let Ok(len) = u8::try_from(dst) else {
        zero_info_payload(payload);
        return Unavailable;
    };
    Emit(len)
}
