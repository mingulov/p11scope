//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/probes_single.rs
//!
//! Per-slot attach-point constructor and the nesting SLOT_OBJECT
//! publication cells. Lives outside the parent ratchet row; included
//! via `mod`.

use super::{
    Array, Ebpf, PinnedObjectId, PinnedObjects, Slot, UProbeAttachLocation, UProbeAttachPoint,
    attach_cookie,
};
use crate::bpf_maps::map_key;

/// Keeps the static return-then-entry ordering intact while making the one
/// per-slot dependency explicit: no entry link exists unless its return link
/// was created first. The closures are the existing Aya lifecycle seam and
/// make the failure policy testable without a privileged attachment.
pub(in crate::attach) fn slot_attach_point(slot: &Slot) -> UProbeAttachPoint<'static> {
    UProbeAttachPoint {
        location: UProbeAttachLocation::AbsoluteOffset(slot.file_offset),
        cookie: Some(attach_cookie(slot.index, slot.descriptor_index)),
    }
}

/// Dense provider-object id for one slot's `SLOT_OBJECT` cell (v081
/// nesting suppression): `PinnedObjectId + 1`, so 0 stays unknown,
/// plus [`SLOT_OBJECT_TAIL`](p11scope_ebpf_common::nest::SLOT_OBJECT_TAIL)
/// when the slot's bytes verify a tail-jump wrapper.
/// `PinnedObjectId`s are capture-monotonic and never reused, so two
/// live objects never share a cell value; `u32::MAX` wraps to
/// unknown (fail-open legacy for that object) instead of colliding.
/// Dense ids stay far below bit 31 (captures pin dozens of objects),
/// which the tail bit owns.
pub(crate) fn slot_object_cell(object: PinnedObjectId, is_tail: bool) -> u32 {
    // u32::MAX wraps to unknown (fail-open, tested); anything else at
    // or above bit 31 would collide with the tail bit or a live id.
    debug_assert!(
        object.0 < (1 << 31) || object.0 == u32::MAX,
        "dense object ids must leave the tail bit clear"
    );
    object.0.wrapping_add(1) | (u32::from(is_tail) * p11scope_ebpf_common::nest::SLOT_OBJECT_TAIL)
}

/// Record each target's provider object (and tail-jump mark) in
/// `SLOT_OBJECT` before its link goes live, so the first entry
/// already nests correctly. Sessions whose object carries no such
/// map record nothing and count exactly legacy. A failed cell warns
/// on stderr, counts legacy for that slot, and is returned as a
/// publication failure for the caller to retain userspace-side:
/// the kernel owns the `nest_untracked` evidence cell (atomic
/// per-CPU adds in BPF) and userspace never writes it, so a kernel
/// bump can never be overwritten by a stale userspace snapshot.
/// The retained count is derived into `nest_untracked` at the
/// evidence-read seams, so the lost suppression seals PARTIAL with
/// the named gap instead of stderr-only. Tail detection reads
/// through the pinned held files and fails open to unmarked.
pub(super) fn write_slot_objects(
    ebpf: &mut Ebpf,
    targets: &[Slot],
    objects: &PinnedObjects,
) -> u64 {
    let Some(map) = ebpf.map_mut(map_key!("SLOT_OBJECT")) else {
        return 0;
    };
    let Ok(mut cells) = Array::<_, u32>::try_from(map) else {
        return 0;
    };
    let mut failures = 0u64;
    for slot in targets {
        let is_tail = crate::tail_jump::is_tail_slot(objects, slot.object, slot.file_offset);
        let value = slot_object_cell(slot.object, is_tail);
        let written = cells.set(slot.index, value, 0).is_ok()
            && matches!(cells.get(&slot.index, 0), Ok(read) if read == value);
        if !written {
            eprintln!(
                "p11scope: slot {} nesting untracked: cannot record its provider object; nested same-provider calls through it count legacy",
                slot.index
            );
            failures = failures.saturating_add(1);
        }
    }
    failures
}

/// Clear every retired slot's `SLOT_OBJECT` cell back to unknown
/// and read it back, so a recycled slot index never inherits its
/// previous provider object. Callers pass only slots whose links
/// are provably gone: clearing is post-success, never speculative.
/// A failed cell warns on stderr and keeps its stale value; the
/// attach funnel overwrites every recycled slot before its links
/// go live, so a stale cell only ever risks a disclosed overcount.
/// A failed clear stays stderr-only by design: alone it loses no
/// suppression, and a failed re-write on the recycled slot is what
/// loses it, counted by `write_slot_objects`' caller. Sessions
/// whose object carries no such map record nothing.
pub(in crate::attach) fn clear_slot_objects(ebpf: &mut Ebpf, slots: &[Slot]) {
    let Some(map) = ebpf.map_mut(map_key!("SLOT_OBJECT")) else {
        return;
    };
    let Ok(mut cells) = Array::<_, u32>::try_from(map) else {
        return;
    };
    for slot in slots {
        let cleared = cells
            .set(
                slot.index,
                p11scope_ebpf_common::nest::SLOT_OBJECT_UNKNOWN,
                0,
            )
            .is_ok()
            && matches!(
                cells.get(&slot.index, 0),
                Ok(read) if read == p11scope_ebpf_common::nest::SLOT_OBJECT_UNKNOWN
            );
        if !cleared {
            eprintln!(
                "p11scope: slot {} nesting cell keeps its retired provider object; a recycled index re-records it at attach",
                slot.index
            );
        }
    }
}
