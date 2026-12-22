//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_capture.rs
//!
//! In-place request-template and GetAttributeValue entry capture for the BPF path.

use super::*;

/// Scalar in-place request protocol for the BPF path. Header rescans are
/// bounded by eight slots per pair; each eligible value is read once. The
/// array-based reference above remains independent for differential tests.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn inspect_request_template_into(
    template_ptr: u64,
    count: u64,
    peer: Option<(u64, u64)>,
    layout: LinuxLayout,
    out: &mut ObjectAttributeListWire,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u32 {
    clear_attribute_list(out);
    let Some(table) = attribute_table_span(count, layout) else {
        out.flags = attr_list_flag::INVALID_SPAN;
        return 0;
    };
    if validate_target_span(template_ptr, table, layout).is_none() {
        out.flags = attr_list_flag::INVALID_SPAN;
        return 0;
    }
    let n = count.min(MAX_ATTRIBUTE_SLOTS);
    if template_ptr
        .checked_add(n * 3 * layout.word_bytes() as u64)
        .is_none()
    {
        out.flags = attr_list_flag::INVALID_SPAN;
        return 0;
    }
    out.inspected = n as u8;
    if n > 0 {
        out.flags |= attr_list_flag::PRESENT;
    }
    if count > MAX_ATTRIBUTE_SLOTS {
        out.flags |= attr_list_flag::TRUNCATED;
    }
    if n == 0 {
        return 0;
    }
    // Keep peer header failures visible even if no own value is viable.
    if let Some((base, count)) = peer {
        out.flags |= request_alias_scan(base, count, u64::MAX, 0, 0, layout, &mut reader).1;
    }
    let mut contributed = 0;
    let mut i = 0;
    while i < n {
        let Some(cell) = out.cells.get_mut(i as usize) else {
            break;
        };
        let facts = request_cell(
            template_ptr,
            count,
            i,
            peer,
            layout,
            &mut reader,
            &mut read_bytes,
        );
        cell.kind = facts.kind;
        cell.status = facts.status;
        cell.value = facts.value;
        out.flags |= facts.list_flags;
        contributed |= facts.object_flags;
        i += 1;
    }
    contributed
}

/// Retain selected Get headers directly in the owned side row. The four
/// entry-list flags use private bits, never the public object flag vocabulary.
#[inline(always)]
pub fn capture_get_entry_into(
    template_ptr: u64,
    count: u64,
    layout: LinuxLayout,
    side: &mut crate::object_wire::ObjectStart,
    mut reader: impl crate::WordReader,
) -> GetEntryVerdict {
    use crate::object_wire::{ObjectAttributeSlot, GET_ENTRY_FLAGS_MASK, GET_ENTRY_FLAGS_SHIFT};
    side.get_template_base = 0;
    side.inspected_header_end = 0;
    side.get_inspected = 0;
    side.flags &= !GET_ENTRY_FLAGS_MASK;
    let mut i = 0;
    while i < 8 {
        side.slots[i] = ObjectAttributeSlot::default();
        i += 1;
    }
    let mut verdict = GetEntryVerdict::default();
    let valid = attribute_table_span(count, layout)
        .and_then(|len| validate_target_span(template_ptr, len, layout));
    if valid.is_none() {
        verdict.entry_flags = attr_list_flag::INVALID_SPAN;
    } else {
        let n = count.min(MAX_ATTRIBUTE_SLOTS);
        if let Some(end) = template_ptr.checked_add(n * 3 * layout.word_bytes() as u64) {
            side.get_template_base = template_ptr;
            side.inspected_header_end = end;
            side.get_inspected = n as u8;
            verdict.inspected = n as u8;
            if count > MAX_ATTRIBUTE_SLOTS {
                verdict.entry_flags |= attr_list_flag::TRUNCATED;
            }
            let mut i = 0;
            while i < n {
                let Some((sel_addr, ptr_addr, len_addr)) =
                    attribute_header_addresses(template_ptr, i, layout)
                else {
                    verdict.entry_flags |= attr_list_flag::HEADER_READ_FAILURE;
                    i += 1;
                    continue;
                };
                let selector = match reader.read_word(sel_addr, layout) {
                    Ok(sel) => sel,
                    Err(()) => {
                        verdict.entry_flags |= attr_list_flag::HEADER_READ_FAILURE;
                        i += 1;
                        continue;
                    }
                };
                let Some(kind) = safe_attribute_kind(selector) else {
                    i += 1;
                    continue;
                };
                let ptr = match reader.read_word(ptr_addr, layout) {
                    Ok(ptr) => ptr,
                    Err(()) => {
                        verdict.entry_flags |= attr_list_flag::HEADER_READ_FAILURE;
                        i += 1;
                        continue;
                    }
                };
                let len = match reader.read_word(len_addr, layout) {
                    Ok(len) => len,
                    Err(()) => {
                        verdict.entry_flags |= attr_list_flag::HEADER_READ_FAILURE;
                        i += 1;
                        continue;
                    }
                };
                // The retained count never exceeds the inspected8 slots, but
                // LLVM does not prove that coupled loop invariant on BPF.
                // Keep failure finite instead of emitting a panic subprogram.
                let Some(slot) = side.slots.get_mut(usize::from(verdict.slot_count)) else {
                    verdict.entry_flags |= attr_list_flag::HEADER_READ_FAILURE;
                    break;
                };
                slot.value_ptr = ptr;
                slot.entry_capacity = len;
                slot.kind = safe_kind_code(kind);
                slot.slot_index = i as u8;
                verdict.slot_count += 1;
                i += 1;
            }
        } else {
            verdict.entry_flags = attr_list_flag::INVALID_SPAN;
        }
    }
    side.flags |= u16::from(verdict.entry_flags) << GET_ENTRY_FLAGS_SHIFT;
    verdict
}
