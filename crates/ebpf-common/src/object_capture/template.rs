//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_capture.rs
//!
//! Array-based request-template and GetAttributeValue capture (the reference
//! the in-place protocol is tested against).

use super::*;

/// Inspect one creation-request template at entry: selector-first headers
/// (unknown selectors authorize no pointer/length reads), full-span checks,
/// alias rejection against inspected headers and selected value spans
/// (including an optional pair peer whose headers are re-read here, never
/// retained), immediate classification and a post-read header recheck.
/// Pointers are transient scratch; nothing is retained.
pub fn inspect_request_template(
    template_ptr: u64,
    count: u64,
    peer: Option<(u64, u64)>,
    layout: LinuxLayout,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> AttributeListOutcome {
    let mut outcome = AttributeListOutcome {
        cells: [AttrCell {
            kind: 0,
            status: 0,
            value: 0,
        }; 8],
        inspected: 0,
        flags: 0,
        object_flags: 0,
    };
    let table_len = match attribute_table_span(count, layout) {
        Some(len) => len,
        None => {
            outcome.flags |= attr_list_flag::INVALID_SPAN;
            return outcome;
        }
    };
    if validate_target_span(template_ptr, table_len, layout).is_none() {
        outcome.flags |= attr_list_flag::INVALID_SPAN;
        return outcome;
    }
    let n = core::cmp::min(count, MAX_ATTRIBUTE_SLOTS);
    outcome.inspected = n as u8;
    if n > 0 {
        outcome.flags |= attr_list_flag::PRESENT;
    }
    if count > MAX_ATTRIBUTE_SLOTS {
        outcome.flags |= attr_list_flag::TRUNCATED;
    }
    if n == 0 {
        return outcome;
    }
    let w = layout.word_bytes() as u64;
    let Some(header_end) = template_ptr.checked_add(n * 3 * w) else {
        return AttributeListOutcome {
            flags: attr_list_flag::INVALID_SPAN,
            ..AttributeListOutcome::default()
        };
    };
    // Phase A: selector-first own headers. Only known selectors proceed to
    // pointer/length reads; every stated known-selector span joins the
    // cross-check set below, even when its length later proves inexact.
    let mut kinds: [Option<SafeAttributeKind>; 8] = [None; 8];
    let mut selectors = [0u64; 8];
    let mut ptrs = [0u64; 8];
    let mut lens = [0u64; 8];
    let mut i = 0u64;
    while i < n {
        let slot = i as usize;
        let Some((sel_addr, ptr_addr, len_addr)) =
            attribute_header_addresses(template_ptr, i, layout)
        else {
            outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
            i += 1;
            continue;
        };
        let selector = match reader.read_word(sel_addr, layout) {
            Ok(selector) => selector,
            Err(()) => {
                outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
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
                outcome.cells[slot] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::UNREADABLE,
                    value: 0,
                };
                outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
                i += 1;
                continue;
            }
        };
        let len = match reader.read_word(len_addr, layout) {
            Ok(len) => len,
            Err(()) => {
                outcome.cells[slot] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::UNREADABLE,
                    value: 0,
                };
                outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
                i += 1;
                continue;
            }
        };
        kinds[slot] = Some(kind);
        selectors[slot] = selector;
        ptrs[slot] = ptr;
        lens[slot] = len;
        i += 1;
    }
    // Phase B: bounded peer header re-reads. The peer's inspected-header
    // span is arithmetic; peer value spans come only from re-read known
    // selectors. Peer values are never read.
    let mut peer_spans = [(0u64, 0u64); 8];
    let mut peer_spans_len = 0usize;
    let mut peer_header_len = 0u64;
    let mut peer_header_base = 0u64;
    if let Some((peer_ptr, peer_count)) = peer {
        if let Some(peer_table) = attribute_table_span(peer_count, layout) {
            if validate_target_span(peer_ptr, peer_table, layout).is_some() {
                let m = core::cmp::min(peer_count, MAX_ATTRIBUTE_SLOTS);
                peer_header_base = peer_ptr;
                peer_header_len = m * 3 * w;
                let mut j = 0u64;
                while j < m {
                    let Some((sel_addr, ptr_addr, len_addr)) =
                        attribute_header_addresses(peer_ptr, j, layout)
                    else {
                        outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
                        j += 1;
                        continue;
                    };
                    let selector = match reader.read_word(sel_addr, layout) {
                        Ok(selector) => selector,
                        Err(()) => {
                            outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
                            j += 1;
                            continue;
                        }
                    };
                    let Some(_) = safe_attribute_kind(selector) else {
                        j += 1;
                        continue;
                    };
                    let peer_value = match (
                        reader.read_word(ptr_addr, layout),
                        reader.read_word(len_addr, layout),
                    ) {
                        (Ok(ptr), Ok(len)) => (ptr, len),
                        _ => {
                            outcome.flags |= attr_list_flag::HEADER_READ_FAILURE;
                            j += 1;
                            continue;
                        }
                    };
                    if peer_value.0 != 0
                        && peer_value.1 != 0
                        && validate_target_span(peer_value.0, peer_value.1, layout).is_some()
                    {
                        peer_spans[peer_spans_len] = peer_value;
                        peer_spans_len += 1;
                    }
                    j += 1;
                }
            }
        }
    }
    // Phase C: length, span and alias validation without value reads.
    let mut viable = [false; 8];
    let mut i = 0u64;
    while i < n {
        let slot = i as usize;
        let Some(kind) = kinds[slot] else {
            i += 1;
            continue;
        };
        if ptrs[slot] == 0 {
            outcome.cells[slot] = AttrCell {
                kind: safe_kind_code(kind),
                status: attr_status::UNAVAILABLE,
                value: 0,
            };
        } else if !valid_safe_attribute_length(kind, lens[slot], layout) {
            outcome.cells[slot] = AttrCell {
                kind: safe_kind_code(kind),
                status: attr_status::INVALID_LENGTH,
                value: 0,
            };
        } else if validate_target_span(ptrs[slot], lens[slot], layout).is_none() {
            outcome.cells[slot] = AttrCell {
                kind: safe_kind_code(kind),
                status: attr_status::INVALID_SPAN,
                value: 0,
            };
        } else {
            viable[slot] = true;
        }
        i += 1;
    }
    // Alias pass over stated spans: own headers, own selected values (any
    // stated length, even inexact callers never read) and peer spans.
    let mut aliased = [false; 8];
    let mut i = 0u64;
    while i < n {
        let slot = i as usize;
        if !viable[slot] {
            i += 1;
            continue;
        }
        if spans_overlap(
            ptrs[slot],
            lens[slot],
            template_ptr,
            header_end - template_ptr,
        ) || spans_overlap(ptrs[slot], lens[slot], peer_header_base, peer_header_len)
        {
            aliased[slot] = true;
        }
        let mut k = 0usize;
        while k < peer_spans_len {
            if spans_overlap(ptrs[slot], lens[slot], peer_spans[k].0, peer_spans[k].1) {
                aliased[slot] = true;
            }
            k += 1;
        }
        let mut j = 0u64;
        while j < n {
            let other = j as usize;
            if other != slot
                && kinds[other].is_some()
                && ptrs[other] != 0
                && lens[other] != 0
                && validate_target_span(ptrs[other], lens[other], layout).is_some()
                && spans_overlap(ptrs[slot], lens[slot], ptrs[other], lens[other])
            {
                aliased[slot] = true;
            }
            j += 1;
        }
        i += 1;
    }
    let mut i = 0u64;
    while i < n {
        let slot = i as usize;
        if aliased[slot] {
            viable[slot] = false;
            // Unreachable without `Some`: only selected slots alias. A zero
            // cell is the fail-safe fallback.
            if let Some(kind) = kinds[slot] {
                outcome.cells[slot] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::ALIAS,
                    value: 0,
                };
                outcome.object_flags |= object_flag::ALIAS;
            }
        }
        i += 1;
    }
    // Phase D: per-slot value plus header recheck. Reads are unsupported
    // only after a stable recheck; races discard the value just read.
    let mut i = 0u64;
    while i < n {
        let slot = i as usize;
        if !viable[slot] {
            i += 1;
            continue;
        }
        let Some(kind) = kinds[slot] else {
            // Unreachable: only selected slots become viable.
            viable[slot] = false;
            i += 1;
            continue;
        };
        let Some((sel_addr, ptr_addr, len_addr)) =
            attribute_header_addresses(template_ptr, i, layout)
        else {
            // Unreachable: validated before any read. Fail safe, no reads.
            outcome.cells[slot] = AttrCell {
                kind: safe_kind_code(kind),
                status: attr_status::INVALID_SPAN,
                value: 0,
            };
            i += 1;
            continue;
        };
        let read = read_classified_value(
            kind,
            ptrs[slot],
            lens[slot],
            layout,
            &mut reader,
            &mut read_bytes,
        );
        let classified = match read {
            Ok(value) => Some(value),
            Err(attr_status::UNREADABLE) => {
                outcome.cells[slot] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::UNREADABLE,
                    value: 0,
                };
                i += 1;
                continue;
            }
            Err(status) => {
                // Classified-but-unusable bytes still require a stable
                // header; anything else keeps its status without a recheck.
                if status != attr_status::UNSUPPORTED {
                    outcome.cells[slot] = AttrCell {
                        kind: safe_kind_code(kind),
                        status,
                        value: 0,
                    };
                    i += 1;
                    continue;
                }
                None
            }
        };
        match (
            reader.read_word(sel_addr, layout),
            reader.read_word(ptr_addr, layout),
            reader.read_word(len_addr, layout),
        ) {
            (Ok(sel), Ok(ptr), Ok(len))
                if sel == selectors[slot] && ptr == ptrs[slot] && len == lens[slot] =>
            {
                match classified {
                    Some(value) => {
                        outcome.cells[slot] = AttrCell {
                            kind: safe_kind_code(kind),
                            status: attr_status::VALUE,
                            value,
                        };
                    }
                    None => {
                        outcome.cells[slot] = AttrCell {
                            kind: safe_kind_code(kind),
                            status: attr_status::UNSUPPORTED,
                            value: 0,
                        };
                    }
                }
            }
            (Ok(_), Ok(_), Ok(_)) => {
                outcome.cells[slot] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::CHANGED,
                    value: 0,
                };
                outcome.object_flags |= object_flag::CHANGED_METADATA;
            }
            _ => {
                outcome.cells[slot] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::UNREADABLE,
                    value: 0,
                };
            }
        }
        i += 1;
    }
    outcome
}

/// GetAttributeValue entry: retain only selected header facts (selector
/// kind, slot index, pointer, capacity) plus the template base and
/// inspected-header end. Unknown selectors authorize no pointer/length
/// reads; null entry pointers persist as permanently size-only.
pub fn capture_get_entry(
    template_ptr: u64,
    count: u64,
    layout: LinuxLayout,
    state: &mut GetEntryState,
    mut reader: impl crate::WordReader,
) -> GetEntryVerdict {
    *state = GetEntryState::default();
    let mut verdict = GetEntryVerdict {
        inspected: 0,
        slot_count: 0,
        entry_flags: 0,
    };
    let table_len = match attribute_table_span(count, layout) {
        Some(len) => len,
        None => {
            verdict.entry_flags |= attr_list_flag::INVALID_SPAN;
            state.entry_flags = verdict.entry_flags;
            return verdict;
        }
    };
    if validate_target_span(template_ptr, table_len, layout).is_none() {
        verdict.entry_flags |= attr_list_flag::INVALID_SPAN;
        state.entry_flags = verdict.entry_flags;
        return verdict;
    }
    let n = core::cmp::min(count, MAX_ATTRIBUTE_SLOTS);
    verdict.inspected = n as u8;
    if count > MAX_ATTRIBUTE_SLOTS {
        verdict.entry_flags |= attr_list_flag::TRUNCATED;
    }
    let w = layout.word_bytes() as u64;
    let Some(header_end) = template_ptr.checked_add(n * 3 * w) else {
        verdict.inspected = 0;
        verdict.entry_flags |= attr_list_flag::INVALID_SPAN;
        state.entry_flags = verdict.entry_flags;
        return verdict;
    };
    state.template_base = template_ptr;
    state.header_end = header_end;
    state.inspected = n as u8;
    let mut retained = 0u8;
    let mut i = 0u64;
    while i < n {
        let Some((sel_addr, ptr_addr, len_addr)) =
            attribute_header_addresses(template_ptr, i, layout)
        else {
            verdict.entry_flags |= attr_list_flag::HEADER_READ_FAILURE;
            i += 1;
            continue;
        };
        let selector = match reader.read_word(sel_addr, layout) {
            Ok(selector) => selector,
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
        state.slots[retained as usize] = GetSlot {
            value_ptr: ptr,
            entry_capacity: len,
            kind: safe_kind_code(kind),
            slot_index: i as u8,
        };
        retained += 1;
        i += 1;
    }
    verdict.slot_count = retained;
    state.slot_count = retained;
    state.entry_flags = verdict.entry_flags;
    verdict
}

/// GetAttributeValue return: accepted RVs plus authority only. The result
/// list mirrors template slots (unretained slots stay zero cells) so merged
/// entry flags keep their wire meaning. Per retained slot, require the
/// unchanged header, width-correct sentinel handling, an exact returned
/// length within entry capacity and valid disjoint spans established before
/// any value read; classify, then recheck the header. Duplicates are
/// preserved as separate cells; partial errors keep usable neighbors.
/// Unknown selector pointers are never read.
pub fn capture_get_return(
    entry: &GetEntryState,
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> AttributeListOutcome {
    let mut outcome = AttributeListOutcome {
        cells: [AttrCell {
            kind: 0,
            status: 0,
            value: 0,
        }; 8],
        inspected: 0,
        flags: 0,
        object_flags: 0,
    };
    if !return_accepts_get_results(rv) || !authority.is_authorized() {
        return outcome;
    }
    let n = entry.inspected.min(8);
    let slot_count = entry.slot_count.min(8);
    outcome.inspected = n;
    outcome.flags = entry.entry_flags & 0x0F;
    if n > 0 {
        outcome.flags |= attr_list_flag::PRESENT;
    }
    // Retained slot per template slot, by slot index. Unretained slots
    // keep zero cells and are never addressed.
    let mut retained_for: [Option<u8>; 8] = [None; 8];
    let mut k = 0u8;
    while k < slot_count {
        let index = entry.slots[k as usize].slot_index;
        if index < n && retained_for[index as usize].is_none() {
            retained_for[index as usize] = Some(k);
        }
        k += 1;
    }
    // Phase 1: reread every retained header; establish lengths and spans.
    let mut kinds: [Option<SafeAttributeKind>; 8] = [None; 8];
    let mut returned = [0u64; 8];
    let mut viable = [false; 8];
    let mut i = 0u8;
    while i < n {
        let Some(k) = retained_for[i as usize] else {
            i += 1;
            continue;
        };
        let slot = &entry.slots[k as usize];
        let Some(kind) = kind_from_code(slot.kind) else {
            i += 1;
            continue;
        };
        let Some((sel_addr, ptr_addr, len_addr)) =
            attribute_header_addresses(entry.template_base, u64::from(i), layout)
        else {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::INVALID_SPAN,
                value: 0,
            };
            i += 1;
            continue;
        };
        let header = (
            reader.read_word(sel_addr, layout),
            reader.read_word(ptr_addr, layout),
            reader.read_word(len_addr, layout),
        );
        let (Ok(sel), Ok(ptr), Ok(len)) = header else {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::UNREADABLE,
                value: 0,
            };
            i += 1;
            continue;
        };
        // Full-width selector equality through the injective kind mapping.
        if safe_attribute_kind(sel) != Some(kind) {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::CHANGED,
                value: 0,
            };
            outcome.object_flags |= object_flag::CHANGED_METADATA;
            i += 1;
            continue;
        }
        if slot.value_ptr == 0 {
            // Null entry pointers stay size-only even when the return
            // header changes the pointer.
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::SIZE_ONLY,
                value: 0,
            };
            i += 1;
            continue;
        }
        if ptr != slot.value_ptr {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::CHANGED,
                value: 0,
            };
            outcome.object_flags |= object_flag::CHANGED_METADATA;
            i += 1;
            continue;
        }
        if len == unavailable_len(layout) {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::UNAVAILABLE,
                value: 0,
            };
            i += 1;
            continue;
        }
        if slot.entry_capacity < min_exact_len(kind, layout) {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::INSUFFICIENT_CAPACITY,
                value: 0,
            };
            i += 1;
            continue;
        }
        if len > slot.entry_capacity || !valid_safe_attribute_length(kind, len, layout) {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::INVALID_LENGTH,
                value: 0,
            };
            i += 1;
            continue;
        }
        if validate_target_span(slot.value_ptr, len, layout).is_none() {
            outcome.cells[i as usize] = AttrCell {
                kind: slot.kind,
                status: attr_status::INVALID_SPAN,
                value: 0,
            };
            i += 1;
            continue;
        }
        kinds[i as usize] = Some(kind);
        returned[i as usize] = len;
        viable[i as usize] = true;
        i += 1;
    }
    // Alias pass: each value span against the inspected headers and every
    // other retained entry span (claimed buffers, which contain the values).
    let header_len = entry.header_end.saturating_sub(entry.template_base);
    let mut aliased = [false; 8];
    let mut i = 0u8;
    while i < n {
        if !viable[i as usize] {
            i += 1;
            continue;
        }
        let Some(k) = retained_for[i as usize] else {
            i += 1;
            continue;
        };
        let ptr = entry.slots[k as usize].value_ptr;
        let len = returned[i as usize];
        if spans_overlap(ptr, len, entry.template_base, header_len) {
            aliased[i as usize] = true;
        }
        let mut j = 0u8;
        while j < slot_count {
            let other = &entry.slots[j as usize];
            if j != k
                && other.value_ptr != 0
                && other.entry_capacity != 0
                && validate_target_span(other.value_ptr, other.entry_capacity, layout).is_some()
                && spans_overlap(ptr, len, other.value_ptr, other.entry_capacity)
            {
                aliased[i as usize] = true;
            }
            j += 1;
        }
        i += 1;
    }
    let mut i = 0u8;
    while i < n {
        if aliased[i as usize] {
            viable[i as usize] = false;
            // Unreachable without `Some`: only viable slots alias. A zero
            // cell is the fail-safe fallback.
            if let Some(kind) = kinds[i as usize] {
                outcome.cells[i as usize] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::ALIAS,
                    value: 0,
                };
                outcome.object_flags |= object_flag::ALIAS;
            }
        }
        i += 1;
    }
    // Phase 2: per-slot value plus header recheck against the phase-1
    // header (selector kind, unchanged pointer, returned length).
    let mut i = 0u8;
    while i < n {
        if !viable[i as usize] {
            i += 1;
            continue;
        }
        let Some(kind) = kinds[i as usize] else {
            // Unreachable: only established slots become viable.
            viable[i as usize] = false;
            i += 1;
            continue;
        };
        let Some(k) = retained_for[i as usize] else {
            viable[i as usize] = false;
            i += 1;
            continue;
        };
        let ptr = entry.slots[k as usize].value_ptr;
        let len = returned[i as usize];
        let Some((sel_addr, ptr_addr, len_addr)) =
            attribute_header_addresses(entry.template_base, u64::from(i), layout)
        else {
            // Unreachable: validated in phase 1. Fail safe, no reads.
            outcome.cells[i as usize] = AttrCell {
                kind: safe_kind_code(kind),
                status: attr_status::INVALID_SPAN,
                value: 0,
            };
            i += 1;
            continue;
        };
        let read = read_classified_value(kind, ptr, len, layout, &mut reader, &mut read_bytes);
        let classified = match read {
            Ok(value) => Some(value),
            Err(attr_status::UNREADABLE) => {
                outcome.cells[i as usize] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::UNREADABLE,
                    value: 0,
                };
                i += 1;
                continue;
            }
            Err(status) => {
                if status != attr_status::UNSUPPORTED {
                    outcome.cells[i as usize] = AttrCell {
                        kind: safe_kind_code(kind),
                        status,
                        value: 0,
                    };
                    i += 1;
                    continue;
                }
                None
            }
        };
        match (
            reader.read_word(sel_addr, layout),
            reader.read_word(ptr_addr, layout),
            reader.read_word(len_addr, layout),
        ) {
            (Ok(sel), Ok(ptr2), Ok(len2))
                if safe_attribute_kind(sel) == Some(kind) && ptr2 == ptr && len2 == len =>
            {
                match classified {
                    Some(value) => {
                        outcome.cells[i as usize] = AttrCell {
                            kind: safe_kind_code(kind),
                            status: attr_status::VALUE,
                            value,
                        };
                    }
                    None => {
                        outcome.cells[i as usize] = AttrCell {
                            kind: safe_kind_code(kind),
                            status: attr_status::UNSUPPORTED,
                            value: 0,
                        };
                    }
                }
            }
            (Ok(_), Ok(_), Ok(_)) => {
                outcome.cells[i as usize] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::CHANGED,
                    value: 0,
                };
                outcome.object_flags |= object_flag::CHANGED_METADATA;
            }
            _ => {
                outcome.cells[i as usize] = AttrCell {
                    kind: safe_kind_code(kind),
                    status: attr_status::UNREADABLE,
                    value: 0,
                };
            }
        }
        i += 1;
    }
    outcome
}
