//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_capture.rs
//!
//! Return-side derive and template authorization, returned handles and find
//! results.

use super::*;

/// Derive return authorization from data only: accepted entry evidence,
/// `CKR_OK`, an existing `MECHANISM_VALUE` return capture exactly equal to
/// the entry code. No reader is taken: no extra return mechanism read exists.
pub fn authorize_derive_return(
    entry: DeriveEntry,
    rv: u64,
    return_mechanism_status: u32,
    return_mechanism: u64,
) -> bool {
    let DeriveEntry::Accepted(accepted) = entry else {
        return false;
    };
    rv == CKR_OK
        && return_mechanism_status == capture::MECHANISM_VALUE
        && return_mechanism == derive_mechanism_code(accepted)
}

/// Which template pairs the entry may inspect. Creation families authorize
/// their descriptor pairs, Derive additionally requires accepted entry
/// evidence, Get authorizes pair zero for its header protocol, and every
/// other family (including Set and Find) plus unknown functions authorize
/// nothing. Scalars arrive as data; no reads happen here.
pub fn authorize_entry_templates(
    function: u32,
    template_scalars: [(u64, u64); 2],
    derive: DeriveEntry,
) -> [Option<(u64, u64)>; 2] {
    let Some(descriptor) = object_descriptor(function) else {
        return [None, None];
    };
    if descriptor.action == ObjectAction::Derive && !matches!(derive, DeriveEntry::Accepted(_)) {
        return [None, None];
    }
    let mut out = [None; 2];
    let mut i = 0;
    while i < 2 {
        let (ptr_arg, count_arg) = descriptor.template_args[i];
        if ptr_arg != ARG_NONE && count_arg != ARG_NONE {
            out[i] = Some(template_scalars[i]);
        }
        i += 1;
    }
    out
}

/// Read result handles at retained pointers: `CKR_OK` plus authority only.
/// Both known spans are validated and overlap-rejected before either read;
/// equal nonzero pair handles invalidate both; a single readable pair member
/// yields an explicitly partial result, never an invented sibling.
pub fn capture_return_handles(
    present: [bool; 2],
    authorized: [bool; 2],
    result_ptrs: [u64; 2],
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    mut reader: impl crate::WordReader,
) -> (ReturnHandlesVerdict, [u64; 2]) {
    let mut statuses = [handle_status::ABSENT; 2];
    let mut words = [0u64; 2];
    let mut flags = 0u32;
    let mut gated = [false; 2];
    let mut i = 0;
    while i < 2 {
        if !present[i] {
            statuses[i] = handle_status::ABSENT;
        } else if !authorized[i] {
            statuses[i] = handle_status::PROTOCOL_UNAVAILABLE;
            flags |= object_flag::UNAVAILABLE_RESULT;
        } else {
            gated[i] = true;
        }
        i += 1;
    }
    if !(gated[0] || gated[1]) {
        return (
            ReturnHandlesVerdict {
                statuses,
                object_flags: flags,
            },
            words,
        );
    }
    if rv != CKR_OK || !authority.is_authorized() {
        let mut i = 0;
        while i < 2 {
            if gated[i] {
                statuses[i] = handle_status::PROTOCOL_UNAVAILABLE;
            }
            i += 1;
        }
        return (
            ReturnHandlesVerdict {
                statuses,
                object_flags: flags,
            },
            words,
        );
    }
    let mut readable = [false; 2];
    let mut i = 0;
    while i < 2 {
        if gated[i] {
            if result_ptrs[i] == 0 {
                statuses[i] = handle_status::UNREADABLE;
            } else if target_word_end(result_ptrs[i], layout).is_none() {
                statuses[i] = handle_status::INVALID_SPAN;
            } else {
                readable[i] = true;
            }
        }
        i += 1;
    }
    let w = layout.word_bytes() as u64;
    if readable[0] && readable[1] && spans_overlap(result_ptrs[0], w, result_ptrs[1], w) {
        statuses = [handle_status::ALIAS, handle_status::ALIAS];
        flags |= object_flag::ALIAS;
        return (
            ReturnHandlesVerdict {
                statuses,
                object_flags: flags,
            },
            words,
        );
    }
    let mut i = 0;
    while i < 2 {
        if readable[i] {
            match reader.read_word(result_ptrs[i], layout) {
                Err(()) => statuses[i] = handle_status::UNREADABLE,
                Ok(0) => statuses[i] = handle_status::INVALID_ZERO,
                Ok(word) => {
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
    if statuses[0] == handle_status::VALUE
        && statuses[1] == handle_status::VALUE
        && words[0] == words[1]
    {
        statuses = [handle_status::DUPLICATE, handle_status::DUPLICATE];
        words = [0, 0];
        flags |= object_flag::DUPLICATE_RESULT;
    }
    if gated[0] && gated[1] {
        let values = u32::from(statuses[0] == handle_status::VALUE)
            + u32::from(statuses[1] == handle_status::VALUE);
        if values == 1 {
            flags |= object_flag::PARTIAL_RESULT;
        }
    }
    (
        ReturnHandlesVerdict {
            statuses,
            object_flags: flags,
        },
        words,
    )
}

/// Bounded Find protocol: read count once, require `count <= capacity`,
/// validate the full claimed span plus a disjoint count-word span, read at
/// most eight words, then reread count. Changed counts discard the batch;
/// zero reads no array; nine truncates to eight with a flag.
pub fn capture_find_return(
    array_ptr: u64,
    capacity: u64,
    count_ptr: u64,
    rv: u64,
    authority: ReturnAuthority,
    layout: LinuxLayout,
    mut reader: impl crate::WordReader,
) -> (FindVerdict, [u64; 8]) {
    let refused = |flags: u8| {
        (
            FindVerdict {
                statuses: [handle_status::ABSENT; 8],
                len: 0,
                valid: false,
                flags,
                result_cell: (handle_status::PROTOCOL_UNAVAILABLE, 0),
            },
            [0u64; 8],
        )
    };
    if rv != CKR_OK || !authority.is_authorized() {
        return refused(0);
    }
    if count_ptr == 0 || target_word_end(count_ptr, layout).is_none() {
        return refused(find_flag::INVALID_COUNT);
    }
    let count = match reader.read_word(count_ptr, layout) {
        Ok(count) => count,
        Err(()) => return refused(find_flag::INVALID_COUNT),
    };
    if layout == LinuxLayout::Ilp32 && count > u64::from(u32::MAX) {
        return refused(find_flag::INVALID_COUNT);
    }
    if count > capacity {
        return refused(find_flag::INVALID_COUNT);
    }
    let w = layout.word_bytes() as u64;
    let array_len = match count.checked_mul(w) {
        Some(len) => len,
        None => return refused(find_flag::INVALID_SPAN),
    };
    if validate_target_span(array_ptr, array_len, layout).is_none() {
        return refused(find_flag::INVALID_SPAN);
    }
    if spans_overlap(array_ptr, array_len, count_ptr, w) {
        return refused(find_flag::COUNT_ALIAS);
    }
    let take = core::cmp::min(count, MAX_FIND_HANDLES);
    let mut statuses = [handle_status::ABSENT; 8];
    let mut words = [0u64; 8];
    let mut flags = 0u8;
    if count > MAX_FIND_HANDLES {
        flags |= find_flag::TRUNCATED;
    }
    let mut i = 0u64;
    while i < take {
        let addr = match array_ptr.checked_add(i * w) {
            Some(addr) => addr,
            None => return refused(find_flag::INVALID_SPAN),
        };
        match reader.read_word(addr, layout) {
            Err(()) => {
                statuses[i as usize] = handle_status::UNREADABLE;
                flags |= find_flag::UNREADABLE_ELEMENT;
            }
            Ok(0) => statuses[i as usize] = handle_status::INVALID_ZERO,
            Ok(word) => {
                if layout == LinuxLayout::Ilp32 && word > u64::from(u32::MAX) {
                    statuses[i as usize] = handle_status::INVALID_SPAN;
                } else {
                    statuses[i as usize] = handle_status::VALUE;
                    words[i as usize] = word;
                }
            }
        }
        i += 1;
    }
    match reader.read_word(count_ptr, layout) {
        Ok(stable) if stable == count => (),
        _ => return refused(find_flag::CHANGED_COUNT),
    }
    (
        FindVerdict {
            statuses,
            len: take as u8,
            valid: true,
            flags,
            result_cell: (handle_status::PROTOCOL_UNAVAILABLE, 0),
        },
        words,
    )
}
