//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_flow.rs
//!
//! Return capture and in-place emission of the tail and its attribute list.
//! `adapter_emit_find` stays in the parent: moving it changes the code LLVM
//! emits for the BPF `object_emit_find` subprogram.

use super::*;

#[inline(always)]
fn slot_span(ptr: u64, layout: LinuxLayout) -> (bool, u8) {
    if ptr == 0 {
        (false, handle_status::UNREADABLE)
    } else if target_word_end(ptr, layout).is_none() {
        (false, handle_status::INVALID_SPAN)
    } else {
        (true, handle_status::ABSENT)
    }
}

#[inline(always)]
fn slot_word(ptr: u64, layout: LinuxLayout, reader: &mut impl crate::WordReader) -> (u8, u64) {
    match reader.read_word(ptr, layout) {
        Err(()) => (handle_status::UNREADABLE, 0),
        Ok(0) => (handle_status::INVALID_ZERO, 0),
        Ok(observed) => {
            if layout == LinuxLayout::Ilp32 && observed > u64::from(u32::MAX) {
                (handle_status::INVALID_SPAN, 0)
            } else {
                (handle_status::VALUE, observed)
            }
        }
    }
}

/// Production return-fill adapter body (H7-E1): refuse before any read
/// unless continuity joined, then read both result handles at their
/// retained pointers and advance READY to RETURNING, mirroring
/// `capture_return_handles`. Find carries its facts in the Find section
/// (emission reads the retained array base, never a handle) and skips
/// here; families without results keep absent cells. `rv` is the
/// normalized return value, `mech_status`/`mech` the S1 return-time
/// mechanism evidence. Slot-0 VALUE is pre-cross-check until the pair
/// alias/duplicate/partial rules below recompute both slots from the
/// retained pointers; emission never trusts slot-0 as final.
#[inline(always)]
// This semantic body stays inlined into the checked five-register wrapper;
// no local context aggregate crosses the tightly bounded return chain.
#[allow(clippy::too_many_arguments)]
pub fn adapter_fill_return(
    side: Option<&mut ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    rv: u64,
    layout: LinuxLayout,
    mech_status: u32,
    mech: u64,
    joined: bool,
    mut reader: impl crate::WordReader,
) -> bool {
    // H7-E1 enforcement inside the executed flow: refused continuity reads
    // nothing, however the adapter was reached.
    if !joined {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 2 {
        return false;
    }
    let Some(row) = row else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1)
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return false;
    }
    if row.action != OBJECT_ACTION_FIND {
        // Derive return authorization is the full S1 match: accepted
        // entry evidence, CKR_OK, and existing MECHANISM_VALUE return
        // evidence exactly equal to the entry code. Entry-nonzero alone
        // never authorizes the phKey read.
        let derive_entry = match side.derive {
            1 => DeriveEntry::Accepted(ScalarDeriveMechanism::DhPkcs),
            2 => DeriveEntry::Accepted(ScalarDeriveMechanism::Sha256),
            3 => DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1),
            4 => DeriveEntry::Accepted(ScalarDeriveMechanism::Ecdh1Cofactor),
            5 => DeriveEntry::Accepted(ScalarDeriveMechanism::HkdfDerive),
            6 => DeriveEntry::Accepted(ScalarDeriveMechanism::HkdfData),
            7 => DeriveEntry::Accepted(ScalarDeriveMechanism::ConcatBaseAndKey),
            _ => DeriveEntry::Unavailable,
        };
        let derive_ok = row.action != OBJECT_ACTION_DERIVE
            || authorize_derive_return(derive_entry, rv, mech_status, mech);
        // Unrolled two-slot protocol: arrays and loop-carried indices
        // spill past the 64-byte helper frame, while straight-line
        // scalars stay in registers. Both retained pointers are
        // validated before either read; the alias rule consumes them
        // before the observed words overwrite them below.
        let mut flags = 0u32;
        let (gated0, mut status0) = slot_gate(row.result_args[0], row.action, derive_ok);
        if row.action == OBJECT_ACTION_DERIVE && !derive_ok && row.result_args[0] != ARG_NONE {
            flags |= object_flag::UNAVAILABLE_RESULT;
        }
        let (gated1, mut status1) = slot_gate(row.result_args[1], row.action, derive_ok);
        if row.action == OBJECT_ACTION_DERIVE && !derive_ok && row.result_args[1] != ARG_NONE {
            flags |= object_flag::UNAVAILABLE_RESULT;
        }
        let (mut word0, mut word1) = (0u64, 0u64);
        if gated0 || gated1 {
            if rv != 0 {
                if gated0 {
                    status0 = handle_status::PROTOCOL_UNAVAILABLE;
                }
                if gated1 {
                    status1 = handle_status::PROTOCOL_UNAVAILABLE;
                }
            } else {
                let ptr0 = side.result_ptrs[0];
                let ptr1 = side.result_ptrs[1];
                let mut readable0 = false;
                let mut readable1 = false;
                if gated0 {
                    let (ok, span) = slot_span(ptr0, layout);
                    readable0 = ok;
                    if !ok {
                        status0 = span;
                    }
                }
                if gated1 {
                    let (ok, span) = slot_span(ptr1, layout);
                    readable1 = ok;
                    if !ok {
                        status1 = span;
                    }
                }
                let w = layout.word_bytes() as u64;
                if readable0 && readable1 && spans_overlap(ptr0, w, ptr1, w) {
                    status0 = handle_status::ALIAS;
                    status1 = handle_status::ALIAS;
                    flags |= object_flag::ALIAS;
                } else {
                    if readable0 {
                        let (status, word) = slot_word(ptr0, layout, &mut reader);
                        status0 = status;
                        word0 = word;
                    }
                    if readable1 {
                        let (status, word) = slot_word(ptr1, layout, &mut reader);
                        status1 = status;
                        word1 = word;
                    }
                    if status0 == handle_status::VALUE
                        && status1 == handle_status::VALUE
                        && word0 == word1
                    {
                        status0 = handle_status::DUPLICATE;
                        status1 = handle_status::DUPLICATE;
                        word0 = 0;
                        word1 = 0;
                        flags |= object_flag::DUPLICATE_RESULT;
                    }
                    if gated0
                        && gated1
                        && u32::from(status0 == handle_status::VALUE)
                            + u32::from(status1 == handle_status::VALUE)
                            == 1
                    {
                        flags |= object_flag::PARTIAL_RESULT;
                    }
                }
            }
        }
        // SAFETY: a validated live map row on BPF (a caller-owned row on
        // host); these fields are ours. The retained pointers are
        // overwritten with the observed handle words (zero for non-value
        // statuses), which emission reads; the cross-checks above already
        // consumed the retained pointers.
        unsafe {
            core::ptr::addr_of_mut!(side.result_ptrs).write([word0, word1]);
            core::ptr::addr_of_mut!(side.result_statuses).write([status0, status1]);
            let old = core::ptr::addr_of!(side.flags).read();
            core::ptr::addr_of_mut!(side.flags).write(old | flags as u16);
        }
    }
    // SAFETY: a validated live map row on BPF (a caller-owned row on host);
    // the phase byte is ours.
    unsafe {
        core::ptr::addr_of_mut!(side.phase).write(3);
    }
    true
}

/// Production emission adapter body: fill the reserved 240-byte object
/// tail in place from the RETURNING side row. Zeroes the whole tail first
/// (every reserved word, the Find section and the result list stay zero
/// unless their family helper fills them), then copies header, handles and
/// statuses and marks never-inspected request lists honestly. False only on
/// custody failure, never on a finite per-field status. Performs no target
/// reads (hence no reader and no continuity gate: it runs only after a
/// joined fill).
///
/// # Safety
///
/// `tail` must be an exclusively owned writable tail (the reserved ring
/// tail on BPF, a caller-owned row on host).
#[inline(always)]
pub unsafe fn adapter_tail_fill(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
) -> bool {
    if tail.is_null() {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 3 || side.descriptor_index != descriptor {
        return false;
    }
    let Some(row) = row else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1)
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return false;
    }
    // SAFETY: `tail` is the exclusively owned reserved tail; `side` is a
    // validated live map row whose fields are ours to read.
    //
    // Unrolled volatile stores on purpose: any optimizable zeroing
    // sequence (a loop, or even straight-line stores) lowers to memset
    // calls, and the kernel floors every subprogram on the call path at
    // 32 bytes (check_max_stack_depth), so each call level costs budget
    // this helper does not have. Volatile keeps it leaf-flat.
    unsafe {
        let words = tail.cast::<u64>();
        words.add(0).write_volatile(0);
        words.add(1).write_volatile(0);
        words.add(2).write_volatile(0);
        words.add(3).write_volatile(0);
        words.add(4).write_volatile(0);
        words.add(5).write_volatile(0);
        words.add(6).write_volatile(0);
        words.add(7).write_volatile(0);
        words.add(8).write_volatile(0);
        words.add(9).write_volatile(0);
        words.add(10).write_volatile(0);
        words.add(11).write_volatile(0);
        words.add(12).write_volatile(0);
        words.add(13).write_volatile(0);
        words.add(14).write_volatile(0);
        words.add(15).write_volatile(0);
        words.add(16).write_volatile(0);
        words.add(17).write_volatile(0);
        words.add(18).write_volatile(0);
        words.add(19).write_volatile(0);
        words.add(20).write_volatile(0);
        words.add(21).write_volatile(0);
        words.add(22).write_volatile(0);
        words.add(23).write_volatile(0);
        words.add(24).write_volatile(0);
        words.add(25).write_volatile(0);
        words.add(26).write_volatile(0);
        words.add(27).write_volatile(0);
        words.add(28).write_volatile(0);
        words.add(29).write_volatile(0);
        core::ptr::addr_of_mut!((*tail).version).write(1);
        core::ptr::addr_of_mut!((*tail).bytes).write(240);
        core::ptr::addr_of_mut!((*tail).descriptor_index).write(descriptor);
        core::ptr::addr_of_mut!((*tail).flags).write(u32::from(side.flags) & OBJECT_FLAGS_MASK);
        core::ptr::addr_of_mut!((*tail).layout).write(side.layout);
        core::ptr::addr_of_mut!((*tail).action).write(row.action);
        core::ptr::addr_of_mut!((*tail).entry_derive).write(side.derive);
        core::ptr::addr_of_mut!((*tail).input_handles).write(side.inputs);
        core::ptr::addr_of_mut!((*tail).input_status).write(side.input_statuses);
        if row.action == OBJECT_ACTION_FIND {
            // Precondition (b): Find result_ptrs[0] holds the array base,
            // never a handle. The single-handle result cell is pinned to
            // the constant unavailable cell; Find facts live in the Find
            // section that the Find adapter fills next.
            core::ptr::addr_of_mut!((*tail).result_handles).write([0, 0]);
            core::ptr::addr_of_mut!((*tail).result_status)
                .write([handle_status::PROTOCOL_UNAVAILABLE, handle_status::ABSENT]);
        } else {
            core::ptr::addr_of_mut!((*tail).result_handles).write(side.result_ptrs);
            core::ptr::addr_of_mut!((*tail).result_status).write(side.result_statuses);
        }
    }
    // Entry's inspected lists pass through; refused pairs already
    // carry their honest uninspected marking from the entry store.
    // Absent pairs stay all-zero. Under the stub build entry stored
    // nothing, so present pairs are marked uninspected here rather
    // than passing allocated-zero lists through as inspected.
    let mut p = 0;
    while p < 2 {
        let present =
            row.template_args[2 * p] != ARG_NONE && row.template_args[2 * p + 1] != ARG_NONE;
        if present {
            // SAFETY: `tail` is ours; `side` is a validated live map row.
            unsafe {
                let dst = core::ptr::addr_of_mut!((*tail).requested[p]);
                dst.write(side.requested[p]);
                if !ATTRIBUTE_CAPTURE_WIRED {
                    core::ptr::addr_of_mut!((*dst).flags).write(OBJECT_ATTR_LIST_UNINSPECTED);
                }
            }
        }
        p += 1;
    }
    // Get result lists are return-inspected only, so a Get tail marks
    // its result list uninspected until the Get emission establishes
    // inspected results (or keeps the marking on a refused return).
    if row.action == OBJECT_ACTION_GET {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            let dst = core::ptr::addr_of_mut!((*tail).result_attributes);
            core::ptr::addr_of_mut!((*dst).flags).write(OBJECT_ATTR_LIST_UNINSPECTED);
        }
    }
    true
}

/// Production Get emission adapter body (H7-E4): establish inspected Get
/// results from the side row's retained entry state and stream them into
/// the reserved tail's result list. Mirrors `adapter_emit_find`: refuse
/// before any read unless continuity joined, then emit. Non-Get families
/// succeed trivially (their result list stays zero); return values
/// outside the Get acceptance set keep the tail's UNINSPECTED marking.
/// The seam writes the list; its flag contributions merge into the tail
/// flags.
///
/// # Safety
///
/// `tail` must be an exclusively owned writable tail (the reserved ring
/// tail on BPF, a caller-owned row on host).
#[inline(always)]
// Closure plus scalar parameters map 1:1 to the BPF wrapper's
// register-passed arguments (see `adapter_emit_find`).
#[allow(clippy::too_many_arguments)]
pub unsafe fn adapter_emit_get_attributes(
    tail: *mut ObjectCallWire,
    side: Option<&ObjectStart>,
    descriptor: u32,
    row: Option<&ObjectDescriptorWire>,
    layout: LinuxLayout,
    rv: u64,
    joined: bool,
    mut reader: impl crate::WordReader,
    mut read_bytes: impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> bool {
    // H7-E1 enforcement inside the executed flow: refused continuity reads
    // nothing, however the adapter was reached.
    if !joined {
        return false;
    }
    if tail.is_null() {
        return false;
    }
    let Some(side) = side else {
        return false;
    };
    if side.phase != 3 || side.descriptor_index != descriptor {
        return false;
    }
    let Some(row) = row else {
        return false;
    };
    if row.function != descriptor.wrapping_sub(1)
        || row.action == OBJECT_ACTION_NONE
        || row.action > OBJECT_ACTION_MAX
        || row.guard == OBJECT_GUARD_NONE
        || row.guard > OBJECT_GUARD_SCALAR_DERIVE
    {
        return false;
    }
    if row.action != OBJECT_ACTION_GET {
        return true;
    }
    if !return_accepts_get_results(rv) {
        return true;
    }
    // Shut gate: the stub build establishes no Get results; the tail
    // keeps the UNINSPECTED marking the fill wrote. Direct seam tests
    // execute the decoder itself.
    if !ATTRIBUTE_CAPTURE_WIRED {
        // SAFETY: `tail` is the exclusively owned reserved tail.
        unsafe {
            (*tail).result_attributes.flags = OBJECT_ATTR_LIST_UNINSPECTED;
        }
        return true;
    }
    // Authority from the adapter's own custody plus the threaded verdict:
    // the side row is live, the fill advanced it to RETURNING, and the
    // root joined continuity — the same trust the fill adapter places in
    // `joined`.
    let contributed = production_capture_get_return(
        side,
        rv,
        ReturnAuthority::AUTHORIZED,
        layout,
        // SAFETY: `tail` is the exclusively owned reserved tail; the
        // result list is ours (zeroed by the tail fill, marked for Get).
        unsafe { &mut (*tail).result_attributes },
        &mut reader,
        &mut read_bytes,
    );
    if contributed != 0 {
        // SAFETY: `tail` is ours.
        unsafe {
            let old = core::ptr::addr_of!((*tail).flags).read();
            core::ptr::addr_of_mut!((*tail).flags).write(old | contributed);
        }
    }
    true
}
