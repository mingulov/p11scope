//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: crates/ebpf-common/src/object_capture.rs
//!
//! Scalar-only alias-scan, stable-cell, alias-capacity and request-cell
//! boundaries.

use super::*;

/// BPF-global alias-scan boundary (E1b): the per-value neighbor rescan as a
/// scalar-only subprogram verified once, called from the entry loops. Five
/// scalar arguments in, one packed scalar out (see `pack_alias_scan`); the
/// skip index shares its argument with the layout tag (see
/// `encode_alias_skip_layout`).
#[cfg(target_arch = "bpf")]
unsafe extern "C" {
    fn p11_alias_scan(base: u64, count: u64, skip_tag: u64, ptr: u64, len: u64) -> u64;
}

/// Pack one alias-scan outcome: the alias verdict plus list flags.
#[inline(always)]
pub fn pack_alias_scan(alias: bool, flags: u8) -> u64 {
    u64::from(alias) | ((flags as u64) << 8)
}

/// Inverse of `pack_alias_scan` (pinned by `alias_scan_pack_roundtrips`).
#[inline(always)]
pub fn unpack_alias_scan(packed: u64) -> (bool, u8) {
    (packed & 1 != 0, (packed >> 8) as u8)
}

/// Layout tag bit inside the shared skip argument.
const ALIAS_SKIP_TAG_BIT: u64 = 1 << 63;
/// Skip-index payload inside the shared skip argument.
const ALIAS_SKIP_VALUE_MASK: u64 = ALIAS_SKIP_TAG_BIT - 1;

/// Encode the skip index plus target layout into one scalar argument: the
/// layout tag in the top bit, the skip index in the low 63. Exact for every
/// skip the roots produce (`i < 8`, or `u64::MAX` for no skip): the scan only
/// compares `j != skip` with `j < 8`, so the decoded `2^63 - 1` behaves
/// exactly like `u64::MAX` (pinned by `alias_skip_layout_codec_roundtrips`).
#[inline(always)]
#[cfg_attr(not(target_arch = "bpf"), allow(dead_code))]
pub(super) fn encode_alias_skip_layout(skip: u64, layout: LinuxLayout) -> u64 {
    let tag = match layout {
        LinuxLayout::Lp64 => 0,
        LinuxLayout::Ilp32 => ALIAS_SKIP_TAG_BIT,
    };
    (skip & ALIAS_SKIP_VALUE_MASK) | tag
}

/// Decode `encode_alias_skip_layout`. Total: every input decodes.
#[inline(always)]
pub fn decode_alias_skip_layout(code: u64) -> (u64, LinuxLayout) {
    let layout = if code & ALIAS_SKIP_TAG_BIT == 0 {
        LinuxLayout::Lp64
    } else {
        LinuxLayout::Ilp32
    };
    (code & ALIAS_SKIP_VALUE_MASK, layout)
}

/// Scan bounded selected header spans without reading values. A reread keeps
/// request inspection scalar: rejected-length neighbors still protect their
/// entire stated span. Unknown selectors never authorize pointer/length reads.
/// Shared core behind `request_alias_scan` and the BPF `p11_alias_scan`
/// global (equivalence pinned by `alias_scan_packed_matches_direct`).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn alias_scan_core(
    base: u64,
    count: u64,
    skip: u64,
    ptr: u64,
    len: u64,
    layout: LinuxLayout,
    reader: &mut impl crate::WordReader,
) -> (bool, u8) {
    let Some(table) = attribute_table_span(count, layout) else {
        return (false, 0);
    };
    if validate_target_span(base, table, layout).is_none() {
        return (false, 0);
    }
    let n = count.min(MAX_ATTRIBUTE_SLOTS);
    let mut alias = spans_overlap(ptr, len, base, n * 3 * layout.word_bytes() as u64);
    let mut flags = 0;
    let mut j = 0;
    while j < n {
        if j != skip {
            if let Some((sel_addr, ptr_addr, len_addr)) =
                attribute_header_addresses(base, j, layout)
            {
                match reader.read_word(sel_addr, layout) {
                    Ok(sel) if safe_attribute_kind(sel).is_some() => {
                        let other_ptr = match reader.read_word(ptr_addr, layout) {
                            Ok(value) => value,
                            Err(()) => {
                                // Preserve the selected header's length read
                                // even when its pointer word is unreadable.
                                let _ = reader.read_word(len_addr, layout);
                                flags |= attr_list_flag::HEADER_READ_FAILURE;
                                j += 1;
                                continue;
                            }
                        };
                        match reader.read_word(len_addr, layout) {
                            Ok(other_len) => {
                                if (other_ptr | other_len) != 0
                                    && validate_target_span(other_ptr, other_len, layout).is_some()
                                    && spans_overlap(ptr, len, other_ptr, other_len)
                                {
                                    alias = true;
                                }
                            }
                            Err(()) => flags |= attr_list_flag::HEADER_READ_FAILURE,
                        }
                    }
                    Err(()) => flags |= attr_list_flag::HEADER_READ_FAILURE,
                    _ => {}
                }
            } else {
                flags |= attr_list_flag::HEADER_READ_FAILURE;
            }
        }
        j += 1;
    }
    (alias, flags)
}

/// Host-testable packed form of the BPF global boundary: decode, run the
/// shared core with an injected reader, pack. The BPF `p11_alias_scan` global
/// is this same sequence with a BPF-local reader bound inside.
#[inline(always)]
pub fn alias_scan_packed(
    base: u64,
    count: u64,
    skip_tag: u64,
    ptr: u64,
    len: u64,
    reader: &mut impl crate::WordReader,
) -> u64 {
    let (skip, layout) = decode_alias_skip_layout(skip_tag);
    let (alias, flags) = alias_scan_core(base, count, skip, ptr, len, layout, reader);
    pack_alias_scan(alias, flags)
}

/// Bounded neighbor rescan. On the BPF target this calls the `p11_alias_scan`
/// global (scalar-only, verified once); on host it runs the shared core
/// directly. Both publish identically.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(super) fn request_alias_scan(
    base: u64,
    count: u64,
    skip: u64,
    ptr: u64,
    len: u64,
    layout: LinuxLayout,
    #[cfg_attr(target_arch = "bpf", allow(unused_variables))] reader: &mut impl crate::WordReader,
) -> (bool, u8) {
    #[cfg(target_arch = "bpf")]
    {
        let packed = unsafe {
            p11_alias_scan(
                base,
                count,
                encode_alias_skip_layout(skip, layout),
                ptr,
                len,
            )
        };
        unpack_alias_scan(packed)
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        alias_scan_core(base, count, skip, ptr, len, layout, reader)
    }
}

/// BPF-global stable-cell boundary (E1a): a scalar-only subprogram verified
/// once and called from both capture loops, instead of an inlined body
/// re-verified per call-site state. Declared here on the BPF target only;
/// defined in the BPF crate root next to the probe readers. No reservation,
/// stack, or closure pointer crosses: five scalar arguments in, one packed
/// scalar out (see `pack_stable_cell`).
#[cfg(target_arch = "bpf")]
unsafe extern "C" {
    fn p11_stable_cell(base: u64, index: u64, kind_layout: u64, ptr: u64, len: u64) -> u64;
}

/// Pack one stable-cell outcome into the scalar the global boundary returns:
/// status, value, whether the value cell is written, contributed flags.
#[inline(always)]
pub fn pack_stable_cell(status: u8, value: u16, write_value: bool, contrib: u32) -> u64 {
    (status as u64)
        | ((value as u64) << 8)
        | ((u64::from(write_value)) << 24)
        | ((contrib as u64) << 32)
}

/// Inverse of `pack_stable_cell` (pinned by `stable_cell_pack_roundtrips`).
#[inline(always)]
pub fn unpack_stable_cell(packed: u64) -> (u8, u16, bool, u32) {
    (
        packed as u8,
        (packed >> 8) as u16,
        (packed >> 24) & 1 != 0,
        (packed >> 32) as u32,
    )
}

/// Encode the kind plus target layout into one scalar argument: the kind code
/// in the low byte, the layout tag above it. Production use is the BPF
/// wrapper only; host builds exercise it through tests.
#[inline(always)]
#[cfg_attr(not(target_arch = "bpf"), allow(dead_code))]
pub(super) fn encode_stable_kind_layout(kind: SafeAttributeKind, layout: LinuxLayout) -> u64 {
    let tag = match layout {
        LinuxLayout::Lp64 => 0u64,
        LinuxLayout::Ilp32 => 1u64,
    };
    (tag << 8) | u64::from(safe_kind_code(kind))
}

/// Decode `encode_stable_kind_layout`; anything else is a poison input the
/// roots never produce (see `stable_cell_poison`).
#[inline(always)]
pub fn decode_stable_kind_layout(code: u64) -> Option<(SafeAttributeKind, LinuxLayout)> {
    if code >> 8 > 1 {
        return None;
    }
    let kind = kind_from_code(code as u8)?;
    let layout = if code >> 8 == 1 {
        LinuxLayout::Ilp32
    } else {
        LinuxLayout::Lp64
    };
    Some((kind, layout))
}

/// Unreachable-from-roots fallback for undecodable global arguments: publish
/// nothing, contribute nothing, keep any prior cell value.
#[inline(always)]
pub fn stable_cell_poison() -> u64 {
    pack_stable_cell(attr_status::UNREADABLE, 0, false, 0)
}

/// Read exactly one already-authorized value, then recheck its header before
/// publishing the finite classification. No target word is stored in output.
/// Returns the outcome facts; the `stable_attribute_cell` wrapper and the BPF
/// global publish them identically (pinned by `stable_cell_packed_matches_direct`).
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub fn stable_cell_core(
    base: u64,
    index: u64,
    kind: SafeAttributeKind,
    ptr: u64,
    len: u64,
    layout: LinuxLayout,
    reader: &mut impl crate::WordReader,
    read_bytes: &mut impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> (u8, u16, bool, u32) {
    let classified = read_classified_value(kind, ptr, len, layout, reader, read_bytes);
    let value = match classified {
        Ok(value) => value,
        Err(attr_status::UNSUPPORTED) => 0,
        Err(status) => return (status, 0, false, 0),
    };
    let Some((sel_addr, ptr_addr, len_addr)) = attribute_header_addresses(base, index, layout)
    else {
        return (attr_status::INVALID_SPAN, 0, false, 0);
    };
    // Complete every recheck read before comparing anything: operands reload
    // from stack, nothing stays live in call-clobbered registers across the
    // helper calls (the LLVM BPF backend miscompiles outlined
    // compare-across-call shapes with `R1 !read_ok`; M5). Read order and
    // failure priority are unchanged.
    let sel_word = reader.read_word(sel_addr, layout);
    let ptr_word = reader.read_word(ptr_addr, layout);
    let len_word = reader.read_word(len_addr, layout);
    let (selector_read, selector_same) = match sel_word {
        Ok(sel) => (true, safe_attribute_kind(sel) == Some(kind)),
        Err(()) => (false, false),
    };
    let (pointer_read, pointer_same) = match ptr_word {
        Ok(ptr2) => (true, ptr2 == ptr),
        Err(()) => (false, false),
    };
    let (length_read, length_same) = match len_word {
        Ok(len2) => (true, len2 == len),
        Err(()) => (false, false),
    };
    if !selector_read || !pointer_read || !length_read {
        (attr_status::UNREADABLE, 0, false, 0)
    } else if !selector_same || !pointer_same || !length_same {
        (
            attr_status::CHANGED,
            0,
            false,
            object_flag::CHANGED_METADATA,
        )
    } else if classified.is_ok() {
        (attr_status::VALUE, value, true, 0)
    } else {
        (attr_status::UNSUPPORTED, 0, true, 0)
    }
}

/// BPF-global alias-capacity boundary (E1c): the return loop's per-neighbor
/// retained-capacity check as a pure scalar subprogram verified once. Five
/// scalar arguments in (the target layout crosses as its word width), one
/// scalar verdict out. The loop skeleton (slot loads, selectedness break,
/// self skip) stays in the caller; only the wide span facts move.
#[cfg(target_arch = "bpf")]
unsafe extern "C" {
    fn p11_alias_capacity(ptr: u64, len: u64, other_ptr: u64, other_cap: u64, wb: u64) -> u64;
}

/// Decode the word-width layout tag; anything else is a poison input the
/// roots never produce (the capacity verdict is then "no alias").
#[inline(always)]
pub fn decode_alias_capacity_layout(wb: u64) -> Option<LinuxLayout> {
    match wb {
        4 => Some(LinuxLayout::Ilp32),
        8 => Some(LinuxLayout::Lp64),
        _ => None,
    }
}

/// Whether one retained neighbor capacity aliases the value span. Pure scalar
/// core behind `alias_capacity_hit` and the BPF `p11_alias_capacity` global
/// (equivalence pinned by `alias_capacity_packed_matches_direct`).
#[inline(always)]
pub fn alias_capacity_core(
    ptr: u64,
    len: u64,
    other_ptr: u64,
    other_cap: u64,
    layout: LinuxLayout,
) -> bool {
    (other_ptr | other_cap) != 0
        && validate_target_span(other_ptr, other_cap, layout).is_some()
        && spans_overlap(ptr, len, other_ptr, other_cap)
}

/// Host-testable form of the BPF global boundary: decode, run the shared
/// core, return the verdict scalar. The BPF `p11_alias_capacity` global is
/// this same sequence.
#[inline(always)]
pub fn alias_capacity_packed(ptr: u64, len: u64, other_ptr: u64, other_cap: u64, wb: u64) -> u64 {
    let Some(layout) = decode_alias_capacity_layout(wb) else {
        return 0;
    };
    u64::from(alias_capacity_core(ptr, len, other_ptr, other_cap, layout))
}

/// Per-neighbor capacity verdict. On the BPF target this calls the
/// `p11_alias_capacity` global (scalar-only, verified once); on host it runs
/// the shared core directly. Both agree.
#[inline(always)]
pub(super) fn alias_capacity_hit(
    ptr: u64,
    len: u64,
    other_ptr: u64,
    other_cap: u64,
    layout: LinuxLayout,
) -> bool {
    #[cfg(target_arch = "bpf")]
    {
        unsafe {
            p11_alias_capacity(ptr, len, other_ptr, other_cap, layout.word_bytes() as u64) != 0
        }
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        alias_capacity_core(ptr, len, other_ptr, other_cap, layout)
    }
}

/// Host-testable packed form of the BPF global boundary: decode, run the
/// shared core with injected readers, pack. The BPF `p11_stable_cell` global
/// is this same sequence with BPF-local readers bound inside.
#[inline(always)]
pub fn stable_cell_packed(
    base: u64,
    index: u64,
    kind_layout: u64,
    ptr: u64,
    len: u64,
    reader: &mut impl crate::WordReader,
    read_bytes: &mut impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u64 {
    let Some((kind, layout)) = decode_stable_kind_layout(kind_layout) else {
        return stable_cell_poison();
    };
    let (status, value, write_value, contrib) =
        stable_cell_core(base, index, kind, ptr, len, layout, reader, read_bytes);
    pack_stable_cell(status, value, write_value, contrib)
}

/// Publish one stable cell. On the BPF target this calls the `p11_stable_cell`
/// global (scalar-only, verified once); on host it runs the shared core
/// directly. Both publish identically.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(super) fn stable_attribute_cell(
    base: u64,
    index: u64,
    kind: SafeAttributeKind,
    ptr: u64,
    len: u64,
    layout: LinuxLayout,
    out: &mut ObjectAttributeWire,
    #[cfg_attr(target_arch = "bpf", allow(unused_variables))] reader: &mut impl crate::WordReader,
    #[cfg_attr(target_arch = "bpf", allow(unused_variables))] read_bytes: &mut impl FnMut(
        u64,
        &mut [u8],
    )
        -> Result<
        (),
        (),
    >,
) -> u32 {
    #[cfg(target_arch = "bpf")]
    {
        let packed = unsafe {
            p11_stable_cell(
                base,
                index,
                encode_stable_kind_layout(kind, layout),
                ptr,
                len,
            )
        };
        let (status, value, write_value, contrib) = unpack_stable_cell(packed);
        out.status = status;
        if write_value {
            out.value = value;
        }
        contrib
    }
    #[cfg(not(target_arch = "bpf"))]
    {
        let (status, value, write_value, contrib) =
            stable_cell_core(base, index, kind, ptr, len, layout, reader, read_bytes);
        out.status = status;
        if write_value {
            out.value = value;
        }
        contrib
    }
}

// Volatile field stores keep list clearing leaf-flat on BPF. A synthesized
// memset would add a call level to the tightly bounded Get-return chain.
#[inline(always)]
pub(super) fn clear_attribute_list(out: &mut ObjectAttributeListWire) {
    let mut i = 0;
    while i < 8 {
        // SAFETY: every pointer projects an initialized, exclusively borrowed
        // field. Field stores respect the list's two-byte alignment.
        unsafe {
            core::ptr::addr_of_mut!(out.cells[i].kind).write_volatile(0);
            core::ptr::addr_of_mut!(out.cells[i].status).write_volatile(0);
            core::ptr::addr_of_mut!(out.cells[i].value).write_volatile(0);
        }
        i += 1;
    }
    unsafe {
        core::ptr::addr_of_mut!(out.inspected).write_volatile(0);
        core::ptr::addr_of_mut!(out.flags).write_volatile(0);
        core::ptr::addr_of_mut!(out.reserved).write_volatile(0);
    }
}

/// One request slot's finite publication facts. Target words never appear in
/// this result: `value` is the existing classified u16, with only the two
/// request-cell object contributions permitted by the protocol.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestCellFacts {
    pub kind: u8,
    pub status: u8,
    pub value: u16,
    pub list_flags: u8,
    pub object_flags: u32,
}

#[inline(always)]
fn request_cell_facts_valid(facts: RequestCellFacts) -> bool {
    (facts.kind == 0 || kind_from_code(facts.kind).is_some())
        && facts.status <= attr_status::INSUFFICIENT_CAPACITY
        && (facts.value == 0 || (facts.kind != 0 && facts.status == attr_status::VALUE))
        && facts.list_flags & !attr_list_flag::HEADER_READ_FAILURE == 0
        && facts.object_flags & !(object_flag::ALIAS | object_flag::CHANGED_METADATA) == 0
}

/// Lossless 48-bit encoding: kind8, status8, value16, list-flags8, object-flags8.
/// Check the full u32 contribution before packing; unknown bits never truncate.
#[inline(always)]
pub fn pack_request_cell(facts: RequestCellFacts) -> Option<u64> {
    if !request_cell_facts_valid(facts) {
        return None;
    }
    Some(
        u64::from(facts.kind)
            | (u64::from(facts.status) << 8)
            | (u64::from(facts.value) << 16)
            | (u64::from(facts.list_flags) << 32)
            | (u64::from(facts.object_flags) << 40),
    )
}

/// Checked inverse. Reserved bits and nonfinite codes/flags refuse publication.
#[inline(always)]
pub fn unpack_request_cell(packed: u64) -> Option<RequestCellFacts> {
    if packed >> 48 != 0 {
        return None;
    }
    let facts = RequestCellFacts {
        kind: packed as u8,
        status: (packed >> 8) as u8,
        value: (packed >> 16) as u16,
        list_flags: (packed >> 32) as u8,
        object_flags: ((packed >> 40) as u8) as u32,
    };
    request_cell_facts_valid(facts).then_some(facts)
}

/// A malformed private boundary cannot publish a cell or authorize a read.
#[inline(always)]
pub const fn request_cell_poison() -> u64 {
    (attr_list_flag::HEADER_READ_FAILURE as u64) << 32
}

/// Preserve the full index until its bound is checked. Bits8/9 carry the
/// target layout and explicit peer presence; every other bit must be zero.
#[inline(always)]
pub fn encode_request_cell_tag(index: u64, layout: LinuxLayout, peer: bool) -> Option<u64> {
    if index >= MAX_ATTRIBUTE_SLOTS {
        return None;
    }
    Some(index | (u64::from(layout == LinuxLayout::Ilp32) << 8) | (u64::from(peer) << 9))
}

#[inline(always)]
pub fn decode_request_cell_tag(tag: u64) -> Option<(u64, LinuxLayout, bool)> {
    if tag & !0x307 != 0 {
        return None;
    }
    Some((
        tag & 7,
        if tag & 0x100 == 0 {
            LinuxLayout::Lp64
        } else {
            LinuxLayout::Ilp32
        },
        tag & 0x200 != 0,
    ))
}

#[cfg(target_arch = "bpf")]
unsafe extern "C" {
    fn p11_request_cell(base: u64, count: u64, tag: u64, peer_base: u64, peer_count: u64) -> u64;
}

// Exactly the former loop body's one-slot sequence. Selector failure/unknown
// selectors authorize no pointer or length read; a failed own pointer read
// short-circuits the own length read. Alias rescans retain their separate rule
// of completing a selected neighbor's length read after pointer failure.
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn request_cell_core(
    base: u64,
    count: u64,
    index: u64,
    peer: Option<(u64, u64)>,
    layout: LinuxLayout,
    reader: &mut impl crate::WordReader,
    #[cfg_attr(target_arch = "bpf", allow(unused_variables))] read_bytes: &mut impl FnMut(
        u64,
        &mut [u8],
    )
        -> Result<
        (),
        (),
    >,
) -> RequestCellFacts {
    let mut facts = RequestCellFacts::default();
    let Some((selector_address, pointer_address, length_address)) =
        attribute_header_addresses(base, index, layout)
    else {
        facts.list_flags = attr_list_flag::HEADER_READ_FAILURE;
        return facts;
    };
    let selector = match reader.read_word(selector_address, layout) {
        Ok(selector) => selector,
        Err(()) => {
            facts.list_flags = attr_list_flag::HEADER_READ_FAILURE;
            return facts;
        }
    };
    let Some(kind) = safe_attribute_kind(selector) else {
        return facts;
    };
    facts.kind = safe_kind_code(kind);
    let ptr = match reader.read_word(pointer_address, layout) {
        Ok(ptr) => ptr,
        Err(()) => {
            facts.status = attr_status::UNREADABLE;
            facts.list_flags = attr_list_flag::HEADER_READ_FAILURE;
            return facts;
        }
    };
    let len = match reader.read_word(length_address, layout) {
        Ok(len) => len,
        Err(()) => {
            facts.status = attr_status::UNREADABLE;
            facts.list_flags = attr_list_flag::HEADER_READ_FAILURE;
            return facts;
        }
    };
    if ptr == 0 {
        facts.status = attr_status::UNAVAILABLE;
    } else if !valid_safe_attribute_length(kind, len, layout) {
        facts.status = attr_status::INVALID_LENGTH;
    } else if validate_target_span(ptr, len, layout).is_none() {
        facts.status = attr_status::INVALID_SPAN;
    } else {
        let (mut alias, flags) = request_alias_scan(base, count, index, ptr, len, layout, reader);
        facts.list_flags |= flags;
        if let Some((peer_base, peer_count)) = peer {
            let (a, f) =
                request_alias_scan(peer_base, peer_count, u64::MAX, ptr, len, layout, reader);
            alias |= a;
            facts.list_flags |= f;
        }
        if alias {
            facts.status = attr_status::ALIAS;
            facts.object_flags = object_flag::ALIAS;
        } else {
            #[cfg(target_arch = "bpf")]
            let (status, value, write_value, contrib) = unpack_stable_cell(unsafe {
                p11_stable_cell(
                    base,
                    index,
                    encode_stable_kind_layout(kind, layout),
                    ptr,
                    len,
                )
            });
            #[cfg(not(target_arch = "bpf"))]
            let (status, value, write_value, contrib) =
                stable_cell_core(base, index, kind, ptr, len, layout, reader, read_bytes);
            facts.status = status;
            if write_value {
                facts.value = value;
            }
            facts.object_flags = contrib;
        }
    }
    facts
}

/// The actual five-scalar global body, with injected host readers. Recheck
/// the whole own span and bounded index before the first read: global scalar
/// arguments are unconstrained when the kernel verifies this body separately.
#[inline(always)]
pub fn request_cell_packed(
    base: u64,
    count: u64,
    tag: u64,
    peer_base: u64,
    peer_count: u64,
    reader: &mut impl crate::WordReader,
    read_bytes: &mut impl FnMut(u64, &mut [u8]) -> Result<(), ()>,
) -> u64 {
    let Some((index, layout, has_peer)) = decode_request_cell_tag(tag) else {
        return request_cell_poison();
    };
    let Some(table) = attribute_table_span(count, layout) else {
        return request_cell_poison();
    };
    if validate_target_span(base, table, layout).is_none()
        || index >= count.min(MAX_ATTRIBUTE_SLOTS)
        || base
            .checked_add(count.min(MAX_ATTRIBUTE_SLOTS) * 3 * layout.word_bytes() as u64)
            .is_none()
    {
        return request_cell_poison();
    }
    pack_request_cell(request_cell_core(
        base,
        count,
        index,
        has_peer.then_some((peer_base, peer_count)),
        layout,
        reader,
        read_bytes,
    ))
    .unwrap_or_else(request_cell_poison)
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
pub(super) fn request_cell(
    base: u64,
    count: u64,
    index: u64,
    peer: Option<(u64, u64)>,
    layout: LinuxLayout,
    #[cfg_attr(target_arch = "bpf", allow(unused_variables))] reader: &mut impl crate::WordReader,
    #[cfg_attr(target_arch = "bpf", allow(unused_variables))] read_bytes: &mut impl FnMut(
        u64,
        &mut [u8],
    )
        -> Result<
        (),
        (),
    >,
) -> RequestCellFacts {
    let Some(tag) = encode_request_cell_tag(index, layout, peer.is_some()) else {
        return RequestCellFacts {
            list_flags: attr_list_flag::HEADER_READ_FAILURE,
            ..RequestCellFacts::default()
        };
    };
    let (peer_base, peer_count) = peer.unwrap_or((0, 0));
    #[cfg(target_arch = "bpf")]
    let packed = unsafe { p11_request_cell(base, count, tag, peer_base, peer_count) };
    #[cfg(not(target_arch = "bpf"))]
    let packed = request_cell_packed(base, count, tag, peer_base, peer_count, reader, read_bytes);
    unpack_request_cell(packed).unwrap_or(RequestCellFacts {
        list_flags: attr_list_flag::HEADER_READ_FAILURE,
        ..RequestCellFacts::default()
    })
}
