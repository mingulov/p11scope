// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov

// The BPF globals run these sequences with probe readers bound inside; here
// the same core functions take injected readers.

fn alias_scan_packed(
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

fn alias_capacity_packed(ptr: u64, len: u64, other_ptr: u64, other_cap: u64, wb: u64) -> u64 {
    let Some(layout) = decode_alias_capacity_layout(wb) else {
        return 0;
    };
    u64::from(alias_capacity_core(ptr, len, other_ptr, other_cap, layout))
}

fn stable_cell_packed(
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
