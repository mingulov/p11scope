//! SPDX-License-Identifier: GPL-2.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Private static-getter test counters. No DiscoveryRecord fields or
//! additional reads of the provider. A single failed publication can
//! include more than one failed read (e.g. version and slot zero).

use crate::{
    DISCOVERY_KIND_FUNCTION_LIST_RETURN, DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
    DISCOVERY_KIND_INTERFACE_RETURN, DISCOVERY_POINTERS,
};

// The same declaration gives the probe each index and the test its label.
// Table slots occupy the last DISCOVERY_POINTERS cells of each getter.
macro_rules! sites {
    ($($site:ident => $label:literal,)+) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        #[repr(u32)]
        pub enum Site {
            $($site,)+
            TableSlot,
        }
        pub const SITES: &[(Site, &str)] = &[$((Site::$site, $label),)+];
    };
}

sites! {
    Argument0 => "argument_0",
    Argument1 => "argument_1",
    Argument2 => "argument_2",
    Argument3 => "argument_3",
    RequestName => "request_name",
    RequestVersion => "request_version",
    ListCount => "list_count",
    ListExtent => "list_extent",
    OutputWord => "output_word",
    NullOutput => "null_output",
    Interface => "interface_triple",
    ReturnedName => "returned_name",
    NullTable => "null_table",
    TableHeader => "table_header",
    SlotAddress => "slot_address",
    SlotBounds => "slot_bounds",
    DirectLayout => "direct_layout",
    IndirectLayout => "indirect_layout",
    ExportLayout => "export_layout",
}

pub const GETTERS: [(u8, &str); 3] = [
    (DISCOVERY_KIND_FUNCTION_LIST_RETURN, "C_GetFunctionList"),
    (DISCOVERY_KIND_INTERFACE_RETURN, "C_GetInterface"),
    (
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN,
        "C_GetInterfaceList",
    ),
];

const STRIDE: u32 = Site::TableSlot as u32 + DISCOVERY_POINTERS as u32;
pub const CELLS: u32 = GETTERS.len() as u32 * STRIDE;

/// Only the already bounded table walk adds its slot ordinal to this key.
/// A foreign record kind has no cell (the lookup will be out of range).
#[inline(always)]
pub const fn cell(kind: u8, site: Site) -> u32 {
    let base = match kind {
        DISCOVERY_KIND_FUNCTION_LIST_RETURN => 0,
        DISCOVERY_KIND_INTERFACE_RETURN => STRIDE,
        DISCOVERY_KIND_INTERFACE_LIST_ELEMENT_RETURN => 2 * STRIDE,
        _ => CELLS,
    };
    base + site as u32
}

#[cfg(test)]
mod tests {
    use super::{cell, Site, CELLS, GETTERS, SITES};

    #[test]
    fn read_site_cells_cover_each_getter_and_slot_exactly_once() {
        assert_eq!(
            GETTERS,
            [
                (1, "C_GetFunctionList"),
                (4, "C_GetInterface"),
                (2, "C_GetInterfaceList")
            ]
        );
        assert_eq!(SITES.len(), 19);
        assert_eq!(CELLS, 369);
        for (i, (kind, _)) in GETTERS.into_iter().enumerate() {
            let start = 123 * i as u32;
            for (j, &(site, _)) in SITES.iter().enumerate() {
                assert_eq!(cell(kind, site), start + j as u32);
            }
            assert_eq!(cell(kind, Site::TableSlot), start + 19);
            assert_eq!(cell(kind, Site::TableSlot) + 103, start + 122);
        }
        for kind in 0..=u8::MAX {
            if !matches!(kind, 1 | 2 | 4) {
                assert!(cell(kind, Site::Argument0) >= CELLS);
            }
        }
    }
}
