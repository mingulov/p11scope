//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Same-object fresh image queries and the only full-image scan seal.

use super::capture::{NativeDomainId, ReadWindow};
use crate::discovery::instances::MapRange;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::BTreeMap;
use std::mem::size_of_val;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::time::Instant;

pub(crate) use self::absence_maps::*;
pub(crate) use self::coverage_control::*;
pub(crate) use self::live_query::*;
pub(crate) use self::scan_proofs::*;
#[cfg(test)]
use self::session_queries::*;
pub(in crate::attach) use crate::bpf_maps::instance::coverage::CoverageControl;
#[cfg(test)]
use crate::bpf_maps::instance::coverage::fail_coverage_with;

mod absence_maps;
mod coverage_control;
mod live_query;
mod scan_proofs;
mod session_queries;

#[repr(C)]
#[derive(Clone, Copy)]
struct QueryRequest {
    generation: u64,
    cookie: u64,
    slot: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct QueryControl {
    generation: u64,
    deadline_ns: u64,
    visit_limit: u64,
    count: u64,
    visits: u64,
    emitted: u64,
    failed: u64,
}
// SAFETY: C-layout integer-only wire values admit all byte patterns.
unsafe impl aya::Pod for QueryRequest {}
unsafe impl aya::Pod for QueryControl {}
const _: () = assert!(size_of::<QueryRequest>() == 24);
const _: () = assert!(size_of::<QueryControl>() == 56);

const ABSENCE_MAPS_BYTES: usize = 8 * 1024 * 1024;
const ABSENCE_MAPS_ROWS: usize = crate::discovery::instances::MAX_RANGES;

/// Complete temporary envelope for ONE absence query/commit. This is only
/// storage geometry; it creates no identity or evidence. The caller reserves
/// it before native I/O and keeps it until all query buffers have dropped.
///
/// Vec growth can retain old capacity <N alongside replacement capacity <2N.
/// Count those requests, complete path bytes/padding, per-key ranges plus
/// aggregate growth/sort/confirmation, and the actual watched/readback copies.
pub(crate) fn absence_query_storage_bytes(
    watched_keys: usize,
    target_copy: usize,
    static_sides: usize,
) -> Option<usize> {
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING as PAD;
    fn growth<T>(count: usize) -> Option<usize> {
        count
            .checked_mul(3)?
            .checked_mul(size_of::<T>())?
            .checked_add(2 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)
    }
    // Rust 1.101.0 B-tree: eleven key/value slots, twelve child edges, with
    // three words covering the parent/index/length header and alignment.
    // Charging an internal node PER item also covers partially filled roots.
    fn tree_node<K, V>() -> Option<usize> {
        11usize
            .checked_mul(size_of::<K>().checked_add(size_of::<V>())?)?
            .checked_add(15 * size_of::<usize>())?
            .checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)
    }
    let maps = growth::<u8>(ABSENCE_MAPS_BYTES)?
        .checked_add(growth::<scopekit_procfs::maps::MapEntry>(
            ABSENCE_MAPS_ROWS,
        )?)?
        .checked_add(ABSENCE_MAPS_BYTES)?
        .checked_add(ABSENCE_MAPS_ROWS.checked_mul(PAD)?)?;
    // At most N candidates, one <=N per-key selection, sort scratch <=N,
    // and simultaneous candidate/confirmation vectors: six N capacities.
    let ranges = ABSENCE_MAPS_ROWS
        .checked_mul(6)?
        .checked_mul(size_of::<MapRange>())?
        .checked_add(6 * PAD)?;
    let watched = watched_keys
        .checked_mul(size_of::<scopekit_procfs::maps::ObjectKey>())?
        .checked_add(PAD)?
        .checked_add(target_copy)?;
    // current_static_sides' collect/sort buffer and one internal-node bound
    // per original side; descriptor readback retains no owned text.
    let readback = static_sides
        .checked_mul(
            4usize
                .checked_mul(size_of::<super::StaticEndpoint>())?
                .checked_add(tree_node::<super::StaticEndpoint, ()>()?)?,
        )?
        .checked_add(4 * PAD)?
        .checked_add(growth::<p11scope_ebpf_common::SlotSemantics>(
            crate::kinds::DESCRIPTORS.len(),
        )?)?;
    // One-image query: old request-map keys (<=QUERY_LIMIT), one requested
    // cookie, an image+END stream, and one image B-tree node. Proc stat and
    // ftrace sysctl are kernel records within a page, including grow overlap.
    // The conservative deadline also samples clock-origin comparability:
    // two `read_link` path buffers and one `read_to_string` offsets text,
    // each charged within a page including grow overlap.
    let native = growth::<u8>(4096)?
        .checked_add(growth::<u8>(4096)?)?
        .checked_add(growth::<u8>(4096)?)?
        .checked_add(growth::<u64>(QUERY_LIMIT)?)?
        .checked_add(growth::<u64>(1)?)?
        .checked_add(growth::<u8>(2 * ROW_LEN)?)?
        .checked_add(tree_node::<u64, ImageIdentity>()?)?
        .checked_add(tree_node::<u64, ()>()?)?
        .checked_add(growth::<u8>(4096)?.checked_mul(2)?)?
        .checked_add(growth::<(&'static str, super::instance::HookStats)>(
            super::instance::INSTANCE_PROGRAMS.len(),
        )?)?
        .checked_add(
            super::instance::INSTANCE_PROGRAMS
                .len()
                .checked_mul(tree_node::<&'static str, ()>()?)?,
        )?;
    maps.checked_add(ranges)?
        .checked_add(watched)?
        .checked_add(readback)?
        .checked_add(native)
}

#[cfg(test)]
thread_local! {
    static COMPARABLE_CLOCK_OVERRIDE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

// Compile the actual production owners, not the test lane's intentionally
// non-Send injected I/O. Any later non-Send field must fail here, rather than
// widening an unsafe implementation to Session or a selected wrapper.
#[cfg(not(test))]
const _: fn() = || {
    fn require_send<T: Send>() {}
    require_send::<super::Session>();
    require_send::<super::selected_detailed::PreparedSelectedSession>();
    require_send::<crate::inventory_semantics::selected::ProvisionalSelectedLane>();
    require_send::<super::SessionNativeCompletion>();
};

#[cfg(test)]
mod coverage_control_send_tests;

#[cfg(test)]
mod wiring_tests;

#[cfg(test)]
#[path = "image_query/absence_tests.rs"]
mod absence_tests;
#[cfg(test)]
#[path = "image_query/forwarding_tests.rs"]
mod forwarding_tests;
#[cfg(test)]
#[path = "image_query/parse_tests.rs"]
mod parse_tests;
#[cfg(test)]
#[path = "image_query/scan_tests.rs"]
mod scan_tests;
