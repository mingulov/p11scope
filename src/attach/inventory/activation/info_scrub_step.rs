//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded INFO scrub steps: validate one scrub table by name and
//! run one bounded zero-verify-remove step against it.

use std::time::Instant;

use crate::bpf_maps::keys::Key;
use crate::bpf_maps::{Ebpf, Variant};
use anyhow::{Context as _, Result};

use super::{
    InfoScrubOutcome, KernelScrubTable, PendingScrubRow, ScrubBudget, scrub_info_start_step,
};

/// Fetch and validate one INFO scrub-table shape once per scrub
/// poll (spec §17.4, INV-2): the map's own capacity plus the exact
/// type/key/value/flags contract (`INFO_START` and `INFO_LIVE`
/// share the 16-byte key / 32-byte value Hash shape). The fetch is
/// injectable so the allowance twin drives production validation
/// without a kernel map. The single metadata read charges one
/// operation to the same poll allowance as the table calls, with
/// the deadline checked at that call. `None`: no allowance was
/// left or the budget expired before the fetch, so the poll runs
/// zero native calls.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) fn scrub_table_capacity_with<F: FnMut() -> Instant>(
    map: &str,
    fetch: &mut dyn FnMut() -> Result<crate::attach::ExactMapMetadata>,
    budget: &mut ScrubBudget<F>,
) -> Result<Option<u32>> {
    use super::super::map_metadata;
    use crate::attach::compare_map_metadata;
    use aya::maps::MapType;
    if budget.ops_remaining == 0 || budget.expired() {
        return Ok(None);
    }
    let meta = fetch()?;
    budget.ops_remaining -= 1;
    compare_map_metadata(
        map,
        meta,
        map_metadata(MapType::Hash, 16, 32, meta.max_entries, 0),
    )?;
    Ok(Some(meta.max_entries))
}

/// Validate one kernel INFO scrub table by name and run one
/// bounded scrub step against it. An expired budget yields before
/// the map validation, so an expired poll runs zero native calls.
#[cfg(not(feature = "stub-object-attributes"))]
pub(super) fn scrub_info_map_step_on<F: FnMut() -> Instant>(
    ebpf: &mut Ebpf,
    key: Key,
    progress: &mut u64,
    pending: &mut Option<PendingScrubRow>,
    budget: &mut ScrubBudget<F>,
) -> Result<InfoScrubOutcome> {
    use aya::maps::HashMap;
    let map = key.name();
    let Some(max_entries) = scrub_table_capacity_with(
        map,
        &mut || {
            let table = ebpf
                .shape(map)
                .with_context(|| format!("{map} map for info scrub"))?;
            if table.variant() != Variant::HashMap {
                anyhow::bail!("unexpected {map} map variant for info scrub");
            }
            table.metadata(map)
        },
        budget,
    )?
    else {
        return Ok(InfoScrubOutcome::Pending);
    };
    let table = ebpf
        .map_mut(key)
        .with_context(|| format!("{map} map for info scrub"))?;
    let mut table = KernelScrubTable {
        table: HashMap::try_from(table)?,
        capacity: max_entries,
    };
    scrub_info_start_step(&mut table, progress, pending, budget)
}
