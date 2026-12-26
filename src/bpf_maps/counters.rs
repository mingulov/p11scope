//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Kernel counters that userspace only reads.

use std::borrow::Borrow;
use std::time::Instant;

use anyhow::{Context as _, Result, ensure};
use aya::maps::{MapData, MapError, PerCpuArray};

use crate::bpf_maps::Ebpf;
use crate::bpf_maps::keys::Key;

/// Counter values (the CPUs of one cell, or histogram buckets) summed,
/// stopping at `u64::MAX` instead of wrapping.
pub(crate) fn saturating_total(values: impl IntoIterator<Item = u64>) -> u64 {
    values.into_iter().fold(0, u64::saturating_add)
}

/// One cell summed over the CPUs with [`saturating_total`].
pub(crate) fn cell_total<T: Borrow<MapData>>(
    map: &PerCpuArray<T, u64>,
    index: u32,
) -> Result<u64, MapError> {
    Ok(saturating_total(map.get(&index, 0)?.iter().copied()))
}

/// The first `N` cells of a per-CPU counter map, each summed over the CPUs
/// under one deadline.
pub(crate) fn per_cpu_sums<const N: usize>(
    ebpf: &Ebpf,
    name: Key,
    deadline: Instant,
) -> Result<[u64; N]> {
    let map: PerCpuArray<_, u64> =
        PerCpuArray::try_from(ebpf.map(name).with_context(|| format!("{name} map"))?)?;
    let mut values = [0; N];
    for (index, value) in values.iter_mut().enumerate() {
        ensure!(
            crate::clock::now() < deadline,
            "Inventory health deadline before {name}[{index}]"
        );
        *value = map
            .get(&(index as u32), 0)?
            .iter()
            .try_fold(0u64, |sum, value| sum.checked_add(*value))
            .with_context(|| format!("{name}[{index}] per-CPU sum overflow"))?;
    }
    Ok(values)
}

pub(crate) mod discovery {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("COUNTERS");

    /// Discovery losses and activity.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    pub(crate) fn health_sums<const N: usize>(
        ebpf: &Ebpf,
        deadline: std::time::Instant,
    ) -> anyhow::Result<[u64; N]> {
        super::per_cpu_sums(ebpf, NAME, deadline)
    }
}

pub(crate) mod evidence {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("EVIDENCE");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    /// Capture gaps.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    pub(crate) fn health_sums<const N: usize>(
        ebpf: &Ebpf,
        deadline: std::time::Instant,
    ) -> anyhow::Result<[u64; N]> {
        super::per_cpu_sums(ebpf, NAME, deadline)
    }
}

pub(crate) mod produced {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("PRODUCED");

    /// Records submitted to each ring.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }
}

pub(crate) mod slot_stats {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("STATS");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    /// Per-slot call statistics.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }
}

pub(crate) mod usage {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("USAGE");

    /// Inventory usage rows.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }
}
