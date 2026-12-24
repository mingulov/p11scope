//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Kernel counters that userspace only reads.

use std::time::Instant;

use anyhow::{Context as _, Result, ensure};
use aya::maps::{Map, PerCpuArray};

/// The first `N` cells of a per-CPU counter map, each summed over the CPUs
/// under one deadline.
pub(crate) fn per_cpu_sums<const N: usize>(
    map: Option<&Map>,
    name: &str,
    deadline: Instant,
) -> Result<[u64; N]> {
    let map: PerCpuArray<_, u64> =
        PerCpuArray::try_from(map.with_context(|| format!("{name} map"))?)?;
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
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "COUNTERS";

    /// Discovery losses and activity.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn health_sums<const N: usize>(
        ebpf: &Ebpf,
        deadline: std::time::Instant,
    ) -> anyhow::Result<[u64; N]> {
        super::per_cpu_sums(ebpf.map(NAME), NAME, deadline)
    }
}

pub(crate) mod evidence {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "EVIDENCE";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Capture gaps.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn health_sums<const N: usize>(
        ebpf: &Ebpf,
        deadline: std::time::Instant,
    ) -> anyhow::Result<[u64; N]> {
        super::per_cpu_sums(ebpf.map(NAME), NAME, deadline)
    }
}

pub(crate) mod produced {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "PRODUCED";

    /// Records submitted to each ring.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod slot_stats {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "STATS";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Per-slot call statistics.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod usage {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "USAGE";

    /// Inventory usage rows.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}
