//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scope and capture flags. Only userspace writes; the programs read.

pub(crate) mod flags {
    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};
    use anyhow::{Context as _, Result};
    use aya::maps::{Array, MapData};
    use p11scope_ebpf_common::{CFG_FLAGS, FLAG_COUNT_ONLY_ARMED};

    const NAME: Key = map_key!("CONFIG");

    fn writable(ebpf: &mut Ebpf) -> Result<Array<&mut MapData, u64>> {
        Ok(Array::try_from(ebpf.map_mut(NAME).context("CONFIG map")?)?)
    }

    /// Publishes one cell of the scope and capture policy.
    pub(crate) fn publish(ebpf: &mut Ebpf, index: u32, value: u64) -> Result<()> {
        writable(ebpf)?.set(index, value, 0)?;
        Ok(())
    }

    /// Lets this session's programs read the count-only switches.
    pub(crate) fn arm_count_only(ebpf: &mut Ebpf) -> Result<()> {
        let mut config = writable(ebpf)?;
        let flags = config.get(&CFG_FLAGS, 0).context("CONFIG flags")? | FLAG_COUNT_ONLY_ARMED;
        anyhow::ensure!(
            p11scope_ebpf_common::valid_config(flags),
            "refusing invalid armed CONFIG {flags:#x}"
        );
        config.set(CFG_FLAGS, flags, 0).context("arming CONFIG")?;
        Ok(())
    }

    /// One published cell.
    pub(crate) fn cell(ebpf: &Ebpf, index: u32) -> Result<u64> {
        let map: Array<_, u64> = Array::try_from(ebpf.map(NAME).context("CONFIG map")?)?;
        Ok(map.get(&index, 0)?)
    }
}
