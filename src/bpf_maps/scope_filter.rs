//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The process filter and its birth witness. Only userspace writes.

pub(crate) mod pids {
    use std::collections::BTreeMap;

    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};
    use anyhow::{Context as _, Result};
    use aya::maps::HashMap;

    const NAME: Key = map_key!("PID_FILTER");

    /// Admits one process under its generation token.
    pub(crate) fn allow_process(ebpf: &mut Ebpf, pid: u32, token: u64) -> Result<()> {
        let mut map: HashMap<_, u32, u64> =
            HashMap::try_from(ebpf.map_mut(NAME).context("PID_FILTER map")?)?;
        map.insert(pid, token, 0)?;
        Ok(())
    }

    /// Every admitted process with its token.
    pub(crate) fn allowed(ebpf: &Ebpf) -> Result<BTreeMap<u32, u64>> {
        let map: HashMap<_, u32, u64> =
            HashMap::try_from(ebpf.map(NAME).context("PID_FILTER map")?)?;
        Ok(map.iter().collect::<Result<_, _>>()?)
    }

    /// The token the owned process is admitted under.
    pub(crate) fn owned_token(ebpf: &Ebpf, tgid: u32) -> Result<u64> {
        let map: HashMap<_, u32, u64> =
            HashMap::try_from(ebpf.map(NAME).context("PID_FILTER map")?)?;
        map.get(&tgid, 0)
            .context("reading back owned PID_FILTER generation token")
    }
}

pub(crate) mod starts {
    use std::collections::BTreeMap;

    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};
    use anyhow::{Context as _, Result};
    use aya::maps::HashMap;

    const NAME: Key = map_key!("PID_START_TICK");

    /// Read only, for load-time validation and freezing. Absent from
    /// objects built without the witness.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    /// Publishes a process's start tick; `Ok(false)` without the map.
    pub(crate) fn witness_birth(ebpf: &mut Ebpf, pid: u32, tick: u64) -> Result<bool> {
        let Some(map) = ebpf.map_mut(NAME) else {
            return Ok(false);
        };
        let mut starts: HashMap<_, u32, u64> =
            HashMap::try_from(map).context("PID_START_TICK map")?;
        starts.insert(pid, tick, 0)?;
        Ok(true)
    }

    /// Every published start tick; empty without the map.
    pub(crate) fn witnessed(ebpf: &Ebpf) -> Result<BTreeMap<u32, u64>> {
        let Some(map) = ebpf.map(NAME) else {
            return Ok(BTreeMap::new());
        };
        let starts: HashMap<_, u32, u64> = HashMap::try_from(map).context("PID_START_TICK map")?;
        Ok(starts.iter().collect::<Result<_, _>>()?)
    }
}
