//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Instance tracking cells. The programs write them; userspace reads them
//! and raises the generation cells.

pub(crate) mod coverage;

pub(crate) mod generation {
    use std::os::fd::{AsFd, AsRawFd};

    use anyhow::{Context as _, Result, bail, ensure};
    use aya::Ebpf;
    use aya::maps::{Array, Map, MapData};

    use crate::attach::{fetch_add_mmapped_attach, policy_map_data, raise_mmapped_fault};

    const NAME: &str = "INSTANCE_GEN";

    fn array_data(ebpf: &Ebpf) -> Result<&MapData> {
        match ebpf.map(NAME).context("INSTANCE_GEN map")? {
            Map::Array(data) => Ok(data),
            other => bail!("unexpected INSTANCE_GEN variant {other:?}"),
        }
    }

    pub(crate) fn cell(ebpf: &Ebpf, index: u32) -> Result<u64> {
        let map: Array<&MapData, u64> =
            Array::try_from(ebpf.map(NAME).context("INSTANCE_GEN map")?)?;
        Ok(map.get(&index, 0)?)
    }

    /// Raises the fault generation; also tells whether this raise moved
    /// the cell itself.
    pub(crate) fn raise_fault(ebpf: &Ebpf) -> Result<(u64, bool)> {
        raise_mmapped_fault(array_data(ebpf)?.fd().as_fd())
    }

    /// Mints one closure generation in the attach cell.
    pub(crate) fn mint_attach_generation(ebpf: &Ebpf) -> Result<u64> {
        fetch_add_mmapped_attach(array_data(ebpf)?.fd().as_fd())
    }

    /// Maps the page of cells writable, for the coverage owner, which
    /// unmaps it.
    pub(super) fn map_cells(
        ebpf: &Ebpf,
    ) -> Result<std::ptr::NonNull<std::sync::atomic::AtomicU64>> {
        let map = policy_map_data(NAME, ebpf.map(NAME).context("INSTANCE_GEN")?)?;
        // SAFETY: exact mmapable array checked before construction; one page
        // contains all four aligned u64 cells and lives until its owner drops.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map.fd().as_fd().as_raw_fd(),
                0,
            )
        };
        ensure!(
            address != libc::MAP_FAILED,
            "mapping image coverage: {}",
            std::io::Error::last_os_error()
        );
        std::ptr::NonNull::new(address.cast()).context("null image coverage mapping")
    }
}

pub(crate) mod journal_marker {
    use anyhow::{Context as _, Result};
    use aya::Ebpf;
    use aya::maps::{Array, Map, MapData};
    use p11scope_ebpf_common::JournalAdmissionControl;

    const NAME: &str = "JOURNAL_MARKER_CTL";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Read only, for load-time validation and freezing. Absent from
    /// objects built without the marker.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    /// The marker's admission control row.
    pub(crate) fn admission(ebpf: &Ebpf) -> Result<JournalAdmissionControl> {
        let map: Array<&MapData, JournalAdmissionControl> =
            Array::try_from(ebpf.map(NAME).context("JOURNAL_MARKER_CTL map")?)?;
        Ok(map.get(&0, 0)?)
    }
}
