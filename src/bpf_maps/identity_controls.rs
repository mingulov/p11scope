//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The controls of thread ownership and image identity. Userspace installs
//! them; the programs count in them.

pub(crate) mod thread_owner {
    use anyhow::{Context as _, Result};
    use aya::Ebpf;
    use aya::maps::Array;
    use p11scope_ebpf_common::ThreadOwnerControl;

    const NAME: &str = "OWNER_CTL";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Installs the owner limit, before any program runs.
    pub(crate) fn install(ebpf: &mut Ebpf, control: ThreadOwnerControl) -> Result<()> {
        let mut map: Array<_, ThreadOwnerControl> =
            Array::try_from(ebpf.map_mut(NAME).context("OWNER_CTL map")?)?;
        map.set(0, control, 0)?;
        Ok(())
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<ThreadOwnerControl> {
        let map: Array<_, ThreadOwnerControl> =
            Array::try_from(ebpf.map(NAME).context("OWNER_CTL map")?)?;
        Ok(map.get(&0, 0)?)
    }

    /// The control row for a report; `None` when the object has no such map.
    pub(crate) fn report_cell(ebpf: &Ebpf) -> Result<Option<ThreadOwnerControl>> {
        crate::bpf_maps::report_cell_of(ebpf.map(NAME), NAME)
    }
}

pub(crate) mod cookie {
    use anyhow::{Context as _, Result};
    use aya::Ebpf;
    use aya::maps::Array;
    use p11scope_ebpf_common::ImageIdentityControl;

    const NAME: &str = "COOKIE_CTL";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Installs the ticket policy, before any program runs.
    pub(crate) fn install(ebpf: &mut Ebpf, control: ImageIdentityControl) -> Result<()> {
        let mut map: Array<_, ImageIdentityControl> =
            Array::try_from(ebpf.map_mut(NAME).context("COOKIE_CTL map")?)?;
        map.set(0, control, 0)?;
        Ok(())
    }

    /// The control row; `None` when the object has no such map.
    pub(crate) fn control_if_present(ebpf: &Ebpf) -> Option<Result<ImageIdentityControl>> {
        ebpf.map(NAME).map(|map| {
            let map: Array<_, ImageIdentityControl> = Array::try_from(map)?;
            Ok(map.get(&0, 0)?)
        })
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<ImageIdentityControl> {
        control_if_present(ebpf).context("COOKIE_CTL map")?
    }

    /// The control row for a report; `None` when the object has no such map.
    pub(crate) fn report_cell(ebpf: &Ebpf) -> Result<Option<ImageIdentityControl>> {
        crate::bpf_maps::report_cell_of(ebpf.map(NAME), NAME)
    }
}
