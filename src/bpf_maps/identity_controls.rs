//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The controls of thread ownership and image identity. Userspace installs
//! them; the programs count in them.

use anyhow::{Context as _, Result};
use aya::Pod;
use aya::maps::Array;

use super::Ebpf;
use super::keys::Key;

fn install<T: Pod>(ebpf: &mut Ebpf, key: Key, control: T) -> Result<()> {
    let map = ebpf.map_mut(key).with_context(|| format!("{key} map"))?;
    Ok(Array::try_from(map)?.set(0, control, 0)?)
}

fn control<T: Pod>(ebpf: &Ebpf, key: Key) -> Result<T> {
    let map = ebpf.map(key).with_context(|| format!("{key} map"))?;
    Ok(Array::try_from(map)?.get(&0, 0)?)
}

pub(crate) mod thread_owner {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};
    use anyhow::Result;
    use p11scope_ebpf_common::ThreadOwnerControl;

    const NAME: Key = map_key!("OWNER_CTL");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    /// Installs the owner limit, before any program runs.
    pub(crate) fn install(ebpf: &mut Ebpf, control: ThreadOwnerControl) -> Result<()> {
        super::install(ebpf, NAME, control)
    }

    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<ThreadOwnerControl> {
        super::control(ebpf, NAME)
    }

    /// The control row for a report; `None` when the object has no such map.
    pub(crate) fn report_cell(ebpf: &Ebpf) -> Result<Option<ThreadOwnerControl>> {
        crate::bpf_maps::report_cell_of(ebpf, NAME)
    }
}

pub(crate) mod cookie {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};
    use anyhow::{Context as _, Result};
    use aya::maps::Array;
    use p11scope_ebpf_common::ImageIdentityControl;

    const NAME: Key = map_key!("COOKIE_CTL");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    /// Installs the ticket policy, before any program runs.
    pub(crate) fn install(ebpf: &mut Ebpf, control: ImageIdentityControl) -> Result<()> {
        super::install(ebpf, NAME, control)
    }

    /// The control row; `None` when the object has no such map.
    pub(crate) fn control_if_present(ebpf: &Ebpf) -> Option<Result<ImageIdentityControl>> {
        ebpf.map(NAME).map(|map| {
            let map: Array<_, ImageIdentityControl> = Array::try_from(map)?;
            Ok(map.get(&0, 0)?)
        })
    }

    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<ImageIdentityControl> {
        control_if_present(ebpf).context("COOKIE_CTL map")?
    }

    /// The control row for a report; `None` when the object has no such map.
    pub(crate) fn report_cell(ebpf: &Ebpf) -> Result<Option<ImageIdentityControl>> {
        crate::bpf_maps::report_cell_of(ebpf, NAME)
    }
}

/// Which owner of the root affiliation the programs count for.
pub(crate) mod root {
    use anyhow::Result;
    use p11scope_ebpf_common::RootAffiliationControl;

    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("ROOT_CTL");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    pub(crate) fn install(ebpf: &mut Ebpf, control: RootAffiliationControl) -> Result<()> {
        super::install(ebpf, NAME, control)
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<RootAffiliationControl> {
        super::control(ebpf, NAME)
    }

    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    /// The control row for a report; `None` when the object has no such map.
    pub(crate) fn report_cell(ebpf: &Ebpf) -> Result<Option<RootAffiliationControl>> {
        crate::bpf_maps::report_cell_of(ebpf, NAME)
    }
}

/// Which ticket bank new image identities come from.
pub(crate) mod bank_select {
    use anyhow::Result;
    use p11scope_ebpf_common::ImageBankSelect;

    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("IMAGE_BANK_SELECT");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    pub(crate) fn install(ebpf: &mut Ebpf, control: ImageBankSelect) -> Result<()> {
        super::install(ebpf, NAME, control)
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<ImageBankSelect> {
        super::control(ebpf, NAME)
    }

    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }
}

/// The loader gate's control row; its rows and words belong to the gate.
pub(crate) mod loader_gate {
    use anyhow::Result;
    use p11scope_ebpf_common::LoaderGateControl;

    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};

    const NAME: Key = map_key!("LOADER_GATE_CTL");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    pub(crate) fn install(ebpf: &mut Ebpf, control: LoaderGateControl) -> Result<()> {
        super::install(ebpf, NAME, control)
    }

    pub(crate) fn control(ebpf: &Ebpf) -> Result<LoaderGateControl> {
        super::control(ebpf, NAME)
    }

    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }
}

/// The image identity of each task. Only the programs write it.
pub(crate) mod task_cookie {
    use std::os::fd::{AsFd as _, BorrowedFd};

    use aya::maps::Map;

    use crate::bpf_maps::Ebpf;
    use crate::bpf_maps::keys::{Key, map_key};

    const NAME: Key = map_key!("TASK_COOKIE");

    /// The cookie of the task a pidfd names. `None` when the object has no
    /// such map; ENOENT when the task has no cookie.
    pub(crate) fn of(ebpf: &Ebpf, pidfd: BorrowedFd<'_>) -> Option<std::io::Result<u64>> {
        let Some(Map::Unsupported(data)) = ebpf.map(NAME) else {
            return None;
        };
        let mut value = 0;
        let looked_up = crate::attach::pidfd_task_storage_lookup_with(
            data.fd().as_fd(),
            pidfd,
            &mut value,
            crate::attach::bpf_map_element_syscall,
        );
        Some(looked_up.map(|()| value))
    }
}
