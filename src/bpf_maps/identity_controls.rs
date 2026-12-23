//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The controls of thread ownership and image identity.

pub(crate) mod thread_owner {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "OWNER_CTL";

    /// Userspace writes the limit; the programs count in it.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}

pub(crate) mod cookie {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "COOKIE_CTL";

    /// Userspace writes the ticket policy; the programs spend tickets.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}
