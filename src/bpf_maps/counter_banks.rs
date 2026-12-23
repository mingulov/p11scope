//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The counter bank directory.

pub(crate) mod banks {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "COUNTER_BANKS";

    /// Userspace inserts and removes banks; the programs count into them.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}
