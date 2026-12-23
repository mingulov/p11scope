//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Scope and capture flags.

pub(crate) mod flags {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "CONFIG";

    /// Userspace writes at load; the programs only read.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}
