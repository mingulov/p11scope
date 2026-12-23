//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The identity iterator's scope, in its own loaded object.

pub(crate) mod words {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "scope_bitmap";

    /// Userspace writes; the iterator only reads.
    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}
