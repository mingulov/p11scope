//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls in flight. The programs write both maps.

pub(crate) mod start {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "START";

    /// One row per call in flight.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod object_start {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "OBJECT_START";

    /// The object rows beside START.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}
