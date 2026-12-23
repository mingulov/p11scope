//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The two event rings the programs produce into.

pub(crate) mod events {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "EVENTS";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Call records.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod discovery {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "DISCOVERY";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Loader and process records.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}
