//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Instance tracking cells the programs and userspace share.

pub(crate) mod generation {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "INSTANCE_GEN";

    /// Mapped and raised by userspace, advanced by the programs.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod journal_marker {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "JOURNAL_MARKER_CTL";

    /// Absent from objects built without the marker.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}
