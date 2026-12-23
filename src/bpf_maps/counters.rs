//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Kernel counters that userspace only reads.

pub(crate) mod discovery {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "COUNTERS";

    /// Discovery losses and activity.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod evidence {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "EVIDENCE";

    /// Capture gaps.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod produced {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "PRODUCED";

    /// Records submitted to each ring.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod slot_stats {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "STATS";

    /// Per-slot call statistics.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}

pub(crate) mod usage {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "USAGE";

    /// Inventory usage rows.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }
}
