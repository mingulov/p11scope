//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The process filter and its birth witness.

pub(crate) mod pids {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "PID_FILTER";

    /// Written at scope publication; the programs only read.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}

pub(crate) mod starts {
    use aya::{Ebpf, maps::Map};

    const NAME: &str = "PID_START_TICK";

    /// Absent from objects built without the witness.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    pub(crate) fn map_mut(ebpf: &mut Ebpf) -> Option<&mut Map> {
        ebpf.map_mut(NAME)
    }
}
