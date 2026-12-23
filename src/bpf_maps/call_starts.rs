//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Calls in flight. The programs write both maps while they run; userspace
//! reads them, and writes OBJECT_START only to empty it once the programs
//! have stopped.

pub(crate) mod start {
    use aya::Ebpf;
    use aya::maps::{HashMap, Map};
    use p11scope_ebpf_common::{CallStart, StartKey};

    const NAME: &str = "START";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Read only, for the map's geometry.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    /// Whether any START row names `slot`. Map or iteration failures read
    /// as a match: finality needs proof, not absence of evidence.
    pub(crate) fn rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
        let map = match ebpf.map(NAME) {
            Some(map) => map,
            None => return true,
        };
        let starts: HashMap<_, StartKey, CallStart> = match HashMap::try_from(map) {
            Ok(starts) => starts,
            Err(_) => return true,
        };
        starts.iter().any(|entry| match entry {
            Ok((key, _)) => key.slot == slot,
            Err(_) => true,
        })
    }
}

pub(crate) mod object_start {
    use anyhow::{Context as _, Result};
    use aya::Ebpf;
    use aya::maps::{HashMap, Map};
    use p11scope_ebpf_common::StartKey;
    use p11scope_ebpf_common::object_wire::ObjectStart;

    use crate::attach::{StopGate, scrub_named_map_after_quiescence};

    const NAME: &str = "OBJECT_START";
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME;

    /// Read only, for the map's geometry.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<&Map> {
        ebpf.map(NAME)
    }

    /// Whether any OBJECT_START row names `slot`. Values are opaque bytes
    /// to the scan; failures read as a match, as for START.
    pub(crate) fn rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
        let map = match ebpf.map(NAME) {
            Some(map) => map,
            None => return true,
        };
        let starts: HashMap<_, StartKey, [u8; size_of::<ObjectStart>()]> =
            match HashMap::try_from(map) {
                Ok(starts) => starts,
                Err(_) => return true,
            };
        starts.iter().any(|entry| match entry {
            Ok((key, _)) => key.slot == slot,
            Err(_) => true,
        })
    }

    /// Removes the rows of calls still open when the programs stopped; the
    /// gate must prove they have. Returns how many were removed.
    pub(crate) fn clear_open_calls(
        ebpf: &mut Ebpf,
        gate: &StopGate,
        max_entries: u32,
    ) -> Result<usize> {
        let map = ebpf
            .map_mut(NAME)
            .with_context(|| format!("{NAME} map for stop scrub"))?;
        scrub_named_map_after_quiescence::<432>(map, gate, max_entries, NAME)
    }
}
