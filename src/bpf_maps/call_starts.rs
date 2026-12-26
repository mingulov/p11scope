//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Calls in flight. The programs write both maps while they run; userspace
//! reads them, and writes OBJECT_START only to empty it once the programs
//! have stopped.

use aya::maps::HashMap;
use p11scope_ebpf_common::StartKey;

use crate::bpf_maps::Ebpf;
use crate::bpf_maps::keys::Key;

/// Whether any row of the map `name` names `slot`. A missing map or a failed
/// iteration reads as a match: finality needs proof, not absence of evidence.
fn any_row_names<V: aya::Pod>(ebpf: &Ebpf, name: Key, slot: u32) -> bool {
    let Some(map) = ebpf.map(name) else {
        return true;
    };
    let Ok(rows) = HashMap::<_, StartKey, V>::try_from(map) else {
        return true;
    };
    rows.iter()
        .any(|row| row.map_or(true, |(key, _)| key.slot == slot))
}

pub(crate) mod start {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};
    use p11scope_ebpf_common::CallStart;

    const NAME: Key = map_key!("START");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    /// Read only, for the map's geometry.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    /// Whether any START row names `slot`; see [`super::any_row_names`].
    pub(crate) fn rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
        super::any_row_names::<CallStart>(ebpf, NAME, slot)
    }
}

pub(crate) mod object_start {
    use crate::bpf_maps::keys::{Key, map_key};
    use crate::bpf_maps::{Ebpf, ReadMap};
    use anyhow::{Context as _, Result};
    use p11scope_ebpf_common::object_wire::ObjectStart;

    use crate::attach::{StopGate, scrub_named_map_after_quiescence};

    const NAME: Key = map_key!("OBJECT_START");
    /// The name, for messages and reports.
    pub(crate) const LABEL: &str = NAME.name();

    /// Read only, for the map's geometry.
    pub(crate) fn map(ebpf: &Ebpf) -> Option<ReadMap<'_>> {
        ebpf.map(NAME).map(ReadMap::from)
    }

    /// Whether any OBJECT_START row names `slot`; see
    /// [`super::any_row_names`]. The scan treats the values as opaque bytes.
    pub(crate) fn rows_name_slot(ebpf: &Ebpf, slot: u32) -> bool {
        super::any_row_names::<[u8; size_of::<ObjectStart>()]>(ebpf, NAME, slot)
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
        scrub_named_map_after_quiescence::<432>(map, gate, max_entries, NAME.name())
    }
}
