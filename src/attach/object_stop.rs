//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Retire private object pointers only after the native STOP gate proves Q.

use super::stop_gate::StopGate;
use super::{map_metadata, read_map_metadata, validate_map_metadata};
use crate::bpf_maps::Ebpf;
use crate::bpf_maps::{Shape, Variant, map_key};
use anyhow::{Context as _, Result, bail};
use aya::maps::{HashMap, Map, MapType};

/// Maps the stop scrub empties after quiescence: (name, value bytes,
/// journal-only, own-max-entries). `OBJECT_START` scrubs on every
/// Detailed-family object against the START capacity; `EVIDENCE_START`
/// (v0.8.0 keymeta Task 2, spec §8.2) scrubs on journal objects
/// against its own (flag-dependent) capacity. The scrub below consumes
/// this table; the default suite pins it exactly.
pub(super) const STOP_SCRUB_TABLE: [(&str, usize, bool, bool); 2] = [
    (
        crate::bpf_maps::call_starts::object_start::LABEL,
        432,
        false,
        false,
    ),
    ("EVIDENCE_START", 32, true, true),
];

pub(super) fn scrub_after_quiescence(ebpf: &mut Ebpf, gate: &StopGate) -> Result<usize> {
    if !gate.quiescent() {
        bail!("OBJECT_START scrub requires proven native quiescence");
    }
    let start = Shape::from(
        crate::bpf_maps::call_starts::start::map(ebpf).context("START map for object scrub")?,
    );
    if start.variant() != Variant::HashMap {
        bail!("unexpected START map variant for object scrub");
    }
    let start_max = start
        .metadata(crate::bpf_maps::call_starts::start::LABEL)?
        .max_entries;
    let journal = ebpf.map(map_key!("JOURNAL_START")).is_some();
    let mut cleared = 0;
    for (name, width, journal_only, own_max) in STOP_SCRUB_TABLE {
        if journal_only && !journal {
            continue;
        }
        // The call map with an owner empties through it.
        if name == crate::bpf_maps::call_starts::object_start::LABEL {
            cleared += crate::bpf_maps::call_starts::object_start::clear_open_calls(
                ebpf, gate, start_max,
            )?;
            continue;
        }
        let map = match name {
            "EVIDENCE_START" => ebpf.map_mut(map_key!("EVIDENCE_START")),
            _ => bail!("no stop scrub for {name}"),
        };
        let map = map.with_context(|| format!("{name} map for stop scrub"))?;
        let max_entries = if own_max {
            match &*map {
                Map::HashMap(data) => read_map_metadata(name, data)?.max_entries,
                _ => bail!("unexpected {name} map variant for stop scrub"),
            }
        } else {
            start_max
        };
        cleared += match width {
            32 => scrub_named_map_after_quiescence::<32>(map, gate, max_entries, name)?,
            _ => bail!("unknown stop-scrub width for {name}"),
        };
    }
    Ok(cleared)
}

pub(crate) fn scrub_named_map_after_quiescence<const N: usize>(
    map: &mut Map,
    gate: &StopGate,
    max_entries: u32,
    name: &'static str,
) -> Result<usize> {
    if !gate.quiescent() {
        bail!("{name} scrub requires proven native quiescence");
    }
    let Map::HashMap(data) = &*map else {
        bail!("unexpected {name} map variant for stop scrub");
    };
    validate_map_metadata(
        name,
        data,
        map_metadata(MapType::Hash, 16, N as u32, max_entries, 0),
    )?;
    let mut table: HashMap<_, [u8; 16], [u8; N]> = HashMap::try_from(map)?;
    // Restart at the first key after removal. Deleting the iterator's current
    // key would make GET_NEXT_KEY restart too; Q prevents producer insertion,
    // and the actual capacity bounds both visits and total retirement work.
    for cleared in 0..max_entries {
        let Some(key) = table
            .keys()
            .next()
            .transpose()
            .with_context(|| format!("enumerating stopped {name}"))?
        else {
            return Ok(cleared as usize);
        };
        if !gate.quiescent() {
            bail!("{name} scrub lost native quiescence");
        }
        // BPF_EXIST forbids manufacturing an owner. Zero and verify before
        // removal so a failed delete leaves no private pointer/capacity bytes.
        table
            .insert(key, [0; N], 2)
            .with_context(|| format!("zeroing stopped {name}"))?;
        if table
            .get(&key, 0)
            .with_context(|| format!("reading stopped {name} zero"))?
            != [0; N]
        {
            bail!("stopped {name} zero readback differs");
        }
        table
            .remove(&key)
            .with_context(|| format!("removing stopped {name}"))?;
    }
    if table
        .keys()
        .next()
        .transpose()
        .with_context(|| format!("checking stopped {name} emptiness"))?
        .is_some()
    {
        bail!("{name} remains populated after its exact capacity bound");
    }
    Ok(max_entries as usize)
}

#[cfg(test)]
mod tests;
