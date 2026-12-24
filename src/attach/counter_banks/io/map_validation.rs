//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/counter_banks/io.rs

use super::*;
use crate::bpf_maps::{Shape, Variant};

pub(in crate::attach::counter_banks) fn map_data(
    map: &Map,
    cause: BankShapeCause,
) -> Result<&MapData, BankRefusal> {
    match map {
        Map::HashOfMaps(data)
        | Map::Array(data)
        | Map::HashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data) => Ok(data),
        _ => Err(BankRefusal::Shape(cause)),
    }
}

/// [`map_data`] for a map of the loaded object: what it looks like, no more.
pub(in crate::attach::counter_banks) fn bank_shape<'a>(
    ebpf: &'a Ebpf,
    name: &str,
    cause: BankShapeCause,
) -> Result<Shape<'a>, BankRefusal> {
    let map = ebpf.shape(name).ok_or(BankRefusal::Shape(cause))?;
    match map.variant() {
        Variant::HashOfMaps
        | Variant::Array
        | Variant::HashMap
        | Variant::PerCpuArray
        | Variant::PerCpuHashMap => Ok(map),
        _ => Err(BankRefusal::Shape(cause)),
    }
}

pub(in crate::attach::counter_banks) fn exact_map(
    ebpf: &Ebpf,
    name: &str,
    kind: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
) -> Result<(), BankRefusal> {
    let cause = profile_map_cause(name);
    let actual = bank_shape(ebpf, name, cause)?
        .metadata(name)
        .map_err(|_| BankRefusal::Shape(cause))?;
    crate::attach::compare_map_metadata(
        name,
        actual,
        crate::attach::map_metadata(kind, key, value, entries, flags),
    )
    .map_err(|_| BankRefusal::Shape(cause))
}

pub(in crate::attach::counter_banks) fn exact_map_metadata(
    map: &Map,
    kind: MapType,
    key: u32,
    value: u32,
    entries: u32,
    flags: u32,
    cause: BankShapeCause,
) -> Result<(), BankRefusal> {
    let actual = crate::attach::read_map_metadata("retained counter bank", map_data(map, cause)?)
        .map_err(|_| BankRefusal::Native)?;
    crate::attach::compare_map_metadata(
        "retained counter bank",
        actual,
        crate::attach::map_metadata(kind, key, value, entries, flags),
    )
    .map_err(|_| BankRefusal::Shape(cause))
}

pub(in crate::attach::counter_banks) fn validate_maps(
    ebpf: &Ebpf,
    geometry: BankGeometry,
) -> Result<(), BankRefusal> {
    validate_maps_for(geometry, |name| {
        let cause = profile_map_cause(name);
        bank_shape(ebpf, name, cause)?
            .metadata(name)
            .map_err(|_| BankRefusal::Shape(cause))
    })
}

#[cfg(test)]
pub(in crate::attach::counter_banks) fn validate_maps_with(
    metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
) -> Result<(), BankRefusal> {
    validate_maps_for(BankGeometry::legacy(), metadata)
}

pub(in crate::attach::counter_banks) fn profile_maps(
    geometry: BankGeometry,
) -> &'static [(&'static str, crate::attach::ExactMapMetadata)] {
    if geometry.is_legacy() {
        &FORMAT1_MAPS
    } else {
        &FORMAT2_MAPS
    }
}

/// The shape cause for a profile-map check, by map name. The
/// name-parameterized validation funnels (live, binding and object-parse)
/// share these per-map causes; the map identity is the diagnostic payload.
pub(in crate::attach::counter_banks) fn profile_map_cause(name: &str) -> BankShapeCause {
    match name {
        "COUNTER_BANKS" => BankShapeCause::BanksOuterShape,
        "COUNTER_BANK_META" => BankShapeCause::MetaShape,
        "COUNTER_BANK_COMMIT" => BankShapeCause::CommitShape,
        "COUNTER_BANK_FAULT" => BankShapeCause::FaultShape,
        "COUNTER_HEALTH" => BankShapeCause::HealthShape,
        "STATS" => BankShapeCause::StatsShape,
        "RV_COUNTS" => BankShapeCause::RvShape,
        "START" => BankShapeCause::StartShape,
        "SLOT_FILE" => BankShapeCause::SlotFileShape,
        _ => BankShapeCause::UnknownMapShape,
    }
}

pub(in crate::attach::counter_banks) fn validate_maps_for(
    geometry: BankGeometry,
    mut metadata: impl FnMut(&str) -> Result<crate::attach::ExactMapMetadata, BankRefusal>,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    for &(name, expected) in profile_maps(geometry) {
        crate::attach::compare_map_metadata(name, metadata(name)?, expected)
            .map_err(|_| BankRefusal::Shape(profile_map_cause(name)))?;
    }
    Ok(())
}

pub(in crate::attach::counter_banks) const FORMAT1_MAPS: [(&str, crate::attach::ExactMapMetadata);
    8] = [
    (
        "COUNTER_BANKS",
        crate::attach::map_metadata(MapType::HashOfMaps, 4, 4, 2, 128),
    ),
    (
        "COUNTER_BANK_META",
        crate::attach::map_metadata(MapType::Hash, 4, 24, 2, 128),
    ),
    (
        "COUNTER_BANK_COMMIT",
        crate::attach::map_metadata(MapType::Hash, 8, 16, 2, 128),
    ),
    (
        "COUNTER_BANK_FAULT",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 1, 0),
    ),
    (
        "COUNTER_HEALTH",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 2, 0),
    ),
    (
        "STATS",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 24, 512, 0),
    ),
    (
        "RV_COUNTS",
        crate::attach::map_metadata(MapType::PerCpuHash, 16, 8, 4096, 0),
    ),
    (
        "START",
        crate::attach::map_metadata(
            MapType::Hash,
            16,
            size_of::<p11scope_ebpf_common::CallStart>() as u32,
            16384,
            0,
        ),
    ),
];

pub(in crate::attach::counter_banks) const FORMAT2_MAPS: [(&str, crate::attach::ExactMapMetadata);
    9] = [
    (
        "COUNTER_BANKS",
        crate::attach::map_metadata(MapType::HashOfMaps, 4, 4, 16, 128),
    ),
    (
        "COUNTER_BANK_META",
        crate::attach::map_metadata(MapType::Hash, 4, 32, 8192, 128),
    ),
    (
        "COUNTER_BANK_COMMIT",
        crate::attach::map_metadata(MapType::Hash, 8, 16, 8192, 128),
    ),
    (
        "COUNTER_BANK_FAULT",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 1, 0),
    ),
    (
        "COUNTER_HEALTH",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 8, 2, 0),
    ),
    (
        "STATS",
        crate::attach::map_metadata(MapType::PerCpuArray, 4, 24, 512, 0),
    ),
    (
        "RV_COUNTS",
        crate::attach::map_metadata(MapType::PerCpuHash, 16, 8, 65536, 0),
    ),
    (
        "START",
        crate::attach::map_metadata(MapType::Hash, 16, 288, 16384, 0),
    ),
    (
        "SLOT_FILE",
        crate::attach::map_metadata(MapType::Array, 4, 4, 8192, 128),
    ),
];

#[cfg(test)]
pub(in crate::attach::counter_banks) fn validate_format1_object_maps<'a>(
    map: impl FnMut(&str) -> Option<&'a aya_obj::Map>,
) -> Result<(), BankRefusal> {
    validate_object_maps(BankGeometry::legacy(), map)
}

pub(in crate::attach::counter_banks) fn validate_object_maps<'a>(
    geometry: BankGeometry,
    mut map: impl FnMut(&str) -> Option<&'a aya_obj::Map>,
) -> Result<(), BankRefusal> {
    geometry.validate()?;
    for &(name, expected) in profile_maps(geometry) {
        let actual = map(name).ok_or(BankRefusal::Shape(profile_map_cause(name)))?;
        if (
            actual.map_type(),
            actual.key_size(),
            actual.value_size(),
            actual.max_entries(),
            actual.map_flags(),
        ) != (
            expected.map_type as u32,
            expected.key_size,
            expected.value_size,
            expected.max_entries,
            expected.flags,
        ) {
            return Err(BankRefusal::Shape(profile_map_cause(name)));
        }
    }
    let inner = map("COUNTER_BANKS")
        .and_then(aya_obj::Map::inner)
        .ok_or(BankRefusal::Shape(BankShapeCause::InnerTemplateMissing))?;
    if (
        inner.map_type(),
        inner.key_size(),
        inner.value_size(),
        inner.max_entries(),
        inner.map_flags(),
    ) != (
        6,
        4,
        geometry.mode().stats_bytes() as u32,
        geometry.cells,
        0,
    ) || inner.inner().is_some()
    {
        return Err(BankRefusal::Shape(BankShapeCause::InnerTemplateShape));
    }
    Ok(())
}
