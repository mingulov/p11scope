//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded CBOM input: one saved inventory or profile document.
//!
//! The byte, depth, string and node bounds are exactly the offline
//! `inventory diff` reader's; unknown additive input is bounded and
//! ignored, never copied through. Malformed rows degrade to counted,
//! named unknowns; only a missing or unsupported top-level schema
//! fails the conversion.

use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;

#[cfg(test)]
use crate::inventory_diff::input::parse_bounded_value;
use crate::inventory_diff::input::{InputLimits, read_bounded_value};
use crate::mechanism_names::mechanism_name;

#[path = "input/model.rs"]
mod model;
pub(in crate::inventory_cbom) use model::*;
#[path = "input/values.rs"]
mod values;
pub(in crate::inventory_cbom) use values::*;
#[path = "input/inventory_document.rs"]
mod inventory_document;
use inventory_document::*;
#[path = "input/profile_document.rs"]
mod profile_document;
use profile_document::*;

pub(super) const SCHEMA_INVENTORY_V1: &str = "p11scope/inventory/v1";
pub(super) const SCHEMA_PROFILE_V3: &str = "p11scope/observed-profile/v3";
pub(super) const SCHEMA_PROFILE_V2: &str = "p11scope/observed-profile/v2";
pub(super) const SCHEMA_PROFILE_V3_METRICS: &str = "p11scope/observed-profile/v3-metrics";

/// Joined display lists keep this many entries before a `+N more` tail;
/// counts stay exact either way.
pub(super) const JOIN_LIMIT: usize = 32;
/// Text views name this many applications/providers before a `+N more` line.
pub(super) const TEXT_LIST_LIMIT: usize = 8;

pub(super) struct LoadedInput {
    pub projection: Projection,
    pub source: File,
}

pub(super) fn read_input(path: &Path) -> Result<LoadedInput> {
    let limits = InputLimits::default();
    let (value, source) = read_bounded_value(path, limits)?;
    let projection = convert_value(&value, limits)?;
    Ok(LoadedInput { projection, source })
}

#[cfg(test)]
pub(super) fn parse_input(bytes: &[u8]) -> Result<Projection> {
    let limits = InputLimits::default();
    let value = parse_bounded_value(bytes, limits)?;
    convert_value(&value, limits)
}

#[cfg(test)]
pub(super) fn parse_input_with_limits(bytes: &[u8], limits: InputLimits) -> Result<Projection> {
    let value = parse_bounded_value(bytes, limits)?;
    convert_value(&value, limits)
}
