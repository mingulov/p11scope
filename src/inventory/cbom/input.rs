//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! What the CBOM takes from a saved inventory or profile. The reading itself,
//! its limits and what it refuses are `inventory::saved_report`'s.

use anyhow::Result;
use std::fs::File;
use std::path::Path;

#[cfg(test)]
use crate::inventory::saved_report::{InputLimits, parse_report_with_limits};
use crate::inventory::saved_report::{SavedReport, read_report};

#[path = "input/model.rs"]
mod model;
pub(in crate::inventory_cbom) use model::*;
#[path = "input/values.rs"]
mod values;
use values::add_dependency;
pub(in crate::inventory_cbom) use values::join_bounded;
#[path = "input/project_inventory.rs"]
mod project_inventory;
#[path = "input/project_profile.rs"]
mod project_profile;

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
    let report = read_report(path)?;
    Ok(LoadedInput {
        projection: project(&report.content),
        source: report.source,
    })
}

fn project(report: &SavedReport) -> Projection {
    match report {
        SavedReport::Inventory(saved) => project_inventory::project_inventory(saved),
        SavedReport::Profile(saved) => project_profile::project_profile(saved),
    }
}

#[cfg(test)]
pub(super) fn parse_input(bytes: &[u8]) -> Result<Projection> {
    parse_input_with_limits(bytes, InputLimits::default())
}

#[cfg(test)]
pub(super) fn parse_input_with_limits(bytes: &[u8], limits: InputLimits) -> Result<Projection> {
    parse_report_with_limits(bytes, limits).map(|report| project(&report))
}
