//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::candidate_proof::*;
pub(super) use self::dropped_pass::*;
pub(super) use self::inventory_keys::*;
pub(crate) use self::stale_sweep::*;
#[cfg(test)]
pub(crate) use self::view_log_types::*;

impl Engine {}

#[cfg(test)]
impl Engine {}

#[cfg(test)]
mod tests;

mod admission;
mod admit_views;
mod candidate_checks;
mod candidate_proof;
mod dropped;
mod dropped_pass;
mod handles;
mod inventory_candidate;
mod inventory_keys;
mod live_candidate;
mod newcomer;
mod newcomer_gaps;
mod pending_candidate;
mod stale_sweep;
mod view_ids;
mod view_log_helpers;
mod view_log_types;
#[cfg(test)]
pub(super) use tests::candidate_sources_without_view;
