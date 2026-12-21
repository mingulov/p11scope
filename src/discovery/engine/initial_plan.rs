//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::manifest_fallback::*;
pub(super) use self::plan_discovery::*;
pub(super) use self::plan_rebuild::*;
pub(super) use self::view_scanning::*;

mod manifest_fallback;
mod plan_discovery;
mod plan_rebuild;
mod view_scanning;

/// Wrong-data B195: the stale-object fallback renumbers surviving
/// objects and remaps surfaces, getters and alias groups — but not
/// `selection_evidence` tables. A selection function that resolved
/// into the stale object keeps its numeric id, which now names a
/// different file, with no gap: hooks and attribution silently move.
#[cfg(test)]
mod wrongdata_b195_tests;
