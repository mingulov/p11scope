//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! U0 presentation model: ONE owned snapshot reused for JSON and terminal
//! rendering (identities, lifecycle/presence states, totals, gaps).
//!
//! The JSON document (`p11scope/inventory/v1`) stays the versioned
//! contract; the pager snapshot and the dashboard render the SAME
//! [`Presentation`], never a divergent computation. Capture reads the
//! live coordinator once per pass into an immutable [`Presentation`];
//! every renderer below that point is a pure function of the snapshot.
//!
//! Dashboard vocabulary is the plan's exact wording (no synonyms):
//! presence `mapped | unloaded | process exited | unknown`; capture
//! `armed | scan only | refused | retired | coverage lost | watch ended`; activity
//! `recently observed | operation initialized / in flight | used
//! (recency unknown) | quiet | unknown (lossy) | not covered |
//! unknown`. Quiet is not unloaded; capture refusal is not application
//! inactivity; witnessed use is never quiet; an edge whose usage nothing
//! covers is neither quiet nor armed (Task 6 C2 review I3).
//! The mapping from registry state is documented on each enum and
//! pinned by tests. Per-edge usage coverage ([`UseCoverage`]) renders
//! through [`coverage_label`] in snapshots and dashboard frames and as
//! `entries.coverage` in JSON.

use crate::discovery::caller_registry::instance_input::{InstanceLifecycle, RegistryInstanceId};
use crate::discovery::caller_registry::{
    AdmissionChange, AdmissionState, BudgetRefusal, CallerId, CallerLifecycle, CallerRecord,
    CallerRegistry, EarlierCalls, ExeIdentity, ExeResolution, ImageAuthority,
    JointPublicationPending, LauncherAncestor, LauncherGap, LauncherOrigin, MappingState, ModuleId,
    ModuleLifecycle, ModuleRecord, NO_MAPPING_EDGE, ProcessSource, SEMANTIC_UNKNOWN, UnboundExe,
    UnboundExeGroup, UnboundExeGroupKey, UnboundPid, UnknownReason, UseCoverage,
    collapse_launcher_chain, module_init,
};
use crate::discovery::engine::inventory_coordinator::semantics::InventoryReloadDisclosure;
use crate::discovery::engine::inventory_coordinator::{InventoryCoordinator, PrearmReportRow};
use crate::render::escape_controls;
use crate::render::{UNKNOWN_EXECUTABLE, path_basename};
use crate::semantics_edge::resources::SemanticResourceSnapshot;
use crate::semantics_edge::{EdgeEvidence, EdgeSemantics, S1Occupancy};
use std::collections::BTreeMap;

#[path = "present/render_index.rs"]
mod render_index;

#[path = "present/coverage.rs"]
mod coverage;
#[path = "present/keys.rs"]
mod keys;
#[path = "present/rows.rs"]
mod rows;
#[path = "present/snapshot.rs"]
mod snapshot;
pub(crate) use render_index::{PresentationRenderIndex, SemanticChildren};

pub(crate) use self::coverage::*;
pub(crate) use self::keys::*;
pub(crate) use self::rows::*;
pub(crate) use self::snapshot::*;

/// The `--quiet` summary head: header, coverage, key operations, and every
/// application edge (or the absence line), without the `Details:` tail.
/// `--json`, `-o`, and the event log are unaffected. Production reaches
/// the same shape through [`render_snapshot`] under the run-scoped
/// switch; this direct entry is the tests' race-free handle.
#[cfg(test)]
pub(crate) fn render_snapshot_summary(presentation: &Presentation) -> String {
    render_snapshot_inner(presentation, true, crate::cli::TextVerbosity::Quiet)
}

#[cfg(test)]
#[path = "present_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "present_key_ops_tests.rs"]
mod inventory_present_key_ops_tests;

#[cfg(test)]
#[path = "present/reload_disclosure_privileged_tests.rs"]
pub(crate) mod reload_disclosure_privileged_tests;

#[path = "present/reload_disclosure.rs"]
pub(crate) mod reload_disclosure;
