//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::publication::*;
pub(super) use self::selection_names::*;
pub(super) use self::table_reads::*;

mod coverage;
mod lowering;
mod publication;
mod selection_names;
mod table_reads;

pub(super) struct SelectionState {
    pub(super) next_selection_binding_id: Option<u64>,
    pub(super) selection_bindings: BTreeMap<u64, SelectionBindingFact>,
    pub(super) selection_claims: BTreeMap<SelectionClaimKey, SelectionClaim>,
    pub(super) selection_tables: BTreeMap<SelectionTableKey, SelectionTableFact>,
    /// Task 1.6 experiment: broad admission. Set once from
    /// `P11SCOPE_BROAD_ADMIT=1` in `discover_plan` (production) or directly
    /// by broad tests; `false` preserves selected admission everywhere.
    pub(super) broad_admit: bool,
    /// Metrics captures without an explicit `--counter-mode` name that
    /// remedy in provider-refusal reasons. Set once from the capture args
    /// in `discover_plan`; every live rebuild keeps it.
    pub(super) counter_hint: bool,
}
