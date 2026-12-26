//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator/admission.rs

use super::*;

/// Terminal gap subject for callers that exited without semantic
/// admission: discovery mapped a provider for them, but no semantic
/// instance was ever registered, so none of their pre-admission calls
/// could join. Pinned verbatim by the semantics tests.
pub(crate) const CALLERS_NEVER_ADMITTED_SUBJECT: &str = "callers never admitted";

/// Terminal gap subject for callers that were admitted but exited
/// with zero joined calls: an instance was registered, yet none of
/// their calls ever joined, so no row can name them. The companion
/// to [`CALLERS_NEVER_ADMITTED_SUBJECT`]: together the two terminal
/// counts cover every retired subset caller that contributed no
/// row. Pinned verbatim by the semantics tests.
pub(crate) const ADMITTED_CALLERS_WITHOUT_JOINS_SUBJECT: &str =
    "admitted callers with no joined calls";

/// Terminal gap subject for callers whose semantic admission was
/// refused for cause: discovery mapped a provider for them, but an
/// instance registration refused (identity, capacity, ...), so none
/// of their calls could join. The companion that keeps
/// [`CALLERS_NEVER_ADMITTED_SUBJECT`] a pure timing count: refused
/// callers count here, never as exited-before-admission. Pinned
/// verbatim by the semantics tests.
pub(crate) const CALLERS_REFUSED_ADMISSION_SUBJECT: &str = "callers refused admission";

/// Terminal wording for the never-admitted caller count: `missed`
/// retired callers held a provider edge but no semantic instance was
/// ever registered for them, so their pre-admission calls shed instead
/// of joining. The shed calls themselves are counted beside the rows
/// (unrouted gaps and not-attributed tallies), never guessed per key.
/// Pinned verbatim by the semantics tests.
pub(crate) fn callers_never_admitted_reason(missed: u64) -> String {
    format!(
        "{missed} caller(s) with provider edges ended, or started another program, \
         before semantic admission; \
         their pre-admission calls shed instead of joining (counted under \
         semantic-calls-unrouted and not-attributed)"
    )
}

/// Terminal wording for the refused-admission count: `refused`
/// retired callers held a provider edge but an instance registration
/// refused for cause, so no instance was ever registered for them and
/// their calls shed instead of joining. The shed calls themselves are
/// counted beside the rows (unrouted gaps and not-attributed tallies),
/// never guessed per key. Pinned verbatim by the semantics tests.
pub(crate) fn callers_refused_admission_reason(refused: u64) -> String {
    format!(
        "{refused} caller(s) with provider edges were refused semantic admission; \
         their registrations were refused, so their calls shed instead of joining (counted under \
         semantic-calls-unrouted and not-attributed)"
    )
}

/// Terminal wording for the admitted-without-joins count: `missed`
/// retired callers held a subset instance yet exited with zero
/// joined calls, so no row can name them. The unjoined calls stay
/// counted beside the rows, never guessed per key. Pinned verbatim
/// by the semantics tests.
pub(crate) fn admitted_without_joins_reason(missed: u64) -> String {
    format!(
        "{missed} admitted caller(s) ended, or started another program, with zero \
         joined calls; \
         none of their calls joined (counted under \
         semantic-calls-unrouted and not-attributed)"
    )
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// One folded caller's Joint-terminal contributions, from the
    /// subset flags its member traversal derived: whether a folded
    /// edge named a seated-subset module and whether a folded instance
    /// did. Each flag derives per folded member inside the charged
    /// traversal, so no separate module scan runs here. Evaluated
    /// under the seated subset exactly like the terminal evaluates
    /// live rows.
    pub(in super::super) fn note_folded_terminal_contribution(
        &mut self,
        subset_edge: bool,
        subset_instanced: bool,
        refused_mark: bool,
        joined: bool,
        seated: bool,
    ) {
        if !seated {
            return;
        }
        if subset_edge && !subset_instanced && !refused_mark {
            self.admission.folded_missed = self.admission.folded_missed.saturating_add(1);
        }
        if subset_edge && !subset_instanced && refused_mark {
            self.admission.folded_refused = self.admission.folded_refused.saturating_add(1);
        }
        if subset_instanced && !joined {
            self.admission.folded_without_joins =
                self.admission.folded_without_joins.saturating_add(1);
        }
    }

    /// Terminal aggregate for callers the semantic lane never
    /// admitted: retired records holding an edge to a subset module
    /// with no registered instance on any subset module. An instance
    /// on another module does not exclude: the caller was never
    /// admitted to the observed provider set. Callers with a refused
    /// registration count under the refused-admission companion
    /// instead, so this stays a pure timing count of callers that
    /// exited before admission. Their pre-admission calls shed
    /// instead of joining, so this counts the missed callers the
    /// per-key view cannot name; the shed calls themselves stay
    /// counted beside the rows. Computed from
    /// stop-time records (a repeated terminal call stays silent). No
    /// completed-scan guard: a zero-pass run holds no records, so the
    /// missed count is structurally zero and the call stays silent.
    /// True when anything staged, so the tail can publish it.
    pub(crate) fn note_callers_never_admitted(&mut self, lane: &AttestedSemanticLane) -> bool {
        if self.admission.reported_never_admitted {
            return false;
        }
        self.admission.reported_never_admitted = true;
        let subset_modules = self
            .subset_module_ids(lane.subset(), || false)
            .expect("a never-abort scan completes");
        if subset_modules.is_empty() {
            return false;
        }
        let subset_instanced: BTreeSet<CallerId> = self
            .registry
            .instances()
            .filter(|record| subset_modules.contains(&record.module))
            .map(|record| record.caller)
            .collect();
        let mut missed = 0u64;
        for record in self.adapter.records().filter(|record| record.retired) {
            if subset_instanced.contains(&record.id) {
                continue;
            }
            if self.registry.registration_refused(record.id) {
                continue;
            }
            if self
                .registry
                .edges_of(record.id)
                .any(|edge| subset_modules.contains(&edge.module))
            {
                missed = missed.saturating_add(1);
            }
        }
        // Folded callers left the adapter records above; their carried
        // contributions (evaluated under this same subset at the fold)
        // join the live rows so the total stays exact.
        missed = missed.saturating_add(self.admission.folded_missed);
        if missed == 0 {
            return false;
        }
        self.note_scope_gap(
            CALLERS_NEVER_ADMITTED_SUBJECT.into(),
            callers_never_admitted_reason(missed),
        );
        true
    }

    /// Terminal aggregate for callers the semantic lane admitted but
    /// whose calls never joined: retired records holding a subset
    /// instance with zero joined calls on every instance anywhere
    /// (`api_returns` counts every applied call, so None or zero
    /// means nothing joined). The subset instance proves subset
    /// contact, so no edge check applies; the join check stays
    /// global so the published "zero joined calls" holds
    /// literally. Together with
    /// [`Self::note_callers_never_admitted`] this covers every
    /// retired subset caller that contributed no row anywhere.
    /// Computed from stop-time records (a repeated terminal call
    /// stays silent), with the same structural zero-pass silence.
    /// True when anything staged, so the tail can publish it.
    pub(crate) fn note_admitted_callers_without_joins(
        &mut self,
        lane: &AttestedSemanticLane,
    ) -> bool {
        if self.admission.reported_without_joins {
            return false;
        }
        self.admission.reported_without_joins = true;
        let subset_modules = self
            .subset_module_ids(lane.subset(), || false)
            .expect("a never-abort scan completes");
        if subset_modules.is_empty() {
            return false;
        }
        let mut subset_instanced: BTreeSet<CallerId> = BTreeSet::new();
        let mut joined: BTreeSet<CallerId> = BTreeSet::new();
        for row in self.registry.instance_semantic_edges() {
            if row.api_returns.unwrap_or(0) > 0 {
                joined.insert(row.caller);
            }
            if subset_modules.contains(&row.module) {
                subset_instanced.insert(row.caller);
            }
        }
        let mut missed = 0u64;
        for record in self.adapter.records().filter(|record| record.retired) {
            if !subset_instanced.contains(&record.id) || joined.contains(&record.id) {
                continue;
            }
            missed = missed.saturating_add(1);
        }
        missed = missed.saturating_add(self.admission.folded_without_joins);
        if missed == 0 {
            return false;
        }
        self.note_scope_gap(
            ADMITTED_CALLERS_WITHOUT_JOINS_SUBJECT.into(),
            admitted_without_joins_reason(missed),
        );
        true
    }

    /// Terminal aggregate for callers refused semantic admission:
    /// retired records holding an edge to a subset module with no
    /// registered instance on any subset module and at least one
    /// refused registration. The refused companion of
    /// [`Self::note_callers_never_admitted`]: together they partition
    /// every retired subset-edged uninstanced caller into refused
    /// for cause versus exited before admission. Computed from
    /// stop-time records (a repeated terminal call stays silent),
    /// with the same structural zero-pass silence. True when anything
    /// staged, so the tail can publish it.
    pub(crate) fn note_callers_refused_admission(&mut self, lane: &AttestedSemanticLane) -> bool {
        if self.admission.reported_refused {
            return false;
        }
        self.admission.reported_refused = true;
        let subset_modules = self
            .subset_module_ids(lane.subset(), || false)
            .expect("a never-abort scan completes");
        if subset_modules.is_empty() {
            return false;
        }
        let subset_instanced: BTreeSet<CallerId> = self
            .registry
            .instances()
            .filter(|record| subset_modules.contains(&record.module))
            .map(|record| record.caller)
            .collect();
        let mut refused = 0u64;
        for record in self.adapter.records().filter(|record| record.retired) {
            if subset_instanced.contains(&record.id) {
                continue;
            }
            if !self.registry.registration_refused(record.id) {
                continue;
            }
            if self
                .registry
                .edges_of(record.id)
                .any(|edge| subset_modules.contains(&edge.module))
            {
                refused = refused.saturating_add(1);
            }
        }
        refused = refused.saturating_add(self.admission.folded_refused);
        if refused == 0 {
            return false;
        }
        self.note_scope_gap(
            CALLERS_REFUSED_ADMISSION_SUBJECT.into(),
            callers_refused_admission_reason(refused),
        );
        true
    }

    /// Modules of the seated lane subset (mirrors the terminal
    /// computation): provider modules the subset's required objects
    /// prove. Shared by the terminal counts and the fold's carried
    /// contributions so both judge the same set. Counts every
    /// examined module through `unit` and aborts (`None`) when it
    /// asks; the scan is pure, so the caller retries.
    pub(in super::super) fn subset_module_ids(
        &self,
        subset: &AttestedSubset,
        mut unit: impl FnMut() -> bool,
    ) -> Option<BTreeSet<ModuleId>> {
        let required = subset.required();
        if required.is_empty() {
            return Some(BTreeSet::new());
        }
        let mut ids = BTreeSet::new();
        for module in self.registry.modules() {
            if required
                .keys()
                .any(|object| subset.proves_provider_module(*object, &module.key))
            {
                ids.insert(module.id);
            }
            if unit() {
                return None;
            }
        }
        Some(ids)
    }
}

#[cfg(test)]
mod wording_tests {
    use super::*;

    /// A retired caller may have run another program instead of exiting.
    #[test]
    fn a_retired_caller_is_not_said_to_have_exited() {
        for (line, start) in [
            (
                callers_never_admitted_reason(2),
                "2 caller(s) with provider edges ended, or started another program, before \
                 semantic admission; ",
            ),
            (
                admitted_without_joins_reason(3),
                "3 admitted caller(s) ended, or started another program, with zero joined calls; ",
            ),
        ] {
            assert!(line.starts_with(start), "{line}");
        }
    }
}
