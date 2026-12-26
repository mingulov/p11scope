//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

/// One counter of the kernel: the entries of one process image into the
/// hooked functions of one file, as one loaded BPF object counts them. A
/// provider with functions in two files has two of them for one row. The row
/// counts entries, so a function of one file that calls into the other counts
/// in both, like a nested call within one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct CounterKey {
    pub(crate) image: DomainCookie,
    pub(crate) exec: u64,
    pub(crate) object: u32,
}

/// The growth of one counter on one edge in this publication, as
/// `(base, absolute)`. The edge gets the covered measure: overlaps merge and
/// a reading that is staged again adds nothing, so the sum is exact no
/// matter how many reads staged before the commit, also when their segments
/// are apart.
#[derive(Debug, Clone, Default)]
pub(super) struct DemotedGrowth {
    segments: Vec<(u64, u64)>,
}

impl DemotedGrowth {
    /// Takes one more segment and gives the calls that only it has.
    pub(super) fn add(&mut self, base: u64, absolute: u64) -> u64 {
        let before = self.total();
        self.segments.push((base, absolute));
        self.total() - before
    }

    /// The covered growth: the union measure of `(base, absolute)`.
    fn total(&self) -> u64 {
        let mut spans = self.segments.clone();
        spans.sort();
        let mut total = 0u64;
        let mut covered = 0u64;
        for (base, abs) in spans {
            if abs > covered {
                total = total.saturating_add(abs - base.max(covered));
                covered = covered.max(abs);
            }
        }
        total
    }
}

/// One budget refusal, carried structurally so the rendered gap names
/// the resource, its limit, and the requested occupancy — never a bare
/// sentence a reader must parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct BudgetRefusal {
    pub resource: &'static str,
    pub limit: usize,
    pub requested: usize,
}

/// The verdict class of one retained row. `Loss` rows are gaps;
/// `Note` rows render as notes; `Cleared` rows were notes whose
/// condition ended (a demoted member completed a scan) and render
/// nowhere. A later recording of the same row as a loss returns it to
/// `Loss`: a resolved delay that recurs is pending again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GapClass {
    Loss,
    Note(NoteKind),
    Cleared,
}

/// One explicit coverage gap: what is unknown and why. Never silent
/// absence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RegistryGap {
    pub caller: Option<CallerId>,
    pub module: Option<ModuleId>,
    pub pid: Option<u32>,
    pub subject: String,
    pub reason: String,
    /// `Some` exactly when the gap records a budget refusal.
    pub budget: Option<BudgetRefusal>,
    /// Exact call count this gap names, when it names one: set by the
    /// stop-loss family, the refused counts and the calls without key
    /// details; every other gap leaves it `None`.
    pub units: Option<u64>,
}

/// Named cap for cumulative per-edge entry counts. Addition saturates
/// and sets the edge's saturation flag — counts never wrap silently.
pub(crate) const MAX_EDGE_ENTRY_COUNT: u64 = u64::MAX;

/// What an instance semantic row reads while its reducer never
/// materialized and no call was observed: unknown, never an invented
/// state. Shared by the live presentation and the departed fold so
/// folded labels read exactly like live rows.
pub(crate) const INSTANCE_SEMANTIC_NO_CALLS: &str = "unknown (no calls observed)";

/// One instance semantic row's label: the reducer's own label when
/// state is materialized, else the no-call / no-evidence rendering
/// (naming whether any API return was observed). Shared by the view
/// builder and the departed fold so folded labels read exactly like
/// live rows.
pub(crate) fn instance_semantic_label(
    state: Option<&EdgeSemantics>,
    api_returns: Option<u64>,
) -> &'static str {
    match state {
        Some(state) => state.label(),
        None => {
            if api_returns.is_none() {
                INSTANCE_SEMANTIC_NO_CALLS
            } else {
                crate::semantics_edge::SEMANTIC_UNKNOWN_NO_EVIDENCE
            }
        }
    }
}

pub(super) fn with_key(mut reason: String, module: Option<ModuleId>, key: &ModuleKey) -> String {
    if module.is_none() {
        reason.push_str(&key.gap_suffix());
    }
    reason
}

owned_state! {
    /// Bounded refusal tombstones for retired caller IDs. Caller IDs are
    /// minted monotonically and never reused, so one inclusive range per
    /// contiguous retired run refuses every late mapping evidence exactly
    /// while a long capture keeps one entry per gap between retained
    /// callers (bounded by the caller budget), never one per retired row.
    #[derive(Debug, Default)]
    pub(crate) struct RetiredCallers {
        /// Inclusive `start -> end` retired ID runs.
        ranges: BTreeMap<u32, u32>,
        /// Late mapping evidence refused because its caller incarnation
        /// retired, even after its exact range tombstone took over from
        /// the per-caller entry (monotonic, saturating).
        late_mappings: u64,
    }
}

impl RetiredCallers {
    /// Mapping evidence arrived for a caller that had already retired.
    pub(super) fn note_late_mapping(&mut self) {
        self.late_mappings = self.late_mappings.saturating_add(1);
    }

    pub(super) fn late_mappings(&self) -> u64 {
        self.late_mappings
    }

    pub(super) fn contains(&self, id: CallerId) -> bool {
        self.ranges
            .range(..=id.0)
            .next_back()
            .is_some_and(|(_, end)| *end >= id.0)
    }

    pub(super) fn insert(&mut self, id: CallerId) {
        if self.contains(id) {
            return;
        }
        let id = id.0;
        let mut start = id;
        let mut end = id;
        if let Some((&before, &before_end)) = self.ranges.range(..id).next_back() {
            debug_assert!(before_end < id);
            if before_end.saturating_add(1) == id {
                start = before;
                self.ranges.remove(&before);
            }
        }
        if let Some(next) = id.checked_add(1)
            && let Some((&after, &after_end)) = self.ranges.range(next..).next()
            && after == next
        {
            end = after_end;
            self.ranges.remove(&after);
        }
        self.ranges.insert(start, end);
    }

    /// Structural rows (one per retired ID run), the memory lens value.
    pub(super) fn range_count(&self) -> usize {
        self.ranges.len()
    }
}
