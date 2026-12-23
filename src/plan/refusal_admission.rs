//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

use super::*;

/// A module's admission class, in admission order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum AdmissionClass {
    /// Named by the operator's `--manifest` or `--prearm-module`: attested,
    /// admitted first and under the named-scope rule. A file that the capture
    /// learned is not named by that alone.
    Operator,
    /// At least one table with publication evidence, and no closure-array
    /// excess of unresolved lookalikes. Observation authorization is independent
    /// of the permission to present ordinal names as API names.
    Corroborated,
    /// Only unresolved heuristic tables, at most [`MAX_TABLES_PER_OBJECT`].
    Heuristic,
    /// More than [`MAX_TABLES_PER_OBJECT`] *unresolved* lookalike tables in
    /// one object: a proxy's closure array (p11-kit decodes 64). A call
    /// through the proxy is seen at the real provider's own functions once
    /// that provider is attached, and the whole array (~6,656 endpoints)
    /// never fits, so it is decided last in every scope. A Detailed
    /// closure admits only its published tables when unnamed (Route A);
    /// an operator-named one keeps its reserve-capped leading-templates
    /// prefix (whole first when late-start) before published-only — the
    /// remote-client exception. Inventory/Counters/broad closures admit
    /// whole under their complete-union rule. Refused whole, or left
    /// awaiting publication, when none of those admit.
    ClosureArray,
}

impl AdmissionClass {
    pub(super) const fn leaves_reserve(self) -> bool {
        matches!(self, Self::Heuristic | Self::ClosureArray)
    }
}

/// One object's admission class and its distinct *unresolved* lookalike
/// count. Corroborated (interface-linked, live-return, manifest or
/// export-authorized) tables never count as lookalikes: a genuine
/// multi-table provider (NSS softokn) is corroborated however many tables
/// it publishes, while a proxy closure array (p11-kit) stays one however
/// few linked tables it keeps beside its templates. The count feeds the
/// shared-scope within-class order and the closure-array refusal message,
/// both of which are about lookalikes.
pub(super) fn admission_class(group: &[Discovered<'_>]) -> (AdmissionClass, usize) {
    let mut observations = BTreeMap::<TableKey, bool>::new();
    for (piece, module) in group.iter().enumerate() {
        let Some(evidence) = &module.scan_evidence else {
            continue;
        };
        for (index, table) in evidence.tables.iter().enumerate() {
            let authorized = table_observation_authorized(
                table,
                &table_evidence_score(
                    index,
                    evidence.tables,
                    evidence.interfaces,
                    &[],
                    &[],
                    &evidence.exports,
                ),
            );
            observations
                .entry(table_key(piece, index, table))
                .and_modify(|known| *known |= authorized)
                .or_insert(authorized);
        }
    }
    let unresolved = observations
        .values()
        .filter(|authorized| !**authorized)
        .count();
    let corroborated = observations.values().any(|authorized| *authorized);
    // A learned file that `--module` also names is still the operator's.
    let module_named = group.iter().any(|module| module.module_named);
    let named = group
        .iter()
        .any(|module| module.scan_evidence.is_none() && (!module.learned || module_named));
    // A learned file that no scan has read yet has only its proved exports.
    let exports_only = group.iter().all(|module| module.scan_evidence.is_none());
    let class = if named {
        AdmissionClass::Operator
    } else if unresolved > MAX_TABLES_PER_OBJECT {
        AdmissionClass::ClosureArray
    } else if corroborated || exports_only {
        AdmissionClass::Corroborated
    } else {
        AdmissionClass::Heuristic
    };
    (class, unresolved)
}

impl AdmissionClass {
    /// The catalog label for this class. `operator` never appears in a
    /// scan-only lowering (no manifests), but the mapping stays total so a
    /// future manifest-aware catalog cannot mislabel it.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Corroborated => "corroborated",
            Self::Heuristic => "heuristic",
            Self::ClosureArray => "closure_array",
        }
    }
}

/// Scan-evidence-only classification of one pinned object's reconciled
/// observations: the same [`lower_scanned`] + [`admission_class`] the merge
/// decides by, so the reported class is the deciding class, never a
/// reimplementation. Pure over its inputs — no attach, no history, no
/// budget — which is what makes it safe for `inspect --system` to call on
/// every catalog object. Returns the class label and the unresolved
/// lookalike count (meaningful for `closure_array`).
pub(crate) fn classify_scanned_object(modules: &[ReconciledModule]) -> (&'static str, usize) {
    let lowered: Vec<Discovered<'_>> = modules.iter().map(lower_scanned).collect();
    let (class, lookalikes) = admission_class(&lowered);
    (class.label(), lookalikes)
}

/// One module's view of the slot budget: the policy's capacity, or less for a
/// shared-scope module that must leave the reserve free. A check that adds
/// nothing always fits, so kept endpoints never fail it.
#[derive(Debug, Clone, Copy)]
pub(super) struct GroupBudget {
    pub(super) policy: AdmissionPolicy,
    pub(super) ceiling: usize,
}

impl GroupBudget {
    pub(super) fn checked_required(
        self,
        current: usize,
        additions: usize,
    ) -> Result<usize, String> {
        let required = self.policy.checked_required(current, additions)?;
        if additions > 0 && required > self.ceiling {
            return Err(format!(
                "attach plan requires {required} slots but only {} are open to this module",
                self.ceiling
            ));
        }
        Ok(required)
    }
}

/// One module's admission, decided before any module is built.
pub(super) enum AdmissionDecision {
    Admitted {
        admitted: BTreeSet<TableKey>,
        refused_growth: Option<BTreeSet<AttachKey>>,
        kept: BTreeSet<AttachKey>,
        /// Allocated slots once this module was admitted.
        allocated_slots: usize,
        /// Part 0: a closure array admitted as a leading-templates prefix
        /// (not whole) names its covered tables for the report.
        closure_prefix: Option<(usize, usize)>,
        /// An already-loaded unnamed closure admitted published-only
        /// names its covered tables when it spills unpublished
        /// templates: templates handed out before the capture started
        /// can still be called, so the spill is a partial gap, never
        /// silent.
        closure_published_partial: Option<(usize, usize)>,
        /// JK-22a: an ordinary provider admitted as a leading-tables
        /// prefix (not whole) names its attached endpoints beside its
        /// needed endpoints for the report.
        provider_prefix: Option<(usize, usize)>,
        /// Function-level partial: the admitted subset, or `None` for a
        /// whole- or prefix-admitted module. The build filters targets
        /// to this set when present.
        partial_keys: Option<BTreeSet<AttachKey>>,
        /// Function-level partial record: attached endpoints beside
        /// needed endpoints for the report.
        provider_partial: Option<(usize, usize)>,
    },
    Refused {
        skipped: Skipped,
        kind: RefusalKind,
    },
}

/// Names at most this many slot holders in a capacity refusal.
pub(super) const REFUSAL_HOLDERS_SHOWN: usize = 3;

/// `N are in use (A active, R retired[; held by …])`: retired slots stay
/// allocated for the capture lifetime until a cleared exact target reclaims
/// them, so "in use" alone overstated what live modules hold.
pub(super) fn slot_use(in_use: usize, retired: usize, holders: &[(&str, usize)]) -> String {
    let active = in_use.saturating_sub(retired);
    let mut text = format!("{in_use} are in use ({active} active, {retired} retired");
    if !holders.is_empty() {
        let shown: Vec<String> = holders
            .iter()
            .take(REFUSAL_HOLDERS_SHOWN)
            .map(|(path, count)| format!("{path} {count}"))
            .collect();
        text.push_str("; held by ");
        text.push_str(&shown.join(", "));
        let more = holders.len().saturating_sub(REFUSAL_HOLDERS_SHOWN);
        if more > 0 {
            let noun = if more == 1 { "module" } else { "modules" };
            text.push_str(&format!(", and {more} more {noun}"));
        }
    }
    text.push(')');
    text
}

/// Active endpoints by module path, largest first.
pub(super) fn slot_holders<'a>(
    holding: &BTreeMap<PinnedObjectId, usize>,
    paths: &BTreeMap<PinnedObjectId, &'a str>,
) -> Vec<(&'a str, usize)> {
    let mut holders: Vec<(&str, usize)> = holding
        .iter()
        .filter(|(_, count)| **count > 0)
        .filter_map(|(object, count)| paths.get(object).map(|path| (*path, *count)))
        .collect();
    holders.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    holders
}

/// A whole-module capacity refusal: the demand, the budget, what holds it,
/// and — in a shared scope — the reserve and how to aim the capture.
/// Provider refusals name every remedy valid in this command and scope;
/// closure-array refusals keep their specialized text (the gap line already
/// says where forwarded calls are counted).
pub(super) struct CapacityRefusal<'a> {
    pub(super) policy: AdmissionPolicy,
    pub(super) needed: usize,
    pub(super) capacity: usize,
    pub(super) in_use: usize,
    pub(super) retired: usize,
    pub(super) holders: Vec<(&'a str, usize)>,
    pub(super) reserve: Option<usize>,
    pub(super) closure_tables: Option<usize>,
    pub(super) aim_hint: bool,
    pub(super) naming_hint: bool,
    pub(super) counter_hint: bool,
    /// A Detailed closure array limited to its published tables, with none
    /// published: not refused for capacity, so no demand is stated.
    pub(super) unpublished: bool,
    /// Task 1.6 broad admission lifts even a Detailed closure back to the
    /// complete-union whole rule, so the note states whole admission.
    pub(super) broad_admit: bool,
}

impl CapacityRefusal<'_> {
    pub(super) fn reason(&self) -> String {
        let note = closure_array_note(self.policy, self.broad_admit);
        if self.unpublished {
            let mut reason = format!(
                "a proxy closure array in a detailed capture attaches only its published \
                 tables, and none of its {} lookalike function tables {CLOSURE_UNPUBLISHED}, \
                 so calls through it are not counted {note}; the providers it \
                 forwards to attach when they load",
                self.closure_tables.unwrap_or_default()
            );
            // Unnamed only: an operator-named closure was already named.
            if self.naming_hint {
                reason.push_str(
                    "; naming it with --module <path> attaches its leading-templates prefix \
                     but narrows discovery to the named modules, so a provider it forwards to \
                     is captured only when also named",
                );
            }
            return reason;
        }
        let mut reason = format!(
            "module needs {} more; only {} {} are available; {}",
            self.needed,
            self.capacity,
            self.policy.capacity_subject(),
            slot_use(self.in_use, self.retired, &self.holders)
        );
        if let Some(reserve) = self.reserve {
            reason.push_str(&format!(
                "; {reserve} are reserved for providers with a corroborated function table"
            ));
        }
        reason.push_str(" - refusing to attach a prefix");
        if let Some(tables) = self.closure_tables {
            reason.push_str(&format!(
                " of its {tables} lookalike function tables {note}"
            ));
        }
        if self.closure_tables.is_none() {
            reason.push_str("; to capture one provider, name it with --module <path>");
            reason.push_str(
                "; to free slots, exclude an unneeded module with --exclude-module <name>",
            );
            if self.counter_hint {
                reason.push_str(
                    "; to count every endpoint in this metrics capture, re-run with \
                     --counter-mode counts",
                );
            }
        } else if self.aim_hint {
            reason.push_str("; to capture one provider, name it with --module <path>");
        } else if self.naming_hint {
            reason.push_str(
                "; to capture its leading-templates prefix, name it with --module <path>",
            );
        }
        reason
    }
}
