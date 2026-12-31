//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inspect_system/assemble.rs

use super::*;
use crate::discovery::scan_pass::{Libraries, MappedFiles, MapsSeen};

/// What C1b concluded for the unselected members, plus the objects whose
/// sweep matching was refused or dropped (their gaps).
pub(in crate::inspect_system) struct Attributed {
    pub(in crate::inspect_system) attribution: SweepAttribution,
    pub(in crate::inspect_system) refused: Vec<RefusedObject>,
    pub(in crate::inspect_system) changed: Vec<(PinnedObjectId, String)>,
}

/// C1b over the cap: index this pass's deep-scanned keys, confirm every
/// unselected phase-1 match through `probe` while `bound`'s pins are held,
/// then recheck each matched object once. `None` under the cap (no sweep).
pub(in crate::inspect_system) fn attribute_sweep(
    collection: &mut Collection,
    bound: &Bound,
    probe: &mut dyn MemberProbe,
    checks: &dyn ObjectChecks,
) -> Option<Attributed> {
    attribute_sweep_with(
        collection,
        bound,
        checks,
        |sweep, unavailable, selected, index, budget| {
            attribute_unselected(sweep, unavailable, selected, index, probe, budget)
        },
    )
}

pub(in crate::inspect_system) fn is_caller_range_counted(entry: &MapEntry) -> bool {
    #[cfg(test)]
    record_refused_scan_for_test();
    is_caller_range(entry)
}

/// Keep only refused objects an unselected process maps as a caller
/// would: executably (A6, the same rule as attribution). A refused
/// object is a loss only there; elsewhere it is not this pass's gap.
pub(in crate::inspect_system) fn retain_refused_to_unselected(
    refused: &mut Vec<RefusedObject>,
    sweep: &[(u32, Vec<MapEntry>)],
    selected: &BTreeSet<u32>,
) {
    if refused.is_empty() {
        return;
    }
    let unselected_keys: BTreeSet<ObjectKey> = sweep
        .iter()
        .filter(|(pid, _)| !selected.contains(pid))
        .flat_map(|(_, entries)| {
            entries
                .iter()
                .filter(|entry| is_caller_range_counted(entry))
        })
        .map(ObjectKey::of)
        .collect();
    refused.retain(|object| unselected_keys.contains(&object.key));
}

/// The shared sweep-attribution prefix: this pass's key index, the
/// selected set, and the refused objects filtered to unselected caller
/// keys. Both attribution paths and the auto/kernel proof gate build
/// exactly this, so the gate sees the plan attribution would run.
pub(in crate::inspect_system) fn sweep_proof_prefix(
    collection: &Collection,
    bound: &Bound,
    checks: &dyn ObjectChecks,
) -> (KnownKeyIndex, BTreeSet<u32>, Vec<RefusedObject>) {
    #[expect(
        clippy::disallowed_fields,
        reason = "the kernel proves what a number finds"
    )]
    let modules = bound
        .reconciled
        .iter()
        .map(|(_, _, module)| (module.scanned.key, Some(module.object)))
        .chain(
            bound
                .unresolved
                .iter()
                .map(|(_, _, module, _)| (module.key, None)),
        );
    let match_keys = bound.aggregate.sweep_match_keys();
    // A deep scan examined its snapshot's keys only when it completed:
    // scanned with memory and no truncating loss of its own.
    let complete: BTreeSet<u32> = collection
        .members
        .iter()
        .filter(|member| {
            matches!(member.status, MemberStatus::Scanned)
                && !member
                    .gaps
                    .iter()
                    .any(|gap| scan_skip_truncates(&gap.reason))
        })
        .map(|member| member.pid)
        .collect();
    // Examined objects come from each complete deep scan's own maps read
    // (never the earlier sweep snapshot, which a later unload would make
    // stale), each with the proof another process needs for its key.
    let examined = collection
        .members
        .iter()
        .filter(|member| complete.contains(&member.pid))
        .flat_map(|member| member.examined.iter().copied());
    let (index, mut refused) = KnownKeyIndex::build(modules, &match_keys, examined, checks);
    let selected: BTreeSet<u32> = collection.selected.iter().copied().collect();
    retain_refused_to_unselected(&mut refused, &collection.sweep, &selected);
    (index, selected, refused)
}

/// Whether this pass holds a nonempty admitted proof plan: the cap hit
/// with an unselected, available sweep PID whose preparation is not
/// settled. Slots-independent: preparation consults the snapshot and
/// the index only, never installed anchors. No-proof passes load and
/// record nothing.
pub(in crate::inspect_system) fn sweep_has_proof_plan(
    collection: &Collection,
    bound: &Bound,
) -> bool {
    if !collection.cap_hit {
        return false;
    }
    let (index, selected, _) = sweep_proof_prefix(collection, bound, &bound.aggregate);
    collection.sweep.iter().any(|(pid, entries)| {
        !matches!(
            preparation_kind(
                *pid,
                entries,
                &collection.sweep_unavailable,
                &selected,
                &index
            ),
            PreparationKind::Settled
        )
    })
}

/// [`attribute_sweep`] with the attribution itself supplied: serial over
/// a probe, or sharded (C7 A5).
pub(in crate::inspect_system) fn attribute_sweep_with(
    collection: &mut Collection,
    bound: &Bound,
    checks: &dyn ObjectChecks,
    attribute: impl FnOnce(
        &[(u32, Vec<MapEntry>)],
        &BTreeSet<u32>,
        &BTreeSet<u32>,
        &KnownKeyIndex,
        &mut CaptureWorkBudget,
    ) -> SweepAttribution,
) -> Option<Attributed> {
    if !collection.cap_hit {
        return None;
    }
    let (index, selected, refused) = sweep_proof_prefix(collection, bound, checks);
    progress!(
        "p11scope: attributing {} unselected processes by maps identity...",
        collection.sweep.len().saturating_sub(selected.len())
    );
    let mut attribution = attribute(
        &collection.sweep,
        &collection.sweep_unavailable,
        &selected,
        &index,
        &mut collection.budget,
    );
    let changed = retain_unchanged(&mut attribution, checks);
    Some(Attributed {
        attribution,
        refused,
        changed,
    })
}

/// What this pass read of the memory maps, and whom its scans of others cover.
pub(in crate::inspect_system) fn maps_seen(
    collection: &Collection,
    attributed: Option<&Attributed>,
) -> MapsSeen {
    let mut seen = MapsSeen::default();
    let scanned = collection.members.iter();
    seen.libraries = scanned
        .filter_map(|member| Some((member.pid, member.libraries.clone()?)))
        .collect();
    for (pid, entries) in &collection.sweep {
        let files = if collection.sweep_unavailable.contains(pid) {
            MappedFiles::Unreadable
        } else {
            // One that no scan read, because scans of others cover its files.
            (seen.libraries.entry(*pid)).or_insert_with(|| Libraries::of(entries));
            MappedFiles::of(entries)
        };
        seen.files.insert(*pid, files);
    }
    if let Some(attributed) = attributed {
        let found = &attributed.attribution;
        let selected: BTreeSet<u32> = collection.selected.iter().copied().collect();
        seen.covered = (seen.files.iter())
            .filter(|(pid, files)| {
                **files != MappedFiles::Unreadable
                    && !selected.contains(pid)
                    && !found.unexamined.contains_key(pid)
                    && !found.member_losses.contains_key(pid)
                    && !found.exited.contains(pid)
            })
            .map(|(pid, _)| *pid)
            .collect();
    }
    seen
}

/// The capped-or-complete record's shared prefix: what was deep-scanned
/// and what was attributed by maps identity.
pub(in crate::inspect_system) fn coverage_prefix(
    total: usize,
    deep: usize,
    cap: usize,
    matched: usize,
) -> String {
    format!(
        "{total} processes in scope; {deep} deep-scanned by provider rarity (limit {cap}); \
         {matched} attributed to pinned provider objects by exact maps identity"
    )
}

/// One pid's "maps shared objects no deep scan examined" gap, for a
/// matched member or an unmatched process alike: either way the pid
/// stays listed in the text instead of folding into the "N other
/// processes" line, which may only cover pids with nothing unexamined.
pub(in crate::inspect_system) fn unexamined_maps_gap(pid: u32, count: usize) -> PidGap {
    PidGap::member(
        pid,
        Skipped {
            subject: "maps attribution".into(),
            reason: format!(
                "maps {count} shared object{} no deep scan examined this pass; {} may be \
                 an undiscovered provider",
                if count == 1 { "" } else { "s" },
                if count == 1 { "it" } else { "each" },
            ),
        },
    )
}

/// What a catalog row says about how far the pass got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoverageRow {
    /// This process maps shared objects no deep scan examined.
    Unexamined(u32),
    /// The kernel has not proven yet which file on an overlay some have.
    Unproven,
    /// The scan limit left something uncovered.
    Capped,
    /// The scan limit was reached and nothing was left uncovered.
    Complete,
}

const NOT_ATTRIBUTED: &str =
    "processes mapping pinned provider objects were not attributed to them: ";
const REASONS_ELSEWHERE: &str = " (per-process reasons in the process table)";

/// The row that counts the losses of a pass.
pub(super) fn not_attributed(losses: &str) -> String {
    format!("{NOT_ATTRIBUTED}{losses}{REASONS_ELSEWHERE}")
}

/// Whether such a row counts nothing but missing proofs.
fn counts_missing_proofs(reason: &str) -> bool {
    let losses =
        (reason.strip_prefix(NOT_ATTRIBUTED)).and_then(|rest| rest.strip_suffix(REASONS_ELSEWHERE));
    losses.is_some_and(|losses| {
        (losses.split(", ").filter_map(|loss| loss.split_once(' '))).all(|(_, label)| {
            AttributionLoss::named_by(label).is_some_and(|loss| !loss.fails_the_pass())
        })
    })
}

/// The one place that knows these rows, for whoever files or drops them.
pub(crate) fn coverage_row(gap: &PidGap) -> Option<CoverageRow> {
    match gap.pid {
        Some(pid) => (gap.subject == "maps attribution"
            && crate::inspect_system::is_unexamined_maps_reason(&gap.reason))
        .then_some(CoverageRow::Unexamined(pid)),
        None if gap.subject == "maps attribution" => {
            counts_missing_proofs(&gap.reason).then_some(CoverageRow::Unproven)
        }
        None if gap.subject != "discovery capped" => None,
        None if gap.reason.starts_with("attribution complete") => Some(CoverageRow::Complete),
        None => Some(CoverageRow::Capped),
    }
}

/// The sweep-refusal gap reason for an object sweep matching cannot use:
/// names where the object lives and why. A tmpfs mount whose options
/// could not be read is unproven, not non-unique, so it gets its own
/// wording instead of the filesystem-kind sentence. Pure so the per-kind
/// wording is unit-testable.
pub(in crate::inspect_system) fn refused_sweep_gap_reason(filesystem: &str) -> String {
    let place = if filesystem == crate::discovery::identity::TMPFS_UNRESOLVED_KIND {
        "a tmpfs mount whose options could not be read, so inode uniqueness is unproven".to_owned()
    } else {
        format!("a {filesystem} filesystem, whose inode numbers are not unique")
    };
    format!(
        "on {place}: processes past the deep-scan cap are never matched to it by device and \
         inode, so only deep scans attribute it"
    )
}

/// The GT-5 admission rule for a collected catalog, mirroring the engine: a
/// named process, or a capture the operator aimed with `--module`, admits
/// first-come; any other system capture admits in value order with a reserve
/// for late corroborated providers.
pub(in crate::inspect_system) fn collector_admission_scope(
    hints: &[PathBuf],
    pid_scope: bool,
) -> AdmissionScope {
    if pid_scope || !hints.is_empty() {
        AdmissionScope::Named
    } else {
        AdmissionScope::Shared
    }
}
