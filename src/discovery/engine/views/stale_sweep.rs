//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/views.rs

use super::*;

/// True when `pid` is provably a kernel thread with no user address
/// space: the `PF_KTHREAD` flag in `{proc_root}/<pid>/stat` plus an
/// empty `{proc_root}/<pid>/maps` (one byte decides; a mapping-heavy
/// address space is never read whole). The single-pid twin of the
/// sweep predicate above, for pids the sweep never snapshotted, so
/// the exit/descendant-gap ledger skips kernel-thread generations at
/// the same cause. Fail-closed: any unreadable or unparsable input —
/// a reaped pid, a refused maps read, a malformed stat — answers
/// false and the caller keeps counting.
pub(crate) fn pid_is_kernel_thread(proc_root: &Path, pid: u32) -> bool {
    let stat = scopekit_procfs::stat::read_stat_path(proc_root.join(pid.to_string()).join("stat"));
    let flagged = stat.is_ok_and(|text| {
        scopekit_procfs::stat::stat_flags_from_stat_text(&text)
            .is_some_and(|flags| flags & scopekit_procfs::stat::PF_KTHREAD != 0)
    });
    if !flagged {
        return false;
    }
    maps_is_empty(proc_root, pid)
}

/// The `discovery[]` record: what was found, where it was found, and how well
/// the two sources agreed. Identity is `{dev, ino, sha256}` — a path here is
/// only the label the source that saw it used, and for anything the scan found
/// that label lives in the *target's* mount namespace.
///
/// Total over its inputs: a planned object whose pin vanished before
/// evidence rendered (file churn between planning and publication)
/// leaves its row and files a named gap in the returned Vec instead
/// of panicking the live render path. Callers file those gaps into
/// history losses, which disclose them and force PARTIAL.
pub(in crate::discovery::engine) const PLANNED_OBJECT_WITHOUT_PIN_SUBJECT: &str =
    "planned provider object";

/// Where one pin-omission gap came from: enough to re-identify the planned
/// object at capture end and prove nothing was lost while it was omitted.
/// Module rows anchor on the stable module id plus the plan-row key;
/// slot rows anchor on the append-only slot index plus the object id
/// (slots carry no key of their own).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinGapProvenance {
    pub module_id: plan::ModuleId,
    pub object: PinnedObjectId,
    pub key: Option<ObjectKey>,
    pub slot_index: Option<u32>,
    pub path: String,
}

pub(in crate::discovery::engine) fn remove_stale_views(
    discovered: &mut Engine,
    stale: &[ProcessViewId],
) -> Result<usize> {
    let accepted: BTreeSet<_> = discovered
        .view_table
        .views
        .iter()
        .map(ProcessView::id)
        .collect();
    let stale: BTreeSet<_> = stale
        .iter()
        .copied()
        .filter(|view| accepted.contains(view))
        .collect();
    discovered.close_cgroup_admissions_at_removal(&stale);
    discovered.settle_leader_exits_at_removal(stale.iter().copied());
    let before = discovered.view_table.views.len();
    discovered
        .view_table
        .views
        .retain(|view| !stale.contains(&view.id()));
    let removed = before - discovered.view_table.views.len();
    if removed == 0 {
        bail!("lifecycle check did not identify an accepted process view");
    }
    for view in stale {
        discovered.release_view_id(view);
        discovered.view_table.scan_inputs.remove(&view);
        let skipped = Skipped {
            subject: "process view".into(),
            reason: STALE_VIEW_REASON.into(),
        };
        discovered
            .cgroup
            .base_noise_mut()
            .note_skip(&skipped.subject, &skipped.reason);
        attribution::note(&skipped);
        discovered.cgroup.note_base_skip(skipped);
    }
    rebuild_discovered(discovered)?;
    // Stale removals happen during attach preparation, after the initial
    // report: flush their summaries now so the operator sees them before the
    // capture starts, and live accumulation starts fresh. Merged first so
    // the report keeps their counts beside the initial breakdown.
    if crate::run::capture_diagnostics_on() {
        discovered.publish.scan_counters().noise.report();
    }
    flush_rebuilt_noise_to_totals(discovered);
    Ok(removed)
}

/// Whether one live table preserves everything a carrier table still
/// supplies: the same stable table identity (file offset), same
/// version and walk, at least the carrier's live-return, manifest
/// and extension-impossible evidence, and every entry, NULL hole and
/// unpinned record. Entry comparison is by stable file offsets
/// (never generation-local addresses). Index order never
/// participates: a legitimate table reorder still covers, since
/// coverage is by content — but identical content at a different
/// offset is a different table (retiring on it would drop the
/// carrier's table evidence and re-attribute its interface), and a
/// table whose offset is unavailable on exactly one side fails
/// closed. Two unattributable identical tables cover: their
/// publication is observably equivalent.
pub(in crate::discovery::engine) fn live_table_covers_carrier_table(
    candidate: &ScannedTable,
    table: &ScannedTable,
) -> bool {
    candidate.version == table.version
        && candidate.walk == table.walk
        && (!table.live_return || candidate.live_return)
        && (!table.manifest_supported || candidate.manifest_supported)
        && (!table.extension_impossible || candidate.extension_impossible)
        && candidate.file_offset == table.file_offset
        && table
            .entries
            .iter()
            .all(|entry| candidate.entries.contains(entry))
        && table
            .null_entries
            .iter()
            .all(|hole| candidate.null_entries.contains(hole))
        && table
            .unpinned
            .iter()
            .all(|record| candidate.unpinned.contains(record))
}

/// Mutation-input completeness: every freshly reconciled module
/// and every attach-bound delta slot (new/replace; retire detaches
/// by index and needs no pin) resolves to an exact pin.
/// Committed-plan staleness is not checked here: pinless plan rows
/// degrade at merge with named gaps instead of refusing the
/// candidate. Callers that mutate identity itself keep the strict
/// check below.
pub(crate) fn candidate_mutation_inputs_are_complete(
    modules: &[ReconciledModule],
    delta: &plan::AttachDelta,
    pinned: &PinnedObjects,
) -> bool {
    modules
        .iter()
        .all(|module| pinned.summary(module.object).is_some())
        && delta
            .new
            .iter()
            .chain(delta.replace.iter())
            .all(|slot| pinned.summary(slot.object).is_some())
}

/// Whether `key` is still raw-owned by a live view: omission gaps
/// file unless every owner is proven-exited or dropped. Pin loss keeps
/// the raw view link, so a live view's unattributed rows file; view
/// retirement drops it, so a dead view's rows retire silently. An
/// object with no recorded owner at all files while any view is
/// alive (fail closed: an unknown owner may be live), and stays
/// silent only when no live view exists — then no live owner can.
pub(in crate::discovery::engine) fn omitted_key_has_live_owner(
    views: &[ProcessView],
    pinned: &PinnedObjects,
    exited_views: &BTreeSet<ProcessViewId>,
    key: &ObjectKey,
) -> bool {
    let owners = pinned.raw_owner_views(key);
    if owners.is_empty() {
        return views.iter().any(|view| !exited_views.contains(&view.id()));
    }
    owners
        .iter()
        .any(|owner| !exited_views.contains(owner) && views.iter().any(|view| view.id() == *owner))
}
