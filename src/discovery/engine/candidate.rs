//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// Whether `module` has no counterpart among already-retained modules:
/// the same (view, mount namespace, object key, path, pre-copy-up mark)
/// match `merge_scanned_module` unions on, ignoring decoder ABI (an
/// ABI-mismatched twin keeps its raw pins; binding drops whichever twin it
/// cannot use). A pre-copy-up module never unions with the plain module
/// for the same key: they are different files under one maps identity.
/// The retention tests keep this predicate in sync with that union.
pub(super) fn is_newly_observed_module(retained: &[ScannedModule], module: &ScannedModule) -> bool {
    !retained.iter().any(|known| {
        known.view == module.view
            && known.mount_namespace == module.mount_namespace
            && known.key == module.key
            && known.path == module.path
            && known.pre_copy_up == module.pre_copy_up
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileSnapshot {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) size: u64,
    pub(super) ctime: i64,
    pub(super) ctime_ns: i64,
}

impl FileSnapshot {
    pub(super) fn read(file: &std::fs::File) -> std::result::Result<Self, String> {
        let metadata = file
            .metadata()
            .map_err(|error| format!("cannot stat retained executable: {error}"))?;
        if !metadata.file_type().is_file() {
            return Err("retained executable is not a regular file".into());
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            ctime: metadata.ctime(),
            ctime_ns: metadata.ctime_nsec(),
        })
    }
}

pub(crate) fn candidate_identity_is_complete(
    plan: &plan::AttachPlan,
    modules: &[ReconciledModule],
    pinned: &PinnedObjects,
) -> bool {
    modules
        .iter()
        .all(|module| pinned.summary(module.object).is_some())
        && plan
            .modules
            .iter()
            .all(|module| pinned.summary(module.object).is_some())
        && plan
            .slots
            .iter()
            .all(|slot| !plan.is_active(slot.index) || pinned.summary(slot.object).is_some())
}

pub(super) fn candidate_admission(
    views: &[ProcessView],
    extra_views: &[&ProcessView],
    candidate_views: &BTreeSet<ProcessViewId>,
    loader_registry: &LoaderRegistry,
    candidate_pins: &PinnedObjects,
    committed_pins: &PinnedObjects,
    targets_ok: bool,
) -> CandidateAdmission {
    CandidateAdmission {
        stale_views: stale_process_views(views, extra_views, candidate_views),
        missing_contexts: loader_registry.contexts_missing_from(candidate_pins),
        targets_ok,
        newly_rejected_keys: candidate_pins.newly_rejected_keys(committed_pins),
    }
}

pub(super) fn lose_unperformed_dynamic_work(
    timings: &mut CausalTimings,
    work: &[DynamicExportWork],
) {
    for work in work {
        if !work.already_attached
            && let Some(module) = &work.module
        {
            timings.lose(module);
        }
    }
}

pub(super) fn candidate_timing_keys(
    candidate: &LiveCandidate,
    scanned: &[ScannedModule],
) -> BTreeSet<PinnedTimingKey> {
    scanned
        .iter()
        .filter_map(|module| {
            candidate
                .pinned
                .id_for_scanned(module, module.key, &module.path)
        })
        .filter_map(|object| candidate.pinned.owned_timing_key(object))
        .collect()
}

pub(super) fn candidate_timing_owners(
    candidate: &LiveCandidate,
) -> BTreeMap<plan::ModuleId, PinnedTimingKey> {
    candidate
        .plan
        .modules
        .iter()
        .filter_map(|module| {
            candidate
                .pinned
                .owned_timing_key(module.object)
                .map(|key| (module.id, key))
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum GenerationMutation<T> {
    PrecheckFailed,
    Committed(T),
    PostcheckFailed(T),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OwnedLoaderPrearmOutcome {
    Armed,
    Unavailable,
}

pub(super) fn generation_checked_mutation<T>(
    mut still_the_same: impl FnMut() -> bool,
    mutate: impl FnOnce() -> T,
) -> GenerationMutation<T> {
    if !still_the_same() {
        return GenerationMutation::PrecheckFailed;
    }
    let value = mutate();
    if still_the_same() {
        GenerationMutation::Committed(value)
    } else {
        GenerationMutation::PostcheckFailed(value)
    }
}

/// A record's identity within one batch: who produced it, when, and what.
pub(super) fn held_record_key(record: &DiscoveryRecord) -> (u64, u64, u8) {
    (record.pid_tgid, record.hook_ts_ns, record.kind)
}

/// Whether a loader record may witness a new mapping for the exit-rescan
/// account: every loader state but RT_DELETE (a deletion maps nothing;
/// RT_ADD precedes the mapping, RT_CONSISTENT follows it, and an
/// unreadable state proves neither).
pub(super) fn loader_record_may_map(record: &DiscoveryRecord) -> bool {
    const RT_DELETE: u32 = 2;
    record.kind == DISCOVERY_KIND_LOADER && record.announced_count != RT_DELETE
}

pub(super) fn unmatched_exec_requests_refresh(views: &[ProcessView], pid: u32) -> bool {
    !views.iter().any(|view| view.pid() == pid)
}

pub(super) fn retirement_ready(cause: RetirementCause, view: &ProcessView) -> Result<bool, String> {
    retirement_ready_with(cause, || view.original_exited())
}

/// Which admission window selected one tick's pids, with the classes it
/// classified for the owed ledger: free slots split fresh from backlog
/// under two cursors; scarce slots split pending fresh from pending
/// backlog under one cursor, with rotation candidates appended after
/// both pending classes. Attempts on a backlog member repay the shared
/// owed debt; scarce rotation attempts park the cursor bare, without
/// touching the ledger or the newcomer-attempt set; attempts on any
/// other admitted pid record as the window's fresh class.
pub(super) enum AdmissionLedger {
    Free {
        backlog: BTreeSet<u32>,
    },
    Scarce {
        backlog: BTreeSet<u32>,
        rotation: BTreeSet<u32>,
    },
}
