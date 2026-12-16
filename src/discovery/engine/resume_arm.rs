//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//!
//! Tick arm phase: arm order, the arm driver, and (options 1+2) deferred-arm
//! resume with interleaved bounded strides. An arm the spent live frame
//! defers resumes next pass from a validated intent instead of forcing a
//! full rescan, and every pass serves a bounded stride of those intents
//! before scans continue, so arming always gets its share. The arm-order
//! helpers moved in from `engine/refresh.rs`; the outcome records from
//! the declaring parent.

use super::*;
use std::ops::Bound;

/// Test-only per-arm-attempt outcome kind. Unlike `object_skips`
/// (deduped by subject+reason), every occurrence is recorded, so
/// repeated identical failures stay visible to test witnesses. Never
/// in release bytes.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmOutcomeKind {
    Changed,
    Deferred { site: ArmDeferralSite },
    NotArmable,
    OrdinaryFailure,
    GenerationLost,
    Invariant,
}

/// Test-only loader-arm attempt record: one per
/// `arm_loader_or_partial` attempt (gated views return before
/// attempting and record nothing), plus one per lossy gap or
/// canonical-identity failure (which return `Ok`, so the outcome
/// alone would look benign). An attempt may therefore leave two
/// entries; failure counts count failure records, not distinct arms.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArmOutcomeRecord {
    pub(crate) ordinal: usize,
    pub(crate) view: ProcessViewId,
    pub(crate) pid: Option<u32>,
    pub(crate) kind: ArmOutcomeKind,
}

pub(crate) fn order_tick_arms_newcomers_first(
    view_order: &[ProcessViewId],
    refreshed: &BTreeSet<ProcessViewId>,
    new_view_ids: &BTreeSet<ProcessViewId>,
) -> Vec<usize> {
    let mut newcomers = Vec::new();
    let mut backlog = Vec::new();
    for (index, id) in view_order.iter().enumerate() {
        if new_view_ids.contains(id) {
            newcomers.push(index);
        } else if refreshed.contains(id) {
            backlog.push(index);
        }
    }
    newcomers.extend(backlog);
    newcomers
}

pub(super) fn arm_refreshed_views_with(
    positions: &[usize],
    mut arm: impl FnMut(usize) -> Result<bool>,
) -> Result<bool> {
    let mut changed = false;
    for position in positions {
        changed |= arm(*position)?;
    }
    Ok(changed)
}

/// Deferred-arm resume intent (option 1): an arm the spent live frame
/// deferred, recorded WITHOUT forcing a rescan. Keyed to the same
/// identity and generation as the arm — the view id plus its admission
/// allocation — with the retained module set fingerprinted alongside.
/// Validated at serve time; dropped on any change.
#[derive(Debug, Clone)]
pub(super) struct ResumeArmIntent {
    admission: ViewAdmission,
    fingerprint: u64,
}

/// Option 2 stride state: pending resume intents in view-id order plus
/// the rotation cursor. Per-pass bounds resume next pass — the cursor
/// parks after the last examined intent — so every intent is served
/// within a bounded number of passes and no view starves behind scans.
#[derive(Debug, Default)]
pub(super) struct ResumeArmState {
    pub(super) queue: BTreeMap<ProcessViewId, ResumeArmIntent>,
    pub(super) cursor: Option<ProcessViewId>,
}

/// Module-set tripwire for resume validation: any change in the view's
/// retained modules (path set, identity, table/export counts, loader
/// flags) changes the value. Fails closed — an unstable order only
/// forces a rescan, never a stale arm.
fn resume_module_fingerprint<'a>(modules: impl Iterator<Item = &'a ScannedModule>) -> u64 {
    let mut fingerprint: u64 = 0;
    let mut count: u64 = 0;
    for module in modules {
        count += 1;
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(module.path.len() as u64);
        for byte in module.path.bytes() {
            fingerprint = fingerprint.wrapping_mul(31).wrapping_add(byte as u64);
        }
        fingerprint = fingerprint.wrapping_mul(31).wrapping_add(module.key.inode);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(module.same_file_loads as u64);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(module.tables.len() as u64);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(module.exports.len() as u64);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(module.double_loaded as u64);
        fingerprint = fingerprint
            .wrapping_mul(31)
            .wrapping_add(module.key_is_identity as u64);
    }
    fingerprint.wrapping_mul(31).wrapping_add(count)
}

impl Engine {
    /// Retained modules of one view, in retained order, for the resume
    /// tripwire. Provider-free views hold no modules and fingerprint
    /// the empty set; gaining a provider changes the set and retires
    /// any intent, so the new image always rescans first.
    fn retained_modules_for_resume(
        &self,
        view: ProcessViewId,
    ) -> impl Iterator<Item = &ScannedModule> {
        self.modules
            .iter()
            .filter_map(move |module| (module.scanned.view == view).then_some(&module.scanned))
    }

    /// Option 1: record a deferred arm WITHOUT forcing a rescan. The
    /// scan that produced this view is done and fresh — only the arm is
    /// owed — so the view's refresh request completes normally and the
    /// intent carries the owed arm to the next pass, where serving
    /// revalidates identity, generation and module set.
    pub(super) fn record_resume_arm(&mut self, view: ProcessViewId) {
        let Some(position) = self
            .views
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return;
        };
        let admission = self.views[position].view_admission();
        let fingerprint = resume_module_fingerprint(self.retained_modules_for_resume(view));
        self.resume_arms.queue.insert(
            view,
            ResumeArmIntent {
                admission,
                fingerprint,
            },
        );
    }

    /// Option 2: serve one bounded resume stride before scans continue,
    /// so arming gets its share of every pass. Production always bounds
    /// the stride by `GRAPH_STRIDE` — no constant added, none raised.
    /// Each served view arms and attaches its exports, mirroring the
    /// late phase; export outcomes land in the tick's incomplete set.
    pub(super) fn serve_resume_arm_stride(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        incomplete: &mut BTreeSet<ProcessViewId>,
    ) -> Result<bool> {
        self.serve_resume_arm_up_to(
            session,
            additions_allowed,
            pending_views,
            closure,
            incomplete,
            GRAPH_STRIDE,
        )
    }

    /// Stride driver with an explicit per-pass attempt bound. Stale
    /// intents drop without consuming the bound (dropping is progress,
    /// not work); attempts consume it; the unserved remainder keeps its
    /// rotation place for the next pass. Closed additions serve nothing.
    /// A refused re-request keeps its intent — the owed arm is never
    /// lost to a full refresh queue.
    pub(super) fn serve_resume_arm_up_to(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        incomplete: &mut BTreeSet<ProcessViewId>,
        bound: usize,
    ) -> Result<bool> {
        if !*additions_allowed || bound == 0 || self.resume_arms.queue.is_empty() {
            return Ok(false);
        }
        // Rotation order from the cursor: entries after the cursor
        // first, then wrap. The order snapshots because serving
        // mutates the queue.
        let after: Vec<ProcessViewId> = match self.resume_arms.cursor {
            Some(cursor) => self
                .resume_arms
                .queue
                .range((Bound::Excluded(cursor), Bound::Unbounded))
                .map(|(view, _)| *view)
                .collect(),
            None => Vec::new(),
        };
        let before: Vec<ProcessViewId> = match self.resume_arms.cursor {
            Some(cursor) => self
                .resume_arms
                .queue
                .range((Bound::Unbounded, Bound::Included(cursor)))
                .map(|(view, _)| *view)
                .collect(),
            None => self.resume_arms.queue.keys().copied().collect(),
        };
        let mut changed = false;
        let mut attempts = 0usize;
        for view in after.into_iter().chain(before) {
            if attempts >= bound {
                break;
            }
            // A spent frame stops the stride; the cursor stays behind
            // this view so it is first next pass. The stop books the
            // frame's deferral once (the note latches per frame, the way
            // late-phase H-1 skips share one booking).
            if self.frame_work_exhausted() {
                self.note_frame_deferral();
                break;
            }
            let Some(position) = self
                .views
                .iter()
                .position(|candidate| candidate.id() == view)
            else {
                // View gone: its lifecycle owns scheduling; drop
                // silently rather than rescanning a stranger id.
                self.resume_arms.queue.remove(&view);
                self.resume_arms.cursor = Some(view);
                continue;
            };
            let pid = self.views[position].pid();
            let admission = self.views[position].view_admission();
            let fingerprint = resume_module_fingerprint(self.retained_modules_for_resume(view));
            let intent = self.resume_arms.queue.get(&view).cloned();
            match intent {
                None => continue,
                Some(intent) if !intent.admission.same_allocation(&admission) => {
                    // Recycled id, new generation: the new generation
                    // owns its scheduling; drop silently.
                    self.resume_arms.queue.remove(&view);
                    self.resume_arms.cursor = Some(view);
                }
                Some(intent) if intent.fingerprint != fingerprint => {
                    // Changed image: only a rescan re-observes it. A
                    // refused re-request keeps the intent — the owed
                    // arm retries next rotation instead of vanishing.
                    if self.request_refresh(pid, crate::attach::monotonic_ns()) {
                        self.resume_arms.queue.remove(&view);
                    }
                    self.resume_arms.cursor = Some(view);
                }
                Some(_) if self.refresh_queue.contains_key(&pid) => {
                    // A refresh is already owed: that flow rescans and
                    // arms, so the intent would double-schedule.
                    self.resume_arms.queue.remove(&view);
                    self.resume_arms.cursor = Some(view);
                }
                Some(_) => {
                    // Presented to the arm phase, whatever the outcome,
                    // mirroring the late-phase bookkeeping the initial
                    // export attach reads.
                    self.startup_arms_attempted.insert(view);
                    self.resume_arms.queue.remove(&view);
                    self.resume_arms.cursor = Some(view);
                    attempts += 1;
                    let armed = self.arm_loader_or_partial(
                        position,
                        session,
                        additions_allowed,
                        pending_views,
                    )?;
                    changed |= armed;
                    // The arm ran; its exports attach now or ride the
                    // next pass, mirroring the late export loop (which
                    // runs after this stride, so no stamp set exists yet
                    // to consult).
                    if self.frame_work_exhausted() {
                        self.note_frame_deferral();
                        if armed {
                            // Export pending on a bound view: re-intent
                            // it. The arm no-ops next pass (already
                            // bound) and the export proceeds — no
                            // rescan forced for a scheduling delay.
                            self.record_resume_arm(view);
                        } else {
                            // Unarmed and export-skipped: rejoin the
                            // refresh flow the way the export-incomplete
                            // tail rejoins it. A refusal only waits for
                            // the next event — nothing attachable is
                            // lost, and a failed arm never retries from
                            // an intent every pass.
                            self.request_refresh(pid, crate::attach::monotonic_ns());
                        }
                    } else {
                        let outcome =
                            self.attach_refreshed_exports(view, session, additions_allowed);
                        self.getter_pass_owed.remove(&view);
                        self.note_export_attach_outcome(
                            view,
                            outcome,
                            pending_views,
                            closure,
                            incomplete,
                        );
                    }
                }
            }
        }
        if self.resume_arms.queue.is_empty() {
            self.resume_arms.cursor = None;
        }
        Ok(changed)
    }
}
