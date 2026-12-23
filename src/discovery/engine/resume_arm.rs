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
use scopekit_identity::file::keys::StatFileId;
use std::ops::Bound;

const OWED_ARM_REASON: &str =
    "the capture ended before all hooks that were put off for a process were set";

owned_state! {
    pub(in crate::discovery::engine) struct ResumeArmLedger {
        /// Pending deferred-arm resume intents with the stride rotation cursor.
        resume_arms: ResumeArmState,
        /// Forces the next post-arm frame check, in the stride or in the
        /// tick, to read spent once: the attempt runs, then the export leg deterministically
        /// takes the re-record/re-request path. Consumed on read.
        #[cfg(test)]
        lose_frame_after_arm_for_test: bool,
        /// Forces the resume stride's next arm attempt to fail once at the
        /// call boundary: the attempt runs, then the error handoff
        /// deterministically re-drives the popped intent as a refresh and
        /// propagates. Consumed on read.
        #[cfg(test)]
        fail_stride_arm_for_test: bool,
    }
}

impl ResumeArmLedger {
    /// `view` has a queued resume intent.
    pub(in crate::discovery::engine) fn is_queued(&self, view: ProcessViewId) -> bool {
        self.resume_arms.queue.contains_key(&view)
    }

    /// Whether the frame is to count as spent after this arm.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn take_lost_frame_for_test(&mut self) -> bool {
        std::mem::take(&mut self.lose_frame_after_arm_for_test)
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            resume_arms: ResumeArmState::default(),
            #[cfg(test)]
            lose_frame_after_arm_for_test: false,
            #[cfg(test)]
            fail_stride_arm_for_test: false,
        }
    }
}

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

/// One tick's loader-arm/export order, newcomers first (scan-1k guard
/// priority lane): every view in `new_view_ids` — late arrivals, possibly
/// carrying a brand-new provider file — before every other view in
/// `refreshed` (the initial backlog), views order within each tier. Indices
/// into `view_order`; ids missing from it (retired before the tick) are
/// skipped. Membership is the unchanged refreshed-or-new set; with no
/// newcomers the order is the unchanged FIFO.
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

/// One retained module's identity at intent-record time: the maps key
/// the scan attributed plus the proof-time file identity the arm used.
/// Structured, never folded — the serve path rechecks every field, and
/// the maps device and the proof device stay in their own domains (on
/// btrfs `st_dev` is per-subvolume while maps renders `s_dev`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ResumeModuleSnapshot {
    pub(super) path: String,
    pub(super) key: ObjectKey,
    pub(super) mapped: Option<StatFileId>,
}

/// Deferred-arm resume intent (option 1): an arm the spent live frame
/// deferred, recorded WITHOUT forcing a rescan. A resumed arm attaches
/// only to the exact image it started on: the same view allocation, the
/// same live process generation (pid start time), the same live
/// executable file, and the exact module identity set. Validated at
/// serve time; dropped on any change, and the drop re-requests a fresh
/// arm unless the view itself is gone or recycled.
#[derive(Debug, Clone)]
pub(super) struct ResumeArmIntent {
    admission: ViewAdmission,
    exe: Option<StatFileId>,
    modules: Vec<ResumeModuleSnapshot>,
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

/// Live executable identity of one pid: the file `/proc/<pid>/exe`
/// names right now. `None` on any error — an unreadable executable
/// proves nothing, so the serve path fails closed.
fn live_exe_identity(pid: u32) -> Option<StatFileId> {
    std::fs::File::open(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|file| file.metadata().ok())
        .map(|metadata| StatFileId::from_metadata(&metadata))
}

// Forces the resume stride's next export attach on this thread to report
// the outcome of a failed detach once: additions close and the view's
// export work is skipped. Consumed on read.
#[cfg(test)]
thread_local! {
    pub(crate) static SKIP_STRIDE_EXPORTS_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
    // Forces this thread's next manifest getter maps read to refuse once,
    // as a transient budget or read refusal does. Consumed on read.
    pub(crate) static REFUSE_GETTER_MAPS_READ_FOR_TEST: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// The getter pass's maps-read result, passed through unchanged; tests
/// can force one refusal (`REFUSE_GETTER_MAPS_READ_FOR_TEST`).
#[cfg(not(test))]
pub(super) fn getter_maps_read<T>(read: anyhow::Result<T>) -> anyhow::Result<T> {
    read
}

#[cfg(test)]
pub(super) fn getter_maps_read<T>(read: anyhow::Result<T>) -> anyhow::Result<T> {
    if REFUSE_GETTER_MAPS_READ_FOR_TEST.with(|flag| flag.replace(false)) {
        anyhow::bail!("maps read refused (test-forced)");
    }
    read
}

impl Engine {
    /// Structured identity snapshot of one view's retained modules, in
    /// sorted order, for resume validation. Provider-free views hold no
    /// modules and snapshot the empty set; gaining a provider changes
    /// the set and retires any intent, so the new image always rescans
    /// first. Decode results (tables, exports, load counts) are NOT part
    /// of the snapshot: decode progress across passes is not an image
    /// change, and the scan flow's own gates already observe new loads.
    fn snapshot_resume_modules(&self, view: ProcessViewId) -> Vec<ResumeModuleSnapshot> {
        let mut modules: Vec<ResumeModuleSnapshot> = self
            .publish
            .modules()
            .iter()
            .filter(|module| module.scanned.view == view)
            .map(|module| ResumeModuleSnapshot {
                path: module.scanned.path.clone(),
                key: module.scanned.key,
                mapped: module.scanned.mapped_identity,
            })
            .collect();
        modules.sort();
        modules
    }

    /// Option 1: record a deferred arm WITHOUT forcing a rescan. The
    /// scan that produced this view is done and fresh — only the arm is
    /// owed — so the view's refresh request completes normally and the
    /// intent carries the owed arm to the next pass, where serving
    /// revalidates the view allocation, the live process generation,
    /// the live executable image and the exact module identity set.
    pub(super) fn record_resume_arm(&mut self, view: ProcessViewId) {
        let Some(position) = self
            .view_table
            .views()
            .iter()
            .position(|candidate| candidate.id() == view)
        else {
            return;
        };
        let admission = self.view_table.views()[position].view_admission();
        let pid = self.view_table.views()[position].pid();
        let exe = live_exe_identity(pid);
        let modules = self.snapshot_resume_modules(view);
        self.resume_arm.resume_arms.queue.insert(
            view,
            ResumeArmIntent {
                admission,
                exe,
                modules,
            },
        );
    }

    /// The capture ends: a running process that still waits for its arm, or
    /// for the hooks that follow it, was not watched whole.
    pub(super) fn name_owed_arms(&mut self) {
        let owed = std::mem::take(&mut self.resume_arm.resume_arms.queue);
        let waits = self.view_table.views().iter().any(|view| {
            owed.contains_key(&view.id())
                && self.waits_for_hooks(view.id())
                && !self.exit_proven(view.id())
        });
        if waits {
            self.mark_partial(LOADER_ARMING_SUBJECT, OWED_ARM_REASON);
        }
    }

    /// Whether hooks are still to be set for a queued view: its manifest
    /// getters, which need no arm, or its arm, or the exports after it. A
    /// run-tree member is armed without a provider and then waits for nothing.
    fn waits_for_hooks(&self, view: ProcessViewId) -> bool {
        (self.getter_manifest_active() && !self.getter.sites_settled(view))
            || (!self.loader_arming_gated(view)
                && (!self.loader_view_has_live_context(view)
                    || self.publish.modules().iter().any(|module| {
                        module.scanned.view == view && !module.scanned.exports.is_empty()
                    })))
    }

    /// Work the next pass serves with no refresh request behind it: a
    /// queued resume intent or an owed getter pass. The shallow idle
    /// check must not skip a frame while either is owed, or it waits
    /// for the run loop's forced full frame.
    pub(super) fn owes_request_free_pass(&self) -> bool {
        !self.resume_arm.resume_arms.queue.is_empty() || self.getter.owes_passes()
    }

    /// Called only by `refresh_inventory`, once per tick, after the
    /// inner tick returns (Ok or Err) without reaching the tail's
    /// closed-tick retry: a view whose export work the stride skipped
    /// after additions closed (a failed detach) is requested here, as
    /// the tail would. A settled tail skips it, so no exit requests twice.
    pub(super) fn request_stride_skipped_exports(
        &mut self,
        additions_allowed: bool,
        export_incomplete: &BTreeSet<ProcessViewId>,
    ) {
        if !additions_allowed {
            self.request_skipped_export_views(SkipOrigin::StrideExitClosed, export_incomplete);
        }
    }

    /// Option 2: serve one bounded resume stride before scans continue,
    /// so arming gets its share of every pass. Production always bounds
    /// the stride by `GRAPH_STRIDE` — no constant added, none raised.
    /// Each served view arms and attaches its exports, mirroring the
    /// late phase; export outcomes land in the tick's incomplete set.
    /// Never inside a pressure-service transaction: the transaction
    /// serves only its selection, and stride arms would pollute its
    /// attempted accounting — intents wait for the normal pass.
    pub(super) fn serve_resume_arm_stride(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        incomplete: &mut BTreeSet<ProcessViewId>,
    ) -> Result<bool> {
        if self.pressure.in_service() {
            return Ok(false);
        }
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
    /// lost to a full refresh queue. Shielded views are skipped without
    /// consuming the bound: a pressure episode's protection outlasts
    /// its transactions, and the intent waits it out.
    pub(super) fn serve_resume_arm_up_to(
        &mut self,
        session: &mut dyn EngineSession,
        additions_allowed: &mut bool,
        pending_views: &mut PendingViewRetirements,
        closure: &mut PauseClosure,
        incomplete: &mut BTreeSet<ProcessViewId>,
        bound: usize,
    ) -> Result<bool> {
        if !*additions_allowed || bound == 0 || self.resume_arm.resume_arms.queue.is_empty() {
            return Ok(false);
        }
        // Rotation order from the cursor: entries after the cursor
        // first, then wrap. The order snapshots because serving
        // mutates the queue.
        let after: Vec<ProcessViewId> = match self.resume_arm.resume_arms.cursor {
            Some(cursor) => self
                .resume_arm
                .resume_arms
                .queue
                .range((Bound::Excluded(cursor), Bound::Unbounded))
                .map(|(view, _)| *view)
                .collect(),
            None => Vec::new(),
        };
        let before: Vec<ProcessViewId> = match self.resume_arm.resume_arms.cursor {
            Some(cursor) => self
                .resume_arm
                .resume_arms
                .queue
                .range((Bound::Unbounded, Bound::Included(cursor)))
                .map(|(view, _)| *view)
                .collect(),
            None => self.resume_arm.resume_arms.queue.keys().copied().collect(),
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
                .view_table
                .views()
                .iter()
                .position(|candidate| candidate.id() == view)
            else {
                // View gone: its lifecycle owns scheduling; drop
                // silently rather than rescanning a stranger id.
                self.resume_arm.resume_arms.queue.remove(&view);
                self.resume_arm.resume_arms.cursor = Some(view);
                continue;
            };
            let pid = self.view_table.views()[position].pid();
            if self.pressure_view_shielded(pid)
                && (self.pressure.in_service()
                    || self.pressure.head_parked()
                    || self.loader_registry.has_context_for_view(view))
            {
                // A pressure episode protects this pid: leave it alone
                // and serve past it. The intent stays queued — the
                // shield is transient, the owed arm is not lost. The
                // tick of a starved frame shields every pid that a waiting
                // record names. As long as records keep waiting that is
                // each such tick, so a view without a context is armed all
                // the same: there is none that its records depend on. A
                // context that is being retired still blocks a new one.
                continue;
            }
            let admission = self.view_table.views()[position].view_admission();
            let same_process = self.view_table.views()[position].still_the_same();
            let exe = live_exe_identity(pid);
            let modules = self.snapshot_resume_modules(view);
            let intent = self.resume_arm.resume_arms.queue.get(&view).cloned();
            match intent {
                None => continue,
                Some(intent) if !intent.admission.same_allocation(&admission) => {
                    // Recycled id, new generation: the new generation
                    // owns its scheduling; drop silently.
                    self.resume_arm.resume_arms.queue.remove(&view);
                    self.resume_arm.resume_arms.cursor = Some(view);
                }
                Some(_) if !same_process => {
                    // Dead or recycled pid: the start-time proof no
                    // longer names this process. Drop and re-request —
                    // the rescan sorts a corpse from a newcomer.
                    if self.request_refresh(pid, crate::attach::monotonic_ns()) {
                        self.resume_arm.resume_arms.queue.remove(&view);
                    }
                    self.resume_arm.resume_arms.cursor = Some(view);
                }
                Some(intent) if intent.exe.is_none() || intent.exe != exe => {
                    // Changed (or unprovable) executable image: an exec
                    // keeps the pid and its start time, so generation
                    // alone is blind to it. Only a rescan re-observes
                    // the new image. A refused re-request keeps the
                    // intent — the owed arm retries next rotation.
                    if self.request_refresh(pid, crate::attach::monotonic_ns()) {
                        self.resume_arm.resume_arms.queue.remove(&view);
                    }
                    self.resume_arm.resume_arms.cursor = Some(view);
                }
                Some(intent) if intent.modules != modules => {
                    // Changed module identity set: only a rescan
                    // re-observes it. A refused re-request keeps the
                    // intent — the owed arm retries next rotation
                    // instead of vanishing.
                    if self.request_refresh(pid, crate::attach::monotonic_ns()) {
                        self.resume_arm.resume_arms.queue.remove(&view);
                    }
                    self.resume_arm.resume_arms.cursor = Some(view);
                }
                Some(_) if self.refresh_queue.contains_key(&pid) => {
                    // A refresh is already owed: that flow rescans and
                    // arms, so the intent would double-schedule.
                    self.resume_arm.resume_arms.queue.remove(&view);
                    self.resume_arm.resume_arms.cursor = Some(view);
                }
                Some(_) => {
                    // Presented to the arm phase, whatever the outcome,
                    // mirroring the late-phase bookkeeping the initial
                    // export attach reads.
                    self.getter.note_arm_presented(view);
                    self.resume_arm.resume_arms.queue.remove(&view);
                    self.resume_arm.resume_arms.cursor = Some(view);
                    attempts += 1;
                    let arm_result = self.arm_loader_or_partial(
                        position,
                        session,
                        additions_allowed,
                        pending_views,
                    );
                    #[cfg(test)]
                    let arm_result =
                        if std::mem::take(&mut self.resume_arm.fail_stride_arm_for_test) {
                            Err(anyhow::anyhow!("injected stride arm failure"))
                        } else {
                            arm_result
                        };
                    let armed = match arm_result {
                        Ok(armed) => armed,
                        // The intent is already popped: re-drive the arm
                        // through a refresh before the error aborts the
                        // pass, mirroring the unarmed-exhausted leg — the
                        // late phase retains its request and retries, so
                        // the stride must not lose its own.
                        Err(report) => {
                            self.request_refresh(pid, crate::attach::monotonic_ns());
                            return Err(report);
                        }
                    };
                    changed |= armed;
                    // The arm ran; its exports attach now or ride the
                    // next pass, mirroring the late export loop (which
                    // runs after this stride, so no stamp set exists yet
                    // to consult).
                    let frame_spent = self.frame_work_exhausted();
                    #[cfg(test)]
                    let frame_spent = frame_spent || self.resume_arm.take_lost_frame_for_test();
                    if frame_spent {
                        // The arm ran but its export attach cannot: the
                        // frame is spent. Both legs route through the
                        // tick's incomplete set so the tested tail owns
                        // the retry — and bound state comes from an
                        // exact postcheck, never the arm's changed flag.
                        self.note_frame_deferral();
                        incomplete.insert(view);
                        if self.loader_view_has_live_context(view) {
                            // Bound: the context is live and only its
                            // exports are unattached. Re-record — the
                            // next-pass stride attaches them without a
                            // rescan, and the tail skips intent-covered
                            // views, so no refresh is queued.
                            self.record_resume_arm(view);
                        } else {
                            // Unbound: nothing was built on, so only a
                            // rescan re-observes it. Queue the refresh
                            // here — the tail only retries views that
                            // bound a context or owe getters, so it
                            // would not re-request this one on its own.
                            self.request_refresh(pid, crate::attach::monotonic_ns());
                        }
                        break;
                    } else {
                        let outcome =
                            self.attach_refreshed_exports(view, session, additions_allowed);
                        #[cfg(test)]
                        let outcome =
                            if SKIP_STRIDE_EXPORTS_FOR_TEST.with(|flag| flag.replace(false)) {
                                *additions_allowed = false;
                                (false, false, true, false)
                            } else {
                                outcome
                            };
                        self.getter.note_pass_done(view);
                        // Skipped with additions still open (a getter's
                        // refused maps read) is requested by the booking
                        // itself: a stride-served view holds no request to
                        // keep. Closed-additions skips stay for the exit's
                        // request in `refresh_inventory`.
                        self.book_export_attach(
                            view,
                            outcome,
                            *additions_allowed,
                            pending_views,
                            closure,
                            incomplete,
                        );
                    }
                }
            }
        }
        if self.resume_arm.resume_arms.queue.is_empty() {
            self.resume_arm.resume_arms.cursor = None;
        }
        Ok(changed)
    }
}
