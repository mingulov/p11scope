//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

#[path = "coverage/deferral.rs"]
mod deferral;
#[path = "coverage/preadmission.rs"]
mod preadmission;

pub(crate) use self::deferral::*;
pub(crate) use self::preadmission::*;

owned_state! {
    /// What the capture receipts say per endpoint, and what is replayed at stop.
    pub(crate) struct CoverageState {
        /// What the capture facade's receipts say per endpoint, once native
        /// capture runs (Task 6 C3); `None` in the scan lane.
        capture: Option<CaptureCoverage>,
        /// The last coverage projection's inputs per edge, for the stop
        /// replay: every [`Self::stage_capture_coverage`] call records its
        /// edge here (last projection wins). The stop replays them with the
        /// final receipt state before freezing watches — without that, an
        /// edge the final extend fully attaches would read `not_attached`,
        /// because the last apply projects before that extend runs.
        /// Bounded by the edge count; drained at stop.
        stop_reprojection: BTreeMap<(CallerId, ModuleKey), (AttachModuleKey, Option<AttachVerdict>)>,
        diagnostic_refresh_loss: bool,
        /// A commit ahead of the final dispatcher failed: the dispatcher
        /// commits what stayed staged.
        tail_commit_owed: bool,
        /// A capture failure was staged (`inventory capture failed` gap): the
        /// pre-arm terminal cause reads `Stop` (6.13 maps errors to stop), never
        /// a deadline `ScopeEnd`. Set by `note_scope_gap` on that pinned subject.
        capture_failed: bool,
        /// The run already said that its callers carry no kernel image
        /// identity.
        scan_only_identity_said: bool,
    }
}

impl CoverageState {
    pub(crate) fn new() -> Self {
        Self {
            capture: None,
            stop_reprojection: BTreeMap::new(),
            diagnostic_refresh_loss: false,
            tail_commit_owed: false,
            capture_failed: false,
            scan_only_identity_said: false,
        }
    }

    /// Whether to say now that callers carry no kernel image identity: true
    /// once per run.
    pub(crate) fn say_scan_only_identity(&mut self) -> bool {
        !std::mem::replace(&mut self.scan_only_identity_said, true)
    }

    /// What native capture proves, once it runs.
    pub(crate) fn capture(&self) -> Option<&CaptureCoverage> {
        self.capture.as_ref()
    }

    pub(crate) fn capture_mut(&mut self) -> Option<&mut CaptureCoverage> {
        self.capture.as_mut()
    }
}

/// Per-endpoint attach state from the capture facade's receipts. Bounded by
/// the endpoint budget N: each endpoint is attached or failed at most once.
pub(crate) struct CaptureCoverage {
    pub(super) scope: CaptureScopeCoverage,
    /// When the capture began, and when the first look at the scope did.
    pub(super) began_ns: u64,
    pub(super) first_look_ns: Option<u64>,
    /// The first caller proven to be the scope incarnation.
    pub(super) bound: Option<CallerId>,
    pub(super) attached_at: BTreeMap<EndpointId, u64>,
    /// Sticky: a failed endpoint is never retried, so its modules never
    /// read watched.
    pub(super) failed: BTreeSet<EndpointId>,
    /// Sticky: coverage is unproven from here on (PID custody lost, an
    /// exec or leader exit of the PID target, lifecycle loss — PID or
    /// system scope).
    pub(super) unproven: Option<String>,
    /// A proved original-pidfd exit only excuses historical count retention.
    /// The watch loss stays sticky and every later uncertainty revokes this.
    pub(super) original_pid_exit: Option<crate::attach::capture::OriginalPidExit>,
    /// Sticky: objects modified in place after they were attached.
    pub(super) changed_objects: BTreeSet<AttachObjectId>,
    /// Those of them that nobody saw changed.
    pub(super) unread_objects: BTreeMap<AttachObjectId, crate::attach::capture::Unread>,
    /// The last witness batch's unproven health (not sticky).
    pub(super) health_unproven: Option<String>,
    /// Sticky: the WatchedNoUse pair precondition failed (the seen set is
    /// full, or a row went unrecorded): no read proves no-use again, so
    /// no watch starts and no read extends one (C5.2).
    pub(super) pairs_unproven: Option<String>,
    /// Sticky: CALLER_EVIDENCE showed a pair insert failure (C7 C4), so
    /// some pair has use but no row and absence proves nothing: edges
    /// without positive history read `uncounted` and no watch starts
    /// again. The map never deletes, so a full map stays full.
    pub(super) pairs_uncounted: Option<Arc<str>>,
    /// The latest witness read with proven health, no rise, and held
    /// custody: where a watch ends at stop.
    pub(super) last_clean_ns: Option<u64>,
    /// Sticky first health loss for pre-arm truncation (see
    /// `PrearmFirstLoss`): latched by the first witness batch carrying a
    /// counter rise, unreadable health, or lifecycle loss.
    pub(super) prearm_first_loss: Option<PrearmFirstLoss>,
    /// The health read of the batch the open CALLER_USE sweep began in
    /// (`None`: the next batch begins one).
    pub(super) sweep_began_ns: Option<u64>,
    /// When the open reading of all counters began (`None`: the next batch
    /// begins one), and when the last complete one did.
    pub(super) counters_began_ns: Option<u64>,
    pub(super) counters_read_ns: Option<u64>,
    /// The newest reading of counters, also of a part of them.
    pub(super) counters_last_ns: Option<u64>,
    /// When the counting ended.
    pub(super) counting_ended_ns: Option<u64>,
    /// Up to when the counts go: the start of the last complete reading of
    /// all counters before the counting ended.
    pub(super) counted_until_ns: Option<u64>,
    /// Pids of unbound CALLER_USE rows (R-C51-1): their callers' watches
    /// on the rows' modules read `use_before_admission`, whichever is
    /// staged first, the row or the caller's admission.
    pub(super) preadmission: PreadmissionStash,
    pub(super) stopped: bool,
}

/// The hooks of one library when the capture ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HookCounts {
    pub(crate) set: usize,
    pub(crate) waiting: usize,
    pub(crate) failed: usize,
}

impl CaptureCoverage {
    /// The count one hook belongs to. A failed one stays failed.
    fn hook_count<'a>(&self, id: EndpointId, counts: &'a mut HookCounts) -> &'a mut usize {
        if self.failed.contains(&id) {
            &mut counts.failed
        } else if self.attached_at.contains_key(&id) {
            &mut counts.set
        } else {
            &mut counts.waiting
        }
    }
}

/// The loss detail of an edge whose caller's use row lifecycle loss left
/// unbound (R-C51-3).
pub(super) const UNBOUND_ROW_LOSS: &str =
    "lifecycle evidence was lost before this caller's use row could bind";

/// The WatchedNoUse pair precondition (C3 open item, C5.2): the userspace
/// seen set below its bound and no row unrecorded past it. A full set
/// cannot report a later first use, and an unrecorded row is a use nobody
/// will ever bind, so no-use is no longer provable.
///
/// Withholding (not demoting) is sound only because the seen-set bound
/// equals the capacity of the insert-only CALLER_USE map
/// (`attach::inventory::callers::seen_limit`, pinned by a test): the set
/// fills exactly when the map does, so every first use before saturation
/// was reported, and every later one either was too or failed its insert
/// into CALLER_EVIDENCE, whose rise demotes every watch.
pub(super) fn pair_precondition_failure(batch: &WitnessBatch) -> Option<String> {
    if batch.unrecorded_rows > 0 {
        Some(format!(
            "{} CALLER_USE row(s) went unrecorded past the pair limit {}: no-use is unprovable",
            batch.unrecorded_rows, batch.pair_limit
        ))
    } else if batch.seen_rows >= batch.pair_limit {
        Some(format!(
            "the CALLER_USE seen set is full ({}/{} pairs): a later first use could go unrecorded",
            batch.seen_rows, batch.pair_limit
        ))
    } else {
        None
    }
}

/// Whether one mapped caller is the capture's scope incarnation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ScopeVerdict {
    Inside,
    /// Admitted cgroup caller, with no continuous-membership timeline.
    Cgroup,
    /// Another process (a different pid, or a reused one).
    Outside,
    /// The pid matches but a start time is unreadable: unprovable.
    Unproven,
    /// The scope incarnation's later image (after an exec).
    LaterImage,
}

/// The run's attach set is the ONE admission source the inventory output
/// shows (Task 6 C2 review I1): its verdict replaces any other, and an
/// object it never judged has no admitted verdict. `None` here means "not
/// judged".
pub(super) fn attach_admission(
    verdict: Option<&AttachVerdict>,
) -> Option<(AdmissionState, Option<usize>, Vec<String>)> {
    match verdict? {
        AttachVerdict::Admitted { endpoints, reasons } => {
            Some((AdmissionState::Admitted, Some(*endpoints), reasons.clone()))
        }
        AttachVerdict::Refused { reason } => {
            Some((AdmissionState::Refused, None, vec![reason.clone()]))
        }
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Whether a capture failure was staged this run (the pre-arm terminal
    /// cause reads `Stop` for failures, per 6.13).
    pub(crate) fn capture_failed(&self) -> bool {
        self.coverage.capture_failed
    }

    /// Stages one scope-level gap (no caller, module or PID) that
    /// publishes with the next commit: the run-wide PID-numbering
    /// mismatch (`pidns::numbering_gap`, review F4), capture failures,
    /// and the zero-pass stop diagnostic all ride this path.
    pub(crate) fn note_scope_gap(&mut self, subject: String, reason: String) {
        if subject == "inventory capture failed" {
            self.coverage.capture_failed = true;
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject,
            reason,
            budget: None,
            units: None,
        });
    }

    /// Record a failed commit that has no later commit of its own.
    pub(crate) fn owe_tail_commit(&mut self) {
        self.coverage.tail_commit_owed = true;
    }

    pub(crate) fn take_owed_tail_commit(&mut self) -> bool {
        std::mem::take(&mut self.coverage.tail_commit_owed)
    }

    /// Stages one pass-wide count-refresh loss boundary from the lane
    /// itself (P1-5 terminal-first): an incomplete terminal refresh
    /// demotes the retained counts to lower bounds exactly like a
    /// failed live read — a scope gap alone would leave them
    /// loss-free. The loss is a gap too, never silent loss.
    pub(crate) fn note_refresh_loss(&mut self, reason: String) {
        if let Some(recorder) = self.diag.recorder() {
            if !self.coverage.diagnostic_refresh_loss {
                let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
                record.reason = Some(DiagnosticReason::CaptureLoss);
                recorder.record(record);
                self.coverage.diagnostic_refresh_loss = true;
            } else {
                recorder.note_reason(DiagnosticReason::CaptureLoss);
            }
        }
        self.registry.note_refresh_loss(reason);
    }

    /// Native capture starts: from now on each scan projection stages a
    /// coverage note per mapped edge from the capture's attach receipts.
    /// `scope` is explicitly System, Cgroup, or the capture's PID incarnation:
    /// only a caller of that pid whose start time matches, and the first
    /// such caller (image) only, is in scope — a reused pid never is.
    pub(crate) fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        self.coverage.capture = Some(CaptureCoverage {
            scope,
            began_ns: crate::attach::monotonic_ns().unwrap_or(0),
            first_look_ns: None,
            bound: None,
            attached_at: BTreeMap::new(),
            failed: BTreeSet::new(),
            unproven: None,
            original_pid_exit: None,
            changed_objects: BTreeSet::new(),
            unread_objects: BTreeMap::new(),
            health_unproven: None,
            pairs_unproven: None,
            pairs_uncounted: None,
            last_clean_ns: None,
            prearm_first_loss: None,
            sweep_began_ns: None,
            counters_began_ns: None,
            counters_read_ns: None,
            counters_last_ns: None,
            counting_ended_ns: None,
            counted_until_ns: None,
            preadmission: PreadmissionStash::new(PREADMISSION_STASH_LIMIT),
            stopped: false,
        });
    }

    /// Forgets a capture coverage whose capture never activated (the
    /// `--capture auto` fallback): the run is the scan lane again.
    /// A pass looked at the scope at `now_ns`. What the first one saw mapped
    /// was mapped before the watch; what a later one finds came after it.
    pub(crate) fn note_look(&mut self, now_ns: u64) {
        if let Some(capture) = self.coverage.capture.as_mut() {
            capture.first_look_ns.get_or_insert(now_ns);
        }
    }

    pub(crate) fn abandon_capture_coverage(&mut self) {
        self.coverage.capture = None;
    }

    pub(crate) fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        // Exec coverage is the binder's, whatever capture coverage holds.
        if let Some(coverage) = receipt.exec_coverage {
            self.leader_exit.refill_holder_pool();
            let gate = self.leader_exit.gate(&self.adapter, false, false);
            self.binder
                .note_exec_coverage_with_validator(coverage, Some(&gate));
            self.record_holder_pool_exhaustion();
        }
        // Keymeta Task 7 (spec §17.4): the attach-side counted
        // `info_return_deferred` gap rides every receipt into the
        // join, before the capture-gated sections below.
        for _ in 0..receipt.info_return_deferred {
            self.info.join_mut().note_return_deferred();
        }
        // Keymeta Task 7 (spec §17.4): the attach-side counted
        // `info_return_refused_hazard` gap rides along the same way.
        for _ in 0..receipt.info_return_refused_hazard {
            self.info.join_mut().note_return_refused_hazard();
        }
        // A degraded INFO lane (requested, but its programs or
        // ring never started) files into the settled-aggregate
        // accumulators: the first receipt's cause wins and every
        // receipt's newly downgraded endpoints sum. Nothing stages
        // here — a per-receipt row would rewrite a published row's
        // identity as the total grows, which the event stream
        // cannot represent; the settle disclosure retains one
        // immutable row.
        self.registry.note_info_lane_receipt(
            receipt.info_lane_reason.clone(),
            receipt.info_lane_unavailable,
        );
        // Failed INFO_KIND revocation writes retry on the next
        // extend; each failure still reaches the operator (the stale
        // cell keeps authorizing probe reads until the retry lands).
        if receipt.info_revoke_failed > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: "provider info".into(),
                reason: format!(
                    "info revocation failed for {} endpoint(s); stale reads possible until the retry",
                    receipt.info_revoke_failed
                ),
                budget: None,
                units: None,
            });
        }
        let Some(capture) = self.coverage.capture.as_mut() else {
            return;
        };
        for attached in &receipt.attached {
            capture.attached_at.insert(attached.id, attached.at_ns);
        }
        for failed in &receipt.failed {
            capture.attached_at.remove(&failed.id);
            capture.failed.insert(failed.id);
        }
        // The receipt's stamps just landed; feed the pre-arm watches.
        self.note_prearm_receipt();
        self.note_partial_attach(receipt, kind);
        if let Some(custody) = &receipt.custody {
            self.note_capture_custody(custody);
        }
    }

    /// Absorbs the capture's scope custody (`InventoryCapture::custody`,
    /// receipts, witness batches). The first unproven or lost custody ends
    /// every watch before stop (C5.2 D2): each ongoing interval freezes at
    /// `min(custody at_ns, last clean read)` — watches staged earlier in
    /// the same batch freeze with the rest, and one no clean read proved
    /// reads unknown — every counted column is a lower bound (bound-pair
    /// growth stages nothing more past this point; pending first-sight
    /// installs still land, now `lossy`), the loss is a gap, and no
    /// watch starts after. After stop it stages nothing: ended
    /// intervals are frozen facts.
    pub(crate) fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        let Some(capture) = self.coverage.capture.as_mut() else {
            return;
        };
        // Revocation precedes every sticky-loss early return. A later loss
        // cannot leave the earlier historical exit allowance behind. When
        // an honoured exit claim is withdrawn while running, the
        // registry's exit-only claim is revoked too; after stop nothing
        // stages (frozen facts).
        let had_exit = capture.original_pid_exit.is_some();
        let exit = match custody {
            ScopeCustody::PidExited { proof, .. } => Some(*proof),
            ScopeCustody::PidUnproven { .. } | ScopeCustody::PidLost { .. } => {
                capture.original_pid_exit = None;
                None
            }
            ScopeCustody::System | ScopeCustody::PidHeld | ScopeCustody::CgroupHeld => return,
        };
        if capture.stopped {
            capture.original_pid_exit = None;
            return;
        }
        if capture.unproven.is_some() {
            if capture.original_pid_exit != exit {
                capture.original_pid_exit = None;
            }
            // Every set->cleared transition of the coordinator copy while
            // running revokes the registry's exit-only claim — not only
            // the two generic-loss kinds (a superseding exit proof
            // clears it too) — and the revocation names the later
            // custody as a gap, beside the first-loss gap.
            let revoked = had_exit && capture.original_pid_exit.is_none();
            if revoked {
                self.registry.note_counted_loss();
                let later = match custody {
                    ScopeCustody::PidUnproven { reason, .. }
                    | ScopeCustody::PidLost { reason, .. } => Some(reason.clone()),
                    ScopeCustody::PidExited { at_ns, .. } => Some(format!(
                        "a later exit proof at {at_ns} superseded the earlier one"
                    )),
                    ScopeCustody::System | ScopeCustody::PidHeld | ScopeCustody::CgroupHeld => None,
                };
                if let Some(later) = later {
                    self.registry.record_gap(RegistryGap {
                        caller: None,
                        module: None,
                        pid: None,
                        subject: "native capture scope custody unproven".into(),
                        reason: format!(
                            "{later}; the earlier clean-exit claim is withdrawn (counted columns stay lower bounds)"
                        ),
                        budget: None,
                        units: None,
                    });
                }
            }
            return;
        }
        let (at_ns, reason) = match custody {
            ScopeCustody::System | ScopeCustody::PidHeld | ScopeCustody::CgroupHeld => return,
            ScopeCustody::PidExited { at_ns, .. } => (
                *at_ns,
                "PID custody lost: the PID target exited".to_string(),
            ),
            ScopeCustody::PidUnproven { at_ns, reason } => (*at_ns, reason.clone()),
            ScopeCustody::PidLost { at_ns, reason } => (*at_ns, reason.clone()),
        };
        capture.original_pid_exit = exit.filter(|proof| {
            matches!(capture.scope, CaptureScopeCoverage::Pid(scope) if scope == proof.scope())
        });
        capture.unproven = Some(reason.clone());
        // Bound-pair growth stages nothing more past this point
        // (pending first-sight installs still land, now lossy), so
        // counted columns are lower bounds from here on. A validated
        // clean exit proof names the exit as the sole cause (no
        // records dropped); anything else is a generic loss.
        let capture_exit_is_clean = capture.original_pid_exit.is_some();
        if capture_exit_is_clean {
            self.registry.note_counted_pid_exit();
        } else {
            self.registry.note_counted_loss();
        }
        let until = capture.last_clean_ns.map_or(0, |clean| clean.min(at_ns));
        self.registry.note_watch_end(
            format!(
                "no clean read proved the watch before native capture scope custody became unproven: {reason}"
            ),
            until,
        );
        // A program that simply ended lost nothing by it: the kernel keeps
        // its counts, the reads at the stop take them, and a count that no
        // row takes is named there with its own row.
        if capture_exit_is_clean {
            return;
        }
        self.registry.record_gap(RegistryGap {
            caller: None,
            module: None,
            pid: None,
            subject: "native capture scope custody unproven".into(),
            reason: format!(
                "{reason}; every watched no-use interval ends at the earlier of the custody instant and the last clean read; a watch starting at or after that instant reads unknown, and no watch starts again"
            ),
            budget: None,
            units: None,
        });
    }

    /// System scope: lifecycle evidence was lost (C5.2 D4). A lost exec or
    /// exit record may belong to any watched caller and cannot be
    /// localized, so every watch interval reaching past `at_ns` demotes to
    /// unknown, every counted column is a lower bound (bound-pair growth
    /// stages nothing more past this point; pending first-sight
    /// installs still land, now `lossy`), the loss is a gap, and —
    /// sticky — no watch starts again in this capture. Only the first
    /// loss stages anything.
    pub(super) fn note_lifecycle_loss(&mut self, loss: &LifecycleLoss) {
        let Some(capture) = self.coverage.capture.as_mut() else {
            return;
        };
        let had_exit = capture.original_pid_exit.is_some();
        capture.original_pid_exit = None;
        if capture.stopped || capture.unproven.is_some() {
            // A later lifecycle loss revokes an honoured exit-only claim
            // while running; after stop nothing stages (frozen facts).
            if had_exit && !capture.stopped {
                self.registry.note_counted_loss();
                // The clean exit filed no row, so this loss needs its own.
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "native capture lifecycle evidence lost".into(),
                    reason: loss.reason.clone(),
                    budget: None,
                    units: None,
                });
            }
            return;
        }
        capture.unproven = Some(loss.reason.clone());
        self.registry.note_counted_loss();
        if let Some(recorder) = self.diag.recorder() {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
            record.reason = Some(DiagnosticReason::CaptureLoss);
            record.post = Some(loss.at_ns);
            recorder.record(record);
        }
        self.registry.note_watch_demotion(
            "native capture lifecycle evidence lost",
            loss.reason.clone(),
            loss.at_ns,
        );
    }

    /// Native capture stops (stop begins or producers detach): no watch
    /// starts afterwards, and every ongoing watch ends at the last
    /// proven-clean witness read — its interval stays a frozen fact
    /// (`WatchedNoUse{since, until}`). A watch no clean read proved after
    /// its start reads unknown. A terminal read with unproven health is
    /// not clean, so it never extends an interval.
    pub(crate) fn end_capture_coverage(&mut self, at_ns: u64) {
        if self
            .coverage
            .capture
            .as_ref()
            .is_none_or(|capture| capture.stopped)
        {
            return;
        }
        // Projection lag: the last apply staged coverage before the final
        // extend attached its endpoints, so re-run that projection with
        // the final receipt state while the capture is still open.
        // Modules the final extend completed read watched, new failures
        // demote, and everything else recomputes identical (positives and
        // frozen intervals are never overridden). The replayed notes stage
        // ahead of the watch end below, so the freeze bounds them.
        let pending = std::mem::take(&mut self.coverage.stop_reprojection);
        for ((caller, key), (attach_key, verdict)) in pending {
            let Some(pid) = self.adapter.record(caller).map(|record| record.pid) else {
                continue;
            };
            self.stage_capture_coverage(caller, pid, &key, Some(&attach_key), verdict.as_ref());
        }
        self.coverage.stop_reprojection.clear();
        let Some(capture) = self.coverage.capture.as_mut() else {
            return;
        };
        capture.stopped = true;
        capture.counting_ended_ns = Some(at_ns);
        // Readings after the end add nothing to the rows.
        capture.counted_until_ns = capture.counters_read_ns;
        // Freeze the pre-arm stop boundary (C1): the published watch
        // interval ends here, never at a later publication read past the
        // detach. First wins: the loop-end freeze (if any) stands.
        self.prearm_watch.coverage_ended(at_ns);
        if let Some(recorder) = self.diag.recorder() {
            let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
            record.reason = Some(DiagnosticReason::CaptureStopped);
            record.post = Some(at_ns);
            recorder.record(record);
        }
        let until = capture.last_clean_ns.map_or(0, |clean| clean.min(at_ns));
        self.registry.note_watch_end(
            "native capture stopped before a clean health read proved the watch",
            until,
        );
        self.note_counted_until();
        // The deferral summaries append now that no receipt can stage
        // another: one gap per module with the distinct total, the
        // pass count and the stop outcome. Runs once: a second call
        // returns at the stopped check above.
        self.fold_deferred_attach_gaps();
    }

    /// When the counting ended, which is before the probes are all removed.
    pub(crate) fn counting_ended_ns(&self) -> Option<u64> {
        self.coverage.capture()?.counting_ended_ns
    }

    /// Up to when the capture counted: every row has every call that entered
    /// before this, unless the row names an earlier instant of its own.
    pub(crate) fn capture_counted_until_ns(&self) -> Option<u64> {
        self.coverage.capture()?.counted_until_ns
    }

    /// The coverage note one mapped observation earns from the capture's
    /// receipts, or `None` (no native capture, the caller is outside the
    /// capture's scope, the module is not admitted — the registry then
    /// derives the edge's unknown reason itself — or health is unproven
    /// this pass, which withholds a watch without demoting one).
    ///
    /// `Watched` needs every endpoint the attach set admitted for the
    /// module attached, none failed, no member object modified in place, a
    /// whole (not partial) admission, scope custody intact, and the
    /// capture not stopped; `since` is the last of those attaches.
    pub(super) fn capture_coverage_note(
        &self,
        scope: ScopeVerdict,
        key: &AttachModuleKey,
        verdict: Option<&AttachVerdict>,
    ) -> Option<CoverageNote> {
        let capture = self.coverage.capture.as_ref()?;
        let Some(AttachVerdict::Admitted { reasons, .. }) = verdict else {
            return None;
        };
        let unknown = |reason| Some(CoverageNote::Unknown(reason));
        let loss = |reason: &str| unknown(UnknownReason::Loss(reason.into()));
        match scope {
            ScopeVerdict::Outside => return None,
            ScopeVerdict::Unproven => return unknown(UnknownReason::IdentityUnavailable),
            ScopeVerdict::LaterImage => {
                return loss(
                    "a later image of the PID target: its scope custody covers the first image only",
                );
            }
            ScopeVerdict::Inside | ScopeVerdict::Cgroup => {}
        }
        if let Some(reason) = &capture.unproven {
            return loss(reason);
        }
        if capture.stopped {
            // Ended watches are frozen facts: stage nothing over them.
            return None;
        }
        if !reasons.is_empty() {
            return if reasons
                .iter()
                .any(|reason| crate::plan::growth_omitted_count(reason).is_some())
            {
                unknown(UnknownReason::CapacityLimited(ENDPOINT_RESOURCE))
            } else {
                unknown(UnknownReason::NotAttached)
            };
        }
        let members = match self.attach_set.module_members(key) {
            Some(ModuleMembers::Known(members)) => members,
            Some(ModuleMembers::Unrecorded) => {
                return unknown(UnknownReason::CapacityLimited(MEMBERSHIP_RESOURCE));
            }
            // The verdict came from this set, so it holds the module.
            None => return unknown(UnknownReason::NotAttached),
        };
        if members.iter().any(|member| capture.failed.contains(member)) {
            return unknown(UnknownReason::AttachFailed);
        }
        if members.iter().any(|member| {
            self.attach_set
                .endpoint(*member)
                .is_some_and(|endpoint| capture.changed_objects.contains(&endpoint.object))
        }) {
            return loss("the provider was modified in place after it was attached");
        }
        let mut since_ns: Option<u64> = None;
        for member in members {
            let Some(&at_ns) = capture.attached_at.get(member) else {
                // Admitted, not attached yet (deferred to a later extend).
                return unknown(UnknownReason::NotAttached);
            };
            since_ns = Some(since_ns.map_or(at_ns, |since| since.max(at_ns)));
        }
        // C7 C4: pair-insert evidence voids no-use for good — the edge
        // reads `uncounted`, sticky, whatever this pass proves.
        if since_ns.is_some()
            && let Some(reason) = &capture.pairs_uncounted
        {
            return unknown(UnknownReason::Uncounted(reason.clone()));
        }
        match since_ns {
            Some(_) if scope == ScopeVerdict::Cgroup => {
                unknown(UnknownReason::ScopeMembershipUnproven)
            }
            Some(_) if capture.health_unproven.is_some() || capture.pairs_unproven.is_some() => {
                None
            }
            Some(since_ns) => Some(CoverageNote::Watched { since_ns }),
            // Admitted with no endpoint: nothing could observe its use.
            None => unknown(UnknownReason::NotAttached),
        }
    }

    /// Stages the capture coverage note for one mapped edge, right after
    /// its mapping note (so the edge exists when the batch applies it).
    pub(super) fn stage_capture_coverage(
        &mut self,
        caller: CallerId,
        pid: u32,
        key: &ModuleKey,
        attach_key: Option<&AttachModuleKey>,
        verdict: Option<&AttachVerdict>,
    ) {
        let Some(attach_key) = attach_key else {
            return;
        };
        if self.coverage.capture.is_none() {
            return;
        }
        if !self.registry.edges_of(caller).any(|edge| {
            edge.has_probes_at_sight()
                && self
                    .registry
                    .module(edge.module)
                    .is_some_and(|module| module.key == *key)
        }) {
            let latest_ns = self.probes_set_ns(attach_key).unwrap_or(0);
            self.registry.note_probes_at_sight(caller, key, latest_ns);
        }
        // The stop replays this projection with the final receipt state.
        self.coverage.stop_reprojection.insert(
            (caller, key.clone()),
            (attach_key.clone(), verdict.cloned()),
        );
        let scope = self.capture_scope_verdict(caller, pid);
        if let Some(loss) = self.preadmission_holds(caller, pid, key) {
            self.downgrade(caller, Some(key.clone()), loss);
            return;
        }
        if let Some(note) = self.capture_coverage_note(scope, attach_key, verdict) {
            self.registry.note_coverage(caller, key, note);
        }
    }

    /// The edge's coverage as presented: the staged coverage, except a
    /// watched edge reads unknown while the binder holds a pending row of
    /// its caller's pid on its module (DR-LIVE-LABEL-LAG). The row is a
    /// first use that may belong to this caller, so the watch cannot
    /// claim quiet; the staged watch is untouched and resumes once the
    /// row binds elsewhere. Positives, staged unknowns, and edges no
    /// pending row matches read as staged. Every consumer (JSON, the
    /// event stream, dashboard frames) presents through this.
    pub(crate) fn presented_coverage(&self, edge: &EdgeRecord) -> UseCoverage {
        let staged = self.registry.coverage(edge);
        if !matches!(staged, UseCoverage::WatchedNoUse { .. }) {
            return staged;
        }
        let pid = self.adapter.record(edge.caller).map(|record| record.pid);
        let key = self.registry.module(edge.module).map(|record| &record.key);
        let (Some(pid), Some(key)) = (pid, key) else {
            return staged;
        };
        let pending = self.binder.pending_rows().any(|row| {
            row.host_tgid == pid
                && self
                    .witness_modules(row)
                    .is_ok_and(|modules| modules.contains(key))
        });
        if pending {
            UseCoverage::Unknown(UnknownReason::PendingFirstUse)
        } else {
            staged
        }
    }

    /// When the last probe of a library was set so far. A function that has
    /// none is another gap's matter.
    fn probes_set_ns(&self, key: &AttachModuleKey) -> Option<u64> {
        let capture = self.coverage.capture.as_ref()?;
        let ModuleMembers::Known(members) = self.attach_set.module_members(key)? else {
            return None;
        };
        members
            .iter()
            .filter_map(|member| capture.attached_at.get(member).copied())
            .max()
    }

    /// The attach set's key of a registry module.
    fn attach_key(&self, module: ModuleId) -> Option<AttachModuleKey> {
        let ModuleKey::Physical {
            dev_major,
            dev_minor,
            ino,
            sha256: Some(sha256),
        } = &self.registry.module(module)?.key
        else {
            return None;
        };
        Some(AttachModuleKey {
            object: scopekit_procfs::maps::ObjectKey {
                device: scopekit_procfs::maps::Device {
                    major: *dev_major,
                    minor: *dev_minor,
                },
                inode: *ino,
            },
            sha256: sha256.clone(),
        })
    }

    /// When the last probe of a registry module was set.
    fn module_probes_set_ns(&self, module: ModuleId) -> Option<u64> {
        self.probes_set_ns(&self.attach_key(module)?)
    }

    /// How many hooks of a module were set, failed or still waited when the
    /// capture ended. `None` before that, and for a module without hooks.
    pub(crate) fn module_hooks_at_stop(&self, module: ModuleId) -> Option<HookCounts> {
        let capture = self.coverage.capture.as_ref().filter(|one| one.stopped)?;
        let key = self.attach_key(module)?;
        let ModuleMembers::Known(members) = self.attach_set.module_members(&key)? else {
            return None;
        };
        let mut counts = HookCounts::default();
        for id in members {
            *capture.hook_count(*id, &mut counts) += 1;
        }
        Some(counts)
    }

    /// The hooks that were set; none without a capture.
    pub(crate) fn hooks_set(&self) -> usize {
        let capture = self.coverage.capture.as_ref();
        capture.map_or(0, |capture| capture.attached_at.len())
    }

    /// The hooks that still waited when the capture ended and that no library
    /// claims.
    pub(crate) fn unclaimed_hooks_waiting_at_stop(&self) -> usize {
        let Some(capture) = self.coverage.capture.as_ref().filter(|one| one.stopped) else {
            return 0;
        };
        let mut counts = HookCounts::default();
        for endpoint in self.attach_set.endpoints() {
            let claimed = self.attach_set.modules_with_member(endpoint.id).next();
            if claimed.is_none() {
                *capture.hook_count(endpoint.id, &mut counts) += 1;
            }
        }
        counts.waiting
    }

    /// What is known of the calls of the edge's program before its watch.
    pub(crate) fn earlier_calls(
        &self,
        edge: &EdgeRecord,
        coverage: &UseCoverage,
        times: &mut ProbeTimes,
    ) -> Option<EarlierCalls> {
        use crate::process::{There, record_there_at};
        let set_ns = *times
            .set_ns
            .entry(edge.module)
            .or_insert_with(|| self.module_probes_set_ns(edge.module));
        let capture = self.coverage.capture.as_ref();
        let first_look_ns = capture.and_then(|one| one.first_look_ns);
        let watch_began_ns = capture.map(|one| one.began_ns);
        let clocks = times.clocks;
        let began_later = |instant: u64| {
            let started = self
                .adapter
                .record(edge.caller)
                .and_then(|record| record.start_time);
            started.is_some_and(|tick| record_there_at(tick, instant, clocks) == There::BornLater)
                || self
                    .adapter
                    .image_began_ns(edge.caller)
                    .is_some_and(|began_ns| began_ns >= instant)
        };
        EarlierCalls::of(coverage, edge, set_ns, began_later, || {
            first_look_ns.is_some_and(|look| edge.mapping_first_seen_ns <= look)
                && !watch_began_ns.is_some_and(began_later)
        })
    }

    /// Whether `caller` (at `pid`) is the capture's scope incarnation.
    /// Binds the first matching caller.
    pub(super) fn capture_scope_verdict(&mut self, caller: CallerId, pid: u32) -> ScopeVerdict {
        let Some(capture) = self.coverage.capture.as_mut() else {
            return ScopeVerdict::Outside;
        };
        let scope = match capture.scope {
            CaptureScopeCoverage::System => return ScopeVerdict::Inside,
            CaptureScopeCoverage::Cgroup => return ScopeVerdict::Cgroup,
            CaptureScopeCoverage::Pid(scope) => scope,
        };
        if scope.pid != pid {
            return ScopeVerdict::Outside;
        }
        let start_time = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time);
        match (scope.start_time, start_time) {
            (Some(expected), Some(actual)) if expected != actual => return ScopeVerdict::Outside,
            (Some(_), Some(_)) => {}
            _ => return ScopeVerdict::Unproven,
        }
        match capture.bound {
            None => {
                capture.bound = Some(caller);
                ScopeVerdict::Inside
            }
            Some(bound) if bound == caller => ScopeVerdict::Inside,
            // Same incarnation, later image: an exec the entries may not
            // follow (custody reports it too).
            Some(_) => ScopeVerdict::LaterImage,
        }
    }
}

/// What many rows share when they are told of their earlier calls: the clocks
/// and, for each library, when its last probe was set.
pub(crate) struct ProbeTimes {
    clocks: Option<crate::process::RecordClocks>,
    set_ns: BTreeMap<ModuleId, Option<u64>>,
}

impl ProbeTimes {
    pub(crate) fn read() -> Self {
        Self {
            clocks: crate::clock::record_clocks(),
            set_ns: BTreeMap::new(),
        }
    }
}
