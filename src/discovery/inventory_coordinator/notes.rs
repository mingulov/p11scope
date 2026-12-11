//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Latch EXEC evidence loss for `domain` from the binder (exec
    /// shed, incomplete drains, ring loss, malformed records) and
    /// flip the domain's still-unjoined images. Idempotent per
    /// domain: the flip only touches `no_exec_record` verdicts, so
    /// repeat calls change nothing.
    pub(super) fn note_exec_loss_from_binder(&mut self, domain: NativeDomainId) {
        if self.exec_loss_domains.contains(&domain) {
            return;
        }
        if self.binder.lifecycle_loss_noted(domain) {
            self.exec_loss_domains.insert(domain);
            self.registry.flip_unbound_exec_loss(domain);
        }
    }

    /// Evaluates pre-arm arming from the lane's current attach stamps:
    /// every declared key with a live link and a real stamp feeds its watch;
    /// partial attachment stays unarmed for the declared set. Called after
    /// each receipt's stamps land. In this lane attach always carries its
    /// stamp (the facade stamps every attach), so a fully attached declared
    /// set always arms with a known instant.
    pub(super) fn note_prearm_receipt(&mut self) {
        if self.prearm_state.is_empty() {
            return;
        }
        let Some(capture) = self.capture.as_ref() else {
            return;
        };
        let mut links_by_object: BTreeMap<
            crate::discovery::identity::PinnedObjectId,
            Vec<crate::prearm_module::DeclaredLink>,
        > = BTreeMap::new();
        for (key, id) in &self.prearm_endpoints {
            let stamped = capture.attached_at.get(id).copied();
            links_by_object.entry(key.object).or_default().push(
                crate::prearm_module::DeclaredLink {
                    key: *key,
                    linked: stamped.is_some(),
                    stamped_at: stamped,
                },
            );
        }
        for (object, links) in &links_by_object {
            if let Some(watch) = self.prearm_state.get_mut(*object) {
                watch.evaluate_arm(links);
            }
        }
    }

    /// Latch COOKIE_CTL identity strain (slice 1, issue 9): the
    /// refusals are cumulative per capture, so the maximum stands;
    /// the spent flag uses the metrics seam's predicate. Sticky; runs
    /// for every witness batch, including terminal refreshes after
    /// stop.
    pub(super) fn note_identity_unavailable(&mut self, batch: &WitnessBatch) {
        let Some(control) = &batch.health.caller_control else {
            return;
        };
        self.identity_unavailable_refused =
            self.identity_unavailable_refused.max(control.unavailable);
        if control.next_ticket >= control.limit.max(1) {
            self.identity_budget_exhausted = true;
        }
    }

    /// Note the no-progress watchdog trip on every retained Joint
    /// feed, so staged calls left unsealed count once as
    /// `watchdog_no_progress` in the next publication.
    /// Record the typed cause of the run's first kept Joint hold error.
    pub(crate) fn set_joint_first_overload(&mut self, overload: bool) {
        self.joint_first_overload = overload;
    }

    /// Whether the run's first kept Joint hold error carries a typed
    /// overload cause ([`Self::set_joint_first_overload`]).
    pub(crate) fn joint_first_overload(&self) -> bool {
        self.joint_first_overload
    }

    pub(crate) fn note_joint_watchdog_trip(&mut self) {
        #[cfg(test)]
        {
            self.joint_watchdog_notes = self.joint_watchdog_notes.saturating_add(1);
        }
        self.registry.note_joint_watchdog_trip();
    }

    #[cfg(test)]
    pub(crate) fn joint_watchdog_notes_for_test(&self) -> u64 {
        self.joint_watchdog_notes
    }

    /// Snapshot the released lane's retained-decoder total for the
    /// verbose tails: call while the lane's drain still reads, before
    /// the handoff takes the live session away. Each release
    /// overwrites, so the retained value always names the last
    /// released lane.
    pub(crate) fn note_joint_decoder_malformed(&mut self, total: Option<u64>) {
        self.retained_decoder_malformed = total;
    }

    /// Disclose audit voids as counted scope gaps (scope round): one
    /// `joint_void_<subcause>_history_loss` gap per void since the last
    /// drain, like ingest-break voids. Scope-wide (not per process).
    /// Linked lanes only: S1-only lanes still count audit voids from
    /// S1 sheds; those name no Joint history loss and S1's own shed
    /// gaps already disclose them, so unlinked lanes advance the
    /// baseline without emitting a gap. With zero feeds there is no
    /// Joint history to lose, the quiet cells fail on any `loss`
    /// reason, and swallowing those counters ensures a later linked
    /// void discloses only itself.
    /// Idempotent: the baseline tracks the adapter's run-global
    /// counters, which retirement carries, so retries and repeated
    /// stop disclosures neither repeat nor lose a void. A replaced
    /// owner must carry its counters over: one that recounts from
    /// zero re-baselines instead, and the difference stays
    /// undisclosed.
    pub(crate) fn disclose_audit_void_gaps(&mut self) {
        use crate::semantics_objects::journal::{AUDIT_VOID_GAPS, JournalGap};
        let linked = self.registry.journal_linked();
        let split = self.joint_capture.adapter().joint_void_counts();
        for (index, gap) in AUDIT_VOID_GAPS.into_iter().enumerate() {
            // Gap-level disclosure: the two FaultChanged site buckets
            // merge into the one fault_changed gap.
            let total = match gap {
                JournalGap::FaultChanged => split
                    .audit_fault_changed_chain
                    .saturating_add(split.audit_fault_changed_reread),
                JournalGap::H3Loss => split.audit_h3_loss,
                JournalGap::Discarded => split.audit_discarded,
                JournalGap::Malformed => split.audit_malformed,
                JournalGap::CounterUnprovable => split.audit_counter_unprovable,
                JournalGap::FaultUnreadable => split.audit_fault_unreadable,
                JournalGap::ResourceUnavailable => split.audit_resource_unavailable,
                _ => 0,
            };
            let disclosed = &mut self.audit_voids_disclosed[index];
            let new = total.saturating_sub(*disclosed);
            *disclosed = total;
            if !linked {
                continue;
            }
            for _ in 0..new {
                self.note_scope_gap(
                    crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
                    format!("joint_void_{}_history_loss", gap.label()),
                );
            }
        }
    }

    /// Record that a running re-arm happened (diagnostics): later
    /// audit refusals count as after the first re-arm. Called by the
    /// machine on every re-arm success; instrumentation only.
    pub(crate) fn note_joint_running_rearm(&mut self) {
        self.joint_first_rearm_seen = true;
    }

    /// Note one stuck pass on reseeded feeds (see the registry:
    /// streaks degrade with a cooldown and a counted gap).
    pub(crate) fn note_reseeded_stuck_passes(
        &mut self,
        ids: &[crate::discovery::caller_registry::instance_input::RegistryInstanceId],
        now_ns: u64,
    ) {
        self.registry.note_reseeded_stuck_passes(ids, now_ns)
    }

    /// Stages one scope-level gap (no caller, module or PID) that
    /// publishes with the next commit: the run-wide PID-numbering
    /// mismatch (`pidns::numbering_gap`, review F4), capture failures,
    /// and the zero-pass stop diagnostic all ride this path.
    pub(crate) fn note_scope_gap(&mut self, subject: String, reason: String) {
        if subject == "inventory capture failed" {
            self.capture_failed = true;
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

    /// Snapshot the identity summary for output without blocking: a detached
    /// collection worker may hold the lock across session creation
    /// indefinitely, and the report path must never wait on it. A poisoned
    /// lock recovers its inner state, as before. When the lock is held,
    /// stages the summary-unavailable gap and yields no snapshot; output
    /// then omits the summary and the gap discloses why. Call after the run
    /// loop, before the terminal commit, so the gap (if any) renders.
    /// Post-loop no worker starts, so a free lock stays free: every output
    /// omission has its gap, and a healthy run snapshots identically.
    pub(crate) fn snapshot_identity_summary(
        &mut self,
        shared: &crate::inspect_system::IdentityShared,
    ) -> Option<crate::inspect_system::IdentitySummary> {
        match shared.try_lock() {
            Ok(guard) => Some(guard.summary()),
            Err(std::sync::TryLockError::Poisoned(poison)) => Some(poison.into_inner().summary()),
            Err(std::sync::TryLockError::WouldBlock) => {
                self.note_scope_gap(
                    crate::inspect_system::IDENTITY_SUMMARY_UNAVAILABLE_SUBJECT.into(),
                    crate::inspect_system::identity_summary_unavailable_reason(),
                );
                None
            }
        }
    }

    /// Stage the pass-heap reclaim stall gap at the terminal commit
    /// when the reclaim worker was busy or still holds transients (a
    /// close blocked, e.g. on a stopped FUSE daemon). True when a gap
    /// was staged.
    pub(crate) fn disclose_reclaim_stall(&mut self) -> bool {
        let counts = self.reclaim_counts();
        if counts.worker_busy == 0 && counts.held == 0 {
            return false;
        }
        self.note_scope_gap(
            "pass-heap reclaim stalled".into(),
            Self::reclaim_stall_reason(counts),
        );
        true
    }

    /// Latch the lane's journal linkage from its drain producers at
    /// machine init: the label reads `bootstrap_unavailable` instead
    /// of `journal_unavailable` on linked lanes before the first
    /// birth. The per-quantum birth-path latch stays as is.
    pub(crate) fn note_journal_linked(&mut self, linked: bool) {
        self.registry.note_journal_linked(linked);
    }

    /// Disclose the unlinked journal once per lane at machine init
    /// (O0): idempotent with the Births and stray-receipt sites, so
    /// the lane records exactly one `joint_journal_unavailable` row
    /// however many quanta run unlinked.
    pub(crate) fn disclose_joint_journal_unavailable_once(&mut self) {
        self.registry.disclose_joint_journal_unavailable_once();
    }

    /// Stages one pass-wide count-refresh loss boundary from the lane
    /// itself (P1-5 terminal-first): an incomplete terminal refresh
    /// demotes the retained counts to lower bounds exactly like a
    /// failed live read — a scope gap alone would leave them
    /// loss-free. The loss is a gap too, never silent loss.
    pub(crate) fn note_refresh_loss(&mut self, reason: String) {
        if let Some(recorder) = &mut self.diagnostics {
            if !self.diagnostic_refresh_loss {
                let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
                record.reason = Some(DiagnosticReason::CaptureLoss);
                recorder.record(record);
                self.diagnostic_refresh_loss = true;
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
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 starts native capture.
    pub(crate) fn begin_capture_coverage(&mut self, scope: CaptureScopeCoverage) {
        self.capture = Some(CaptureCoverage {
            scope,
            bound: None,
            attached_at: BTreeMap::new(),
            attached_ticks: BTreeMap::new(),
            failed: BTreeSet::new(),
            unproven: None,
            original_pid_exit: None,
            changed_objects: BTreeSet::new(),
            health_unproven: None,
            pairs_unproven: None,
            pairs_uncounted: None,
            last_clean_ns: None,
            prearm_first_loss: None,
            sweep_began_ns: None,
            preadmission: PreadmissionStash::new(PREADMISSION_STASH_LIMIT),
            stopped: false,
        });
    }

    /// Forgets a capture coverage whose capture never activated (the
    /// `--capture auto` fallback): the run is the scan lane again.
    pub(crate) fn abandon_capture_coverage(&mut self) {
        self.capture = None;
    }

    /// The reason an edge no coverage note reached reads (`scan_only` by
    /// default; the native lane sets `not_attached`).
    pub(crate) fn set_uncovered_reason(&mut self, reason: UnknownReason) {
        self.registry.set_uncovered_reason(reason);
    }

    /// Absorbs one extend receipt: attached endpoints with their instants,
    /// failed endpoints (sticky), and the scope custody.
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 forwards receipts.
    /// Stamp the initial-attach tick cutover once, right after the
    /// lane's initial attach completes (the lane start calls this once;
    /// later extends must not move the cutover).
    pub(crate) fn note_attach_ticks(&mut self) {
        if self.attach_ticks.is_none() {
            self.attach_ticks = crate::semantic_capture::current_uptime_ticks();
        }
    }

    pub(crate) fn note_extend_receipt(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        // Exec coverage is the binder's, whatever capture coverage holds.
        if let Some(coverage) = receipt.exec_coverage {
            self.holder_pool.reset();
            let gate = RetainedGate {
                adapter: &self.adapter,
                allowed: false,
                exit_witness: &self.leader_exit_witness,
                exit_allowed: false,
                pool: &self.holder_pool,
                hooks: &self.deferred_hooks,
            };
            self.binder
                .note_exec_coverage_with_validator(coverage, Some(&gate));
            self.record_holder_pool_exhaustion();
        }
        // Keymeta Task 7 (spec §17.4): the attach-side counted
        // `info_return_deferred` gap rides every receipt into the
        // join, before the capture-gated sections below.
        for _ in 0..receipt.info_return_deferred {
            self.info_join.note_return_deferred();
        }
        // Keymeta Task 7 (spec §17.4): the attach-side counted
        // `info_return_refused_hazard` gap rides along the same way.
        for _ in 0..receipt.info_return_refused_hazard {
            self.info_join.note_return_refused_hazard();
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
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        // One tick stamp per receipt (not per endpoint): every attach
        // in the receipt shares it.
        let receipt_ticks = crate::semantic_capture::current_uptime_ticks();
        for attached in &receipt.attached {
            capture.attached_at.insert(attached.id, attached.at_ns);
            if let Some(ticks) = receipt_ticks {
                capture.attached_ticks.insert(attached.id, ticks);
            }
        }
        for failed in &receipt.failed {
            capture.attached_at.remove(&failed.id);
            capture.attached_ticks.remove(&failed.id);
            capture.failed.insert(failed.id);
        }
        // The receipt's stamps just landed; feed the pre-arm watches.
        self.note_prearm_receipt();
        self.note_partial_attach(receipt, kind);
        if let Some(custody) = &receipt.custody {
            self.note_capture_custody(custody);
        }
    }

    /// O1 endpoint evidence: one gap per cause per module with new
    /// failures or deferrals in this receipt. Failed endpoints are
    /// sticky (never retried — bounded: every failed endpoint lands in
    /// exactly one receipt) and keep the failure subject; deferred
    /// endpoints are retried, but the deferral window's calls never
    /// come back, so the gap is sticky too even when a later receipt
    /// attaches the endpoint — under the deferral subject, never the
    /// failure one. Failed or deferred members make the module
    /// undercount, so its counted uses are lower bounds; the oracle
    /// withholds COUNT-EXACT over it (explicitly nonqualifying).
    /// Endpoints no module claims (evicted before the receipt) report
    /// run-wide. The subject and reason shapes are pinned verbatim:
    /// the oracle matches them. At stop each module's per-receipt
    /// deferral gaps gain one appended summary; concise folds the
    /// rows under it at render time. Every receipt kind stages rows
    /// and folds ids; only scan-pass receipts bump the pass span and
    /// per-pass peak (the activation receipt is not a scan pass).
    pub(super) fn note_partial_attach(&mut self, receipt: &ExtendReceipt, kind: ReceiptKind) {
        // Deferred endpoints dedupe: a receipt may carry the same
        // endpoint twice across its defer calls.
        let deferred: BTreeSet<EndpointId> = receipt
            .deferred
            .endpoints
            .iter()
            .map(|endpoint| endpoint.id)
            .collect();
        if receipt.failed.is_empty() && deferred.is_empty() {
            return;
        }
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        // Only scan-pass receipts count toward the pass span and peak.
        let count_pass = matches!(kind, ReceiptKind::Pass);
        let mut by_module: BTreeMap<AttachModuleKey, (usize, BTreeSet<EndpointId>)> =
            BTreeMap::new();
        let mut unclaimed = (0usize, BTreeSet::new());
        for failed in &receipt.failed {
            let owners: Vec<AttachModuleKey> = self
                .attach_set
                .modules_with_member(failed.id)
                .cloned()
                .collect();
            if owners.is_empty() {
                unclaimed.0 += 1;
            } else {
                for key in owners {
                    by_module.entry(key).or_default().0 += 1;
                }
            }
        }
        for id in &deferred {
            let owners: Vec<AttachModuleKey> =
                self.attach_set.modules_with_member(*id).cloned().collect();
            if owners.is_empty() {
                unclaimed.1.insert(*id);
            } else {
                for key in owners {
                    by_module.entry(key).or_default().1.insert(*id);
                }
            }
        }
        for (key, (failed_here, deferred_here)) in by_module {
            let (total, failed_total) = match self.attach_set.module_members(&key) {
                Some(ModuleMembers::Known(members)) => (
                    members.len(),
                    members
                        .iter()
                        .filter(|id| capture.failed.contains(id))
                        .count(),
                ),
                // Unrecorded membership: no cumulative total exists, so
                // the reason carries this receipt's new failures.
                _ => (0, failed_here),
            };
            let registry_key = attach_module_registry_key(&key);
            if failed_total > 0 {
                let mut parts = Vec::new();
                if total > 0 {
                    parts.push(format!(
                        "{failed_total} of {total} endpoints failed to attach (sticky, never retried)"
                    ));
                } else {
                    parts.push(format!(
                        "{failed_total} endpoints failed to attach (sticky, never retried)"
                    ));
                }
                parts.push("counted uses are lower bounds".to_string());
                // Keyed (F3-04): the module may be staged-but-uncommitted
                // (first-discovered this pass — receipts run pre-commit),
                // so the ID resolves at publication, after its mapping
                // commits, instead of reporting run-wide.
                self.registry.record_gap_for_key(
                    None,
                    registry_key.clone(),
                    None,
                    PARTIAL_ATTACH_SUBJECT.into(),
                    parts.join("; "),
                    None,
                );
            }
            if !deferred_here.is_empty() {
                let deferred_here_count = deferred_here.len();
                self.registry.record_gap_for_key(
                    None,
                    registry_key,
                    None,
                    DEFERRED_ATTACH_SUBJECT.into(),
                    format!(
                        "{deferred_here_count} endpoint(s) still deferred when the receipt closed; \
                         counted uses are lower bounds"
                    ),
                    None,
                );
                if count_pass {
                    let fold = self.deferral_folds.entry(Some(key)).or_default();
                    fold.passes += 1;
                    fold.max_deferred = fold.max_deferred.max(deferred_here_count);
                }
                for id in &deferred_here {
                    fold_deferred_id(
                        &mut self.deferral_folds,
                        &mut self.folded_deferral_ids,
                        &self.attach_set,
                        *id,
                    );
                }
            }
        }
        let (unclaimed_failed, unclaimed_deferred) = unclaimed;
        if unclaimed_failed > 0 {
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: PARTIAL_ATTACH_SUBJECT.into(),
                reason: format!(
                    "{unclaimed_failed} endpoint(s) with no recorded module failed to attach \
                     (sticky, never retried); counted uses are lower bounds"
                ),
                budget: None,
                units: None,
            });
        }
        if !unclaimed_deferred.is_empty() {
            let unclaimed_deferred_count = unclaimed_deferred.len();
            self.registry.record_gap(RegistryGap {
                caller: None,
                module: None,
                pid: None,
                subject: DEFERRED_ATTACH_SUBJECT.into(),
                reason: format!(
                    "{unclaimed_deferred_count} endpoint(s) with no recorded module still deferred \
                     when the receipt closed; counted uses are lower bounds"
                ),
                budget: None,
                units: None,
            });
            if count_pass {
                let fold = self.deferral_folds.entry(None).or_default();
                fold.passes += 1;
                fold.max_deferred = fold.max_deferred.max(unclaimed_deferred_count);
            }
            for id in &unclaimed_deferred {
                fold_deferred_id(
                    &mut self.deferral_folds,
                    &mut self.folded_deferral_ids,
                    &self.attach_set,
                    *id,
                );
            }
        }
    }

    /// Stashes the lane backlog still deferred when the stop lands for
    /// the paced fold below. The stash itself is a linear move; the
    /// per-id folded-probe and attribution run in the drain, one
    /// [`STOP_BACKLOG_IDS_PER_DRAIN`] credit per call, so no single
    /// stop step scans the backlog. Dropped (not stashed) without
    /// capture: an abandoned capture stages no deferral accounting.
    pub(crate) fn note_stop_backlog(&mut self, backlog: TargetDelta) {
        if self.capture.is_none() {
            return;
        }
        self.stop_backlog_pending
            .extend(backlog.endpoints.iter().map(|endpoint| endpoint.id));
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
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 forwards custody.
    pub(crate) fn note_capture_custody(&mut self, custody: &ScopeCustody) {
        let Some(capture) = self.capture.as_mut() else {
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
        if capture.original_pid_exit.is_some() {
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

    /// Absorbs one witness batch's health and custody: a counter rise
    /// demotes every watch (dated at the batch's health baseline, the
    /// earliest instant of the drop) and lets a new watch start only from
    /// the detecting read on; an unproven health withholds watches until a
    /// batch proves it again; changed objects make their modules unknown
    /// from now on. The pair precondition (`pair_precondition_failure`,
    /// sticky) withholds every watch without demoting one. A batch that
    /// completes a gap-free CALLER_USE sweep with proven health, the pair
    /// precondition intact, no rise, and held custody is the latest
    /// proven-clean instant: the `health_read_ns` of the batch that sweep
    /// began in, but never past its custody proof (`custody_proven_ns`, the
    /// last held poll) or its lifecycle drain horizon (`lifecycle_proven_ns`:
    /// any lifecycle loss found later dates at or after it, so it never
    /// falls inside an interval — what makes "nothing after stop" sound).
    /// A system-scope lifecycle loss is a sticky demotion (C5.2 D4): see
    /// `note_lifecycle_loss`; a batch carrying one is never clean.
    /// A batch that leaves a stamped row pending is never clean either:
    /// the row's use is undecided, so the proven-clean instant is not
    /// extended over it (DR-LIVE-LABEL-LAG). `stage_native` absorbs the
    /// batch before this runs, so this batch's rows are already pending.
    /// After stop the watch half stages nothing (forward the terminal
    /// read before `end_capture_coverage`), but count freshness still
    /// consumes: the post-stop terminal refresh stages through this
    /// same call, and a failure beginning there demotes the retained
    /// counts exactly like a live one (P1-5 terminal-first).
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 forwards batches.
    pub(crate) fn note_witness_batch(&mut self, batch: &WitnessBatch) {
        if let Some(recorder) = &mut self.diagnostics {
            let health = u16::from(batch.health_unproven.is_some())
                | (u16::from(batch.health_regression.is_some()) << 1)
                | (u16::from(!batch.read_failures.is_empty()) << 2)
                | (u16::from(batch.refresh_sweep_gaps) << 3)
                | (u16::from(batch.refresh_deadline_reached) << 4)
                | (u16::from(batch.lifecycle_loss.is_some()) << 5)
                | (u16::from(!batch.changed_objects.is_empty()) << 6)
                | (u16::from(!batch.health.failures.is_empty()) << 7)
                | (u16::from(batch.health.malformed_discovery != 0) << 8)
                | (u16::from(batch.health.pin_check_failures != 0) << 9)
                | (u16::from(batch.health.caller_evidence.is_some_and(|counters| {
                    counters[CallerEvidence::PairInsertFailure.counter_index() as usize] != 0
                })) << 10)
                | (u16::from(batch.sweep_gaps) << 11);
            if self.diagnostic_health != Some(health) {
                let mut record = DiagnosticRecord::new(DiagnosticKind::CaptureHealth);
                record.reason = (health != 0).then_some(DiagnosticReason::CaptureLoss);
                record.pre = Some(batch.health_baseline_ns);
                record.post = Some(batch.health_read_ns);
                recorder.record(record);
                self.diagnostic_health = Some(health);
            } else if health != 0 {
                recorder.note_reason(DiagnosticReason::CaptureLoss);
            }
        }
        self.note_count_freshness(batch);
        self.note_identity_unavailable(batch);
        let Some(capture) = self.capture.as_mut().filter(|capture| !capture.stopped) else {
            return;
        };
        // Sticky first loss for pre-arm truncation: the first batch carrying
        // a counter rise, unreadable health, or lifecycle loss latches its
        // baseline and the last clean read before it. First wins; a later
        // clean sweep must not wash the loss away.
        if capture.prearm_first_loss.is_none()
            && (batch.health_regression.is_some()
                || batch.health_unproven.is_some()
                || batch.lifecycle_loss.is_some())
        {
            let mut baseline = batch.health_baseline_ns;
            let mut cause = crate::render::PrearmWatchEnd::HealthLoss;
            if let Some(loss) = &batch.lifecycle_loss {
                baseline = baseline.min(loss.at_ns);
                cause = crate::render::PrearmWatchEnd::ScopeUncertain;
            }
            capture.prearm_first_loss = Some(PrearmFirstLoss {
                cause,
                baseline_ns: baseline,
                clean_before_ns: capture.last_clean_ns,
            });
        }
        capture.health_unproven = batch.health_unproven.clone();
        if capture.pairs_unproven.is_none() {
            capture.pairs_unproven = pair_precondition_failure(batch);
        }
        // C7 C4: a pair insert failure is sticky evidence that some
        // pair has use but no row. First sight only: the map never
        // deletes, so the first failure voids no-use for the capture.
        let uncounted_new = capture.pairs_uncounted.is_none();
        if uncounted_new && let Some(evidence) = batch.health.caller_evidence {
            let index = CallerEvidence::PairInsertFailure.counter_index() as usize;
            if let Some(&failed) = evidence.get(index)
                && failed > 0
            {
                capture.pairs_uncounted = Some(
                    format!(
                        "CALLER_EVIDENCE[{index}] PairInsertFailure showed {failed} failed pair insert(s)"
                    )
                    .into(),
                );
            }
        }
        capture
            .changed_objects
            .extend(batch.changed_objects.iter().copied());
        let custody_held = matches!(
            batch.custody,
            ScopeCustody::System | ScopeCustody::PidHeld | ScopeCustody::CgroupHeld
        );
        // Only a completed, gap-free CALLER_USE sweep has visited every row
        // present when it began, so it proves that sweep's first health
        // read; a bounded read that stopped mid-sweep proves nothing.
        let sweep_began_ns = *capture.sweep_began_ns.get_or_insert(batch.health_read_ns);
        if batch.sweep_completed {
            capture.sweep_began_ns = None;
        }
        if batch.sweep_completed
            && !batch.sweep_gaps
            && batch.health_unproven.is_none()
            && capture.pairs_unproven.is_none()
            && batch.health_regression.is_none()
            && custody_held
            && batch.lifecycle_loss.is_none()
            && capture.unproven.is_none()
            && !self.binder.has_stamped_pending()
        {
            let clean_ns = sweep_began_ns
                .min(batch.custody_proven_ns.unwrap_or(u64::MAX))
                .min(batch.lifecycle_proven_ns);
            capture.last_clean_ns = Some(
                capture
                    .last_clean_ns
                    .map_or(clean_ns, |last| last.max(clean_ns)),
            );
        }
        // The pair evidence demotes before the coincident loss demotion
        // (a PairInsertFailure rise is a watch-counter rise): demotions
        // only touch ongoing watches, so the first reason wins and
        // `uncounted` stands while both gaps stay recorded.
        if uncounted_new && let Some(reason) = capture.pairs_uncounted.clone() {
            self.registry
                .note_pairs_uncounted(reason, batch.health_baseline_ns);
        }
        if let Some(reason) = &batch.health_regression {
            self.registry.note_health_regression(
                reason.clone(),
                batch.health_baseline_ns,
                batch.health_read_ns,
            );
        }
        if let Some(loss) = &batch.lifecycle_loss {
            self.note_lifecycle_loss(loss);
        }
        self.note_capture_custody(&batch.custody);
    }

    /// Consumes one witness batch's count freshness (C7 C4 refresh
    /// loss): the batch's refresh failures, a completed-with-gaps
    /// refresh sweep, and a deadline-starved refresh sweep are count
    /// freshness, never silent: observed counts stand as lower bounds
    /// while every counted column reads lossy, withholding quiet.
    /// Bounded: one reason per batch (the first failure plus the
    /// count), memoized into gap repeats by the registry. Runs before
    /// AND after stop: a terminal-first failure demotes exactly like a
    /// live one (P1-5).
    pub(super) fn note_count_freshness(&mut self, batch: &WitnessBatch) {
        let refresh_failures: Vec<&String> = batch
            .read_failures
            .iter()
            .filter(|failure| crate::attach::capture::is_refresh_failure(failure))
            .collect();
        // F1: a starved refresh (the window deadline hit before the
        // sweep completed) leaves tracked rows unvisited with no
        // failures or gaps — their counts may be stale, so quiet is
        // withheld exactly like a failed read.
        let starved = batch.refresh_deadline_reached && !batch.refresh_sweep_completed;
        if !refresh_failures.is_empty() || batch.refresh_sweep_gaps || starved {
            let mut reason = match refresh_failures.as_slice() {
                [] if starved && !batch.refresh_sweep_gaps => {
                    "the count-refresh sweep was starved by the window deadline before completing; \
                     tracked rows went unvisited and their counts may be stale"
                        .to_string()
                }
                [] => "a count-refresh sweep skipped a tracked row".to_string(),
                [first] => format!("1 count-refresh read failure: {first}"),
                [first, ..] => format!(
                    "{} count-refresh read failures (first: {first})",
                    refresh_failures.len()
                ),
            };
            if batch.refresh_sweep_gaps && !refresh_failures.is_empty() {
                reason.push_str("; the sweep skipped a tracked row");
            }
            if starved && (!refresh_failures.is_empty() || batch.refresh_sweep_gaps) {
                reason.push_str("; the refresh sweep was also starved by the window deadline");
            }
            self.registry.note_refresh_loss(reason);
        }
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
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        let had_exit = capture.original_pid_exit.is_some();
        capture.original_pid_exit = None;
        if capture.stopped || capture.unproven.is_some() {
            // A later lifecycle loss revokes an honoured exit-only claim
            // while running; after stop nothing stages (frozen facts).
            if had_exit && !capture.stopped {
                self.registry.note_counted_loss();
            }
            return;
        }
        capture.unproven = Some(loss.reason.clone());
        self.registry.note_counted_loss();
        if let Some(recorder) = &mut self.diagnostics {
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
    #[cfg_attr(not(test), allow(dead_code))] // Task 6 C5 stops native capture.
    pub(crate) fn end_capture_coverage(&mut self, at_ns: u64) {
        if self.capture.as_ref().is_none_or(|capture| capture.stopped) {
            return;
        }
        // Projection lag: the last apply staged coverage before the final
        // extend attached its endpoints, so re-run that projection with
        // the final receipt state while the capture is still open.
        // Modules the final extend completed read watched, new failures
        // demote, and everything else recomputes identical (positives and
        // frozen intervals are never overridden). The replayed notes stage
        // ahead of the watch end below, so the freeze bounds them.
        let pending = std::mem::take(&mut self.stop_reprojection);
        for ((caller, key), (attach_key, verdict)) in pending {
            let Some(pid) = self.adapter.record(caller).map(|record| record.pid) else {
                continue;
            };
            self.stage_capture_coverage(caller, pid, &key, Some(&attach_key), verdict.as_ref());
        }
        self.stop_reprojection.clear();
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        capture.stopped = true;
        // Freeze the pre-arm stop boundary (C1): the published watch
        // interval ends here, never at a later publication read past the
        // detach. First wins: the loop-end freeze (if any) stands.
        self.prearm_stop.get_or_insert(Some(at_ns));
        if let Some(recorder) = &mut self.diagnostics {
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
        // The deferral summaries append now that no receipt can stage
        // another: one gap per module with the distinct total, the
        // pass count and the stop outcome. Runs once: a second call
        // returns at the stopped check above.
        self.fold_deferred_attach_gaps();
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
        let capture = self.capture.as_ref()?;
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
        if self.capture.is_none() {
            return;
        }
        // The stop replays this projection with the final receipt state.
        self.stop_reprojection.insert(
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

    /// Remember that one departed image's EXEC stash was pruned: a late
    /// row for it must read `exec_record_lost`, never `no_exec_record`.
    /// The bounded tombstone set keeps the distinction exact; past the
    /// bound the domain latches EXEC loss (conservative for every
    /// unjoined image there) and the overflow is counted.
    pub(super) fn note_exec_pruned(&mut self, cookie: DomainCookie, now_ns: u64) {
        if self.exec_pruned.len() < self.exec_pruned_cap {
            self.exec_pruned.insert(cookie, now_ns);
            return;
        }
        self.exec_pruned_overflow = self.exec_pruned_overflow.saturating_add(1);
        let domain = cookie.domain();
        if self.exec_loss_domains.insert(domain) {
            self.registry.flip_unbound_exec_loss(domain);
        }
    }

    /// One folded caller's Joint-terminal contributions, from the
    /// subset flags its member traversal derived: whether a folded
    /// edge named a seated-subset module and whether a folded instance
    /// did. Each flag derives per folded member inside the charged
    /// traversal, so no separate module scan runs here. Evaluated
    /// under the seated subset exactly like the terminal evaluates
    /// live rows.
    pub(super) fn note_folded_terminal_contribution(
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
            self.folded_terminal_missed = self.folded_terminal_missed.saturating_add(1);
        }
        if subset_edge && !subset_instanced && refused_mark {
            self.folded_terminal_refused = self.folded_terminal_refused.saturating_add(1);
        }
        if subset_instanced && !joined {
            self.folded_terminal_without_joins =
                self.folded_terminal_without_joins.saturating_add(1);
        }
    }

    /// The exit clocks went incomparable (a detection clock failed): BPF
    /// hook stamps and admission stamps may not share a clock. Updates
    /// both the coordinator's guard and the binder's retained-identity
    /// gate immediately, so a revalidation or exec-coverage decision that
    /// runs before the next staged batch still sees the current value.
    /// Takes the two fields (not `&mut self`) because the call sites hold
    /// disjoint borrows of the engine or attach set.
    pub(super) fn note_exit_clocks_incomparable(flag: &mut bool, binder: &mut NativeBinder) {
        *flag = false;
        binder.set_exit_clocks_comparable(false);
    }

    /// Stamps the kernel leader exit `hook_ts_ns` on every proven
    /// incarnation of `pid` whose leader was proven alive at or before
    /// it, keeping the earliest: that incarnation's own leader exit is
    /// the first leader exit of the tgid after its proven-alive instant
    /// (no other process can hold the tgid before it), so a later hook
    /// (a reused pid's) never replaces it. A missing own exit is ring
    /// loss, which vetoes the retained decision. System scope only: a
    /// cgroup filter can drop the own exit without any loss count.
    /// Without comparable clocks nothing is stamped. The scan
    /// pre-charges the pid's whole proven list against the staging's
    /// holder pool and defers the hook past it — never a partial
    /// stamp, so a deferred hook gates its pid's resolutions until
    /// the drain stamps it.
    pub(super) fn note_leader_exit_witness(&mut self, pid: u32, hook_ts_ns: u64) {
        if !self.exit_clocks_comparable || !matches!(self.engine.scope, Scope::System) {
            return;
        }
        if self.deferred_hooks.hook_state(pid) == ExitHookState::Blinded {
            // Hooks for a blinded pid change nothing: its rows
            // already fail closed under the named loss gap.
            return;
        }
        if !self.holder_pool.try_charge(self.adapter.proven_count(pid)) {
            self.push_deferred_hook(pid, hook_ts_ns);
            return;
        }
        self.stamp_leader_exit_hook(pid, hook_ts_ns);
    }

    /// THE shared finish function for settled-aggregate disclosure:
    /// every terminal path (capture, scan-only, scan-fallback,
    /// failed-startup tails) calls exactly this to publish the shed,
    /// unrouted, exhaustion, demoted-placement and INFO-lane
    /// accumulators as one immutable row per entry. Returns whether
    /// anything staged (callers commit only then); a repeat finds
    /// drained accumulators and stages nothing, so calling twice
    /// (or from overlapping tails) can never duplicate a row.
    pub(crate) fn disclose_settled_aggregates_for_final(&mut self) -> bool {
        let staged = self.registry.stage_settled_aggregates();
        // A trailing loss-window outage rows with the other settled
        // aggregates instead of dropping with the run.
        staged | self.flush_joint_loss_window_for_final()
    }

    pub(super) fn note_leader_exits(&mut self, batch: &DiscoveryBatch) {
        if !crate::pidns::numbering().agrees() {
            return;
        }
        self.drain_deferred_hooks();
        // All records drained after stop share one finite allowance.
        // Unproved final records are disposed, never queued for retry.
        let mut final_work = crate::process::leader_exit::LeaderExitReadBudget::for_commit();
        for record in &batch.records {
            // 6.14 Option A: kind 7 is a leader exit plus the mapping
            // summary (inventory objects never emit it; defensive).
            if !matches!(
                record.kind,
                DISCOVERY_KIND_LEADER_EXIT | DISCOVERY_KIND_LEADER_EXIT_MAPPINGS
            ) {
                continue;
            }
            let pid = (record.pid_tgid >> 32) as u32;
            self.note_leader_exit_witness(pid, record.hook_ts_ns);
            let Some(caller) = self.adapter.live_id(pid) else {
                continue;
            };
            // A hook that predates the live incarnation's admission
            // detection is the old image's delayed record (or a reused
            // pid's): PID equality alone cannot select the live
            // caller. The boundary is the actual detection time, never
            // the pass-start clock. Under an unknown clock offset the
            // guard stays off and the exit records: never silently
            // suppress a genuine exit.
            if !self.exit_clocks_comparable {
                if !self.exit_clock_gap_noted {
                    self.exit_clock_gap_noted = true;
                    self.registry.record_gap(RegistryGap {
                        caller: Some(caller),
                        module: None,
                        pid: Some(pid),
                        subject: "leader-exit clocks unvalidated".into(),
                        reason: "the observer's time-namespace offset is unknown, so BPF hook \
                             timestamps and admission stamps may not share a clock; the \
                             stale-exit guard is disabled and exits record unfiltered"
                            .into(),
                        budget: None,
                        units: None,
                    });
                }
            } else if self
                .adapter
                .record(caller)
                .is_some_and(|incarnation| record.hook_ts_ns < incarnation.admitted_ns)
            {
                continue;
            }
            if self.stopped {
                self.adjudicate_stopped_leader_exit(
                    caller,
                    pid,
                    record.hook_ts_ns,
                    batch.domain,
                    &mut final_work,
                );
            } else {
                self.defer_leader_exit(caller, pid, record.hook_ts_ns, batch.domain);
            }
        }
    }

    pub(super) fn note_retirement_metadata_refusal(&mut self, caller: CallerId) {
        if self.diagnostics.is_some() {
            let mut record = DiagnosticRecord::new(DiagnosticKind::OwnershipTransition);
            self.diagnostic_identity(&mut record, caller);
            record.reason = Some(DiagnosticReason::BudgetRefused);
            record.context_unavailable = true;
            if let Some(recorder) = &mut self.diagnostics {
                recorder.record(record);
            }
        }
        let limit = self.registry.limits().max_edges;
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: None,
            subject: "count retirement metadata refused".into(),
            reason: "the bounded retirement metadata was not retained; ordinary exact single-owner counting continues, but a later ownership change has unknown count eligibility and cannot recover".into(),
            budget: Some(BudgetRefusal {
                resource: "inventory_count_retirements",
                limit,
                requested: limit.saturating_add(1),
            }),
            units: None,
        });
    }

    /// R-C51-1 (fail-safe): an unbound CALLER_USE row of `pid` — refused
    /// as `before_admission` or unmatched for any other reason — is the
    /// pair's only row ever (BPF inserts it `NOEXIST` and never deletes
    /// it), so a later use of that module by `pid` leaves no row and no
    /// watch of it can be a fact. Every caller record of `pid` (live or
    /// retired: a reused pid also downgrades, failing safe) reads
    /// `use_before_admission` on those modules, and so does any caller
    /// admitted with `pid` later (`stage_capture_coverage`) unless both
    /// start times are known and differ. Entries of exited or reused pids
    /// are pruned (R-C51-5) before the stash may overflow. Past the
    /// stash bound every caller of the scope reads it, with a gap. A row
    /// left unbound by lifecycle loss downgrades the same way but reads
    /// `loss` (R-C51-3): the loss, not an early use, is what it shows.
    /// A `NoLiveCaller`/`CallerExited` row provably inside a holder's
    /// lifetime (its `first_seen_ns` is at or before `row_ns`, and a
    /// retired holder's `last_seen_ns` is strictly after it) reads
    /// `caller_exited_before_match`: the caller exited before the row
    /// could be matched, not before admission. A retained row that an
    /// exec record voids still reads `use_before_admission` even when
    /// its admission provably predates the row: only exit-miss rows get
    /// the post-admission wording, and `use_before_admission` is the
    /// general fail-safe label for every other unbound row (exec-voids
    /// are never relabeled as exits).
    pub(super) fn note_preadmission(
        &mut self,
        pid: u32,
        modules: &[Option<ModuleKey>],
        unbound: UnboundReason,
        row_ns: u64,
    ) {
        let loss = unbound == UnboundReason::LifecycleLoss;
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        let stash = &mut capture.preadmission;
        if stash.overflowed {
            stash.refused += modules.len() as u64;
            return;
        }
        let source = self.adapter.source();
        // An entry of an earlier holder of this pid no longer applies.
        stash.prune_pid(pid, source);
        let mut fresh: Vec<Option<ModuleKey>> = Vec::new();
        for module in modules {
            let held = stash.entries.get(&pid).is_some_and(|entry| {
                entry.modules.contains_key(module) || entry.modules.contains_key(&None)
            });
            if held {
                continue;
            }
            if stash.len >= stash.limit {
                stash.prune(source);
            }
            if stash.len >= stash.limit {
                stash.overflowed = true;
                stash.refused += 1;
                self.registry.record_gap(RegistryGap {
                    caller: None,
                    module: None,
                    pid: None,
                    subject: "native pre-admission rows past their bound".into(),
                    reason: format!(
                        "more than {} (pid, module) pairs of unbound CALLER_USE rows: a caller's \
                         use before its admission can no longer be told apart, so every watch \
                         of this capture reads unknown use_before_admission",
                        stash.limit
                    ),
                    budget: None,
                    units: None,
                });
                let callers: Vec<CallerId> =
                    self.adapter.records().map(|record| record.id).collect();
                for caller in callers {
                    self.registry.note_use_before_admission(caller, None);
                }
                return;
            }
            let entry = stash
                .entries
                .entry(pid)
                .or_insert_with(|| PreadmissionEntry {
                    start_time: source.start_time(pid),
                    modules: BTreeMap::new(),
                });
            entry.modules.insert(module.clone(), loss);
            stash.len += 1;
            fresh.push(module.clone());
        }
        if fresh.is_empty() {
            return;
        }
        let callers: Vec<CallerId> = self
            .adapter
            .records()
            .filter(|record| record.pid == pid)
            .map(|record| record.id)
            .collect();
        let exit_unbound = matches!(
            unbound,
            UnboundReason::NoLiveCaller | UnboundReason::CallerExited
        );
        for caller in callers {
            // A live-miss row inside this holder's lifetime is a
            // post-admission exit, never a use before admission: the
            // admission is at or before the row, and a retired holder's
            // observed exit is strictly after it.
            let post_admission_exit = exit_unbound
                && self.adapter.record(caller).is_some_and(|record| {
                    record.first_seen_ns <= row_ns
                        && (!record.retired || row_ns < record.last_seen_ns)
                });
            for module in &fresh {
                if post_admission_exit {
                    self.registry
                        .note_caller_exited_before_match(caller, module.clone());
                } else {
                    self.downgrade(caller, module.clone(), loss);
                }
            }
        }
    }

    /// Record an applied pass's tasks: examined members (deep-scanned
    /// and maps-matched) join next-pass freshness after pruning to the
    /// pass enumeration, while every enumerated member joins cross-pass
    /// enumeration memory for the terminal stop diff. Memory-unavailable,
    /// unreadable, exited and not-selected members stay fresh so the
    /// next pass retries them. The pass's sweep digests replace the
    /// deep-scan skip priors wholesale, and its watch-feeding mappers
    /// group by object for next-pass representatives. Discarded passes
    /// record nothing.
    pub(super) fn note_applied_scan_tasks(&mut self, catalog: &crate::inspect_system::Catalog) {
        self.maps_prior = catalog.sweep_digests.clone();
        // Group watch-feeding mappers by prior object: next pass one
        // live stable member per group re-decodes as its representative
        // and the stable peers skip into maps matches. Members mapping
        // solely refused/unresolved objects join no group and skip
        // safely (their modules carry no watch, so no edge can flap).
        // A re-admission a skip would miss waits for the backstop at
        // most. Dangling indices cannot occur (both lists are built
        // together); if they ever do, each dangling mapper files as a
        // per-pid singleton, failing toward never-skip rather than
        // risking a flap or a false grouping.
        let mut groups: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
        for process in &catalog.processes {
            for index in &process.objects {
                match catalog.objects.get(*index) {
                    Some(object) if object.admission.feeds_watch() => {
                        groups.entry(*index).or_default().insert(process.pid);
                    }
                    Some(_) => {}
                    None => {
                        groups
                            .entry(catalog.objects.len() + process.pid as usize)
                            .or_default()
                            .insert(process.pid);
                    }
                }
            }
        }
        groups.retain(|_, members| !members.is_empty());
        self.mapper_groups_prior = groups;
        let current: BTreeMap<u32, Option<u64>> = catalog
            .processes
            .iter()
            .map(|process| {
                (
                    process.pid,
                    process
                        .generation
                        .as_ref()
                        .and_then(|member| member.start_time),
                )
            })
            .collect();
        // Enumeration memory keeps the latest pass only: tasks this
        // pass no longer enumerates leave before the inserts, so
        // departed churn children never accumulate across passes. A
        // live task this pass missed over-reports as unknown at the
        // stop — the safe direction, like the overflow sweep below.
        retain_current_tasks(&mut self.ever_enumerated, &current);
        // Feed the pass cursor one typed outcome plus own spend per
        // enumerated member. A deep scan a truncating gap cut short
        // examined nothing to completion: budget stops on proven
        // own-exhaustion accrue toward demotion, other truncations stay
        // fresh for retry, and unattempted members stay never-attempted
        // ahead of retries; only a completed scan or a maps match clears
        // the streak. Own spend accumulates for fair-share ordering.
        let cut_short = Self::truncated_member_pids(catalog);
        let hog_threshold = self
            .engine
            .budget
            .pass_owner_ref()
            .work_allowance_for_scheduling();
        let mut outcomes = Vec::with_capacity(catalog.processes.len());
        for process in &catalog.processes {
            let task = (
                process.pid,
                process
                    .generation
                    .as_ref()
                    .and_then(|member| member.start_time),
            );
            self.ever_enumerated.insert(task);
            outcomes.push((
                task,
                Self::member_outcome(process, &cut_short, hog_threshold),
                process.own_work,
            ));
        }
        let live_pids: BTreeSet<u32> = catalog
            .processes
            .iter()
            .map(|process| process.pid)
            .collect();
        // Demoted tasks whose scan completes this pass: their
        // scheduling note clears (the demotion ended).
        let completed_demoted: Vec<u32> = {
            let cursor = self.engine.budget.pass_owner().cursor_mut();
            outcomes
                .iter()
                .filter(|(task, outcome, _)| {
                    *outcome == crate::discovery::scan_pass::MemberOutcome::Examined
                        && cursor.is_demoted(task)
                })
                .map(|(task, _, _)| task.0)
                .collect()
        };
        let newly_demoted = self
            .engine
            .budget
            .pass_owner()
            .cursor_mut()
            .note_member_outcomes(&outcomes);
        self.engine
            .budget
            .pass_owner()
            .cursor_mut()
            .prune_to_live(&live_pids);
        // The demotion row is scheduling, never a loss: the budget
        // stops that caused it keep their own rows. A typed note while
        // the member stays demoted; it clears once a scan completes.
        for pid in completed_demoted {
            self.registry.classify_gap(
                member_demotion_row(pid),
                crate::discovery::caller_registry::GapClass::Cleared,
            );
        }
        for (pid, _) in newly_demoted {
            self.registry.record_note(
                member_demotion_row(pid),
                crate::discovery::caller_registry::NoteKind::MemberDemoted,
            );
        }
        self.evict_enumerated_overflow();
    }

    /// A collection the stop discarded before apply: inspect the dropped
    /// catalog, read-only over admission, for members the coordinator
    /// never admitted. Attributable members that map a provider —
    /// deep-scan provider tables or interfaces, or a maps-match against
    /// a pinned provider — leave one named gap for their unobserved
    /// calls; unscanned members (`NotSelected` past the cap, or
    /// `Unreadable` whose member gaps drop with the catalog) leave one
    /// bounded gap naming their unknown provider mappings, so an
    /// in-window process enumerated only in a discarded collection is
    /// never silent. Provider-free and newcomer-free discards stay
    /// silent. Cgroup retained collections carry transaction state
    /// rather than final scan verdicts, so provider mappings there stay
    /// unjudged.
    pub(crate) fn note_discarded_collection(
        &mut self,
        collected: &crate::inventory_capture::CollectedPass,
    ) {
        let crate::inventory_capture::CollectedPass::Legacy(Ok(catalog)) = collected else {
            return;
        };
        let mut provider_pids: BTreeSet<u32> = BTreeSet::new();
        for object in &catalog.objects {
            for observation in &object.observations {
                if !observation.tables.is_empty() || !observation.interfaces.is_empty() {
                    provider_pids.insert(observation.pid);
                }
            }
        }
        for process in &catalog.processes {
            if self.adapter.live_id(process.pid).is_some() {
                continue;
            }
            if !process.status.attributable() {
                continue;
            }
            let maps_provider = process.status == crate::inspect_system::MemberStatus::MapsMatched
                || provider_pids.contains(&process.pid);
            if maps_provider {
                // Same phenomenon class as the discovery Engine's
                // stop-time mark, reworded for this seam: the mapping may
                // predate the stop; the drop happened while stopping.
                self.note_scope_gap(
                    "live inventory transaction".into(),
                    "a process mapping a provider was dropped before it was admitted, while the capture was stopping; its calls were not observed".into(),
                );
                break;
            }
        }
        let mut unscanned: BTreeSet<u32> = BTreeSet::new();
        for process in &catalog.processes {
            if self.adapter.live_id(process.pid).is_some() {
                continue;
            }
            if !matches!(
                process.status,
                crate::inspect_system::MemberStatus::NotSelected { .. }
                    | crate::inspect_system::MemberStatus::Unreadable { .. }
            ) {
                continue;
            }
            unscanned.insert(process.pid);
        }
        if !unscanned.is_empty() {
            let listed: Vec<u32> = unscanned.iter().copied().collect();
            let pids = Self::bounded_pid_list(unscanned.len(), &listed);
            self.note_scope_gap(
                "dropped collection coverage".into(),
                format!(
                    "{} process(es) in the dropped collection were not scanned; their provider mappings are unknown ({pids})",
                    unscanned.len()
                ),
            );
        }
    }

    /// Terminal EXEC-newcomer disclosure: hooks still pending after the
    /// last completed scan pass started too late to be scanned, so one
    /// scope gap names their unknown provider mappings; the accumulated
    /// short-lived count names the programs that started and exited
    /// between passes. Silent when nothing is pending or counted, or no
    /// scan completed (the zero-pass diagnostic owns that run). Cgroup
    /// scope stays unjudged (transaction coverage, not scan passes).
    /// Drains every count, so a repeated terminal call stays silent.
    ///
    /// Test-only: production terminal paths disclose the counted gap
    /// through `note_short_lived_never_scanned` beside the stop-diff
    /// disclosure (which already names the pending pids), so staging
    /// this count-only pending gap there would double-report.
    #[cfg(test)]
    pub(crate) fn note_post_pass_exec_newcomers(&mut self) {
        let pending = std::mem::take(&mut self.pending_exec_newcomers);
        if !self.completed_scan_pass {
            // Drain the counts silently; the zero-pass diagnostic owns this run.
            self.note_short_lived_never_scanned();
            return;
        }
        if !pending.is_empty() {
            self.note_scope_gap(
                "discovery coverage ended before stop".into(),
                format!(
                    "{} process(es) started after the last completed pass and were not scanned; their provider mappings are unknown",
                    pending.len()
                ),
            );
        }
        self.note_short_lived_never_scanned();
    }

    /// Terminal short-lived disclosure: stage the accumulated
    /// never-scanned count (plus untracked arrivals) as its named gap.
    /// The pending population itself is NOT named here: the stop-diff
    /// disclosure (`note_post_pass_newcomers`) already names those
    /// pids, so naming them again would double-report. Silent when
    /// nothing was counted or no scan completed (drains either way, so
    /// a repeated terminal call stays silent). True when anything
    /// staged, so the tail can publish it.
    pub(crate) fn note_short_lived_never_scanned(&mut self) -> bool {
        let confirmed = std::mem::take(&mut self.short_lived_never_scanned);
        let untracked = std::mem::take(&mut self.short_lived_untracked);
        if !self.completed_scan_pass || (confirmed == 0 && untracked == 0) {
            return false;
        }
        self.note_scope_gap(
            SHORT_LIVED_NEVER_SCANNED_SUBJECT.into(),
            short_lived_never_scanned_reason(confirmed, untracked),
        );
        true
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
        if self.reported_callers_never_admitted {
            return false;
        }
        self.reported_callers_never_admitted = true;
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
        missed = missed.saturating_add(self.folded_terminal_missed);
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
        if self.reported_admitted_without_joins {
            return false;
        }
        self.reported_admitted_without_joins = true;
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
        missed = missed.saturating_add(self.folded_terminal_without_joins);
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
        if self.reported_callers_refused_admission {
            return false;
        }
        self.reported_callers_refused_admission = true;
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
        refused = refused.saturating_add(self.folded_terminal_refused);
        if refused == 0 {
            return false;
        }
        self.note_scope_gap(
            CALLERS_REFUSED_ADMISSION_SUBJECT.into(),
            callers_refused_admission_reason(refused),
        );
        true
    }

    /// Disclose one settled void disposal's fenced history loss: the
    /// same subject and reason the machine emits on completion.
    pub(super) fn note_staged_disposal_history_loss(&mut self) {
        self.note_scope_gap(
            crate::inventory_present::JOINT_RETAINED_S1_SUBJECT.to_string(),
            format!(
                "joint_void_{}_history_loss",
                crate::semantics_objects::journal::joint_driver::INGEST_BREAK_VOID_GAP.label()
            ),
        );
    }
}
