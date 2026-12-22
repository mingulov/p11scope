//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantic_capture.rs

use super::*;

impl SemanticCapture {
    pub(super) fn accept_scan(
        &mut self,
        io: &mut impl CaptureIo,
        proof: ImageScanProof,
        job: &ScanJob,
        fence: u64,
        report: &mut TickReport,
    ) {
        self.accept_scan_with(io, proof, job, fence, report, AcceptMode::Tick);
    }

    /// The one accept behavior for tick and cadence scans. The tick
    /// reads the retained attachment here and may bind or rebind the
    /// task; the cadence passes the target its strided proof already
    /// identity-checked and refreshes only an existing current binding
    /// for the same pin. With at most one current binding per pin (the
    /// only insertion below retires the others first), that refresh
    /// has no prior image to retire, so it skips the binding walk.
    pub(super) fn accept_scan_with(
        &mut self,
        io: &mut impl CaptureIo,
        proof: ImageScanProof,
        job: &ScanJob,
        fence: u64,
        report: &mut TickReport,
        mode: AcceptMode,
    ) {
        // Production calls this immediately after the fresh synchronous scan
        // and its postscan audit. No deferred seal queue can roll bindings back.
        if proof.domain() != self.router.domain()
            || proof.image() != job.image
            || proof.file_slot() != job.endpoint.file_slot
            || proof.fence() != fence
            || fence != self.router.fence()
        {
            report.scan_refusals.push(ImageQueryRefusal::Fence);
            #[cfg(test)]
            self.last_refusal_by_key_for_test
                .insert(job.key(), ImageQueryRefusal::Fence);
            return;
        }
        if io.endpoint(job.slot) != Some(job.endpoint) {
            report.scan_refusals.push(ImageQueryRefusal::Custody);
            #[cfg(test)]
            self.last_refusal_by_key_for_test
                .insert(job.key(), ImageQueryRefusal::Custody);
            return;
        }
        if let Some(existing) = self.bindings.get(&job.image.task_cookie) {
            if existing.domain != self.router.domain()
                || !Arc::ptr_eq(&existing.pin, &job.pin)
                || job.image.exec_id < existing.image.exec_id
                || !existing.current
            {
                report.scan_refusals.push(ImageQueryRefusal::Custody);
                #[cfg(test)]
                self.last_refusal_by_key_for_test
                    .insert(job.key(), ImageQueryRefusal::Custody);
                return;
            }
        } else if matches!(mode, AcceptMode::Refresh { .. }) {
            // A refresh never binds a new task: that is the tick's job.
            report.scan_refusals.push(ImageQueryRefusal::Custody);
            #[cfg(test)]
            self.last_refusal_by_key_for_test
                .insert(job.key(), ImageQueryRefusal::Custody);
            return;
        } else if self.bindings.len() >= self.limits.bindings {
            self.refuse_binding(job.image, report);
            return;
        }
        // A refresh refreshes the exact current binding only.
        let refresh = match mode {
            AcceptMode::Refresh { watched } => {
                if self
                    .bindings
                    .get(&job.image.task_cookie)
                    .is_none_or(|existing| existing.image != job.image)
                {
                    report.scan_refusals.push(ImageQueryRefusal::Custody);
                    #[cfg(test)]
                    self.last_refusal_by_key_for_test
                        .insert(job.key(), ImageQueryRefusal::Custody);
                    return;
                }
                Some(watched.map(|watched| *watched))
            }
            AcceptMode::Tick => None,
        };
        let prior_ids =
            self.router
                .current_instances(self.router.domain(), job.image, job.endpoint.file_slot);
        let epochs = proof.epochs();
        let refreshed = refresh.is_some();
        let (watched, identity_checked) = match refresh {
            Some(watched) => (watched, true),
            None => (io.retained_attachment(job.slot).ok(), false),
        };
        let (outcome, mut resolved) = self.router.observe(proof);
        let accepted = matches!(
            outcome,
            ObserveOutcome::New | ObserveOutcome::Continued | ObserveOutcome::AdmittedFirst
        );
        // These losses come from the actual eviction, not a counter inference.
        for loss in self.router.take_observation_losses() {
            self.invalidate(
                InvalidationScope::InstancesRetired {
                    image: loss.image,
                    file_slot: loss.file_slot,
                    ids: loss.ids,
                },
                report,
            );
        }
        // B17 W1: drain the newly tainted identities beside the losses.
        // Draining reports the qualification; the router keeps its sticky
        // taint and counters. Non-verdict: no outcome or decision changes.
        for disclosure in self.router.take_reload_not_excluded() {
            report.reload_not_excluded.push(ReloadNotExcludedReport {
                label: RELOAD_NOT_EXCLUDED_LABEL,
                image: disclosure.image,
                file_slot: disclosure.file_slot,
                ids: disclosure.ids,
            });
        }
        let counters = self.router.counters();
        report.continued_across_global = counters.continued_across_global;
        report.joined_across_global = counters.joined_across_global;
        if outcome == ObserveOutcome::New && !prior_ids.is_empty() {
            self.invalidate(
                InvalidationScope::InstancesRetired {
                    image: job.image,
                    file_slot: job.endpoint.file_slot,
                    ids: prior_ids,
                },
                report,
            );
        }
        if outcome == ObserveOutcome::CoverageFault {
            self.invalidate(
                InvalidationScope::File {
                    image: job.image,
                    file_slot: job.endpoint.file_slot,
                },
                report,
            );
        }
        if accepted && !self.exhausted {
            let prior: Vec<_> = if refreshed {
                #[cfg(test)]
                debug_assert!(
                    self.bindings.values().all(|binding| !binding.current
                        || binding.image == job.image
                        || !Arc::ptr_eq(&binding.pin, &job.pin)),
                    "at most one current binding per pin"
                );
                Vec::new()
            } else {
                #[cfg(test)]
                {
                    self.walk_units_for_test += self.bindings.len();
                }
                self.bindings
                    .values()
                    .filter(|binding| {
                        binding.current
                            && binding.image != job.image
                            && Arc::ptr_eq(&binding.pin, &job.pin)
                    })
                    .map(|binding| binding.image)
                    .collect()
            };
            for image in prior {
                self.bindings
                    .get_mut(&image.task_cookie)
                    .expect("retained binding")
                    .current = false;
                let retired = self.router.retire_image(image);
                self.invalidate(InvalidationScope::ImageRetired(image), report);
                self.resolve(retired, report);
            }
            self.bindings.insert(
                job.image.task_cookie,
                TaskBinding {
                    domain: self.router.domain(),
                    image: job.image,
                    pin: job.pin.clone(),
                    current: true,
                    ended: None,
                },
            );
            let ids = self.router.current_instances(
                self.router.domain(),
                job.image,
                job.endpoint.file_slot,
            );
            if self.router.current_partition_matches(
                self.router.domain(),
                job.image,
                job.endpoint.file_slot,
                epochs,
                fence,
                &ids,
            ) && let Some(watched) = watched
                && (identity_checked || watched.check_unchanged() == Ok(true))
            {
                // A proved join restores the pending call before this
                // same scan spends its mark. Resolving afterwards could
                // re-arm the just-emitted offer on an unchanged poll.
                self.resolve(std::mem::take(&mut resolved), report);
                let sighting =
                    outcome == ObserveOutcome::New || outcome == ObserveOutcome::AdmittedFirst;
                // Even a new sighting needs the exact original for its
                // cut; an older armed call cannot authorize this one.
                let offered = job.birth_cut.as_ref().is_some_and(|(_, quantum)| {
                    self.router
                        .note_birth_offer(job.image, job.endpoint.file_slot, *quantum)
                });
                let birth_retry = outcome == ObserveOutcome::Continued && offered;
                // A re-offer eviction arms a one-observation
                // cooldown: this first re-observation carries no
                // birth (the evicted sibling's journal domain is
                // refused only in this batch's later audit), and
                // notes no mint. The coordinator re-marks the key
                // on its next admission, whose observation mints.
                let cooled = sighting
                    && self
                        .router
                        .take_birth_reoffer_cooldown(job.image, job.endpoint.file_slot);
                let birth = if (!cooled && sighting && offered) || birth_retry {
                    job.birth_cut
                        .clone()
                        .map(|(cut, quantum)| (self.identity, cut, quantum))
                } else {
                    None
                };
                let formed = birth.is_some();
                if formed {
                    self.birth_offers_formed = self.birth_offers_formed.saturating_add(1);
                } else if cooled && sighting && offered {
                    self.birth_cooled_withheld = self.birth_cooled_withheld.saturating_add(1);
                }
                report.current.push(CurrentPartitionReceipt {
                    domain: self.router.domain(),
                    image: job.image,
                    pin: job.pin.clone(),
                    endpoint: job.endpoint,
                    attachment_slot: job.slot,
                    watched,
                    epochs,
                    fence,
                    deadline: job.deadline,
                    ids,
                    birth,
                    birth_retry,
                });
                // The admitted mint installed: later admissions for this
                // key stay plain continuations, so at most one birth per
                // key ever reaches the seal. A tick without a birth cut
                // attaches nothing and notes nothing: the next admission
                // re-marks the key and the mint retries.
                if formed && outcome == ObserveOutcome::AdmittedFirst {
                    self.router.note_minted(job.image, job.endpoint.file_slot);
                }
            }
        }
        report.observations.push(outcome);
        // Invalidation exhaustion cannot leak a previously computed join.
        if self.exhausted {
            self.resolve(
                resolved
                    .into_iter()
                    .map(|(token, _)| (token, Route::Unknown(UnknownReason::AuthorityExhausted)))
                    .collect(),
                report,
            );
        } else {
            self.resolve(resolved, report);
        }
    }

    pub(super) fn tick_with(&mut self, io: &mut impl CaptureIo) -> anyhow::Result<TickReport> {
        let mut report = self.tick_with_inner(io, None)?;
        self.stamp_disposition(&mut report);
        Ok(report)
    }

    pub(super) fn tick_collected_with(
        &mut self,
        io: &mut impl CaptureIo,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> anyhow::Result<TickReport> {
        anyhow::ensure!(
            io.domain() == Some(self.router.domain()),
            "foreign semantic Session"
        );
        anyhow::ensure!(!self.stopped, "semantic capture stopped");
        quantum
            .h0_input(self.router.domain(), self.limits.records)
            .map_err(|reason| anyhow::anyhow!("retained semantic collection: {reason:?}"))?;
        // Pin before routing, including a tick that later refuses. A second
        // Capture must not consume an original after a partial first tick.
        quantum
            .pin_h0_owner(CollectedH0Owner(self.identity))
            .map_err(|reason| anyhow::anyhow!("retained semantic owner: {reason:?}"))?;
        // Snapshot before delivery borrows the quantum: latch the
        // first failed audit for the stuck-transaction diagnostic.
        #[cfg(test)]
        let audit = quantum.collection_audit_for_test();
        let delivery = quantum
            .h0_delivery(self.router.domain(), self.limits.records)
            .map_err(|reason| anyhow::anyhow!("retained semantic collection: {reason:?}"))?;
        #[cfg(test)]
        if delivery.failed && self.first_failed_quantum_audit_for_test.is_none() {
            self.first_failed_quantum_audit_for_test = Some(audit);
        }
        let mut report = self.tick_with_inner(io, Some(delivery))?;
        self.stamp_disposition(&mut report);
        self.note_collected_disposition(quantum, &report)?;
        Ok(report)
    }

    pub(super) fn note_collected_disposition(
        &self,
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
        report: &TickReport,
    ) -> anyhow::Result<()> {
        quantum
            .note_h0_report(CollectedH0Disposition {
                quantum: quantum.h0_identity(),
                native: self.router.domain(),
                owner: CollectedH0Owner(self.identity),
                allocated_below: report.allocated_below(),
                pending: report.awaiting_floor().is_some(),
            })
            .map_err(|reason| anyhow::anyhow!("retained semantic disposition: {reason:?}"))?;
        Ok(())
    }

    #[allow(dead_code)] // Thin Session wrapper; ordinary lane selection remains inactive.
    pub(crate) fn tick_collected(
        &mut self,
        session: &mut Session,
        targets: &[Arc<PidPin>],
        quantum: &mut crate::semantics_objects::journal::joint_driver::RawJointQuantum,
    ) -> anyhow::Result<TickReport> {
        anyhow::ensure!(targets.len() <= MAX_PENDING, "semantic target capacity");
        self.tick_collected_with(&mut SessionIo { session, targets }, quantum)
    }
}
