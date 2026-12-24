//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/kernel_identity.rs
//!
//! The kernel pass segment proof and member probe.

use super::*;

/// Dormant adapter for the shared charged preparation and live finish path.
/// Target evidence and same-pin fallback share one charged request batch.
pub(crate) struct KernelMemberProbe<'g, 's, 'p, Io> {
    pub(super) proof: KernelPassProof<'g, 's, 'p>,
    pub(super) io: Io,
    pub(super) resources: IoResources,
}

pub(super) struct KernelPassProof<'g, 's, 'p> {
    pub(super) installed: &'g mut InstalledAnchorPass<'s, 'p>,
    pub(super) deadline: std::time::Instant,
    pub(super) eligible_keys: BTreeSet<ObjectKey>,
    pub(super) auto_threshold: Option<usize>,
    /// The pass's match keys that need the kernel proof (overlayfs or an
    /// unproven filesystem): no userspace-identity fallback for their
    /// ranges anywhere in this ladder.
    pub(super) overlay_keys: BTreeSet<ObjectKey>,
}

pub(super) struct TargetWorkDeadline {
    pub(super) deadline: std::time::Instant,
    pub(super) steps: u32,
}

impl TargetWorkDeadline {
    pub(super) fn check(&self, budget: &mut CaptureWorkBudget) -> Result<(), RunFailure> {
        if std::time::Instant::now() >= self.deadline || budget.check_deadline_now().is_some() {
            Err(RunFailure::Deadline)
        } else {
            Ok(())
        }
    }

    pub(super) fn step(&mut self, budget: &mut CaptureWorkBudget) -> Result<(), RunFailure> {
        self.steps += 1;
        if self.steps == 32 {
            self.steps = 0;
            self.check(budget)?;
        }
        Ok(())
    }
}

/// Resets an installed member-run target unless disarmed. The guard
/// holds the pass mutably, so every post-write return through `&mut
/// self` must drop it first — and dropping resets, including future
/// refusal paths. A failed reset already invalidated the binding
/// inside `replace_member_target`, so the drop ignores its result
/// fail-closed.
pub(super) struct MemberTargetGuard<'a, 's, 'p> {
    pub(super) installed: &'a mut InstalledAnchorPass<'s, 'p>,
    pub(super) armed: bool,
}

impl MemberTargetGuard<'_, '_, '_> {
    pub(super) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for MemberTargetGuard<'_, '_, '_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.installed.replace_member_target(None);
        }
    }
}

/// How long one target run may take before its requests fall back.
pub(super) const TARGET_RUN_LIMIT: std::time::Duration = std::time::Duration::from_millis(500);

pub(super) fn bounded_target_deadline(
    budget: &mut CaptureWorkBudget,
    outer: std::time::Instant,
    limit: std::time::Duration,
) -> Result<std::time::Instant, RunFailure> {
    if budget.check_deadline_now().is_some() {
        return Err(RunFailure::Deadline);
    }
    let now = std::time::Instant::now();
    let mut deadline = outer.min(now + limit);
    if let Some(limit) = budget.effective_deadline_ns() {
        let clock = crate::attach::monotonic_ns().ok_or(RunFailure::Clock)?;
        let left = limit.checked_sub(clock).ok_or(RunFailure::Deadline)?;
        deadline = deadline.min(
            now.checked_add(std::time::Duration::from_nanos(left))
                .ok_or(RunFailure::Clock)?,
        );
    }
    if std::time::Instant::now() >= deadline {
        return Err(RunFailure::Deadline);
    }
    Ok(deadline)
}

impl KernelPassProof<'_, '_, '_> {
    pub(super) fn userspace(
        &mut self,
        batch: &AcceptedBatch<'_>,
        reason: RunFailure,
    ) -> ProofDecision<'_> {
        self.installed
            .session
            .fallback
            .note_batch(batch, reason.into());
        let refused: Vec<MappedIdentities> = batch
            .requests()
            .iter()
            .map(|request| overlay_refused_ranges(request, &self.overlay_keys))
            .collect();
        if refused.iter().all(MappedIdentities::is_empty) {
            ProofDecision::Userspace(reason)
        } else {
            ProofDecision::UserspaceExceptOverlay { reason, refused }
        }
    }

    /// The fallback answer for one request the kernel run did not prove:
    /// `None` (userspace fallback as today) unless the request touches an
    /// overlay key, whose ranges refuse without userspace reads.
    pub(super) fn unproven_answer(
        &self,
        request: &AcceptedRequest<'_>,
    ) -> Option<MappedIdentities> {
        let refused = overlay_refused_ranges(request, &self.overlay_keys);
        (!refused.is_empty()).then_some(refused)
    }

    /// Session bookkeeping for one attempted target run's terminal outcome.
    /// An overdue run advances the consecutive streak (sticky at three); an
    /// invalid stream sticks immediately; any other attempted outcome breaks
    /// the deadline streak without clearing stickiness. No-attempt refusals
    /// never reach this function.
    pub(super) fn note_attempted_outcome(&mut self, reason: RunFailure) {
        let session = &mut self.installed.session;
        match reason {
            RunFailure::Deadline => {
                session.consecutive_deadlines = session.consecutive_deadlines.saturating_add(1);
                if session.consecutive_deadlines >= 3 {
                    session.sticky = Some(KernelSticky::Deadlines);
                }
            }
            RunFailure::StreamInvalid => {
                session.sticky = Some(KernelSticky::StreamInvalid);
                session.consecutive_deadlines = 0;
            }
            _ => {
                session.consecutive_deadlines = 0;
            }
        }
    }
}

impl SegmentProof for KernelPassProof<'_, '_, '_> {
    fn prove<'r>(
        &'r mut self,
        batch: &AcceptedBatch<'_>,
        budget: &mut CaptureWorkBudget,
        resources: &IoResources,
    ) -> ProofDecision<'r> {
        let (owns, same_owner, failed_target, sticky, attempts) = {
            let pass = self
                .installed
                .pass
                .as_ref()
                .expect("installed guard owns its pass");
            (
                pass.owns_installation(self.installed.session),
                resources.same_owner(&pass.reservations),
                self.installed.failed_target,
                self.installed.session.sticky,
                self.installed.target_attempts,
            )
        };
        if !owns {
            return self.userspace(batch, RunFailure::Scope);
        }
        if !same_owner {
            return self.userspace(batch, RunFailure::FdHeadroom);
        }
        if let Some(sticky) = sticky {
            return self.userspace(batch, sticky.reason());
        }
        if let Some(reason) = failed_target {
            return self.userspace(batch, reason);
        }
        if attempts >= MAX_TARGET_ATTEMPTS_PER_PASS {
            return self.userspace(batch, RunFailure::TargetLimit);
        }
        let overlay_present = batch
            .requests()
            .iter()
            .any(|request| !overlay_refused_ranges(request, &self.overlay_keys).is_empty());
        if matches!(
            select_proof_run(batch.requests().len(), self.auto_threshold, overlay_present),
            SegmentSelection::Userspace(_)
        ) {
            return self.userspace(batch, RunFailure::BelowThreshold);
        }
        let limit = self.installed.session.target_run_limit();
        let deadline = match bounded_target_deadline(budget, self.deadline, limit) {
            Ok(deadline) => deadline,
            Err(reason) => return self.userspace(batch, reason),
        };
        let mut work = TargetWorkDeadline { deadline, steps: 0 };
        // Under a nested observer (the witness's private session; sweep
        // sessions never run here) the emitted initial-namespace tgids
        // are unknowable, so target runs bind by pidfd with a permissive
        // bitmap and match the sole emitter instead of numbered pids.
        // pidfd_open resolves in the observer's own namespace while
        // request pids come from the mounted /proc, so the pidfd path
        // is sound only when /proc is our own namespace's /proc (a
        // foreign /proc is allowed for --system scans, but its pids
        // must never bind a pidfd or key a sole-emitter match).
        let numbering = crate::pidns::numbering();
        let nested = !numbering.agrees();
        let own_proc = numbering.proc_view == crate::pidns::ProcView::Own;
        // A nested pidfd-bound promotion matches its single emitter
        // without numbers. The pidfd pins the task against reuse, but
        // exactness is not by construction alone: the target may exec
        // between preparation and the run, so the confirm finish path
        // re-proves liveness after the run (`still_the_same`, plus the
        // exe-identity re-read). Mirrors the promotion below (single
        // Confirm with a pidfd).
        let nested_per_pid = nested
            && matches!(batch.requests(), [only]
            if matches!(only.kind(), AcceptedKind::Confirm) && only.pidfd().is_some());
        // A zombie-group member request runs only alone, as a TID run
        // over its survivor; anywhere else it keeps its own name.
        let singleton_member = matches!(batch.requests(), [only] if only.member().is_some());
        // Exclude a PID before running if any required whole-key expectation
        // is absent. A consumed valid NONE from eligible PIDs is never retried.
        let mut eligible = Vec::with_capacity(batch.requests().len());
        let mut scope = BTreeSet::new();
        let mut examined_entries = 0usize;
        let mut requested_ranges = 0usize;
        let mut maps = 0usize;
        for request in batch.requests() {
            if let Err(reason) = work.check(budget) {
                return self.userspace(batch, reason);
            }
            examined_entries = match examined_entries.checked_add(request.entries().len()) {
                Some(total)
                    if total <= scopekit_procfs::maps_read::MapsReadLimits::LIVE.max_entries =>
                {
                    total
                }
                _ => return self.userspace(batch, RunFailure::FdHeadroom),
            };
            requested_ranges = match requested_ranges.checked_add(request.ranges().len()) {
                Some(total)
                    if total <= scopekit_procfs::maps_read::MapsReadLimits::LIVE.max_entries =>
                {
                    total
                }
                _ => return self.userspace(batch, RunFailure::FdHeadroom),
            };
            // Exact-range lookup is built once from the original prepared maps.
            // Duplicate ranges cannot supply an unambiguous kernel request.
            let mut by_range = BTreeMap::new();
            for entry in request.entries() {
                #[cfg(test)]
                tests::note_eligibility_visit(budget);
                if let Err(reason) = work.step(budget) {
                    return self.userspace(batch, reason);
                }
                if by_range.insert((entry.start, entry.end), entry).is_some() {
                    return self.userspace(batch, RunFailure::StreamInvalid);
                }
            }
            let mut complete = !request.ranges().is_empty();
            for range in request.ranges() {
                let entry = by_range.get(range);
                #[cfg(test)]
                if entry.is_some() {
                    tests::note_eligibility_visit(budget);
                }
                if let Err(reason) = work.step(budget) {
                    return self.userspace(batch, reason);
                }
                if !entry.is_some_and(|entry| self.eligible_keys.contains(&ObjectKey::of(entry))) {
                    complete = false;
                    break;
                }
            }
            // A member request outside a singleton batch cannot run
            // here: it draws no scope and no bytes; the answers name it.
            let runnable = request.member().is_none() || singleton_member;
            if complete && runnable {
                scope.insert(request.pid());
                maps += request.entries().len(); // Bounded by examined_entries above.
            }
            eligible.push(complete);
        }
        if let Err(reason) = work.check(budget) {
            return self.userspace(batch, reason);
        }
        if scope.is_empty() {
            return self.userspace(batch, RunFailure::AnchorNotInstalled);
        }
        let (generation, slots) = {
            let pass = self
                .installed
                .pass
                .as_ref()
                .expect("installed guard owns its pass");
            let binding = pass
                .binding
                .as_ref()
                .expect("owned installation has a binding");
            (
                binding.generation,
                (binding.arena_len / crate::attach::identity_iter::ANCHOR_STRIDE) as u32,
            )
        };
        let max_bytes = maps
            .checked_add(slots as usize + 1)
            .and_then(|records| records.checked_mul(crate::attach::identity_iter::RECORD_LEN));
        let Some(max_bytes) = max_bytes else {
            return self.userspace(batch, RunFailure::FdHeadroom);
        };
        // A singleton member batch proves by TID run over a freshly
        // derived selector; a dead selector skips the run entirely (not
        // an attempt) and the answers name it. Anything else takes the
        // ordinary scope-and-promotion path.
        // A nested selector names observer-numbered tasks the BPF
        // program (initial numbering) can never match, so member runs
        // stay dead there: the answers name the request per-request,
        // like no selector at all.
        let selector = if singleton_member && !nested {
            batch
                .requests()
                .first()
                .and_then(AcceptedRequest::member)
                .and_then(|member| member.selector().ok())
        } else {
            None
        };
        let mut ran_as_member = false;
        let run = if singleton_member {
            match selector {
                Some(selector) => {
                    if let Err(reason) = self
                        .installed
                        .replace_member_target(Some((selector.tgid(), selector.tid())))
                    {
                        return self.userspace(batch, reason);
                    }
                    // From here every refusal resets the installed
                    // target: the guard holds the pass, so returning
                    // through `&mut self` must drop it first, and
                    // dropping resets.
                    let guard = MemberTargetGuard {
                        installed: self.installed,
                        armed: true,
                    };
                    #[cfg(test)]
                    tests::maybe_expire_pre_member_check(&mut work);
                    if let Err(reason) = work.check(budget) {
                        drop(guard);
                        return self.userspace(batch, reason);
                    }
                    match guard
                        .installed
                        .read_member_typed(selector, deadline, max_bytes)
                    {
                        // The target exited between validation and the
                        // run: the pre-syscall gate refused, so no
                        // syscall ran. A dead selector, not an attempted
                        // run: reset the target without counting an
                        // attempt or demoting later segments; the
                        // answers below name it per request, like no
                        // selector at all.
                        Err(RunFailure::TargetExited) => {
                            drop(guard);
                            crate::attach::identity_iter::Run::default()
                        }
                        read => {
                            let bytes = match read {
                                Ok(bytes) => {
                                    guard.installed.target_attempts =
                                        guard.installed.target_attempts.saturating_add(1);
                                    bytes
                                }
                                Err(reason) => {
                                    // Same attempt policy as ordinary runs:
                                    // only an attempted run's failure demotes
                                    // later segments.
                                    if matches!(reason, RunFailure::FdHeadroom | RunFailure::Scope)
                                    {
                                        drop(guard);
                                        return self.userspace(batch, reason);
                                    }
                                    guard.installed.target_attempts =
                                        guard.installed.target_attempts.saturating_add(1);
                                    drop(guard);
                                    self.note_attempted_outcome(reason);
                                    self.installed.failed_target = Some(reason);
                                    return self.userspace(batch, reason);
                                }
                            };
                            // Reset before consuming: a stuck target would hijack
                            // later ordinary runs. Fail closed on a stuck reset.
                            let reset = guard.installed.replace_member_target(None);
                            guard.disarm();
                            if let Err(reason) = reset {
                                return self.userspace(batch, reason);
                            }
                            ran_as_member = true;
                            let only_pid = batch
                                .requests()
                                .first()
                                .expect("singleton member batch")
                                .pid();
                            match parse(
                                &bytes,
                                &Expect {
                                    generation,
                                    slots,
                                    scope: &BTreeSet::from([only_pid]),
                                    // Member runs stay dead nested (no
                                    // selector), so the scope always
                                    // enforces here.
                                    enforce_scope: true,
                                    mode: RunMode::PerPid,
                                    run: RunKind::Target,
                                },
                            ) {
                                Ok(run) => run,
                                Err(_) => {
                                    self.note_attempted_outcome(RunFailure::StreamInvalid);
                                    self.installed.failed_target = Some(RunFailure::StreamInvalid);
                                    return self.userspace(batch, RunFailure::StreamInvalid);
                                }
                            }
                        }
                    }
                }
                // A dead selector skips the run entirely (not an
                // attempt); the answers below name it.
                None => crate::attach::identity_iter::Run::default(),
            }
        } else {
            // A nested run without pidfd promotion cannot attribute:
            // emitted initial-namespace tgids are unknowable, so the
            // numeric lookup below would compare across PID-numbering
            // domains and could join another process's verdicts. A
            // foreign /proc voids the promotion itself: its pids name
            // another namespace's tasks, so the pidfd could bind the
            // wrong task. Fail closed before the scope write; the
            // witness refuses userspace proof by construction and
            // reports the gap.
            if nested && (!nested_per_pid || !own_proc) {
                return self.userspace(batch, RunFailure::Scope);
            }
            // Nested runs bind by pidfd (below): the bitmap goes
            // permissive, since no selective set can name the bound
            // task's unknowable initial-namespace tgid.
            let scope_result = if nested {
                self.installed.replace_permissive()
            } else {
                self.installed
                    .replace_target_scope(&scope.iter().copied().collect::<Vec<_>>())
            };
            if let Err(reason) = scope_result {
                return self.userspace(batch, reason);
            }
            if let Err(reason) = work.check(budget) {
                return self.userspace(batch, reason);
            }
            // One confirmed request on its original retained pidfd is a per-PID
            // promotion walk; anything else runs whole-system without a pidfd.
            // The fd is only ever borrowed from the charged preparation: a
            // missing pidfd runs whole-system, never a numeric reopen.
            let promotion = match batch.requests() {
                [only] => matches!(only.kind(), AcceptedKind::Confirm)
                    .then(|| only.pidfd())
                    .flatten(),
                _ => None,
            };
            let (mode, pid) = match promotion {
                Some(pidfd) => (RunMode::PerPid, Some(pidfd)),
                None => (RunMode::WholeSystem, None),
            };
            let bytes = match self.installed.read_target_typed(pid, deadline, max_bytes) {
                Ok(bytes) => {
                    self.installed.target_attempts =
                        self.installed.target_attempts.saturating_add(1);
                    bytes
                }
                Err(reason) => {
                    // Reservation/installation refusals precede target I/O and
                    // are not attempts. Only an attempted run's failure demotes
                    // later segments and moves the session streak.
                    if matches!(reason, RunFailure::FdHeadroom | RunFailure::Scope) {
                        return self.userspace(batch, reason);
                    }
                    self.installed.target_attempts =
                        self.installed.target_attempts.saturating_add(1);
                    self.note_attempted_outcome(reason);
                    self.installed.failed_target = Some(reason);
                    return self.userspace(batch, reason);
                }
            };
            match parse(
                &bytes,
                &Expect {
                    generation,
                    slots,
                    scope: &scope,
                    enforce_scope: !nested,
                    mode,
                    run: RunKind::Target,
                },
            ) {
                Ok(run) => run,
                Err(_) => {
                    self.note_attempted_outcome(RunFailure::StreamInvalid);
                    self.installed.failed_target = Some(RunFailure::StreamInvalid);
                    return self.userspace(batch, RunFailure::StreamInvalid);
                }
            }
        };
        #[cfg(test)]
        tests::maybe_cross_work_deadline(&mut work);
        if let Err(reason) = work.check(budget) {
            self.note_attempted_outcome(reason);
            self.installed.failed_target = Some(reason);
            return self.userspace(batch, reason);
        }
        let mut answers = Vec::with_capacity(batch.requests().len());
        for (request, eligible) in batch.requests().iter().zip(eligible) {
            if let Err(reason) = work.step(budget) {
                self.note_attempted_outcome(reason);
                self.installed.failed_target = Some(reason);
                return self.userspace(batch, reason);
            }
            // A member request answers from its own TID run only; anywhere
            // else (a shared batch, a dead selector) it keeps its own
            // name and falls back per request, never per batch.
            if request.member().is_some() && !ran_as_member {
                self.installed.session.fallback.note_fallback(
                    request.pid(),
                    request_keys(request),
                    KernelFallbackReason::ZombieBatch,
                );
                answers.push(self.unproven_answer(request));
                continue;
            }
            // Nested pidfd-bound runs match the sole emitter (the
            // pidfd already bound the request's task, and the finish
            // path re-proves liveness after the run); anywhere else the
            // numbered pid keys the run. A nested run without promotion
            // (no pidfd) or without our own /proc never reaches this
            // match: it fails closed to userspace above, since the
            // numbered lookup would compare across PID-numbering
            // domains and the pidfd could bind the wrong task.
            let demoted = if nested_per_pid {
                !run.demoted_pids.is_empty()
            } else {
                run.demoted_pids.contains(&request.pid())
            };
            let records = eligible
                .then(|| {
                    if nested_per_pid {
                        crate::attach::identity_iter::sole_target_records(&run)
                    } else {
                        run.by_pid.get(&request.pid())
                    }
                })
                .flatten()
                .filter(|_| !demoted);
            let Some(records) = records else {
                let reason = if !eligible {
                    KernelFallbackReason::AnchorNotInstalled
                } else if demoted {
                    KernelFallbackReason::ConflictingDuplicate
                } else {
                    KernelFallbackReason::Unvisited
                };
                self.installed.session.fallback.note_fallback(
                    request.pid(),
                    request_keys(request),
                    reason,
                );
                answers.push(self.unproven_answer(request));
                continue;
            };
            let mut mapped = MappedIdentities::new();
            for &range in request.ranges() {
                if let Err(reason) = work.step(budget) {
                    self.note_attempted_outcome(reason);
                    self.installed.failed_target = Some(reason);
                    return self.userspace(batch, reason);
                }
                let proof = match records.get(&range) {
                    Some(crate::attach::identity_iter::TargetVerdict::Slot(slot)) => {
                        super::super::sweep_attribution::RangeProof::Kernel(Slot(*slot))
                    }
                    Some(crate::attach::identity_iter::TargetVerdict::Unmatched) => {
                        super::super::sweep_attribution::RangeProof::KernelNone
                    }
                    None => super::super::sweep_attribution::RangeProof::NotMapped,
                };
                mapped.insert(range, proof);
            }
            answers.push(Some(mapped));
        }
        if let Err(reason) = work.check(budget) {
            self.note_attempted_outcome(reason);
            self.installed.failed_target = Some(reason);
            return self.userspace(batch, reason);
        }
        // A completed run breaks any deadline streak; stickiness never clears.
        self.installed.session.consecutive_deadlines = 0;
        let binding = self
            .installed
            .pass
            .as_ref()
            .expect("installed guard owns its pass")
            .binding
            .as_ref()
            .expect("owned installation has a binding");
        ProofDecision::Kernel(ValidatedTargetSegment {
            binding,
            batch: batch.token().clone(),
            answers,
        })
    }
}

impl<'g, 's, 'p, Io: ConfirmIo> KernelMemberProbe<'g, 's, 'p, Io> {
    pub(crate) fn segment_proof(&mut self) -> &mut impl SegmentProof {
        &mut self.proof
    }

    pub(crate) fn new(
        installed: &'g mut InstalledAnchorPass<'s, 'p>,
        io: Io,
        deadline: std::time::Instant,
    ) -> Self {
        let resources = installed
            .pass
            .as_ref()
            .expect("installed guard owns its pass")
            .reservations
            .immediate();
        Self {
            proof: KernelPassProof {
                installed,
                deadline,
                eligible_keys: BTreeSet::new(),
                auto_threshold: None,
                overlay_keys: BTreeSet::new(),
            },
            io,
            resources,
        }
    }

    /// The automatic cost gate for this probe's segments: batches with fewer
    /// charged requests fall back with `below_threshold` and never attempt a
    /// target run. Absent, the probe runs every accepted batch (forced shape).
    pub(crate) fn with_auto_threshold(mut self, threshold: usize) -> Self {
        self.proof.auto_threshold = Some(threshold);
        self
    }

    pub(crate) fn install_expectations(
        &mut self,
        index: &mut KnownKeyIndex,
    ) -> Result<(), &'static str> {
        let pass = self
            .proof
            .installed
            .pass
            .as_ref()
            .expect("installed guard owns its pass");
        index.clear_kernel_slots();
        self.proof.eligible_keys.clear();
        // The overlay refusal follows the pass's match keys whether or not
        // they hold validated slots: an overlay key without a kernel proof
        // still never takes the userspace fallback.
        self.proof.overlay_keys = index.overlay_keys().clone();
        // The held object's role is part of the expectation. An examined
        // file under a colliding key must never become its admitted provider.
        for (&(key, id), slots) in &pass.expected_matches {
            if index.classify(key) == super::super::sweep_attribution::KeyClass::Match(id) {
                index.set_kernel_slots(key, slots.clone())?;
                self.proof.eligible_keys.insert(key);
            }
        }
        for (&key, slots) in &pass.expected_examined {
            if index.classify(key) == super::super::sweep_attribution::KeyClass::Examined {
                index.set_kernel_slots(key, slots.clone())?;
                self.proof.eligible_keys.insert(key);
            }
        }
        Ok(())
    }
}

impl<Io: ConfirmIo> MemberProbe for KernelMemberProbe<'_, '_, '_, Io> {
    fn confirm(
        &mut self,
        pid: u32,
        prove: &BTreeSet<ObjectKey>,
        budget: &mut CaptureWorkBudget,
    ) -> Confirmation {
        // Scoped collection keeps its established per-read cancellation and
        // charging boundary; this opt-in substrate does not activate there.
        if budget.has_collection_work() {
            return super::super::sweep_attribution::confirm_with_resources(
                &mut self.io,
                pid,
                prove,
                budget,
                Some(&self.resources),
            );
        }
        let prepared =
            match prepare_confirmation(&mut self.io, pid, prove, budget, Some(&self.resources)) {
                Ok(prepared) => prepared,
                Err(confirmation) => return confirmation,
            };
        prove_and_finish_prepared(
            &mut self.io,
            pid,
            prepared,
            &mut self.proof,
            &self.resources,
            budget,
        )
    }

    fn stat_ranges(
        &mut self,
        pid: u32,
        ranges: &[(u64, u64)],
        budget: &mut CaptureWorkBudget,
    ) -> MappedIdentities {
        stat_unpinned_reserved(&mut self.io, pid, ranges, budget, &self.resources)
    }
}
