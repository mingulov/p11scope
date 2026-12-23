//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/refresh.rs

use super::*;

impl Engine {
    /// Escalation for a dropped tick: while drops stay rare the
    /// serviced requests stay queued for retry (transient recovery);
    /// once drops run consecutively past `DROPPED_PASS_RETAIN_LIMIT`,
    /// complete the serviced-but-unfailed requests through the normal
    /// failed-refresh path so later ticks serve other work instead of
    /// re-feeding the same poisoned inputs. Already-failed pids stay
    /// queued for retry either way.
    pub(in crate::discovery::engine) fn complete_serviced_after_repeated_drops(
        &mut self,
        serviced: &BTreeMap<u32, u64>,
        failed: &BTreeSet<u32>,
    ) {
        if self.newcomer.drops_exhausted() {
            // Test-only provenance: this completion sheds requests
            // whose inventory transaction failed, so the ledger must
            // not mistake it for service.
            #[cfg(test)]
            self.refresh_queue.mark_next_complete_escalated_for_test();
            self.complete_refresh_requests(serviced, failed);
        }
    }

    /// Ensure retry/setup work is queued without renewing a later consumed
    /// request or counting an unperformed retry as another dropped record.
    /// `None` keeps the original arrival clock-unknown.
    pub(in crate::discovery::engine) fn request_refresh(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
    ) -> bool {
        let accepted = self.request_refresh_with(pid, now_ns, false, None, None);
        if !accepted {
            // A retained owner's skipped setup/replacement must remain owed
            // when the PID queue cannot accept it. The existing bounded
            // retirement-intent replay waits for capacity before finishing
            // ExecRefresh. Stronger existing retirement causes still win.
            for view in self
                .view_table
                .views()
                .iter()
                .filter(|view| view.pid() == pid)
            {
                self.retire.intend(view.id(), RetirementCause::ExecRefresh);
            }
        }
        accepted
    }

    /// Asks for a scan of a process to which nothing happened. Its loader hooks
    /// stay, unless an event asks for one too.
    pub(in crate::discovery::engine) fn request_look(&mut self, pid: u32, now_ns: Option<u64>) {
        let waits = self.refresh_queue.get(&pid);
        let asked_by = waits.map_or(AskedBy::Look, |request| request.asked_by);
        if self.request_refresh(pid, now_ns) && asked_by != AskedBy::Event {
            self.refresh_queue.set_asked_by(pid, AskedBy::Look);
        }
    }

    /// Asks once more for a scan that was not finished. Why it was wanted stays.
    pub(in crate::discovery::engine) fn request_again(&mut self, pid: u32) {
        let waits = self.refresh_queue.get(&pid);
        let asked_by = waits.map_or(AskedBy::Event, |request| request.asked_by);
        self.request_refresh(pid, crate::attach::monotonic_ns());
        self.refresh_queue.set_asked_by(pid, asked_by);
    }

    /// Why this view waits for a scan, if it does.
    pub(in crate::discovery::engine) fn scan_asked_by(&self, id: ProcessViewId) -> Option<AskedBy> {
        let mut views = self.view_table.views().iter();
        let view = views.find(|view| view.id() == id)?;
        Some(self.refresh_queue.get(&view.pid())?.asked_by)
    }

    /// Whether the loader hooks of this view stay in place while it is scanned
    /// again. They belong to its present memory, which only an exec replaces.
    pub(in crate::discovery::engine) fn hooks_outlive_the_scan(&self, id: ProcessViewId) -> bool {
        matches!(self.scan_asked_by(id), Some(AskedBy::Look | AskedBy::Poll))
            && !self.retire.intents().contains_key(&id)
            && !self.view_table.exec_rearm_views().contains_key(&id)
    }

    /// The views that are scanned again with their loader hooks in place.
    pub(in crate::discovery::engine) fn views_whose_hooks_stay(&self) -> Vec<ProcessViewId> {
        let views = self.view_table.views().iter();
        let waiting = views.filter(|view| self.refresh_queue.contains_key(&view.pid()));
        waiting
            .map(ProcessView::id)
            .filter(|view| self.hooks_outlive_the_scan(*view))
            .collect()
    }

    /// Each consumed record renews pending intent while keeping its first
    /// arrival mark. A refusal at a full queue defers only when a later pass
    /// services the member; otherwise it files explicit loss evidence
    /// (`refused_refresh_retryable`). Test-only: production intake passes
    /// the record hook through [`Self::request_refresh_consumed_for_record`].
    #[cfg(test)]
    pub(in crate::discovery::engine) fn request_refresh_consumed(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
    ) -> bool {
        self.request_refresh_with(pid, now_ns, true, None, None)
    }

    /// A consumed record's refresh with its kernel hook clock: a later
    /// pass retries the member only while its generation may still own
    /// the pid — a recorded exit at or after the hook proves reuse
    /// (`refused_refresh_retryable`). A zero hook is unknown, never proof.
    pub(in crate::discovery::engine) fn request_refresh_consumed_for_record(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        hook_ts_ns: u64,
    ) -> bool {
        let hook = (hook_ts_ns != 0).then_some(hook_ts_ns);
        self.request_refresh_with(pid, now_ns, true, None, hook)
    }

    /// The lifecycle matcher already identified this record's retained
    /// owner. Keep that identity when an original pin now proves exit:
    /// the late record still belongs to the ended group, not a replacement.
    /// Test-only hookless form of
    /// [`Self::request_refresh_consumed_for_matched`]: production
    /// matched intake always passes the record hook.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn request_refresh_consumed_for_view(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        owner: ProcessViewId,
    ) -> bool {
        self.request_refresh_consumed_for_matched(pid, now_ns, owner, 0)
    }

    /// A lifecycle-matched record's refresh: the matched owner plus the
    /// record's kernel hook clock. The waiter proof checks the exact
    /// owner (never a same-pid sibling) and always runs the exit-order
    /// check. A zero hook is unknown, never proof.
    pub(in crate::discovery::engine) fn request_refresh_consumed_for_matched(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        owner: ProcessViewId,
        hook_ts_ns: u64,
    ) -> bool {
        let hook = (hook_ts_ns != 0).then_some(hook_ts_ns);
        self.request_refresh_with(pid, now_ns, true, Some(owner), hook)
    }

    pub(in crate::discovery::engine) fn request_refresh_with(
        &mut self,
        pid: u32,
        now_ns: Option<u64>,
        consumed: bool,
        owner: Option<ProcessViewId>,
        record_hook_ts_ns: Option<u64>,
    ) -> bool {
        let collected_finish = self.graph.finishing();
        // The waiter proof is owed only when relief or refusal can run
        // (a full queue without an entry): idempotent retries and roomy
        // accepts cost no liveness read. Collected finish consumes no
        // proof (the queue returns before relief and the refusal arm
        // short-circuits to loss), so it spends none either.
        let waiter_proof = (!collected_finish
            && self.refresh_queue.get(&pid).is_none()
            && self.refresh_queue.len() >= MAX_PENDING_REFRESH)
            .then(|| self.waiter_proof(pid, owner, record_hook_ts_ns));
        match self.refresh_queue.request(
            pid,
            now_ns,
            consumed,
            owner,
            self.view_table.views(),
            collected_finish,
            waiter_proof,
        ) {
            RefreshIntake::Accepted {
                serial,
                owner,
                inserted,
            } => {
                if inserted && let Some(owner) = owner {
                    self.view_table.name_exec_rearm(owner, serial);
                }
                true
            }
            RefreshIntake::QueueFull { consumed } => {
                // Overflow defers only when a later pass really services
                // the member: a live retained view keeps its owed refresh,
                // and a live in-scope pid is re-listed by the pass cursor
                // (admission owner 2). Those overflows are unfinished, not
                // lost. A consumed record whose member no later pass can
                // reach — the pid is gone, or the collected finish runs no
                // service pass — is dropped work: count it as v0.7.1 did
                // (truncation, the newcomer's dropped age, the live-loss
                // row), never as unfinished (run-path audit R2).
                if consumed && !self.refused_refresh_retryable(pid, owner, record_hook_ts_ns) {
                    self.intake.note_truncated(1);
                    // Diff-first arrivals retain their known dropped age.
                    let seen = self.newcomer.first_seen(pid);
                    self.newcomer
                        .note_dropped_age(newcomer_age_ms(seen, now_ns));
                    self.mark_live_loss("live discovery refresh", REFRESH_QUEUE_DROPPED_REASON);
                    return false;
                }
                // Consumed and retry overflows keep their distinct rows.
                self.mark_partial(
                    "live discovery refresh",
                    if consumed {
                        "refresh requests exceeded the bounded pending queue; work remains unfinished"
                    } else {
                        "refresh retry exceeded the bounded pending queue; work remains unfinished"
                    },
                );
                false
            }
            RefreshIntake::SerialsExhausted {
                consumed,
                existing_first_seen,
            } => {
                if consumed {
                    self.intake.note_truncated(1);
                    let refresh_seen = existing_first_seen;
                    let diff_seen = self.newcomer.first_seen(pid);
                    let seen = match (refresh_seen, diff_seen) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (Some(a), None) | (None, Some(a)) => Some(a),
                        (None, None) => None,
                    };
                    self.newcomer
                        .note_dropped_age(newcomer_age_ms(seen, now_ns));
                    self.mark_live_loss(
                        "live discovery refresh",
                        "refresh request serials were exhausted; a consumed request was refused",
                    );
                } else {
                    self.mark_partial(
                        "live discovery refresh",
                        "refresh request serials were exhausted; retry work remains unfinished",
                    );
                }
                false
            }
        }
    }

    /// The generation proof a refresh waiter carries: relief admits a waiter, and refusal defers
    /// it, only on a live proof. An exact retained owner is pin-checked itself (its pid, start
    /// time, and generation binding come from its own pin): a dead or missing owner is never
    /// rescued by a same-pid sibling, and a pin-live owner wins even over a contradictory exit —
    /// but only on a generation-strong (pidfd-backed) pin, which is death-sensitive; a weak
    /// start-time-only pin cannot prove a generation alive (an unreaped zombie still matches), so a
    /// recorded exit of the exact identity always wins over it. The view id must name this pid. The
    /// exit-order check always runs, and for pid-wide (viewless or missing-owner) work it decides
    /// before view liveness, so a live sibling satisfies only work no exit orders away from it. A
    /// bare pid or a dead view is not a waiter.
    pub(in crate::discovery::engine) fn waiter_proof(
        &self,
        pid: u32,
        owner: Option<ProcessViewId>,
        record_hook_ts_ns: Option<u64>,
    ) -> crate::discovery::refresh_queue::WaiterProof {
        use crate::discovery::refresh_queue::WaiterProof;
        // Asked only where the answer decides: a question that a dropped
        // exit leaves open is a gap.
        let exit_proven =
            || record_hook_ts_ns.is_some_and(|hook| self.recorded_exit_at_or_after(pid, hook));
        if let Some(id) = owner {
            match self
                .view_table
                .views()
                .iter()
                .find(|view| view.id() == id && view.pid() == pid)
            {
                Some(view) if view.still_the_same() => {
                    if !view.retained_pin().has_pidfd() && exit_proven() {
                        return WaiterProof::EndedGeneration;
                    }
                    return WaiterProof::LiveView;
                }
                Some(_) if exit_proven() => return WaiterProof::EndedGeneration,
                Some(_) => return WaiterProof::DeadView,
                None => {}
            }
        }
        if !self.view_table.views().iter().any(|view| view.pid() == pid)
            && !self.inputs.proc_root().join(pid.to_string()).exists()
        {
            return WaiterProof::Gone;
        }
        if exit_proven() {
            return WaiterProof::EndedGeneration;
        }
        if self
            .view_table
            .views()
            .iter()
            .any(|view| view.pid() == pid && view.still_the_same())
        {
            WaiterProof::LiveView
        } else if self.view_table.views().iter().any(|view| view.pid() == pid) {
            WaiterProof::DeadView
        } else {
            WaiterProof::LivePid
        }
    }

    /// Whether a refresh refused at a full queue is retried by a later
    /// pass without a fresh record: some later service pass must run (not
    /// the collected finish), and the member must still be reachable —
    /// a live waiter proof. Fail-closed: anything else is dropped work.
    pub(in crate::discovery::engine) fn refused_refresh_retryable(
        &self,
        pid: u32,
        owner: Option<ProcessViewId>,
        record_hook_ts_ns: Option<u64>,
    ) -> bool {
        !self.graph.finishing() && self.waiter_proof(pid, owner, record_hook_ts_ns).is_live()
    }

    pub(in crate::discovery::engine) fn clear_refresh_for_view(
        &mut self,
        view: ProcessViewId,
        pid: u32,
    ) {
        self.refresh_queue.clear_for_view(view, pid);
    }

    pub(in crate::discovery::engine) fn refresh_request_snapshot(&self) -> BTreeMap<u32, u64> {
        self.refresh_queue.snapshot()
    }

    pub(in crate::discovery::engine) fn complete_refresh_requests(
        &mut self,
        serviced: &BTreeMap<u32, u64>,
        failed: &BTreeSet<u32>,
    ) {
        self.refresh_queue.complete(serviced, failed);
    }

    /// Requests a refresh for the retained, still-current owners of a skipped replacement's
    /// deactivated slots. A replacement skipped before its links attach — the precheck's `None` arm
    /// (A1) or the `else` branch when additions already closed or the attach phase lost a
    /// generation (#1) — leaves the surviving owner's endpoints deactivated with their old links
    /// detached; a retained owner that is neither stale nor newcomer would otherwise never be
    /// rescanned. The next tick rebuilds and re-attaches them through the normal path — still no
    /// active-without-link window — and consumes the request, so one event re-requests exactly
    /// once.
    pub(in crate::discovery::engine) fn request_replaced_owner_refresh(
        &mut self,
        candidate: &LiveCandidate,
    ) {
        let mut owners = BTreeSet::new();
        for slot in &candidate.delta.replace {
            for module in &slot.module_ids {
                let object = candidate
                    .plan
                    .modules
                    .iter()
                    .find(|summary| summary.id == *module)
                    .map(|summary| summary.object);
                let Some(object) = object else {
                    continue;
                };
                owners.extend(
                    candidate
                        .modules
                        .iter()
                        .filter(|reconciled| reconciled.object == object)
                        .map(|reconciled| reconciled.scanned.view),
                );
            }
        }
        let pids: Vec<_> = owners
            .iter()
            .filter_map(|view| {
                self.view_table
                    .views()
                    .iter()
                    .find(|retained| retained.id() == *view && retained.still_the_same())
                    .map(ProcessView::pid)
            })
            .collect();
        for pid in pids {
            self.request_refresh(pid, crate::attach::monotonic_ns());
        }
    }

    /// Withholds fresh attach work a declined view solely owns. A declined
    /// view is retained but unproven: its pins and modules ride the final
    /// candidate unchanged, and the currency exemption lets that unchanged
    /// coverage commit — but a previously failed endpoint retrying as
    /// `delta.new` (or `delta.replace`) must wait for a proven generation
    /// instead of attaching behind the exemption. Ownership keys on
    /// contribution to the EXACT endpoint: the planner merges one provider
    /// object into one module, so an object-level check would let a healthy
    /// view scanning the same provider authorize an endpoint its tables
    /// never contained. Withheld targets leave the delta and stay
    /// deactivated (their keys leave the index), so the next proven tick
    /// retries them through the ordinary path; a hook that was to be replaced
    /// stays as it is instead; newly allocated cells are
    /// excised rather than kept, so repeated deferral ticks do not
    /// consume lifetime slot capacity. A target with any live provider —
    /// a non-declined view whose table or own report contains the exact
    /// endpoint, a getter that a scan asked a counting hook for, or
    /// no scanned provider at all (manifest-only) — is untouched.
    ///
    /// Returns whether a hook is missing now.
    pub(in crate::discovery::engine) fn withhold_declined_retry_targets(
        &mut self,
        candidate: &mut LiveCandidate,
        declined: &BTreeSet<ProcessViewId>,
    ) -> bool {
        if declined.is_empty() {
            return false;
        }
        let mut exact_providers: BTreeMap<(PinnedObjectId, u64), BTreeSet<ProcessViewId>> =
            BTreeMap::new();
        for module in &candidate.modules {
            for (table, objects) in module.scanned.tables.iter().zip(&module.entry_objects) {
                for (entry, object) in table.entries.iter().zip(objects) {
                    exact_providers
                        .entry((*object, entry.file_offset))
                        .or_default()
                        .insert(module.scanned.view);
                }
            }
        }
        // A call of a process may be the only source of a function's place.
        for (claim, reported) in &candidate.selection_claims {
            exact_providers
                .entry((reported.target.object, reported.target.file_offset))
                .or_default()
                .insert(claim.view);
        }
        let solely_declined = |slot: &plan::Slot| {
            if candidate.asked_getters.contains(&plan::AttachKey::of(slot)) {
                return false;
            }
            exact_providers
                .get(&(slot.object, slot.file_offset))
                .is_some_and(|providers| {
                    !providers.is_empty() && providers.iter().all(|view| declined.contains(view))
                })
        };
        let withheld: BTreeSet<u32> = candidate
            .delta
            .new
            .iter()
            .chain(&candidate.delta.replace)
            .filter(|slot| solely_declined(slot))
            .map(|slot| slot.index)
            .collect();
        if withheld.is_empty() {
            return false;
        }
        // No removal starts here: it would put off the plan of a living process.
        // The tick that retires the declined view takes its hooks off.
        let accepted = self.publish.plan();
        let kept: BTreeSet<_> = candidate
            .delta
            .replace
            .extract_if(.., |slot| {
                withheld.contains(&slot.index)
                    && (!accepted.is_active(slot.index)
                        || candidate.plan.keep_unreplaced(accepted, slot.index))
            })
            .map(|slot| slot.index)
            .filter(|slot| accepted.is_active(*slot))
            .collect();
        let withheld: BTreeSet<_> = withheld.difference(&kept).copied().collect();
        self.withhold_targets(candidate, &withheld);
        // A hook that was only not replaced still counts: none is missing.
        if !withheld.is_empty() {
            self.mark_partial(
                "live discovery attach",
                "a declined view's fresh attach targets were withheld for a proven generation",
            );
        }
        !withheld.is_empty()
    }

    /// Takes the named slots out of what the candidate attaches. One that was
    /// to be replaced has a live link, which a slot that is no longer active
    /// must not keep: it is retired, and its calls are not counted from there.
    pub(in crate::discovery::engine) fn withhold_targets(
        &mut self,
        candidate: &mut LiveCandidate,
        withheld: &BTreeSet<u32>,
    ) {
        // Withholding deactivates and excises cells a rebuild would derive,
        // so committing this candidate no longer installs rebuild output.
        self.publish.note_plan_moved();
        candidate.holds_hooks_back();
        candidate
            .delta
            .new
            .retain(|slot| !withheld.contains(&slot.index));
        let linked = candidate
            .delta
            .replace
            .extract_if(.., |slot| withheld.contains(&slot.index));
        let accepted = &self.publish.plan().slots;
        candidate
            .delta
            .retire
            .extend(linked.map(|slot| match accepted.get(slot.index as usize) {
                Some(accepted) => accepted.clone(),
                None => slot,
            }));
        for index in withheld {
            candidate.plan.deactivate(*index);
        }
        // A withheld `delta.new` cell was allocated by this candidate and
        // never linked: excise it so repeated deferral ticks do not burn
        // the capture-lifetime slot budget. Pre-existing (`replace`)
        // cells stay deactivated in place without a link; every withheld endpoint retries
        // through the ordinary path on the next proven tick.
        let old_to_new = candidate
            .plan
            .excise_unlinked_tail_cells(self.publish.plan().slots.len(), withheld);
        for slot in candidate
            .delta
            .new
            .iter_mut()
            .chain(&mut candidate.delta.replace)
            .chain(&mut candidate.delta.retire)
        {
            let new = old_to_new
                .get(slot.index as usize)
                .copied()
                .unwrap_or(u32::MAX);
            debug_assert!(
                new != u32::MAX,
                "a surviving delta slot is never an excised cell"
            );
            if new != u32::MAX {
                slot.index = new;
            }
        }
    }
}
