//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::*;
use crate::discovery::engine::OldHooks;
mod admission;
pub(super) use admission::{is_quarantine_stopped, stopped_attachment_admission};

pub(crate) use self::completion::*;
pub(crate) use self::quarantine::*;
pub(crate) use self::terminal::*;

mod completion;
mod detach_rebuild;
mod quarantine;
mod static_retirement;
mod terminal;

impl Drop for Session {
    fn drop(&mut self) {
        if self.counter_banks.is_some() {
            self.stop_gate.request_stop();
        }
        if let Some(selected) = &self.native_selection {
            self.stop_gate.request_stop();
            let _ = selected.close();
        }
        invalidate_pid_session(&mut self.book.pid_pairs, self.pid_lifecycle.as_ref());
        // Refuse continuity before closing any owned producer/hook link.
        self.image_coverage.fail();
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        let ebpf = &mut self.ebpf;
        self.native_retirement.abandon_collected_with(
            &self.book.links,
            self.cleanup_worker.as_ref(),
            |original| {
                take_collected_owned_link(ebpf, original)
                    .map(|owned| vec![counter_banks::retain_link(owned, keepalive.as_ref())])
            },
        );
        // Never block on a worker-owned link: leftovers move to the
        // worker and close in the background (at process exit the kernel
        // finishes). Evidence is best-effort; there is no caller to fail.
        if self.book.links.is_empty() {
            return;
        }
        let leases = Arc::new(
            self.book
                .retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        let mut owned = Vec::new();
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        for link in std::mem::take(&mut *self.book.links) {
            let producer = link.producer();
            if let Ok(links) = take_owned_links(&mut self.ebpf, link) {
                owned.extend(links.into_iter().map(|link| {
                    (
                        counter_banks::retain_link(link, keepalive.as_ref()),
                        producer,
                    )
                }));
            }
        }
        if let Some(worker) = self.cleanup_worker.take() {
            worker.submit(owned, leases, DetachOrder);
            drop(worker);
        } else if !owned.is_empty() {
            // A terminal/second-signal path already owns the sole worker.
            // Never introduce another thread or block this destructor on
            // native closes; process exit releases this explicit abandon.
            std::mem::forget((owned, leases));
        }
    }
}

impl Session {
    /// Submit this Session's original producer ownership once, without
    /// waiting for native close. Maps, readers and targets remain in Session.
    /// Prior live submissions stay in the same worker and cumulative receipt.
    pub(crate) fn begin_owned_producer_detach(&mut self) -> Result<()> {
        anyhow::ensure!(
            !self.native_retirement.collected_blocking(),
            "terminal handoff waits for the original native retirement disposition"
        );
        match self.producer_detach {
            OwnedProducerDetach::Pending { .. } | OwnedProducerDetach::Complete => return Ok(()),
            OwnedProducerDetach::Unproved => bail!("producer detach ownership remains unproven"),
            OwnedProducerDetach::NotStarted => {}
        }
        // Mark terminal before any fallible transfer, so missing/partial
        // ownership never reopens attachment or mints an empty success later.
        self.producer_detach = OwnedProducerDetach::Unproved;
        if let Some(selected) = &self.native_selection {
            self.stop_gate.request_stop();
            self.image_coverage.fail();
            if let Err(error) = selected.close() {
                // Terminal failure cannot skip transfer of already owned links.
                self.record_global_detach_failure(format!(
                    "closing selected native admission: {error:#}"
                ));
            }
        }
        invalidate_pid_session(&mut self.book.pid_pairs, self.pid_lifecycle.as_ref());
        // No owner proof may survive retirement of the continuity hooks.
        self.image_coverage.fail();
        let started = crate::clock::now();
        let worker = self.take_cleanup_worker()?;
        let had_work = !self.book.links.is_empty()
            || self.instance.hook_link_count() != 0
            || worker.has_submissions();
        let leases = Arc::new(
            self.book
                .retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        );
        worker.begin_terminal();
        let failures = submit_terminal_ownership(&worker, leases, |family| {
            self.take_terminal_ownership(family)
        });
        for failure in failures {
            self.record_global_detach_failure(failure);
        }
        self.producer_detach = OwnedProducerDetach::Pending {
            worker,
            started,
            had_work,
            progress: cleanup_worker::DetachPollPrinter::new(),
        };
        Ok(())
    }

    pub(super) fn take_terminal_ownership(
        &mut self,
        family: TerminalProducerFamily,
    ) -> Vec<Result<(OwnedLink, ProducerProgram)>> {
        let keepalive = self
            .counter_banks
            .as_ref()
            .map(|banks| Arc::clone(&banks.keepalive));
        match family {
            TerminalProducerFamily::Registered => {
                let mut outcomes = Vec::new();
                for link in std::mem::take(&mut *self.book.links) {
                    let producer = link.producer();
                    let slots: Vec<u32> = link.slots().to_vec();
                    match take_owned_links(&mut self.ebpf, link) {
                        Ok(links) => {
                            // Only a take that yields owned handles submits
                            // the link: failed or empty takes prove nothing
                            // for the deferred mint gate.
                            if !links.is_empty() {
                                self.deferred.submitted(slots);
                            }
                            outcomes.extend(links.into_iter().map(|link| {
                                Ok((
                                    counter_banks::retain_link(link, keepalive.as_ref()),
                                    producer,
                                ))
                            }))
                        }
                        Err(error) => outcomes.push(Err(error)),
                    }
                }
                outcomes
            }
            TerminalProducerFamily::InstanceHooks => self
                .instance
                .take_owned_hooks(&mut self.ebpf)
                .into_iter()
                .map(|outcome| {
                    outcome.map(|(link, producer)| {
                        (
                            counter_banks::retain_link(link, keepalive.as_ref()),
                            producer,
                        )
                    })
                })
                .collect(),
        }
    }

    /// Drive only the original owned job. A second signal returns its typed
    /// interruption without a foreground close/join. Neither that result nor
    /// a failed transfer can later be promoted by observing empty links.
    pub(crate) fn finish_owned_producer_detach_driven(
        &mut self,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        let failures = self.detach.failures().len();
        let outcome = self
            .detach
            .drive(&mut self.producer_detach, second_signal, out);
        self.quarantine_worker_failures(failures);
        outcome
    }

    /// Non-consuming reap of the owned producer detach over this
    /// Session's exact detach fields. `Pending` keeps the SAME worker;
    /// only a joined receipt settles the Session.
    pub(crate) fn poll_owned_producer_detach(
        &mut self,
        out: &mut dyn std::io::Write,
    ) -> Result<ProducerDetachProgress> {
        let failures = self.detach.failures().len();
        let outcome = self.detach.poll(&mut self.producer_detach, out);
        self.quarantine_worker_failures(failures);
        outcome
    }

    /// Quarantines globally under the first failure the detach worker
    /// added past `before`: worker failures are unattributed, so they
    /// keep the session-wide refusal.
    pub(super) fn quarantine_worker_failures(&mut self, before: usize) {
        if let Some(reason) = self.detach.failures().get(before).cloned() {
            self.quarantine_units(vec![DetachQuarantine::Global], &reason);
        }
    }

    /// Existing one-step callers submit and then drive that exact job.
    pub(crate) fn detach_producers_driven(
        &mut self,
        second_signal: impl Fn() -> bool,
        out: &mut dyn std::io::Write,
    ) -> Result<()> {
        self.begin_owned_producer_detach()?;
        self.finish_owned_producer_detach_driven(second_signal, out)
    }

    /// Mint the native-owned terminal completion after the terminal
    /// sequence. Gates, in order: no prior destructive mint failure (a
    /// poisoned Session refuses before its poll, consuming nothing
    /// further), the producer detach worker joined (Complete, never an
    /// observed empty link set), the stop gate still proves Q, and every
    /// deferred group slot proven terminally submitted — all enforced
    /// fail-fast before the terminal poll, so a refused mint
    /// consumes nothing — then the selected gate (when present) reads
    /// back TERMINAL, one explicitly bounded terminal EVENTS poll runs,
    /// its known drain failures (backlog past the bound, reserved-but-
    /// uncommitted head) refuse before the scrub — so a failing scrub can
    /// neither run on doomed evidence nor preempt the by-name diagnostic
    /// — and the OBJECT_START scrub completes. The end adjudication
    /// re-checks the join gates with the post-poll Q read as defense in
    /// depth. Any post-poll failure poisons the mint: the poll ate a
    /// prefix a retry can never see again, so the refused Session can
    /// never mint afterwards. No partial completion exists.
    pub(crate) fn mint_native_completion(&mut self) -> Result<SessionNativeCompletion> {
        self.native_completion_mint.admit()?;
        let detach_complete = matches!(self.producer_detach, OwnedProducerDetach::Complete);
        let quiescent = self.stop_gate.quiescent();
        // Fail fast before the terminal poll consumes anything: a refused
        // mint must leave the backlog whole, or a retry could mint over
        // the split the refusal ate. (The selected gate below already
        // refuses fail-fast the same way.)
        SessionNativeCompletion::join_gates(detach_complete, quiescent)?;
        if !self.deferred.proven() {
            bail!(
                "native completion unproved: deferred group slots were not all terminally submitted"
            );
        }
        let selected_terminal = match &self.native_selection {
            Some(selected) => {
                selected.require_terminal()?;
                true
            }
            None => false,
        };
        self.ensure_events_consumer()?;
        let verdict = {
            let consumer = self
                .events
                .get_mut()
                .context("retained EVENTS consumer vanished after creation")?;
            terminal_poll_verdict(consumer)
        };
        // Reject known drain failures BEFORE scrubbing: the verdict
        // already proves the mint cannot join. The refusal poisons the
        // mint — the poll consumed a prefix no retry can recover — and
        // the by-name diagnostic survives, never preempted by a scrub
        // that must not run on doomed evidence.
        SessionNativeCompletion::refuse_drain_verdict(verdict.backlog, verdict.head_pending)
            .inspect_err(|_| self.native_completion_mint.record_destructive_failure())?;
        let scrubbed_objects = object_stop::scrub_after_quiescence(&mut self.ebpf, &self.stop_gate)
            .inspect_err(|_| self.native_completion_mint.record_destructive_failure())
            .context("scrubbing object START for native completion")?;
        let completion = SessionNativeCompletion::from_joined_evidence(
            detach_complete,
            quiescent && self.stop_gate.quiescent(),
            verdict.backlog,
            verdict.head_pending,
            verdict.terminal_events,
            verdict.terminal_malformed,
            scrubbed_objects,
            self.detach.wall_ms(),
            selected_terminal,
            self.events_domain.id(),
        );
        // The end adjudication re-checks the join gates with the post-poll
        // Q read: a refusal here still follows a consuming poll, so it
        // poisons the mint like any destructive failure.
        completion.inspect_err(|_| self.native_completion_mint.record_destructive_failure())
    }

    pub(super) fn take_cleanup_worker(&mut self) -> Result<CleanupWorker> {
        self.cleanup_worker
            .take()
            .context("the prestarted cleanup worker has already been consumed")
    }

    /// Retired slots whose probes are provably gone: the Multi backend,
    /// no owned link covers them, no retained static target or group
    /// deferral names them, no native retirement is pending or
    /// uncertain, and no detach quarantine refuses them. Singles never
    /// clears: it retires logically and closes links only at the
    /// terminal detach.
    pub(crate) fn revival_detached(&self, retired: &BTreeSet<usize>) -> BTreeSet<u32> {
        let blocked = self.setup.backend() != AttachBackend::Multi
            || self.native_retirement.blocking()
            || !self.deferred.is_empty();
        revival_detached_from(
            &self.book.links,
            &self.book.retained_static,
            self.detach.quarantine(),
            blocked,
            retired,
        )
    }

    /// The hooks left in the old bytes of a rewritten file. A link leaves the
    /// registry when its descriptor is closed, and the close returns after the
    /// kernel took the hook off; what the cleanup worker still holds, or could
    /// not close, counts as left.
    pub(crate) fn old_hooks(
        &self,
        slots: &BTreeSet<u32>,
        objects: &BTreeSet<PinnedObjectId>,
    ) -> OldHooks {
        let failed = self.detach.quarantine().iter().any(|unit| match unit {
            DetachQuarantine::Global => true,
            DetachQuarantine::Slot(slot) => slots.contains(slot),
            DetachQuarantine::Dynamic { object, .. } => objects.contains(object),
        });
        let covered = |link: &RegisteredLink| link.slots().iter().any(|slot| slots.contains(slot));
        if failed
            || self.native_retirement.takes_off(slots)
            || !self.deferred.slots().is_disjoint(slots)
            || self.book.links.iter().any(covered)
        {
            return OldHooks::Function;
        }
        let follows_loader = |link: &RegisteredLink| match link {
            RegisteredLink::DynamicUProbe {
                object, context, ..
            } if objects.contains(object) => Some(*context),
            _ => None,
        };
        let contexts: Vec<_> = self.book.links.iter().filter_map(follows_loader).collect();
        if contexts.is_empty() {
            OldHooks::Off
        } else {
            OldHooks::Loader(contexts)
        }
    }

    /// Whether a detached slot's counts are final and nothing is in
    /// flight: its STATS entered equals returned on every CPU and no
    /// START or OBJECT_START row names it. Any map failure reads as
    /// unfinalized: finality needs proof, not absence of evidence.
    pub(crate) fn revival_finalized(&self, slot: u32) -> bool {
        let stats: PerCpuArray<_, p11scope_ebpf_common::SlotStats> =
            match crate::bpf_maps::counters::slot_stats::map(&self.ebpf) {
                Some(map) => match PerCpuArray::try_from(map) {
                    Ok(stats) => stats,
                    Err(_) => return false,
                },
                None => return false,
            };
        let per_cpu = match stats.get(&slot, 0) {
            Ok(per_cpu) => per_cpu,
            Err(_) => return false,
        };
        let mut entered = 0u64;
        let mut returned = 0u64;
        for cpu in per_cpu.iter() {
            entered = entered.saturating_add(cpu.entered);
            returned = returned.saturating_add(cpu.returned);
        }
        if entered != returned {
            return false;
        }
        !crate::bpf_maps::call_starts::start::rows_name_slot(&self.ebpf, slot)
            && !crate::bpf_maps::call_starts::object_start::rows_name_slot(&self.ebpf, slot)
    }

    /// Quarantines attach units under one detach reason: the first reason
    /// per unit wins, so a unit's refusal names the failure that
    /// quarantined it.
    pub(super) fn quarantine_units(&mut self, keys: Vec<DetachQuarantine>, reason: &str) {
        self.detach.quarantine_units(keys, reason);
    }

    /// Records one detach failure's message and quarantines its attach
    /// units under it.
    pub(super) fn record_detach_failure(&mut self, keys: Vec<DetachQuarantine>, message: String) {
        self.detach.record(keys, message);
    }

    /// Records an unattributed detach failure (terminal transfer, worker
    /// drive): the message plus a global quarantine.
    pub(super) fn record_global_detach_failure(&mut self, message: String) {
        self.record_detach_failure(vec![DetachQuarantine::Global], message);
    }
}
