//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/pid_continuity.rs

use super::*;
use crate::events::{BoundedRecord, BoundedRecordSource, DiscoveryDrain, RecordSource};
use crate::process::ProcessView;
use aya::maps::ring_buf::RingBufPositions;
use p11scope_ebpf_common::ThreadOwnerControl;
use std::collections::VecDeque;

type RawHealthRead = (
    Result<ThreadOwnerControl, PidContinuityRefusal>,
    Result<Vec<u64>, PidContinuityRefusal>,
);

pub(crate) enum PreflightChange {
    Producer,
    Observation,
    Health,
    Registration,
    Stop,
    Clock,
    Terminal,
    ProducersDetached,
    Exit(u32),
    Cancel(Arc<std::sync::atomic::AtomicBool>),
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum AttachmentBoundaryChange {
    Stop,
    Terminal,
    ProducersDetached,
    DetachFailure,
}

enum CompletedClockChange {
    Producer,
    Origins {
        active: TimeNsRead<std::path::PathBuf>,
        children: TimeNsRead<std::path::PathBuf>,
        offsets: TimeNsRead<String>,
    },
}

struct Cursor {
    records: std::cell::RefCell<VecDeque<Vec<u8>>>,
    producer: std::cell::Cell<usize>,
    consumer: std::cell::Cell<usize>,
}
impl RecordSource for Cursor {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
        let bytes = self.records.borrow_mut().pop_front()?;
        self.consumer.set(self.consumer.get() + bytes.len());
        Some(bytes)
    }
}
impl BoundedRecordSource for Cursor {
    fn positions(&self) -> RingBufPositions {
        RingBufPositions {
            producer: self.producer.get(),
            consumer: self.consumer.get(),
            capacity: 1 << 20,
        }
    }
    fn consumer(&self) -> usize {
        self.consumer.get()
    }
    fn bounded_record(
        &mut self,
        _: usize,
    ) -> anyhow::Result<BoundedRecord<impl std::ops::Deref<Target = [u8]> + '_>> {
        Ok(BoundedRecord::Item(Vec::<u8>::new()))
    }
}

/// Only native handles/maps/clocks are scripted. Current pairs, held files,
/// generation publication and raw cursor observation use production reducers.
pub(crate) struct PidSessionFixture {
    pub(super) book: PairBook,
    pub(super) links: Vec<RegisteredLink>,
    pub(super) retained: BTreeMap<u32, RetainedStaticTarget>,
    pub(super) tap: PidLifecycleTap,
    drain: DiscoveryDrain<Cursor>,
    health: OwnerHealth,
    pub(crate) owner: Result<ThreadOwnerControl, PidContinuityRefusal>,
    pub(crate) loss: Result<Vec<u64>, PidContinuityRefusal>,
    pub(crate) prepared_limit: u64,
    pub(crate) health_reads: usize,
    pub(crate) health_phases: Vec<&'static str>,
    prepared_count: usize,
    pub(crate) health_script: VecDeque<RawHealthRead>,
    pub(crate) preflight_change: Option<PreflightChange>,
    pub(crate) clock_offsets: Option<String>,
    completed_clock_change: Option<CompletedClockChange>,
    pub(crate) completed_clock_frontiers: Vec<(usize, usize)>,
    pub(crate) completed_health_frontiers: Vec<(usize, usize)>,
    pub(crate) stop_word: u64,
    pub(crate) uprobe_scope: aya::programs::uprobe::UProbeScope,
    pub(crate) producers_detached: bool,
    pub(crate) detach_failures: Vec<String>,
    pub(crate) attachment_boundary_change: Option<AttachmentBoundaryChange>,
    pub(crate) target_map_prepares: usize,
    pub(crate) native_attach_calls: usize,
    pub(crate) native_failures: BTreeSet<(u32, &'static str)>,
    pub(crate) native_clocks: std::collections::VecDeque<Option<u64>>,
    pub(crate) completion_clocks: std::collections::VecDeque<Option<u64>>,
    pub(crate) detach_clocks: std::collections::VecDeque<Option<u64>>,
    pub(crate) ended_original_state:
        Option<Result<crate::process::OriginalGenerationState, String>>,
    pub(crate) detach_delay: std::time::Duration,
    pub(crate) completion_delay: std::time::Duration,
}
impl PidSessionFixture {
    pub(crate) fn new(view: &ProcessView) -> Self {
        let domain = DiscoveryDomain::test_standin(7);
        let tap = PidLifecycleTap::test_for(view.pid(), domain.clone());
        let mut drain = DiscoveryDrain::over_domain(
            Cursor {
                records: std::cell::RefCell::new(VecDeque::new()),
                producer: std::cell::Cell::new(0),
                consumer: std::cell::Cell::new(0),
            },
            domain,
        );
        drain.attach_pid_lifecycle_tap(tap.clone()).unwrap();
        Self {
            book: PairBook::default(),
            links: Vec::new(),
            retained: BTreeMap::new(),
            tap,
            drain,
            health: OwnerHealth::default(),
            owner: Ok(ThreadOwnerControl {
                limit: 17,
                ..Default::default()
            }),
            loss: Ok(vec![0]),
            prepared_limit: 17,
            health_reads: 0,
            health_phases: Vec::new(),
            prepared_count: 0,
            health_script: VecDeque::new(),
            preflight_change: None,
            clock_offsets: Some("monotonic 0 0".into()),
            completed_clock_change: None,
            completed_clock_frontiers: Vec::new(),
            completed_health_frontiers: Vec::new(),
            stop_word: 0,
            uprobe_scope: aya::programs::uprobe::UProbeScope::OneProcess(
                NonZeroU32::new(view.pid()).unwrap(),
            ),
            producers_detached: false,
            detach_failures: Vec::new(),
            attachment_boundary_change: None,
            target_map_prepares: 0,
            native_attach_calls: 0,
            native_failures: BTreeSet::new(),
            native_clocks: VecDeque::new(),
            completion_clocks: VecDeque::new(),
            detach_clocks: VecDeque::new(),
            ended_original_state: None,
            detach_delay: std::time::Duration::ZERO,
            completion_delay: std::time::Duration::ZERO,
        }
    }
    fn sides(&self) -> BTreeSet<StaticEndpoint> {
        super::super::current_static_sides_from(&self.links)
    }
    pub(crate) fn attach(
        &mut self,
        slots: &[Slot],
        objects: &PinnedObjects,
    ) -> anyhow::Result<super::super::TargetAttachResult> {
        if slots.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if self.stopped() {
            anyhow::bail!("static attachment refused while Session is stopping or detached");
        }
        self.book.retarget_gap(slots, objects);
        super::super::attachment_admission(&self.detach_failures, true)?;
        let baseline = super::super::static_attachment_baseline_with(
            self,
            Self::attach_baseline,
            Self::stopped,
        )?;
        self.target_map_prepares += 1;
        for slot in slots {
            assert!(
                !self.has_slot_link(slot.index),
                "no overlapping registered pairs"
            );
            let held = objects.retain_inventory_target(slot.object).unwrap();
            self.retained.insert(
                slot.index,
                RetainedStaticTarget {
                    slot: slot.clone(),
                    path: held.attach_path(),
                    abi: held.abi(),
                    held: Some(held),
                },
            );
        }
        let origin = self.origin_inputs();
        let links = &mut self.links;
        let book = &mut self.book;
        let failures = &self.native_failures;
        let clocks = &mut self.native_clocks;
        let native_calls = &mut self.native_attach_calls;
        let outcome = super::super::attach_targets_observed_with(
            slots,
            super::super::CapturePolicy::Allowlisted,
            false,
            |slot| {
                objects
                    .abi_for(slot.object)
                    .ok_or_else(|| anyhow::anyhow!("missing exact ABI"))
            },
            |program, slot, _| {
                let started = clocks.pop_front().unwrap_or_else(|| Self::sample(&origin));
                NativeAttempt::run(
                    || started,
                    || {
                        *native_calls += 1;
                        if failures.contains(&(slot.index, program))
                            || failures.contains(&(u32::MAX, program))
                        {
                            return Err(anyhow::anyhow!("scripted native side failure"));
                        }
                        let fd = std::fs::File::open("/dev/null")?;
                        links.push(RegisteredLink::MultiUProbe {
                            program,
                            slots: vec![slot.index],
                            fds: vec![fd.into()],
                            registration: book.register(),
                        });
                        Ok(())
                    },
                )
            },
            |_| Self::sample(&origin),
        )
        .unwrap();
        std::thread::sleep(self.completion_delay);
        let sides = super::super::current_static_sides_from(&self.links);
        let completion_clocks = &mut self.completion_clocks;
        self.book.seal(
            &outcome.continuity_rounds,
            baseline,
            self.tap.facts().ok().map(|f| f.fault_serial),
            &self.links,
            &sides,
            &self.retained,
            || {
                completion_clocks
                    .pop_front()
                    .unwrap_or_else(|| Self::sample(&origin))
            },
        );
        Ok((
            outcome.failures.into_iter().map(|(slot, _)| slot).collect(),
            outcome.completed,
        ))
    }
    pub(crate) fn group_all(&mut self) {
        let members: Vec<_> = self.retained.keys().copied().collect();
        self.group_by(&[members]);
    }

    /// Relinks the retained slots as disjoint multi groups, one entry
    /// and one return bundle per group, in the order given. Every
    /// retained slot must be in exactly one group.
    pub(crate) fn group_by(&mut self, groups: &[Vec<u32>]) {
        let members: Vec<_> = self.retained.keys().copied().collect();
        let mut grouped: Vec<u32> = groups.iter().flatten().copied().collect();
        grouped.sort_unstable();
        assert_eq!(
            grouped, members,
            "every retained slot is in exactly one group"
        );
        self.links.clear();
        self.book.invalidate_all();
        let mut timing = RoundClock::default();
        for group in groups {
            for program in ["p11_return", "p11_entry"] {
                let attempt = NativeAttempt::run(comparable_monotonic_ns, || {
                    self.native_attach_calls += 1;
                    std::fs::File::open("/dev/null")
                });
                timing.observe_call(attempt.started_ns);
                self.links.push(RegisteredLink::MultiUProbe {
                    program,
                    slots: group.clone(),
                    fds: vec![attempt.result.unwrap().into()],
                    registration: self.book.register(),
                });
            }
        }
        self.health_phases.push("attach");
        let loss = self.read_health();
        let baseline = self
            .book
            .prepare_baseline(loss, self.tap.facts().ok().map(|facts| facts.fault_serial));
        let sides = super::super::current_static_sides_from(&self.links);
        self.book.seal(
            &[timing.finish(members)],
            baseline,
            self.tap.facts().ok().map(|facts| facts.fault_serial),
            &self.links,
            &sides,
            &self.retained,
            comparable_monotonic_ns,
        );
    }
    pub(crate) fn prepare_ended_pid_retirement(
        &self,
        view: &ProcessView,
        slots: &[Slot],
    ) -> Option<super::super::EndedPidRetirement> {
        if self.stopped() {
            return None;
        }
        super::super::EndedPidRetirement::prepare(
            &self.tap.0.domain,
            self.uprobe_scope,
            view,
            slots,
            &self.links,
            &self.retained,
        )
    }

    pub(crate) fn detach(&mut self, slots: &[Slot]) -> super::super::DetachOutcome {
        self.detach_with_ended(slots, None)
    }

    pub(crate) fn detach_ended_pid_slots(
        &mut self,
        slots: &[Slot],
        owner: &ProcessView,
        proof: &super::super::EndedPidRetirement,
    ) -> super::super::DetachOutcome {
        self.detach_with_ended(slots, Some((owner, proof)))
    }

    fn detach_with_ended(
        &mut self,
        slots: &[Slot],
        ended: Option<(&ProcessView, &super::super::EndedPidRetirement)>,
    ) -> super::super::DetachOutcome {
        let requested: BTreeSet<_> = slots.iter().map(|slot| slot.index).collect();
        let affected = super::super::plan_group_rebuild(&self.links, &requested);
        let survivors: Vec<_> = affected
            .as_ref()
            .map(|affected| {
                affected
                    .difference(&requested)
                    .filter_map(|slot| self.retained.get(slot).cloned())
                    .collect()
            })
            .unwrap_or_default();
        let missing: Vec<_> = affected
            .as_ref()
            .map(|affected| {
                affected
                    .difference(&requested)
                    .filter(|slot| !self.retained.contains_key(slot))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        let regrouped: Vec<_> = survivors.iter().map(|target| target.slot.clone()).collect();
        let targets = survivors
            .iter()
            .map(|target| (target.slot.index, (target.path.clone(), target.abi)))
            .collect();
        let groups = super::super::group_static_slots(
            &regrouped,
            super::super::CapturePolicy::Allowlisted,
            false,
            &targets,
        );
        let rebuilt_groups = affected.as_ref().map_or(0, |affected| {
            super::super::affected_group_count(&self.links, affected)
        });
        let ended = ended
            .filter(|_| !self.stopped())
            .and_then(|(owner, proof)| match &self.ended_original_state {
                Some(state) => proof.check_with_original_state(
                    &self.tap.0.domain,
                    self.uprobe_scope,
                    owner,
                    slots,
                    &self.links,
                    &self.retained,
                    || state.clone(),
                ),
                None => proof.check(
                    &self.tap.0.domain,
                    self.uprobe_scope,
                    owner,
                    slots,
                    &self.links,
                    &self.retained,
                ),
            });
        let selected =
            super::super::extract_selected_links(&mut self.links, &mut self.book, |link| {
                link.slots()
                    .iter()
                    .any(|slot| affected.as_ref().unwrap_or(&requested).contains(slot))
            });
        let actual = selected
            .iter()
            .flat_map(|link| link.slots().iter().copied())
            .collect();
        let start = self
            .detach_clocks
            .pop_front()
            .unwrap_or_else(|| Self::sample(&self.origin_inputs()));
        super::super::ended_pid_retirement::begin_detach_gap(
            &mut self.book,
            &actual,
            start,
            &self.retained,
            ended,
        );
        // The gap has already begun before the native close/detach work.
        std::thread::sleep(self.detach_delay);
        drop(selected);
        super::super::prune_linkless_retained(&mut self.retained, &self.links);
        let Some(affected) = affected else {
            return super::super::DetachOutcome::default();
        };
        let baseline = match super::super::static_attachment_baseline_with(
            self,
            Self::attach_baseline,
            Self::stopped,
        ) {
            Ok(baseline) => baseline,
            Err(error) => {
                return super::super::refused_group_rebuild(
                    affected.difference(&requested).copied(),
                    rebuilt_groups,
                    &error.to_string(),
                );
            }
        };
        let failures = &self.native_failures;
        let native_calls = &mut self.native_attach_calls;
        let (bundles, outcome) = super::super::reattach_rebuilt_groups_observed_with(
            &groups,
            |_| comparable_monotonic_ns(),
            |program, _, sites, _| {
                NativeAttempt::run(comparable_monotonic_ns, || {
                    *native_calls += 1;
                    if sites
                        .iter()
                        .any(|(_, cookie)| failures.contains(&(*cookie as u32, program)))
                    {
                        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
                    }
                    std::fs::File::open("/dev/null").map(Into::into)
                })
            },
            drop,
        );
        super::super::publish_kept_multi_bundles(
            &mut self.links,
            &mut self.retained,
            bundles,
            &survivors,
            &mut self.book,
        );
        let sides = super::super::current_static_sides_from(&self.links);
        self.book.seal(
            &outcome.continuity_rounds,
            baseline,
            self.tap.facts().ok().map(|facts| facts.fault_serial),
            &self.links,
            &sides,
            &self.retained,
            comparable_monotonic_ns,
        );
        let mut report = super::super::DetachOutcome {
            pending: None,
            recompleted: outcome.completed,
            rebuild_failures: outcome.failures,
            rebuilt_groups,
        };
        report.rebuild_failures.extend(missing.into_iter().map(|member| {
                (member, format!("slot {member} was not reattached: no retained attach facts for a live group member"))
            }));
        report
    }
    fn origin_inputs(
        &self,
    ) -> (
        Option<std::path::PathBuf>,
        Option<std::path::PathBuf>,
        Option<String>,
    ) {
        let ns = std::path::PathBuf::from("time:[7]");
        (Some(ns.clone()), Some(ns), self.clock_offsets.clone())
    }
    pub(crate) fn advance_producer_during_completed_clock(&mut self) {
        self.completed_clock_change = Some(CompletedClockChange::Producer);
    }
    pub(crate) fn script_completed_clock_origins(
        &mut self,
        active: Option<&str>,
        children: Option<&str>,
        offsets: Option<&str>,
    ) {
        self.script_completed_clock_reads(
            absent_when_unset(active),
            absent_when_unset(children),
            absent_when_unset(offsets),
        );
    }
    pub(crate) fn script_completed_clock_reads(
        &mut self,
        active: TimeNsRead<&str>,
        children: TimeNsRead<&str>,
        offsets: TimeNsRead<&str>,
    ) {
        self.completed_clock_change = Some(CompletedClockChange::Origins {
            active: active.map(std::path::PathBuf::from),
            children: children.map(std::path::PathBuf::from),
            offsets: offsets.map(str::to_owned),
        });
    }
    pub(crate) fn completed_frontier(&self) -> (usize, usize) {
        let positions = crate::events::discovery_drain_positions(&self.drain);
        (positions.producer, positions.consumer)
    }
    fn sample(
        origin: &(
            Option<std::path::PathBuf>,
            Option<std::path::PathBuf>,
            Option<String>,
        ),
    ) -> Option<u64> {
        clock_origins_comparable_with(
            absent_when_unset(origin.0.as_ref()),
            absent_when_unset(origin.1.as_ref()),
            absent_when_unset(origin.2.as_deref()),
        )
        .then(comparable_monotonic_ns)
        .flatten()
    }
    pub(crate) fn identities(&self) -> Vec<(u32, u64, u64)> {
        self.retained
            .keys()
            .filter_map(|slot| {
                let (entry, return_) = current_pair(*slot, &self.links, &self.sides())?;
                Some((*slot, entry.0, return_.0))
            })
            .collect()
    }
    pub(crate) fn invalidate_generations(&mut self) {
        self.book.invalidate_all();
    }
    pub(crate) fn forget_retained_target(&mut self, slot: u32) {
        self.retained.remove(&slot);
    }
    pub(crate) fn pair_times(&self, slot: u32) -> (u64, u64) {
        let stamp = &self.book.stamps[&slot];
        (stamp.started_ns, stamp.completed_ns)
    }
    pub(crate) fn current_pair_times(
        &self,
        slots: &[Slot],
        objects: &PinnedObjects,
    ) -> Vec<(u32, u64, u64)> {
        let sides = self.sides();
        slots
            .iter()
            .filter_map(|slot| {
                let stamp =
                    self.book
                        .stamp_for(slot, objects, &self.links, &sides, &self.retained)?;
                Some((slot.index, stamp.started_ns, stamp.completed_ns))
            })
            .collect()
    }
    pub(crate) fn greatest_break_ns(&self) -> Option<u64> {
        self.tap.facts().unwrap().greatest_break_ns
    }
    pub(crate) fn fresh_empty_started_ns(&mut self) -> u64 {
        assert!(self.drain.dequeue().is_none());
        self.tap.facts().unwrap().empty.unwrap().read_started_ns
    }
    pub(crate) fn scripted_read_clocks(&self, values: impl IntoIterator<Item = Option<u64>>) {
        *self.tap.0.read_clocks.lock().unwrap() = values.into_iter().collect();
    }
    pub(crate) fn terminal(&self) {
        self.tap.invalidate_terminal();
    }
    pub(crate) fn gap_summary(&self) -> PhysicalGapSummary {
        self.book.gap_summary()
    }
    pub(crate) fn stopped(&self) -> bool {
        self.stop_word & p11scope_ebpf_common::STOP_GATE_STOP != 0
            || self.producers_detached
            || !self.detach_failures.is_empty()
            || self.tap.facts().is_err()
            || self.health.terminal()
    }
    fn attach_baseline(&mut self) -> Option<AttachBaseline> {
        let baseline = if !matches!(
            self.uprobe_scope,
            aya::programs::uprobe::UProbeScope::OneProcess(_)
        ) || self.stopped()
        {
            None
        } else {
            self.health_phases.push("attach");
            let loss = self.read_health();
            let baseline = self
                .book
                .prepare_baseline(loss, self.tap.facts().ok().map(|facts| facts.fault_serial));
            if baseline.is_none() {
                self.tap.observe_failure();
            }
            baseline
        };
        match self.attachment_boundary_change.take() {
            Some(AttachmentBoundaryChange::Stop) => {
                self.stop_word = p11scope_ebpf_common::STOP_GATE_STOP | 3;
            }
            Some(AttachmentBoundaryChange::Terminal) => self.tap.invalidate_terminal(),
            Some(AttachmentBoundaryChange::ProducersDetached) => {
                self.producers_detached = true;
            }
            Some(AttachmentBoundaryChange::DetachFailure) => {
                self.detach_failures
                    .push("scripted detach uncertainty".into());
            }
            None => {}
        }
        baseline
    }
    fn origin(&self) -> bool {
        let ns = std::path::PathBuf::from("time:[7]");
        clock_origins_comparable_with(
            TimeNsRead::Present(&ns),
            TimeNsRead::Present(&ns),
            absent_when_unset(self.clock_offsets.as_deref()),
        )
    }
    fn read_health(&mut self) -> Result<u64, PidContinuityRefusal> {
        Self::read_health_with(
            &mut self.health,
            &mut self.owner,
            &mut self.loss,
            &mut self.health_script,
            &mut self.health_reads,
            self.prepared_limit,
            &self.tap,
        )
    }
    fn read_health_with(
        health: &mut OwnerHealth,
        owner: &mut Result<ThreadOwnerControl, PidContinuityRefusal>,
        loss: &mut Result<Vec<u64>, PidContinuityRefusal>,
        script: &mut VecDeque<RawHealthRead>,
        reads: &mut usize,
        limit: u64,
        tap: &PidLifecycleTap,
    ) -> Result<u64, PidContinuityRefusal> {
        *reads += 1;
        if let Some((next_owner, next_loss)) = script.pop_front() {
            *owner = next_owner;
            *loss = next_loss;
        }
        health.check(
            *owner,
            loss.clone().and_then(checked_discovery_loss),
            limit,
            tap,
        )
    }
    pub(crate) fn bind(
        &self,
        view: &ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<ExecBinding> {
        if self.stopped() {
            return None;
        }
        ExecBinding::bind(&self.tap, &self.tap.0.domain, view, serial, record)
    }
    pub(crate) fn has_slot_link(&self, slot: u32) -> bool {
        self.links.iter().any(|link| link.slots().contains(&slot))
    }
    pub(crate) fn prepare(
        &mut self,
        binding: &ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<PreservationReceipt> {
        if self.stopped() || !self.origin() {
            return None;
        }
        self.health_phases.push("prepare");
        let loss = self.read_health().ok()?;
        let sides = self.sides();
        let pairs = CurrentPairs {
            book: &self.book,
            links: &self.links,
            sides: &sides,
            retained: &self.retained,
        };
        let receipt = pairs.prepare(
            binding,
            &self.tap,
            &self.tap.0.domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        )?;
        if !pairs.validate(
            &receipt,
            binding,
            &self.tap,
            &self.tap.0.domain,
            view,
            serial,
            objects,
            loss,
            || Some(crate::events::discovery_drain_positions(&self.drain)),
        ) {
            return None;
        }
        self.prepared_count += 1;
        Some(receipt)
    }
    pub(crate) fn prepare_completed_rearm(
        &mut self,
        binding: &ExecBinding,
        view: &ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
    ) -> Option<CompletedRearmReceipt> {
        if self.stopped() || !self.origin() {
            return None;
        }
        self.health_phases.push("prepare_completed");
        let loss = self.read_health().ok()?;
        let sides = self.sides();
        let pairs = CurrentPairs {
            book: &self.book,
            links: &self.links,
            sides: &sides,
            retained: &self.retained,
        };
        let receipt = pairs.prepare_completed_rearm(
            binding,
            &self.tap,
            &self.tap.0.domain,
            view,
            serial,
            slots,
            ordinary,
            objects,
            loss,
        )?;
        if !pairs.validate_completed_rearm(
            &receipt,
            binding,
            &self.tap,
            &self.tap.0.domain,
            view,
            serial,
            objects,
            || {
                let loss = Self::read_health_with(
                    &mut self.health,
                    &mut self.owner,
                    &mut self.loss,
                    &mut self.health_script,
                    &mut self.health_reads,
                    self.prepared_limit,
                    &self.tap,
                )
                .ok()?;
                Some((loss, crate::events::discovery_drain_positions(&self.drain)))
            },
        ) || self.stopped()
        {
            return None;
        }
        self.prepared_count += 1;
        Some(receipt)
    }
    pub(crate) fn validate_completed_rearm(
        &mut self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.stopped() || !self.origin() {
            return false;
        }
        self.health_phases.push("apply_completed");
        let sides = self.sides();
        let pairs = CurrentPairs {
            book: &self.book,
            links: &self.links,
            sides: &sides,
            retained: &self.retained,
        };
        let mut clock_reads = 0;
        pairs.validate_completed_rearm_with(
            receipt,
            binding,
            &self.tap,
            &self.tap.0.domain,
            view,
            serial,
            objects,
            || {
                let loss = Self::read_health_with(
                    &mut self.health,
                    &mut self.owner,
                    &mut self.loss,
                    &mut self.health_script,
                    &mut self.health_reads,
                    self.prepared_limit,
                    &self.tap,
                )
                .ok()?;
                let positions = crate::events::discovery_drain_positions(&self.drain);
                self.completed_health_frontiers
                    .push((positions.producer, positions.consumer));
                Some((loss, positions))
            },
            || {
                clock_reads += 1;
                let comparable = clock_origins_comparable();
                if clock_reads != 2 {
                    return comparable;
                }
                let cursor = self.drain.source();
                let metadata = match self.completed_clock_change.take() {
                    Some(CompletedClockChange::Producer) => {
                        cursor.producer.set(cursor.producer.get() + 8);
                        true
                    }
                    Some(CompletedClockChange::Origins {
                        active,
                        children,
                        offsets,
                    }) => clock_origins_comparable_with(
                        active.as_ref(),
                        children.as_ref(),
                        offsets.as_deref(),
                    ),
                    None => true,
                };
                self.completed_clock_frontiers
                    .push((cursor.producer.get(), cursor.consumer.get()));
                comparable && metadata
            },
        ) && !self.stopped()
    }
    pub(crate) fn validate(
        &mut self,
        receipt: &PreservationReceipt,
        binding: &ExecBinding,
        view: &ProcessView,
        serial: u64,
        objects: &PinnedObjects,
    ) -> bool {
        if self.stopped() || !self.origin() {
            return false;
        }
        self.health_phases.push("apply");
        let Ok(loss) = self.read_health() else {
            return false;
        };
        let sides = self.sides();
        let pairs = CurrentPairs {
            book: &self.book,
            links: &self.links,
            sides: &sides,
            retained: &self.retained,
        };
        pairs.validate(
            receipt,
            binding,
            &self.tap,
            &self.tap.0.domain,
            view,
            serial,
            objects,
            loss,
            || Some(crate::events::discovery_drain_positions(&self.drain)),
        )
    }
    pub(crate) fn raw_fault(&mut self) {
        let cursor = self.drain.source();
        cursor.records.borrow_mut().push_back(vec![0]);
        cursor.producer.set(cursor.producer.get() + 1);
        assert!(matches!(
            self.drain.dequeue(),
            Some(crate::events::DiscoveryItem::Malformed)
        ));
        assert!(self.drain.dequeue().is_none());
    }
    pub(crate) fn busy_frontier(&mut self) {
        let cursor = self.drain.source();
        cursor.producer.set(cursor.producer.get() + 8);
        assert!(self.drain.dequeue().is_none());
    }
    pub(crate) fn at_preflight(&mut self) {
        if self.prepared_count == 0 {
            return;
        }
        match self.preflight_change.take() {
            Some(PreflightChange::Producer) => self
                .drain
                .source()
                .producer
                .set(self.drain.source().producer.get() + 8),
            Some(PreflightChange::Observation) => self.raw_fault(),
            Some(PreflightChange::Health) => {
                self.owner = self
                    .owner
                    .map(|owner| ThreadOwnerControl { poison: 1, ..owner })
            }
            Some(PreflightChange::Registration) => self.book.invalidate_all(),
            Some(PreflightChange::Stop) => {
                self.stop_word = p11scope_ebpf_common::STOP_GATE_STOP | 3
            }
            Some(PreflightChange::Clock) => self.clock_offsets = Some("monotonic 1 0".into()),
            Some(PreflightChange::Terminal) => self.tap.invalidate_terminal(),
            Some(PreflightChange::ProducersDetached) => self.producers_detached = true,
            Some(PreflightChange::Exit(pid)) => {
                let pid = pid as libc::pid_t;
                assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
                let mut status = 0;
                assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            }
            Some(PreflightChange::Cancel(flag)) => {
                flag.store(true, std::sync::atomic::Ordering::Relaxed)
            }
            None => (),
        }
    }
    pub(crate) fn observe(&mut self, record: DiscoveryRecord) {
        // DiscoveryRecord is the strict fixed-width wire type. Copy its full
        // bytes into the source consumed by the actual decoder/observer.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&record as *const DiscoveryRecord).cast::<u8>(),
                std::mem::size_of::<DiscoveryRecord>(),
            )
        }
        .to_vec();
        if !self.origin() {
            self.scripted_read_clocks([None, None]);
        }
        let cursor = self.drain.source();
        cursor.records.borrow_mut().push_back(bytes);
        cursor
            .producer
            .set(cursor.producer.get() + std::mem::size_of::<DiscoveryRecord>());
        assert!(
            matches!(
                self.drain.dequeue(),
                Some(crate::events::DiscoveryItem::Record(_))
            ),
            "the positive/finite lifecycle fixture must decode as a genuine Record"
        );
        assert!(self.drain.dequeue().is_none());
    }
}
