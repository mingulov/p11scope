//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/pid_continuity.rs

use super::*;

/// Private retained owners: allocation identity, not reusable numeric IDs.
#[derive(Clone)]
pub(crate) struct ExecBinding {
    pub(super) tap: PidLifecycleTap,
    pub(super) domain: DiscoveryDomain,
    pub(super) admission: crate::process::ViewAdmission,
    pub(super) pid: u32,
    pub(super) serial: u64,
    pub(super) key: ExecObservation,
}

impl std::fmt::Debug for ExecBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecBinding")
            .field("serial", &self.serial)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl PartialEq for ExecBinding {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial
            && self.pid == other.pid
            && self.key == other.key
            && self.tap.same_observer(&other.tap)
            && self.domain.same_allocation(&other.domain)
            && self.admission.same_allocation(&other.admission)
    }
}

impl Eq for ExecBinding {}

impl ExecBinding {
    pub(in crate::attach) fn bind(
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        record: &DiscoveryRecord,
    ) -> Option<Self> {
        if serial == 0
            || !tap.matches_domain(domain)
            || !view.still_the_same()
            || tap.0.pid.get() != view.pid()
            || record.kind != DISCOVERY_KIND_EXEC
        {
            return None;
        }
        let key = tap.facts().ok()?.latest_exec?;
        let class = match record.case_id {
            DISCOVERY_EXEC_SAME_TASK_CANDIDATE => ExecClass::SameTaskCandidate,
            DISCOVERY_EXEC_TASK_REPLACED => ExecClass::TaskReplaced,
            DISCOVERY_EXEC_UNKNOWN => ExecClass::Unknown,
            _ => return None,
        };
        if key.pid != view.pid()
            || key.pid != (record.pid_tgid >> 32) as u32
            || key.class != class
            || key.hook_ts_ns != record.hook_ts_ns
        {
            return None;
        }
        Some(Self {
            tap: tap.clone(),
            domain: domain.clone(),
            admission: view.view_admission(),
            pid: view.pid(),
            serial,
            key,
        })
    }
    pub(super) fn matches(
        &self,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
    ) -> bool {
        serial == self.serial
            && self.pid == view.pid()
            && view.still_the_same()
            && self.tap.same_observer(tap)
            && self.domain.same_allocation(domain)
            && tap.matches_domain(domain)
            && self.admission.same_allocation(&view.view_admission())
            && tap.facts().ok().and_then(|facts| facts.latest_exec) == Some(self.key)
    }
}

pub(super) struct ReceiptPair {
    pub(super) slot: Slot,
    pub(super) generation: u64,
    pub(super) entry: RegistrationId,
    pub(super) return_: RegistrationId,
}

/// Cannot be constructed by Engine, serialized, or converted from a class bit.
pub(crate) struct PreservationReceipt {
    pub(super) binding: ExecBinding,
    pub(super) empty: EmptyRead,
    pub(super) pairs: Vec<ReceiptPair>,
    pub(super) loss: u64,
    pub(super) fault: u64,
}

/// Successful physical recovery after one exact EXEC, not preservation across
/// that EXEC. Its private payload shares the current-pair/frontier validator;
/// Engine cannot mint or convert either proof kind.
pub(crate) struct CompletedRearmReceipt {
    pub(super) proof: PreservationReceipt,
}

pub(in crate::attach) struct CurrentPairs<'a> {
    pub(in crate::attach) book: &'a PairBook,
    pub(in crate::attach) links: &'a [RegisteredLink],
    pub(in crate::attach) sides: &'a BTreeSet<StaticEndpoint>,
    pub(in crate::attach) retained: &'a BTreeMap<u32, RetainedStaticTarget>,
}

impl CurrentPairs<'_> {
    #[allow(clippy::too_many_arguments)] // Exact Session-owned facts for one completed request.
    pub(in crate::attach) fn prepare_completed_rearm(
        &self,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
        loss: u64,
    ) -> Option<CompletedRearmReceipt> {
        if !binding.matches(tap, domain, view, serial)
            || !matches!(
                binding.key.class,
                ExecClass::SameTaskCandidate | ExecClass::TaskReplaced
            )
            || binding.key.hook_ts_ns == 0
            || slots.is_empty()
            || !clock_origins_comparable()
        {
            return None;
        }
        let facts = tap.facts().ok()?;
        let empty = facts.empty?;
        if empty.read_started_ns <= binding.key.hook_ts_ns
            || empty.observation_serial != facts.observation_serial
        {
            return None;
        }
        let requested: BTreeSet<_> = ordinary.iter().map(|slot| slot.index).collect();
        let affected =
            super::super::plan_group_rebuild(self.links, &requested).unwrap_or(requested);
        let mut seen = BTreeSet::new();
        let pairs: Option<Vec<_>> = slots
            .iter()
            .map(|slot| {
                if !seen.insert(slot.index) || affected.contains(&slot.index) {
                    return None;
                }
                let stamp =
                    self.book
                        .stamp_for(slot, objects, self.links, self.sides, self.retained)?;
                if stamp.started_ns <= binding.key.hook_ts_ns
                    || stamp.completed_ns <= stamp.started_ns
                    || stamp.completed_ns >= empty.read_started_ns
                    || facts
                        .greatest_break_ns
                        .is_some_and(|time| time >= stamp.started_ns)
                    || stamp.baseline.loss != loss
                    || stamp.baseline.fault != facts.fault_serial
                {
                    return None;
                }
                Some(ReceiptPair {
                    slot: slot.clone(),
                    generation: stamp.generation,
                    entry: stamp.entry,
                    return_: stamp.return_,
                })
            })
            .collect();
        Some(CompletedRearmReceipt {
            proof: PreservationReceipt {
                binding: binding.clone(),
                empty,
                pairs: pairs?,
                loss,
                fault: facts.fault_serial,
            },
        })
    }

    #[allow(clippy::too_many_arguments)] // Reuse exact registrations, held files, and the sole frontier.
    pub(in crate::attach) fn validate_completed_rearm(
        &self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
        health_and_positions: impl FnOnce() -> Option<(u64, aya::maps::ring_buf::RingBufPositions)>,
    ) -> bool {
        self.validate_completed_rearm_with(
            receipt,
            binding,
            tap,
            domain,
            view,
            serial,
            objects,
            health_and_positions,
            clock_origins_comparable,
        )
    }

    #[allow(clippy::too_many_arguments)] // The metadata seam keeps the production validation order.
    pub(super) fn validate_completed_rearm_with(
        &self,
        receipt: &CompletedRearmReceipt,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
        health_and_positions: impl FnOnce() -> Option<(u64, aya::maps::ring_buf::RingBufPositions)>,
        mut clock_origin: impl FnMut() -> bool,
    ) -> bool {
        let proof = &receipt.proof;
        if proof.binding != *binding
            || !binding.matches(tap, domain, view, serial)
            || !clock_origin()
            || !self.receipt_pairs_current(proof, objects)
            || !clock_origin()
        {
            return false;
        }
        // Native registry, held-file and clock-origin checks can perform I/O.
        // Read direct health and the sole frontier after all of them finish;
        // only compare retained memory after this final snapshot.
        let Some((loss, positions)) = health_and_positions() else {
            return false;
        };
        loss == proof.loss && Self::receipt_frontier_current(proof, tap, positions)
    }

    #[allow(clippy::too_many_arguments)] // One Session-owned fact set and its exact request.
    pub(in crate::attach) fn prepare(
        &self,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        slots: &[Slot],
        ordinary: &[Slot],
        objects: &PinnedObjects,
        loss: u64,
    ) -> Option<PreservationReceipt> {
        if !binding.matches(tap, domain, view, serial)
            || binding.key.class != ExecClass::SameTaskCandidate
            || slots.is_empty()
            || !clock_origins_comparable()
        {
            return None;
        }
        let facts = tap.facts().ok()?;
        let empty = facts.empty?;
        if empty.read_started_ns <= binding.key.hook_ts_ns
            || empty.observation_serial != facts.observation_serial
        {
            return None;
        }
        let requested: BTreeSet<_> = ordinary.iter().map(|slot| slot.index).collect();
        let affected =
            super::super::plan_group_rebuild(self.links, &requested).unwrap_or(requested);
        let mut seen = BTreeSet::new();
        let pairs: Option<Vec<_>> = slots
            .iter()
            .map(|slot| {
                if !seen.insert(slot.index) || affected.contains(&slot.index) {
                    return None;
                }
                let stamp =
                    self.book
                        .stamp_for(slot, objects, self.links, self.sides, self.retained)?;
                if stamp.completed_ns >= binding.key.hook_ts_ns
                    || facts
                        .greatest_break_ns
                        .is_some_and(|time| time >= stamp.started_ns)
                    || stamp.baseline.loss != loss
                    || stamp.baseline.fault != facts.fault_serial
                {
                    return None;
                }
                Some(ReceiptPair {
                    slot: slot.clone(),
                    generation: stamp.generation,
                    entry: stamp.entry,
                    return_: stamp.return_,
                })
            })
            .collect();
        Some(PreservationReceipt {
            binding: binding.clone(),
            empty,
            pairs: pairs?,
            loss,
            fault: facts.fault_serial,
        })
    }

    #[allow(clippy::too_many_arguments)] // Revalidate exactly the carried private proof against current owners.
    pub(in crate::attach) fn validate(
        &self,
        receipt: &PreservationReceipt,
        binding: &ExecBinding,
        tap: &PidLifecycleTap,
        domain: &DiscoveryDomain,
        view: &crate::process::ProcessView,
        serial: u64,
        objects: &PinnedObjects,
        loss: u64,
        positions: impl FnOnce() -> Option<aya::maps::ring_buf::RingBufPositions>,
    ) -> bool {
        if receipt.binding != *binding
            || !binding.matches(tap, domain, view, serial)
            || !clock_origins_comparable()
            || loss != receipt.loss
        {
            return false;
        }
        if !self.receipt_pairs_current(receipt, objects) {
            return false;
        }
        // Held-file and registry checks can perform I/O. Sample the retained
        // cursor only after those checks, then compare its observation serial.
        let Some(positions) = positions() else {
            return false;
        };
        Self::receipt_frontier_current(receipt, tap, positions)
    }

    pub(super) fn receipt_pairs_current(
        &self,
        receipt: &PreservationReceipt,
        objects: &PinnedObjects,
    ) -> bool {
        receipt.pairs.iter().all(|pair| {
            self.book
                .stamp_for(&pair.slot, objects, self.links, self.sides, self.retained)
                .is_some_and(|stamp| {
                    stamp.generation == pair.generation
                        && stamp.entry == pair.entry
                        && stamp.return_ == pair.return_
                })
        })
    }

    pub(super) fn receipt_frontier_current(
        receipt: &PreservationReceipt,
        tap: &PidLifecycleTap,
        positions: aya::maps::ring_buf::RingBufPositions,
    ) -> bool {
        let Ok(facts) = tap.facts() else {
            return false;
        };
        facts.fault_serial == receipt.fault
            && facts.empty == Some(receipt.empty)
            && facts.observation_serial == receipt.empty.observation_serial
            && positions.producer == receipt.empty.producer_position
            && positions.consumer == positions.producer
    }
}
