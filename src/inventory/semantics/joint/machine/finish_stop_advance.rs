//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    pub(super) fn advance_finish_stop<I: JointMachineIo>(
        &mut self,
        phase: Phase,
        lane: &mut AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        io: &mut I,
        budget: &mut JointWorkBudget,
        q: Option<&CollectedFinishQ>,
    ) -> (Phase, Result<Step, SemanticRefusal>) {
        let Some(q) = q else {
            return (phase, Err(SemanticRefusal::Unavailable));
        };
        let phase = match phase {
            Phase::FinishStopReady(mut original) => {
                if coordinator.collected_finish_discovery_pending(0) {
                    return (
                        Phase::FinishStopReady(original),
                        Err(SemanticRefusal::Unavailable),
                    );
                }
                let bytes = match io.finish_h0_storage_bytes(
                    lane,
                    &original.raw,
                    coordinator.joint_capture().adapter(),
                    q,
                ) {
                    Ok(bytes) if bytes != 0 => bytes,
                    Ok(_) => {
                        return (
                            Phase::FinishStopReady(original),
                            Err(SemanticRefusal::ProviderStorage),
                        );
                    }
                    Err(reason) => return (Phase::FinishStopReady(original), Err(reason)),
                };
                let storage = match coordinator
                    .registry()
                    .semantic_storage_reserver()
                    .reserve(bytes)
                {
                    Ok(storage) => storage,
                    Err(_) => {
                        return (
                            Phase::FinishStopReady(original),
                            Err(SemanticRefusal::ProviderStorage),
                        );
                    }
                };
                if let Err(reason) = coordinator.reserve_collected_stop_union(&original.raw) {
                    return (Phase::FinishStopReady(original), Err(reason));
                }
                let mut pending = PendingQReport {
                    report: TickReport::default(),
                    resolution: PendingQResolution::Attempted,
                    bytes,
                    _storage: storage,
                };
                budget.spend(1);
                let result = io
                    .finish_h0_at_q(lane, coordinator, &mut original.raw, q, &mut pending.report)
                    .and_then(|()| {
                        original
                            .raw
                            .matches_final_stop_report(&pending.report)
                            .then_some(())
                            .ok_or(SemanticRefusal::Unavailable)
                    });
                if result.is_ok() {
                    pending.resolution = PendingQResolution::Resolved;
                }
                let retained = Phase::FinishStopReport { original, pending };
                if let Err(reason) = result {
                    return (retained, Err(reason));
                }
                retained
            }
            other => other,
        };
        let Phase::FinishStopReport {
            mut original,
            mut pending,
        } = phase
        else {
            return (phase, Err(SemanticRefusal::Unavailable));
        };
        if !matches!(pending.resolution, PendingQResolution::Resolved)
            || !original.raw.matches_final_stop_report(&pending.report)
        {
            return (
                Phase::FinishStopReport { original, pending },
                Err(SemanticRefusal::Unavailable),
            );
        }
        if !budget.available() {
            return (
                Phase::FinishStopReport { original, pending },
                Ok(Step::Yield),
            );
        }
        budget.spend(1);
        #[cfg(test)]
        if self.refuse_finish_q_merge_once {
            self.refuse_finish_q_merge_once = false;
            return (
                Phase::FinishStopReport { original, pending },
                Err(SemanticRefusal::ProviderStorage),
            );
        }
        if let Err(reason) =
            coordinator.merge_collected_stop_report(&mut original.raw, &mut pending.report)
        {
            return (Phase::FinishStopReport { original, pending }, Err(reason));
        }
        self.finish.mark_final_original(original.raw.h0_identity());
        drop(pending); // Both incoming buffers have dropped before the allowance refunds.
        (Phase::PreparingAdmissions(original), Ok(Step::Continue))
    }
}
