//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/semantics/joint/machine.rs

use super::*;

impl LiveJointMachine {
    pub(crate) fn new(
        producers: &SessionDrainProducers,
        reserve: &SemanticResourceReserver,
    ) -> Result<Self, SemanticRefusal> {
        let storage = reserve
            .reserve(size_of::<Self>())
            .map_err(|_| SemanticRefusal::ProviderStorage)?;
        Ok(Self {
            producers: producers.clone(),
            ledger: None,
            phase: Some(Phase::Idle),
            state: RunState::Runnable,
            latched_at_step: false,
            grant: None,
            staging_detail: None,
            births: RetainedJointBirths::new(),
            absence_binding: 0,
            absence_after: None,
            absence_entry: 0,
            absence_done: false,
            absence_revision: 0,
            absence_required: 0,
            unpaid_void_yields: 0,
            demand: None,
            prepared_base: 0,
            pregrant_close_counts: PregrantCloseCounts::default(),
            finish: None,
            finish_original: None,
            finish_disposed: None,
            finish_completed: None,
            finish_receipt: None,
            finish_storage_retries: 0,
            finish_no_progress_polls: 0,
            finish_no_progress_since: None,
            finish_no_progress_trip: None,
            audit_no_progress_polls: 0,
            audit_no_progress_trip: None,
            watchdog_barrier_decision: None,
            skip_absence_once: false,
            rearm_eligible: false,
            running_rearms: 0,
            birth_merge_refused: 0,
            rearm_window: [None; RUNNING_REARM_LIMIT as usize],
            #[cfg(test)]
            posed_rearm_now: None,
            rearm_refusal: None,
            audit_refusal: None,
            audit_refusal_detail: None,
            #[cfg(test)]
            refuse_finish_q_merge_once: false,
            #[cfg(test)]
            refuse_pending_q_merge_once: false,
            #[cfg(test)]
            inject: None,
            #[cfg(test)]
            pose_no_progress_poll: false,
            #[cfg(test)]
            pose_pregrant_close_timeout: false,
            _storage: storage,
        })
    }
}
