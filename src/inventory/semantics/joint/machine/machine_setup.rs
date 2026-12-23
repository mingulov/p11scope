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
            latch: Latch::default(),
            grant: None,
            births: RetainedJointBirths::new(),
            absence: AbsenceScan::default(),
            watch: ProgressWatch::default(),
            demand: None,
            prepared_base: 0,
            finish: None,
            finish_original: None,
            finish_disposed: None,
            finish_completed: None,
            finish_receipt: None,
            running_rearms: 0,
            rearm_window: [None; RUNNING_REARM_LIMIT as usize],
            #[cfg(test)]
            posed_rearm_now: None,
            rearm_refusal: None,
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
            tallies: Tallies::default(),
            _storage: storage,
        })
    }
}
