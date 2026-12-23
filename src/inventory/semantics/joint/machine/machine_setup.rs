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
            binding: CaptureBinding::default(),
            phase: Some(Phase::Idle),
            latch: Latch::default(),
            births: RetainedJointBirths::new(),
            absence: AbsenceScan::default(),
            closing_histories: false,
            watch: ProgressWatch::default(),
            demand: CommitDemand::default(),
            finish: FinishCustody::default(),
            rearm: RearmRate::default(),
            #[cfg(test)]
            posed: PosedFaults::default(),
            tallies: Tallies::default(),
            _storage: storage,
        })
    }
}
