//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Script the map reads feeding a pre-arm close, retaining the real gap records.

use super::{CaptureCollection, CaptureSnapshot, ConsumerFixture, KernelEvidence, SlotStats};
use std::num::NonZeroU64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrearmFault {
    Stats,
    Health,
    Kernel,
    Rvs,
    Internal,
}

impl ConsumerFixture {
    pub(crate) fn quiet_counter(
        &mut self,
        generation: u64,
        fault: Option<PrearmFault>,
    ) -> CaptureSnapshot {
        let generation = NonZeroU64::new(generation).unwrap();
        self.collection
            .terminal_with(
                &self.plan,
                &self.pins,
                true,
                Ok(Some(())),
                |(), plan, _, limits, reserve| {
                    Self::quiet_read(plan, generation, limits, reserve, fault)
                },
                || unreachable!(),
                generation,
                || Ok(KernelEvidence::default()),
            )
            .unwrap()
    }

    pub(crate) fn quiet_legacy(&self, fault: Option<PrearmFault>) -> CaptureSnapshot {
        let plan = &self.plan;
        CaptureCollection::new(None)
            .terminal_with(
                plan,
                &self.pins,
                true,
                Ok(None::<()>),
                |(), _, _, _, _| unreachable!(),
                || {
                    let (reports, slots) = crate::metrics::compose_legacy_read(
                        plan,
                        |_| match fault {
                            Some(PrearmFault::Stats) => Err(()),
                            _ => Ok(vec![SlotStats::ZERO]),
                        },
                        if fault == Some(PrearmFault::Rvs) {
                            vec![Err(())]
                        } else {
                            Vec::new()
                        },
                        |_| match fault {
                            Some(PrearmFault::Internal) => Err(()),
                            _ => Ok(0),
                        },
                    );
                    let kernel = KernelEvidence {
                        unknown_cells: if fault == Some(PrearmFault::Kernel) {
                            1 << 13
                        } else {
                            0
                        },
                        ..Default::default()
                    };
                    let gaps =
                        super::super::legacy_read::gaps(slots, &kernel, plan.slots.len() as u64);
                    Ok((reports, kernel, gaps))
                },
                NonZeroU64::new(1).unwrap(),
                || unreachable!(),
            )
            .unwrap()
    }
}
