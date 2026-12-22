//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs
//! Test-only record of every refused generation join, per caller. The
//! published row counts refusals without naming a caller, so a test could not
//! tell a refusal of its own process from unrelated churn on a busy machine.
//! The published output does not change.

use super::*;
use crate::discovery::caller_registry::CallerRecord;
use crate::inspect_system::ProcessRecord;

/// One refused join, with the process generation both sides saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JoinRefusalPose {
    pub(crate) caller: CallerId,
    pub(crate) pid: u32,
    pub(crate) admitted_start_time: Option<u64>,
    pub(crate) collected_start_time: Option<u64>,
    pub(crate) incarnation: Option<u32>,
    pub(crate) loss: AttributionLoss,
}

impl JoinRefusalPose {
    /// The admitted side is `None` when the caller has no record.
    fn from_join_observation(
        caller: CallerId,
        pid: u32,
        collected_start_time: Option<u64>,
        admitted: Option<&CallerRecord>,
        loss: AttributionLoss,
    ) -> Self {
        Self {
            caller,
            pid,
            admitted_start_time: admitted.and_then(|record| record.start_time),
            collected_start_time,
            incarnation: admitted.map(|record| record.incarnation),
            loss,
        }
    }
}

/// Every refusal, in order.
#[derive(Default)]
pub(crate) struct JoinRefusals {
    refused: Vec<JoinRefusalPose>,
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(crate) fn join_refusals_for_test(&self) -> &[JoinRefusalPose] {
        &self.join_refusals.refused
    }

    /// The catalog refused to join this scanned process to its caller.
    pub(super) fn note_join_refusal_for_test(
        &mut self,
        caller: CallerId,
        process: &ProcessRecord,
        loss: AttributionLoss,
    ) {
        let collected = process
            .generation
            .as_ref()
            .and_then(|generation| generation.start_time);
        let pose = JoinRefusalPose::from_join_observation(
            caller,
            process.pid,
            collected,
            self.adapter.record(caller),
            loss,
        );
        self.join_refusals.refused.push(pose);
    }

    /// Plants a refusal of a real caller, with its live generation. An
    /// unknown caller gets pid 0 and no start time on either side.
    pub(crate) fn record_join_refusal_for_test(&mut self, caller: CallerId, loss: AttributionLoss) {
        let admitted = self.adapter.record(caller);
        let pid = admitted.map_or(0, |record| record.pid);
        let collected = admitted.and_then(|record| self.adapter.source().start_time(record.pid));
        let pose = JoinRefusalPose::from_join_observation(caller, pid, collected, admitted, loss);
        self.join_refusals.refused.push(pose);
    }
}
