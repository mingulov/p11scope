//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! Why `--select-endpoint` detail was refused, and the report rows of a
//! closed window.

use super::counter_collector::CounterDeltas;
use crate::attach::counter_banks::DetailToggleRefusal;
use p11scope_ebpf_common::CounterMode;

mod rows;
use rows::refusal_name;
pub(super) use rows::{render_aggregate_bracket, render_detail_rows};

/// Why a detail window was not opened or was withheld at close.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectedDetailRefusal {
    Gate(DetailToggleRefusal),
    /// The broad plan or the bracketing read is not this broad capture:
    /// misindexed slots, a non-`Counters` admission policy, a stale or
    /// foreign bracketing read, or a failed read offered as a bracket.
    BroadPlanTopology,
}

impl SelectedDetailRefusal {
    /// Stable static words for the window ledger (ASCII, no escapes).
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Gate(gate) => refusal_name(*gate),
            Self::BroadPlanTopology => "broad_plan_topology",
        }
    }
}
