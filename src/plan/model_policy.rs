//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/plan.rs

/// Immutable admission contract carried by one planner for its whole capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionPolicy {
    /// Existing metrics/profile/trace behavior: the compiled ceiling (2,112
    /// lifetime slots on the wide release profile) or a host-sized smaller
    /// ceiling, with K4 unresolved heuristic tables per physical provider
    /// object. The loader sizes STATS to the same ceiling.
    Detailed(crate::capacity::DetailedBudget),
    /// Compact entry-use inventory: every validated physical target is
    /// count-only and the complete union is admitted atomically within this
    /// endpoint/payload budget.
    Inventory(crate::capacity::InventoryBudget),
    /// Planner preparation for metrics counters: the complete validated union
    /// is count-only within a lifetime endpoint envelope. This policy grants
    /// no native map capacity or runtime activation.
    Counters(crate::capacity::CounterBudget),
}

impl AdmissionPolicy {
    pub const fn detailed() -> Self {
        Self::Detailed(crate::capacity::DetailedBudget::compiled())
    }

    pub fn detailed_sized(slots: u32) -> Self {
        Self::Detailed(crate::capacity::DetailedBudget::sized(slots))
    }

    pub const fn inventory(budget: crate::capacity::InventoryBudget) -> Self {
        Self::Inventory(budget)
    }

    pub const fn counters(budget: crate::capacity::CounterBudget) -> Self {
        Self::Counters(budget)
    }

    pub(super) fn endpoint_limit(self) -> usize {
        match self {
            Self::Detailed(budget) => budget.slots() as usize,
            Self::Inventory(budget) => budget.endpoint_limit() as usize,
            Self::Counters(budget) => budget.endpoint_limit() as usize,
        }
    }

    pub(super) fn admits_complete_validated_union(self) -> bool {
        matches!(self, Self::Inventory(_) | Self::Counters(_))
    }

    pub(super) fn forces_count_only(self) -> bool {
        matches!(self, Self::Inventory(_) | Self::Counters(_))
    }

    pub(super) fn count_only_subject(self) -> &'static str {
        match self {
            Self::Detailed(_) => "detailed",
            Self::Inventory(_) => "inventory",
            Self::Counters(_) => "counter",
        }
    }

    pub(super) fn capacity_subject(self) -> &'static str {
        match self {
            Self::Detailed(_) | Self::Inventory(_) => "attach slots",
            Self::Counters(_) => "counter endpoints",
        }
    }

    pub(super) fn validate_count(self, endpoints: usize) -> Result<(), String> {
        match self {
            Self::Detailed(budget) if endpoints <= budget.slots() as usize => Ok(()),
            Self::Detailed(budget) => Err(format!(
                "attach plan requires {endpoints} allocated slots but only {} are available",
                budget.slots()
            )),
            Self::Inventory(budget) => budget.validate_count(endpoints),
            Self::Counters(budget) => budget.validate_count(endpoints),
        }
    }

    pub(super) fn checked_required(
        self,
        current: usize,
        additions: usize,
    ) -> Result<usize, String> {
        let required = current.checked_add(additions).ok_or_else(|| {
            match self {
                Self::Counters(_) => "counter endpoint requirement overflowed",
                Self::Detailed(_) | Self::Inventory(_) => "attach slot requirement overflowed",
            }
            .to_string()
        })?;
        self.validate_count(required)?;
        Ok(required)
    }
}

/// Capture-local module index; the stable identity in output is {dev, ino, sha256, path}.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ModuleId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AggregateOwner {
    Unowned,
    Sole(ModuleId),
    Ambiguous,
}

impl AggregateOwner {
    pub(super) fn from_module_ids(module_ids: &[ModuleId]) -> Self {
        match module_ids {
            [] => Self::Unowned,
            [module] => Self::Sole(*module),
            _ => Self::Ambiguous,
        }
    }

    pub(super) fn merge(self, current: Self) -> Self {
        match (self, current) {
            (Self::Ambiguous, _) | (_, Self::Ambiguous) => Self::Ambiguous,
            (Self::Unowned, _) | (_, Self::Unowned) => Self::Unowned,
            (Self::Sole(previous), Self::Sole(current)) if previous == current => self,
            (Self::Sole(_), Self::Sole(_)) => Self::Ambiguous,
        }
    }

    /// Reclaim application: a cell cleared to `Unowned` (a candidate that was
    /// never accepted) takes the returning target's sole owner, so its counts
    /// are attributable again. Ambiguous cells stay ambiguous; two sole
    /// owners still merge to ambiguous.
    pub(super) fn reclaim(self, current: Self) -> Self {
        match self {
            Self::Unowned => current,
            _ => self.merge(current),
        }
    }
}
