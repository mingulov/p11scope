//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

/// Counters' endpoint planning ceiling, independent of Inventory's policy.
/// This is not a compiled map, memory, RV, START or attachment capacity and
/// does not authorize native counter capture or growth.
pub const MAX_COUNTER_ENDPOINT_LIMIT: u64 = 8_192;

/// Checked capture-lifetime endpoint envelope for counter planner preparation.
/// Allocated positions include retired endpoints; no payload or native
/// resource capacity is implied by this budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterBudget {
    pub(super) endpoint_limit: u64,
}

impl CounterBudget {
    pub fn new(endpoint_limit: u64) -> Result<Self, String> {
        if !(1..=MAX_COUNTER_ENDPOINT_LIMIT).contains(&endpoint_limit) {
            return Err(format!(
                "counter endpoint planning budget must be in 1..={MAX_COUNTER_ENDPOINT_LIMIT} (requested {endpoint_limit})"
            ));
        }
        Ok(Self { endpoint_limit })
    }

    pub const fn endpoint_limit(self) -> u64 {
        self.endpoint_limit
    }

    pub(crate) fn validate_count(self, endpoints: usize) -> Result<(), String> {
        let endpoints = u64::try_from(endpoints)
            .map_err(|_| "counter endpoint count does not fit u64".to_string())?;
        if endpoints > self.endpoint_limit {
            return Err(format!(
                "counter plan requires {endpoints} counter endpoints but only {} are available",
                self.endpoint_limit
            ));
        }
        Ok(())
    }
}

/// One compact inventory value is one atomic `u64` constrained to 0/1.
pub const INVENTORY_ENDPOINT_BYTES: u64 = size_of::<u64>() as u64;

/// Public Inventory policy. The upper bound is a candidate capacity,
/// separate from the lower-level u32 ID space and measured release limits.
pub const DEFAULT_INVENTORY_ENDPOINT_LIMIT: u64 = 32_768;
pub const MAX_INVENTORY_ENDPOINT_LIMIT: u64 = 131_072;

/// Resolve the capture-lifetime physical endpoint budget before opening sinks
/// or preparing native maps. Other discovery and caller-pair limits are
/// independent of this selection.
pub fn inventory_endpoint_budget(requested: Option<u64>) -> Result<InventoryBudget, String> {
    let endpoints = requested.unwrap_or(DEFAULT_INVENTORY_ENDPOINT_LIMIT);
    if !(1..=MAX_INVENTORY_ENDPOINT_LIMIT).contains(&endpoints) {
        // The hyphen range matches the help this error points at.
        return Err(format!(
            "--max-endpoints must be in 1-{MAX_INVENTORY_ENDPOINT_LIMIT} (requested {endpoints})"
        ));
    }
    let payload = endpoints
        .checked_mul(INVENTORY_ENDPOINT_BYTES)
        .ok_or_else(|| "inventory payload budget overflowed".to_string())?;
    InventoryBudget::new(endpoints, payload)
}

/// Validated capacity for the compact provider-usage inventory.
///
/// The endpoint count is the capture-lifetime ID bound. Its payload is exactly
/// one eight-byte value per endpoint; kernel map overhead is measured
/// separately and is deliberately not folded into this contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InventoryBudget {
    pub(super) endpoint_limit: u64,
    pub(super) payload_bytes: u64,
}

impl InventoryBudget {
    pub fn new(endpoint_limit: u64, payload_bytes: u64) -> Result<Self, String> {
        if endpoint_limit == 0 {
            return Err("inventory endpoint budget must be non-zero".into());
        }
        if endpoint_limit > u64::from(u32::MAX) {
            return Err(format!(
                "inventory endpoint budget {endpoint_limit} exceeds the u32 endpoint ID space"
            ));
        }
        let required = endpoint_limit
            .checked_mul(INVENTORY_ENDPOINT_BYTES)
            .ok_or_else(|| "inventory payload budget overflowed".to_string())?;
        if payload_bytes != required {
            return Err(format!(
                "inventory payload budget is {payload_bytes} bytes but {endpoint_limit} endpoints require exactly {required} bytes"
            ));
        }
        Ok(Self {
            endpoint_limit,
            payload_bytes,
        })
    }

    pub const fn endpoint_limit(self) -> u64 {
        self.endpoint_limit
    }

    pub const fn payload_bytes(self) -> u64 {
        self.payload_bytes
    }

    pub(crate) fn validate_count(self, endpoints: usize) -> Result<(), String> {
        let endpoints = u64::try_from(endpoints)
            .map_err(|_| "inventory endpoint count does not fit u64".to_string())?;
        let payload = endpoints
            .checked_mul(INVENTORY_ENDPOINT_BYTES)
            .ok_or_else(|| "inventory payload requirement overflowed".to_string())?;
        if endpoints > self.endpoint_limit || payload > self.payload_bytes {
            let hint = if self.endpoint_limit < MAX_INVENTORY_ENDPOINT_LIMIT {
                format!("; raise --max-endpoints (up to {MAX_INVENTORY_ENDPOINT_LIMIT})")
            } else {
                String::new()
            };
            return Err(format!(
                "inventory plan requires {endpoints} endpoints ({payload} payload bytes) but only {} endpoints ({} payload bytes) are available{hint}",
                self.endpoint_limit, self.payload_bytes
            ));
        }
        Ok(())
    }
}

/// One CALLER_USE pair's accounted payload: the 24-byte key plus the
/// 40-byte value (layout version 2, with its entry count).
pub(crate) const CALLER_PAIR_BYTES: u64 = 64;

/// Explicit additional endpoint metadata and sparse caller-pair payload.
/// This private budget has no implicit pair capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallerBudget {
    pub(super) endpoint_budget: InventoryBudget,
    pub(super) pair_limit: u64,
    pub(super) additional_payload_bytes: u64,
}

impl CallerBudget {
    // The private constructor becomes a production call site when caller
    // activation is selected; the current public CLI remains global-only.
    #[allow(dead_code)]
    pub(crate) fn new(
        endpoint_budget: InventoryBudget,
        pair_limit: u64,
        additional_payload_bytes: u64,
    ) -> Result<Self, String> {
        if pair_limit == 0 || pair_limit > u64::from(u32::MAX) {
            return Err(format!(
                "caller pair limit {pair_limit} must fit the non-zero u32 map capacity"
            ));
        }
        let required = endpoint_budget
            .endpoint_limit()
            .checked_mul(8)
            .and_then(|endpoints| {
                pair_limit
                    .checked_mul(CALLER_PAIR_BYTES)
                    .and_then(|pairs| endpoints.checked_add(pairs))
            })
            .ok_or_else(|| "caller additional payload budget overflowed".to_string())?;
        if additional_payload_bytes != required {
            return Err(format!(
                "caller additional payload is {additional_payload_bytes} bytes, expected {required} bytes"
            ));
        }
        Ok(Self {
            endpoint_budget,
            pair_limit,
            additional_payload_bytes,
        })
    }

    pub(crate) const fn endpoint_budget(self) -> InventoryBudget {
        self.endpoint_budget
    }

    pub(crate) const fn pair_limit(self) -> u64 {
        self.pair_limit
    }

    #[allow(dead_code)]
    pub(crate) const fn additional_payload_bytes(self) -> u64 {
        self.additional_payload_bytes
    }
}
