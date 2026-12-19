//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: tests/prearm_witness_cli.rs

use super::ITERS;
use std::collections::BTreeMap;

/// The workload ledger as one typed result: exactly the eight
/// counters the C fixture emits, with the counts its loop dictates.
/// Per iteration the fixture issues one `C_GetInfo`, one unconditional
/// `C_GetSlotList` plus one more when the slot set is non-empty, one
/// `C_GetSlotInfo`/`C_GetTokenInfo` per listed slot (at most 64 per
/// iteration), and per listed slot one `C_GetMechanismList` plus one
/// more — with one `C_GetMechanismInfo` — when the slot has
/// mechanisms. An empty, partial, or impossible ledger never
/// validates — comparing exact counts against silence, or against
/// counts the fixture cannot emit, would pass on nothing observed.
struct WorkloadLedger {
    initialize: u64,
    finalize: u64,
    get_info: u64,
    get_slot_list: u64,
    get_slot_info: u64,
    get_token_info: u64,
    get_mechanism_list: u64,
    get_mechanism_info: u64,
}

impl WorkloadLedger {
    fn parse(ledger: &BTreeMap<String, u64>) -> Option<Self> {
        const NAMES: [&str; 8] = [
            "C_Initialize",
            "C_Finalize",
            "C_GetInfo",
            "C_GetSlotList",
            "C_GetSlotInfo",
            "C_GetTokenInfo",
            "C_GetMechanismList",
            "C_GetMechanismInfo",
        ];
        if ledger.len() != NAMES.len() || NAMES.iter().any(|name| !ledger.contains_key(*name)) {
            return None;
        }
        let get = |name: &str| ledger.get(name).copied().unwrap_or(0);
        Some(Self {
            initialize: get("C_Initialize"),
            finalize: get("C_Finalize"),
            get_info: get("C_GetInfo"),
            get_slot_list: get("C_GetSlotList"),
            get_slot_info: get("C_GetSlotInfo"),
            get_token_info: get("C_GetTokenInfo"),
            get_mechanism_list: get("C_GetMechanismList"),
            get_mechanism_info: get("C_GetMechanismInfo"),
        })
    }

    fn validates(&self) -> bool {
        let iters = u64::from(ITERS);
        if self.initialize != 1 || self.finalize != 1 || self.get_info != iters {
            return false;
        }
        // One unconditional slot-list query per iteration, plus one per
        // iteration with a non-empty slot set.
        if !(iters..=2 * iters).contains(&self.get_slot_list) {
            return false;
        }
        // Slot info and token info share one loop over the listed slots.
        if self.get_slot_info != self.get_token_info {
            return false;
        }
        let iters_with_slots = self.get_slot_list.saturating_sub(iters);
        // Every iteration with slots lists 1..=64 of them.
        if self.get_slot_info < iters_with_slots
            || self.get_slot_info > iters_with_slots.saturating_mul(64)
        {
            return false;
        }
        // One mechanism-list query per listed slot, plus one per slot
        // with mechanisms; mechanism info runs at most once per slot.
        // (Saturating: absurd counts already fail the slot bounds above.)
        let mech_want = self.get_slot_info.saturating_add(self.get_mechanism_info);
        if self.get_mechanism_list != mech_want || self.get_mechanism_info > self.get_slot_info {
            return false;
        }
        true
    }
}

/// Whether the workload ledger has the known shape the C fixture
/// emits, validated as one typed result (see [`WorkloadLedger`]).
pub(super) fn validate_workload_ledger(ledger: &BTreeMap<String, u64>) -> bool {
    WorkloadLedger::parse(ledger).is_some_and(|typed| typed.validates())
}
