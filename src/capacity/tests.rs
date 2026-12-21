//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/capacity.rs

use super::*;

#[test]
fn counter_budget_is_a_checked_endpoint_envelope() {
    assert_eq!(MAX_COUNTER_ENDPOINT_LIMIT, 8_192);
    for endpoints in [1, 64, 8_192] {
        let budget = CounterBudget::new(endpoints).unwrap();
        assert_eq!(budget.endpoint_limit(), endpoints);
        assert!(budget.validate_count(endpoints as usize).is_ok());
        let error = budget.validate_count(endpoints as usize + 1).unwrap_err();
        assert!(
            error.contains("counter") && error.contains("endpoints"),
            "{error}"
        );
    }
    for endpoints in [0, 8_193, u64::from(u32::MAX) + 1, u64::MAX] {
        assert!(CounterBudget::new(endpoints).is_err());
    }
}

#[test]
fn inventory_plan_refusal_names_the_endpoint_option_below_the_maximum() {
    let small = inventory_endpoint_budget(Some(4096)).unwrap();
    let refusal = small.validate_count(4097).unwrap_err();
    assert!(refusal.contains("requires 4097 endpoints"), "{refusal}");
    assert!(
        refusal.contains("raise --max-endpoints (up to 131072)"),
        "{refusal}"
    );
    let maximum = inventory_endpoint_budget(Some(MAX_INVENTORY_ENDPOINT_LIMIT)).unwrap();
    let refusal = maximum.validate_count(131_073).unwrap_err();
    assert!(refusal.contains("requires 131073 endpoints"), "{refusal}");
    assert!(!refusal.contains("--max-endpoints"), "{refusal}");
    let default = inventory_endpoint_budget(None).unwrap();
    assert!(default.validate_count(32_768).is_ok());
}

#[test]
fn inventory_endpoint_policy_checks_range_and_exact_payload() {
    let default = inventory_endpoint_budget(None).unwrap();
    assert_eq!(default.endpoint_limit(), 32_768);
    assert_eq!(default.payload_bytes(), 262_144);
    for n in [1, 4097, 6531, 8192] {
        let selected = inventory_endpoint_budget(Some(n)).unwrap();
        assert_eq!(selected.endpoint_limit(), n);
        assert_eq!(selected.payload_bytes(), n.checked_mul(8).unwrap());
    }
    for n in [0, 131_073, u64::from(u32::MAX) + 1, u64::MAX] {
        let refusal = inventory_endpoint_budget(Some(n)).unwrap_err();
        assert!(refusal.contains("--max-endpoints") && refusal.contains("1-131072"));
    }
    // The public policy does not narrow the general, checked ID API.
    let general = u64::from(u32::MAX);
    assert_eq!(
        InventoryBudget::new(general, general * 8)
            .unwrap()
            .endpoint_limit(),
        general
    );
}

/// The `--max-endpoints` refusal spells the range the way the help
/// does (en-dash plus the live ceiling), since the error points at
/// that help.
#[test]
fn max_endpoints_refusal_uses_help_range_notation() {
    let refusal = inventory_endpoint_budget(Some(999_999)).unwrap_err();
    assert_eq!(
        refusal,
        format!("--max-endpoints must be in 1-{MAX_INVENTORY_ENDPOINT_LIMIT} (requested 999999)")
    );
    assert!(!refusal.contains("1..="), "{refusal}");
}

#[test]
fn inventory_default_covers_a_twenty_thousand_endpoint_host() {
    let default = inventory_endpoint_budget(None).unwrap();
    assert_eq!(default.endpoint_limit(), 32_768);
    assert_eq!(default.payload_bytes(), 262_144);
    // The LIM-1 target host: several p11-kit copies, about 20K endpoints.
    assert!(default.validate_count(20_000).is_ok());
    assert!(default.validate_count(32_768).is_ok());
    let refusal = default.validate_count(32_769).unwrap_err();
    assert!(
        refusal.contains("raise --max-endpoints (up to 131072)"),
        "{refusal}"
    );
}

#[test]
fn inventory_ceiling_is_131072_and_8192_stays_exact() {
    assert_eq!(MAX_INVENTORY_ENDPOINT_LIMIT, 131_072);
    assert_eq!(DEFAULT_INVENTORY_ENDPOINT_LIMIT, 32_768);
    // The previous ceiling remains an exact, valid selection.
    let previous = inventory_endpoint_budget(Some(8192)).unwrap();
    assert_eq!(previous.endpoint_limit(), 8192);
    assert_eq!(previous.payload_bytes(), 65_536);
    assert!(previous.validate_count(8192).is_ok());
    assert!(previous.validate_count(8193).is_err());
    let maximum = inventory_endpoint_budget(Some(131_072)).unwrap();
    assert_eq!(maximum.payload_bytes(), 1_048_576);
    assert!(maximum.validate_count(131_072).is_ok());
    let refusal = maximum.validate_count(131_073).unwrap_err();
    assert!(!refusal.contains("--max-endpoints"), "{refusal}");
    for n in [0, 131_073, u64::from(u32::MAX) + 1, u64::MAX] {
        let refusal = inventory_endpoint_budget(Some(n)).unwrap_err();
        assert!(refusal.contains("1-131072"), "{refusal}");
    }
}

#[test]
fn inventory_budget_requires_an_exact_checked_eight_byte_payload() {
    let budget = InventoryBudget::new(64, 512).unwrap();
    assert_eq!(budget.endpoint_limit(), 64);
    assert_eq!(budget.payload_bytes(), 512);
    assert!(InventoryBudget::new(0, 0).is_err());
    assert!(InventoryBudget::new(64, 511).is_err());
    assert!(InventoryBudget::new(64, 513).is_err());
    assert!(InventoryBudget::new(u64::MAX, u64::MAX).is_err());
}

#[test]
fn inventory_has_unique_names_and_positive_limits() {
    let mut names = BTreeSet::new();
    for entry in inventory() {
        assert!(
            names.insert(entry.name),
            "duplicate resource {}",
            entry.name
        );
        assert!(entry.limit > 0);
        assert!(!entry.occupancy_source.is_empty());
    }
    assert!(names.len() >= 14);
}

#[test]
fn experimental_comparison_scales_with_candidate_without_qualifying_it() {
    assert!(!broader_admission_qualified());
    let candidate = StorageModel::compare_experimental();
    let production = StorageModel::compare();
    assert_eq!(candidate.len(), production.len());
    for (candidate_row, production_row) in candidate.iter().zip(production.iter()) {
        assert_eq!(candidate_row.cpus, production_row.cpus);
        assert_eq!(candidate_row.residency, production_row.residency);
        assert!(candidate_row.sparse_bound_bytes > production_row.sparse_bound_bytes);
        assert!(candidate_row.sparse_bytes <= candidate_row.sparse_bound_bytes);
        assert!(candidate_row.sparse_bounded_non_evicting);
    }
    let full_64 = candidate
        .iter()
        .find(|row| row.cpus == 64 && row.residency == "full")
        .expect("candidate full-residency row at 64 CPUs");
    let expected_dense = u64::from(EXPERIMENTAL_SLOT_CANDIDATE)
        * size_of::<p11scope_ebpf_common::SlotStats>() as u64
        * 64;
    assert_eq!(full_64.dense_bytes, expected_dense);
}

#[test]
fn allocator_retire_is_idempotent_and_unknown_stays_unknown() {
    let mut allocator = SlotIdentityAllocator::new(1);
    assert_eq!(allocator.resolve(9), SlotIdentity::Unknown);
    allocator.retire(9);
    assert_eq!(allocator.resolve(9), SlotIdentity::Unknown);
    assert_eq!(allocator.allocate(), Ok(0));
    allocator.retire(0);
    allocator.retire(0);
    assert_eq!(allocator.resolve(0), SlotIdentity::Retired);
    assert_eq!(allocator.allocate(), Ok(1));
    assert_eq!(allocator.resolve(1), SlotIdentity::Active);
    assert!(matches!(
        allocator.allocate(),
        Err(SlotIdentityError::Exhausted { .. })
    ));
}

#[test]
fn ledger_is_send_and_sync_for_concurrent_first_touch() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FirstTouchLedger>();
}

const TWIN_GIB: u64 = 1024 * 1024 * 1024;

#[test]
fn stats_budget_is_the_host_scaled_floor() {
    assert_eq!(STATS_BUDGET_FLOOR_BYTES, 64 * 1024 * 1024);
    // Below 6.4 GiB the 64 MiB floor binds; above it 1% of MemTotal binds.
    assert_eq!(stats_budget_bytes(2 * TWIN_GIB), 64 * 1024 * 1024);
    assert_eq!(stats_budget_bytes(16 * TWIN_GIB), 16 * TWIN_GIB / 100);
    assert_eq!(stats_budget_bytes(256 * TWIN_GIB), 256 * TWIN_GIB / 100);
    assert_eq!(stats_budget_bytes(u64::MAX), u64::MAX / 100);
}

#[test]
fn stats_cost_pins_the_abi_sizes_and_matches_detailed_accounting() {
    assert_eq!(size_of::<SlotStats>(), 296);
    assert_eq!(size_of::<RvKey>(), 16);
    // 2,112 slots at 256 possible CPUs: ~160 MB STATS plus the RV hash
    // (wide release profile pins the absolute total; other builds pin
    // the same shape against their own RV budget).
    let cost = stats_cost_bytes(2_112, 256).expect("twin cost must fit u64");
    if cfg!(feature = "wide-detailed-2112") {
        assert_eq!(cost, 176_947_200);
    }
    assert_eq!(
        cost,
        2_112 * 296 * 256 + u64::from(RV_ENTRIES) * 16 + u64::from(RV_ENTRIES) * 8 * 256
    );
    // One accounting: the gate cost equals the Detailed calculator's
    // STATS plus RV payloads at the same geometry.
    let detailed =
        DetailedResources::new(2_112, u64::from(RV_ENTRIES), 256).expect("twin geometry");
    assert_eq!(
        stats_cost_bytes(2_112, 256).unwrap(),
        detailed.resources.stats_values_bytes
            + detailed.resources.rv_keys_bytes
            + detailed.resources.rv_values_bytes
    );
    assert!(stats_cost_bytes(u32::MAX, u64::MAX).is_err());
}

#[test]
fn sized_slots_hold_2112_where_the_budget_holds_and_trim_where_it_does_not() {
    // Owner matrix: possible CPUs 2/12/64/256 against MemTotal 2/16/256
    // GiB, injected (never the real host). Wide values below; the 512
    // build pins its own row after.
    let cases: &[(u64, u64, u32)] = if cfg!(feature = "wide-detailed-2112") {
        &[
            (2, 2 * TWIN_GIB, 2_112),
            (2, 16 * TWIN_GIB, 2_112),
            (2, 256 * TWIN_GIB, 2_112),
            (12, 2 * TWIN_GIB, 2_112),
            (12, 16 * TWIN_GIB, 2_112),
            (12, 256 * TWIN_GIB, 2_112),
            (64, 2 * TWIN_GIB, 2_112),
            (64, 16 * TWIN_GIB, 2_112),
            (64, 256 * TWIN_GIB, 2_112),
            (256, 2 * TWIN_GIB, 662),
            (256, 16 * TWIN_GIB, 2_044),
            (256, 256 * TWIN_GIB, 2_112),
        ]
    } else {
        &[
            (2, 2 * TWIN_GIB, 512),
            (2, 16 * TWIN_GIB, 512),
            (2, 256 * TWIN_GIB, 512),
            (12, 2 * TWIN_GIB, 512),
            (12, 16 * TWIN_GIB, 512),
            (12, 256 * TWIN_GIB, 512),
            (64, 2 * TWIN_GIB, 512),
            (64, 16 * TWIN_GIB, 512),
            (64, 256 * TWIN_GIB, 512),
            (256, 2 * TWIN_GIB, 512),
            (256, 16 * TWIN_GIB, 512),
            (256, 256 * TWIN_GIB, 512),
        ]
    };
    for (cpus, mem, expected) in cases {
        let sizing = size_detailed_slots(*cpus, *mem);
        assert_eq!(sizing.requested_slots, MAX_SLOTS);
        assert_eq!(sizing.effective_slots, *expected, "C={cpus} mem={mem}");
        assert_eq!(sizing.possible_cpus, *cpus);
        assert_eq!(sizing.mem_total_bytes, *mem);
        assert_eq!(sizing.downsized(), *expected != MAX_SLOTS);
        // The sized cost fits the budget whenever the floor allows it;
        // the next slot up does not (exact fit, no silent slack).
        if sizing.downsized() && *expected > MIN_SIZED_SLOTS {
            let budget = stats_budget_bytes(*mem);
            assert!(sizing.stats_bytes <= budget);
            let next = stats_cost_bytes(expected + 1, *cpus).unwrap();
            assert!(next > budget, "C={cpus} mem={mem}");
        }
    }
}

#[test]
fn sized_slots_never_drop_below_512() {
    assert_eq!(MIN_SIZED_SLOTS, 512);
    // Absurd geometry (thousands of CPUs, 1 GiB): the floor binds and
    // the capture still loads 512 rather than refusing.
    let sizing = size_detailed_slots(4_096, TWIN_GIB);
    assert_eq!(sizing.effective_slots, 512);
    assert!(sizing.downsized() || MAX_SLOTS == 512);
    let budget = DetailedBudget::sized(511);
    assert_eq!(budget.slots(), 512);
    let budget = DetailedBudget::sized(u32::MAX);
    assert_eq!(budget.slots(), MAX_SLOTS);
    assert_eq!(DetailedBudget::compiled().slots(), MAX_SLOTS);
}

#[test]
fn meminfo_parser_reads_memtotal_kilobytes_only() {
    let text = "MemTotal:       16384000 kB\nMemFree:         1234567 kB\n";
    assert_eq!(
        mem_total_bytes_from_meminfo(text).unwrap(),
        16_384_000 * 1024
    );
    assert!(mem_total_bytes_from_meminfo("MemFree: 1 kB\n").is_err());
    assert!(mem_total_bytes_from_meminfo("MemTotal: lots kB\n").is_err());
    assert!(mem_total_bytes_from_meminfo("MemTotal: 1 MB\n").is_err());
    assert!(mem_total_bytes_from_meminfo("MemTotal: 18446744073709551615 kB\n").is_err());
}
