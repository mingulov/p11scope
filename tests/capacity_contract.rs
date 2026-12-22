//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Checked Detailed component accounting, and the native side of the slot
//! bound.

use p11scope::capacity::DetailedResources;
use p11scope_ebpf_common::{
    CallStart, MAX_DESCRIPTORS, MAX_SLOTS, RV_ENTRIES, RvKey, START_ENTRIES, SlotSemantics,
    SlotStats, StartKey,
};
use std::mem::size_of;

#[test]
fn detailed_resources_profiles_use_possible_cpu_allocation() {
    for (n, rv, stats, rv_values) in [
        (
            512,
            4096,
            [303104, 1818624, 9699328],
            [65536, 393216, 2097152],
        ),
        (
            2112,
            8192,
            [1250304, 7501824, 40009728],
            [131072, 786432, 4194304],
        ),
    ] {
        for (index, cpus) in [2, 12, 64].into_iter().enumerate() {
            let facts = DetailedResources::new(n, rv, cpus).unwrap();
            assert_eq!(facts.resources.stats_values_bytes, stats[index]);
            assert_eq!(facts.resources.rv_values_bytes, rv_values[index]);
            assert_eq!(facts.resources.rv_keys_bytes, rv * 16);
            assert_eq!(facts.resources.static_singles_links, n * 2);
        }
    }
}

#[test]
fn detailed_resources_rv_capacity_is_independent_of_slots() {
    let small = DetailedResources::new(512, 8192, 12).unwrap();
    let wide = DetailedResources::new(2112, 8192, 12).unwrap();
    assert_eq!(small.resources.rv_values_bytes, 786432);
    assert_eq!(small.resources.rv_keys_bytes, 131072);
    assert_eq!(
        small.resources.rv_values_bytes,
        wide.resources.rv_values_bytes
    );
    assert_eq!(small.resources.rv_keys_bytes, wide.resources.rv_keys_bytes);
    let rv_changed = DetailedResources::new(2112, 4096, 12).unwrap();
    assert_eq!(
        rv_changed.resources.stats_values_bytes,
        wide.resources.stats_values_bytes
    );
    assert_eq!(rv_changed.resources.rv_values_bytes, 393216);
}

#[test]
fn detailed_resources_fixed_maps_do_not_scale_with_slots_or_cpus() {
    let small = DetailedResources::new(512, 4096, 2).unwrap();
    let wide = DetailedResources::new(2112, 8192, 64).unwrap();
    for facts in [small, wide] {
        assert_eq!(
            facts.resources.start_keys_bytes,
            u64::from(START_ENTRIES) * size_of::<StartKey>() as u64
        );
        assert_eq!(
            facts.resources.start_values_bytes,
            u64::from(START_ENTRIES) * size_of::<CallStart>() as u64
        );
        assert_eq!(facts.resources.descriptor_declared_values_bytes, 1890);
        assert_eq!(facts.resources.descriptor_aligned_values_bytes, 2520);
    }
    assert_eq!(
        small.resources.start_values_bytes,
        wide.resources.start_values_bytes
    );
}

#[test]
fn detailed_resources_declared_and_aligned_arrays_are_distinct() {
    for (n, declared, aligned) in [(512, 2048, 4096), (2112, 8448, 16896)] {
        let facts = DetailedResources::new(n, 4096, 12).unwrap();
        assert_eq!(facts.resources.slot_file_declared_values_bytes, declared);
        assert_eq!(facts.resources.slot_file_aligned_values_bytes, aligned);
    }
}

#[test]
fn detailed_resources_compiled_constructor_uses_current_abi() {
    let compiled = DetailedResources::compiled(12).unwrap();
    assert_eq!(
        compiled,
        DetailedResources::new(u64::from(MAX_SLOTS), u64::from(RV_ENTRIES), 12).unwrap()
    );
    assert_eq!(compiled.inputs.start_capacity, u64::from(START_ENTRIES));
    assert_eq!(
        compiled.inputs.descriptor_capacity,
        u64::from(MAX_DESCRIPTORS)
    );
    assert_eq!(
        compiled.abi_sizes.stats_value_bytes,
        size_of::<SlotStats>() as u64
    );
    assert_eq!(compiled.abi_sizes.rv_key_bytes, size_of::<RvKey>() as u64);
    assert_eq!(compiled.abi_sizes.rv_value_bytes, size_of::<u64>() as u64);
    assert_eq!(
        compiled.abi_sizes.start_key_bytes,
        size_of::<StartKey>() as u64
    );
    assert_eq!(
        compiled.abi_sizes.start_value_bytes,
        size_of::<CallStart>() as u64
    );
    assert_eq!(
        compiled.abi_sizes.descriptor_value_bytes,
        size_of::<SlotSemantics>() as u64
    );
    assert_eq!(
        compiled.abi_sizes.slot_file_value_bytes,
        size_of::<u32>() as u64
    );
}

#[test]
fn detailed_resources_reject_zero_conversion_and_overflow() {
    for (n, rv, cpus) in [
        (0, 4096, 12),
        (512, 0, 12),
        (512, 4096, 0),
        (u64::MAX, 4096, 12),
        (512, u64::MAX, 12),
        (512, 4096, u64::MAX),
        (
            u64::from(u32::MAX),
            u64::from(u32::MAX),
            u64::from(u32::MAX),
        ),
    ] {
        assert!(
            DetailedResources::new(n, rv, cpus).is_err(),
            "must refuse {n}/{rv}/{cpus}"
        );
    }
}

#[test]
fn detailed_resources_component_sum_excludes_links_and_declared_duplicates() {
    let facts = DetailedResources::new(512, 4096, 12).unwrap();
    assert_eq!(
        facts.resources.component_payload_bytes,
        2546136 + u64::from(START_ENTRIES) * size_of::<CallStart>() as u64
    );
    // Each variable component fits u64 here, but their combined sum does not.
    assert!(
        DetailedResources::new(20_000_000, 2_000_000_000, 1_000_000_000)
            .unwrap_err()
            .contains("sum overflowed")
    );
}

#[test]
fn native_slot_checks_counts_and_cleanup_share_one_bound() {
    let source = std::fs::read_to_string("crates/ebpf/native/task_owner.c")
        .expect("native task_owner.c must be readable");
    for site in [
        "key->slot < P11SCOPE_OWNER_SLOT_BOUND",
        "key->slot >= P11SCOPE_OWNER_SLOT_BOUND",
        "owner->start_count >= P11SCOPE_OWNER_SLOT_BOUND",
        "owner->start_count > P11SCOPE_OWNER_SLOT_BOUND",
    ] {
        assert!(
            source.contains(site),
            "native site must stay pinned: {site}"
        );
    }
    // The exec/exit cleanup sweeps (live starts, then orphaned object rows)
    // run every slot through bpf_loop: the sweep length, its completion
    // check, each callback's slot guard and the swept key share the bound.
    for (site, sweeps) in [
        ("owner_loop(P11SCOPE_OWNER_SLOT_BOUND,", 2),
        ("completed != P11SCOPE_OWNER_SLOT_BOUND", 2),
        ("if (slot >= P11SCOPE_OWNER_SLOT_BOUND) {", 2),
        ("context->key.slot = slot;", 2),
    ] {
        assert_eq!(
            source.matches(site).count(),
            sweeps,
            "native cleanup sweep site must stay pinned: {site}"
        );
    }
    assert!(
        source
            .matches("key->slot >= P11SCOPE_OWNER_SLOT_BOUND")
            .count()
            == 3,
        "native lookup, query and removal paths check the same slot bound"
    );
}

#[test]
fn default_build_is_the_wide_profile() {
    assert_eq!(
        MAX_SLOTS, 2112,
        "the default build carries the 2,112-slot Detailed profile"
    );
    assert_eq!(
        RV_ENTRIES, 8192,
        "the default build carries the 8,192-key RV map"
    );
    let compiled = DetailedResources::compiled(12).unwrap();
    assert_eq!(compiled.inputs.slots, 2112);
    assert_eq!(compiled.inputs.rv_capacity, 8192);
    assert_eq!(compiled.inputs.possible_cpus, 12);
}
