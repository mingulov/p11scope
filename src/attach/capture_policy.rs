//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::{CapturePolicy, StaticRoots, group_static_slots_with_roots};
use p11scope_ebpf_common::CounterMode;

#[test]
fn capture_policies_have_distinct_bits_and_visible_behavior() {
    let policies = [
        (CapturePolicy::Allowlisted, "allowlisted", true, false),
        (
            CapturePolicy::UnsafeUnvalidatedMetadata,
            "unsafe-unvalidated-metadata",
            true,
            true,
        ),
        (CapturePolicy::AggregateOnly, "aggregate-only", false, false),
    ];

    for (policy, privacy_mode, uses_events, uses_unsafe_decoders) in policies {
        assert_eq!(policy.privacy_mode(), privacy_mode);
        assert_eq!(policy.uses_events(), uses_events);
        assert_eq!(policy.uses_unsafe_decoders(), uses_unsafe_decoders);
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let policy = CapturePolicy::Counter(mode);
        assert_eq!(policy.privacy_mode(), "aggregate-only");
        assert!(!policy.uses_events());
        assert!(!policy.uses_unsafe_decoders());
        assert_eq!(policy.config_bit(), super::FLAG_POLICY_AGGREGATE);
    }
    assert_ne!(
        CapturePolicy::Allowlisted.config_bit(),
        CapturePolicy::UnsafeUnvalidatedMetadata.config_bit()
    );
    assert_ne!(
        CapturePolicy::Allowlisted.config_bit(),
        CapturePolicy::AggregateOnly.config_bit()
    );
    assert_ne!(
        CapturePolicy::UnsafeUnvalidatedMetadata.config_bit(),
        CapturePolicy::AggregateOnly.config_bit()
    );
}

#[test]
fn instance_hooks_attach_only_where_per_call_records_join() {
    // Task 1d overhead gate: the mapping hooks cost ~280-415 ns per
    // event system-wide, so only policies that join per-call records
    // to load instances (profile/trace) attach them; metrics
    // (aggregate-only) never drains a per-call record and skips them.
    assert!(CapturePolicy::Allowlisted.wants_instance_hooks());
    assert!(CapturePolicy::UnsafeUnvalidatedMetadata.wants_instance_hooks());
    assert!(!CapturePolicy::AggregateOnly.wants_instance_hooks());
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        assert!(!CapturePolicy::Counter(mode).wants_instance_hooks());
    }
}

#[test]
fn counter_policies_are_aggregate_and_keep_bank_roots_exclusive() {
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let policy = CapturePolicy::Counter(mode);
        assert!(policy.is_aggregate(), "{mode:?}");
        assert_eq!(policy.counter_mode(), Some(mode));
    }
    assert!(CapturePolicy::AggregateOnly.is_aggregate());
    assert_eq!(CapturePolicy::AggregateOnly.counter_mode(), None);
    assert!(!CapturePolicy::Allowlisted.is_aggregate());
    assert!(!CapturePolicy::UnsafeUnvalidatedMetadata.is_aggregate());
    for policy in [CapturePolicy::Allowlisted, CapturePolicy::AggregateOnly] {
        let refused = group_static_slots_with_roots(
            &[],
            policy,
            false,
            &std::collections::BTreeMap::new(),
            StaticRoots::CounterBanks,
            Some(CounterMode::Counts),
            false,
            false,
        );
        assert!(refused.is_err(), "{policy:?} must not take bank roots");
    }
    for mode in [
        CounterMode::Counts,
        CounterMode::Timestamps,
        CounterMode::Latency,
    ] {
        let accepted = group_static_slots_with_roots(
            &[],
            CapturePolicy::Counter(mode),
            false,
            &std::collections::BTreeMap::new(),
            StaticRoots::CounterBanks,
            Some(mode),
            false,
            false,
        );
        assert!(accepted.is_ok(), "{mode:?} takes bank roots");
        for other in [
            CounterMode::Counts,
            CounterMode::Timestamps,
            CounterMode::Latency,
        ] {
            if other == mode {
                continue;
            }
            let refused = group_static_slots_with_roots(
                &[],
                CapturePolicy::Counter(mode),
                false,
                &std::collections::BTreeMap::new(),
                StaticRoots::CounterBanks,
                Some(other),
                false,
                false,
            );
            assert!(
                refused.is_err(),
                "{mode:?} policy must not take {other:?} bank roots"
            );
        }
        let unprepared = group_static_slots_with_roots(
            &[],
            CapturePolicy::Counter(mode),
            false,
            &std::collections::BTreeMap::new(),
            StaticRoots::CounterBanks,
            None,
            false,
            false,
        );
        assert!(
            unprepared.is_err(),
            "{mode:?} bank roots require a prepared mode"
        );
    }
}
