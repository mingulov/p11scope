//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/trace.rs

pub(super) fn slot_report(calls: u64, in_flight: u64) -> crate::metrics::SlotReport {
    crate::metrics::SlotReport {
        file_offset: 0,
        target_object: None,
        ordinals: Vec::new(),
        unnamed_reasons: Vec::new(),
        names: vec![],
        aliased: false,
        semantic_authorized: true,
        argument_reads: crate::metrics::ArgumentReads::Always,
        module: None,
        module_ambiguous: false,
        module_unresolved: false,
        mode: p11scope_ebpf_common::CounterMode::Latency,
        calls,
        errors: 0,
        in_flight,
        total_ns: 0,
        max_ns: 0,
        buckets: [0; p11scope_ebpf_common::LATENCY_BUCKETS],
        rv_counts: Default::default(),
        internal_calls: 0,
    }
}
