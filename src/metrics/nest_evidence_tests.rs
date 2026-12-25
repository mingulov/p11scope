//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics.rs
//!
//! Tests of the kernel-evidence cells, the `nest_untracked` sum and the
//! INTERNAL-absence promotion.

use super::{
    KernelControl, KernelEvidence, LEGACY_UNKNOWN_NEST_SUPPRESSED, LEGACY_UNKNOWN_NEST_UNTRACKED,
    LegacyReadGaps, LegacySlotGaps, Result, derive_nest_untracked, evidence_from_cells,
    evidence_with_gaps_from_cells, strict_internal_calls,
};
use p11scope_ebpf_common::{
    EVIDENCE_ABI_REFUSALS, EVIDENCE_CGROUP_SCOPE_FAILURES, EVIDENCE_NEST_SUPPRESSED,
    EVIDENCE_NEST_UNTRACKED, EVIDENCE_RING_LOSS, EVIDENCE_RV_UPDATE_FAILURES,
    EVIDENCE_SEMANTIC_CAPTURE_FAILURES, EVIDENCE_START_INSERT_FAILURES,
    EVIDENCE_TEMPLATE_TAIL_FAILURES, EVIDENCE_UNMATCHED_RETURNS, EVIDENCE_UNREGISTERED_MECHANISMS,
};

#[test]
fn unknown_evidence_names_every_bit_and_only_suppression_hides_the_split() {
    let names = [
        "ring_loss",
        "start_insert_failures",
        "unmatched_returns",
        "rv_update_failures",
        "cgroup_scope_failures",
        "semantic_capture_failures",
        "template_tail_failures",
        "unregistered_mechanisms",
        "abi_refusals",
        "owner",
        "cookie",
        "root",
        "nest_suppressed",
        "nest_untracked",
    ];
    let all = LegacyReadGaps {
        unknown_evidence: super::LEGACY_UNKNOWN_ALL,
        ..Default::default()
    };
    assert_eq!(all.unknown_evidence, (1 << names.len()) - 1);
    assert_eq!(all.unknown_names(), names);
    for (index, name) in names.into_iter().enumerate() {
        let bit = 1 << index;
        let mut gaps = LegacyReadGaps {
            slots: LegacySlotGaps {
                internal_absent: true,
                ..Default::default()
            },
            unknown_evidence: bit,
        };
        assert!(!gaps.is_clean());
        assert_eq!(gaps.unknown_names(), [name]);
        let kernel = KernelEvidence {
            unknown_cells: bit,
            ..Default::default()
        };
        gaps.note_internal_absence(&kernel, 4);
        let expected = if name == "nest_suppressed" { 4 } else { 0 };
        assert_eq!(gaps.slots.unread_internal, expected, "{name}");
    }
}

/// Missing INTERNAL map: exact while `nest_suppressed` is zero,
/// a typed gap naming every slot unknown once the kernel cell
/// proves suppressions the per-slot zeros cannot account for.
#[test]
fn absent_internal_map_gaps_only_when_suppressions_exist() {
    let mut gaps = LegacyReadGaps {
        slots: LegacySlotGaps {
            unread_stats: 0,
            rv_failed: false,
            unread_internal: 0,
            internal_absent: true,
        },
        unknown_evidence: 0,
    };
    let clean = KernelEvidence::default();
    let suppressed = KernelEvidence {
        nest_suppressed: 3,
        ..Default::default()
    };
    let unknown = KernelEvidence {
        unknown_cells: LEGACY_UNKNOWN_NEST_SUPPRESSED,
        ..Default::default()
    };
    gaps.note_internal_absence(&clean, 4);
    assert!(gaps.is_clean(), "no suppressions: absent zeros exact");
    gaps.note_internal_absence(&suppressed, 4);
    assert!(!gaps.is_clean(), "suppressions exist: split unknown");
    assert_eq!(gaps.slots.unread_internal, 4);
    assert_eq!(gaps.unknown_names(), Vec::<&str>::new());
    // An unread nest_suppressed cell promotes the same absence:
    // exactness can no longer be proven from a zero-as-unknown.
    let mut unknown_gaps = LegacyReadGaps {
        slots: LegacySlotGaps {
            unread_stats: 0,
            rv_failed: false,
            unread_internal: 0,
            internal_absent: true,
        },
        unknown_evidence: LEGACY_UNKNOWN_NEST_SUPPRESSED,
    };
    unknown_gaps.note_internal_absence(&unknown, 4);
    assert!(
        !unknown_gaps.is_clean(),
        "unknown suppressions: absent split unknown"
    );
    assert_eq!(unknown_gaps.slots.unread_internal, 4);
}

/// The strict INTERNAL resolution refuses, never zeros: an
/// absent map and a failed slot get are typed errors, and a
/// successful get stays exact. Reverting either refusal to a
/// zero reddens this test.
#[test]
fn strict_internal_calls_refuses_absent_map_and_failed_get() {
    let absent: Option<fn(u32) -> Result<u64>> = None;
    let err = strict_internal_calls(absent, 0).unwrap_err();
    assert!(
        format!("{err:#}").contains("INTERNAL map absent"),
        "{err:#}"
    );
    let failed = strict_internal_calls(
        Some(|_index: u32| -> Result<u64> { anyhow::bail!("slot get failed") }),
        3,
    )
    .unwrap_err();
    assert!(
        format!("{failed:#}").contains("INTERNAL slot"),
        "{failed:#}"
    );
    assert_eq!(
        strict_internal_calls(Some(|index: u32| Ok(u64::from(index) + 7)), 3).unwrap(),
        10,
        "a successful get stays exact"
    );
}

/// Derivation keeps kernel bumps landing after failures were
/// recorded (the old RMW window) and saturates.
#[test]
fn nest_untracked_derivation_keeps_interleaved_kernel_bumps() {
    let lanes_at_publication = [3u64, 5];
    let recorded_failures = 2u64;
    // Kernel bumps land on both lanes after publication but
    // before the evidence read: the read sees the new total.
    let lanes_at_read = [3 + 4, 5 + 3];
    let kernel_total = lanes_at_read.iter().sum::<u64>();
    assert_eq!(
        derive_nest_untracked(kernel_total, recorded_failures),
        lanes_at_publication.iter().sum::<u64>() + 7 + recorded_failures,
        "every interleaved kernel bump survives derivation"
    );
    assert_eq!(
        derive_nest_untracked(0, recorded_failures),
        recorded_failures
    );
    assert_eq!(derive_nest_untracked(u64::MAX, recorded_failures), u64::MAX);
}

/// Each field reads its own cell, the retained publication failures are
/// added to the untracked count, and with gaps an unread cell marks only
/// itself. A field that read nothing would report a clean zero.
#[test]
fn every_evidence_field_reads_its_own_cell() {
    let cell = |index: u32| Ok::<u64, ()>(1000 + u64::from(index));
    let at = |index: u32| 1000 + u64::from(index);
    let expected = KernelEvidence {
        ring_loss: at(EVIDENCE_RING_LOSS),
        start_insert_failures: at(EVIDENCE_START_INSERT_FAILURES),
        unmatched_returns: at(EVIDENCE_UNMATCHED_RETURNS),
        rv_update_failures: at(EVIDENCE_RV_UPDATE_FAILURES),
        cgroup_scope_failures: at(EVIDENCE_CGROUP_SCOPE_FAILURES),
        semantic_capture_failures: at(EVIDENCE_SEMANTIC_CAPTURE_FAILURES),
        template_tail_failures: at(EVIDENCE_TEMPLATE_TAIL_FAILURES),
        unregistered_mechanisms: at(EVIDENCE_UNREGISTERED_MECHANISMS),
        abi_refusals: at(EVIDENCE_ABI_REFUSALS),
        nest_suppressed: at(EVIDENCE_NEST_SUPPRESSED),
        nest_untracked: at(EVIDENCE_NEST_UNTRACKED) + 7,
        control: KernelControl::default(),
        unknown_cells: 0,
    };
    assert_eq!(
        evidence_from_cells(cell, 7, KernelControl::default()),
        Ok(expected)
    );
    assert_eq!(
        evidence_with_gaps_from_cells(cell, 7, KernelControl::default(), 0),
        expected
    );

    let torn = |index: u32| {
        if index == EVIDENCE_NEST_UNTRACKED {
            Err(())
        } else {
            cell(index)
        }
    };
    assert_eq!(
        evidence_from_cells(torn, 7, KernelControl::default()),
        Err(())
    );
    assert_eq!(
        evidence_with_gaps_from_cells(torn, 7, KernelControl::default(), 0),
        KernelEvidence {
            nest_untracked: 7,
            unknown_cells: LEGACY_UNKNOWN_NEST_UNTRACKED,
            ..expected
        }
    );
}
