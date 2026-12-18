//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/metrics.rs
//!
//! Nesting-evidence seam tests for the kernel-evidence readers.
//! Lives outside the parent ratchet row; included via `mod`. The
//! assertions here are the exact pins for the strict/gap-aware
//! `nest_untracked` derivation and INTERNAL-absence promotion —
//! kept at full strength outside the size-capped parent file.

use super::{
    KernelEvidence, LEGACY_UNKNOWN_NEST_SUPPRESSED, LegacyReadGaps, LegacySlotGaps, Result,
    derive_nest_untracked, strict_internal_calls,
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

/// The kernel-evidence readers pin the nesting cells by field and
/// index with their derivation arguments: strict and gap-aware
/// reads must carry both cells and the retained publication
/// failures, or the seal below reads a zero it never measured.
/// Bodies are the production function bodies only (the test
/// module's own literals cannot satisfy them), and each marker
/// carries a removal negative control.
#[test]
fn kernel_evidence_reads_both_nesting_cells() {
    fn strict_contract(text: &str) -> bool {
        text.contains("nest_suppressed: read(EVIDENCE_NEST_SUPPRESSED)?,")
            && text.contains("derive_nest_untracked(")
            && text.contains("read(EVIDENCE_NEST_UNTRACKED)?")
            && text.contains("session.slot_object_failures(),")
    }
    fn gaps_contract(text: &str) -> bool {
        text.contains(
            "let (nest_suppressed, bit) = \
             read(EVIDENCE_NEST_SUPPRESSED, LEGACY_UNKNOWN_NEST_SUPPRESSED);",
        ) && text.contains(
            "let (kernel_untracked, bit) = \
             read(EVIDENCE_NEST_UNTRACKED, LEGACY_UNKNOWN_NEST_UNTRACKED);",
        ) && text.contains(
            "let nest_untracked = \
             derive_nest_untracked(kernel_untracked, session.slot_object_failures());",
        )
    }
    let strict =
        crate::test_support::split_sources::item_body("src/metrics.rs", "fn kernel_evidence");
    let gaps = crate::test_support::split_sources::item_body(
        "src/metrics.rs",
        "fn kernel_evidence_with_gaps",
    );
    assert!(strict_contract(strict), "strict reader carries both cells");
    assert!(gaps_contract(gaps), "gap-aware reader carries both cells");
    for marker in [
        "nest_suppressed: read(EVIDENCE_NEST_SUPPRESSED)?,",
        "derive_nest_untracked(",
        "read(EVIDENCE_NEST_UNTRACKED)?",
        "session.slot_object_failures(),",
    ] {
        let mutated = strict.replace(marker, "REMOVED");
        assert_ne!(
            mutated, strict,
            "the negative control mutates the strict body"
        );
        assert!(
            !strict_contract(&mutated),
            "removed strict marker {marker} must not satisfy the contract"
        );
    }
    for marker in [
        "LEGACY_UNKNOWN_NEST_SUPPRESSED",
        "let (kernel_untracked, bit)",
        "derive_nest_untracked(kernel_untracked, session.slot_object_failures())",
    ] {
        let mutated = gaps.replace(marker, "REMOVED");
        assert_ne!(mutated, gaps, "the negative control mutates the gaps body");
        assert!(
            !gaps_contract(&mutated),
            "removed gaps marker {marker} must not satisfy the contract"
        );
    }
}
