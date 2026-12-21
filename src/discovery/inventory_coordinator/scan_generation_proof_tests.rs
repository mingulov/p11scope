//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

fn generation(
    start_time: Option<u64>,
    exe: Option<ExeIdentity>,
) -> crate::inspect_system::MemberGeneration {
    crate::inspect_system::MemberGeneration { start_time, exe }
}

fn exe(ino: u64) -> ExeIdentity {
    ExeIdentity {
        dev: 7,
        ino,
        mtime_secs: 9,
        mtime_nanos: 0,
        path: None,
    }
}

/// Matching readable generations agree and only those resume: a
/// proven mismatch on either field vetoes, and an unreadable side
/// (`None`) fails closed — unknown never proves the incarnation.
#[test]
fn scan_generation_proof_matrix() {
    let present = generation(Some(500), Some(exe(11)));
    assert!(scan_generation_proves_caller(
        Some(500),
        Some(&exe(11)),
        &present
    ));
    // Proven mismatches veto.
    assert!(!scan_generation_proves_caller(
        Some(501),
        Some(&exe(11)),
        &present
    ));
    assert!(!scan_generation_proves_caller(
        Some(500),
        Some(&exe(12)),
        &present
    ));
    // Unreadable sides fail closed (transient read gaps wedge
    // rather than resume for an unproven caller).
    assert!(!scan_generation_proves_caller(
        None,
        Some(&exe(11)),
        &present
    ));
    assert!(!scan_generation_proves_caller(Some(500), None, &present));
    assert!(!scan_generation_proves_caller(
        Some(500),
        Some(&exe(11)),
        &generation(None, Some(exe(11)))
    ));
    assert!(!scan_generation_proves_caller(
        Some(500),
        Some(&exe(11)),
        &generation(Some(500), None)
    ));
    assert!(!scan_generation_proves_caller(
        None,
        None,
        &generation(None, None)
    ));
}
