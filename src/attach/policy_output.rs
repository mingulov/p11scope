//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs

use super::CapturePolicy;

#[test]
fn cli_policy_matrix_is_safe_by_default_and_double_gates_unsafe() {
    assert_eq!(
        CapturePolicy::from_cli("profile", false, false).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        CapturePolicy::from_cli("profile", false, true).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        CapturePolicy::from_cli("trace", false, true).unwrap(),
        CapturePolicy::Allowlisted
    );
    assert_eq!(
        CapturePolicy::from_cli("metrics", false, false).unwrap(),
        CapturePolicy::AggregateOnly
    );
    assert_eq!(
        CapturePolicy::from_cli("metrics", false, true).unwrap(),
        CapturePolicy::AggregateOnly
    );
    assert_eq!(
        CapturePolicy::from_cli("profile", true, true).unwrap(),
        CapturePolicy::UnsafeUnvalidatedMetadata
    );
    assert!(CapturePolicy::from_cli("profile", true, false).is_err());
    assert!(CapturePolicy::from_cli("metrics", true, true).is_err());
    assert!(CapturePolicy::from_cli("discover", true, true).is_err());
}
