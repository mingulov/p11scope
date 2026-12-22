//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Pass-local custody controls. Scripted verdicts do not claim live BPF proof.

use super::*;
use scopekit_identity::file::keys::StatFileId;
include!("kernel_identity_tests/part_001.rs");
include!("kernel_identity_tests/part_002.rs");
include!("kernel_identity_tests/part_003.rs");
include!("kernel_identity_tests/part_004.rs");
include!("kernel_identity_tests/part_005.rs");
include!("kernel_identity_tests/part_006.rs");
include!("kernel_identity_tests/part_007.rs");
include!("kernel_identity_tests/part_008.rs");
include!("kernel_identity_tests/part_009.rs");

/// K1-R2 watched-overlay twin: a sweep overlay refusal with no sweep
/// route (live capture attach-set exclusion, modelled as
/// AnchorNotInstalled) proves via the private witness session under
/// the D-P1 per-pass budget. SameFile joins (no userspace read for
/// the overlay range); OtherFile, budget exhaustion and run failures
/// keep the named loss with no query (attempt-cap) or no join.
mod sweep_witness_mixed {
    include!("kernel_identity_tests/part_010.rs");
    include!("kernel_identity_tests/part_011.rs");
}
