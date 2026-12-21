//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! v072 carried-view-ids fix3/fix4/fix5: killing tests for the blocking
//! review classes (absence-proof walk arm, table-specific interface
//! coverage, INV-2 charging, watch continuation, pin reclaim), the fix4
//! follow-ups (stable cross-store custody, table identity, paced
//! retirement, post-filter reclaim, clause-level co-owners) and the fix5
//! follow-ups (committing-target remap, newcomer direct-child staging,
//! skip-pop charging, reject/bind pacing, stage-failure loss, unhashed
//! staged keys, version/walk conjuncts). Each test fails when its guard
//! is removed; see the lane reports' site tables and sweeps.

use super::*;
include!("carried_fix3_tests/part_001.rs");
include!("carried_fix3_tests/part_002.rs");
include!("carried_fix3_tests/part_003.rs");
include!("carried_fix3_tests/part_004.rs");
include!("carried_fix3_tests/part_005.rs");
include!("carried_fix3_tests/part_006.rs");
