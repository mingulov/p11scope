//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Owned, ignored live gates for the native inventory lane (Task 6 C5.1),
//! plus the D3d forced-kernel sweep cells (production identity proof over
//! owned btrfs fixtures through the production classic path).
//! Root BPF lane, run serially through `scripts/run-privileged-lib-tests.sh`.
//! Every caller is an owned `inventory-ledger` process (the C8 acceptance
//! workload) against SoftHSM2 or the ledger's held provider, with its own
//! independent stdout ledger; the observer is the production classic path.

use super::joint_live_fixture::*;
use super::*;
use crate::discovery::identity::self_mapped_file;
include!("privileged_tests/part_001.rs");
include!("privileged_tests/part_002.rs");

#[cfg(test)]
#[path = "privileged_tests/operator_diagnostics_wrap.rs"]
mod operator_diagnostics_wrap;
include!("privileged_tests/part_003.rs");
include!("privileged_tests/part_004.rs");
include!("privileged_tests/part_005.rs");
include!("privileged_tests/part_006.rs");
include!("privileged_tests/part_007.rs");
include!("privileged_tests/part_008.rs");
include!("privileged_tests/part_009.rs");
include!("privileged_tests/part_017.rs");
include!("privileged_tests/part_010.rs");
include!("privileged_tests/part_011.rs");
include!("privileged_tests/part_012.rs");
include!("privileged_tests/part_013.rs");
include!("privileged_tests/part_016.rs");
include!("privileged_tests/part_014.rs");
#[path = "privileged_tests/exec_sibling_drive.rs"]
mod exec_sibling_drive;
use exec_sibling_drive::{drain_to_watermark, drive_until_exec_successor};
include!("privileged_tests/part_015.rs");
