//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Tests of the actual capture transport and joint custody.

use super::*;
use crate::attach::image_query::{CompleteEpochs, acquire_test_scan};
use crate::discovery::instances::MapRange;
use crate::fixture_guard::DieWithParent as _;
use crate::semantics_objects::journal::joint_driver::EventsStop;
use p11scope_ebpf_common::{InstanceStamp, instance};

mod current_receipts_tests {
    //! SPDX-License-Identifier: GPL-3.0-or-later
    //! Shared production orchestration with substituted I/O, never proof decisions.
    include!("tests/part_001.rs");
    include!("tests/part_002.rs");
}
include!("tests/part_003.rs");
include!("tests/part_004.rs");
include!("tests/part_005.rs");
include!("tests/part_006.rs");
include!("tests/part_007.rs");
include!("tests/part_008.rs");
include!("tests/joint_birth_witness.rs");
include!("tests/joint_birth_deadlines_and_latches.rs");
include!("tests/part_010.rs");
include!("tests/part_011.rs");
include!("tests/part_012.rs");
include!("tests/part_013.rs");
include!("tests/part_014.rs");

mod ended_tasks;

mod custody_chain_tests {
    //! One custody Arc through H0 refresh, coordinator binding, tick and
    //! receipt validation: H0's `ptr_eq` gates refuse any re-duplication.
    include!("tests/part_015.rs");

    mod semantic_validation;
    include!("tests/part_016.rs");
    include!("tests/part_017.rs");
}
include!("tests/part_018.rs");
include!("tests/part_019.rs");
include!("tests/part_020.rs");
include!("tests/part_021.rs");
