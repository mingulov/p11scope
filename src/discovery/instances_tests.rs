//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Router and scan-protocol regressions for Task 3 Stage A.

use super::*;
use p11scope_ebpf_common::InstanceStamp;
include!("instances_tests/part_001.rs");

/// These tests use the production proof consumer and the owning scan protocol,
/// unlike the legacy scalar epoch fixtures below. The I/O script supplies
/// stable reads; identity, range, epoch and original-fence checks remain real.
mod full_image {
    include!("instances_tests/part_002.rs");
    include!("instances_tests/part_003.rs");
}
include!("instances_tests/part_004.rs");
include!("instances_tests/part_005.rs");
include!("instances_tests/part_006.rs");
include!("instances_tests/part_007.rs");
