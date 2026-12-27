//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! S2/S3 Task 2: independent reference histories for the pure object model.
//!
//! Every expectation below is handwritten from the contract notes (model,
//! close-scope and revised origin design). The harness only plays the role
//! of a correct reference producer: it allocates explicit ordinal cuts,
//! remembers which calls it began/completed and lists the open calls in each
//! prefix. It never computes an expected transition with the model's own
//! helpers and never hands the model an oracle identity/sharing fact.

use crate::semantics_edge::{EdgeSemantics, SemanticCall};
use crate::semantics_objects::journal::StagingLedger;
include!("s2s3_tests/part_001.rs");
include!("s2s3_tests/part_002.rs");
include!("s2s3_tests/part_003.rs");
include!("s2s3_tests/part_004.rs");
include!("s2s3_tests/part_005.rs");
include!("s2s3_tests/part_006.rs");
include!("s2s3_tests/part_007.rs");
include!("s2s3_tests/part_008.rs");
include!("s2s3_tests/part_009.rs");
include!("s2s3_tests/part_010.rs");
include!("s2s3_tests/part_011.rs");
