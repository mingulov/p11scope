//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/tests.rs

//! Driver commit timing through the production publication path:
//! ticks commit stale staged batches, and the stop request
//! flushes staged evidence before native retirement. The
//! substituted lane I/O below is timing-only (ticks mint
//! scripted receipts, validation approves): receipt validity is
//! pinned by the real-H0 tests, while these tests pin commit
//! timing through the production stage/finalize/commit path.
use super::*;
use crate::attach::BackendSelection;
use crate::attach::capture::NativeDomainId;
use crate::attach::image_query::CompleteEpochs;
include!("driver_timing_tests/part_001.rs");
include!("driver_timing_tests/part_002.rs");
