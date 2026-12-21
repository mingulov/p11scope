//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Driver-to-H0 admission regressions. Native map/query I/O is substituted;
//! catalog collection, process custody, held files, H0 and publication are real.
//! The fixture's attested offsets do not qualify native probes or cryptography.

use super::*;
include!("owner_admission/part_001.rs");

#[path = "owner_admission/initial_coverage.rs"]
mod initial_coverage;
#[path = "owner_admission/promotion_runtime.rs"]
mod promotion_runtime;
#[path = "owner_admission/provider_bindings.rs"]
mod provider_bindings;
#[path = "owner_admission/successor_replay.rs"]
mod successor_replay;
include!("owner_admission/part_002.rs");
include!("owner_admission/part_003.rs");
include!("owner_admission/part_004.rs");
