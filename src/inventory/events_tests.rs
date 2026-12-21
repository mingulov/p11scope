//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! U0/D event-stream tests: versioned schema, rotation that never
//! loses silently, retention accounting, stream gaps identical in
//! meaning to snapshot gaps, and privacy bounds equal to snapshots.

use super::*;
use crate::discovery::caller_registry::{ImageAuthority, RegistryLimits};
use crate::discovery::inventory_workload::{Harness, ScaleSpec};
use std::collections::BTreeSet;
include!("events_tests/part_001.rs");
include!("events_tests/part_002.rs");
