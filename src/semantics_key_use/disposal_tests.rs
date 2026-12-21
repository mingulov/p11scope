//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_key_use.rs

use super::*;
use crate::semantics_edge::resources::SemanticResourcePool;
use crate::semantics_objects::journal::{LeafBudget, StagingLedger};
include!("disposal_tests/part_001.rs");
include!("disposal_tests/part_002.rs");
include!("disposal_tests/part_003.rs");
