//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

pub(crate) use self::facts_limits::*;
pub(super) use self::module_copy::*;

mod fact_bounds;

mod backlog;
mod facts_limits;
mod facts_lowering;
mod facts_tables;
mod module_copy;
use fact_bounds::{FACTS_TIMING_KEY_STRINGS, facts_claim_entry_bound, facts_table_entry_bound};

impl Engine {}
