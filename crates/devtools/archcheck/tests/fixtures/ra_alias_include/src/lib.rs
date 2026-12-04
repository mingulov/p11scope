// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Aliased builtin include: the import cannot resolve without `std`,
//! so the call is unresolved and the inventory refuses. Grouped form
//! (with an unrelated second rename) covers group traversal.

use std::{include as inc, vec as v};

pub mod holder {
    inc!("frag.rs");
}
