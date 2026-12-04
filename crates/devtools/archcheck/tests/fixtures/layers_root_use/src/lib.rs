// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fixture crate root with its own import: the root has no layer to
//! climb from, so its references are skipped, never edges.

pub mod mid;

use crate::sub::Thing;
