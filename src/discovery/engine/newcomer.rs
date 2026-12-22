//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs
//! Owner of the newcomer arrivals, their gaps and the dropped passes.

use super::*;

pub(super) use self::dropped_pass::*;

mod arrivals;
mod dropped;
mod dropped_pass;
mod gaps;
