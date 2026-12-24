//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/present.rs

use super::*;

#[path = "rows/entry_labels.rs"]
mod entry_labels;
pub(crate) use entry_labels::*;
#[path = "rows/executable_groups.rs"]
mod executable_groups;
pub(in crate::inventory_present) use executable_groups::*;
#[path = "rows/key_operation_lines.rs"]
mod key_operation_lines;
use key_operation_lines::render_key_operation_lines;
#[path = "rows/snapshot_render.rs"]
mod snapshot_render;
pub(in crate::inventory_present) use snapshot_render::*;
