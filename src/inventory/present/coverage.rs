//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/present.rs

use super::*;

#[path = "coverage/edge_labels.rs"]
mod edge_labels;
pub(crate) use edge_labels::*;
#[path = "coverage/gap_lines.rs"]
mod gap_lines;
pub(crate) use gap_lines::*;
#[path = "coverage/gap_summary.rs"]
mod gap_summary;
pub(in crate::inventory_present) use gap_summary::*;
#[path = "coverage/concise_sections.rs"]
mod concise_sections;
pub(in crate::inventory_present) use concise_sections::*;
#[path = "coverage/early_causes.rs"]
mod early_causes;
pub(crate) use early_causes::*;
