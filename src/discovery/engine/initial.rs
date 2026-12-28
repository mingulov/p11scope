//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine.rs

use super::*;

pub(super) use self::arming::*;
pub(super) use self::capture_facts::*;
pub(super) use self::open_in_files::OpenInFiles;
pub(super) use self::start_helpers::*;
pub(super) use self::timings::*;

mod accessors;
mod arm_session;
mod arming;
mod capture_facts;
mod capture_merge;
mod capture_proofs;
mod construction;
mod start_helpers;
mod start_shortage;
mod timings;

mod formatting;
mod open_in_files;
#[cfg(test)]
mod test_seeds;
pub(super) use self::formatting::{
    format_capacity_refusal_summary, format_module_refusal, format_slot_sizing_summary,
};
