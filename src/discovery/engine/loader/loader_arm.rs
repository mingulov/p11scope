//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/loader.rs

use super::*;
pub(in crate::discovery::engine) mod outcome;

mod arm_context;
mod arm_counts;
mod arm_partial;
mod arm_view;
mod exec_rearm;
mod fresh_candidates;
mod loader_proof;
mod owned_prearm;
mod pin_proof;
mod prearm_attach;
mod prepared;
mod returned_tables;
mod scan;
mod scan_authority;
mod service_scans;
mod validated_scan;
pub(in crate::discovery::engine) use outcome::{ArmDeferralSite, loader_arm_outcome};

pub(in crate::discovery::engine) use self::arm_context::*;
pub(in crate::discovery::engine) use self::fresh_candidates::*;
pub(in crate::discovery::engine) use self::loader_proof::*;
pub(in crate::discovery::engine) use self::prearm_attach::*;
pub(in crate::discovery::engine) use self::prepared::*;
pub(in crate::discovery::engine) use self::scan::*;

impl Engine {}
