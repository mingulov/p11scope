//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;
#[path = "loader_arm_outcome.rs"]
pub(super) mod outcome;
#[path = "prearm_identity.rs"]
mod prearm_identity;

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
mod prearm_refresh;
mod prepared;
mod scan;
mod scan_authority;
mod service_scans;
mod validated_scan;
pub(super) use outcome::{ArmDeferralSite, loader_arm_outcome};

pub(super) use self::arm_context::*;
pub(crate) use self::fresh_candidates::*;
pub(super) use self::loader_proof::*;
pub(super) use self::prearm_attach::*;
pub(super) use self::prepared::*;
pub(super) use self::scan::*;

impl Engine {}
