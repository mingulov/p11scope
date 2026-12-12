//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Fresh grouped leaf sampling (stub).

use super::control::CollectionControl;
use super::limits::CgroupWalkBudget;
use super::outcome::{MemberLocator, MembershipSamples};
use std::collections::BTreeMap;
use std::fs::File;
use std::sync::Arc;

/// Fresh grouped samples from newly opened zero-origin sequential streams. Every
/// leaf is read once per call, including nonmatching records. Requested positives
/// survive later read exhaustion; only valid EOF can answer AbsentAtLeaf.
pub fn sample_members(
    _root: &Arc<File>,
    _requests: &BTreeMap<u32, MemberLocator>,
    _budget: &mut CgroupWalkBudget,
    _control: &CollectionControl,
) -> MembershipSamples {
    todo!("walk port lands with the implementation commit")
}
