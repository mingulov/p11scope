//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! The probe links a session owns and what it remembers about them.

use super::*;

pub(super) struct LinkBook {
    pub(super) successful_static: BTreeSet<StaticEndpoint>,
    /// Exact reattach facts per statically attached slot, retained so a
    /// multi-group rebuild can reattach surviving siblings; pruned as the
    /// slot's last link detaches (see [`RetainedStaticTarget`]).
    pub(super) retained_static: BTreeMap<u32, RetainedStaticTarget>,
    pub(super) pid_pairs: pid_continuity::PairBook,
    pub(super) global_retirements: global_retirement::Retirements,
    pub(super) links: RevisedLinks,
}

impl LinkBook {
    pub(super) fn new() -> Self {
        Self {
            successful_static: BTreeSet::new(),
            retained_static: BTreeMap::new(),
            pid_pairs: pid_continuity::PairBook::default(),
            global_retirements: global_retirement::Retirements::default(),
            links: RevisedLinks::new(),
        }
    }
}
