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

    /// Takes in one link of a static slot. The registration it gets is what
    /// tells its pair from an earlier one of the same slot.
    pub(super) fn register(
        &mut self,
        link: impl FnOnce(Option<pid_continuity::RegistrationId>) -> RegisteredLink,
    ) {
        let registration = self.pid_pairs.register();
        self.links.push(link(registration));
    }

    /// Takes in links that belong to no static pair.
    pub(super) fn adopt(&mut self, links: impl IntoIterator<Item = RegisteredLink>) {
        self.links.extend(links);
    }

    pub(super) fn reserve_counter_multi(
        &mut self,
        fresh: usize,
    ) -> std::result::Result<(), counter_banks::BankRefusal> {
        reserve_counter_multi_link_capacity(&mut self.links, fresh)
    }

    /// Attaches one leaf of a counter group and takes it in at once, into the
    /// room [`Self::reserve_counter_multi`] paid for.
    pub(super) fn retain_counter_multi_leaf(
        &mut self,
        program: &'static str,
        sites: &[(u64, u64)],
        slots_by_cookie: &BTreeMap<u64, u32>,
        attach: impl FnOnce() -> io::Result<OwnedFd>,
    ) -> io::Result<()> {
        retain_counter_multi_leaf(
            &mut self.links,
            &mut self.pid_pairs,
            program,
            sites,
            slots_by_cookie,
            attach,
        )
    }
}
