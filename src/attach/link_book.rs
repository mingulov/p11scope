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

    /// Names the slots and objects that are about to be attached to both gap
    /// ledgers: they close an open gap only for the same place in the file.
    pub(super) fn retarget_gaps(&mut self, slots: &[Slot], objects: &PinnedObjects) {
        self.pid_pairs.retarget_gap(slots, objects);
        self.global_retirements.select(slots, objects);
    }

    /// Keeps the facts of targets before their first link exists, for a
    /// caller whose cleanup needs them even if no link comes up.
    pub(super) fn retain_ahead(&mut self, targets: &[RetainedStaticTarget]) {
        for target in targets {
            self.retained_static
                .insert(target.slot.index, target.clone());
        }
    }

    /// Keeps the facts of every slot that gained a link.
    pub(super) fn retain_attached(
        &mut self,
        targets: &[Slot],
        attach_targets: &BTreeMap<u32, (PathBuf, ElfAbi)>,
        successful: &BTreeSet<StaticEndpoint>,
        prepared: Vec<RetainedStaticTarget>,
    ) {
        retain_from_successful(
            &mut self.retained_static,
            targets,
            attach_targets,
            successful,
        );
        for target in prepared {
            if let Some(retained) = self.retained_static.get_mut(&target.slot.index) {
                retained.held = target.held;
            }
        }
    }

    /// The links stay; the slot they serve only counts from now on.
    pub(super) fn retain_narrowed(&mut self, slot: &Slot) {
        if let Some(retained) = self.retained_static.get_mut(&slot.index) {
            retained.slot = slot.clone();
        }
    }

    /// Takes in the kept links of whole groups and the facts of their members.
    pub(super) fn publish_kept(
        &mut self,
        bundles: Vec<MultiLinkBundle<OwnedFd>>,
        members: &[RetainedStaticTarget],
    ) {
        publish_kept_multi_bundles(
            &mut self.links,
            &mut self.retained_static,
            bundles,
            members,
            &mut self.pid_pairs,
        );
    }

    /// Forgets the facts of slots without a link.
    pub(super) fn drop_linkless(&mut self) {
        prune_linkless_retained(&mut self.retained_static, &self.links);
    }

    /// Closes the books on one round of attaches: both gap ledgers see the
    /// same links, sides and facts.
    pub(super) fn seal_round(
        &mut self,
        rounds: &[pid_continuity::AttachRound],
        baseline: Option<pid_continuity::AttachBaseline>,
        fault_serial: Option<u64>,
        successful: BTreeSet<StaticEndpoint>,
    ) {
        let sides = current_static_sides_from(&self.links);
        self.pid_pairs.seal(
            rounds,
            baseline,
            fault_serial,
            &self.links,
            &sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.global_retirements.seal(
            rounds,
            &self.links,
            &sides,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        self.successful_static.extend(successful);
    }

    /// The pairs of these slots prove nothing any more.
    pub(super) fn invalidate(&mut self, slots: &BTreeSet<u32>) {
        self.pid_pairs.invalidate(slots);
    }

    /// Takes the chosen links out, for a detach that follows at once. The gap
    /// of a global retirement opens first, while the old pair can still be
    /// told; the gap under one process opens last, when nothing can refuse
    /// the detach any more.
    pub(super) fn take_out(
        &mut self,
        scope: UProbeScope,
        stopped: bool,
        choices: Vec<bool>,
        excluded: &BTreeSet<u32>,
        ended: Option<ended_pid_retirement::CheckedEndedPidRetirement>,
    ) -> Vec<RegisteredLink> {
        self.global_retirements.retire_selected(
            scope,
            stopped,
            &self.links,
            &choices,
            excluded,
            &self.retained_static,
            pid_continuity::comparable_monotonic_ns,
        );
        let mut choices = choices.into_iter();
        let taken = extract_selected_links(&mut self.links, &mut self.pid_pairs, |_| {
            choices.next().expect("one choice per original link")
        });
        if matches!(scope, UProbeScope::OneProcess(_)) {
            let affected = taken
                .iter()
                .filter(|link| {
                    matches!(
                        link,
                        RegisteredLink::UProbe { .. } | RegisteredLink::MultiUProbe { .. }
                    )
                })
                .flat_map(|link| link.slots().iter().copied())
                .collect();
            ended_pid_retirement::begin_detach_gap(
                &mut self.pid_pairs,
                &affected,
                pid_continuity::comparable_monotonic_ns(),
                &self.retained_static,
                ended,
            );
        }
        taken
    }

    /// The slots a rebuild attaches again close the gap of their retirement.
    pub(super) fn select_rebuilt(&mut self, survivors: &[RetainedStaticTarget]) {
        self.global_retirements.select_retained(survivors);
    }
}
