//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach.rs
//! The probe links a session owns and what it remembers about them.

use super::*;

owned_state! {
    /// Dropped with the session after its loaded programs, field by field in
    /// this order; [`Session`]'s own drop has taken the links out by then.
    pub(super) struct LinkBook {
        /// Every endpoint that ever attached.
        successful_static: BTreeSet<StaticEndpoint>,
        /// Exact reattach facts per statically attached slot, retained so a
        /// multi-group rebuild can reattach surviving siblings; pruned as the
        /// slot's last link detaches (see [`RetainedStaticTarget`]).
        retained_static: BTreeMap<u32, RetainedStaticTarget>,
        pid_pairs: pid_continuity::PairBook,
        global_retirements: global_retirement::Retirements,
        links: RevisedLinks,
    }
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
        self.links.change().push(link(registration));
    }

    /// Takes in links that belong to no static pair.
    pub(super) fn adopt(&mut self, links: impl IntoIterator<Item = RegisteredLink>) {
        self.links.change().extend(links);
    }

    pub(super) fn reserve_counter_multi(
        &mut self,
        fresh: usize,
    ) -> std::result::Result<(), counter_banks::BankRefusal> {
        reserve_counter_multi_link_capacity(self.links.change(), fresh)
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
            self.links.change(),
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
            self.links.change(),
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
        let taken = extract_selected_links(self.links.change(), &mut self.pid_pairs, |_| {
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

    pub(super) fn links(&self) -> &[RegisteredLink] {
        &self.links
    }

    /// Length and room of the list, for the counter reservation.
    pub(super) fn room(&self) -> (usize, usize) {
        (self.links.len(), self.links.capacity())
    }

    /// Moves with every change of the links (see [`RevisedLinks`]).
    pub(super) fn revision(&self) -> u64 {
        self.links.revision()
    }

    pub(super) fn retained(&self) -> &BTreeMap<u32, RetainedStaticTarget> {
        &self.retained_static
    }

    pub(super) fn pairs(&self) -> &pid_continuity::PairBook {
        &self.pid_pairs
    }

    pub(super) fn current_pairs<'a>(
        &'a self,
        sides: &'a BTreeSet<StaticEndpoint>,
    ) -> pid_continuity::CurrentPairs<'a> {
        pid_continuity::CurrentPairs {
            book: &self.pid_pairs,
            links: &self.links,
            sides,
            retained: &self.retained_static,
        }
    }

    /// Endpoints attached since the start, each counted once.
    pub(super) fn attached_probes(&self) -> usize {
        self.successful_static.len()
    }

    pub(super) fn gap_summary(&self) -> PhysicalGapSummary {
        global_retirement::merge_summaries(
            self.pid_pairs.gap_summary(),
            self.global_retirements.summary(),
        )
    }

    pub(super) fn attach_baseline(
        &mut self,
        loss: std::result::Result<u64, PidContinuityRefusal>,
        fault: Option<u64>,
    ) -> Option<pid_continuity::AttachBaseline> {
        self.pid_pairs.prepare_baseline(loss, fault)
    }

    /// No pair of this session proves anything any more.
    pub(super) fn invalidate_session(&mut self, tap: Option<&PidLifecycleTap>) {
        invalidate_pid_session(&mut self.pid_pairs, tap);
    }

    /// The files of the retained targets, held until their links are closed.
    pub(super) fn leases(&self) -> cleanup_worker::FileLeases {
        Arc::new(
            self.retained_static
                .values()
                .filter_map(RetainedStaticTarget::retirement_lease)
                .collect(),
        )
    }

    /// Hands every link over at the end of the session.
    pub(super) fn take_all(&mut self) -> Vec<RegisteredLink> {
        std::mem::take(self.links.change())
    }

    /// Hands the links of a whole global retirement to the cleanup worker.
    #[allow(clippy::too_many_arguments)] // The session's side of one hand-over.
    pub(super) fn begin_global_retirement(
        &mut self,
        native: &mut native_retirement::NativeRetirement,
        scope: UProbeScope,
        stopped: bool,
        slots: &[Slot],
        worker: &CleanupWorker,
        transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
    ) -> Result<Option<RetirementTicket>> {
        native.begin_with(
            scope,
            stopped,
            false,
            false,
            slots,
            self.links.change(),
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            transfer,
            pid_continuity::comparable_monotonic_ns,
        )
    }

    /// Hands over, step by step, the links a finished collection retires.
    #[allow(clippy::too_many_arguments)] // The session's side of one hand-over.
    pub(super) fn begin_collected_retirement(
        &mut self,
        native: &mut native_retirement::NativeRetirement,
        owner: CollectedFinishQOwner<'_>,
        q: &CollectedFinishQ,
        scope: UProbeScope,
        ticket: &CollectedRetirementTicket,
        worker: &CleanupWorker,
        transfer: impl FnMut(RegisteredLink) -> Result<Vec<OwnedLink>>,
        read_events: impl FnOnce() -> Result<events::EventsConsumptionCut>,
        read_discovery: impl FnOnce() -> Result<aya::maps::ring_buf::RingBufPositions>,
        deferred: &BTreeSet<u32>,
        work: usize,
    ) -> Result<RetirementProgress> {
        native.begin_collected_with(
            owner,
            q,
            scope,
            ticket,
            self.links.change(),
            &mut self.retained_static,
            &mut self.pid_pairs,
            &mut self.global_retirements,
            worker,
            transfer,
            read_events,
            read_discovery,
            deferred,
            work,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RETURN: &str = "p11_counter_bank_return";

    fn multi(registration: Option<pid_continuity::RegistrationId>) -> RegisteredLink {
        RegisteredLink::MultiUProbe {
            program: RETURN,
            slots: vec![0],
            fds: Vec::new(),
            registration,
        }
    }

    /// A reader that stopped in the middle of the list starts again after
    /// every change, whichever decision made it, and only then.
    #[test]
    fn every_change_of_the_links_moves_the_revision() {
        let mut book = LinkBook::new();
        let mut last = book.revision();
        let mut moved = |book: &LinkBook, links: usize, what: &str| {
            assert_eq!(book.links().len(), links, "{what}");
            assert_ne!(book.revision(), last, "{what}");
            last = book.revision();
        };

        book.register(multi);
        moved(&book, 1, "register");
        book.adopt([multi(None)]);
        moved(&book, 2, "adopt");
        book.publish_kept(
            vec![MultiLinkBundle {
                program: RETURN,
                slots: vec![0],
                links: Vec::new(),
            }],
            &[],
        );
        moved(&book, 3, "publish_kept");
        book.reserve_counter_multi(1).unwrap();
        moved(&book, 3, "reserve_counter_multi");
        let cookie = attach_cookie(0, 0);
        book.retain_counter_multi_leaf(
            RETURN,
            &[(0, cookie)],
            &BTreeMap::from([(cookie, 0)]),
            || Ok(File::open("/dev/null")?.into()),
        )
        .unwrap();
        moved(&book, 4, "retain_counter_multi_leaf");
        let taken = book.take_out(
            UProbeScope::AllProcesses,
            true,
            vec![true, false, false, false],
            &BTreeSet::new(),
            None,
        );
        assert_eq!(taken.len(), 1);
        moved(&book, 3, "take_out");
        assert_eq!(book.take_all().len(), 3);
        moved(&book, 0, "take_all");

        let still = book.revision();
        book.drop_linkless();
        book.invalidate(&BTreeSet::from([0]));
        assert_eq!((book.links().len(), book.room().0), (0, 0));
        assert_eq!(book.revision(), still, "no link changed");
    }
}
