//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Whether the owned child `pid` still has a provider whose function
    /// table is not published (GT-4): a loader memory scan deferred at an
    /// RT_ADD hit, or a provider attached only through its count-only
    /// `C_GetFunctionList` seed while its table is unknown. The pause keeps
    /// the child's epoch armed through exactly this window.
    pub(crate) fn owned_publication_pending(&self, pid: u32) -> bool {
        let views: BTreeSet<_> = self
            .views
            .iter()
            .filter(|view| view.pid() == pid)
            .map(ProcessView::id)
            .collect();
        if self
            .pending_loader_scans
            .keys()
            .any(|key| views.contains(&key.view))
        {
            return true;
        }
        let objects: BTreeSet<_> = self
            .modules
            .iter()
            .filter(|module| views.contains(&module.scanned.view))
            .map(|module| module.object)
            .collect();
        self.plan
            .provisional_objects()
            .any(|object| objects.contains(&object))
    }

    /// Handed-back run-tree survivors measured at run end (run-lane only).
    pub(crate) fn run_tree_handed_back(&self) -> u64 {
        self.run_tree_handed_back
    }

    /// Whether this capture owns its run tree: owned runs learn
    /// providers from their own descendants (with the member-stop
    /// backstop), so the metrics short-lived scope row — which
    /// discloses the no-learning metrics lane — never applies to
    /// them, even though their descendant gaps still gate the
    /// verdict like every other lane.
    pub(crate) fn is_owned_run(&self) -> bool {
        self.owned_run_pid.is_some()
    }

    pub(super) fn mark_owned_selection_pending(&mut self, generation: NonZeroU64) {
        let prior_selection_loss = {
            let history = self.capture_facts.visible_history();
            history.selection_truncated
                || history
                    .losses
                    .keys()
                    .any(|(subject, _)| subject == "live interface selection")
        };
        let transport_loss = self.counter_snapshot.ring_loss > 0
            || self.counter_snapshot.export_state_failures > 0
            || self.counter_snapshot.export_bounded_read_failures > 0
            || self.counter_snapshot.abi_refusals > 0
            || self.malformed_discovery > 0;
        for binding in self.selection_bindings.values_mut() {
            if binding.attached && !binding.retired {
                binding.coverage = if prior_selection_loss || transport_loss {
                    SelectionCoverageState::Uncovered
                } else {
                    SelectionCoverageState::OwnedPending(generation)
                };
            }
        }
    }

    /// Owned run-tree membership watch (E1): notice short-lived
    /// descendants within milliseconds and prove their provider files
    /// by direct scan, without waiting for frame admission (which an
    /// armed pause holds back) or loader arming (which a millisecond
    /// dlopen beats). The loops call this every tick; it runs at most
    /// every `OWNED_WATCH_SCAN_MIN_NS`, notices unseen user members,
    /// and scans up to two unproven members per run — just-noticed
    /// members first (promptness for newborns, whose dlopen may be
    /// milliseconds away), then fair rotation after the cursor — until
    /// a scan proves a provider (then the file stages), the member
    /// leaves, or the rescan horizon passes. Unproductive members back
    /// off per member, and each run stops at its time/I-O budget, so
    /// provider-free mapping-heavy members cannot starve the frame's
    /// own discovery.
    /// Scans open a fresh transient view per attempt (released right
    /// after, never retained) and charge the capture budget like frame
    /// scans. No-op outside owned `run` captures on their cgroup scope
    /// (a degraded exact-PID run has no tree to watch). Files no gaps
    /// of its own: the frames stay the authoritative membership and
    /// gap proof, so members the watch never proves keep their honest
    /// descendant gaps. Kernel threads never join the rotation.
    pub(crate) fn owned_tree_watch(&mut self, now_ns: Option<u64>) {
        if self.module_only_active() {
            // Module-only never walks the run tree: no scope enumeration,
            // no member scan, no learned staging. The listed inodes are
            // already pinned and attached before release.
            return;
        }
        if self.owned_run_pid.is_none() || !matches!(self.scope, Scope::Cgroup { .. }) {
            return;
        }
        let Some(now_ns) = now_ns.or_else(crate::attach::monotonic_ns) else {
            return;
        };
        if self
            .owned_watch_last_ns
            .is_some_and(|last| now_ns.saturating_sub(last) < OWNED_WATCH_SCAN_MIN_NS)
        {
            return;
        }
        self.owned_watch_last_ns = Some(now_ns);
        let (pids, _) = scope_pids(&self.scope);
        let live: BTreeSet<u32> = pids.into_iter().filter(|pid| *pid != 0).collect();
        // Retained pid set, built once: members the frames own (their
        // admission scans and loader hooks prove them) never join the
        // rotation, and members that gain a retained view below leave
        // it, so the watch never scans them twice.
        let retained: BTreeSet<u32> = self.views.iter().map(ProcessView::pid).collect();
        // Forget departed members, so a later pid reuse notices fresh.
        // (An exit and reuse inside one watch interval inherits the old
        // first-seen time; the frames still own that generation and its
        // gaps stay honest.)
        self.owned_watch_seen.retain(|pid, _| live.contains(pid));
        let horizon_aged = |seen: &BTreeMap<u32, u64>, pid: u32| {
            seen.get(&pid)
                .is_some_and(|first| now_ns.saturating_sub(*first) >= OWNED_WATCH_RESCAN_HORIZON_NS)
        };
        // Drop members that left, gained a retained view, or aged past
        // the rescan horizon, so a stable tree costs no steady-state
        // scans. An exec is not an exit: views open fresh per scan
        // below, so a replaced image is simply rescanned.
        self.owned_watch_unproven.retain(|pid, _| {
            live.contains(pid)
                && !retained.contains(pid)
                && !horizon_aged(&self.owned_watch_seen, *pid)
        });
        // Notice unseen user members that never aged out. Retained
        // views are owned by the frames (admission scans and loader
        // hooks prove them); kernel threads never join.
        let unseen: Vec<u32> = live
            .iter()
            .copied()
            .filter(|pid| {
                !retained.contains(pid)
                    && !self.owned_watch_unproven.contains_key(pid)
                    && !horizon_aged(&self.owned_watch_seen, *pid)
            })
            .collect();
        // Members noticed this run, in pid order: they scan first
        // below (promptness for newborns).
        let mut just_inserted = Vec::new();
        if !unseen.is_empty() {
            let room = OWNED_WATCH_UNPROVEN_CAP.saturating_sub(self.owned_watch_unproven.len());
            // Lazily classify in pid order (`unseen` inherits the live
            // `BTreeSet` order), stopping once `room` user pids are taken;
            // a full rotation (`room == 0`) pays zero stat reads. Re-noticed
            // members keep their original first-seen time (true rejoins are
            // unaffected: `retain` above pruned their seen entry on leave,
            // so they still get a fresh clock).
            let selected = select_user_pids_lazily(
                &unseen,
                |pid| pid_is_user_process(&self.proc_root, pid),
                room,
            );
            for pid in selected {
                self.owned_watch_unproven.insert(
                    pid,
                    OwnedWatchEntry {
                        scans: 0,
                        unproductive: 0,
                        next_eligible_ns: 0,
                        image: None,
                    },
                );
                self.owned_watch_seen.entry(pid).or_insert(now_ns);
                just_inserted.push(pid);
            }
        }
        // Scan up to two members per run: just-noticed members first
        // (promptness for newborns, whose dlopen may be milliseconds
        // away), then fair rotation after the cursor over
        // backoff-eligible members, so continuous newborns cannot
        // starve a rescan forever and no middle member starves behind
        // the extremes.
        let mut picks: Vec<u32> = Vec::new();
        for pid in &just_inserted {
            if picks.len() >= 2 {
                break;
            }
            picks.push(*pid);
        }
        if picks.len() < 2 {
            // Pids ascend from after the cursor, wrapping once.
            let mut ordered: Vec<u32> = self.owned_watch_unproven.keys().copied().collect();
            if let Some(cursor) = self.owned_watch_cursor {
                let at = ordered.iter().position(|pid| *pid > cursor).unwrap_or(0);
                ordered.rotate_left(at);
            }
            for pid in ordered {
                if picks.len() >= 2 {
                    break;
                }
                if picks.contains(&pid) {
                    continue;
                }
                // A backed-off member that exec'd a new image is a new
                // member to prove: one stat notices it without waiting
                // out the old image's backoff.
                if let Some(entry) = self.owned_watch_unproven.get_mut(&pid)
                    && entry.next_eligible_ns > now_ns
                    && entry.image.is_some()
                {
                    let image = owned_watch_member_image(&self.proc_root, pid);
                    if image.is_some() && image != entry.image {
                        entry.unproductive = 0;
                        entry.next_eligible_ns = 0;
                    }
                }
                let eligible = self
                    .owned_watch_unproven
                    .get(&pid)
                    .is_some_and(|entry| entry.next_eligible_ns <= now_ns);
                if eligible {
                    picks.push(pid);
                }
            }
        }
        // At least one eligible member scans per run (progress); the
        // rest stop at the run's time/I-O budget, keeping their slots
        // for the next run. The time budget measures its own wall
        // interval, never the run's logical clock (tests drive that
        // clock synthetically).
        let io_start = self.budget.attempted_io_bytes();
        let wall_start = crate::attach::monotonic_ns();
        let budget_ns = self.owned_watch_run_budget_ns;
        // One shared teardown-deferral budget for this watch run.
        self.begin_teardown_pass();
        for (index, pid) in picks.into_iter().enumerate() {
            let wall_now = wall_start.and_then(|_| crate::attach::monotonic_ns());
            if index > 0
                && watch_run_over_budget(
                    io_start,
                    self.budget.attempted_io_bytes(),
                    wall_start.unwrap_or(0),
                    wall_now,
                    budget_ns,
                )
            {
                break;
            }
            self.scan_owned_watch_member(pid, now_ns);
            self.owned_watch_cursor = Some(pid);
        }
    }

    /// Scans one watched member through a fresh transient view and
    /// stages any provider file the scan proves, harvesting the
    /// scan's decoded tables beside it; the member then leaves
    /// rotation (its file is learned). A view that cannot be opened
    /// means the member left (dropped at once, not at the next
    /// enumeration) — unless the capture budget refused the open, which
    /// is not an exit (the member stays, backed off). Any other
    /// unproductive outcome backs the member off until a proof, an
    /// exit, or the horizon drops it. The view opens fresh per scan so
    /// an exec between scans reads as a new image to prove, never a
    /// generation failure. The scan never feeds eviction bookkeeping:
    /// transient views retain nothing, and the frames' own scans mark
    /// what they retain.
    pub(super) fn scan_owned_watch_member(&mut self, pid: u32, now_ns: u64) {
        let image = owned_watch_member_image(&self.proc_root, pid);
        let Some(entry) = self.owned_watch_unproven.get_mut(&pid) else {
            return;
        };
        entry.scans = entry.scans.saturating_add(1);
        // A new image (exec) is a new member to prove: restart the
        // streak so it scans at the prompt cadence again.
        if image.is_some() && entry.image.is_some() && entry.image != image {
            entry.unproductive = 0;
            entry.next_eligible_ns = 0;
        }
        if image.is_some() {
            entry.image = image;
        }
        let Ok(id) = self.allocate_view_id() else {
            return;
        };
        // The transient open charges the capture budget like frame
        // scans: its mount-table read is real discovery work.
        let view = match ProcessView::open_with_budget(id, pid, &mut self.budget) {
            Ok(view) => view,
            Err(_) => {
                self.release_view_id(id);
                if self.budget.stopped_now().is_some() {
                    self.backoff_owned_watch_member(pid, now_ns, u64::MAX);
                } else if crate::process::process_proven_exited(pid) {
                    self.owned_watch_unproven.remove(&pid);
                }
                // Otherwise the member is alive and the open lost a race
                // (an exec or generation change during acquisition): it
                // stays, unpenalized, for the next watch run.
                return;
            }
        };
        let io_before = self.budget.attempted_io_bytes();
        let broad_admit = self.broad_admit;
        let cancel = self.cancel_flag.as_deref();
        // The scan takes this mark on entry (see the initial scan).
        self.budget
            .set_scan_view_held(self.member_stops.held.contains_key(&pid));
        let (scan_result, scan_counters) = Self::scan_retained_view(
            &view,
            &self.module_hints,
            &self.hooks,
            &mut self.budget,
            broad_admit,
            &mut self.stage_timings,
            &mut self.teardown_deferral,
            cancel,
            None,
            Filing::Acquire(&mut self.handle_table, DeferredReason::Live),
        );
        // Telemetry merges quietly (the watch files no gaps of its
        // own); loud loss still publishes through the same path as
        // frame scans.
        self.absorb_watch_scan_counters(scan_counters);
        self.deep_scans = self.deep_scans.saturating_add(1);
        let scan_bytes = self.budget.attempted_io_bytes().saturating_sub(io_before);
        // A scan cut short by the member itself proves nothing about
        // it: an exit drops it, an exec (new image) or other generation
        // change rescans promptly. Neither counts as unproductive.
        let exited = view.original_exited().unwrap_or(false);
        let image_changed =
            image.is_some() && owned_watch_member_image(&self.proc_root, pid) != image;
        let (modules, mut pins, _complete) = match scan_result {
            Ok(scan) => scan,
            Err(_) => {
                self.release_view_id(id);
                if exited {
                    self.owned_watch_unproven.remove(&pid);
                } else if image_changed {
                    self.restart_owned_watch_member(pid);
                } else {
                    // A failed scan proves nothing either way: back off
                    // and keep the member for the horizon.
                    self.backoff_owned_watch_member(pid, now_ns, scan_bytes);
                }
                return;
            }
        };
        // Proofs build unnamed; the consumer names each under the
        // proving view's pidfd once a stride credit is available
        // (INV-2). The view is still held here, and paced-out proofs
        // queue with its pin, so learning later never re-resolves
        // the bare pid.
        let proofs: Vec<OwnedLearnProof> = build_owned_learn_proofs(&modules, &pins, view.id());
        #[cfg(test)]
        {
            self.owned_learn_proofs_built_for_test = self
                .owned_learn_proofs_built_for_test
                .saturating_add(proofs.len() as u64);
        }
        self.release_view_id(id);
        if crate::run::capture_diagnostics_on() {
            let tables: usize = modules.iter().map(|module| module.tables.len()).sum();
            let interfaces: usize = modules.iter().map(|module| module.interfaces.len()).sum();
            eprintln!(
                "p11scope: owned-tree watch scanned {pid}: {} modules {tables} tables \
                 {interfaces} interfaces {} proofs",
                modules.len(),
                proofs.len(),
            );
            let mut filed = false;
            for module in &modules {
                if module.tables.is_empty() && module.interfaces.is_empty() {
                    continue;
                }
                if !filed {
                    filed = true;
                    for pin in pins.pinned() {
                        eprintln!(
                            "p11scope: watch scan filed pin: key={}:{}:{} path={}",
                            pin.key.device.major, pin.key.device.minor, pin.key.inode, pin.path,
                        );
                    }
                }
                let resolved = pins
                    .id_for_scanned(module, module.key, &module.path)
                    .is_some();
                eprintln!(
                    "p11scope: watch proof resolution for {}: key={}:{}:{} path={} \
                     mountns={}:{} resolved={}",
                    pid,
                    module.key.device.major,
                    module.key.device.minor,
                    module.key.inode,
                    module.path,
                    module.mount_namespace.device,
                    module.mount_namespace.inode,
                    resolved,
                );
            }
        }
        if proofs.is_empty() {
            if image_changed {
                // The scan read the image the member just left.
                self.restart_owned_watch_member(pid);
                return;
            }
            // No provider proved: back off and keep the member for
            // the horizon (a slow starter still gets rescanned).
            self.backoff_owned_watch_member(pid, now_ns, scan_bytes);
            return;
        }
        // The entry settles only through the paced call: attempted
        // proofs stage, paced-out proofs queue with the proving pin
        // (or refuse loudly when full), so removing the entry here
        // loses nothing even when the member exits before the next
        // round.
        self.learn_owned_proofs_with_views(&mut pins, &proofs, &[], Some(&view));
        self.owned_watch_unproven.remove(&pid);
    }

    /// Backs off one watched member after an unproductive scan: its
    /// next rescan waits out the delay for its streak, so
    /// provider-free mapping-heavy members stop burning every frame
    /// while slow starters stay covered inside the rescan horizon.
    /// A member whose scan cost `scan_bytes` of attempted I/O below the
    /// cheap bound keeps the watch cadence: backing it off saves little
    /// and can miss a late provider load.
    pub(super) fn backoff_owned_watch_member(&mut self, pid: u32, now_ns: u64, scan_bytes: u64) {
        let cheap = scan_bytes < self.owned_watch_cheap_scan_bytes;
        let Some(entry) = self.owned_watch_unproven.get_mut(&pid) else {
            return;
        };
        entry.unproductive = entry.unproductive.saturating_add(1);
        let mut delay = owned_watch_rescan_delay_ns(entry.unproductive);
        if cheap {
            delay = delay.min(OWNED_WATCH_SCAN_MIN_NS);
        }
        entry.next_eligible_ns = now_ns.saturating_add(delay);
    }

    /// Restarts one watched member's streak: its scan was cut short by
    /// an exec or generation change, not by an absent provider.
    pub(super) fn restart_owned_watch_member(&mut self, pid: u32) {
        if let Some(entry) = self.owned_watch_unproven.get_mut(&pid) {
            entry.unproductive = 0;
            entry.next_eligible_ns = 0;
        }
    }

    /// Whether a complete table-gap scan of this retained view reproduces
    /// an emptiness an earlier tick already saw: the first sight still
    /// owes its rescan (the loader may not have relocated yet), but a
    /// complete repeat across a tick boundary proves the decode empty
    /// and owes none. Fail-closed on every conjunct: an incomplete
    /// scan, a view the engine does not retain (the admission scan,
    /// whose first decode proves no absence), a first sight with no
    /// earlier gap tick, and a same-tick repeat (no boundary for the
    /// loader to settle across) never prove.
    fn table_gap_decode_proven(&self, view: ProcessViewId, complete: bool) -> bool {
        complete
            && self.views.iter().any(|retained| retained.id() == view)
            && self
                .owned_table_gap_scans
                .get(&view)
                .is_some_and(|entry| entry.1 != self.inventory_tick_serial)
    }

    /// Whether an owned run member's view owes a prompt rescan after this
    /// scan (hostfill-31). A newcomer scanned while it maps its provider
    /// comes back incomplete with nothing proven, and nothing rescans a
    /// retained view without a request: its provider then attached only
    /// from the next worker, hundreds of milliseconds later. An incomplete
    /// scan of an owned member keeps a refresh queued and owes an
    /// expedited frame (the learned-staging hint), so the rescan runs on
    /// the next loop tick instead of the next frame boundary, at most
    /// `OWNED_INCOMPLETE_SCAN_RETRIES` ticks per view (a tick's second
    /// rescan of the same view spends no further retry); then the
    /// partial result and the scan's own gaps stand, as before. Only a scan
    /// that found no module retries: a rescan replaces the view's modules,
    /// so retrying a partial result that already attached could detach it
    /// on a second partial scan. A complete scan, a found module, a stopped
    /// capture budget, or a scope the run does not own owes nothing and
    /// forgets the view's count.
    /// `table_gap` additionally owes a rescan when the scan left a
    /// hook-bearing module with zero decoded tables (see
    /// [`table_gap_rescan_owed`]): a first decode proves no absence, so
    /// the view rescans on a later pass instead of keeping its
    /// getters-only plan forever. It retries under the same bound but
    /// its own counter (`owned_table_gap_scans`): gap retries never
    /// spend the incomplete budget, so a racing newcomer's incomplete
    /// scan still owes its prompt retry after any number of gap ticks,
    /// and the reverse. The bound itself never rises for either. A
    /// complete repeat of a retained generation an earlier tick
    /// already saw empty proves the decode ([`table_gap_decode_proven`])
    /// and owes none.
    pub(super) fn owe_incomplete_owned_rescan(
        &mut self,
        view: ProcessViewId,
        complete: bool,
        found_modules: bool,
        table_gap: bool,
    ) -> bool {
        // The two grounds exclude each other in production: `found_modules`
        // is `!modules.is_empty()` and `table_gap_rescan_owed` needs a
        // non-empty module list, so a gap always found its modules.
        debug_assert!(
            !(table_gap && !found_modules),
            "a table gap without found modules is impossible"
        );
        let incomplete_retryable = !complete && !found_modules;
        if (!incomplete_retryable && !table_gap)
            || self.owned_run_pid.is_none()
            || !matches!(self.scope, Scope::Cgroup { .. })
            || self.budget.stopped_now().is_some()
        {
            self.owned_incomplete_scans.remove(&view);
            self.owned_table_gap_scans.remove(&view);
            if crate::run::capture_diagnostics_env_on() {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: owe-incomplete view={} complete={} found={} gap={} owed=false",
                    view.0, complete, found_modules, table_gap,
                ));
            }
            return false;
        }
        // One retry per inventory tick per ground: the tick's
        // post-retirement rescan of the same view keeps the request
        // without spending another. A ground this scan does not meet
        // forgets its count, so each ground retries its own bound.
        let tick = self.inventory_tick_serial;
        let mut owed = false;
        let mut retries = (0u32, 0u32);
        if incomplete_retryable {
            let entry = self
                .owned_incomplete_scans
                .entry(view)
                .or_insert((0, u64::MAX));
            if entry.1 != tick {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = tick;
            }
            owed |= entry.0 <= OWNED_INCOMPLETE_SCAN_RETRIES;
            retries.0 = entry.0;
        } else {
            self.owned_incomplete_scans.remove(&view);
        }
        if table_gap {
            if self.table_gap_decode_proven(view, complete) {
                // A complete scan of the retained generation reproduced
                // the emptiness an earlier tick already saw: proven
                // absence, so no retry is spent and none owed. The gap
                // record stays (a clean scan still forgets it), so the
                // next gap tick stays proven too. The incomplete ground
                // above never owes alongside: it requires !complete.
                if let Some(entry) = self.owned_table_gap_scans.get_mut(&view) {
                    entry.1 = tick;
                    retries.1 = entry.0;
                }
            } else {
                let entry = self
                    .owned_table_gap_scans
                    .entry(view)
                    .or_insert((0, u64::MAX));
                if entry.1 != tick {
                    entry.0 = entry.0.saturating_add(1);
                    entry.1 = tick;
                }
                owed |= entry.0 <= OWNED_INCOMPLETE_SCAN_RETRIES;
                retries.1 = entry.0;
            }
        } else {
            self.owned_table_gap_scans.remove(&view);
        }
        // The inventory tick runs on the frame cadence; only an expedited
        // frame lands the rescan inside a short-lived worker's life.
        self.learned_frame_owed |= owed;
        if crate::run::capture_diagnostics_env_on() {
            let _ = crate::sink::try_stderr_line(&format!(
                "p11scope: owe-incomplete view={} complete={} found={} gap={} retry={} gap_retry={} owed={}",
                view.0, complete, found_modules, table_gap, retries.0, retries.1, owed,
            ));
        }
        owed
    }

    /// Whether this retiring slot's entry pin belongs to a module of the
    /// owned run child's current view. Slots no claimed module maps fail
    /// closed to the ordinary async global path.
    ///
    /// Both the committed modules and the candidate's modules count: the
    /// candidate is what this same apply commits, and the first scan after
    /// pre-arm introduces the owned child's module in the very candidate
    /// that retires the static pre-arm slots (static -> exact transition).
    /// Judging only the committed set (still empty then) sent that retire
    /// to the async worker, parked the pause tick incomplete and released
    /// the owned child before attach.
    ///
    /// Lane-A (pre-6.8 overlay) split: the pre-arm pin and the scanned
    /// identity are distinct pins over identical bytes, and only the
    /// scanned identity lands in `entry_objects`. A retiring static slot
    /// hung off the pin belongs to the same owned-view module all the
    /// same; matching it by digest keeps the owned-only retire on the
    /// synchronous path so the refresh tick still completes inside the
    /// pause. An empty digest never matches: unhashed pins fail closed.
    pub(super) fn slot_owned_by_run(&self, slot: &plan::Slot, candidate: &LiveCandidate) -> bool {
        // Pin ids are shared between the committed and candidate pin sets
        // (the candidate extends the committed one), but on the split the
        // pre-arm pin and the scanned pin may each be known to only one of
        // them: resolve every digest from either.
        let digest = |id: PinnedObjectId| {
            candidate
                .pinned
                .summary(id)
                .or_else(|| self.pinned.summary(id))
                .map(|summary| summary.sha256)
                .filter(|sha256| !sha256.is_empty())
        };
        let slot_digest = digest(slot.object);
        let same_file = |id: PinnedObjectId| {
            id == slot.object
                || slot_digest.is_some_and(|slot_digest| digest(id) == Some(slot_digest))
        };
        // The module's own object counts as well as its table entry
        // objects: a module first seen in this candidate has no entry
        // objects bound yet (they bind in a later candidate), while the
        // static pre-arm slots it supersedes sit on the module file itself.
        self.modules.iter().chain(&candidate.modules).any(|module| {
            self.owned_run_view(module.scanned.view)
                && (same_file(module.object)
                    || module
                        .entry_objects
                        .iter()
                        .flatten()
                        .copied()
                        .any(same_file))
        })
    }

    /// The owned direct child's view when this tick's arming should
    /// prioritize it: an owned run-tree capture whose child's live
    /// view is scheduled in `order` (refreshed or new this tick).
    /// Moves the child to the front so its arm lands before
    /// descendants' arming lift; returns the child id so the arm loop
    /// can defer provider-free descendants around it. `None` outside
    /// owned runs or when the child is not scheduled (today's order
    /// stands).
    pub(super) fn owned_child_arm_priority(
        &self,
        view_ids: &[ProcessViewId],
        order: &mut Vec<usize>,
    ) -> Option<ProcessViewId> {
        let owned = self.owned_run_pid?;
        if !matches!(self.scope, Scope::Cgroup { .. }) {
            return None;
        }
        let child = self
            .views
            .iter()
            .find(|view| view.pid() == owned && view.still_the_same())
            .map(ProcessView::id)?;
        let at = order
            .iter()
            .position(|position| view_ids[*position] == child)?;
        if at != 0 {
            let position = order.remove(at);
            order.insert(0, position);
        }
        Some(child)
    }

    /// Whether dispatching a matched EXEC for `view` would consume the owned
    /// initial prearm as an acknowledgment instead of queueing a refresh.
    /// Read-only preview of `acknowledge_owned_initial_exec` for the pressure
    /// lookahead: the same checks without consuming the one-shot prearm.
    pub(super) fn owned_initial_exec_would_acknowledge(&self, view: ProcessViewId) -> bool {
        let Some(initial) = self
            .owned_initial_exec
            .filter(|initial| initial.view == view)
        else {
            return false;
        };
        initial.revalidated
            && self.counter_snapshot.ring_loss == 0
            && self.malformed_discovery == 0
            && self.discovery_truncated == 0
            && self
                .views
                .iter()
                .any(|retained| retained.id() == view && retained.still_the_same())
            && self
                .loader_registry
                .context(initial.context)
                .is_some_and(|context| {
                    // Loader-scoped pin condition: the ack relies on the
                    // prearm loader's identity, not on capture-wide pin
                    // stability (the capture-pristine counters above stay
                    // capture-wide by design). A loader no longer in the
                    // set keeps the old vacuous pass (custody was ended
                    // by a proven retirement elsewhere).
                    context.spec.view == view
                        && context.spec.mapping.is_none()
                        && context.was_attached
                        && !self.loader_registry.is_tombstoned(initial.context)
                        && (self.pinned.summary(context.spec.loader).is_none()
                            || self
                                .pinned
                                .check_object_unchanged(context.spec.loader)
                                .unwrap_or(false))
                })
    }

    pub(super) fn acknowledge_owned_initial_exec(&mut self, view: ProcessViewId) -> bool {
        let Some(initial) = self
            .owned_initial_exec
            .filter(|initial| initial.view == view)
        else {
            return false;
        };
        // Consume even a refused acknowledgment. A later identity recheck
        // cannot turn a later EXEC into the original barrier handoff.
        self.owned_initial_exec = None;
        initial.revalidated
            && self.counter_snapshot.ring_loss == 0
            && self.malformed_discovery == 0
            && self.discovery_truncated == 0
            && self
                .views
                .iter()
                .any(|retained| retained.id() == view && retained.still_the_same())
            && self
                .loader_registry
                .context(initial.context)
                .is_some_and(|context| {
                    // Loader-scoped pin condition: the ack relies on the
                    // prearm loader's identity, not on capture-wide pin
                    // stability (the capture-pristine counters above stay
                    // capture-wide by design). A loader no longer in the
                    // set keeps the old vacuous pass (custody was ended
                    // by a proven retirement elsewhere).
                    context.spec.view == view
                        && context.spec.mapping.is_none()
                        && context.was_attached
                        && !self.loader_registry.is_tombstoned(initial.context)
                        && (self.pinned.summary(context.spec.loader).is_none()
                            || self
                                .pinned
                                .check_object_unchanged(context.spec.loader)
                                .unwrap_or(false))
                })
    }

    /// Task 8 calls this only after its coordinator armed the pause epoch and
    /// released the barrier. A changed direct target, shebang, or later exec
    /// chain retires the speculative pre-exec context and uses the ordinary
    /// exact mapped-loader route without upgrading empty-catalog evidence.
    pub(crate) fn revalidate_owned_session_with(
        &mut self,
        child: &OwnedChild,
        session: &mut dyn EngineSession,
        collect: &mut DiscoveryCollector<'_>,
    ) -> Result<DiscoveryBatchOutcome> {
        if self.module_only_active() {
            // Module-only armed no owned loader context, so there is no
            // initial exec to revalidate and no ordinary-discovery
            // fallback to run: nothing was scanned, nothing is owed.
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: true,
            });
        }
        self.note_graph_inputs_mutated();
        let Some(view) = self
            .views
            .iter()
            .find(|view| view.pid() == child.pid())
            .map(ProcessView::id)
        else {
            self.owned_initial_exec = None;
            self.mark_partial(
                "owned initial-set discovery",
                "the owned child generation was absent after barrier release",
            );
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: false,
            });
        };
        let direct_stable = child.revalidate_after_exec().unwrap_or(false);
        let mut additions_allowed = true;
        let mut records = Vec::new();
        let mut pending_views = PendingViewRetirements::new();
        let mut closure = PauseClosure::new(true);
        let mut no_terminal_selection_handoffs = TerminalSelectionHandoffs::new();
        if direct_stable && !self.loader_registry.ids_for_view(view).is_empty() {
            if let Some(initial) = self
                .owned_initial_exec
                .as_mut()
                .filter(|initial| initial.view == view)
            {
                initial.revalidated = true;
            }
            return Ok(DiscoveryBatchOutcome {
                changed: false,
                required_complete: true,
            });
        }
        self.owned_initial_exec = None;
        if !self.loader_registry.ids_for_view(view).is_empty() {
            let (_, complete) = self.retire_loader_contexts(
                view,
                &mut no_terminal_selection_handoffs,
                session,
                &mut additions_allowed,
                &mut pending_views,
                collect,
                &mut closure,
            )?;
            additions_allowed &= complete;
        }
        self.mark_partial(
            "owned initial-set discovery",
            "the direct executable identity did not revalidate after exec; ordinary live discovery remains the fallback",
        );
        let mut changed = false;
        for position in 0..self.views.len() {
            if !self.views[position].still_the_same() {
                continue;
            }
            changed |= self.arm_loader_or_partial(
                position,
                session,
                &mut additions_allowed,
                &mut pending_views,
            )?;
        }
        changed |= self.process_discovery_records(
            session,
            &mut records,
            &mut pending_views,
            &mut additions_allowed,
            collect,
            &mut closure,
        )?;
        self.publish_batch_tail(changed)?;
        Ok(DiscoveryBatchOutcome {
            changed,
            required_complete: closure.required_complete() && additions_allowed,
        })
    }
}

/// Scan attempts per unproven owned-tree member under watch (E1),
/// for rotation diagnostics. First-seen times live in
/// `owned_watch_seen`, which outlives rotation entries so aged-out
/// members are not re-noticed. Views are opened fresh per scan (an
/// exec between scans must not read as an exit).
pub(super) struct OwnedWatchEntry {
    pub(super) scans: u32,
    /// Consecutive scans that proved no provider (and were not cut
    /// short by a member exit): drives the rescan backoff, so
    /// provider-free mapping-heavy members stop burning every frame.
    pub(super) unproductive: u32,
    /// Mono-ns this member is next eligible for a rescan (the backoff
    /// deadline from its last unproductive scan): `0` scans at once.
    pub(super) next_eligible_ns: u64,
    /// The member's executable identity (`/proc/<pid>/exe` stat) at its
    /// last scan: an exec to a new image restarts the streak, so an
    /// interpreter's re-exec is proven promptly, not after a backoff.
    pub(super) image: Option<(u64, u64)>,
}

/// Minimum gap between owned-tree watch runs, in nanoseconds: the
/// watch enumerates and scans at most this often, so a fork burst in
/// the owned tree is noticed within milliseconds without scanning on
/// every tick. 10 ms notices tens-of-ms workers early in their lives
/// while bounding watch scans to two per 10 ms.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_SCAN_MIN_NS: u64 = 10_000_000;

/// How many unproven members the owned-tree watch tracks at once:
/// overflow members stay for the ordinary frame path (no fast-path
/// scan, honest gaps as today), so a fork bomb cannot grow watch
/// state without bound.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_UNPROVEN_CAP: usize = 64;

/// How long the owned-tree watch rescans an unproven member, in
/// nanoseconds: slow starters (a worker that dlopens seconds after
/// birth) stay in rotation this long, then drop so a stable tree of
/// never-mapping members costs no steady-state scans. Members that
/// prove a provider leave at once, however young.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_RESCAN_HORIZON_NS: u64 = 5_000_000_000;

/// Per-run attempted-I/O budget for the owned-tree watch, in bytes:
/// the same stop condition in I/O terms, for cache-hot scans whose
/// wall time understates their cost.
/// Provisional — ratify by measurement.
pub(crate) const OWNED_WATCH_RUN_IO_CAP_BYTES: u64 = 2_097_152;

/// How many prompt rescans an owned run member's view gets after an
/// incomplete scan (a member mapping its provider while the scan read its
/// maps). Each retry is the next expedited frame's rescan, so a
/// short-lived worker still attaches inside its life; past the bound the
/// view keeps its partial result and the scan's own gaps, as before.
pub(crate) const OWNED_INCOMPLETE_SCAN_RETRIES: u32 = 3;

/// Lazily selects up to `limit` user pids from `pids` in order, calling
/// `is_user` one pid at a time and stopping once `limit` are taken (or
/// `pids` ends). With `limit == 0` calls nothing and returns empty, so a
/// full rotation pays zero stat reads. The owned-tree watch passes
/// `pid_is_user_process`; tests pass a counting closure to prove the bound.
pub(super) fn select_user_pids_lazily(
    pids: &[u32],
    mut is_user: impl FnMut(u32) -> bool,
    limit: usize,
) -> Vec<u32> {
    let mut out = Vec::new();
    if limit == 0 {
        return out;
    }
    for pid in pids {
        if out.len() >= limit {
            break;
        }
        if is_user(*pid) {
            out.push(*pid);
        }
    }
    out
}

/// Whether an owned-tree watch run has spent its per-run budget and
/// must stop scanning further members: either the `budget_ns`
/// wall-time or the attempted-I/O ceiling stops the run. A failed
/// clock read never stops the run alone (the I/O ceiling still binds
/// it).
pub(super) fn watch_run_over_budget(
    io_start: u64,
    io_now: u64,
    ns_start: u64,
    ns_now: Option<u64>,
    budget_ns: u64,
) -> bool {
    io_now.saturating_sub(io_start) >= OWNED_WATCH_RUN_IO_CAP_BYTES
        || ns_now.is_some_and(|now| now.saturating_sub(ns_start) >= budget_ns)
}

/// Rescan delay after `unproductive` consecutive unproductive scans
/// of one watched member, in nanoseconds: the first rescan stays
/// prompt (tens-of-ms workers still get caught), then the member
/// backs off to sparse rescans so provider-free mapping-heavy
/// members stop burning every frame. Slow starters stay covered:
/// the delay caps at one second, far inside the rescan horizon.
/// Provisional — ratify by measurement.
pub(super) fn owned_watch_rescan_delay_ns(unproductive: u32) -> u64 {
    match unproductive {
        0 => 0,
        1 => 10_000_000,
        2 => 25_000_000,
        3 => 50_000_000,
        4 => 100_000_000,
        5 => 250_000_000,
        6 => 500_000_000,
        _ => 1_000_000_000,
    }
}

/// One watched member's executable identity: the `/proc/<pid>/exe`
/// target's (`st_dev`, `st_ino`), or `None` when unreadable. Identity
/// only, compared with itself across scans; never published.
pub(super) fn owned_watch_member_image(proc_root: &Path, pid: u32) -> Option<(u64, u64)> {
    std::fs::metadata(proc_root.join(pid.to_string()).join("exe"))
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// Builds unnamed owned-learn proof shells for one scan's eligible
/// modules (decoded tables or interfaces, resolving in these pins):
/// the watch producer's construction. Shells carry no loader naming;
/// the consumer names each under its proving pidfd once a stride
/// credit is available (INV-2).
pub(super) fn build_owned_learn_proofs(
    modules: &[ScannedModule],
    pins: &PinnedObjects,
    view: ProcessViewId,
) -> Vec<OwnedLearnProof> {
    modules
        .iter()
        .filter(|module| !module.tables.is_empty() || !module.interfaces.is_empty())
        .filter_map(|module| {
            pins.id_for_scanned(module, module.key, &module.path)
                .map(|object| OwnedLearnProof {
                    view,
                    path: module.path.clone(),
                    object,
                    loader_exe: None,
                    loader_unknown_reason: None,
                    module: module.clone(),
                })
        })
        .collect()
}
