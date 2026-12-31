//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/learn.rs

use super::*;
use crate::discovery::identity::kernel_key::ask;

impl Engine {
    /// Arms kernel file-open learning for system scope: the fanotify
    /// drain proves opened files on held bytes and hands providers to
    /// [`Self::service_learned_files`]. Other scopes never arm (a pid or
    /// cgroup capture must not stage files strangers opened). An
    /// unavailable drain is a `-v` line, never a fatal: the capture
    /// keeps today's gaps.
    pub(crate) fn start_file_learning(&mut self) {
        if self.module_only_active() {
            // Module-only stages nothing by file-open learning: the
            // listed inodes are already pinned, and staging an unlisted
            // file would silently widen the observed set.
            return;
        }
        if !matches!(self.inputs.scope(), Scope::System) {
            return;
        }
        if self.learn.file_learner.is_some() {
            return;
        }
        // Operator off switch: learning stays off, named as its own
        // gap (never a silent absence), and ordinary discovery runs.
        if crate::fanotify::file_learning_disabled_from_env() {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_DISABLED_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: file learning disabled by {}; short-lived first loads keep today's gaps",
                    crate::fanotify::DISABLE_FILE_LEARNING_ENV
                );
            }
            return;
        }
        // Marks come from the observer's own mount table only: in a
        // different mount namespace than pid 1 (a `--pid=host`
        // container, the host watching rootless podman) filesystems
        // outside it are never marked. Name that scope gap instead
        // of staying silent; in-namespace learning still runs.
        if crate::fanotify::observer_mount_namespace_differs_from_init() {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_MOUNT_NAMESPACE_REASON,
            );
        }
        match crate::fanotify::FileLearner::start() {
            Ok((learner, rx)) => {
                self.learn.file_learner = Some(learner);
                self.learn.learned_rx = Some(rx);
            }
            Err(absent) => {
                // Unavailable learning is a counted named gap, never
                // silent and never fatal: ordinary discovery continues.
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    crate::report_reasons::LEARNED_UNAVAILABLE_REASON,
                );
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: file learning unavailable: {}; short-lived first loads keep today's gaps",
                        absent.reason
                    );
                }
            }
        }
    }

    /// Spawns the drain thread for an armed learner. The group and its
    /// marks are created at arming (they need the startup grant), but
    /// the reader thread must start only once the post-setup
    /// capability shed has run on the calling thread: capabilities are
    /// per-thread, and a pre-shed spawn would keep parsing arbitrary
    /// opened files with the transient `CAP_SYS_ADMIN`. Events between
    /// marking and this call wait in the unlimited kernel queue
    /// (finite on the fallback path), shed past the drain's user-space
    /// cap. A spawn
    /// failure files the unavailable gap, never a silent dead learner.
    pub(crate) fn begin_file_learning_drain(&mut self) {
        let Some(learner) = self.learn.file_learner.as_mut() else {
            return;
        };
        if let Err(absent) = learner.begin_drain() {
            self.learn.file_learner = None;
            self.learn.learned_rx = None;
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_UNAVAILABLE_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: file learning unavailable: {}; short-lived first loads keep today's gaps",
                    absent.reason
                );
            }
        }
    }

    /// Lists every staged learned file the plan never adopted (first
    /// serviced at capture end, so no apply ran): a bounded terminal
    /// record per file with its path and first loader, explicitly
    /// unattached (no objects, no watch, no windows), so the file is
    /// named in the evidence instead of only counted. Files the plan
    /// adopted already list through ordinary projection and are
    /// skipped here. Every published record carries its named gap and
    /// mirrors it at top level; a note that cannot join still
    /// publishes — it never vanishes.
    pub(in crate::discovery::engine) fn publish_terminal_learned_records(&mut self) {
        if self.learn.learned_notes.is_empty() {
            return;
        }
        #[expect(
            clippy::disallowed_fields,
            reason = "a loader note has the key that the file had then"
        )]
        let planned: BTreeSet<ObjectKey> = self
            .publish
            .plan()
            .modules
            .iter()
            .filter_map(|module| {
                self.publish
                    .pinned()
                    .summary(module.object)
                    .map(|pin| pin.key)
            })
            .collect();
        let planned_ids: Vec<PinnedObjectId> = self
            .publish
            .plan()
            .modules
            .iter()
            .map(|module| module.object)
            .collect();
        let mut next_id = self
            .publish
            .plan()
            .modules
            .iter()
            .map(|module| module.id.0)
            .chain(
                self.publish
                    .discovery()
                    .modules
                    .iter()
                    .map(|module| module.id.0),
            )
            .max()
            .map(|max| max.saturating_add(1))
            .unwrap_or(0);
        for (key, note) in &self.learn.learned_notes {
            // An adopted key joins its planned owner: a duplicate note
            // staged after the final projection still folds onto the
            // adopted row (forward-only, via the fold below) instead of
            // vanishing in a planned-key skip. A split key resolves
            // across the proved overlay split: the note names a planned
            // object the exact key joins miss (fd-domain note key vs
            // maps-domain plan key, possibly surviving only as a
            // retained alias after a merge or re-key). An unresolvable
            // note of either shape falls through to the representation
            // below; a planned-but-unprojected target still publishes
            // there, since the file is otherwise unnamed.
            let target = if planned.contains(key) {
                self.publish
                    .pinned()
                    .resolve_exact_note_target(*key, &planned_ids)
            } else {
                self.publish
                    .pinned()
                    .resolve_split_note_target(*key, &planned_ids)
            };
            // A library and its changed copy have one key, and the note is about
            // one of them. Where the kernel did not tell which, no row gets it.
            let mut of_two = false;
            let target = target.or_else(|| {
                let pins = self.publish.pinned();
                let mut files = pins.files_under(*key, None);
                files.retain(|it| planned_ids.contains(it));
                of_two = files.iter().any(|it| pins.is_changed_copy(*it));
                let kernel = self.learn.noted_files.get(key).filter(|_| of_two)?;
                files.retain(|it| pins.kernel_file(*it).map(|it| it.key()) == Some(kernel.key()));
                files.pop_first()
            });
            if let Some(target) = target
                && self.publish.name_first_loader(target, note)
            {
                continue;
            }
            // A row already carrying this file's note ends the matter
            // (its note came from this same map); this also covers a
            // stale rendering the id-based fold below would miss.
            #[expect(
                clippy::disallowed_fields,
                reason = "a loader note has the key that the file had then"
            )]
            let has_its_note = self.publish.discovery().modules.iter().any(|module| {
                module.dev == (key.device.major, key.device.minor)
                    && module.ino == key.inode
                    && module.first_loaded_by.is_some()
            });
            if of_two || has_its_note {
                continue;
            }
            // Fallback: identity-owner representation without
            // canonical-key equality. Detailed pins render their path
            // and digest; ambiguous or unpinned keys render a minimal
            // row that names only the key and the note, never invented
            // details. Every arm publishes with its named gap.
            let (path, sha256, build_id, reason) =
                match self.publish.pinned().note_representation(*key) {
                    NoteRepresentation::Detailed(pin) => (
                        pin.path.to_string(),
                        Some(pin.sha256.to_string()),
                        pin.build_id.map(str::to_string),
                        crate::report_reasons::LEARNED_UNJOINED_REASON,
                    ),
                    NoteRepresentation::Ambiguous => (
                        crate::render::UNKNOWN_MODULE_PATH.to_string(),
                        None,
                        None,
                        crate::report_reasons::LEARNED_NOTE_AMBIGUOUS_REASON,
                    ),
                    NoteRepresentation::Unpinned => (
                        crate::render::UNKNOWN_MODULE_PATH.to_string(),
                        None,
                        None,
                        crate::report_reasons::LEARNED_NOTE_UNPINNED_REASON,
                    ),
                };
            let gap = Skipped {
                subject: crate::render::LEARNED_SKIP_SUBJECT.to_string(),
                reason: reason.to_string(),
            };
            let id = plan::ModuleId(next_id);
            next_id = next_id.saturating_add(1);
            let row = render::DiscoveredModule {
                identity: None,
                early_use: if self.publish.was_used_early(*key) {
                    crate::render::EarlyUse::BeforeHooks
                } else {
                    crate::render::EarlyUse::Nothing
                },
                replaced: false,
                id,
                admission_class: None,
                dev: (key.device.major, key.device.minor),
                ino: key.inode,
                sha256,
                path,
                build_id,
                layer: None,
                objects: Vec::new(),
                sources: vec!["prearm"],
                corroborated: false,
                corroboration: vec!["uncorroborated"],
                tables: Vec::new(),
                interfaces: 0,
                skipped: vec![skipped_out(&gap)],
                watch: None,
                attached_at_ns: Some(None),
                unobserved_windows: None,
                coverage_retired_folded: None,
                first_attached_at_ns: None,
                first_attach_points: None,
                first_loaded_by: Some(note.clone()),
            };
            // Mirror at top level, deduplicated: module skips must
            // appear in top-level evidence, and one shared row names
            // the loss no matter how many records cite it.
            self.publish.add_uncovered_file(row, gap);
        }
    }

    /// Drains the learn channel once per tick, before the discovery pass:
    /// tallies loads, stages provider candidates through the pre-arm pin
    /// path, and files the learned gaps. Pins are bounded per tick (the
    /// rest wait in `pending_learned`); tallies and loss are never
    /// deferred. Staging owes the expedited frame, so attach lands about
    /// 100 ms after learning instead of at the next 1 s boundary.
    pub(crate) fn service_learned_files(&mut self) {
        const PINS_PER_TICK: usize = 8;
        // Backstop for any flow that reaches the loop without the
        // explicit post-shed begin: service only runs inside the
        // capture loop, after the shed, so beginning here keeps the
        // same capability contract. Idempotent.
        self.begin_file_learning_drain();
        self.service_learned_files_inner(PINS_PER_TICK);
        self.go_on_with_file_tables();
    }

    /// End-of-capture flush: stages everything still queued without the
    /// per-tick pin bound (the per-capture cap still refuses true excess
    /// loudly), so a late burst is counted with its gap and listed by
    /// the terminal-record publication in `finish_prearm_capture`
    /// instead of vanishing silently at the boundary. Two passes catch
    /// stragglers the live drain sends mid-flush; anything after that
    /// is post-scope and correctly excluded.
    pub(crate) fn flush_learned_files_at_capture_end(&mut self) {
        // Past the boundary there is no later tick: failing pins file
        // at once instead of requeueing.
        self.learn.learned_finalize = true;
        self.service_learned_files_inner(usize::MAX);
        self.service_learned_files_inner(usize::MAX);
    }

    /// Stops file learning at capture end: joins the drain first (no
    /// send is in flight afterwards), settles the owned-learn
    /// backlog, stages everything sent, then files the lost tail
    /// loudly when the drain reports one (an unsent message or unread
    /// queue contents at shutdown). The channel closing after the
    /// join is the expected terminal state, never drain death.
    /// Idempotent and a no-op without a learner.
    pub(crate) fn shutdown_file_learning(&mut self) {
        let mut lost_tail = false;
        // Set before the pump below: the drain's sender closing during
        // the join is the expected terminal state, never drain death.
        self.learn.learned_close_expected = true;
        if let Some(mut learner) = self.learn.file_learner.take() {
            // Keep receiving while the drain decides the tail queued at
            // the stop: its candidates queue for the flush below (no
            // pin work inside the join), its tallies land as usual.
            lost_tail = learner.shutdown_and_join_pumping(|| self.service_learned_files_inner(0));
        }
        // Settle the owned-learn backlog before the flush below: a
        // paced-out proof queued for a member that exited would
        // otherwise vanish silently at the boundary. Staged files
        // join the flush normally.
        self.drain_owned_learn_backlog_at_shutdown();
        self.flush_learned_files_at_capture_end();
        self.learn.learned_rx = None;
        if lost_tail {
            self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::report_reasons::LEARNED_OVERFLOW_REASON,
            );
        }
        self.name_unread_tables();
    }

    /// End-of-capture drain of paced-out owned-learn proofs (F4
    /// terminal): each queued entry stages from its stashed proving
    /// pins (no scan store survives this late) or settles loudly
    /// when already terminal or unresolvable. Staged files land in
    /// `pending_learned` for the flush; table harvests file into a
    /// scratch target (there is no candidate to install). Unbounded
    /// like the flush: capture end has no next apply to pace toward
    /// and no stride to charge pops against, and the backlog cap
    /// bounds the work (each entry pops once). A no-op without
    /// queued entries (ordinary captures never queue).
    pub(in crate::discovery::engine) fn drain_owned_learn_backlog_at_shutdown(&mut self) {
        let mut scratch = PinnedObjects::empty();
        while let Some(entry) = self.learn.owned_learn_deferred.pop_front() {
            // Same gate as the paced drain: only a retained
            // direct-child proof skips; a newcomer owned-child proof
            // stages before the flush. Defense-in-depth, as there:
            // production snapshots always read unretained.
            if entry.is_direct_child && entry.proving_retained {
                continue;
            }
            if entry.scan_pins.file_for(entry.proof.object).is_none() {
                self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof named no proving file at capture end; it was refused",
                );
                continue;
            }
            let key = owned_learn_key(&entry.scan_pins, &entry.proof);
            if key
                .as_ref()
                .is_some_and(|key| self.learn.owned_learned_staged.contains(key))
            {
                if let Some(module) = self.harvest_prepare(&entry.scan_pins, &scratch, &entry.proof)
                {
                    self.harvest_commit(&mut scratch, module, Some(&entry.scan_pins));
                }
                continue;
            }
            #[cfg(test)]
            {
                self.learn.owned_learn_stage_attempts_for_test = self
                    .learn
                    .owned_learn_stage_attempts_for_test
                    .saturating_add(1);
            }
            let (loader_exe, loader_unknown_reason) =
                self.name_owned_learn_proof(&entry.proof, &[], None, Some(&entry.pin));
            self.stage_deferred_owned_learn_proof(
                &mut scratch,
                &entry,
                loader_exe,
                loader_unknown_reason,
                key,
            );
        }
    }

    pub(in crate::discovery::engine) fn service_learned_files_inner(&mut self, pin_budget: usize) {
        if self.module_only_active() {
            return;
        }
        const TALLY_PIDS_PER_FILE: usize = 1024;
        let mut staged_this_tick = 0usize;
        let pending = std::mem::take(&mut self.learn.pending_learned);
        for candidate in pending {
            if self.learn.learned_notes.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
                self.refuse_learned_candidate(candidate);
                continue;
            }
            if staged_this_tick >= pin_budget {
                self.learn.pending_learned.push(candidate);
                continue;
            }
            self.stage_learned_candidate(candidate);
            staged_this_tick += 1;
        }
        loop {
            let msg = match self.learn.learned_rx.as_ref() {
                Some(rx) => rx.try_recv(),
                None => return,
            };
            let msg = match msg {
                Ok(msg) => msg,
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.learn.learned_rx = None;
                    if self.learn.learned_close_expected {
                        // Orderly shutdown: the drain was joined, so
                        // its sender closing is terminal, not death.
                        // Queued messages were delivered first (mpsc
                        // order); real tail loss rides lost_tail.
                        return;
                    }
                    // The drain died unexpectedly: learning stops here.
                    // The channel is dropped so this fires once, and
                    // the loss funnels into the overflow aggregate
                    // (row dedupes). The drain's `other` counter names
                    // the source for the next `learned_event_loss`.
                    if let Some(learner) = self.learn.file_learner.as_ref() {
                        learner.note_other_loss();
                    }
                    self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                    self.mark_partial(
                        crate::render::LEARNED_SKIP_SUBJECT,
                        crate::report_reasons::LEARNED_OVERFLOW_REASON,
                    );
                    return;
                }
            };
            match msg {
                crate::fanotify::LearnMsg::Load { stamp, pid } => {
                    self.carried.look_again(pid);
                    if self.learned_is_settled(stamp) {
                        self.learn.note_opener(stamp.numbers(), pid);
                        continue;
                    }
                    // Bounded bookkeeping: tallies for unstaged files
                    // cap out; the candidate still stages with at
                    // least its own first load counted.
                    let numbers = stamp.numbers();
                    if !self.learn.learned_load_tally.contains_key(&numbers)
                        && self.learn.learned_load_tally.len() >= 128
                    {
                        continue;
                    }
                    let tally = self.learn.learned_load_tally.entry(numbers).or_default();
                    if tally.len() < TALLY_PIDS_PER_FILE {
                        tally.insert(pid);
                    }
                }
                crate::fanotify::LearnMsg::Unavailable => {
                    // A live drain sent this: startup marks are active
                    // (the drain runs), so learning is partly —
                    // never totally — unavailable. The drain sends it
                    // both for filesystems no pass ever marked and
                    // when a periodic re-mark pass is still pending
                    // or cannot start (coverage unproven, not
                    // unmarked); the reason covers both. Only the
                    // never-started shapes file the unavailable row.
                    self.mark_partial(
                        crate::render::LEARNED_SKIP_SUBJECT,
                        crate::report_reasons::LEARNED_UNMARKED_REASON,
                    );
                }
                crate::fanotify::LearnMsg::QueueOverflow => {
                    self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                    self.mark_partial(
                        crate::render::LEARNED_SKIP_SUBJECT,
                        crate::report_reasons::LEARNED_OVERFLOW_REASON,
                    );
                }
                crate::fanotify::LearnMsg::ProofGap { reason } => {
                    // One fixed-name gap row per cause, plus the
                    // aggregate count: a settled proof that stayed
                    // unproven names what it could not establish.
                    self.learn.learned_proof_gaps = self.learn.learned_proof_gaps.saturating_add(1);
                    let cause = match reason {
                        p11scope_manifest::identity::ProofGapReason::PastRetention => {
                            crate::report_reasons::LEARNED_PROOF_PAST_RETENTION_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::ScatteredDoubt => {
                            crate::report_reasons::LEARNED_PROOF_SCATTERED_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::WitnessFault => {
                            crate::report_reasons::LEARNED_PROOF_WITNESS_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::Refused(_) => {
                            crate::report_reasons::LEARNED_PROOF_REFUSED_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::HashBudgetExhausted => {
                            crate::report_reasons::LEARNED_PROOF_BUDGET_REASON
                        }
                    };
                    self.mark_partial(crate::render::LEARNED_SKIP_SUBJECT, cause);
                }
                crate::fanotify::LearnMsg::Candidate(mut candidate) => {
                    candidate.kernel = candidate.kernel.or_else(|| ask(&candidate.file));
                    if self.learned_is_settled(candidate.opened_as()) {
                        continue;
                    }
                    // Asked before any limit, so that a file the operator does
                    // not want takes no room and leaves no gap. The files that
                    // a scan or a stopped process found were asked there.
                    if self.learned_is_left_out(&candidate) {
                        self.learn
                            .learned_load_tally
                            .remove(&candidate.stamp.numbers());
                        self.note_learned_settled(candidate.opened_as());
                        continue;
                    }
                    // No spelling pre-check here: a file the witness or
                    // the operator staged first still gains the loader
                    // note (post-pin classification below), and a
                    // replaced file shares only the spelling. Each
                    // file pins at most once (settled above).
                    if self.learn.learned_notes.len()
                        >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
                    {
                        self.refuse_learned_candidate(candidate);
                        continue;
                    }
                    if staged_this_tick >= pin_budget {
                        self.requeue_learned_candidate(candidate);
                        continue;
                    }
                    self.stage_learned_candidate(candidate);
                    staged_this_tick += 1;
                }
            }
        }
    }

    /// Reserved owner for run-persistent learned tables (E1): never
    /// allocated either, and distinct from the probationary
    /// sentinel. Learned tables file their bind claims and their
    /// pin aliases under it, so no view retirement ever drops them;
    /// every live candidate rebinds them as scan inputs. No
    /// `ProcessView` ever carries this ID, and no engine path may
    /// open, retain, refresh or retire it.
    pub(crate) const RUN_LEARNED_VIEW_ID: ProcessViewId = ProcessViewId::RUN_LEARNED;
}
