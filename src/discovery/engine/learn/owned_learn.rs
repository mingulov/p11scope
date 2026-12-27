//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/engine/learn.rs

use super::*;

impl Engine {
    /// Owned run-tree file learning (E1): stage scan-proven provider
    /// files as run-persistent attach roots. Callers prove files two
    /// ways: the watch's synchronous scans (members the frames never
    /// admitted) and the live apply path before its generation check
    /// (a short-lived mapper that exits after its scan proved the
    /// file). Either way attach by file identity then covers every
    /// later mapper, while the proving mapper's own unobserved calls
    /// keep their honest descendant gap. Each file stages at most once
    /// per run (settled identities and pending candidates are
    /// skipped); the shared learned machinery below pins, classifies,
    /// caps, gaps and attaches exactly like a fanotify-learned file,
    /// including the fixed first-use gap row and the loader note.
    /// The proof's decoded tables harvest beside the file
    /// ([`Self::harvest_run_learned_tables`]): file staging and
    /// table harvest are independent, so tables persist even when
    /// the file already staged (or was refused) through another
    /// path. No-op outside owned `run` captures on their cgroup scope.
    ///
    /// INV-2 pacing: naming (pidfd polls, fdinfo reads, exe readlink)
    /// and file staging (held duplicate, stat, eventual close) are the
    /// I/O-bearing steps here, so each apply attempts at most one
    /// [`GRAPH_STRIDE`] of proofs, and every naming happens here under
    /// a credit — producers build proofs unnamed and exit before any
    /// naming outside owned runs. Proofs from committed rows that
    /// pace out regenerate on the next apply, and the start offset
    /// rotates past the proofs this apply attempted, so a
    /// persistently unstageable head cannot starve the tail. Proofs
    /// whose rows cannot regenerate (watch proofs from transient
    /// scans, newcomer proofs from rows that may never commit) wait
    /// in `owned_learn_deferred` with stable custody; a later drain
    /// names and stages them under credit without another scan.
    /// Proofs whose exact (file digest, scan identity) key already
    /// staged, settled, or refused skip the duplicate/stat before
    /// either check while their tables still harvest, so a repeat
    /// apply over an already-settled carrier performs no file
    /// operation at all.
    /// Test-only shorthand for [`Self::learn_owned_proofs_with_views`]
    /// with no newcomer or watch views (pre-named proofs stage without
    /// further naming). Production callers pass their proving views.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn learn_owned_proofs(
        &mut self,
        pins: &mut PinnedObjects,
        proofs: &[OwnedLearnProof],
    ) {
        self.learn_owned_proofs_with_views(pins, proofs, &[], None);
    }

    /// [`Self::learn_owned_proofs`] with the proving views producers
    /// hold: `extra_views` carries newcomer views not yet committed
    /// (apply path), and `watch_view` carries the synchronously
    /// scanned member (watch path). Unnamed proofs name through these
    /// under a stride credit; paced-out proofs whose rows cannot
    /// regenerate (watch proofs, newcomer proofs) queue into
    /// `owned_learn_deferred` with stable custody, while paced-out
    /// proofs from committed rows drop and regenerate.
    pub(in crate::discovery::engine) fn learn_owned_proofs_with_views(
        &mut self,
        pins: &mut PinnedObjects,
        proofs: &[OwnedLearnProof],
        extra_views: &[&ProcessView],
        watch_view: Option<&ProcessView>,
    ) {
        if self.owned_run.child_pid().is_none()
            || !matches!(self.inputs.scope(), Scope::Cgroup { .. })
        {
            return;
        }
        // Drain the backlog first (FIFO, under the same stride):
        // each entry names through its stashed pin and stages from
        // its stashed proving pins, or harvests and drops when
        // already terminal. The drain store only receives aliases
        // (harvest target); files and staged keys always resolve in
        // the stashed proving namespace, never in the draining
        // call's foreign ids. Entries left past the stride stay
        // queued for the next apply.
        let mut attempted_this_apply: usize = 0;
        while attempted_this_apply < GRAPH_STRIDE {
            let Some(front) = self.learn.owned_learn_deferred.front() else {
                break;
            };
            // Direct-child proofs from a retained prover need no
            // learning (its scan-owned slots persist): judged from
            // the defer-time snapshots, never from the recyclable
            // numeric id. A newcomer owned-child proof (uncommitted
            // at defer) stages under credit below instead: its rows
            // may never commit, so skipping would lose it silently.
            // Defense-in-depth: the consumer only defers proofs
            // whose proving view is already gone (committed rows
            // regenerate instead), so production snapshots always
            // read unretained and this arm never fires there; it
            // stays so a future retained prover can never skip
            // silently (pinned by the retained twin).
            // Every pop below consumes one stride unit, skips
            // included: popping drops the entry's proving pin and
            // stashed files, so an uncharged skip arm closes fds
            // outside INV-2. Entries past the stride stay queued.
            if front.is_direct_child && front.proving_retained {
                self.learn.owned_learn_deferred.pop_front();
                attempted_this_apply = attempted_this_apply.saturating_add(1);
                continue;
            }
            // The stash must hold the proven file: an entry that
            // does not refuses loudly instead of staging a foreign
            // file or vanishing silently.
            if front.scan_pins.file_for(front.proof.object).is_none() {
                self.learn.owned_learn_deferred.pop_front();
                attempted_this_apply = attempted_this_apply.saturating_add(1);
                self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof named no proving file; it was refused",
                );
                continue;
            }
            let key = owned_learn_key(&front.scan_pins, &front.proof);
            if key
                .as_ref()
                .is_some_and(|key| self.learn.owned_learned_staged.contains(key))
            {
                let front = self
                    .learn
                    .owned_learn_deferred
                    .pop_front()
                    .expect("peeked above");
                attempted_this_apply = attempted_this_apply.saturating_add(1);
                if let Some(module) = self.harvest_prepare(&front.scan_pins, pins, &front.proof) {
                    self.harvest_commit(pins, module, Some(&front.scan_pins));
                }
                continue;
            }
            let deferred = self
                .learn
                .owned_learn_deferred
                .pop_front()
                .expect("peeked above");
            attempted_this_apply = attempted_this_apply.saturating_add(1);
            #[cfg(test)]
            {
                self.learn.owned_learn_stage_attempts_for_test = self
                    .learn
                    .owned_learn_stage_attempts_for_test
                    .saturating_add(1);
            }
            let (loader_exe, loader_unknown_reason) = self.name_owned_learn_proof(
                &deferred.proof,
                extra_views,
                None,
                Some(&deferred.pin),
            );
            self.stage_deferred_owned_learn_proof(
                pins,
                &deferred,
                loader_exe,
                loader_unknown_reason,
                key,
            );
        }
        // Bounded rotation: start where the last apply stopped (modulo
        // the current list). Attempts consume the stride whether or not
        // they reach a file — INV-2 bounds attempts, not just successes —
        // and failures never mark terminally, so without rotation a full
        // stride of unstageable head proofs (stable order) would starve
        // every later proof on every apply.
        let total = proofs.len();
        let start = if total == 0 {
            0
        } else {
            (self.learn.owned_learn_cursor as usize) % total
        };
        let mut new_attempted: usize = 0;
        for proof in proofs.iter().cycle().skip(start).take(total) {
            // The direct child's own files need no learning: its view
            // spans the run, so its scan-owned slots never retire
            // mid-run, and staging them would file a first-use gap for
            // calls the scan already observes. Learning is for
            // transient descendants only.
            if self.owned_run_view(proof.view) {
                continue;
            }
            let key = owned_learn_key(pins, proof);
            if key
                .as_ref()
                .is_some_and(|key| self.learn.owned_learned_staged.contains(key))
            {
                // Exact identity learned before: the tables still
                // harvest (aliases exist, the union converges), but no
                // held file is duplicated, statted, or closed again.
                self.harvest_run_learned_tables(&mut *pins, proof);
                continue;
            }
            if attempted_this_apply >= GRAPH_STRIDE {
                // Paced past the stride (after the backlog drain
                // above). Committed rows (live or carried) regenerate
                // next apply, so their proofs drop; newcomer rows may
                // never commit (a stale, refused or failed apply
                // publishes nothing), so a proof the committed set
                // cannot rebuild queues with stable custody — or
                // refuses loudly when the queue is full or its
                // proving view is already gone.
                if proof.view == Self::CARRIED_VIEW_ID
                    || self
                        .view_table
                        .views()
                        .iter()
                        .any(|view| view.id() == proof.view)
                {
                    continue;
                }
                if let Some(view) = watch_view {
                    self.defer_owned_learn_proof(proof, view, pins);
                } else if let Some(view) = extra_views
                    .iter()
                    .find(|view| view.id() == proof.view)
                    .copied()
                {
                    self.defer_owned_learn_proof(proof, view, pins);
                } else {
                    self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                    self.mark_partial(
                        crate::render::LEARNED_SKIP_SUBJECT,
                        "an owned run learning proof paced out after its proving view is gone; it was refused",
                    );
                }
                continue;
            }
            attempted_this_apply = attempted_this_apply.saturating_add(1);
            new_attempted = new_attempted.saturating_add(1);
            #[cfg(test)]
            {
                self.learn.owned_learn_stage_attempts_for_test = self
                    .learn
                    .owned_learn_stage_attempts_for_test
                    .saturating_add(1);
            }
            let (loader_exe, loader_unknown_reason) =
                self.name_owned_learn_proof(proof, extra_views, watch_view, None);
            let known = self.view_table.views().iter();
            let mut known = known.chain(extra_views.iter().copied());
            let view = watch_view.or_else(|| known.find(|view| view.id() == proof.view));
            let brought_by = view.and_then(|view| Some((view.pid(), view.start_time()?)));
            // Fresh proofs attempt against live views: retention is
            // judged now (deferred proofs carry their defer-time
            // snapshot instead).
            let proving_retained = self
                .view_table
                .views()
                .iter()
                .any(|view| view.id() == proof.view);
            self.stage_owned_learn_proof(
                pins,
                proof,
                loader_exe,
                loader_unknown_reason,
                key,
                proving_retained,
                brought_by,
            );
        }
        self.learn.owned_learn_cursor = self
            .learn
            .owned_learn_cursor
            .wrapping_add(new_attempted as u64);
    }

    /// Names one owned-learn proof under its proving pidfd (INV-2: the
    /// caller holds a stride credit for this attempt). Pre-named proofs
    /// (CARRIED's finite unknown, tests) pass through untouched with no
    /// naming call. Unnamed proofs name through `stashed_pin` (backlog
    /// drain), `watch_view` (watch path, pidfd still held), or a lookup
    /// of `proof.view` in committed then extra views (apply path); a
    /// view that is gone resolves to the finite unknown without
    /// touching a bare pid.
    pub(in crate::discovery::engine) fn name_owned_learn_proof(
        &mut self,
        proof: &OwnedLearnProof,
        extra_views: &[&ProcessView],
        watch_view: Option<&ProcessView>,
        stashed_pin: Option<&std::sync::Arc<crate::process::PidPin>>,
    ) -> (Option<String>, Option<&'static str>) {
        if proof.loader_exe.is_some() || proof.loader_unknown_reason.is_some() {
            return (proof.loader_exe.clone(), proof.loader_unknown_reason);
        }
        #[cfg(test)]
        {
            self.learn.owned_learn_naming_for_test =
                self.learn.owned_learn_naming_for_test.saturating_add(1);
        }
        if let Some(pin) = stashed_pin {
            return match pin.pidfd() {
                Ok(pidfd) => crate::fanotify::loader_exe_for_pidfd(pidfd),
                Err(_) => (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON)),
            };
        }
        if let Some(view) = watch_view {
            return loader_name_for_proving_view(view);
        }
        if let Some(view) = self
            .view_table
            .views()
            .iter()
            .find(|view| view.id() == proof.view)
        {
            return loader_name_for_proving_view(view);
        }
        if let Some(view) = extra_views
            .iter()
            .find(|view| view.id() == proof.view)
            .copied()
        {
            return loader_name_for_proving_view(view);
        }
        (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON))
    }

    /// Queues one paced-out proof whose rows cannot regenerate (F4)
    /// with stable custody: the proving view's pin plus the proving
    /// scan's proof-scoped pins, extracted from `source_pins` while
    /// they still match. Refuses loudly with counted loss when the
    /// backlog is full or when the proof names no proving file here.
    /// Proofs from committed rows never reach here (their rows
    /// regenerate next apply).
    pub(in crate::discovery::engine) fn defer_owned_learn_proof(
        &mut self,
        proof: &OwnedLearnProof,
        view: &ProcessView,
        source_pins: &PinnedObjects,
    ) {
        if self.learn.owned_learn_deferred.len() >= OWNED_LEARN_DEFERRED_CAP {
            self.learn.learned_cap_skipped = self.learn.learned_cap_skipped.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "owned run learning deferred backlog is full; one proof refused",
            );
            return;
        }
        let Some(stash) = source_pins.extract_proof_pins(proof.object, &proof.module) else {
            self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "an owned run learning proof named no proving file; it was refused",
            );
            return;
        };
        // Snapshot the proving generation's owned-child-ness and
        // retention from the live view: the numeric id may recycle
        // before the drain, and the drain must judge the proving
        // generation, never the id's current holder.
        let proving_retained = self
            .view_table
            .views()
            .iter()
            .any(|known| known.id() == view.id());
        let is_direct_child = self
            .owned_run
            .child_pid()
            .is_some_and(|owned| view.pid() == owned);
        self.learn
            .owned_learn_deferred
            .push_back(DeferredOwnedLearn {
                proof: proof.clone(),
                pin: view.retained_pin_arc().clone(),
                scan_pins: std::rc::Rc::new(stash),
                is_direct_child,
                proving_retained,
            });
    }

    /// Stages one attempted fresh owned-learn proof: harvests its
    /// tables, then duplicates, stats and files (or refuses) its
    /// provider file exactly like a fanotify-learned file. The caller
    /// holds the stride credit and supplies the charged loader
    /// naming; the file resolves in the caller's pins (fresh proofs
    /// share their call's namespace).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn stage_owned_learn_proof(
        &mut self,
        pins: &mut PinnedObjects,
        proof: &OwnedLearnProof,
        loader_exe: Option<String>,
        loader_unknown_reason: Option<&'static str>,
        key: Option<OwnedLearnedKey>,
        proving_retained: bool,
        brought_by: Option<(u32, u64)>,
    ) {
        self.harvest_run_learned_tables(&mut *pins, proof);
        let Some(file) = pins.file_for(proof.object) else {
            return;
        };
        #[cfg(test)]
        {
            self.learn.owned_learn_file_probes_for_test = self
                .learn
                .owned_learn_file_probes_for_test
                .saturating_add(1);
        }
        // Fresh proofs regenerate next apply, so a duplicate/stat
        // failure here is a silent retry, never loss.
        let _ = self.stage_learned_file(
            &file,
            &proof.path,
            loader_exe,
            loader_unknown_reason,
            key,
            proving_retained,
            brought_by,
        );
    }

    /// Stages one drained deferred owned-learn proof: its tables
    /// harvest from the stashed proving pins and its file stages
    /// from the stashed handle, with aliases joining the drain
    /// target (the draining apply's candidate, or scratch at capture
    /// end). The caller holds the stride credit (or the capture-end
    /// flush) and supplies the charged loader naming.
    pub(in crate::discovery::engine) fn stage_deferred_owned_learn_proof(
        &mut self,
        target: &mut PinnedObjects,
        entry: &DeferredOwnedLearn,
        loader_exe: Option<String>,
        loader_unknown_reason: Option<&'static str>,
        key: Option<OwnedLearnedKey>,
    ) {
        let prepared = self.harvest_prepare(&entry.scan_pins, target, &entry.proof);
        let Some(file) = entry.scan_pins.file_for(entry.proof.object) else {
            // Unreachable via the drain (unresolvable entries refuse
            // before their attempt): hand-built states still settle
            // loudly, never silently, after whatever tables prepared
            // above.
            self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "a deferred owned-learn proof named no proving file; it was refused",
            );
            return;
        };
        #[cfg(test)]
        {
            self.learn.owned_learn_file_probes_for_test = self
                .learn
                .owned_learn_file_probes_for_test
                .saturating_add(1);
        }
        // A popped proof cannot regenerate: a duplicate/stat
        // failure refuses loudly with counted loss and a named gap
        // instead of vanishing silently. The prepared tables still
        // commit below (file and tables are independent outcomes, as
        // on the refused-generation path).
        match self.stage_learned_file(
            &file,
            &entry.proof.path,
            loader_exe,
            loader_unknown_reason,
            key,
            entry.proving_retained,
            entry.pin.start_time().map(|start| (entry.pin.pid(), start)),
        ) {
            LearnedStageOutcome::Terminal => {}
            LearnedStageOutcome::CloneFailed => {
                self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof's file could not be duplicated; it was refused",
                );
            }
            LearnedStageOutcome::StatFailed => {
                self.learn.learned_event_loss = self.learn.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof's file metadata could not be read; it was refused",
                );
            }
        }
        if let Some(module) = prepared {
            self.harvest_commit(target, module, Some(&entry.scan_pins));
        }
    }

    /// Files one attempted proof's held provider file: duplicates,
    /// stats and files (or refuses) it exactly like a
    /// fanotify-learned file. Shared by fresh staging (held file
    /// from the caller's pins) and deferred staging (held file from
    /// the stashed proving pins).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::discovery::engine) fn stage_learned_file(
        &mut self,
        file: &std::fs::File,
        display_path: &str,
        loader_exe: Option<String>,
        loader_unknown_reason: Option<&'static str>,
        key: Option<OwnedLearnedKey>,
        proving_retained: bool,
        brought_by: Option<(u32, u64)>,
    ) -> LearnedStageOutcome {
        #[cfg(test)]
        if self.learn.fail_learned_stage_clone_for_test {
            return LearnedStageOutcome::CloneFailed;
        }
        let Ok(held) = file.try_clone() else {
            return LearnedStageOutcome::CloneFailed;
        };
        #[cfg(test)]
        if self.learn.fail_learned_stage_stat_for_test {
            return LearnedStageOutcome::StatFailed;
        }
        let Ok(meta) = held.metadata() else {
            return LearnedStageOutcome::StatFailed;
        };
        let stamp = scopekit_identity::Stamp::of(&meta);
        if self.learned_is_known(stamp) {
            // Terminal through another path (or an earlier proof
            // this apply): remember the exact key so later
            // applies skip before the duplicate/stat.
            self.note_owned_learned_staged(key);
            return LearnedStageOutcome::Terminal;
        }
        // The loader name arrives charged (named under the proving
        // view's pidfd by the caller): staging never re-resolves a
        // bare pid, so a recycled pid is never named. The proving
        // view's retention travels too: a retained prover's
        // scan-owned slots persist, so its staging owes no
        // first-use gap when the key is scan-covered.
        let learned = crate::fanotify::LearnedCandidate {
            file: held,
            stamp,
            display_path: display_path.to_owned(),
            changed_copy: false,
            brought_by,
            loader_exe,
            loader_pid: None,
            loader_unknown_reason,
            run_learned: true,
            proving_retained,
        };
        if self.learn.pending_learned.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            self.refuse_learned_candidate(learned);
        } else {
            self.learn.pending_learned.push(learned);
        }
        // Terminal either way (refusal settles the identity):
        // later applies skip before the duplicate/stat.
        self.note_owned_learned_staged(key);
        LearnedStageOutcome::Terminal
    }
}
