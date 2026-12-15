//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

impl Engine {
    /// Extensive-mode static-hint split, present only when armed. Like
    /// the gap counter it never moves calls or attribution; unlike it,
    /// the split is `None` (key omitted) unless armed.
    /// Provider files the fanotify drain staged for attachment
    /// (informational: the first-run gap row carries the verdict).
    pub(crate) fn learned_staged_files(&self) -> u64 {
        self.learned_staged_files
    }
    /// Learning loss: queue overflows, lost tails, drain deaths.
    pub(crate) fn learned_event_loss(&self) -> u64 {
        self.learned_event_loss
    }
    /// Learned candidates refused by the per-capture file cap.
    pub(crate) fn learned_cap_skipped(&self) -> u64 {
        self.learned_cap_skipped
    }
    /// Settled proofs that stayed unproven (informational: the
    /// fixed-name gap row carries the verdict, never this count).
    pub(crate) fn learned_proof_gaps(&self) -> u64 {
        self.learned_proof_gaps
    }
    /// Reserved-owner aliases refused past the 32-entry alias budget.
    /// Test-only: the harvest path names refusals on the diagnostics
    /// channel in product.
    #[cfg(test)]
    pub(crate) fn run_learned_alias_refused(&self) -> u64 {
        self.run_learned_alias_refused
    }
    /// Consume the learned-staging (or owned incomplete-rescan)
    /// expedited-frame hint (scheduling only, never admission authority).
    pub(crate) fn take_learned_frame(&mut self) -> bool {
        std::mem::take(&mut self.learned_frame_owed)
    }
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
        if !matches!(self.scope, Scope::System) {
            return;
        }
        if self.file_learner.is_some() {
            return;
        }
        // Operator off switch: learning stays off, named as its own
        // gap (never a silent absence), and ordinary discovery runs.
        if crate::fanotify::file_learning_disabled_from_env() {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_DISABLED_REASON,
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
                crate::render::LEARNED_MOUNT_NAMESPACE_REASON,
            );
        }
        match crate::fanotify::FileLearner::start() {
            Ok((learner, rx)) => {
                self.file_learner = Some(learner);
                self.learned_rx = Some(rx);
            }
            Err(absent) => {
                // Unavailable learning is a counted named gap, never
                // silent and never fatal: ordinary discovery continues.
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    crate::render::LEARNED_UNAVAILABLE_REASON,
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
        let Some(learner) = self.file_learner.as_mut() else {
            return;
        };
        if let Err(absent) = learner.begin_drain() {
            self.file_learner = None;
            self.learned_rx = None;
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_UNAVAILABLE_REASON,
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
    pub(super) fn publish_terminal_learned_records(&mut self) {
        if self.learned_notes.is_empty() {
            return;
        }
        let planned: BTreeSet<ObjectKey> = self
            .plan
            .modules
            .iter()
            .filter_map(|module| self.pinned.summary(module.object).map(|pin| pin.key))
            .collect();
        let planned_ids: Vec<PinnedObjectId> = self
            .plan
            .modules
            .iter()
            .map(|module| module.object)
            .collect();
        let mut next_id = self
            .plan
            .modules
            .iter()
            .map(|module| module.id.0)
            .chain(self.discovery.modules.iter().map(|module| module.id.0))
            .max()
            .map(|max| max.saturating_add(1))
            .unwrap_or(0);
        for (key, note) in &self.learned_notes {
            // A row already carrying this file's note ends the matter
            // (its note came from this same map); this also covers a
            // stale rendering the id-based fold below would miss.
            if self.discovery.modules.iter().any(|module| {
                module.dev == (key.device.major, key.device.minor)
                    && module.ino == key.inode
                    && module.first_loaded_by.is_some()
            }) {
                continue;
            }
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
                self.pinned.resolve_exact_note_target(*key, &planned_ids)
            } else {
                self.pinned.resolve_split_note_target(*key, &planned_ids)
            };
            if let Some(target) = target {
                let mut folded = false;
                if let Some(module) = self
                    .plan
                    .modules
                    .iter()
                    .find(|module| module.object == target)
                    && let Some(row) = self
                        .discovery
                        .modules
                        .iter_mut()
                        .find(|row| row.id == module.id)
                {
                    if row.first_loaded_by.is_none() {
                        row.first_loaded_by = Some(note.clone());
                    }
                    folded = true;
                }
                if folded {
                    continue;
                }
            }
            // Fallback: identity-owner representation without
            // canonical-key equality. Detailed pins render their path
            // and digest; ambiguous or unpinned keys render a minimal
            // row that names only the key and the note, never invented
            // details. Every arm publishes with its named gap.
            let (path, sha256, build_id, reason) = match self.pinned.note_representation(*key) {
                NoteRepresentation::Detailed(pin) => (
                    pin.path.to_string(),
                    Some(pin.sha256.to_string()),
                    pin.build_id.map(str::to_string),
                    crate::render::LEARNED_UNJOINED_REASON,
                ),
                NoteRepresentation::Ambiguous => (
                    crate::render::UNKNOWN_MODULE_PATH.to_string(),
                    None,
                    None,
                    crate::render::LEARNED_NOTE_AMBIGUOUS_REASON,
                ),
                NoteRepresentation::Unpinned => (
                    crate::render::UNKNOWN_MODULE_PATH.to_string(),
                    None,
                    None,
                    crate::render::LEARNED_NOTE_UNPINNED_REASON,
                ),
            };
            let gap = Skipped {
                subject: crate::render::LEARNED_SKIP_SUBJECT.to_string(),
                reason: reason.to_string(),
            };
            let id = plan::ModuleId(next_id);
            next_id = next_id.saturating_add(1);
            self.discovery.modules.push(render::DiscoveredModule {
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
            });
            // Mirror at top level, deduplicated: module skips must
            // appear in top-level evidence, and one shared row names
            // the loss no matter how many records cite it.
            if !self
                .plan
                .skipped
                .iter()
                .any(|filed| filed.subject == gap.subject && filed.reason == gap.reason)
            {
                self.plan.skipped.push(gap);
            }
        }
    }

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
    pub(super) fn learn_owned_proofs(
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
    pub(super) fn learn_owned_proofs_with_views(
        &mut self,
        pins: &mut PinnedObjects,
        proofs: &[OwnedLearnProof],
        extra_views: &[&ProcessView],
        watch_view: Option<&ProcessView>,
    ) {
        if self.owned_run_pid.is_none() || !matches!(self.scope, Scope::Cgroup { .. }) {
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
            let Some(front) = self.owned_learn_deferred.front() else {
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
                self.owned_learn_deferred.pop_front();
                attempted_this_apply = attempted_this_apply.saturating_add(1);
                continue;
            }
            // The stash must hold the proven file: an entry that
            // does not refuses loudly instead of staging a foreign
            // file or vanishing silently.
            if front.scan_pins.file_for(front.proof.object).is_none() {
                self.owned_learn_deferred.pop_front();
                attempted_this_apply = attempted_this_apply.saturating_add(1);
                self.learned_event_loss = self.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof named no proving file; it was refused",
                );
                continue;
            }
            let key = owned_learn_key(&front.scan_pins, &front.proof);
            if key
                .as_ref()
                .is_some_and(|key| self.owned_learned_staged.contains(key))
            {
                let front = self.owned_learn_deferred.pop_front().expect("peeked above");
                attempted_this_apply = attempted_this_apply.saturating_add(1);
                if let Some(module) = self.harvest_prepare(&front.scan_pins, pins, &front.proof) {
                    self.harvest_commit(pins, module, Some(&front.scan_pins));
                }
                continue;
            }
            let deferred = self.owned_learn_deferred.pop_front().expect("peeked above");
            attempted_this_apply = attempted_this_apply.saturating_add(1);
            #[cfg(test)]
            {
                self.owned_learn_stage_attempts_for_test =
                    self.owned_learn_stage_attempts_for_test.saturating_add(1);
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
            (self.owned_learn_cursor as usize) % total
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
                .is_some_and(|key| self.owned_learned_staged.contains(key))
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
                    || self.views.iter().any(|view| view.id() == proof.view)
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
                    self.learned_event_loss = self.learned_event_loss.saturating_add(1);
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
                self.owned_learn_stage_attempts_for_test =
                    self.owned_learn_stage_attempts_for_test.saturating_add(1);
            }
            let (loader_exe, loader_unknown_reason) =
                self.name_owned_learn_proof(proof, extra_views, watch_view, None);
            // Fresh proofs attempt against live views: retention is
            // judged now (deferred proofs carry their defer-time
            // snapshot instead).
            let proving_retained = self.views.iter().any(|view| view.id() == proof.view);
            self.stage_owned_learn_proof(
                pins,
                proof,
                loader_exe,
                loader_unknown_reason,
                key,
                proving_retained,
            );
        }
        self.owned_learn_cursor = self.owned_learn_cursor.wrapping_add(new_attempted as u64);
    }

    /// Names one owned-learn proof under its proving pidfd (INV-2: the
    /// caller holds a stride credit for this attempt). Pre-named proofs
    /// (CARRIED's finite unknown, tests) pass through untouched with no
    /// naming call. Unnamed proofs name through `stashed_pin` (backlog
    /// drain), `watch_view` (watch path, pidfd still held), or a lookup
    /// of `proof.view` in committed then extra views (apply path); a
    /// view that is gone resolves to the finite unknown without
    /// touching a bare pid.
    pub(super) fn name_owned_learn_proof(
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
            self.owned_learn_naming_for_test = self.owned_learn_naming_for_test.saturating_add(1);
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
        if let Some(view) = self.views.iter().find(|view| view.id() == proof.view) {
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
    pub(super) fn defer_owned_learn_proof(
        &mut self,
        proof: &OwnedLearnProof,
        view: &ProcessView,
        source_pins: &PinnedObjects,
    ) {
        if self.owned_learn_deferred.len() >= OWNED_LEARN_DEFERRED_CAP {
            self.learned_cap_skipped = self.learned_cap_skipped.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "owned run learning deferred backlog is full; one proof refused",
            );
            return;
        }
        let Some(stash) = source_pins.extract_proof_pins(proof.object, &proof.module) else {
            self.learned_event_loss = self.learned_event_loss.saturating_add(1);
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
        let proving_retained = self.views.iter().any(|known| known.id() == view.id());
        let is_direct_child = self.owned_run_pid.is_some_and(|owned| view.pid() == owned);
        self.owned_learn_deferred.push_back(DeferredOwnedLearn {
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
    pub(super) fn stage_owned_learn_proof(
        &mut self,
        pins: &mut PinnedObjects,
        proof: &OwnedLearnProof,
        loader_exe: Option<String>,
        loader_unknown_reason: Option<&'static str>,
        key: Option<OwnedLearnedKey>,
        proving_retained: bool,
    ) {
        self.harvest_run_learned_tables(&mut *pins, proof);
        let Some(file) = pins.file_for(proof.object) else {
            return;
        };
        #[cfg(test)]
        {
            self.owned_learn_file_probes_for_test =
                self.owned_learn_file_probes_for_test.saturating_add(1);
        }
        // Fresh proofs regenerate next apply, so a duplicate/stat
        // failure here is a silent retry, never loss.
        let _ = self.stage_learned_file(
            file,
            &proof.path,
            loader_exe,
            loader_unknown_reason,
            key,
            proving_retained,
        );
    }

    /// Stages one drained deferred owned-learn proof: its tables
    /// harvest from the stashed proving pins and its file stages
    /// from the stashed handle, with aliases joining the drain
    /// target (the draining apply's candidate, or scratch at capture
    /// end). The caller holds the stride credit (or the capture-end
    /// flush) and supplies the charged loader naming.
    pub(super) fn stage_deferred_owned_learn_proof(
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
            self.learned_event_loss = self.learned_event_loss.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "a deferred owned-learn proof named no proving file; it was refused",
            );
            return;
        };
        #[cfg(test)]
        {
            self.owned_learn_file_probes_for_test =
                self.owned_learn_file_probes_for_test.saturating_add(1);
        }
        // A popped proof cannot regenerate: a duplicate/stat
        // failure refuses loudly with counted loss and a named gap
        // instead of vanishing silently. The prepared tables still
        // commit below (file and tables are independent outcomes, as
        // on the refused-generation path).
        match self.stage_learned_file(
            file,
            &entry.proof.path,
            loader_exe,
            loader_unknown_reason,
            key,
            entry.proving_retained,
        ) {
            LearnedStageOutcome::Terminal => {}
            LearnedStageOutcome::CloneFailed => {
                self.learned_event_loss = self.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof's file could not be duplicated; it was refused",
                );
            }
            LearnedStageOutcome::StatFailed => {
                self.learned_event_loss = self.learned_event_loss.saturating_add(1);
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
    pub(super) fn stage_learned_file(
        &mut self,
        file: &std::fs::File,
        display_path: &str,
        loader_exe: Option<String>,
        loader_unknown_reason: Option<&'static str>,
        key: Option<OwnedLearnedKey>,
        proving_retained: bool,
    ) -> LearnedStageOutcome {
        use std::os::unix::fs::MetadataExt as _;
        #[cfg(test)]
        if self.fail_learned_stage_clone_for_test {
            return LearnedStageOutcome::CloneFailed;
        }
        let Ok(held) = file.try_clone() else {
            return LearnedStageOutcome::CloneFailed;
        };
        #[cfg(test)]
        if self.fail_learned_stage_stat_for_test {
            return LearnedStageOutcome::StatFailed;
        }
        let Ok(meta) = held.metadata() else {
            return LearnedStageOutcome::StatFailed;
        };
        let identity = (meta.dev(), meta.ino());
        if self.learned_settled.contains(&identity)
            || self
                .pending_learned
                .iter()
                .any(|queued| (queued.dev, queued.ino) == identity)
        {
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
            dev: identity.0,
            ino: identity.1,
            display_path: display_path.to_owned(),
            loader_exe,
            loader_pid: None,
            loader_unknown_reason,
            run_learned: true,
            proving_retained,
        };
        if self.pending_learned.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            self.refuse_learned_candidate(learned);
        } else {
            self.pending_learned.push(learned);
        }
        // Terminal either way (refusal settles the identity):
        // later applies skip before the duplicate/stat.
        self.note_owned_learned_staged(key);
        LearnedStageOutcome::Terminal
    }

    /// Remembers one owned-run proof's exact key as staged, settled,
    /// or refused. Bounded like [`Self::note_learned_settled`]: past
    /// the cap new keys are not retained and fall back to the
    /// stat-then-settled path under the per-apply stride. `None`
    /// (unhashed proof) records nothing: the next proof attempts
    /// again instead of consulting a proof-less key.
    pub(super) fn note_owned_learned_staged(&mut self, key: Option<OwnedLearnedKey>) {
        const OWNED_LEARNED_KEYS_CAP: usize = 8192;
        let Some(key) = key else {
            return;
        };
        if self.owned_learned_staged.len() < OWNED_LEARNED_KEYS_CAP
            || self.owned_learned_staged.contains(&key)
        {
            self.owned_learned_staged.insert(key);
        }
    }

    /// Whether absorbing `incoming` could still serve `module`'s
    /// harvest: some module raw (its own file or an entry dependency)
    /// the incoming pins resolve but the committed set lacks, or a
    /// rejection the committed set has not recorded yet. An identical
    /// re-proof brings neither (its missing raw resolves nowhere and
    /// its rejections already merged), so the harvest skips the
    /// whole-store absorb then; a later fuller proof still absorbs.
    pub(super) fn harvest_absorb_would_serve(
        committed: &PinnedObjects,
        incoming: &PinnedObjects,
        module: &ScannedModule,
    ) -> bool {
        if !incoming.newly_rejected_keys(committed).is_empty() {
            return true;
        }
        std::iter::once((module.key, module.path.as_str()))
            .chain(
                module
                    .tables
                    .iter()
                    .flat_map(|table| &table.entries)
                    .map(|entry| (entry.object, entry.object_path.as_str())),
            )
            .any(|(key, path)| {
                incoming.id_for_raw_identity(module, key, path).is_some()
                    && committed.id_for_raw_identity(module, key, path).is_none()
            })
    }

    /// Persists one proof's decoded tables and interfaces as
    /// run-persistent scan inputs ([`Self::run_learned_modules`]).
    /// Without this, a transient prover teaches the run its file
    /// only: a getter-only provider (hidden symbols, nothing to
    /// pre-arm) then attaches its three getters and stays blind to
    /// every table call. Harvested tables bind in every live
    /// candidate exactly like frame-scan tables, so later mappers'
    /// calls attach without waiting for frame admission.
    ///
    /// The proving view may already have exited (or never be
    /// admitted), so the stored module is re-owned by the reserved
    /// [`Self::RUN_LEARNED_VIEW_ID`]: no retirement ever drops it,
    /// and same-file proofs from later provers union into it. The
    /// proof's pins join the committed set first (absorb merges by
    /// identity, so the later file staging and live applies resolve
    /// the same objects), then the module's own file raw and entry
    /// raws alias under the reserved owner: the learned entry keeps
    /// its own bindable pins across proving-view retire and reuse,
    /// instead of borrowing the transient view's rows. Proofs whose
    /// raws already alias there union tables only, without
    /// re-absorbing. A proof from a new generation of the file
    /// (same union key, new digest) refuses loudly with the finite
    /// replaced-file row instead of unioning: an older generation's
    /// tables are never reused for a new generation. Tables without
    /// a file offset never persist: generation-local addresses are
    /// no cross-process identity, so only file-anchored tables join
    /// the store (dangling interfaces unlink); a proof left with
    /// neither tables nor interfaces refuses loudly through the
    /// finite unbound row. Bounded by the
    /// learned-file cap as a second 32-entry budget beside the file
    /// store: past it the tables refuse loudly through their own
    /// finite cap row, counted in the same `learned_cap_skipped` as
    /// the files. A harvest that changes the store owes the
    /// expedited frame and the learned apply, so members the
    /// first-map stop holds resume with table probes attached
    /// instead of at their bound.
    pub(super) fn harvest_run_learned_tables(
        &mut self,
        pins: &mut PinnedObjects,
        proof: &OwnedLearnProof,
    ) {
        // Fresh proofs share their call's namespace: source and
        // target are one store. Deferred proofs split them (stashed
        // proving pins as source, the draining store as target) via
        // prepare/commit directly.
        if let Some(module) = self.harvest_prepare(pins, pins, proof) {
            self.harvest_commit(pins, module, None);
        }
    }

    /// Checks one proof's decoded tables for the run-persistent union
    /// and merges its proving pins: the generation check reads the
    /// proving `source` store (never the draining call's foreign
    /// ids), and a pin gap under the reserved owner absorbs the
    /// source and aliases there. Returns the normalized module for
    /// [`Self::harvest_commit`], or `None` when the tables refuse
    /// (empty, replaced generation, past the table cap).
    pub(super) fn harvest_prepare(
        &mut self,
        source: &PinnedObjects,
        target: &PinnedObjects,
        proof: &OwnedLearnProof,
    ) -> Option<ScannedModule> {
        if proof.module.tables.is_empty() && proof.module.interfaces.is_empty() {
            return None;
        }
        // File-generation check: the union below keys on
        // (mount namespace, key, path) with no digest, so a proof
        // from a NEW generation of the file (same key after an
        // in-place rewrite or inode reuse) would union its tables
        // into the older generation's stored module and bind them
        // against the older generation's pins. Both digests present
        // and different means the file was replaced: refuse the
        // incoming tables loudly with the finite replaced-file
        // reason (no schema change) and keep the stored module
        // intact. A missing digest proves no change (production
        // pins always carry one), so only a proven mismatch refuses.
        // The committed side is the run's learned state, owned under
        // the reserved run-learned view — not the new prover's view,
        // which never committed. Query as the alias owner so the
        // per-view proof fence resolves the learned digest.
        let mut learned_query = proof.module.clone();
        learned_query.view = Self::RUN_LEARNED_VIEW_ID;
        // The first harvest of a module has no committed pin to
        // compare with, so run-learned refusal protects re-harvests
        // only; the first sight always applies.
        let generation_changed = source
            .summary(proof.object)
            .map(|summary| summary.sha256)
            .filter(|digest| !digest.is_empty())
            .zip(
                self.pinned
                    .id_for_raw_identity(&learned_query, learned_query.key, &learned_query.path)
                    .and_then(|id| self.pinned.summary(id))
                    .map(|summary| summary.sha256)
                    .filter(|digest| !digest.is_empty()),
            )
            .is_some_and(|(incoming, committed)| incoming != committed);
        if generation_changed {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_REPLACED_DELETED_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {} refused: a new file generation replaced the learned one",
                    proof.path
                );
            }
            return None;
        }
        // Target-identity check: the draining target may map the
        // proof's raw observation to a different physical file than
        // the stash proves (same maps key and path, different
        // digest). Aliasing there would bind the old proof's tables
        // against the target's different file, so the tables refuse
        // loudly with a named gap (the file itself still stages
        // below, as on the replaced-generation path) and nothing
        // unions. Fresh proofs compare the store with itself and
        // never refuse here.
        if target.proving_pins_conflict(source, &proof.module) {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                "a deferred harvest conflicted with the draining store's different file at the same raw observation; its tables were refused",
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {} refused: the draining store holds a different file at the same raw observation",
                    proof.path
                );
            }
            return None;
        }
        let mut module = proof.module.clone();
        module.view = Self::RUN_LEARNED_VIEW_ID;
        // Stable-identity filter: a table without a file offset is
        // generation-local (heap-resident with no object-relative
        // location), so persisting its ordinal mapping as
        // run-persistent cross-process authority would misattribute
        // later processes' calls — and distinct runtime tables would
        // collapse once their addresses normalize to zero below.
        // Only file-anchored tables persist; interfaces left
        // dangling unlink, like a cap-dropped table in
        // `truncate_module_tables_to_cap`. A proof left with neither
        // tables nor interfaces refuses loudly through the finite
        // unbound row: its tables' calls go unobserved while the
        // file's own staging is unaffected.
        let mut kept_tables = Vec::with_capacity(module.tables.len());
        let mut index_map: Vec<Option<usize>> = Vec::with_capacity(module.tables.len());
        let mut heap_dropped = 0u64;
        for table in module.tables.drain(..) {
            if table.file_offset.is_some() {
                index_map.push(Some(kept_tables.len()));
                kept_tables.push(table);
            } else {
                index_map.push(None);
                heap_dropped = heap_dropped.saturating_add(1);
            }
        }
        module.tables = kept_tables;
        for interface in &mut module.interfaces {
            interface.table = interface
                .table
                .and_then(|index| index_map.get(index).copied().flatten());
        }
        if heap_dropped > 0 {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_TABLE_UNBOUND_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {}: {} heap-resident table{} without a stable identity refused (file staging unaffected)",
                    proof.path,
                    heap_dropped,
                    if heap_dropped == 1 { "" } else { "s" },
                );
            }
        }
        if module.tables.is_empty() && module.interfaces.is_empty() {
            return None;
        }
        // Generation-local addresses never identify a persistent
        // table: consecutive provers map the same tables at
        // different addresses (ASLR), so the raw address would
        // defeat the union below and stack a copy per prover. The
        // file offset is the stable identity (attach, merge and
        // render read only it); the address normalizes to zero.
        for table in &mut module.tables {
            table.address = 0;
        }
        // Mirrors `merge_scanned_module`'s push decision exactly
        // (first 5-tuple match wins; a decoder-ABI mismatch against
        // it files beside, never into), so the cap below holds
        // without exceptions.
        let will_push = match self.run_learned_modules.iter().find(|known| {
            known.view == module.view
                && known.mount_namespace == module.mount_namespace
                && known.key == module.key
                && known.path == module.path
                && known.pre_copy_up == module.pre_copy_up
        }) {
            None => true,
            Some(existing) => matches!(
                (existing.decoder_abi, module.decoder_abi),
                (Some(known), Some(incoming)) if known != incoming
            ),
        };
        if will_push
            && self.run_learned_modules.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
        {
            self.learned_cap_skipped = self.learned_cap_skipped.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_TABLE_CAP_REASON,
            );
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: run-learned tables for {} refused: past the learned table cap",
                    proof.path
                );
            }
            return None;
        }
        // Charge the harvest below (absorb, alias, union and compare
        // ride on the proof's decoded size): one unit per table,
        // entry and interface plus one for the call, so run learning
        // debits the capture work budget instead of absorbing proofs
        // uncharged. Only a harvest that reaches this point pays:
        // the loud refusals above debit nothing. Advisory: the
        // verdicts below never change on a trip.
        let units = proof
            .module
            .tables
            .iter()
            .map(|table| table.entries.len() as u64)
            .fold(1u64, |total, entries| total.saturating_add(entries))
            .saturating_add(proof.module.tables.len() as u64)
            .saturating_add(proof.module.interfaces.len() as u64);
        self.budget.charge(units);
        // Absorb the proving scan's pins while the module has a pin
        // gap under the reserved owner, then alias its raws there:
        // the candidate bind below resolves module and entry objects
        // through the committed set, and the reserved aliases keep
        // them bindable after the proving view retires or its id is
        // reused. The absorb runs only while the incoming pins still
        // serve this harvest (see `harvest_absorb_would_serve`): an
        // identical re-proof of an unaliasable module skips the
        // whole-store absorb instead of re-running it per proof. A
        // second 32-entry budget beside the file store bounds the
        // reserved aliases; past it the tail refuses, counted in
        // `run_learned_alias_refused` and diagnosed, while the tables
        // still persist and bind through the committed identities.
        // The absorb merges by identity and both alias calls are
        // idempotent, so a later fuller proof still contributes its
        // dependencies without stacking claims.
        if !self
            .pinned
            .module_aliased_under(&module, Self::RUN_LEARNED_VIEW_ID)
        {
            if Self::harvest_absorb_would_serve(&self.pinned, source, &module) {
                let absorbed = self.pinned.absorb(source.clone());
                attribution::note_all(&absorbed);
                for skip in absorbed {
                    if !self.counters.object_skips.contains(&skip) {
                        self.counters.object_skips.push(skip);
                    }
                }
            }
            let allowance = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
                .saturating_sub(self.pinned.owned_raw_count_under(Self::RUN_LEARNED_VIEW_ID));
            let refused = self.pinned.alias_scanned_module_under_capped(
                &module,
                Self::RUN_LEARNED_VIEW_ID,
                allowance,
            );
            if refused > 0 {
                self.run_learned_alias_refused = self
                    .run_learned_alias_refused
                    .saturating_add(u64::try_from(refused).unwrap_or(u64::MAX));
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: run-learned tables for {}: {} reserved alias{} past the 32-entry budget refused (tables still persist)",
                        proof.path,
                        refused,
                        if refused == 1 { "" } else { "es" },
                    );
                }
            }
        }
        Some(module)
    }

    /// Unions one prepared module into the run-persistent store and
    /// files its aliases into the harvest `target` (the draining
    /// apply's candidate, or scratch at capture end). The apply path
    /// harvests after the candidate cloned committed pins, and the
    /// commit installs that clone: without the target aliases the
    /// commit drops the harvest and the next gap tick unbinds the
    /// run-learned modules and retires every slot. A deferred
    /// `remap_source` (always `Some` off the fresh path) absorbs
    /// into the target before aliasing, since the target never saw
    /// the proving entries; the alias call itself is idempotent, so
    /// a target that already holds the aliases from its clone gains
    /// nothing.
    pub(super) fn harvest_commit(
        &mut self,
        target: &mut PinnedObjects,
        module: ScannedModule,
        remap_source: Option<&PinnedObjects>,
    ) {
        match remap_source {
            // Fresh proofs share their call's namespace: the target
            // already holds the proving entries, so alias only. The
            // 32-entry budget binds per store; the refusal count
            // rides the prepare call, so the mirror discards its own.
            None => {
                let allowance = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
                    .saturating_sub(target.owned_raw_count_under(Self::RUN_LEARNED_VIEW_ID));
                let _ = target.alias_scanned_module_under_capped(
                    &module,
                    Self::RUN_LEARNED_VIEW_ID,
                    allowance,
                );
            }
            // Deferred proofs split source (stashed proving pins)
            // and target (the draining store, cloned before the
            // drain absorbed): remap the proving entries into the
            // target first, or the alias below is a no-op and the
            // commit wipes the harvest while the union below keeps
            // unbindable tables.
            Some(source) => {
                // Remap sources are proof-pin stashes, never live
                // stores: absorbing a claim-carrying source stacks its
                // claims on every harvest (absorb extends without
                // dedup; a whole-store self-absorb doubles them). The
                // fresh path passes `None` above.
                debug_assert!(
                    !source.carries_ownership_claims(),
                    "deferred harvest remap source carries ownership claims"
                );
                if !target.module_aliased_under(&module, Self::RUN_LEARNED_VIEW_ID) {
                    let absorbed = target.absorb(source.clone());
                    attribution::note_all(&absorbed);
                    for skip in absorbed {
                        if !self.counters.object_skips.contains(&skip) {
                            self.counters.object_skips.push(skip);
                        }
                    }
                    let allowance = crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP
                        .saturating_sub(target.owned_raw_count_under(Self::RUN_LEARNED_VIEW_ID));
                    let _ = target.alias_scanned_module_under_capped(
                        &module,
                        Self::RUN_LEARNED_VIEW_ID,
                        allowance,
                    );
                }
            }
        }
        let before = self.run_learned_modules.clone();
        let drops_before = self.merge_tables_dropped;
        // Display shape for the diagnostics below (normalization
        // keeps the path and the table/interface counts, so this
        // matches the incoming proof exactly).
        let display_path = module.path.clone();
        let display_tables = module.tables.len();
        let display_interfaces = module.interfaces.len();
        // The harvest merges its own store field directly (a method
        // call would borrow all of `self` twice); the absorb below is
        // the same counting choke as `merge_tables_marked`.
        let overflow = merge_scanned_module(&mut self.run_learned_modules, module);
        self.absorb_merge_overflow(overflow);
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: run-learned tables for {}: {} tables {} interfaces (store {} modules)",
                display_path,
                display_tables,
                display_interfaces,
                self.run_learned_modules.len(),
            );
            let fresh_drops = self.merge_tables_dropped.saturating_sub(drops_before);
            if fresh_drops > 0 {
                eprintln!(
                    "p11scope: run-learned tables for {}: {} table{} past the per-module cap dropped ({} total)",
                    display_path,
                    fresh_drops,
                    if fresh_drops == 1 { "" } else { "s" },
                    self.merge_tables_dropped,
                );
            }
        }
        if self.run_learned_modules == before {
            return;
        }
        self.plan_rebuild_stable = false;
        self.learned_unapplied = true;
        self.learned_frame_owed = true;
        self.note_facts_mutated();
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
        self.learned_finalize = true;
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
        self.learned_close_expected = true;
        if let Some(mut learner) = self.file_learner.take() {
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
        self.learned_rx = None;
        if lost_tail {
            self.learned_event_loss = self.learned_event_loss.saturating_add(1);
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_OVERFLOW_REASON,
            );
        }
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
    pub(super) fn drain_owned_learn_backlog_at_shutdown(&mut self) {
        let mut scratch = PinnedObjects::empty();
        while let Some(entry) = self.owned_learn_deferred.pop_front() {
            // Same gate as the paced drain: only a retained
            // direct-child proof skips; a newcomer owned-child proof
            // stages before the flush. Defense-in-depth, as there:
            // production snapshots always read unretained.
            if entry.is_direct_child && entry.proving_retained {
                continue;
            }
            if entry.scan_pins.file_for(entry.proof.object).is_none() {
                self.learned_event_loss = self.learned_event_loss.saturating_add(1);
                self.mark_partial(
                    crate::render::LEARNED_SKIP_SUBJECT,
                    "a deferred owned-learn proof named no proving file at capture end; it was refused",
                );
                continue;
            }
            let key = owned_learn_key(&entry.scan_pins, &entry.proof);
            if key
                .as_ref()
                .is_some_and(|key| self.owned_learned_staged.contains(key))
            {
                if let Some(module) = self.harvest_prepare(&entry.scan_pins, &scratch, &entry.proof)
                {
                    self.harvest_commit(&mut scratch, module, Some(&entry.scan_pins));
                }
                continue;
            }
            #[cfg(test)]
            {
                self.owned_learn_stage_attempts_for_test =
                    self.owned_learn_stage_attempts_for_test.saturating_add(1);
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
    pub(super) fn service_learned_files_inner(&mut self, pin_budget: usize) {
        if self.module_only_active() {
            return;
        }
        const TALLY_PIDS_PER_FILE: usize = 1024;
        let mut staged_this_tick = 0usize;
        let pending = std::mem::take(&mut self.pending_learned);
        for candidate in pending {
            if self.learned_notes.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
                self.refuse_learned_candidate(candidate);
                continue;
            }
            if staged_this_tick >= pin_budget {
                self.pending_learned.push(candidate);
                continue;
            }
            self.stage_learned_candidate(candidate);
            staged_this_tick += 1;
        }
        loop {
            let msg = match self.learned_rx.as_ref() {
                Some(rx) => rx.try_recv(),
                None => return,
            };
            let msg = match msg {
                Ok(msg) => msg,
                Err(std::sync::mpsc::TryRecvError::Empty) => return,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.learned_rx = None;
                    if self.learned_close_expected {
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
                    if let Some(learner) = self.file_learner.as_ref() {
                        learner.note_other_loss();
                    }
                    self.learned_event_loss = self.learned_event_loss.saturating_add(1);
                    self.mark_partial(
                        crate::render::LEARNED_SKIP_SUBJECT,
                        crate::render::LEARNED_OVERFLOW_REASON,
                    );
                    return;
                }
            };
            match msg {
                crate::fanotify::LearnMsg::Load { dev, ino, pid } => {
                    if self.learned_settled.contains(&(dev, ino)) {
                        continue;
                    }
                    // Bounded bookkeeping: tallies for unstaged files
                    // cap out; the candidate still stages with at
                    // least its own first load counted.
                    if !self.learned_load_tally.contains_key(&(dev, ino))
                        && self.learned_load_tally.len() >= 128
                    {
                        continue;
                    }
                    let tally = self.learned_load_tally.entry((dev, ino)).or_default();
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
                        crate::render::LEARNED_UNMARKED_REASON,
                    );
                }
                crate::fanotify::LearnMsg::QueueOverflow => {
                    self.learned_event_loss = self.learned_event_loss.saturating_add(1);
                    self.mark_partial(
                        crate::render::LEARNED_SKIP_SUBJECT,
                        crate::render::LEARNED_OVERFLOW_REASON,
                    );
                }
                crate::fanotify::LearnMsg::ProofGap { reason } => {
                    // One fixed-name gap row per cause, plus the
                    // aggregate count: a settled proof that stayed
                    // unproven names what it could not establish.
                    self.learned_proof_gaps = self.learned_proof_gaps.saturating_add(1);
                    let cause = match reason {
                        p11scope_manifest::identity::ProofGapReason::PastRetention => {
                            crate::render::LEARNED_PROOF_PAST_RETENTION_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::ScatteredDoubt => {
                            crate::render::LEARNED_PROOF_SCATTERED_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::WitnessFault => {
                            crate::render::LEARNED_PROOF_WITNESS_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::Refused => {
                            crate::render::LEARNED_PROOF_REFUSED_REASON
                        }
                        p11scope_manifest::identity::ProofGapReason::HashBudgetExhausted => {
                            crate::render::LEARNED_PROOF_BUDGET_REASON
                        }
                    };
                    self.mark_partial(crate::render::LEARNED_SKIP_SUBJECT, cause);
                }
                crate::fanotify::LearnMsg::Candidate(candidate) => {
                    if self
                        .learned_settled
                        .contains(&(candidate.dev, candidate.ino))
                    {
                        continue;
                    }
                    // No spelling pre-check here: a file the witness or
                    // the operator staged first still gains the loader
                    // note (post-pin classification below), and a
                    // replaced file shares only the spelling. Each
                    // identity pins at most once (settled above).
                    if self.learned_notes.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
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

    /// Records one settled learned identity under a hard bound: past
    /// the cap the identity is not retained (a re-sent candidate then
    /// dedupes by pinned identity at staging, and a re-refused one
    /// re-files the deduped cap row), so bookkeeping never grows with
    /// the number of distinct files a storm opens.
    pub(super) fn note_learned_settled(&mut self, identity: (u64, u64)) {
        const LEARNED_SETTLED_CAP: usize = 8192;
        if self.learned_settled.len() < LEARNED_SETTLED_CAP
            || self.learned_settled.contains(&identity)
        {
            self.learned_settled.insert(identity);
        }
        // A settled wait is over: the retry pre-check below must not
        // treat a later staging of this identity as a deferral retry.
        self.learned_waited.remove(&identity);
        // A settled pin retry is over too: its count must not leak
        // into a later candidate for a recycled identity.
        self.learned_pin_retries.remove(&identity);
    }

    /// Re-queues one candidate into `pending_learned` under the staging
    /// bound: past the cap the candidate refuses loudly through the
    /// per-capture cap row instead of holding its fd in an unbounded
    /// queue. Fresh over-budget staging and table-deferral push-back
    /// share this one check, so the bound holds by construction.
    pub(super) fn requeue_learned_candidate(
        &mut self,
        candidate: crate::fanotify::LearnedCandidate,
    ) {
        if self.pending_learned.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            // Pending is bounded like staging: a provider storm refuses
            // loudly instead of holding fds without bound.
            self.refuse_learned_candidate(candidate);
        } else {
            self.pending_learned.push(candidate);
        }
    }

    /// Refuses one candidate against the per-capture file cap: settled
    /// so later loads drop, counted, and named by the aggregate cap row
    /// (marks dedupe, so the excess names itself once per capture).
    pub(super) fn refuse_learned_candidate(
        &mut self,
        candidate: crate::fanotify::LearnedCandidate,
    ) {
        self.note_learned_settled((candidate.dev, candidate.ino));
        self.member_stops
            .note_refused((candidate.dev, candidate.ino));
        self.learned_load_tally
            .remove(&(candidate.dev, candidate.ino));
        self.learned_cap_skipped = self.learned_cap_skipped.saturating_add(1);
        self.mark_partial(
            crate::render::LEARNED_SKIP_SUBJECT,
            crate::render::LEARNED_CAP_REASON,
        );
    }

    /// Whether the held candidate file is gone from the namespace:
    /// unlinked since its open (deleted, or replaced by a rename over
    /// its path), no longer the identity the drain proved, or not
    /// stat-able at all. The held descriptor is the authority, never
    /// the display spelling; doubt refuses (fail-closed).
    pub(super) fn learned_held_file_gone(candidate: &crate::fanotify::LearnedCandidate) -> bool {
        use std::os::unix::fs::MetadataExt as _;
        let gone = candidate
            .file
            .metadata()
            .map(|meta| {
                meta.nlink() == 0 || meta.dev() != candidate.dev || meta.ino() != candidate.ino
            })
            .unwrap_or(true);
        gone || Self::learned_held_dentry_unlinked(candidate)
    }

    /// Whether the dentry the candidate was opened through is
    /// unlinked: the link count cannot see this when another hard
    /// link keeps the inode alive (`nlink` stays positive after a
    /// rename over the opened pathname), but the held descriptor's
    /// `/proc/self/fd/N` link gains the kernel's ` (deleted)` suffix.
    /// A file genuinely named with that suffix stats back to the
    /// held identity at the stripped path and is not gone; the
    /// pathname stat only ever refuses, never pins.
    pub(super) fn learned_held_dentry_unlinked(
        candidate: &crate::fanotify::LearnedCandidate,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::MetadataExt as _;
        use std::os::unix::io::AsRawFd as _;
        let Ok(link) = std::fs::read_link(format!("/proc/self/fd/{}", candidate.file.as_raw_fd()))
        else {
            return true;
        };
        let Some(stripped) = link.as_os_str().as_bytes().strip_suffix(b" (deleted)") else {
            return false;
        };
        let stripped = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(stripped));
        std::fs::metadata(&stripped)
            .map(|meta| meta.dev() != candidate.dev || meta.ino() != candidate.ino)
            .unwrap_or(true)
    }

    /// Refuses a gone held file: settle so later loads drop, and file
    /// the finite replaced/deleted row instead of staging bytes no
    /// pathname names anymore.
    pub(super) fn refuse_learned_gone_file(&mut self, identity: (u64, u64), display_path: &str) {
        self.note_learned_settled(identity);
        self.member_stops.note_refused(identity);
        self.learned_load_tally.remove(&identity);
        self.mark_partial(
            crate::render::LEARNED_SKIP_SUBJECT,
            crate::render::LEARNED_REPLACED_DELETED_REASON,
        );
        if crate::run::capture_diagnostics_on() {
            eprintln!(
                "p11scope: learned provider {display_path} was replaced or deleted before staging; not learned"
            );
        }
    }

    /// Stages one drain-proved file: pins through the held fd (the
    /// `/proc/self/fd/N` open, never a pathname re-resolve), joins the
    /// pre-arm inputs and the committed pins exactly like a witness
    /// staging, records the loader note, files the first-run gap, and
    /// owes the expedited frame.
    pub(super) fn stage_learned_candidate(&mut self, candidate: crate::fanotify::LearnedCandidate) {
        use std::os::unix::io::AsRawFd;
        let identity = (candidate.dev, candidate.ino);
        if Self::learned_held_file_gone(&candidate) {
            self.refuse_learned_gone_file(identity, &candidate.display_path);
            return;
        }
        #[cfg(test)]
        if let Some(path) = self.learned_unlink_before_pin_for_test.take() {
            let _ = std::fs::remove_file(path);
        }
        // Retry pre-check before paying to re-prove: a candidate the
        // table already deferred waits again without proving while
        // the table stays full — prune-then-recheck (like `acquire`),
        // then requeue with no re-hash, no mountinfo re-read and no
        // new row (the first deferral filed the one wait row), so the
        // capture-wide I/O ceiling stands still across retries that
        // cannot share. A lendable resident row shares first; with
        // room the wait lifts and the candidate proves below. First
        // stagings always prove: the wait row comes from the prove
        // path, and a shareable file stages at once.
        if let Some(maps) = self.learned_waited.get(&identity).copied()
            && self.handle_table.learned_retry_waits(&maps)
        {
            self.requeue_learned_candidate(candidate);
            return;
        }
        // The candidate owns its fd for this whole call, so the pin
        // worker's `/proc/self/fd/N` open cannot dangle.
        let open =
            std::path::PathBuf::from(format!("/proc/self/fd/{}", candidate.file.as_raw_fd()));
        let prior_objects: usize = self
            .manifest_inputs
            .iter()
            .map(|input| input.pins.pinned().count())
            .sum::<usize>()
            .saturating_add(
                self.prearm_input
                    .iter()
                    .map(|input| input.pins.pinned().count())
                    .sum(),
            );
        let prior_bytes: u64 = self
            .manifest_inputs
            .iter()
            .map(|input| input.pins.pinned_object_bytes())
            .fold(0u64, |total, bytes| total.saturating_add(bytes))
            .saturating_add(
                self.prearm_input
                    .iter()
                    .map(|input| input.pins.pinned_object_bytes())
                    .fold(0u64, |total, bytes| total.saturating_add(bytes)),
            );
        let request = crate::discovery::identity::PrearmPinRequest::open_with_display(
            open,
            candidate.display_path.clone(),
            candidate.loader_pid,
        );
        // Pin-failure retries re-prove against a fresh per-pass budget
        // instead of the capture budget: a transient race under capture
        // pressure must still recover, and the re-proof must not spend
        // capture credit. The re-proof runs only two bounded operations
        // (the mountinfo re-read and the pin-time maps probe), so the
        // budget keeps the normal per-operation proof allowance with a
        // total derived from their joint worst case (64 MiB mountinfo
        // plus the probe's full 256 MiB per-operation range plus
        // lookahead margin): a retry re-proves from scratch with the
        // same per-operation range the initial pass used, never a
        // smaller fixed cap — any table the initial pin accepts the
        // retry also accepts, with room for EOF proof, and the shared
        // total never binds before the per-operation caps, so the
        // maps probe is never cut by the mountinfo spend; over-limit
        // tables refuse identically on both paths.
        // The budget dies with the attempt — no charge-back, like the
        // identify batch allowance, with each retry recorded on the
        // operator channel. First attempts keep the capture budget
        // (normal accounting).
        let retrying = self.learned_pin_retries.contains_key(&identity);
        let mut retry_budget;
        let budget = if retrying {
            retry_budget = CaptureWorkBudget::new(ScanLimits {
                per_object_bytes: crate::discovery::scan::PROOF_PER_OPERATION_IO_BYTES,
                total_bytes: crate::discovery::scan::LEARNED_RETRY_TOTAL_IO_BYTES,
            });
            &mut retry_budget
        } else {
            &mut self.budget
        };
        let mut pinning = match crate::discovery::identity::pin_prearm_requests_in_views_with_budget(
            std::slice::from_ref(&request),
            &[],
            None,
            prior_objects,
            prior_bytes,
            budget,
            Filing::Acquire(&mut self.handle_table, DeferredReason::Learned),
        ) {
            Ok(pinning) => pinning,
            Err(error) => {
                // Whole-budget refusal: settle so later loads drop, and
                // file the refusal loudly (the finite pre-arm reason,
                // never silent); the file stays learnable through
                // ordinary scans.
                let skip = Skipped {
                    subject: candidate.display_path.clone(),
                    reason: format!("prearm object unavailable: {}", error.problems().join("; ")),
                };
                attribution::note(&skip);
                // Name the stage on the verbose operator channel: the
                // public skip folds every internal detail into one
                // label, so without this line a host-cell cause is
                // unverifiable from its artifacts. No subject: the path
                // stays out of the channel, the stage plus reason names
                // the class.
                Self::note_learned_pin_line(format!(
                    "p11scope: learned pin filed ({}): {}",
                    crate::discovery::identity::learned_pin_stage(&skip.reason),
                    crate::render::escape_controls(&skip.reason)
                ));
                self.counters.object_skips.push(skip);
                self.note_learned_settled(identity);
                self.member_stops.note_refused(identity);
                self.learned_load_tally.remove(&identity);
                return;
            }
        };
        // Revalidate on the held fd after pinning, before anything is
        // absorbed or published: a deletion between the entry check
        // and the pin leaves the worker a stable already-unlinked
        // inode whose hash bracket passes, so only this second look
        // at the held descriptor can refuse it. The pinning result
        // is discarded whole.
        if Self::learned_held_file_gone(&candidate) {
            self.refuse_learned_gone_file(identity, &candidate.display_path);
            return;
        }
        // The skips file deduped by exact row (a retry re-filing the
        // same wait adds nothing): the wait predicate reads the batch
        // before the merge takes it.
        let learned_wait = pinning
            .skipped
            .iter()
            .any(|skip| skip.reason == crate::fd_budget::LIBRARY_HANDLE_BUDGET_REASON_LEARNED);
        if pinning.inputs.is_empty() {
            // A budget wait is not a refusal: the candidate stays
            // learnable and rides the next drain instead of settling.
            // The first deferral files its wait row through the merge
            // below. Past the pending bound the requeue refuses loudly
            // instead (never an unbounded queue, never a silent close).
            if learned_wait {
                self.note_object_skips(std::mem::take(&mut pinning.skipped));
                // Remember the filed maps key so retries requeue without
                // re-proving while the table stays full, and share a
                // lendable resident row first. Settle (or the pending
                // bound's loud refusal) clears the entry.
                let maps = crate::discovery::identity::learned_retry_maps_key(
                    &candidate.file,
                    candidate.dev,
                    candidate.ino,
                    &mut self.budget,
                );
                self.learned_waited.insert(identity, maps);
                self.requeue_learned_candidate(candidate);
                return;
            }
            // A file-changed pin is not yet a refusal: the file was
            // modified between the pre-hash pin and the post-hash
            // verification, so the hashed bytes are not the pinned
            // bytes. Requeue for a later tick without filing; the
            // retry re-proves the settled file and stages (silently,
            // if the scan won). Past the retry bound, past the
            // retry-map cap, or at the end-of-capture flush (no later
            // tick exists) the failure files as a persistent loss,
            // never silently. The discarded batch below is re-proved
            // on the retry, so a persistent failure re-files its own
            // row then. Capture exhaustion (any ceiling) files at once
            // below: the capture budget never renews, so retrying it
            // would only re-prove the same refusal with the same
            // exhausted budget. Any other refusal (an unparseable
            // file, an unnormalizable path, an I/O error) also files
            // at once: retrying it would only re-prove the same refusal.
            const LEARNED_PIN_RETRIES: u8 = 10;
            const LEARNED_PIN_RETRY_CAP: usize = 128;
            // Anchored to the full prearm file-changed phrase: the bare
            // "retry" substring also matches the terminal-wait tail
            // ("the run does not retry"), which must never trigger a retry.
            const LEARNED_PIN_RETRY_REASON: &str =
                "file changed while it was being identified - retry";
            let transient = pinning
                .skipped
                .iter()
                .any(|skip| skip.reason.contains(LEARNED_PIN_RETRY_REASON));
            let retries = self
                .learned_pin_retries
                .get(&identity)
                .copied()
                .unwrap_or(0);
            let retry = transient
                && !self.learned_finalize
                && retries < LEARNED_PIN_RETRIES
                && (self.learned_pin_retries.contains_key(&identity)
                    || self.learned_pin_retries.len() < LEARNED_PIN_RETRY_CAP);
            if retry {
                self.learned_pin_retries.insert(identity, retries + 1);
                // The transient race, requeued unfiled: name it so a
                // host cell that recovers still shows the race fired
                // (a silent staging leaves no other trace of it).
                if let Some(trigger) = pinning
                    .skipped
                    .iter()
                    .find(|skip| skip.reason.contains(LEARNED_PIN_RETRY_REASON))
                {
                    Self::note_learned_pin_line(format!(
                        "p11scope: learned pin requeued ({}): {}",
                        crate::discovery::identity::learned_pin_stage(&trigger.reason),
                        crate::render::escape_controls(&trigger.reason)
                    ));
                }
                drop(std::mem::take(&mut pinning.skipped));
                self.requeue_learned_candidate(candidate);
                return;
            }
            self.learned_pin_retries.remove(&identity);
            // Name each filed prearm refusal like the whole-budget arm
            // above; rows from other families keep their own channels.
            for skip in &pinning.skipped {
                if crate::discovery::identity::is_prearm_unavailable_reason(&skip.reason) {
                    Self::note_learned_pin_line(format!(
                        "p11scope: learned pin filed ({}): {}",
                        crate::discovery::identity::learned_pin_stage(&skip.reason),
                        crate::render::escape_controls(&skip.reason)
                    ));
                }
            }
            self.note_object_skips(std::mem::take(&mut pinning.skipped));
            self.note_learned_settled(identity);
            self.member_stops.note_refused(identity);
            self.learned_load_tally.remove(&identity);
            return;
        }
        self.note_object_skips(std::mem::take(&mut pinning.skipped));
        let loads = self
            .learned_load_tally
            .remove(&identity)
            .map(|tally| tally.len() as u64)
            .unwrap_or(0)
            .max(1);
        let note = render::FirstLoadedBy {
            exe: candidate.loader_exe.clone(),
            exe_unknown_reason: candidate.loader_unknown_reason,
            pre_attach_loads: loads,
        };
        // Classify each pinned input against the current sets, before
        // this staging joins them: a prearm duplicate (the witness or
        // the operator staged the same key and spelling first) keeps
        // its input and only gains the loader note; a scan-covered key
        // needs nothing at all (its calls are already observed, so a
        // first-run gap for it would mislead); only genuinely new keys
        // stage, count, and file the gap. A replaced file (same path,
        // new key) always stages as new.
        let scan_covered = self.pinned.sweep_match_keys();
        let mut fresh = 0usize;
        let mut row_owed = false;
        {
            let staged = self.prearm_input.get_or_insert_with(|| PrearmInput {
                pins: PinnedObjects::empty(),
                inputs: Vec::new(),
            });
            // Join the committed set too: live candidates clone it, so
            // without this join the pieces below never resolve outside
            // the initial build. Mirrors the witness staging join.
            let committed = pinning.pins.clone();
            let absorbed = staged.pins.absorb(pinning.pins);
            attribution::note_all(&absorbed);
            self.counters.object_skips.extend(absorbed);
            let joined = self.pinned.absorb(committed);
            attribution::note_all(&joined);
            self.counters.object_skips.extend(joined);
            for input in &pinning.inputs {
                // The staged identity's key, so a later key rejection
                // refuses the holds on it (attach impossible, never at the
                // bound). Recorded for every proved input, held or not.
                self.member_stops.note_staged_key(identity, input.key);
                // Dedupe by file identity (key), never by path spelling
                // for run-learned proofs: the operator's `--prearm-module`
                // spelling may differ lexically from the scan's display
                // spelling (symlink, `/lib` vs `/usr/lib`), but the same
                // file stages no second input. Fanotify keeps the exact
                // key-and-spelling match (its scan-covered backstop below
                // already saves the divergent-spelling case silently).
                let duplicate = staged.inputs.iter().any(|entry| {
                    entry.key == input.key && (candidate.run_learned || entry.path == input.path)
                });
                if duplicate {
                    // The witness or the operator staged this file first
                    // (same key; same spelling for fanotify, any spelling
                    // for run-learned): keep their input, and only add the
                    // loader note the drain observed.
                    self.learned_notes
                        .entry(input.key)
                        .or_insert_with(|| note.clone());
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: learned provider {} already staged; loader note added",
                            candidate.display_path
                        );
                    }
                    continue;
                }
                // Run-synthesized candidates (E1) stage despite transient
                // scan coverage: the proving mapper is a short-lived
                // descendant whose scan-owned slots retire with it, so
                // only the persistent piece covers later mappers. The
                // drain's exemption below assumes a stable mapper whose
                // calls stay observed; it still applies to fanotify
                // candidates.
                if !candidate.run_learned && scan_covered.contains_key(&input.key) {
                    if crate::run::capture_diagnostics_on() {
                        eprintln!(
                            "p11scope: learned provider {} already scan-covered; not staged",
                            candidate.display_path
                        );
                    }
                    continue;
                }
                staged.inputs.push(input.clone());
                self.learned_notes.insert(input.key, note.clone());
                fresh += 1;
                // A run-learned proof from a still-retained prover over a
                // scan-covered key stages silently: ordinary discovery
                // already observes this long-lived mapper's calls, so a
                // first-use gap row would mislead. Transient provers
                // (whose slots retire with them) and uncovered keys
                // still owe the row.
                // A file a run-member stop staged owes no row either:
                // its mapper is still stopped before its first call, and
                // the hold files the row itself if it ends unattached.
                if !(candidate.run_learned
                    && candidate.proving_retained
                    && scan_covered.contains_key(&input.key))
                    && !self.member_stops.stop_staged.contains(&identity)
                {
                    row_owed = true;
                }
            }
        }
        self.note_learned_settled(identity);
        if fresh == 0 {
            return;
        }
        // The first runs are a named, counted gap ("learned after first
        // use"), never silent: their calls ran before any probe watched
        // this file. One fixed row per capture (marks dedupe); the file
        // count rides in `learned_staged_files`, the per-file loads in
        // the module's `first_loaded_by`. No path, pid, or executable:
        // the render boundary passes only the finite row through.
        // Silently staged inputs (a retained prover's covered key) owe
        // no row: their calls were already observed.
        if row_owed {
            self.mark_partial(
                crate::render::LEARNED_SKIP_SUBJECT,
                crate::render::LEARNED_FIRST_RUN_REASON,
            );
        }
        self.learned_staged_files = self.learned_staged_files.saturating_add(fresh as u64);
        self.plan_rebuild_stable = false;
        self.learned_unapplied = true;
        self.learned_frame_owed = true;
        // A fresh staging proves a provider mapped in-tree right now:
        // members sitting out a rescan backoff and retained views
        // scanned before the load get a prompt table-proving scan,
        // or a fast mapped phase ends first and only the exports
        // attach. Owned-run scope only; the refresh queue bounds
        // the burst loudly, and backoff resumes after the prompt
        // round. No pid is trusted here (a recycled pid is never
        // named): every unproven member rescans, every retained
        // view refreshes.
        if self.owned_run_pid.is_some() && matches!(self.scope, Scope::Cgroup { .. }) {
            for entry in self.owned_watch_unproven.values_mut() {
                entry.unproductive = 0;
                entry.next_eligible_ns = 0;
            }
            let now_ns = crate::attach::monotonic_ns();
            let pids: Vec<u32> = self.views.iter().map(ProcessView::pid).collect();
            for pid in &pids {
                // Stop-when-full: past a provably full queue no further
                // prompt request can succeed, so each excess attempt
                // would only pay the refusal path (a queued-entry scan
                // plus /proc probes) and file an owed intent. The
                // ordinary refresh path still covers every view; the
                // prompt round is best-effort expedition only.
                if self.refresh_queue.len() >= MAX_PENDING_REFRESH {
                    break;
                }
                self.request_refresh(*pid, now_ns);
            }
            if crate::run::capture_diagnostics_on() {
                eprintln!(
                    "p11scope: learned provider {} stages {} files; {} watch members and {} views owe a prompt rescan",
                    candidate.display_path,
                    fresh,
                    self.owned_watch_unproven.len(),
                    pids.len(),
                );
            }
        }
        if crate::run::capture_diagnostics_on() {
            let loader = note
                .exe
                .as_deref()
                .or(note.exe_unknown_reason)
                .unwrap_or("unknown loader");
            eprintln!(
                "p11scope: learned provider {} (first loaded by {loader}): {loads} earlier loads missed; attached for later runs",
                candidate.display_path
            );
        }
    }

    /// Attaches a just-staged learned file without waiting for the
    /// next whole-scope inventory refresh: the pins already absorbed
    /// into the committed set at staging, so a candidate rebuilt from
    /// the current pins and modules (the loader-record shape) carries
    /// exactly the new pre-arm slots as its delta. Event-driven per
    /// file: a busy host's deferred frames can otherwise hold the
    /// refresh — and with it this attach — for tens of seconds while
    /// one-shot runs keep missing. Complex states (a global
    /// retirement in flight, a pause-owned batch) keep the ordinary
    /// refresh path; a failure likewise leaves the latch set for it.
    pub(crate) fn apply_learned_staging(&mut self, session: &mut dyn EngineSession) {
        if !self.learned_unapplied
            || self.module_only_active()
            || self.pending_global_retirement.is_some()
            || self.pause_owned_batch
            || self.continuity_deferred
        {
            return;
        }
        let applied = self.with_live_frame(|engine| {
            let candidate_pins = engine.pinned.clone();
            let raw_modules: Vec<_> = engine
                .modules
                .iter()
                .map(|module| module.scanned.clone())
                .collect();
            // No tick events here: committed carried views ride through
            // this rebuild and the choke denies them (spec §3). No
            // normalize runs here: the rebuild snapshots its riding
            // carriers itself.
            let candidate = engine.live_candidate_with_events(
                candidate_pins,
                raw_modules,
                Vec::new(),
                &BTreeSet::new(),
                &BTreeSet::new(),
                &BTreeSet::new(),
                None,
            )?;
            let mut additions_allowed = true;
            let outcome =
                engine.apply_candidate(session, candidate, &mut additions_allowed, false, &[])?;
            engine.record_apply_timing(&outcome);
            let mut pending_views = PendingViewRetirements::new();
            engine.queue_apply_outcome(&outcome, &mut pending_views);
            Ok(additions_allowed)
        });
        // An accepted apply cleared the latch itself; a preflight-refused
        // or deferred one returns `Ok` with nothing attached and leaves it.
        match applied {
            Ok(_) => {}
            Err(error) => {
                if crate::run::capture_diagnostics_on() {
                    eprintln!(
                        "p11scope: learned staging apply failed: {error}; the ordinary refresh retries"
                    );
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
    pub(crate) const RUN_LEARNED_VIEW_ID: ProcessViewId = ProcessViewId(u32::MAX - 1);
}

#[cfg(test)]
impl Engine {
    pub(crate) fn learned_staged_files_for_test(&self) -> u64 {
        self.learned_staged_files
    }
    pub(crate) fn learned_event_loss_for_test(&self) -> u64 {
        self.learned_event_loss
    }
    pub(crate) fn learned_cap_skipped_for_test(&self) -> u64 {
        self.learned_cap_skipped
    }
    pub(crate) fn learned_frame_owed_for_test(&self) -> bool {
        self.learned_frame_owed
    }

    /// Installs a scripted drain channel: the twins drive production
    /// staging without fanotify privilege.
    pub(crate) fn set_learned_rx_for_test(
        &mut self,
        rx: std::sync::mpsc::Receiver<crate::fanotify::LearnMsg>,
    ) {
        self.learned_rx = Some(rx);
    }
}

/// The already-staged key for one owned-learn proof: the proving
/// file's digest plus the raw observation (mount namespace, maps
/// key, path). See `owned_learned_staged`.
pub(super) type OwnedLearnedKey = (String, crate::process::MountNamespaceId, ObjectKey, String);

/// What one [`Engine::stage_learned_file`] call did: terminal
/// (staged, refused past the cap, or settled through another path —
/// the key is noted either way) or failed duplicating/statting the
/// held file (nothing noted, so a later proof re-attempts).
/// Deferred callers refuse a failure loudly (the popped proof cannot
/// regenerate); fresh proofs regenerate next apply, so their caller
/// ignores it.
pub(super) enum LearnedStageOutcome {
    Terminal,
    CloneFailed,
    StatFailed,
}

/// The already-staged key for one proof, resolved in the proof's own
/// source store (the draining call's pins for fresh proofs, the
/// stashed proving pins for deferred ones): the proving file's
/// digest plus the raw observation. Store-local numeric ids never
/// enter the key (see `owned_learned_staged`). `None` when the
/// proving file carries no digest: an empty digest proves nothing
/// (two generations of one locus would share one `""` key), so
/// unhashed proofs bypass the staged set in both directions and pay
/// one duplicate/stat per attempt under the stride instead of ever
/// false-skipping.
pub(super) fn owned_learn_key(
    source: &PinnedObjects,
    proof: &OwnedLearnProof,
) -> Option<OwnedLearnedKey> {
    let digest = source
        .summary(proof.object)
        .map(|summary| summary.sha256.to_string())
        .filter(|digest| !digest.is_empty())?;
    Some((
        digest,
        proof.module.mount_namespace,
        proof.module.key,
        proof.module.path.clone(),
    ))
}

/// One paced-out owned-learn proof held past its scan (F4): the proof
/// shell plus the proving view's retained pin (shared `Arc`, no FD
/// dup) plus the proving scan's proof-scoped pins (shared `Rc`, no
/// new FDs; the engine is tick-synchronous, so a thread-share type
/// would lie). The pin keeps the pidfd open, so a later drain names
/// the exact proving generation under credit even after the member
/// exits — a recycled pid is never named, and an exited loader
/// resolves to the finite unknown exactly as a live naming would.
/// The stashed pins keep the proven file, so the drain stages and
/// harvests from the proving namespace no matter which store the
/// draining call passes (scan-local ids never cross stores). The
/// proving view's owned-child-ness and retention are snapshotted at
/// defer time: the numeric view id may recycle before the drain, and
/// a recycled id must never drop the proof or silence its first-use
/// row. Bounded by [`OWNED_LEARN_DEFERRED_CAP`]; past it excess
/// proofs refuse loudly with counted loss instead of queueing.
pub(super) struct DeferredOwnedLearn {
    pub(super) proof: OwnedLearnProof,
    pub(super) pin: std::sync::Arc<crate::process::PidPin>,
    pub(super) scan_pins: std::rc::Rc<PinnedObjects>,
    pub(super) is_direct_child: bool,
    pub(super) proving_retained: bool,
}

/// How many paced-out watch proofs wait past their scan (two
/// strides of backlog). Each holds one shared pidfd pin against
/// the member's exit; past this the excess refuses loudly with
/// counted loss (never silent).
pub(super) const OWNED_LEARN_DEFERRED_CAP: usize = 128;

/// Names the loader behind a run-tree proof through the proving
/// view's pidfd: the exe link is read only while the pinned
/// generation provably still lives, so an exited-and-recycled pid
/// is never named. A pin without a pidfd (start-time fallback
/// custody) or an exited loader resolves to the finite unknown.
pub(super) fn loader_name_for_proving_view(
    view: &ProcessView,
) -> (Option<String>, Option<&'static str>) {
    match view.retained_pin().pidfd() {
        Ok(pidfd) => crate::fanotify::loader_exe_for_pidfd(pidfd),
        Err(_) => (None, Some(crate::fanotify::LOADER_EXE_UNREADABLE_REASON)),
    }
}

/// Exact-capacity string clone: capacity always equals length.
pub(super) fn exact_owned_string(source: &str) -> String {
    let mut owned = String::with_capacity(source.len());
    owned.push_str(source);
    owned
}

pub(super) fn skipped_out(s: &Skipped) -> render::SkippedOut {
    render::SkippedOut {
        name: s.subject.clone(),
        reason: s.reason.clone(),
    }
}

mod small_helpers;
#[cfg(test)]
mod test_support;
pub(super) use self::small_helpers::exact_owned_string;
