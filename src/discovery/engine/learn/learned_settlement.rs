//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine/learn.rs

use super::*;

impl Engine {
    /// Records one settled learned identity under a hard bound: past
    /// the cap the identity is not retained (a re-sent candidate then
    /// dedupes by pinned identity at staging, and a re-refused one
    /// re-files the deduped cap row), so bookkeeping never grows with
    /// the number of distinct files a storm opens.
    pub(in crate::discovery::engine) fn note_learned_settled(&mut self, identity: (u64, u64)) {
        const LEARNED_SETTLED_CAP: usize = 8192;
        if self.learn.learned_settled.len() < LEARNED_SETTLED_CAP
            || self.learn.learned_settled.contains(&identity)
        {
            self.learn.learned_settled.insert(identity);
        }
        // A settled wait is over: the retry pre-check below must not
        // treat a later staging of this identity as a deferral retry.
        self.learn.learned_waited.remove(&identity);
        // A settled pin retry is over too: its count must not leak
        // into a later candidate for a recycled identity.
        self.learn.learned_pin_retries.remove(&identity);
    }

    /// Re-queues one candidate into `pending_learned` under the staging
    /// bound: past the cap the candidate refuses loudly through the
    /// per-capture cap row instead of holding its fd in an unbounded
    /// queue. Fresh over-budget staging and table-deferral push-back
    /// share this one check, so the bound holds by construction.
    pub(in crate::discovery::engine) fn requeue_learned_candidate(
        &mut self,
        candidate: crate::fanotify::LearnedCandidate,
    ) {
        if self.learn.pending_learned.len() >= crate::fanotify::LEARNED_FILES_PER_CAPTURE_CAP {
            // Pending is bounded like staging: a provider storm refuses
            // loudly instead of holding fds without bound.
            self.refuse_learned_candidate(candidate);
        } else {
            self.learn.pending_learned.push(candidate);
        }
    }

    /// Refuses one candidate against the per-capture file cap: settled
    /// so later loads drop, counted, and named by the aggregate cap row
    /// (marks dedupe, so the excess names itself once per capture).
    pub(in crate::discovery::engine) fn refuse_learned_candidate(
        &mut self,
        candidate: crate::fanotify::LearnedCandidate,
    ) {
        self.note_learned_settled((candidate.dev, candidate.ino));
        self.member_stops
            .note_refused((candidate.dev, candidate.ino));
        self.learn
            .learned_load_tally
            .remove(&(candidate.dev, candidate.ino));
        self.learn.learned_cap_skipped = self.learn.learned_cap_skipped.saturating_add(1);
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
    pub(in crate::discovery::engine) fn learned_held_file_gone(
        candidate: &crate::fanotify::LearnedCandidate,
    ) -> bool {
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
    pub(in crate::discovery::engine) fn learned_held_dentry_unlinked(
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
    pub(in crate::discovery::engine) fn refuse_learned_gone_file(
        &mut self,
        identity: (u64, u64),
        display_path: &str,
    ) {
        self.note_learned_settled(identity);
        self.member_stops.note_refused(identity);
        self.learn.learned_load_tally.remove(&identity);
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
    pub(in crate::discovery::engine) fn stage_learned_candidate(
        &mut self,
        candidate: crate::fanotify::LearnedCandidate,
    ) {
        use std::os::unix::io::AsRawFd;
        let identity = (candidate.dev, candidate.ino);
        if Self::learned_held_file_gone(&candidate) {
            self.refuse_learned_gone_file(identity, &candidate.display_path);
            return;
        }
        #[cfg(test)]
        if let Some(path) = self.learn.learned_unlink_before_pin_for_test.take() {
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
        if let Some(maps) = self.learn.learned_waited.get(&identity).copied()
            && self.handles.table_mut().learned_retry_waits(&maps)
        {
            self.requeue_learned_candidate(candidate);
            return;
        }
        // The candidate owns its fd for this whole call, so the pin
        // worker's `/proc/self/fd/N` open cannot dangle.
        let open =
            std::path::PathBuf::from(format!("/proc/self/fd/{}", candidate.file.as_raw_fd()));
        let prior_objects: usize = self
            .inputs
            .manifest_inputs
            .iter()
            .map(|input| input.pins.pinned().count())
            .sum::<usize>()
            .saturating_add(
                self.inputs
                    .prearm_input
                    .iter()
                    .map(|input| input.pins.pinned().count())
                    .sum(),
            );
        let prior_bytes: u64 = self
            .inputs
            .manifest_inputs
            .iter()
            .map(|input| input.pins.pinned_object_bytes())
            .fold(0u64, |total, bytes| total.saturating_add(bytes))
            .saturating_add(
                self.inputs
                    .prearm_input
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
        let retrying = self.learn.learned_pin_retries.contains_key(&identity);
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
            Filing::Acquire(self.handles.table_mut(), DeferredReason::Learned),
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
                self.publish.append_skip(skip);
                self.note_learned_settled(identity);
                self.member_stops.note_refused(identity);
                self.learn.learned_load_tally.remove(&identity);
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
                self.learn.learned_waited.insert(identity, maps);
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
                .learn
                .learned_pin_retries
                .get(&identity)
                .copied()
                .unwrap_or(0);
            let retry = transient
                && !self.learn.learned_finalize
                && retries < LEARNED_PIN_RETRIES
                && (self.learn.learned_pin_retries.contains_key(&identity)
                    || self.learn.learned_pin_retries.len() < LEARNED_PIN_RETRY_CAP);
            if retry {
                self.learn.learned_pin_retries.insert(identity, retries + 1);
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
            self.learn.learned_pin_retries.remove(&identity);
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
            self.learn.learned_load_tally.remove(&identity);
            return;
        }
        self.note_object_skips(std::mem::take(&mut pinning.skipped));
        let loads = self
            .learn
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
        let scan_covered = self.publish.pinned().sweep_match_keys();
        let mut fresh = 0usize;
        let mut row_owed = false;
        {
            let staged = self.inputs.prearm_input.get_or_insert_with(|| PrearmInput {
                pins: PinnedObjects::empty(),
                inputs: Vec::new(),
            });
            // Join the committed set too: live candidates clone it, so
            // without this join the pieces below never resolve outside
            // the initial build. Mirrors the witness staging join.
            let committed = pinning.pins.clone();
            let absorbed = staged.pins.absorb(pinning.pins);
            attribution::note_all(&absorbed);
            for skip in absorbed {
                self.publish.append_skip(skip);
            }
            let joined = self.publish.absorb_pins(committed);
            attribution::note_all(&joined);
            for skip in joined {
                self.publish.append_skip(skip);
            }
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
                    self.learn
                        .learned_notes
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
                self.learn.learned_notes.insert(input.key, note.clone());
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
        self.learn.learned_staged_files =
            self.learn.learned_staged_files.saturating_add(fresh as u64);
        self.publish.note_plan_moved();
        self.learn.learned_unapplied = true;
        self.learn.learned_frame_owed = true;
        // A fresh staging proves a provider mapped in-tree right now:
        // members sitting out a rescan backoff and retained views
        // scanned before the load get a prompt table-proving scan,
        // or a fast mapped phase ends first and only the exports
        // attach. Owned-run scope only; the refresh queue bounds
        // the burst loudly, and backoff resumes after the prompt
        // round. No pid is trusted here (a recycled pid is never
        // named): every unproven member rescans, every retained
        // view refreshes.
        if self.owned_run.owned_run_pid.is_some()
            && matches!(self.inputs.scope, Scope::Cgroup { .. })
        {
            let watched = self.owned_watch.end_backoff();
            let now_ns = crate::attach::monotonic_ns();
            let pids: Vec<u32> = self.view_table.views.iter().map(ProcessView::pid).collect();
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
                    watched,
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
        if !self.learn.learned_unapplied
            || self.module_only_active()
            || self.retire.barrier_pending()
            || self.owned_run.pause_owned_batch
            || self.intake.continuity_deferred
        {
            return;
        }
        let applied = self.with_live_frame(|engine| {
            let candidate_pins = engine.publish.pinned().clone();
            let raw_modules: Vec<_> = engine
                .publish
                .modules()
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
}
