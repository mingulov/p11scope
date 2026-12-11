//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

pub(super) struct ClassicDriver<'a> {
    pub(super) coordinator: &'a mut InventoryCoordinator<OsProcessSource>,
    pub(super) inventory_scope: Option<InventoryScope>,
    pub(super) scope: InventoryRunScope,
    pub(super) cgroup: Option<CgroupDriverState>,
    pub(super) max_scan_pids: Option<usize>,
    pub(super) guard: UnavailableImageGuard,
    pub(super) deadline: Option<Instant>,
    /// The operator's `--attach-backend`: selected preparation honors
    /// the same backend selection as the manifest lane.
    pub(super) attach_backend: crate::attach::BackendSelection,
    /// D3d capture-owned identity state (`--system` only): shared with
    /// each collection job, read for the final document after the loop.
    pub(super) identity: Option<crate::inspect_system::IdentityShared>,
    /// The interactive dashboard's display (C5.3): it draws on the loop's
    /// service ticks and takes the pass warnings into its log tail.
    pub(super) display: Option<Display>,
    /// The optional attested Detailed lane: present when `--manifest`
    /// attested a subset. Ticks drive H0; commits finalize beside the
    /// physical evidence; the stop path owns its terminal sequence.
    pub(super) semantic: Option<crate::inventory_semantics::AttestedSemanticLane>,
    /// The run's attach scope for the deferred scan-seal lane
    /// start: `Scope::from(scope)` for PID/system runs, the run's
    /// `Scope::Cgroup` for cgroup runs (which `InventoryRunScope`
    /// cannot carry). The cgroup seal starts over this, so the
    /// lane's BPF membership gate matches the run.
    pub(super) seal_scope: Scope,
    /// DEMO-4 deferred scan seal: with `--key-operations` and no
    /// manifest, no subset exists before the first discovery pass,
    /// so the lane start retries after engine-changing passes until
    /// a scan-derived subset mints (then this clears). Never set
    /// when a manifest was given.
    pub(super) scan_seal_pending: bool,
    /// Deferred scan seal settle, per provider (see [`ScanSealSettle`]).
    pub(super) scan_seal_settle: ScanSealSettle,
    /// A lane batch is already staged ahead of the next commit: at most
    /// one ordinary collection quantum is owned at a time, so later
    /// ticks in the same pass stay quiet instead of backpressuring.
    pub(super) semantic_staged: bool,
    /// The seated lane's summary at its last hold or completion: a
    /// held or completed final lane leaves no seat, but the run
    /// still serves what was seated instead of the default. Each
    /// hold or completion overwrites it with its own lane; a seated
    /// lane always reads live.
    pub(super) seated_summary: Option<crate::inventory_semantics::SemanticCaptureSummary>,
    /// DR37 selected-lane lifecycle: the single-flight preparation
    /// worker service, polled every tick. Idle without promotion.
    pub(super) lifecycle: crate::inventory_promotion::lifecycle::SelectedLifecycleService,
    /// The native completion minter (DR37 A→B): polled for a wound-down
    /// domain's genuine disposal. `None` until the native lane lands
    /// it; without it, retiring domains hold (never forced).
    pub(super) completion_source:
        Option<Box<dyn crate::inventory_promotion::lifecycle::NativeCompletionSource>>,
    /// A proof-gated install handoff awaiting a free slot and a
    /// retired predecessor. Held across ticks; cancelled work is
    /// reclaimed into the service for genuine disposal, never dropped.
    pub(super) pending_install: Option<crate::inventory_promotion::lifecycle::PendingInstall>,
    /// The promotion that installed the live slot lane, for
    /// operator-cancel wind-down and genuine end confirmation.
    pub(super) installed_promotion: Option<InstalledPromotion>,
    /// A wound-down domain whose coordinator namespace still retires:
    /// its completion is polled every tick (a refused proof is
    /// retained for the retry) and the namespace retires before any
    /// held install runs.
    pub(super) retiring: Option<RetiringDomain>,
    /// The Joint finish driver (§8.3): `NotBegun` until a begin site
    /// begins a Joint lane's finish. Legacy lanes never leave it.
    pub(super) joint_finish: JointFinishDriver,
    /// A stop was already requested: the second stop escalates a
    /// begun-but-unfinished Joint finish to the typed exit instead of
    /// re-running the stop path.
    pub(super) stop_requested: bool,
    /// The operator-stop probe for pre-arm terminal cause (`stop` on the
    /// classic path, `ending` on the dashboard): sampled once at
    /// `on_stop_requested`, never re-read after retirement, so a Ctrl-C
    /// during detach cannot relabel a deadline end. `None` in tests that
    /// close watches directly.
    pub(super) prearm_stop_probe: Option<&'a dyn Fn() -> bool>,
    /// The frozen probe result from `on_stop_requested`: `Some(true)` is an
    /// operator stop (`Stop`), `Some(false)` a deadline/normal end
    /// (`ScopeEnd`), `None` when no probe was set (tests).
    pub(super) prearm_probe_stop: Option<bool>,
    /// The second operator signal probe: when it fires at the lane
    /// stop, a begun-but-unfinished Joint finish escalates to the
    /// typed exit instead of stepping on. `None` without a signal
    /// source.
    pub(super) second_signal: Option<&'a dyn Fn() -> bool>,
    /// The first Joint finish error, kept for the retained
    /// consumer's exit (§6.4): the abandon reason, the wound-down
    /// refusal, or the escalation note. Never overwritten by later
    /// best-effort work.
    pub(super) joint_first_error: Option<String>,
    /// The retained consumer owns this driver (§6.3): native service
    /// stops, ticks service only the display and the Joint finish,
    /// and no new work is admitted. Set by the suspension gate and
    /// by the consumer on retention; never cleared.
    pub(super) suspended: bool,
    /// A Joint commit is begun but unpublished (§6.1, §6.3): the
    /// retained finish step polls it instead of beginning.
    /// `poll_commit` sets it on begin and clears it on publication;
    /// tests pose it directly.
    pub(super) joint_commit_pending: bool,
    /// The first Joint tick-service refusal, kept instead of dropped:
    /// the machine owns its latch and retries, but the reason names
    /// the lane's stop if the lane later holds with no latched reason
    /// of its own. Never cleared; later refusals keep the first.
    pub(super) joint_tick_refusal: Option<crate::inventory_semantics::SemanticRefusal>,
    /// Storage-retryable commit refusals on the final lane's
    /// retained step (§8.3 item 7): ProviderStorage retries up to
    /// 100 hooks, mirroring the winding counter.
    pub(super) joint_commit_retries: u16,
    /// Tests-only spies: terminal-sequence runs, reclaim takes with
    /// their end (recorded after the take, never for a bare attempt),
    /// finish-begin attempts, driver steps, joint commit polls,
    /// promotion-work takes, held-install drives, caller metadata
    /// services, classic commits.
    #[cfg(test)]
    pub(super) terminal_seq_calls: usize,
    #[cfg(test)]
    pub(super) reclaim_calls: Vec<crate::inventory_promotion::PromotionEnd>,
    #[cfg(test)]
    pub(super) joint_begin_calls: usize,
    #[cfg(test)]
    pub(super) joint_step_calls: usize,
    #[cfg(test)]
    pub(super) joint_commit_polls: usize,
    #[cfg(test)]
    pub(super) take_promotion_work_calls: usize,
    #[cfg(test)]
    pub(super) drive_pending_install_calls: usize,
    #[cfg(test)]
    pub(super) service_caller_metadata_calls: usize,
    #[cfg(test)]
    pub(super) commit_calls: usize,
}

impl ClassicDriver<'_> {
    /// A pass warning: stderr on the classic path; under the dashboard
    /// (which must never scribble beside its screen) the log tail, kept
    /// for stderr past the screen.
    pub(super) fn warn(&mut self, warning: &str) {
        Self::warn_recorded(&mut self.display, warning);
    }

    /// Scan-lane terminal newcomer disclosure, shared by both run tails
    /// (the native lane discloses in `on_lane_stopped`, which scan mode
    /// skips): diff the stop-time enumeration against the completed
    /// passes. True when anything staged, so the tail can publish it;
    /// silent runs commit nothing extra.
    pub(super) fn disclose_scan_terminal_newcomers(&mut self) -> bool {
        self.coordinator.enter_terminal_phase();
        let (live_at_stop, stop_lost) = crate::discovery::engine::scope_pids(&Scope::System);
        let staged = self
            .coordinator
            .note_post_pass_newcomers(&live_at_stop, stop_lost.len());
        // The counted short-lived gap stages beside the named disclosure.
        let counted = self.coordinator.note_short_lived_never_scanned();
        staged || counted
    }

    /// Publish one staged terminal disclosure; on failure stage the
    /// named gap and continue with the last published view (never
    /// abort). A later tail commit still publishes the staged
    /// failure gap; when none follows, the final-view guard reuses
    /// the last completed observation instead of a partial live read.
    pub(super) fn commit_tail_disclosure(&mut self, subject: &str) {
        if let Err(error) = self.commit(false) {
            self.coordinator
                .note_scope_gap(subject.to_string(), format!("{error:#}"));
        }
    }

    /// Snapshot the identity summary for the final output without blocking,
    /// committing the summary-unavailable gap when the lock is held so the
    /// presentation below renders it. No commit on a clean snapshot (or
    /// with no identity state), so healthy runs keep their commit count.
    pub(super) fn snapshot_identity_summary_for_final(
        &mut self,
        shared: Option<&crate::inspect_system::IdentityShared>,
    ) -> Option<crate::inspect_system::IdentitySummary> {
        let snapshot = shared.and_then(|shared| self.coordinator.snapshot_identity_summary(shared));
        if snapshot.is_none() && shared.is_some() {
            let _ = self.commit(false);
        }
        snapshot
    }

    /// The scan tail's scan-only terminal commits, shared by the classic
    /// and dashboard finals: close the pre-arm watches (or publish the
    /// terminal newcomer/seal disclosures). Runs only while no stop
    /// finalized (the final dispatcher below gates it); the all-lane
    /// reclaim disclosure runs unconditionally after it.
    /// `capture_failed` is the run's capture error verdict (an operator
    /// stop or failure ends `Stop`, a deadline `ScopeEnd`); the frozen
    /// probe result is never re-read past retirement.
    pub(super) fn commit_scan_terminal_disclosures(&mut self, capture_failed: bool) {
        let terminal_newcomers = self.disclose_scan_terminal_newcomers();
        // A scan seal that never seated would otherwise misread as
        // "needs --manifest": disclose the terminal state, published
        // with the same commit as the newcomers.
        let unseated_seal = self.disclose_unseated_scan_seal();
        let pending = self.disclose_terminal_scan_seal_pending();
        if self.coordinator.has_prearm() {
            let stop = self.prearm_probe_stop.unwrap_or(false)
                || capture_failed
                || self.coordinator.capture_failed();
            let cause = if stop {
                crate::render::PrearmWatchEnd::Stop
            } else {
                crate::render::PrearmWatchEnd::ScopeEnd
            };
            self.coordinator.finish_prearm_watches(cause, None);
            self.commit_tail_disclosure("scan terminal prearm commit failed");
        } else if terminal_newcomers || unseated_seal || pending {
            self.commit_tail_disclosure("scan terminal disclosure commit failed");
        }
    }

    /// The pass-heap reclaim terminal disclosure (N2): unconditional, on
    /// every lane and both stopped shapes. A stalled reclaim discloses
    /// before the final view commits it even when a native lane stopped
    /// the run, unlike the scan-only legs above, which the stopped gate
    /// skips. The final dispatcher below calls this unconditionally
    /// (never inside the stopped gate).
    pub(super) fn commit_reclaim_stall_disclosure(&mut self) {
        if self.coordinator.disclose_reclaim_stall() {
            self.commit_tail_disclosure("scan terminal reclaim commit failed");
        }
    }

    /// The final disclosure dispatcher shared by the classic and dashboard
    /// finals: the scan-only legs run only while no stop finalized, the
    /// reclaim disclosure always, and the settled-aggregate disclosure
    /// always (every run mode — capture, scan-only, scan-fallback —
    /// funnels here). `stopped` is whether a native-lane stop
    /// finalized this run. Both tails call this unconditionally; the gate
    /// lives HERE (tested per stopped shape) rather than at the call
    /// sites, so a misplaced gate cannot silently drop a disclosure
    /// again.
    pub(super) fn commit_terminal_disclosures_for_final(
        &mut self,
        stopped: bool,
        capture_failed: bool,
    ) {
        // Every leg below commits: no publication may still stand.
        self.own_terminal_joint_publications(TerminalPath::FinalDispatch);
        if !stopped {
            self.commit_scan_terminal_disclosures(capture_failed);
        }
        self.commit_reclaim_stall_disclosure();
        self.commit_retry_unarmed_disclosure();
        self.commit_settled_aggregate_disclosure();
        // Backstop: every run mode funnels here after its last
        // commit, so name any coverage latch the stop paths never
        // saw — a capture-final or tail commit that validated past
        // the terminal disclosure, or a retiring lane whose winding
        // stop ran healthy. Each lane names at most once.
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        if let Some(lane) = self.semantic.as_mut() {
            name_latched_coverage_cause(lane, &mut warn);
        }
        let retiring = self
            .retiring
            .as_mut()
            .and_then(|retiring| retiring.winding.as_mut())
            .and_then(|winding| winding.lane.as_mut());
        if let Some(lane) = retiring {
            name_latched_coverage_cause(lane, &mut warn);
        }
    }

    /// The unarmed-retry leg of the final dispatcher: a seated lane
    /// that never reached a stop disclosure (or armed past it) drains
    /// its router's remaining unarmed-at-cap tally here, after every
    /// pass ran and before the final view, as the counted gap row.
    /// Commits only when something staged.
    fn commit_retry_unarmed_disclosure(&mut self) {
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        if self.coordinator.drain_retry_unarmed_at_cap(lane) {
            self.commit_tail_disclosure("unarmed retry disclosure commit failed");
        }
    }

    /// The settled-aggregate leg of the final dispatcher: every
    /// aggregated gap (shed, unrouted, exhaustion,
    /// demoted-placement, INFO lane) publishes once here with its
    /// final count, after every lane stopped, through the one shared
    /// finish function. Commits only when something staged, so an
    /// unaccumulated run keeps its commit count.
    pub(super) fn commit_settled_aggregate_disclosure(&mut self) {
        if self.coordinator.disclose_settled_aggregates_for_final() {
            self.commit_tail_disclosure("settled aggregate disclosure");
        }
    }

    /// One warning through a split display borrow (the stop
    /// disclosure calls this where `warn` cannot borrow `self`):
    /// stderr on the classic path, the log tail under the dashboard.
    pub(super) fn warn_recorded(display: &mut Option<Display>, warning: &str) {
        match display.as_mut() {
            Some(display) => display.warn(warning),
            None => inventory_diagnostic(warning),
        }
        #[cfg(test)]
        record_warned_for_test(warning);
    }

    /// The lane's sanitized summary for this pass's presentation:
    /// disabled without manifests, never permission-bearing.
    pub(super) fn semantic_summary(&self) -> crate::inventory_semantics::SemanticCaptureSummary {
        self.semantic
            .as_ref()
            .map(|lane| lane.semantic_summary())
            .or(self.seated_summary)
            .unwrap_or_default()
    }

    /// Snapshot the seated lane's summary before a hold or
    /// completion removes it: the run serves the snapshot past the
    /// handoff instead of the default. Each removal overwrites it
    /// with its own lane.
    pub(super) fn snapshot_seated_summary(&mut self) {
        if let Some(lane) = self.semantic.as_ref() {
            self.seated_summary = Some(lane.semantic_summary());
        }
    }

    /// D5 (§5): bind the seated lane's Joint machine before its first
    /// tick. Each lane reaches this exactly once: the run's lane at
    /// driver construction (classic or dashboard, never both), a
    /// promoted lane at install. Success makes the lane Joint; refusal
    /// keeps the legacy one-sided path with one disclosure gap.
    /// In v0.5.0 (R-50) the bound machine installs no key-operation feed: the lane stays S1-only with one `joint_journal_unavailable` disclosure.
    /// DEMO-4 deferred scan seal: the first pass retains the
    /// scan-discovered tables the startup mint could not see.
    /// A refused or empty mint keeps the pending flag for the
    /// next pass, bounded and honest. The attempt is NOT gated
    /// on the pass report's engine-changed flag: that flag only
    /// tracks native owner commits, so a system scan-lane pass
    /// (zero native callers) would never set it and the seal
    /// would never be attempted (fedora diag1, 2026-11-05).
    pub(super) fn attempt_deferred_scan_seal(&mut self, engine_scope: Scope) {
        if self.semantic.is_some() {
            // Seated: every later pass names the unadmitted providers it
            // sees, so one that arrives and leaves between two terminal
            // snapshots is still disclosed.
            self.disclose_post_seat_scan_seal_pending();
            return;
        }
        if self.semantic.is_none() && self.scan_seal_pending {
            // Settle first: a pre-existing provider lets the first
            // mint succeed while the application's provider is still
            // arriving, and seating at once would exclude it forever.
            let Some(admission) = self.settle_scan_seal() else {
                return;
            };
            // Late-stop recheck (F1): the settle peek outlives the
            // hook-entry sample, so a stop latching during settle
            // must still forbid the start below. The cgroup run
            // control is live (a shared latch), so the startup
            // rechecks it at every new-start boundary.
            if self.stop_requested
                || self.suspended
                || self
                    .cgroup
                    .as_ref()
                    .is_some_and(|cgroup| cgroup.control.check().is_err())
            {
                return;
            }
            let run_control = self.cgroup.as_ref().map(|cgroup| cgroup.control.clone());
            // The start mints (and its retries) cover only the admitted
            // providers; the restriction lifts again below so nothing
            // else ever mints under it.
            self.coordinator
                .set_scan_mint_admission(scan_seal_admitted_keys(&admission));
            let (started, refused_lines) =
                crate::inventory_semantics::collect_start_refused_lines(|| {
                    start_semantic_lane(
                        self.coordinator,
                        &engine_scope,
                        self.attach_backend,
                        true,
                        true,
                        run_control.as_ref(),
                    )
                });
            self.coordinator.set_scan_mint_admission(None);
            for line in refused_lines {
                self.warn_start_refused_once(line);
            }
            // Defensive: the settle peek and the start mint read one
            // stashed scan, so an admitted provider is normally never
            // missing from the mint (an in-place file change refuses
            // the start instead). Should one go missing anyway, it is
            // named, never narrowed out silently.
            let missing = self.coordinator.take_scan_mint_missing();
            if let Some(lane) = started {
                // A refused live start returns the fallback shell:
                // drop it and keep the seal pending so the next
                // pass retries (a transient multi-provider moment
                // must not disable the seal for the whole run,
                // fedora cr-late-3). Only a lane that did not fail
                // startup seats and clears the pending flag.
                if !lane.startup_failed() {
                    let live = lane.is_live();
                    self.scan_seal_settle.seated = match (live, lane.key_tracking_linked()) {
                        (false, _) => SeatedLane::Inert,
                        (true, false) => SeatedLane::Ordinary,
                        (true, true) => SeatedLane::KeyTracking,
                    };
                    self.semantic = Some(lane);
                    self.scan_seal_pending = false;
                    self.disclose_scan_seal_settle();
                    if self.scan_seal_pending_applies() {
                        self.disclose_scan_seal_changed_before_start(&missing);
                        let present = self.scan_seal_settle.last.clone().unwrap_or_default();
                        self.disclose_scan_seal_pending(&present);
                    }
                    if live {
                        self.coordinator.note_scope_gap(
                            "semantic subset scan-derived".into(),
                            "key operations use scan-discovered tables without a manifest; \
                             table provenance is scan publication evidence (linked, \
                             live-returned or sole complete tables), not operator attestation"
                                .into(),
                        );
                        self.initialize_joint_lane();
                    }
                }
            }
        }
    }

    /// Settle gate: peek the current scan mint and seat once a provider
    /// stayed (see [`ScanSealSettle`]); while held, print the waiting
    /// line. A failed peek (a failed mint, or a scan that reconciled no
    /// provider) resets the runs and falls through to the ordinary start
    /// below, which mints only this pass's scan and discloses its
    /// refusals exactly as before; it keeps the last set, so a change
    /// across the failure still discloses the settle the seal outlasted.
    /// A pass without a new scan holds without counting.
    pub(super) fn settle_scan_seal(&mut self) -> Option<ScanSealAdmission> {
        // A pass without a new scan holds: it neither counts nor
        // breaks a streak, and never starts over an older scan.
        let ScanSealPeek::Scan(peek) = scan_seal_peek_sets(self.coordinator) else {
            return None;
        };
        if let Some(paths) = &peek {
            self.scan_seal_settle.note_paths(paths);
        }
        match self
            .scan_seal_settle
            .observe(peek.map(|paths| paths.into_keys().collect()))
        {
            SettleStep::Start(admission) => Some(admission),
            SettleStep::Wait(progress) => {
                // Through the display when it is open (the dashboard
                // never gets raw stderr beside its screen).
                self.warn(&scan_seal_waiting_line(progress));
                None
            }
        }
    }

    /// Print one start-refusal line unless this run already printed the
    /// same text: a persistently refused start retries every pass, and
    /// the operator needs each distinct cause once, through the display
    /// when it is open. Past [`SCAN_SEAL_REFUSED_LINES_MAX`] distinct
    /// lines, one notice replaces the rest (bounded state).
    pub(super) fn warn_start_refused_once(&mut self, line: String) {
        let settle = &mut self.scan_seal_settle;
        if settle.refused_lines.contains(&line) {
            return;
        }
        if settle.refused_lines.len() >= SCAN_SEAL_REFUSED_LINES_MAX {
            if !settle.refused_lines_overflow {
                settle.refused_lines_overflow = true;
                self.warn(
                    "p11scope: further distinct start refusals are not printed; each refusal \
                     is still recorded as a gap",
                );
            }
            return;
        }
        settle.refused_lines.insert(line.clone());
        self.warn(&line);
    }

    /// Name each provider in `present` the seated scan seal did not
    /// admit (once per run), in the seated lane's wording: broad
    /// inventory still records it where it covers it, the lane does not.
    /// True when anything staged.
    pub(super) fn disclose_scan_seal_pending(
        &mut self,
        present: &BTreeSet<ScanSealProvider>,
    ) -> bool {
        let pending = self.scan_seal_settle.take_pending(present);
        let lane = self.scan_seal_settle.seated;
        for path in &pending {
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.pending_reason(path));
        }
        !pending.is_empty()
    }

    /// Whether pending disclosures apply: an admission-restricted scan
    /// seal seated a live lane. A key-tracking lane names left-out
    /// providers as "key tracking pending"; an ordinary lane (its
    /// journal start refused) tracks no key for any provider, so it
    /// names them in its own wording ("semantic lane pending").
    pub(super) fn scan_seal_pending_applies(&self) -> bool {
        self.semantic.is_some()
            && self.scan_seal_settle.admitted.is_some()
            && self.scan_seal_settle.seated != SeatedLane::Inert
    }

    /// Name each admitted provider the start mint did not find, so the
    /// start never narrows silently (defensive: peek and mint read one
    /// stashed scan, so this is normally empty). Each is marked noted,
    /// so a later sighting under its old identity is not named twice.
    pub(super) fn disclose_scan_seal_changed_before_start(
        &mut self,
        missing: &BTreeSet<crate::discovery::identity::PinnedContentKey>,
    ) {
        for key in missing {
            let id = ScanSealProvider::Content(key.clone());
            let path = self
                .scan_seal_settle
                .paths
                .get(&id)
                .cloned()
                .unwrap_or_default();
            self.scan_seal_settle.pending_noted.insert(id);
            let lane = self.scan_seal_settle.seated;
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.changed_reason(&path));
        }
    }

    /// One unrestricted peek after the seat: name each provider it sees
    /// that the seat did not admit (once per run; past the named cap,
    /// counted). True when anything staged.
    pub(super) fn disclose_post_seat_scan_seal_pending(&mut self) -> bool {
        if !self.scan_seal_pending_applies() {
            return false;
        }
        let ScanSealPeek::Scan(Some(paths)) = scan_seal_peek_sets(self.coordinator) else {
            return false;
        };
        let present: BTreeSet<ScanSealProvider> = paths.keys().cloned().collect();
        self.scan_seal_settle.note_paths(&paths);
        self.disclose_scan_seal_pending(&present)
    }

    /// Terminal pending disclosure: the last post-seat peek, then the
    /// aggregate count of sightings past the named cap.
    pub(super) fn disclose_terminal_scan_seal_pending(&mut self) -> bool {
        let named = self.disclose_post_seat_scan_seal_pending();
        let unnamed = self.scan_seal_settle.take_pending_unnamed();
        if unnamed > 0 {
            let lane = self.scan_seal_settle.seated;
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.unnamed_reason(unnamed));
        }
        named || unnamed > 0
    }

    /// Terminal disclosure for a scan seal that never seated:
    /// without it the summary misreads "needs --manifest"
    /// (`present.rs`), naming a missing flag when the seal was never
    /// attempted or never found a table. True when it noted the gap
    /// (the caller publishes with a commit, like the terminal
    /// newcomers); noting clears the pending flag, so a second call —
    /// from the other terminal hook — stays silent. Silent when the
    /// seal seated, was never armed, or already disclosed its own
    /// refusal remedy.
    pub(super) fn disclose_unseated_scan_seal(&mut self) -> bool {
        if !self.scan_seal_pending || self.semantic.is_some() {
            return false;
        }
        if self
            .coordinator
            .registry()
            .gaps()
            .iter()
            .any(|gap| gap.subject == "key operations unavailable")
        {
            return false;
        }
        let passes = self.coordinator.passes();
        // A peeked set exists: the settle held the start back for the
        // whole run (too few passes, or a set that never held still).
        // Every scope attempts the seal now, so `--cgroup` reads this
        // arm (or the empty-discovery one) like the rest.
        let reason = if self.scan_seal_settle.peeked() {
            unseated_scan_seal_reason(passes, self.scan_seal_settle.longest())
        // No peek ever succeeded: every mint was silent, so no table
        // was discovered to seat (or no pass ran at all).
        } else {
            format!(
                "no provider table was discovered in {passes} scans, next: rerun with a \
                 longer --duration or pass --manifest <manifest.json> for per-key rows; \
                 broad inventory continues with S1 mechanisms and API results"
            )
        };
        self.coordinator
            .note_scope_gap("key operations unavailable".into(), reason);
        // Disclosed: no later terminal hook notes it again (the staged
        // gap is invisible to the published-gap check above until the
        // final commit publishes it).
        self.scan_seal_pending = false;
        true
    }

    /// Name a settle that outlasted a set change: confirming an
    /// unchanged set is not news.
    pub(super) fn disclose_scan_seal_settle(&mut self) {
        if !self.scan_seal_settle.changed {
            return;
        }
        self.coordinator.note_scope_gap(
            "scan seal settled".into(),
            format!(
                "the scan seal waited {} passes for the provider set to settle",
                self.scan_seal_settle.waited
            ),
        );
    }

    pub(super) fn initialize_joint_lane(&mut self) {
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        if lane.has_joint_machine() {
            return;
        }
        if let Err(reason) = lane.initialize_joint(coordinator) {
            coordinator.note_scope_gap("joint machine unavailable".into(), format!("{reason}"));
        }
    }

    /// The lane's independent terminal sequence: publish any
    /// pass-staged quantum, drain owned cursors to Q, then stop H0
    /// once. Every drained batch commits promptly during the drain,
    /// beside the lane's stop and before the Finish batch; a terminal
    /// failure records a gap instead of losing Inventory's stop. Runs
    /// at stop request (before native retirement) with the
    /// post-retirement hook as a no-op safety net.
    pub(super) fn run_semantic_terminal_sequence(&mut self) {
        if !self
            .semantic
            .as_ref()
            .is_some_and(|lane| lane.is_live() && !lane.is_finished())
        {
            return;
        }
        #[cfg(test)]
        {
            self.terminal_seq_calls += 1;
        }
        // Publish any pass-staged quantum first: the terminal drain
        // must never backpressure behind it.
        if self.semantic_staged
            && let Err(error) = self.commit(false)
        {
            self.coordinator.note_scope_gap(
                "semantic terminal commit failed".into(),
                format!("{error:#}"),
            );
        }
        let pins: Vec<std::sync::Arc<PidPin>> = self
            .coordinator
            .semantic_bindings_mut()
            .bindings_for_tick()
            .iter()
            .filter(|binding| binding.scope_current())
            .map(|binding| binding.pin())
            .collect();
        // Borrow-split: the drain borrows the lane per quantum and the
        // coordinator between quanta, committing every drained batch
        // while H0 still runs instead of buffering through the wait.
        // Buffering would expire drained receipts (2s pending window)
        // inside a long quiescence wait (5s budget) before validation.
        let (coordinator, semantic) = (&mut self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        lane.run_semantic_drain_committing(coordinator, &pins, std::time::Instant::now);
        // H0 stops once. Finish publication must succeed before its stamp
        // clears and native retirement begins; failed commits remain gaps.
        if let Some(finish) = self
            .semantic
            .as_mut()
            .and_then(|lane| lane.finish_semantic_stop())
        {
            self.coordinator.stage_semantic_batch(finish);
            self.semantic_staged = true;
            let lane = self
                .semantic
                .as_mut()
                .expect("the live Finish lane remains owned");
            lane.note_semantic_staged();
            let publication = commit_semantic_finish(self.coordinator, lane);
            match publication {
                Ok(_) => {
                    self.semantic_staged = false;
                    lane.note_semantic_published();
                    if let Err(error) = lane.begin_owned_terminal_cleanup() {
                        self.coordinator.note_scope_gap(
                            "semantic native cleanup could not begin".into(),
                            format!("{error:#}"),
                        );
                    }
                }
                Err(error) => self.coordinator.note_scope_gap(
                    "semantic terminal commit failed".into(),
                    format!("{error:#}"),
                ),
            }
        }
        // Poll the EVENTS ring-loss counter before reading the stop
        // counts, like the exit hold: loss during the terminal drain
        // discloses on the stop line instead of staying silent past
        // it.
        if let Some(lane) = self.semantic.as_mut() {
            self.coordinator.poll_and_disclose_events_ring_loss(lane);
            self.coordinator.poll_and_disclose_length_stash_loss(lane);
        }
        // One honest stop disclosure through the shared helper: the
        // same aggregate scan-refusal gap plus lifetime call-count
        // line the Joint finish driver emits.
        let counts = self
            .semantic
            .as_mut()
            .map(|lane| SemanticStopCounts::read(lane, &mut *self.coordinator));
        if let Some(counts) = counts {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            disclose_semantic_stop(&counts, &mut *self.coordinator, &mut warn);
        }
        // The sequence's own commits above are its last latch point:
        // name whatever they latched, at most once per lane.
        if let Some(lane) = self.semantic.as_mut() {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            name_latched_coverage_cause(lane, &mut warn);
        }
    }

    /// DR37 promotion polling, every tick after the display tick:
    /// stopping observations, one service event, held-install drive,
    /// eager retire, then new takes. Displayless runs skip the
    /// display legs but still poll the service, installs and retire.
    pub(super) fn poll_promotion(&mut self) {
        use crate::inventory_promotion::{PromotionEnd, PromotionState};
        let stopping = self
            .display
            .as_ref()
            .is_some_and(|display| display.promotion_state() == PromotionState::Stopping);
        if stopping {
            self.lifecycle.note_cancel(PromotionEnd::Cancelled);
            self.reclaim_pending_install(PromotionEnd::Cancelled);
            self.wind_down_installed_promotion(PromotionEnd::Cancelled);
        }
        let mut sink = std::io::sink();
        if let Some(event) = self.lifecycle.poll(&mut sink) {
            self.apply_lifecycle_event(event);
        }
        self.drive_pending_install();
        self.poll_retiring_domain();
        self.take_promotion_work();
    }

    /// Apply one lifecycle event: statuses go to the mailbox (stale
    /// or foreign updates apply to nothing there) with every terminal
    /// transition recorded in the bounded report path; install
    /// handoffs park until the slot is free and the predecessor
    /// retired.
    pub(super) fn apply_lifecycle_event(
        &mut self,
        event: crate::inventory_promotion::lifecycle::LifecycleEvent,
    ) {
        use crate::inventory_promotion::PromotionOutcome;
        use crate::inventory_promotion::lifecycle::LifecycleEvent;
        match event {
            LifecycleEvent::Status(update) => {
                let gap = match update.outcome {
                    PromotionOutcome::Refused { reason } => {
                        Some(("selected promotion refused", reason.label().to_string()))
                    }
                    PromotionOutcome::Ended { reason } => {
                        Some(("selected promotion ended", reason.label().to_string()))
                    }
                    _ => None,
                };
                if let Some(display) = self.display.as_mut() {
                    display.set_promotion_status(update);
                }
                if let Some((subject, reason)) = gap {
                    self.coordinator.note_scope_gap(subject.into(), reason);
                }
            }
            LifecycleEvent::Install(pending) => {
                debug_assert!(
                    self.pending_install.is_none(),
                    "the service is single-flight: one handoff at a time"
                );
                self.pending_install = Some(pending);
            }
        }
    }

    /// Drive a held install handoff: install now when the slot is
    /// free and no predecessor retires, retire-then-install when a
    /// completion proves the predecessor done, hold otherwise. An
    /// occupied slot never auto-displaces: displacing a live lane
    /// (today always the manifest lane, since the control refuses
    /// takes while a promotion is active) awaits the operator
    /// displacement policy at unification; the handoff waits,
    /// cancellable, and the live lane keeps serving.
    pub(super) fn drive_pending_install(&mut self) {
        #[cfg(test)]
        {
            self.drive_pending_install_calls += 1;
        }
        if self.pending_install.is_none() {
            return;
        }
        if self.semantic.is_some() {
            return;
        }
        if self.retiring.is_some() && !self.poll_retiring_domain() {
            return;
        }
        let pending = self
            .pending_install
            .take()
            .expect("held handoff checked above");
        let pair = pending.pair();
        let (proof, lane, capacity) = pending.into_parts();
        match self
            .coordinator
            .install_selected_lane(proof, lane, capacity)
        {
            Ok(live) => {
                self.semantic = Some(live);
                // D5: lane B initializes before its first service.
                self.initialize_joint_lane();
                if let Some(update) = self.lifecycle.note_installed() {
                    self.installed_promotion = Some(InstalledPromotion {
                        capture: update.capture,
                        request: update.request,
                        pair,
                    });
                    if let Some(display) = self.display.as_mut() {
                        display.set_promotion_status(update);
                    }
                }
            }
            Err(failure) => {
                use crate::inventory_promotion::lifecycle::PendingInstall;
                let reason = format!("{:?}", failure.reason);
                let pending =
                    PendingInstall::from_parts(failure.proof, failure.lane, failure.capacity);
                if self.lifecycle.reclaim_install(pending, None).is_err() {
                    debug_assert!(false, "install implies an outstanding handoff");
                }
                self.coordinator
                    .note_scope_gap("selected promotion install refused".into(), reason);
            }
        }
    }

    /// Poll a wound-down domain's genuine completion; retire on
    /// proof. Returns false while retirement still pends. No minter
    /// (or unquiesced work) holds the namespace, never forces it; a
    /// namespace that never staged clears quietly. A proof refused
    /// for pending work is retained for the next attempt: the minter
    /// delivers once, so the retry reuses it instead of re-polling.
    pub(super) fn poll_retiring_domain(&mut self) -> bool {
        use crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal;
        let winding = self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref().map(|winding| winding.joint));
        match winding {
            Some(true) => return self.poll_joint_winding(),
            Some(false) if !self.poll_legacy_winding() => return false,
            Some(false) | None => {}
        }
        let Some(retiring) = self.retiring.as_mut() else {
            return true;
        };
        let domain = retiring.domain;
        let completion = match retiring.completion.take() {
            Some(retained) => retained,
            None => {
                let Some(source) = self.completion_source.as_mut() else {
                    return false;
                };
                let Some(minted) = source.poll_completion(domain) else {
                    // A failed mint holds the namespace but reports
                    // its preserved cause once through the gap path;
                    // a merely pending poll takes nothing.
                    if let Some(failure) = source.take_first_failure() {
                        self.coordinator
                            .note_scope_gap("selected promotion completion failed".into(), failure);
                    }
                    return false;
                };
                minted
            }
        };
        match self.coordinator.retire_joint_domain(completion) {
            Ok(()) => {
                self.retiring = None;
                true
            }
            Err((_, JointRetireRefusal::NotLiveDomain)) => {
                self.retiring = None;
                true
            }
            Err((completion, JointRetireRefusal::PendingWork)) => {
                self.retiring
                    .as_mut()
                    .expect("retiring checked above")
                    .completion = Some(completion);
                false
            }
        }
    }

    /// Take one queued request: reserve install capacity, resolve the
    /// preparation bundle, run the three pre-start gates (subset
    /// shape, baseline agreement, live pair liveness plus the subset
    /// proof over the live provider key), then start the worker and
    /// report preparing. Every refusal reports through the mailbox
    /// and the bounded report path; the reservation refunds by drop.
    pub(super) fn take_promotion_work(&mut self) {
        #[cfg(test)]
        {
            self.take_promotion_work_calls += 1;
        }
        use crate::inventory_promotion::PromotionRefusal;
        use crate::inventory_promotion::lifecycle::validate_subset_shape;
        // A's promotion wind-down holds B: no preparation or
        // admission until A retires (§8.6).
        if !self.lifecycle.is_idle()
            || self.pending_install.is_some()
            || self
                .retiring
                .as_ref()
                .is_some_and(|retiring| retiring.winding.is_some())
        {
            return;
        }
        let Some(display) = self.display.as_mut() else {
            return;
        };
        let Some(request) = display.take_promotion_request() else {
            return;
        };
        let capacity = match self.coordinator.reserve_promotion_install() {
            Ok(capacity) => capacity,
            Err(_) => {
                self.refuse_promotion_request(&request, PromotionRefusal::Capacity);
                return;
            }
        };
        let (bundle, source) = match self.resolve_preparation_job(&request) {
            Ok(resolved) => resolved,
            Err(reason) => {
                drop(capacity);
                self.refuse_promotion_request(&request, reason);
                return;
            }
        };
        if let Err(reason) = validate_subset_shape(bundle.convert_subset()) {
            drop(capacity);
            self.refuse_promotion_request(&request, reason);
            return;
        }
        if !bundle.baseline.matches_request(&request) {
            drop(capacity);
            self.refuse_promotion_request(&request, PromotionRefusal::StaleView);
            return;
        }
        let pair = crate::inventory_promotion::PromotionPair::new(
            request.caller().0,
            request.provider().0,
        );
        let key = match self
            .coordinator
            .validate_selected_pair_liveness(pair, &bundle.original)
        {
            Ok(key) => key,
            Err(reason) => {
                drop(capacity);
                self.refuse_promotion_request(&request, reason);
                return;
            }
        };
        let proved = bundle
            .convert_subset()
            .required()
            .keys()
            .next()
            .is_some_and(|object| {
                bundle
                    .convert_subset()
                    .proves_provider_module(*object, &key)
            });
        if !proved {
            drop(capacity);
            self.refuse_promotion_request(&request, PromotionRefusal::ProviderChanged);
            return;
        }
        let update = request.status_update(crate::inventory_promotion::PromotionOutcome::Preparing);
        self.lifecycle
            .start(request, capacity, source, || bundle.prepare())
            .expect("take requires an idle service");
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
    }

    /// Report one refusal through the mailbox and the bounded report
    /// path. Stale or foreign updates apply to nothing; the gap
    /// still records the genuine refusal.
    pub(super) fn refuse_promotion_request(
        &mut self,
        request: &crate::inventory_promotion::PromotionRequest,
        reason: crate::inventory_promotion::PromotionRefusal,
    ) {
        let update =
            request.status_update(crate::inventory_promotion::PromotionOutcome::Refused { reason });
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
        self.coordinator.note_scope_gap(
            "selected promotion refused".into(),
            reason.label().to_string(),
        );
    }

    /// Reclaim a held install handoff into the service for genuine
    /// disposal. A handoff the service will not take back (never:
    /// install implies outstanding) parks again rather than stranding
    /// the lane.
    pub(super) fn reclaim_pending_install(
        &mut self,
        end: crate::inventory_promotion::PromotionEnd,
    ) {
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        // The spy sits after the take: it records a handoff actually
        // taken for reclaim (I4), never a bare attempt.
        #[cfg(test)]
        {
            self.reclaim_calls.push(end);
        }
        if let Err(pending) = self.lifecycle.reclaim_install(pending, Some(end)) {
            self.pending_install = Some(pending);
        }
    }

    /// Whether the lane takes the Joint finish path: a live machine
    /// or a retained frame. Production-identical to
    /// `has_joint_machine`: outside tests the frame implies the
    /// machine (`has_joint_frame` is machine && !finished), so the
    /// disjunction collapses to the machine. Tests drive the branch
    /// through the retained-frame seam, which unit tests can set.
    pub(super) fn is_joint_lane(lane: &crate::inventory_semantics::AttestedSemanticLane) -> bool {
        lane.has_joint_machine() || lane.has_joint_frame()
    }

    /// Begin a Joint lane's finish once (§8.3): a begun finish
    /// polls; a refused begin on a finished lane resumes at the
    /// wound-down phase; any other refusal leaves the latch in the
    /// lane (§1.11) for the caller to abandon.
    pub(super) fn begin_lane_finish(
        lane: &mut crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
    ) -> JointFinishDriver {
        match lane.begin_joint_finish(coordinator) {
            Ok(()) => JointFinishDriver::Polling,
            Err(_) if lane.is_finished() => JointFinishDriver::Published,
            Err(_) => JointFinishDriver::Abandoned,
        }
    }

    /// One stderr line for a held lane whose live Joint publication
    /// wedged or was abandoned: a running no-progress trip names its
    /// stall, the abandon its outcome. Counts only; no identities,
    /// paths or payloads. `None` without an abandon means the hold
    /// owes no line (no trip fired, nothing stood to abandon).
    pub(super) fn held_live_publication_line(
        stalled_secs: Option<u64>,
        abandoned: bool,
    ) -> Option<String> {
        match (stalled_secs, abandoned) {
            (None, false) => None,
            (Some(secs), true) => Some(format!(
                "p11scope: live publication made no progress for {secs} s; abandoned it, coverage is partial"
            )),
            (Some(secs), false) => Some(format!(
                "p11scope: live publication made no progress for {secs} s; the lane is held for exit, coverage is partial"
            )),
            (None, true) => Some(
                "p11scope: abandoned the unfinished live publication, coverage is partial"
                    .to_string(),
            ),
        }
    }

    /// Hold a Joint lane for exit after its finish failed (item 7,
    /// §6.4): disclose the lane's stop counts once, abandon where
    /// admitted (best-effort commit, whose failure is kept as its
    /// own gap; first error kept), finish a requested but unlatched
    /// unfinished lane anyway with its remainder named, then hold
    /// the whole lane. The disclosure runs before the abandon
    /// commit so its gap rides that commit. A winding hold threads
    /// its winding's disclosed flag and joins the shared once-gate
    /// (silent past a stop, arming when it discloses); a live-lane
    /// hold passes `None` and always discloses. Each caller names
    /// the abandon gap subject: exit holds say "for exit"; a
    /// mid-run lane-stop conversion says "for lane stop", so the gap
    /// never claims the run is leaving while it continues. Returns
    /// the first error (the disposition where latched, else the
    /// trigger cause) with
    /// the post-commit lane summary, so callers serve counts the
    /// hold disclosed instead of a stale pre-hold snapshot. Callers
    /// disclose the skips (finished or unrequested holds).
    pub(super) fn hold_joint_lane_for_exit(
        mut lane: crate::inventory_semantics::AttestedSemanticLane,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        cause: &str,
        abandon_subject: &str,
        warn: &mut WarnSink<'_>,
        winding_disclosed: Option<&mut bool>,
    ) -> (
        HeldJointError,
        crate::inventory_semantics::SemanticCaptureSummary,
    ) {
        // A typed overload cause on the terminal latch is what the
        // terminal fold may degrade: a staging or admission refusal, a
        // re-arm-admittable audit-step latch, or either no-progress
        // watchdog trip. Read it before anything consumes the lane.
        let overload = lane.joint_overload_cause().is_some();
        // Snapshot the retained-decoder total before anything
        // consumes the lane: the hold drops the live drain, and the
        // verbose tails print after it.
        coordinator.note_joint_decoder_malformed(lane.joint_decoder_malformed());
        // Poll the EVENTS ring-loss counter before anything reads
        // the stop counts: loss since the last publish discloses
        // here, so the stop line and the served summary carry it
        // even when the lane never publishes again.
        coordinator.poll_and_disclose_events_ring_loss(&mut lane);
        coordinator.poll_and_disclose_length_stash_loss(&mut lane);
        // Settle a stranded staged disposal before anything below can
        // stage-and-apply instance work: the void machine never steps
        // again past the hold, so a pending disposal would defer
        // folds forever and trip the sync-fallback sentinels in the
        // terminal commits. The bounded drain preserves what it can;
        // the remainder abandons with a counted gap. A quiet no-op
        // without a disposal.
        coordinator.settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
        // A recorded terminal graph refusal predates any later
        // verdict, so it wins as the abandon reason (§1.9, §6.4).
        // Next the machine's latched disposition refusal, so the
        // abandon gap and the run error name the trigger; only with
        // no refusal code anywhere does the generic fallback stand.
        let reason = coordinator
            .collected_graph_refused()
            .or(lane
                .joint_disposition_reason()
                .map(crate::inventory_semantics::SemanticRefusal::code))
            .unwrap_or("joint finish disposition required");
        let latched = lane.joint_finish_disposition_required();
        // Name a tripped no-progress wedge on stderr: the wedged
        // publication stands in front of the commit, so the staged gap
        // cannot commit while the wedge stands, and this warning is the
        // user-visible name. Outside the counts once-gate: the wedge is
        // new information even past a counts disclosure.
        if let Some(trip) = lane.joint_finish_no_progress_trip() {
            // Staged calls left unsealed across the trip count
            // once as `watchdog_no_progress` at publication.
            coordinator.note_joint_watchdog_trip();
            warn.emit(&format!(
                "joint finish made no progress for {}s across {} polls; the lane is held for exit",
                trip.stalled.as_secs(),
                trip.polls,
            ));
        }
        // Abandon the unfinished Joint publication first: its prepared
        // frame can never resume past the latched machine, and every
        // later plain commit (including the abandon commit below)
        // refuses while it stands. The abandon publishes the prepared
        // physical work, resolves stranded semantic batches (their
        // shed counts land before the disclosure below), and stages
        // its named loss gap, so the abandon commit succeeds and the
        // staged gaps publish. Nothing pending is a quiet no-op.
        let publication_stood = coordinator.publication_pending();
        let frame = lane.take_joint_frame_for_abandon();
        coordinator.abandon_unfinished_joint_publication(&mut lane, frame, reason.to_string());
        // The abandon is total over every phase: the commits below
        // never meet a standing publication.
        debug_assert!(!coordinator.publication_pending());
        // Name a wedged live publication on stderr: a running
        // no-progress trip fired, or the abandon above cleared a
        // standing publication. One line per hold: the trip latches
        // once in the machine and the hold runs once per lane, so
        // this never repeats per poll. Outside the counts once-gate,
        // beside the finish wedge above: the wedge is new
        // information even past a counts disclosure.
        let running_trip = lane.joint_audit_no_progress_trip();
        if running_trip.is_some() {
            // Same watchdog count for a running (audit) trip: the
            // lane stops, so its staged calls never seal.
            coordinator.note_joint_watchdog_trip();
        }
        let abandoned = publication_stood && !coordinator.publication_pending();
        if let Some(line) = Self::held_live_publication_line(
            running_trip.map(|trip| trip.stalled.as_secs()),
            abandoned,
        ) {
            warn.emit(&line);
        }
        let counts = SemanticStopCounts::read(&mut lane, coordinator);
        // The terminal commits below can apply staged calls past
        // this disclosure: snapshot the cumulative diagnostic
        // settlement summary so the hold can re-emit it when the
        // commits moved it.
        let pre_commit_settlement = coordinator.settlement_latency_summary();
        match winding_disclosed {
            // A stop path already disclosed this winding: stay silent.
            Some(disclosed) if !stop_counts_owed(*disclosed) => {}
            // A winding hold discloses through the shared once-gate and
            // arms it; a live lane always discloses, as before.
            winding => {
                disclose_semantic_stop(&counts, coordinator, warn);
                if let Some(disclosed) = winding {
                    *disclosed = true;
                }
            }
        }
        if !lane.is_finished()
            && latched
            && let Ok(batch) =
                lane.abandon_finish_with_subject(coordinator, abandon_subject, reason)
        {
            coordinator.stage_semantic_batch(batch);
            if let Err(error) = commit_semantic_finish(coordinator, &mut lane) {
                coordinator.note_scope_gap(
                    "joint abandon commit failed".to_string(),
                    format!("{error:#}"),
                );
            }
        }
        // A requested but unlatched hold (settle bound, second
        // stop) admits no abandon, but the stop must still finish:
        // the lane method runs the H0 stop on the unfinished lane
        // and names the unmatched remainder, so the served summary
        // never stalls at partial/not_requested/null. Best-effort
        // commit, whose failure is its own gap, as above.
        if !lane.is_finished()
            && let Some(batch) = lane.finish_unfinished_held_lane(coordinator, cause)
        {
            coordinator.stage_semantic_batch(batch);
            if let Err(error) = commit_semantic_finish(coordinator, &mut lane) {
                coordinator.note_scope_gap(
                    "joint forced-finish commit failed".to_string(),
                    format!("{error:#}"),
                );
            }
        }
        // The terminal commits above can latch coverage for the
        // first time: a staged current receipt validates only at
        // finalization, past the counts snapshot. The owner reads the
        // latch directly past the hold's last commit and names it at
        // most once per lane, however the snapshot read.
        name_latched_coverage_cause(&mut lane, warn);
        // Re-emit the cumulative diagnostic settlement summary when
        // the terminal commits applied calls past the disclosure:
        // the last settlement line then always carries the final
        // applied count. Silent unless the toggle enabled recording
        // and a commit applied past the disclosure (no second line
        // on clean holds). Outside the stop-counts once-gate by
        // design: the counts still disclose exactly once; only the
        // cumulative diagnostic refreshes.
        if let Some(summary) = coordinator.settlement_latency_summary()
            && Some(summary) != pre_commit_settlement
        {
            warn.emit(&crate::inventory_semantics::settlement_latency_line(
                &summary,
            ));
        }
        // Read the post-commit summary before the hold takes the
        // lane: the entry poll and the abandon commit above disclosed
        // counts a pre-hold snapshot cannot carry.
        let summary = lane.semantic_summary();
        ExitRetention::hold(lane);
        let error = if latched {
            reason.to_string()
        } else {
            cause.to_string()
        };
        (HeldJointError { error, overload }, summary)
    }

    /// Keep one hold's error as the run's first Joint error when none
    /// is kept yet, recording its typed overload cause beside it on the
    /// coordinator for the terminal fold. A later hold never replaces
    /// the first error or its cause.
    pub(super) fn keep_first_joint_error(
        first_error: &mut Option<String>,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        held: HeldJointError,
    ) {
        if first_error.is_none() {
            coordinator.set_joint_first_overload(held.overload);
            *first_error = Some(held.error);
        }
    }

    /// Direct-step entrypoint for the live privileged tests, which
    /// drive the step without a driver display: the same step with a
    /// stderr disclosure sink (those drivers carry no display, so
    /// this matches their production route).
    #[cfg(test)]
    pub(super) fn step_begun_joint_finish(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
    ) -> JointStepOutcome {
        let mut display = None;
        let mut warn = WarnSink {
            display: &mut display,
        };
        let mut seated_summary = None;
        Self::step_begun_joint_finish_with_warn(
            lane,
            finish,
            coordinator,
            first_error,
            &mut warn,
            None,
            &mut seated_summary,
        )
    }

    /// Step a begun Joint finish once within the 10 ms /
    /// 1024-action budget (§8.3): Polling polls the finish (a
    /// disposition abandons through the finite stop, a finished lane
    /// resumes at Published, anything else stays for the latch to
    /// bound); Published polls only the wound-down (a refusal skips
    /// the abandon per §6.4 and holds); Abandoned does nothing. A
    /// winding step threads its winding's disclosed flag to the exit
    /// hold; a live-lane step passes `None`. A hold writes its
    /// post-commit summary through `seated_summary` (winding steps
    /// pass a scratch, since a retiring lane never serves).
    pub(super) fn step_begun_joint_finish_with_warn(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
        warn: &mut WarnSink<'_>,
        winding_disclosed: Option<&mut bool>,
        seated_summary: &mut Option<crate::inventory_semantics::SemanticCaptureSummary>,
    ) -> JointStepOutcome {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        match *finish {
            JointFinishDriver::NotBegun | JointFinishDriver::Abandoned => JointStepOutcome::Stayed,
            JointFinishDriver::Polling => {
                if lane
                    .as_ref()
                    .is_some_and(|lane| lane.joint_finish_disposition_required())
                {
                    if let Some(owned) = lane.take() {
                        let (error, summary) = Self::hold_joint_lane_for_exit(
                            owned,
                            coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            warn,
                            winding_disclosed,
                        );
                        *seated_summary = Some(summary);
                        Self::keep_first_joint_error(first_error, coordinator, error);
                    }
                    *finish = JointFinishDriver::Abandoned;
                    return JointStepOutcome::Abandoned;
                }
                // A finished lane has nothing left to poll: the
                // finish it began already published, so resume at
                // the wound-down phase instead of spinning on a
                // refusal the latch can never bound.
                if lane.as_ref().is_some_and(|lane| lane.is_finished()) {
                    *finish = JointFinishDriver::Published;
                    return JointStepOutcome::Stayed;
                }
                let Some(lane) = lane.as_mut() else {
                    return JointStepOutcome::Stayed;
                };
                match lane.poll_joint_finish(coordinator, &mut budget) {
                    Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Published(_)) => {
                        *finish = JointFinishDriver::Published;
                        JointStepOutcome::Stayed
                    }
                    Ok(crate::discovery::engine::inventory_coordinator::JointCommitProgress::Pending)
                    | Err(_) => JointStepOutcome::Stayed,
                }
            }
            JointFinishDriver::Published => {
                let wound = match lane.as_mut() {
                    Some(lane) => lane
                        .poll_wound_down(coordinator, &mut *crate::sink::bounded_stderr_writer()),
                    None => return JointStepOutcome::Stayed,
                };
                match wound {
                    Ok(true) => JointStepOutcome::WoundDown,
                    Ok(false) => JointStepOutcome::Stayed,
                    Err(refusal) => {
                        // The gap carries the detach error text; the
                        // mapped refusal code is only the fallback
                        // when no detach ran, mirroring the legacy path.
                        let cause = lane
                            .as_mut()
                            .and_then(|lane| lane.take_wound_down_error_text())
                            .unwrap_or_else(|| format!("wound-down refused: {refusal}"));
                        coordinator
                            .note_scope_gap("joint wound-down failed".to_string(), cause.clone());
                        if let Some(owned) = lane.take() {
                            // The first error is kept: a pre-set
                            // disposition survives this later failure.
                            // The hold always runs; only the error keeps.
                            let (error, summary) = Self::hold_joint_lane_for_exit(
                                owned,
                                coordinator,
                                &cause,
                                "joint finish abandoned for exit",
                                warn,
                                winding_disclosed,
                            );
                            *seated_summary = Some(summary);
                            Self::keep_first_joint_error(first_error, coordinator, error);
                        }
                        *finish = JointFinishDriver::Abandoned;
                        JointStepOutcome::Abandoned
                    }
                }
            }
        }
    }

    /// Begin the live lane's Joint finish once; an abandoned begin
    /// holds the lane immediately.
    pub(super) fn begin_final_joint_finish(&mut self) {
        self.snapshot_seated_summary();
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let Some(lane) = semantic.as_mut() else {
            return;
        };
        #[cfg(test)]
        {
            self.joint_begin_calls += 1;
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        match Self::begin_lane_finish(lane, coordinator) {
            JointFinishDriver::Abandoned => {
                let lane = semantic.take().expect("joint lane");
                let (error, summary) = Self::hold_joint_lane_for_exit(
                    lane,
                    coordinator,
                    "joint finish disposition required",
                    "joint finish abandoned for exit",
                    &mut warn,
                    None,
                );
                self.seated_summary = Some(summary);
                Self::keep_first_joint_error(&mut self.joint_first_error, coordinator, error);
                self.joint_finish = JointFinishDriver::Abandoned;
            }
            begun => {
                self.joint_finish = begun;
            }
        }
    }

    /// Escalate a begun Joint finish to the typed exit: abandon
    /// where admitted, hold the lane for exit, keep the first error.
    /// Anything else (no lane, a legacy lane, already held) is a no-op.
    /// Each caller names its own trigger: the second operator signal
    /// passes "second stop during joint finish", the settle bound
    /// passes its own cause, so the held gap never names a signal
    /// that never happened.
    pub(super) fn escalate_joint_finish(&mut self, cause: &str) {
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::Abandoned) {
            return;
        }
        self.snapshot_seated_summary();
        let Some(lane) = self.semantic.take() else {
            return;
        };
        let latched = lane.joint_finish_disposition_required();
        let finished = lane.is_finished();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        let (error, summary) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            cause,
            "joint finish abandoned for exit",
            &mut warn,
            None,
        );
        self.seated_summary = Some(summary);
        Self::keep_first_joint_error(&mut self.joint_first_error, &mut *self.coordinator, error);
        if finished || !latched {
            self.coordinator
                .note_scope_gap("joint finish held for exit".to_string(), cause.to_string());
        }
        self.joint_finish = JointFinishDriver::Abandoned;
    }

    /// Complete a wound-down final Joint lane: take the joined
    /// session and drop it (the detach already joined), then release
    /// the lane shell. Only a handoff releases: production took its
    /// live Session, substituted lanes cleared their seams. A
    /// not-ready take (framed, or a re-polled pending detach) or a
    /// refusal keeps the lane for the next hook, whose wound-down
    /// poll re-verifies it. A handoff discloses the lane's stop
    /// counts once, before the release.
    pub(super) fn complete_final_joint_lane(&mut self) {
        self.snapshot_seated_summary();
        let Some(lane) = self.semantic.as_mut() else {
            return;
        };
        // Read the lifetime counts before the take hands the live
        // Session away: after it the lane reads zeros.
        let counts = SemanticStopCounts::read(lane, &mut *self.coordinator);
        // Read the retained-decoder total with the stop counts,
        // before the take hands the live session away: the verbose
        // tails print after the release, so without the snapshot
        // they would read unknown on every real run. Stored only
        // on a successful transfer, beside the stop disclosure.
        let decoder = lane.joint_decoder_malformed();
        let handed_off = match lane.take_joined_session() {
            Ok(_) => !lane.is_finished(),
            Err(_) => return,
        };
        if handed_off {
            // Defense in depth beside the exit hold: settle a stranded
            // staged disposal before releasing the lane shell (the
            // machine publishes only past a drained disposal, so this
            // is a no-op on every genuine path).
            self.coordinator
                .settle_staged_disposal_for_exit(EXIT_STAGED_DISPOSAL_SETTLE_POLLS);
            self.coordinator.note_joint_decoder_malformed(decoder);
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            disclose_semantic_stop(&counts, &mut *self.coordinator, &mut warn);
            // No commit can latch past this handoff (the lane shell
            // releases next): name whatever latched before it.
            if let Some(lane) = self.semantic.as_mut() {
                name_latched_coverage_cause(lane, &mut warn);
            }
            self.semantic = None;
        }
    }

    /// Reap a legacy winding lane once: Pending holds; a joined
    /// detach consumes through the synchronous boundary; a failed
    /// detach reports once and holds the owner for exit. True means
    /// the lane handed off and the shared tail may retire.
    pub(super) fn poll_legacy_winding(&mut self) -> bool {
        enum Outcome {
            Pending,
            Joined,
            Failed(String),
        }
        let outcome = {
            let retiring = self.retiring.as_mut().expect("a winding lane retires");
            let winding = retiring.winding.as_mut().expect("a winding lane retires");
            let Some(lane) = winding.lane.as_mut() else {
                return false;
            };
            match lane.poll_wound_down(
                &mut *self.coordinator,
                &mut *crate::sink::bounded_stderr_writer(),
            ) {
                Ok(false) => Outcome::Pending,
                Ok(true) => Outcome::Joined,
                Err(error) => {
                    // The gap carries the detach error text; the
                    // mapped refusal code is only the fallback when
                    // no detach ran (exit-retained or unfinished).
                    let cause = lane
                        .take_wound_down_error_text()
                        .unwrap_or_else(|| format!("{error:#}"));
                    Outcome::Failed(cause)
                }
            }
        };
        match outcome {
            Outcome::Pending => false,
            Outcome::Joined => {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let mut lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .take()
                    .expect("winding lane");
                // The consume below destroys the lane: name whatever
                // latched before it, from the shell stop cell.
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                name_latched_coverage_cause(&mut lane, &mut warn);
                match lane.into_wound_down_session(&|| true, &mut std::io::sink()) {
                    Ok(session) => {
                        if let Some(session) = session {
                            let domain = retiring.domain;
                            if let Some(source) = self.completion_source.as_mut() {
                                source.note_wound_down(domain, session);
                            }
                        }
                        retiring.winding = None;
                        true
                    }
                    Err(error) => {
                        // The boundary already retained the failed
                        // owner for exit; the legacy downstream
                        // retires the namespace.
                        self.coordinator.note_scope_gap(
                            "selected lane native cleanup failed".to_string(),
                            format!("{error:#}"),
                        );
                        retiring.winding = None;
                        true
                    }
                }
            }
            Outcome::Failed(cause) => {
                self.coordinator
                    .note_scope_gap("selected lane native cleanup failed".to_string(), cause);
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let mut lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .take()
                    .expect("winding lane");
                // The exit hold below takes the lane out of reach:
                // name whatever latched before it, from the shell
                // stop cell.
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                name_latched_coverage_cause(&mut lane, &mut warn);
                ExitRetention::hold(lane);
                retiring.winding = None;
                true
            }
        }
    }

    /// Step A's Joint promotion finish once (§8.6): NotBegun drains
    /// the pending commit, Polling polls the finish, Published polls
    /// only the wound-down. A joined detach hands its session to the
    /// minter and retires through the seal-drained gate; only an Ok
    /// retire clears the promotion flag and releases B. True retires.
    pub(super) fn poll_joint_winding(&mut self) -> bool {
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        // No NotBegun arm: the wind-down always begins or transfers
        // (§8.3), so a production winding is never NotBegun here; a
        // directly posed one stays through the begun step below. Item
        // 7's commit polls run on the retained final lane.
        let joined = self
            .retiring
            .as_ref()
            .expect("a winding lane retires")
            .winding
            .as_ref()
            .expect("a winding lane retires")
            .joined;
        if !joined {
            let mut warn = WarnSink {
                display: &mut self.display,
            };
            // A retiring lane never serves: its hold summary goes to
            // a scratch, never the seated snapshot.
            let mut scratch_summary = None;
            let outcome = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let winding = retiring.winding.as_mut().expect("a winding lane retires");
                Self::step_begun_joint_finish_with_warn(
                    &mut winding.lane,
                    &mut winding.finish,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut warn,
                    Some(&mut winding.stop_disclosed),
                    &mut scratch_summary,
                )
            };
            if !matches!(outcome, JointStepOutcome::WoundDown) {
                return false;
            }
            // Read the lifetime counts before the take hands the live
            // Session away: after it the lane reads zeros.
            let counts = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .as_mut()
                    .expect("winding lane");
                SemanticStopCounts::read(lane, &mut *self.coordinator)
            };
            // Read the retained-decoder total with the stop counts,
            // before the take hands the live session away. Stored
            // only on a successful transfer, beside the stop
            // disclosure, so the tails keep proving the total after
            // the domain retires.
            let decoder = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_ref()
                    .expect("winding")
                    .lane
                    .as_ref()
                    .expect("winding lane");
                lane.joint_decoder_malformed()
            };
            let session = {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let lane = retiring
                    .winding
                    .as_mut()
                    .expect("winding")
                    .lane
                    .as_mut()
                    .expect("winding lane");
                match lane.take_joined_session() {
                    Ok(session) => session,
                    Err(_) => return false,
                }
            };
            // The take carried the session away exactly when the lane
            // no longer reads finished: production took its live
            // Session, substituted lanes cleared their seams. A
            // not-ready take (framed, or a re-polled pending detach)
            // keeps the lane finishable, so the next tick reaps
            // again; only a handoff arms the joined tail — and
            // discloses the lane's stop counts once, unless a stop
            // path already disclosed them.
            {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let winding = retiring.winding.as_mut().expect("winding");
                if winding
                    .lane
                    .as_ref()
                    .is_some_and(|lane| !lane.is_finished())
                {
                    winding.joined = true;
                    self.coordinator.note_joint_decoder_malformed(decoder);
                    // The join reads the shared once-gate but never arms
                    // it: a later stop still owes its held-for-exit gap.
                    let mut warn = WarnSink {
                        display: &mut self.display,
                    };
                    disclose_stop_counts_once(winding, &counts, &mut *self.coordinator, &mut warn);
                    // No commit can latch past this join (retirement
                    // never validates): name whatever latched before
                    // it, even when the counts gate stayed silent.
                    if let Some(lane) = winding.lane.as_mut() {
                        name_latched_coverage_cause(lane, &mut warn);
                    }
                }
            }
            if let Some(session) = session {
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                let domain = retiring.domain;
                if let Some(source) = self.completion_source.as_mut() {
                    source.note_wound_down(domain, session);
                }
            }
        }
        let (completion, fresh) = {
            let retiring = self.retiring.as_mut().expect("a winding lane retires");
            match retiring.completion.take() {
                Some(retained) => (retained, false),
                None => {
                    let domain = retiring.domain;
                    match self
                        .completion_source
                        .as_mut()
                        .and_then(|source| source.poll_completion(domain))
                    {
                        Some(completion) => (completion, true),
                        None => return false,
                    }
                }
            }
        };
        let retiring = self.retiring.as_mut().expect("a winding lane retires");
        let lane = retiring
            .winding
            .as_ref()
            .expect("winding")
            .lane
            .as_ref()
            .expect("winding lane");
        match self
            .coordinator
            .retire_joint_domain_with_lane(lane, completion)
        {
            Ok(()) => {
                self.coordinator.set_promotion_finish(false);
                self.retiring = None;
                true
            }
            Err((completion, refusal)) => {
                // Only a completion for another domain is foreign:
                // A's own late completion with no live finalizer
                // state stays silent. The gap words the foreign
                // domain relationally: NativeDomainId is
                // equality-only (no Display; numeric access is
                // journal-only), so no id is printed.
                let foreign = self
                    .retiring
                    .as_ref()
                    .is_some_and(|retiring| retiring.domain != completion.domain());
                let not_live = matches!(
                    refusal,
                    crate::discovery::engine::inventory_coordinator::semantics::JointRetireRefusal::NotLiveDomain
                );
                if fresh && foreign && not_live {
                    self.coordinator.note_scope_gap(
                        "selected promotion completion failed".to_string(),
                        "foreign completion for a domain with no live finalizer state".to_string(),
                    );
                }
                // An own-domain completion that finds no live
                // finalizer clears like the lane-less tail: drained
                // with nothing to retire is done, and no path can
                // make the domain's finalizer live again, so
                // holding would block the successor silently.
                if !foreign && not_live {
                    self.coordinator.set_promotion_finish(false);
                    self.retiring = None;
                    return true;
                }
                let retiring = self.retiring.as_mut().expect("a winding lane retires");
                retiring.completion = Some(completion);
                false
            }
        }
    }

    /// One running-pass Joint commit poll (§9 item 3): begin once
    /// per publication (only the first call carries the applied
    /// engine change), then poll until it publishes. A lane with no
    /// machine to begin on commits the legacy way, like D5's Err
    /// path (production Joint lanes always carry their machine
    /// here; only substituted lanes arrive machineless, and the
    /// retained pump needs their progress-or-pend, never an error it
    /// would resolve and re-raise forever). An outstanding demand
    /// without the flag repairs the flag and resumes polling. A
    /// refused begin (DispositionRequired) or a refused poll is a
    /// semantic-lane stop, never a whole-capture failure: the lane is
    /// held for exit, disclosed once, and the pass commits past it
    /// and publishes, so later passes continue on the legacy path.
    /// The classic sync commit, forwarding the loop's acquisition
    /// handle to the coordinator entry for this call only.
    pub(super) fn commit_with_acquisition(
        &mut self,
        engine_changed: bool,
        acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<()> {
        #[cfg(test)]
        {
            self.commit_calls += 1;
            record_commit_acquisition_for_test(&acquisition);
            if let Some(text) = take_classic_commit_fault_for_test() {
                return Err(anyhow::anyhow!(text));
            }
        }
        let receipt = self.coordinator.commit_batch_with_acquisition(
            engine_changed,
            self.semantic.as_mut(),
            acquisition,
        );
        receipt.map(|_| {
            // The staged quantum published: the next tick may stage again.
            self.semantic_staged = false;
            if let Some(lane) = self.semantic.as_mut() {
                lane.note_semantic_published();
            }
        })
    }

    pub(super) fn poll_joint_commit_path(
        &mut self,
        engine_changed: bool,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        use crate::inventory_semantics::JointCommitRefusal;
        if !self.joint_commit_pending {
            let begin = {
                let lane = self.semantic.as_mut().expect("a joint lane is seated");
                lane.begin_joint_commit(engine_changed)
            };
            match begin {
                Ok(()) => self.joint_commit_pending = true,
                Err(JointCommitRefusal::NotInitialized) => {
                    return self
                        .commit_with_acquisition(
                            engine_changed,
                            reborrow_acquisition(&mut acquisition),
                        )
                        .map(|()| PassCommitProgress::Published);
                }
                Err(JointCommitRefusal::OutstandingRequest) => {
                    self.joint_commit_pending = true;
                }
                Err(JointCommitRefusal::DispositionRequired) => {
                    let reason = self
                        .semantic
                        .as_ref()
                        .and_then(|lane| lane.joint_disposition_reason())
                        .or(self.joint_tick_refusal)
                        .map(|refusal| refusal.to_string())
                        .unwrap_or_else(|| "DispositionRequired".to_string());
                    return self.hold_joint_commit_lane_and_publish(
                        engine_changed,
                        &reason,
                        reborrow_acquisition(&mut acquisition),
                    );
                }
            }
        }
        #[cfg(test)]
        {
            self.joint_commit_polls += 1;
        }
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        let (coordinator, semantic) = (&mut *self.coordinator, &mut self.semantic);
        let lane = semantic.as_mut().expect("a joint lane is seated");
        let progress = lane.poll_joint_commit_with_acquisition(
            coordinator,
            &mut budget,
            reborrow_acquisition(&mut acquisition),
        );
        match progress {
            Ok(JointCommitProgress::Published(_)) => {
                self.joint_commit_pending = false;
                Ok(PassCommitProgress::Published)
            }
            Ok(JointCommitProgress::Pending) => Ok(PassCommitProgress::Pending),
            Err(reason) => self.hold_joint_commit_lane_and_publish(
                engine_changed,
                &reason.to_string(),
                reborrow_acquisition(&mut acquisition),
            ),
        }
    }

    /// Verbose-only audit-refusal disclosure for a latched Joint
    /// lane: when the audit step itself refused, name its internal
    /// preflight code (`Resource`, `H3Undisposed`, ...) so a soak can
    /// tell a full pool from an undisposed slot, plus which subject
    /// check disagreed with a mark for the subject check. Stderr only
    /// (never a gap or report field) and only under verbose text or
    /// capture diagnostics; silent when the refusal came from the
    /// native construction instead of the audit.
    pub(super) fn disclose_joint_audit_refusal(
        warn: &mut WarnSink<'_>,
        code: Option<&str>,
        phase: Option<&str>,
        detail: Option<&str>,
    ) {
        let (Some(code), Some(phase)) = (code, phase) else {
            return;
        };
        if crate::run::capture_diagnostics_on() {
            warn.emit(&crate::inventory_semantics::joint_audit_refusal_line(
                code, phase, detail,
            ));
        }
    }

    /// The stop gap's suffix for a held Joint lane, shared by the
    /// Poll path and the terminal not-begun step: the latched phase,
    /// past re-arms, and why the last re-arm was refused. The limit
    /// sentence prints only when the spent bound refused this very
    /// re-arm: a stop at a phase that never re-arms names its own
    /// cause instead, even past earlier re-arms.
    pub(super) fn joint_lane_stop_suffix(
        latched_at: Option<&str>,
        rearms: u32,
        refusal: Option<crate::inventory_semantics::RunningRearmRefusal>,
    ) -> String {
        fn interruptions(count: u32) -> String {
            if count == 1 {
                "1 interruption".to_string()
            } else {
                format!("{count} interruptions")
            }
        }
        let mut suffix = String::new();
        if let Some(phase) = latched_at {
            suffix.push_str(&format!(" at {phase}"));
        }
        match refusal {
            Some(crate::inventory_semantics::RunningRearmRefusal::BoundSpent) => {
                let limit = crate::inventory_semantics::RUNNING_REARM_LIMIT;
                suffix.push_str(&format!(
                    "; the lane stops: it already continued past {} in the last 2 minutes (the limit is {} per 2 minutes)",
                    interruptions(limit),
                    interruptions(limit),
                ));
                if rearms > limit {
                    suffix.push_str(&format!("; {rearms} in this run"));
                }
            }
            Some(reason) => {
                if rearms != 0 {
                    suffix.push_str(&format!(
                        "; after continuing past {},",
                        interruptions(rearms)
                    ));
                } else {
                    suffix.push(';');
                }
                suffix.push_str(&format!(
                    " the lane could not continue: {}",
                    reason.describe()
                ));
            }
            None => {
                if rearms != 0 {
                    suffix.push_str(&format!(
                        "; the lane had already continued past {}",
                        interruptions(rearms)
                    ));
                }
            }
        }
        suffix
    }

    /// Convert a semantic-lane Joint commit refusal into a held lane
    /// plus a published pass: hold the lane for exit (its stop counts
    /// disclose once), serve its post-commit summary past the handoff
    /// (marked Partial: the lane stopped with declared loss for the
    /// rest of the run), clear the pending commit, name the stop in
    /// its own gap, and commit the pass's native evidence past the
    /// held lane. Later passes continue on the legacy path. The
    /// hold's first error is dropped on purpose: the gap carries the
    /// disclosure, and `joint_first_error` stays for the finish path,
    /// so a continued run never surfaces this stale refusal as a
    /// later retained error. A broad commit failure still fails the
    /// call; a wedged-publication failure (the machine latched after
    /// physically preparing) names the semantic cause instead of the
    /// internal message.
    pub(super) fn hold_joint_commit_lane_and_publish(
        &mut self,
        engine_changed: bool,
        reason: &str,
        mut acquisition: Option<&mut dyn ImageAcquisition>,
    ) -> Result<PassCommitProgress> {
        // Partial, never stop: a transient running refusal whose
        // quantum the abandon disposes in full re-arms the lane (that
        // quantum's loss is named), and the commit continues on it. A
        // bound demand counts the abandon as its publication (an
        // applied abandon published its work; an unapplied one kept
        // its staged facts for the next pass); an unbound or not yet
        // begun demand polls the re-armed machine.
        // Bounded by the machine's re-arm rate window; every other
        // latch holds the lane below as before.
        let coordinator = &mut *self.coordinator;
        // The verbose-only audit code, read before the re-arm attempt:
        // a success clears the latch it names.
        let (audit_code, audit_phase, audit_detail) = match self.semantic.as_ref() {
            Some(lane) => (
                lane.joint_audit_refusal(),
                lane.joint_latched_phase(),
                lane.joint_audit_refusal_detail(),
            ),
            None => (None, None, None),
        };
        let rearmed = self
            .semantic
            .as_mut()
            .and_then(|lane| lane.rearm_joint_after_running_refusal(coordinator, reason));
        if let Some(published) = rearmed {
            if self
                .semantic
                .as_ref()
                .is_some_and(|lane| lane.joint_running_rearms() == 1)
            {
                self.warn(&format!(
                    "p11scope: abandoned one unfinished live publication ({reason}); the semantic lane continues, coverage is partial"
                ));
            }
            {
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                Self::disclose_joint_audit_refusal(
                    &mut warn,
                    audit_code,
                    audit_phase,
                    audit_detail,
                );
            }
            if published {
                self.joint_commit_pending = false;
                return Ok(PassCommitProgress::Published);
            }
            return self
                .poll_joint_commit_path(engine_changed, reborrow_acquisition(&mut acquisition));
        }
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        Self::disclose_joint_audit_refusal(&mut warn, audit_code, audit_phase, audit_detail);
        let lane = self.semantic.take().expect("a joint lane is seated");
        let rearms = lane.joint_running_rearms();
        let latched_at = lane.joint_latched_phase();
        let refusal = lane.joint_rearm_refusal();
        let (_, summary) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            "joint commit disposition required",
            "joint finish abandoned for lane stop",
            &mut warn,
            None,
        );
        self.seated_summary = Some(summary);
        if let Some(summary) = self.seated_summary.as_mut() {
            summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
        }
        self.joint_commit_pending = false;
        // Name the earlier re-arms and the refused re-arm's cause
        // when the lane stops past them (the re-arm bound, or a
        // later refusal no re-arm admits).
        let rearmed = Self::joint_lane_stop_suffix(latched_at, rearms, refusal);
        self.coordinator.note_scope_gap(
            "semantic lane stopped".to_string(),
            format!(
                "{reason}{rearmed}; broad inventory continues; semantic probes stay attached until exit"
            ),
        );
        match self.commit_with_acquisition(engine_changed, acquisition) {
            Ok(()) => Ok(PassCommitProgress::Published),
            Err(error)
                if Self::commit_hit_unfinished_joint_publication(&error, &*self.coordinator) =>
            {
                // The machine latched after physically preparing the
                // commit: the coordinator still holds the unfinished
                // Joint publication, so this plain commit (and every
                // later one) refuses. Name the semantic cause on
                // stderr and in the error — never the internal
                // resume-original-frame message. A full
                // hold-and-publish past this wedge needs a coordinator
                // abandon API (no inventory-side call clears the
                // prepared publication); until then the run fails
                // honestly with its cause named.
                self.warn(&format!(
                    "p11scope: the semantic lane stopped ({reason}) but its unfinished joint publication still blocks the broad commit; the run cannot continue past it",
                ));
                Err(anyhow::anyhow!(
                    "semantic lane stopped ({reason}); the unfinished joint publication still blocks the broad commit and this run cannot continue past it"
                ))
            }
            Err(error) => Err(error),
        }
    }

    /// Whether a conversion-commit failure is the wedged-publication
    /// shape: the coordinator still holds an unfinished Joint
    /// publication, or the failure names it (fault-injected tests
    /// pose the message without preparing a real publication).
    pub(super) fn commit_hit_unfinished_joint_publication(
        error: &anyhow::Error,
        coordinator: &InventoryCoordinator<OsProcessSource>,
    ) -> bool {
        coordinator.publication_pending()
            || format!("{error:#}").contains("unfinished Joint publication")
    }

    /// One NotBegun promotion step (item 7): poll the pending commit.
    /// Running passes begin through poll_commit; Published begins the
    /// finish while Pending stays (T16b refines Pending with its
    /// publication query); a retryable refusal stays, anything else
    /// notes the failure and takes the finite stop. Never retires directly.
    /// One NotBegun §8.3 step over an explicit lane slot (§6.1,
    /// §6.3): poll the pending commit — stay while it pends, begin
    /// once it publishes. A non-retryable refusal on a running
    /// commit converts like the Poll path (hold, named stop gap, no
    /// run error); only a finished lane's refusal fails the finish
    /// through I2. The conversion holds without re-arm by intent:
    /// this cursor only ever sees the final drain, and running
    /// recovery belongs to the Poll path; its stop gap still names
    /// the shared phase and re-arm suffix. The winding and
    /// final-lane retained steps share it; callers count polls and
    /// begins.
    pub(super) fn step_not_begun_joint_finish(
        lane: &mut Option<crate::inventory_semantics::AttestedSemanticLane>,
        finish: &mut JointFinishDriver,
        coordinator: &mut InventoryCoordinator<OsProcessSource>,
        first_error: &mut Option<String>,
        commit_retries: &mut u16,
        warn: &mut WarnSink<'_>,
        seated_summary: &mut Option<crate::inventory_semantics::SemanticCaptureSummary>,
    ) -> NotBegunStep {
        let mut budget = crate::inventory_semantics::JointWorkBudget {
            remaining_actions: 1024,
            deadline: Instant::now() + Duration::from_millis(10),
        };
        enum Outcome {
            Begin,
            Stayed,
            Fail(crate::inventory_semantics::SemanticRefusal),
        }
        let outcome = match lane.as_mut() {
            None => return NotBegunStep::Idle,
            Some(lane) => match lane.poll_joint_commit(coordinator, &mut budget) {
                Ok(JointCommitProgress::Published(_)) => Outcome::Begin,
                Ok(JointCommitProgress::Pending) => Outcome::Stayed,
                Err(reason) if note_commit_refusal_once(commit_retries, reason) => Outcome::Stayed,
                Err(reason) => Outcome::Fail(reason),
            },
        };
        match outcome {
            Outcome::Stayed => NotBegunStep::Stepped,
            Outcome::Begin => {
                let begun = match lane.as_mut() {
                    Some(lane) => Self::begin_lane_finish(lane, coordinator),
                    None => return NotBegunStep::Idle,
                };
                match begun {
                    JointFinishDriver::Abandoned => {
                        let live = lane.take().expect("a begun lane holds");
                        let (error, summary) = Self::hold_joint_lane_for_exit(
                            live,
                            coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            warn,
                            None,
                        );
                        *seated_summary = Some(summary);
                        Self::keep_first_joint_error(first_error, coordinator, error);
                        *finish = JointFinishDriver::Abandoned;
                    }
                    begun => {
                        *finish = begun;
                    }
                }
                NotBegunStep::Began
            }
            Outcome::Fail(reason) => {
                let finished = match lane.as_mut() {
                    Some(inner) => inner.is_finished(),
                    None => return NotBegunStep::Idle,
                };
                // A finished lane's refusal latches a finish failure
                // and keeps the finite-stop verdict. A running-commit
                // refusal converts exactly like the Poll path (F2,
                // ruling E1): hold, name the stop, publish past it —
                // no latched finish failure, no run error. The gap
                // carries the disclosure, so whichever cursor sees
                // the refusal first, the run ends the same way.
                if finished {
                    if let Some(inner) = lane.as_mut() {
                        inner.note_joint_finish_failure(reason);
                    }
                    let live = lane.take().expect("a failed lane holds");
                    let (error, summary) = Self::hold_joint_lane_for_exit(
                        live,
                        coordinator,
                        "joint finish disposition required",
                        "joint finish abandoned for exit",
                        warn,
                        None,
                    );
                    *seated_summary = Some(summary);
                    // The held gap reuses the hold's own reason, so it
                    // cannot disagree with the first error: the hold
                    // already resolved graph refusal, machine latch,
                    // then fallback.
                    let held = error.error.clone();
                    Self::keep_first_joint_error(first_error, coordinator, error);
                    coordinator.note_scope_gap("joint finish held for exit".to_string(), held);
                } else {
                    // The terminal cursor holds without re-arm: running
                    // recovery belongs to the Poll path, and this step
                    // only ever sees the final drain. It names the same
                    // stop suffix, so the phase, any earlier re-arms
                    // and any recorded refusal stay diagnosable here
                    // too.
                    let inner = lane.as_ref().expect("a failed lane holds");
                    let suffix = Self::joint_lane_stop_suffix(
                        inner.joint_latched_phase(),
                        inner.joint_running_rearms(),
                        inner.joint_rearm_refusal(),
                    );
                    Self::disclose_joint_audit_refusal(
                        &mut *warn,
                        inner.joint_audit_refusal(),
                        inner.joint_latched_phase(),
                        inner.joint_audit_refusal_detail(),
                    );
                    let live = lane.take().expect("a failed lane holds");
                    let (_, summary) = Self::hold_joint_lane_for_exit(
                        live,
                        coordinator,
                        "joint commit disposition required",
                        "joint finish abandoned for lane stop",
                        warn,
                        None,
                    );
                    // The lane stopped with declared loss: the served
                    // post-commit summary reads Partial, like the Poll
                    // path.
                    *seated_summary = Some(summary);
                    if let Some(summary) = seated_summary.as_mut() {
                        summary.status = crate::inventory_semantics::SemanticCaptureStatus::Partial;
                    }
                    coordinator.note_scope_gap(
                        "semantic lane stopped".to_string(),
                        format!(
                            "{reason}{suffix}; broad inventory continues; semantic probes stay attached until exit",
                        ),
                    );
                }
                *finish = JointFinishDriver::Abandoned;
                NotBegunStep::Stepped
            }
        }
    }

    /// One retained §8.3 step for the final Joint lane (§6.1, §6.3),
    /// shared by the suspended tick and Publication disposal:
    /// NotBegun polls a pending commit or begins; a begun finish
    /// steps; an abandoned finish rests.
    pub(super) fn step_retained_joint_finish(&mut self) {
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
            if self.joint_commit_pending {
                // Snapshot before the step: a converting refusal
                // holds the lane, and the final report serves the
                // snapshot past the handoff, like the Poll path.
                self.snapshot_seated_summary();
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                let stepped = Self::step_not_begun_joint_finish(
                    &mut self.semantic,
                    &mut self.joint_finish,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut self.joint_commit_retries,
                    &mut warn,
                    &mut self.seated_summary,
                );
                match stepped {
                    NotBegunStep::Began => {
                        self.joint_commit_pending = false;
                        #[cfg(test)]
                        {
                            self.joint_commit_polls += 1;
                            self.joint_begin_calls += 1;
                        }
                    }
                    NotBegunStep::Stepped => {
                        // A converting refusal held the lane: the
                        // commit pends nothing further, like F2.
                        if self.semantic.is_none() {
                            self.joint_commit_pending = false;
                        }
                        #[cfg(test)]
                        {
                            self.joint_commit_polls += 1;
                        }
                    }
                    NotBegunStep::Idle => {}
                }
            } else {
                self.begin_final_joint_finish();
            }
            return;
        }
        if matches!(self.joint_finish, JointFinishDriver::Abandoned) {
            return;
        }
        #[cfg(test)]
        {
            self.joint_step_calls += 1;
        }
        self.snapshot_seated_summary();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        let outcome = Self::step_begun_joint_finish_with_warn(
            &mut self.semantic,
            &mut self.joint_finish,
            &mut *self.coordinator,
            &mut self.joint_first_error,
            &mut warn,
            None,
            &mut self.seated_summary,
        );
        if matches!(outcome, JointStepOutcome::WoundDown) {
            self.complete_final_joint_lane();
        }
    }

    /// Wind down the promotion-installed lane after an operator
    /// cancel: request stop and run the terminal sequence (whose
    /// drain is time-budgeted, never indefinite), then — once the
    /// Finish genuinely publishes with no pending semantic work left
    /// — release the lane, finish native cleanup under a bounded
    /// cancel budget with diagnostics bypassed past stderr, record
    /// the domain for completion-polled retire, and confirm the
    /// genuine end. Until publication
    /// completes the validating lane and its staged evidence stay:
    /// removing them would orphan pending work that no later
    /// publication could discharge. Joint lanes skip that gate and
    /// begin their Finish at once (the retire gate holds pending
    /// work instead). Manifest lanes are not promotion-managed and
    /// never wind down here.
    pub(super) fn wind_down_installed_promotion(
        &mut self,
        end: crate::inventory_promotion::PromotionEnd,
    ) {
        use crate::inventory_promotion::{PromotionOutcome, PromotionStatusUpdate};
        let Some(installed) = self.installed_promotion else {
            return;
        };
        if let Some(lane) = self.semantic.as_mut() {
            lane.request_semantic_stop();
        }
        // Joint lanes skip the blocking terminal sequence: the finish
        // driver owns them from here (§8.3).
        if !self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            self.run_semantic_terminal_sequence();
        }
        // A staged batch that has not published yet retries through
        // the kept lane at the staleness cadence, like the tick's
        // staged commit: never gap-spamming, never dropping.
        if self.semantic_staged && self.semantic.is_some() {
            let stale = self
                .semantic
                .as_ref()
                .and_then(|lane| lane.staged_semantic_age())
                .is_some_and(|age| age >= STAGED_SEMANTIC_MAX_AGE);
            if stale {
                let outcome = self.commit(false);
                if let Err(error) = outcome {
                    self.coordinator.note_scope_gap(
                        "semantic terminal commit failed".into(),
                        format!("{error:#}"),
                    );
                    if let Some(lane) = self.semantic.as_mut() {
                        lane.note_semantic_staged();
                    }
                }
                // The retry commit finalizes the kept lane's staged
                // batch past the terminal disclosure above: name
                // whatever it latched, on success and on failure
                // alike (finalization precedes publication).
                if let Some(lane) = self.semantic.as_mut() {
                    let mut warn = WarnSink {
                        display: &mut self.display,
                    };
                    name_latched_coverage_cause(lane, &mut warn);
                }
            }
        }
        let domain = self.semantic.as_ref().map(|lane| lane.domain());
        let joint = self.semantic.as_ref().is_some_and(Self::is_joint_lane);
        // Joint lanes skip the legacy staged-work gate and begin the
        // Finish at once: staged evidence cannot drain through a
        // gated lane, so holding here would wedge the wind-down
        // behind B forever. Pending work is handled by the retire
        // gate instead.
        let published = joint
            || (!self.semantic_staged
                && domain
                    .is_none_or(|domain| !self.coordinator.joint_domain_has_pending_work(domain)));
        if !published {
            // Terminal publication is incomplete: keep the validating
            // lane and its staged evidence; the next tick retries.
            // Nothing is confirmed and nothing retires yet.
            return;
        }
        self.installed_promotion = None;
        let Some(lane) = self.semantic.take() else {
            let update = PromotionStatusUpdate::new(
                installed.capture,
                installed.request,
                PromotionOutcome::Ended { reason: end },
            );
            if let Some(display) = self.display.as_mut() {
                display.set_promotion_status(update);
            }
            self.coordinator.note_scope_gap(
                "selected promotion ended".into(),
                format!(
                    "{} for c{} m{}",
                    end.label(),
                    installed.pair.caller(),
                    installed.pair.provider()
                ),
            );
            return;
        };
        if joint {
            // A's promotion finish (§8.6): the flag sets before a
            // fresh begin; the whole lane winds down in its retiring
            // domain. An in-flight finish keeps its state and
            // transfers into the winding; the flag stays clear (a
            // transferred finish is not A's promotion finish).
            let mut retiring = RetiringDomain::winding(lane, true);
            if matches!(self.joint_finish, JointFinishDriver::NotBegun) {
                self.coordinator.set_promotion_finish(true);
                #[cfg(test)]
                {
                    self.joint_begin_calls += 1;
                }
                let winding = retiring.winding.as_mut().expect("winding");
                let lane = winding.lane.as_mut().expect("winding lane");
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                match Self::begin_lane_finish(lane, &mut *self.coordinator) {
                    JointFinishDriver::Abandoned => {
                        let lane = winding.lane.take().expect("winding lane");
                        // A retiring lane never serves: its post-commit
                        // summary is dropped with the hold.
                        let (error, _) = Self::hold_joint_lane_for_exit(
                            lane,
                            &mut *self.coordinator,
                            "joint finish disposition required",
                            "joint finish abandoned for exit",
                            &mut warn,
                            Some(&mut winding.stop_disclosed),
                        );
                        Self::keep_first_joint_error(
                            &mut self.joint_first_error,
                            &mut *self.coordinator,
                            error,
                        );
                        winding.finish = JointFinishDriver::Abandoned;
                    }
                    begun => {
                        winding.finish = begun;
                    }
                }
            } else {
                retiring.winding.as_mut().expect("winding").finish = self.joint_finish;
                self.joint_finish = JointFinishDriver::NotBegun;
            }
            self.retiring = Some(retiring);
        } else {
            // Legacy lanes wind down at the wound-down phase; ticks
            // reap the detach and retire through the shared tail.
            let mut retiring = RetiringDomain::winding(lane, false);
            retiring.winding.as_mut().expect("winding").finish = JointFinishDriver::Published;
            self.retiring = Some(retiring);
        }
        let update = PromotionStatusUpdate::new(
            installed.capture,
            installed.request,
            PromotionOutcome::Ended { reason: end },
        );
        if let Some(display) = self.display.as_mut() {
            display.set_promotion_status(update);
        }
        self.coordinator.note_scope_gap(
            "selected promotion ended".into(),
            format!(
                "{} for c{} m{}",
                end.label(),
                installed.pair.caller(),
                installed.pair.provider()
            ),
        );
    }

    /// The domain currently retiring, if any: tests assert through
    /// this instead of the retained proof.
    #[cfg(test)]
    pub(super) fn retiring_domain(&self) -> Option<crate::attach::capture::NativeDomainId> {
        self.retiring.as_ref().map(|retiring| retiring.domain)
    }

    /// Whether a retiring winding's begun Joint finish still owns an
    /// unfinished publication: a Joint winding, not joined, its lane
    /// present, its finish Polling, with a publication pending. Only
    /// that finish can complete (or abandon) the publication.
    fn winding_finish_owns_publication(&self) -> bool {
        self.retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| {
                winding.joint
                    && !winding.joined
                    && winding.lane.is_some()
                    && matches!(winding.finish, JointFinishDriver::Polling)
            })
            && self.coordinator.publication_pending()
    }

    /// Who owns the standing Joint publication, if one stands: the
    /// seated Joint lane, else a Joint winding whose lane is still
    /// held (not joined), else no lane at all.
    fn publication_owner(&self) -> PublicationOwner {
        if !self.coordinator.publication_pending() {
            return PublicationOwner::Nothing;
        }
        if self.semantic.as_ref().is_some_and(Self::is_joint_lane) {
            return PublicationOwner::Seated;
        }
        if self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| winding.joint && !winding.joined && winding.lane.is_some())
        {
            return PublicationOwner::Winding;
        }
        PublicationOwner::Orphan
    }

    /// The one terminal owner of a standing Joint publication (§8.6),
    /// whoever owns it. Every terminal path calls this before it
    /// commits ([`TerminalPath`]): the direct stop's settle, the
    /// retained entry, the retained stuck hold and publication
    /// block, the final dispatcher and the drop. Per owner:
    /// - a winding finish steps on the settle cadence until it
    ///   publishes, bounded like the seated settle (a second signal
    ///   or the bound holds its lane); the stuck, final and drop
    ///   paths hold it at once;
    /// - the seated lane settles on the direct stop (its settle bound
    ///   escalates), stays with the retained seated commit poll on
    ///   the retained entry and block (the poll resumes it and the
    ///   stuck bound holds it), and is held on the final and stuck
    ///   paths;
    /// - no owner: the coordinator abandons it ownerless.
    ///
    /// Holds and abandons go through the total abandon, so no arm
    /// can leave a publication standing; a backstop abandons ownerless
    /// whatever an arm still left, and the drop abandons without a
    /// commit (the view is already out). Each pass leaves one typed
    /// record.
    pub(super) fn own_terminal_joint_publications(&mut self, path: TerminalPath) {
        let bound = terminal_settle_bound();
        // The record names what stood when the path reached the owner,
        // before the direct stop's settle below may resolve it.
        let mut entry = Some((
            self.publication_owner(),
            self.coordinator.joint_publication_phase(),
        ));
        // The direct stop settles a begun seated finish first, whether
        // or not a publication stands: the finish (its detach included)
        // completes before the lane stops, as it always did.
        match path {
            TerminalPath::DirectStop => self.settle_joint_finish_with_bound(bound),
            TerminalPath::RetainedEntry
            | TerminalPath::RetainedStuck
            | TerminalPath::RetainedDispose
            | TerminalPath::FinalDispatch
            | TerminalPath::Drop => {}
        }
        // A winding and a seated owner never coexist (a lane seats only
        // after the winding retired), but two rounds cover both if so.
        for _ in 0..2 {
            let (owner, phase) = entry.take().unwrap_or_else(|| {
                (
                    self.publication_owner(),
                    self.coordinator.joint_publication_phase(),
                )
            });
            let mut resolution = match owner_arm(owner) {
                PublicationOwner::Nothing => TerminalResolution::NothingStood,
                PublicationOwner::Winding => match path {
                    TerminalPath::DirectStop
                    | TerminalPath::RetainedEntry
                    | TerminalPath::RetainedDispose => {
                        self.settle_winding_joint_finish_with_bound(bound);
                        if self.publication_owner() == PublicationOwner::Winding {
                            // A NotBegun or Published winding the settle
                            // loop does not step: hold it.
                            self.hold_winding_finish_for_exit(path.cause());
                        }
                        self.winding_resolution()
                    }
                    TerminalPath::RetainedStuck | TerminalPath::FinalDispatch => {
                        self.hold_winding_finish_for_exit(path.cause());
                        TerminalResolution::Abandoned
                    }
                    TerminalPath::Drop => {
                        self.abandon_owned_publication_at_drop(owner, path.cause());
                        TerminalResolution::Abandoned
                    }
                },
                PublicationOwner::Seated => match path {
                    TerminalPath::DirectStop => {
                        self.settle_joint_finish_with_bound(bound);
                        if self.publication_owner() == PublicationOwner::Seated {
                            self.escalate_joint_finish(path.cause());
                        }
                        if self.coordinator.publication_pending()
                            || matches!(self.joint_finish, JointFinishDriver::Abandoned)
                        {
                            TerminalResolution::Abandoned
                        } else {
                            TerminalResolution::Finished
                        }
                    }
                    TerminalPath::RetainedEntry | TerminalPath::RetainedDispose => {
                        TerminalResolution::SeatedCommitResumes
                    }
                    TerminalPath::RetainedStuck => {
                        self.hold_seated_lane_for_retained_stuck();
                        TerminalResolution::Abandoned
                    }
                    TerminalPath::FinalDispatch => {
                        self.escalate_joint_finish(path.cause());
                        TerminalResolution::Abandoned
                    }
                    TerminalPath::Drop => {
                        self.abandon_owned_publication_at_drop(owner, path.cause());
                        TerminalResolution::Abandoned
                    }
                },
                PublicationOwner::Orphan => {
                    self.coordinator
                        .abandon_ownerless_joint_publication(format!(
                            "{}; no lane owned it",
                            path.cause()
                        ));
                    TerminalResolution::Abandoned
                }
            };
            // Backstop: nothing but the retained seated commit may
            // leave a publication standing past this owner.
            if resolution != TerminalResolution::SeatedCommitResumes
                && self.coordinator.publication_pending()
            {
                self.coordinator
                    .abandon_ownerless_joint_publication(format!(
                        "{}; its owner left it standing",
                        path.cause()
                    ));
                resolution = TerminalResolution::Abandoned;
            }
            // The drop runs after the final view: its abandon's gap
            // stages with no commit left to publish it, so the
            // operator line is its disclosure.
            if path == TerminalPath::Drop
                && resolution == TerminalResolution::Abandoned
                && let Some(line) = Self::held_live_publication_line(None, true)
            {
                Self::warn_recorded(&mut self.display, &line);
            }
            let record = TerminalPublicationRecord {
                path,
                owner,
                phase,
                resolution,
            };
            #[cfg(test)]
            TERMINAL_RECORDS_FOR_TEST.with(|records| records.borrow_mut().push(record));
            #[cfg(not(test))]
            let _ = record;
            if resolution == TerminalResolution::SeatedCommitResumes
                || !self.coordinator.publication_pending()
            {
                return;
            }
        }
    }

    /// How a stepped winding left its publication: abandoned when its
    /// finish was held, else finished.
    fn winding_resolution(&self) -> TerminalResolution {
        let held = self
            .retiring
            .as_ref()
            .and_then(|retiring| retiring.winding.as_ref())
            .is_some_and(|winding| matches!(winding.finish, JointFinishDriver::Abandoned));
        if held || self.coordinator.publication_pending() {
            TerminalResolution::Abandoned
        } else {
            TerminalResolution::Finished
        }
    }

    /// The drop's arm: abandon the standing publication with its
    /// owner's lane and frame, staging the named gap without a commit
    /// (the final view is already out) and without taking the lane:
    /// the drop's own retention holds it as before.
    fn abandon_owned_publication_at_drop(&mut self, owner: PublicationOwner, cause: &str) {
        let lane = match owner {
            PublicationOwner::Seated => self.semantic.as_mut(),
            PublicationOwner::Winding => self
                .retiring
                .as_mut()
                .and_then(|retiring| retiring.winding.as_mut())
                .and_then(|winding| winding.lane.as_mut()),
            PublicationOwner::Nothing | PublicationOwner::Orphan => None,
        };
        match lane {
            Some(lane) => {
                let frame = lane.take_joint_frame_for_abandon();
                self.coordinator.abandon_unfinished_joint_publication(
                    lane,
                    frame,
                    cause.to_string(),
                );
            }
            None => {
                self.coordinator
                    .abandon_ownerless_joint_publication(cause.to_string());
            }
        }
    }

    /// The winding settle above with an explicit wall bound (tests
    /// pose a short one; production passes the finish settle
    /// backstop). The bound's gap measures total time, like the
    /// seated settle's.
    fn settle_winding_joint_finish_with_bound(&mut self, bound: Duration) {
        let start = Instant::now();
        let mut polls = 0u64;
        while self.winding_finish_owns_publication() {
            if self.second_signal.is_some_and(|signal| signal()) {
                self.hold_winding_finish_for_exit("second stop during joint finish");
                return;
            }
            if start.elapsed() >= bound {
                self.coordinator.note_scope_gap(
                    "joint finish settle bound reached".to_string(),
                    format!(
                        "promotion wind-down finish did not complete within {}s across {} settle polls; abandoning it for exit",
                        start.elapsed().as_secs(),
                        polls,
                    ),
                );
                self.hold_winding_finish_for_exit("joint finish settle bound reached");
                return;
            }
            let started = Instant::now();
            let outcome = {
                let mut warn = WarnSink {
                    display: &mut self.display,
                };
                // A retiring lane never serves: its hold summary goes
                // to a scratch, never the seated snapshot.
                let mut scratch_summary = None;
                let winding = self
                    .retiring
                    .as_mut()
                    .and_then(|retiring| retiring.winding.as_mut())
                    .expect("the winding checked above");
                Self::step_begun_joint_finish_with_warn(
                    &mut winding.lane,
                    &mut winding.finish,
                    &mut *self.coordinator,
                    &mut self.joint_first_error,
                    &mut warn,
                    Some(&mut winding.stop_disclosed),
                    &mut scratch_summary,
                )
            };
            polls += 1;
            if !matches!(outcome, JointStepOutcome::Stayed) {
                return;
            }
            let elapsed = started.elapsed();
            if elapsed < Duration::from_millis(10) {
                std::thread::sleep(Duration::from_millis(10) - elapsed);
            }
        }
    }

    /// Hold the retiring winding's lane for exit with `cause`: the
    /// hold abandons the unfinished publication, discloses the
    /// winding's stop counts through its once-gate and commits; the
    /// first error keeps. The same "held for exit" gap as a seated
    /// escalation names a cause no machine latch named.
    fn hold_winding_finish_for_exit(&mut self, cause: &str) {
        let Some(winding) = self
            .retiring
            .as_mut()
            .and_then(|retiring| retiring.winding.as_mut())
        else {
            return;
        };
        let Some(lane) = winding.lane.take() else {
            return;
        };
        let latched = lane.joint_finish_disposition_required();
        let finished = lane.is_finished();
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        // A retiring lane never serves: its post-commit summary is
        // dropped with the hold.
        let (error, _) = Self::hold_joint_lane_for_exit(
            lane,
            &mut *self.coordinator,
            cause,
            "joint finish abandoned for exit",
            &mut warn,
            Some(&mut winding.stop_disclosed),
        );
        winding.finish = JointFinishDriver::Abandoned;
        Self::keep_first_joint_error(&mut self.joint_first_error, &mut *self.coordinator, error);
        if finished || !latched {
            self.coordinator
                .note_scope_gap("joint finish held for exit".to_string(), cause.to_string());
        }
    }

    /// Arm the retiring winding's stop-disclosed flag: the winding was
    /// checked above at every caller.
    pub(super) fn arm_winding_stop_disclosed(retiring: &mut Option<RetiringDomain>) {
        retiring
            .as_mut()
            .expect("winding checked above")
            .winding
            .as_mut()
            .expect("winding checked above")
            .stop_disclosed = true;
    }

    /// Disclose a promotion lane that never joined its wind-down: no
    /// ticks follow the stop, so the lane is held for exit at drop
    /// and this gap — recorded before the final commit — publishes
    /// that. A Joint winding that never disclosed also discloses its
    /// stop counts here, like every other hold; a lane that already
    /// disclosed (joined, held, or a legacy lane disclosed at
    /// wind-down) stays quiet. Once-only per winding: the disclosed
    /// flag keeps every later call — from any stop path — silent. The
    /// flag arms after the counts leg uses the shared once-gate, so
    /// the join tail, the stop path and the exit hold all disclose
    /// through the one gate.
    pub(super) fn record_unjoined_winding_gap(&mut self) {
        let joint = self.retiring.as_ref().and_then(|retiring| {
            retiring
                .winding
                .as_ref()
                .filter(|winding| winding.lane.is_some())
                .map(|winding| winding.joint)
        });
        let Some(joint) = joint else {
            return;
        };
        if !stop_counts_owed(
            self.retiring
                .as_ref()
                .expect("winding checked above")
                .winding
                .as_ref()
                .expect("winding checked above")
                .stop_disclosed,
        ) {
            return;
        }
        self.coordinator.note_scope_gap(
            "promotion wind-down held for exit".to_string(),
            if joint {
                "stop during a Joint promotion finish; the lane is held for exit".to_string()
            } else {
                "stop during a legacy wind-down; the lane is held for exit".to_string()
            },
        );
        // The drop hold stays silent, so the stop path is an
        // undisclosed winding's only disclosure: readable counts go
        // through the shared helper before the final commit, while
        // unreadable counts name a gap instead of printing invented
        // zeros.
        let undisclosed = self.retiring.as_ref().and_then(|retiring| {
            retiring.winding.as_ref().filter(|winding| {
                winding.joint
                    && winding.lane.is_some()
                    && !winding.joined
                    && !matches!(winding.finish, JointFinishDriver::Abandoned)
            })
        });
        let Some(undisclosed) = undisclosed else {
            Self::arm_winding_stop_disclosed(&mut self.retiring);
            return;
        };
        if !undisclosed.lane.as_ref().is_some_and(|lane| lane.is_live()) {
            self.coordinator.note_scope_gap(
                "winding lane key-operation counts unknown".to_string(),
                "stop held the winding lane with its counts unreadable; \
                 its key-operation counts after the promotion began are unknown"
                    .to_string(),
            );
            Self::arm_winding_stop_disclosed(&mut self.retiring);
            return;
        }
        let counts = {
            let retiring = self
                .retiring
                .as_mut()
                .expect("undisclosed winding checked above");
            let lane = retiring
                .winding
                .as_mut()
                .expect("undisclosed winding checked above")
                .lane
                .as_mut()
                .expect("undisclosed winding checked above");
            SemanticStopCounts::read(lane, &mut *self.coordinator)
        };
        let mut warn = WarnSink {
            display: &mut self.display,
        };
        {
            let winding = self
                .retiring
                .as_mut()
                .expect("undisclosed winding checked above")
                .winding
                .as_mut()
                .expect("undisclosed winding checked above");
            disclose_stop_counts_once(winding, &counts, &mut *self.coordinator, &mut warn);
        }
        Self::arm_winding_stop_disclosed(&mut self.retiring);
    }

    /// Bind the dashboard's promotion control to this run's capture
    /// (DR37 ordinary enable). Headless runs have no display and stay
    /// unbound; a bound display keeps its capture (a second enable
    /// never rebinds it). Returns whether the control is bound to
    /// `capture` afterwards.
    pub(super) fn enable_run_promotion(
        &mut self,
        capture: crate::inventory_promotion::CaptureId,
    ) -> bool {
        self.display
            .as_mut()
            .is_some_and(|display| display.promotion_enable(capture))
    }

    /// Install the native completion minter (DR37 A→B). Run setup
    /// calls this once the native lane lands its source; until then
    /// the field stays `None` and retiring domains hold.
    pub(super) fn set_completion_source(
        &mut self,
        source: Box<dyn crate::inventory_promotion::lifecycle::NativeCompletionSource>,
    ) {
        self.completion_source = Some(source);
    }

    /// Schedule one pre-view baseline acquisition (DR37 ordinary
    /// scheduling): while the display's candidate frame carries a
    /// cursor pair no batch names, acquire a single-target batch for
    /// that pair through the retained capture and stage it for the
    /// next draw, which commits it with that draw's revision. The
    /// service hook runs before the display tick, so a demand raised
    /// for a still-undrawn frame acquires ahead of its qualifying
    /// draw. At most one attempt per frame/caller (failures stay
    /// quiet until a new frame or cursor); scan-only runs (no
    /// capture), cgroup scope (the resolver refuses it) and missing
    /// custody skip without native work. Called from the
    /// capture-service hook, sharing the service tick.
    pub(super) fn schedule_promotion_baseline(
        &mut self,
        capture: Option<&mut dyn crate::inventory_capture::CaptureLane<crate::process::PidPin>>,
    ) {
        let Some(display) = self.display.as_ref() else {
            return;
        };
        let Some((capture_id, frame, pair)) = display.baseline_demand() else {
            return;
        };
        // Selected preparation supports PID and system parents only;
        // the resolver fails cgroup closed, so no acquisition starts
        // for it.
        if matches!(self.scope, InventoryRunScope::Cgroup) {
            return;
        }
        let Some(lane) = capture else {
            return;
        };
        let caller = crate::discovery::caller_registry::CallerId(pair.caller());
        let Ok((original, incarnation)) = self.coordinator.prepare_selected_caller_custody(caller)
        else {
            return;
        };
        let Ok(window) =
            crate::attach::capture::ReadWindow::new(1, Instant::now() + PROMOTION_BASELINE_WINDOW)
        else {
            return;
        };
        let target = crate::attach::selected_detailed::baseline::BaselineTarget {
            caller,
            incarnation,
            original,
        };
        let registry = self.coordinator.registry();
        let mut reserve = |bytes| registry.reserve_semantic_storage(bytes);
        match lane.query_promotion_baselines(
            capture_id,
            frame,
            std::slice::from_ref(&target),
            window,
            &mut reserve,
        ) {
            Ok(batch) => {
                if let Some(display) = self.display.as_mut() {
                    display.note_baseline_batch(std::sync::Arc::new(batch), pair);
                }
            }
            Err(_) => {
                if let Some(display) = self.display.as_mut() {
                    display.note_baseline_failed(pair);
                }
            }
        }
    }

    /// Resolve one taken request into its preparation bundle plus the
    /// native CAS source (DR37 resolver): the qualified parent scope,
    /// a live run window, the clicked provider's attested subset
    /// minted twice over the same retained sources, the caller's
    /// original custody, and the pre-view baseline the viewed frame
    /// carries. Every missing input fails closed on its own axis;
    /// permission is checked before custody and baseline, so an
    /// uncovered pair reports no manifest permission even when the
    /// caller or view would also refuse.
    pub(super) fn resolve_preparation_job(
        &mut self,
        request: &crate::inventory_promotion::PromotionRequest,
    ) -> Result<
        (
            crate::inventory_promotion::lifecycle::PreparationBundle,
            Box<dyn crate::inventory_promotion::lifecycle::NativeActivationSource>,
        ),
        crate::inventory_promotion::PromotionRefusal,
    > {
        use crate::inventory_promotion::PromotionRefusal;
        // Selected preparation supports PID and system parents; cgroup
        // migration is unqualified (the native owner refuses it), so
        // resolve fails closed before loading any BPF.
        let parent = match self.scope {
            InventoryRunScope::Pid(pid) => Scope::Pid(pid),
            InventoryRunScope::System => Scope::System,
            InventoryRunScope::Cgroup => return Err(PromotionRefusal::ScopeUnsupported),
        };
        // A dead run takes no new preparation: starting BPF loads for
        // it wastes seconds and can never install.
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(PromotionRefusal::ScopeEnded);
        }
        // One preparation quantum: a single original bounds the rows;
        // the deadline bounds the bootstrap queries plus one joined
        // fallback settle. BPF loads run outside this window, like the
        // manifest lane; run-end cancel still wins via the service.
        let window = crate::attach::capture::ReadWindow::new(
            1,
            Instant::now() + SELECTED_PREPARATION_WINDOW,
        )
        .map_err(|_| PromotionRefusal::ScopeEnded)?;
        // Manifest permission for the clicked provider, minted twice:
        // the attach seal consumes one mint, the other stays the
        // conversion envelope.
        let attach = self
            .coordinator
            .prepare_selected_subset(request.provider())?;
        let convert = self
            .coordinator
            .prepare_selected_subset(request.provider())?;
        let (original, incarnation) = self
            .coordinator
            .prepare_selected_caller_custody(request.caller())?;
        // Pre-view agreement: the request's immutable viewed frame
        // must carry the genuine acquisition batch for this original.
        let baseline = request
            .viewed()
            .baseline()
            .ok_or(PromotionRefusal::StaleView)
            .and_then(|batch| {
                batch
                    .for_request(request, &original, incarnation)
                    .map_err(|_| PromotionRefusal::StaleView)
            })?;
        Ok((
            crate::inventory_promotion::lifecycle::PreparationBundle {
                attach,
                convert,
                baseline,
                original,
                parent,
                backend: self.attach_backend,
                window,
            },
            Box::new(crate::attach::selected_detailed::NativeActivationMinter::new()),
        ))
    }
}

impl Drop for ClassicDriver<'_> {
    /// Teardown retention: a held install handoff reclaims into the
    /// service for genuine disposal, and the service's own drop
    /// retains it for process lifetime. A handoff the service will
    /// not take back (unreachable: install implies outstanding)
    /// retains its lane directly rather than stranding it. A
    /// promotion lane still winding down is held for exit the same
    /// way: no ticks follow the stop, so the detach would otherwise
    /// drop unjoined mid-cleanup; the stop path already recorded its
    /// gap and stop counts before the final commit.
    fn drop(&mut self) {
        // A publication still standing at teardown abandons (named
        // gap, no commit) before the holds below take its lane.
        self.own_terminal_joint_publications(TerminalPath::Drop);
        if let Some(retiring) = self.retiring.as_mut()
            && let Some(winding) = retiring.winding.as_mut()
            && let Some(lane) = winding.lane.take()
        {
            // Snapshot the winding lane's decoder total before the
            // exit hold takes it out of reach: the tails print after
            // this drop. An already-joined shell skips it: the join
            // stored the total while the drain still read, and the
            // shell now reads unknown.
            if !winding.joined {
                self.coordinator
                    .note_joint_decoder_malformed(lane.joint_decoder_malformed());
            }
            ExitRetention::hold(lane);
        }
        let Some(pending) = self.pending_install.take() else {
            return;
        };
        if let Err(pending) = self.lifecycle.reclaim_install(
            pending,
            Some(crate::inventory_promotion::PromotionEnd::RunStopped),
        ) {
            let (_proof, lane, capacity) = pending.into_parts();
            drop(capacity);
            crate::inventory_promotion::lifecycle::SelectedLifecycleService::retain_lane_for_process_exit(
                lane,
            );
        }
    }
}
