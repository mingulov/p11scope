//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/driver.rs

use super::*;

/// The deferred scan-seal lane start (DEMO-4): whether it is still owed,
/// what it has seen of the providers, and the scope it starts over.
pub(in crate::inventory) struct ScanSeal {
    /// With `--key-operations` and no manifest no subset exists before the
    /// first discovery pass, so the lane start retries after
    /// engine-changing passes until a scan-derived subset mints (then this
    /// clears). Never set when a manifest was given.
    pending: bool,
    /// The run's attach scope: `Scope::from(scope)` for PID and system
    /// runs, the run's `Scope::Cgroup` for cgroup runs (which
    /// `InventoryRunScope` cannot carry), so the lane's BPF membership
    /// gate matches the run.
    scope: Scope,
    /// The settle, per provider (see [`ScanSealSettle`]).
    settle: ScanSealSettle,
}

impl ScanSeal {
    pub(in crate::inventory) fn new(scope: Scope, pending: bool, settle: ScanSealSettle) -> Self {
        Self {
            pending,
            scope,
            settle,
        }
    }

    pub(in crate::inventory) fn scope(&self) -> &Scope {
        &self.scope
    }

    #[cfg(test)]
    pub(in crate::inventory) fn set_scope(&mut self, scope: Scope) {
        self.scope = scope;
    }

    #[cfg(test)]
    pub(in crate::inventory) fn pending(&self) -> bool {
        self.pending
    }

    #[cfg(test)]
    pub(in crate::inventory) fn set_pending(&mut self, pending: bool) {
        self.pending = pending;
    }

    #[cfg(test)]
    pub(in crate::inventory) fn settle(&self) -> &ScanSealSettle {
        &self.settle
    }

    #[cfg(test)]
    pub(in crate::inventory) fn settle_mut(&mut self) -> &mut ScanSealSettle {
        &mut self.settle
    }
}

impl ClassicDriver<'_> {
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
    pub(in crate::inventory) fn attempt_deferred_scan_seal(&mut self, engine_scope: Scope) {
        if self.seat.is_taken() {
            // Seated: every later pass names the unadmitted providers it
            // sees, so one that arrives and leaves between two terminal
            // snapshots is still disclosed.
            self.disclose_post_seat_scan_seal_pending();
            return;
        }
        if self.seat.is_empty() && self.scan_seal.pending {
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
            if self.stop.requested()
                || self.stop.suspended()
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
                    self.scan_seal.settle.seated = match (live, lane.key_tracking_linked()) {
                        (false, _) => SeatedLane::Inert,
                        (true, false) => SeatedLane::Ordinary,
                        (true, true) => SeatedLane::KeyTracking,
                    };
                    self.coordinator.count_calls_of(&lane);
                    self.seat.install(lane);
                    self.scan_seal.pending = false;
                    self.disclose_scan_seal_settle();
                    if self.scan_seal_pending_applies() {
                        self.disclose_scan_seal_changed_before_start(&missing);
                        let present = self.scan_seal.settle.last.clone().unwrap_or_default();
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
    pub(in crate::inventory) fn settle_scan_seal(&mut self) -> Option<ScanSealAdmission> {
        if let Some(took) = self.coordinator.since_first_scan_began() {
            self.scan_seal.settle.time_first_scan(took);
        }
        // A pass without a new scan holds: it neither counts nor
        // breaks a streak, and never starts over an older scan.
        let ScanSealPeek::Scan(peek) = scan_seal_peek_sets(self.coordinator) else {
            return None;
        };
        if let Some(paths) = &peek {
            self.scan_seal.settle.note_paths(paths);
        }
        match self
            .scan_seal
            .settle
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
    pub(in crate::inventory) fn warn_start_refused_once(&mut self, line: String) {
        let settle = &mut self.scan_seal.settle;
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
    pub(in crate::inventory) fn disclose_scan_seal_pending(
        &mut self,
        present: &BTreeSet<ScanSealProvider>,
    ) -> bool {
        let pending = self.scan_seal.settle.take_pending(present);
        let lane = self.scan_seal.settle.seated;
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
    pub(in crate::inventory) fn scan_seal_pending_applies(&self) -> bool {
        self.seat.is_taken()
            && self.scan_seal.settle.admitted.is_some()
            && self.scan_seal.settle.seated != SeatedLane::Inert
    }

    /// Name each admitted provider the start mint did not find, so the
    /// start never narrows silently (defensive: peek and mint read one
    /// stashed scan, so this is normally empty). Each is marked noted,
    /// so a later sighting under its old identity is not named twice.
    pub(in crate::inventory) fn disclose_scan_seal_changed_before_start(
        &mut self,
        missing: &BTreeSet<crate::discovery::identity::PinnedContentKey>,
    ) {
        for key in missing {
            let id = ScanSealProvider::Content(key.clone());
            let path = self
                .scan_seal
                .settle
                .paths
                .get(&id)
                .cloned()
                .unwrap_or_default();
            self.scan_seal.settle.pending_noted.insert(id);
            let lane = self.scan_seal.settle.seated;
            self.coordinator
                .note_scope_gap(lane.pending_subject().into(), lane.changed_reason(&path));
        }
    }

    /// One unrestricted peek after the seat: name each provider it sees
    /// that the seat did not admit (once per run; past the named cap,
    /// counted). True when anything staged.
    pub(in crate::inventory) fn disclose_post_seat_scan_seal_pending(&mut self) -> bool {
        if !self.scan_seal_pending_applies() {
            return false;
        }
        let ScanSealPeek::Scan(Some(paths)) = scan_seal_peek_sets(self.coordinator) else {
            return false;
        };
        let present: BTreeSet<ScanSealProvider> = paths.keys().cloned().collect();
        self.scan_seal.settle.note_paths(&paths);
        self.disclose_scan_seal_pending(&present)
    }

    /// Terminal pending disclosure: the last post-seat peek, then the
    /// aggregate count of sightings past the named cap.
    pub(in crate::inventory) fn disclose_terminal_scan_seal_pending(&mut self) -> bool {
        let named = self.disclose_post_seat_scan_seal_pending();
        let unnamed = self.scan_seal.settle.take_pending_unnamed();
        if unnamed > 0 {
            let lane = self.scan_seal.settle.seated;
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
    pub(in crate::inventory) fn disclose_unseated_scan_seal(&mut self) -> bool {
        if !self.scan_seal.pending || self.seat.is_taken() {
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
        // With none of the named files in use, a longer run finds nothing.
        let reason = if let Some(step) = self.coordinator.module_next_step() {
            step
        } else if self.scan_seal.settle.peeked() {
            unseated_scan_seal_reason(passes, self.scan_seal.settle.longest())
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
        self.scan_seal.pending = false;
        true
    }

    /// Name a settle that outlasted a set change: confirming an
    /// unchanged set is not news.
    pub(in crate::inventory) fn disclose_scan_seal_settle(&mut self) {
        if !self.scan_seal.settle.changed {
            return;
        }
        self.coordinator.note_scope_gap(
            "scan seal settled".into(),
            format!(
                "the scan seal waited {} passes for the provider set to settle",
                self.scan_seal.settle.waited
            ),
        );
    }
}
