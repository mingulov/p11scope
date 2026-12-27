//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/inventory/semantics.rs

use super::*;
use crate::attach::JudgedFiles;

impl AttestedSemanticLane {
    #[cfg(test)]
    pub(crate) fn with_pending_h3_continuation<R>(
        &self,
        inspect: impl FnOnce(PendingH3Continuation<'_>) -> R,
    ) -> Option<R> {
        #[cfg(test)]
        if let Some(io) = &self.sub.test_io {
            let mut inspect = Some(inspect);
            let mut result = None;
            io.inspect_pending_h3(&mut |capture, stash, producers| {
                let inspect = inspect.take().expect("one actual H0 owner");
                result = Some(inspect(PendingH3Continuation {
                    capture,
                    stash,
                    producers,
                }));
            });
            return result;
        }
        let live = self.live.as_ref()?;
        if live.gate.finished() {
            return None;
        }
        let producers = live.session.drain_producers()?;
        Some(inspect(PendingH3Continuation {
            capture: &live.capture,
            stash: &live.stashed_refresh,
            producers: &producers,
        }))
    }
    pub(crate) fn start(
        subset: AttestedSubset,
        _scope: &Scope,
        _backend: BackendSelection,
    ) -> Result<Self, SemanticRefusal> {
        // The shell: no Detailed Session, maps, links or cursor. Live
        // startup is `start_live`; the shell refuses H0-driving work.
        if subset.plan().slots.is_empty() {
            return Err(SemanticRefusal::Unattested);
        }
        let domain = NativeDomainId::try_mint().map_err(|_| SemanticRefusal::Unavailable)?;
        Ok(Self {
            subset,
            domain,
            live: None,
            startup_failed: false,
            stop: StopRecord::new(),
            wind_down: WindDown::default(),
            coverage: CoverageLatch::default(),
            cadence: CommitCadence::default(),
            calls_taken: CallsTaken::default(),
            shed: CallShed::default(),
            ring_loss: RingLoss::default(),
            length_loss: LengthLoss::default(),
            #[cfg(test)]
            sub: Substitute::default(),
            #[cfg(test)]
            script: JointScript::default(),
            #[cfg(test)]
            posed: ScriptedCounts::default(),
        })
    }

    /// First-drain stamp of a retained image, for registration
    /// backdating: the calls were observed then, even though the binding
    /// proof only completed later. `None` for images that were never
    /// retained (including every pre-attach image, which sheds at once).
    pub(crate) fn retained_registration_ns(&self, image: ImageIdentity) -> Option<u64> {
        #[cfg(test)]
        if let Some(io) = &self.sub.test_io {
            return io.retained_registration_ns(image);
        }
        self.live
            .as_ref()
            .and_then(|live| live.capture.retained_registration_ns(image))
    }

    /// Live startup over two subset mints from the same retained accepted
    /// sources: `attach_subset` seals the Session attachment (it is
    /// consumed by the seal), `convert_subset` stays the lane's
    /// conversion envelope. A second mint fails only when the retained
    /// inputs moved under the startup, which refuses honestly. The
    /// minted shell domain is replaced with the Session's native domain.
    /// A journal request starts the linked session; `None` stays ordinary.
    pub(crate) fn start_live(
        attach_subset: AttestedSubset,
        convert_subset: AttestedSubset,
        scope: &Scope,
        backend: BackendSelection,
        journal: Option<&crate::attach::journal::JournalSpec>,
    ) -> Result<Self, SemanticRefusal> {
        if convert_subset.plan().slots.is_empty() {
            return Err(SemanticRefusal::Unattested);
        }
        let (session, attached) = Session::start_attested(attach_subset, scope, backend, journal)
            .map_err(|error| {
            let refusal = error.refusal();
            // The typed refusal names the site; the operator also needs
            // the stage's own cause (a factory or decode error carries
            // detail the typed code cannot), once per refused start.
            emit_start_refused_line(start_refused_line(journal.is_some(), &refusal, &error));
            refusal
        })?;
        Self::from_live_owner(session, attached, convert_subset).map_err(|(_, reason)| reason)
    }

    /// Share the real H0 construction with selected startup. A rejected owner
    /// returns its Session so selected preparation can retain and join cleanup.
    /// This private helper cannot extract a usable provisional lane for callers.
    #[allow(clippy::result_large_err)] // Cold startup path: a rejected owner returns its Session for retained joined cleanup.
    pub(super) fn from_live_owner(
        session: Session,
        attached: AttachedSemanticSet,
        convert_subset: AttestedSubset,
    ) -> Result<Self, (Session, SemanticRefusal)> {
        if convert_subset.plan().slots.is_empty() {
            return Err((session, SemanticRefusal::Unattested));
        }
        if session
            .validate_semantic_set(&attached, JudgedFiles::All)
            .is_err()
        {
            return Err((
                session,
                SemanticRefusal::Attachment(AttachmentSite::LiveRevalidate),
            ));
        }
        let Some(domain) = session.native_domain() else {
            return Err((session, SemanticRefusal::Unavailable));
        };
        let calls_taken = session.calls_taken();
        let capture = match SemanticCapture::new(&session, TickLimits::default()) {
            Ok(capture) => capture,
            Err(_) => return Err((session, SemanticRefusal::Unavailable)),
        };
        let coverage = CoverageLatch::of(&capture);
        Ok(Self {
            subset: convert_subset,
            domain,
            live: Some(Box::new(LiveLane {
                session,
                capture,
                attached,
                gate: LiveGate::default(),
                tally: LiveTally::default(),
                scans: ScanLedger::default(),
                drain: DrainAccount::default(),
                stashed_refresh: RefreshReceiptStash::new(),
                joint_machine: None,
            })),
            startup_failed: false,
            stop: StopRecord::new(),
            wind_down: WindDown::default(),
            coverage,
            cadence: CommitCadence::default(),
            calls_taken,
            shed: CallShed::default(),
            ring_loss: RingLoss::default(),
            length_loss: LengthLoss::default(),
            #[cfg(test)]
            sub: Substitute::default(),
            #[cfg(test)]
            script: JointScript::default(),
            #[cfg(test)]
            posed: ScriptedCounts::default(),
        })
    }

    /// Whether live startup was attempted and refused. The shell stays
    /// for summary; it drives no H0 work.
    pub(crate) fn mark_startup_failed(&mut self) {
        self.live = None;
        self.startup_failed = true;
    }

    /// Whether this lane is a startup-failed shell (see
    /// [`Self::mark_startup_failed`]).
    pub(crate) fn startup_failed(&self) -> bool {
        self.startup_failed
    }

    pub(crate) fn subset(&self) -> &AttestedSubset {
        &self.subset
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// Stamp the lane's latest batch staged: the driver calls this
    /// when it stages a tick batch for commit.
    pub(crate) fn note_semantic_staged(&mut self) {
        self.cadence.note_staged();
    }

    /// Clear the staged stamp: the driver calls this when a commit
    /// publishes the staged quantum.
    pub(crate) fn note_semantic_published(&mut self) {
        self.cadence.note_published();
        #[cfg(test)]
        if let Some(io) = self.sub.test_io.as_mut() {
            io.semantic_published();
        }
    }

    /// How long the staged quantum has awaited publication, if one is
    /// staged: the driver commits stale staged evidence on tick.
    pub(crate) fn staged_semantic_age(&self) -> Option<Duration> {
        self.cadence.staged_age()
    }

    /// Backdate the staged stamp (tests age a staged batch without
    /// sleeping through the staleness deadline).
    #[cfg(test)]
    pub(crate) fn age_staged_for_test(&mut self, at: Instant) {
        self.cadence.pose_staged_at_for_test(at);
    }

    /// Install tests-only substituted H0 I/O (see [`LaneTestIo`]):
    /// the lane then drives the real H0 decisions through it, so tests
    /// exercise the production finalize path without a live Session.
    /// Production never installs it.
    #[cfg(test)]
    pub(crate) fn install_test_io(&mut self, mut io: Box<dyn LaneTestIo>) {
        io.adopt_coverage_cell(self.coverage.cell());
        self.sub.test_io = Some(io);
    }
}
