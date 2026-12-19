//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/inventory/mod.rs

use super::*;

/// The §8.3 item-7 commit rule: storage-retryable refusals stay up
/// to 100 hooks; anything else fails the finish. Shared by the
/// winding and final-lane NotBegun steps.
pub(super) fn note_commit_refusal_once(
    retries: &mut u16,
    reason: crate::inventory_semantics::SemanticRefusal,
) -> bool {
    if reason == crate::inventory_semantics::SemanticRefusal::ProviderStorage && *retries < 100 {
        *retries += 1;
        true
    } else {
        false
    }
}

/// Deferred scan seal settle: seat after this many consecutive identical
/// scan-mint peeks. A pre-existing provider lets the first mint succeed
/// while the application's provider is still arriving (demo4
/// firefox-first: the browser's provider lands ~11s after observer
/// start); seating at once would exclude it forever. Engineering
/// constant with the measurement pinned by the settle tests;
/// genuinely-late providers (past the horizon) still miss and need
/// a re-seat follow-up.
pub(crate) const SCAN_SEAL_STABLE_PEEKS: u32 = 8;
/// Bounded settle horizon: seat over the current set after this many
/// waiting passes no matter what, so a perpetually-changing provider
/// set degrades to seating anyway instead of never seating.
pub(crate) const SCAN_SEAL_MAX_SETTLE_PASSES: u32 = 40;

/// Deferred scan seal settle, per provider (owner 2026-12-05): the seal
/// opens once ANY complete provider has stayed in the scan mint for
/// `SCAN_SEAL_STABLE_PEEKS` consecutive peeks. Unrelated providers that
/// come and go on a busy host (short-lived tools, test fixtures) never
/// reset a provider that stayed: before this rule every arrival or
/// departure anywhere restarted one whole-set run, so a desktop with
/// steady churn never seated within a 3-minute run.
///
/// Admission (controller ruling 2026-12-05, the interim before
/// per-provider admission): the start mints over ONLY the providers
/// that stayed the whole window. Providers already present but younger
/// when the seal opened (the DEMO-4 shape: the application's provider
/// arrived during the wait) are waited for until they stay the window
/// too or leave; providers that arrive after the seal opened are not
/// admitted and are disclosed as pending. A short-lived copy is
/// therefore never pinned, so its deletion cannot fail the start. The
/// whole-set run stays as a floor (an unchanged set, even an empty one,
/// seats exactly as before), and the bounded horizon still seats a set
/// that never holds (over the stayed providers, or every provider when
/// none stayed).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ScanSealSettle {
    /// Consecutive peeks each provider of the last peek has been present.
    pub(super) streaks: std::collections::BTreeMap<ScanSealProvider, u32>,
    /// The last peeked set (`None` until the first successful peek); a
    /// failed peek keeps it, so a change across the failure still counts.
    pub(super) last: Option<BTreeSet<ScanSealProvider>>,
    /// Consecutive identical peeks of the whole set (the floor rule).
    pub(super) same_runs: u32,
    /// Passes the gate held the start back.
    pub(super) waited: u32,
    /// The set changed at least once (the settle gap names the wait only
    /// when it did).
    pub(super) changed: bool,
    /// Providers present but not yet stayed when the seal opened (the
    /// first peek where a provider stayed): waited for until each stays
    /// the window or leaves. `None` until the seal opens.
    pub(super) settling: Option<BTreeSet<ScanSealProvider>>,
    /// The display path of each provider in the last successful peek.
    pub(super) paths: std::collections::BTreeMap<ScanSealProvider, String>,
    /// The providers the last start decision admitted: the stayed set,
    /// or for an unrestricted start the whole peeked set it minted over.
    /// `None` before a start or after a failed peek (the minted set is
    /// unknown, so nothing is named pending).
    pub(super) admitted: Option<BTreeSet<ScanSealProvider>>,
    /// Providers already disclosed as pending (each once per run),
    /// at most [`SCAN_SEAL_PENDING_NAMED_MAX`].
    pub(super) pending_noted: BTreeSet<ScanSealProvider>,
    /// Pass sightings of unadmitted providers past the named cap: each
    /// is counted, never named (bounded state under heavy churn).
    pub(super) pending_unnamed: u64,
    /// What the seated lane observes (latched at the seat): pending
    /// disclosures apply to a live lane, worded for its kind.
    pub(super) seated: SeatedLane,
    /// Distinct start-refusal lines already printed this run, at most
    /// [`SCAN_SEAL_REFUSED_LINES_MAX`]: a refused start retries every
    /// pass, and each distinct cause is printed once.
    pub(super) refused_lines: BTreeSet<String>,
    /// A distinct refusal line arrived past the cap (noted once).
    pub(super) refused_lines_overflow: bool,
}

/// What the lane the scan seal seated observes, for the pending
/// disclosure of providers it left out.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeatedLane {
    /// No live lane (not seated, or a shell): nothing is narrowed.
    #[default]
    Inert,
    /// A live ordinary lane: instance semantics, no per-key rows.
    Ordinary,
    /// A live journal-linked lane: per-key tracking.
    KeyTracking,
}

impl SeatedLane {
    /// The pending disclosure's subject for this lane.
    pub(crate) fn pending_subject(self) -> &'static str {
        match self {
            Self::KeyTracking => SCAN_SEAL_PENDING_SUBJECT,
            Self::Ordinary | Self::Inert => SCAN_SEAL_ORDINARY_PENDING_SUBJECT,
        }
    }

    /// The pending reason for one provider path left out of this lane.
    pub(crate) fn pending_reason(self, path: &str) -> String {
        match self {
            Self::KeyTracking => scan_seal_pending_reason(path),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_pending_reason(path),
        }
    }

    /// The pending reason for an admitted provider the start mint missed.
    pub(crate) fn changed_reason(self, path: &str) -> String {
        match self {
            Self::KeyTracking => scan_seal_changed_before_start_reason(path),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_changed_before_start_reason(path),
        }
    }

    /// The aggregate pending reason past the named cap.
    pub(crate) fn unnamed_reason(self, sightings: u64) -> String {
        match self {
            Self::KeyTracking => scan_seal_pending_unnamed_reason(sightings),
            Self::Ordinary | Self::Inert => scan_seal_ordinary_pending_unnamed_reason(sightings),
        }
    }
}

/// Distinct start-refusal lines printed per run; a further distinct
/// line is replaced by one notice (the refusal itself is still recorded
/// as the lane's unavailability gap).
pub(crate) const SCAN_SEAL_REFUSED_LINES_MAX: usize = 16;

/// Distinct pending providers named per run; later sightings are
/// counted in one aggregate disclosure instead.
pub(crate) const SCAN_SEAL_PENDING_NAMED_MAX: usize = 256;

/// A provider's identity across scan mints (see [`stable_peek_identities`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ScanSealProvider {
    /// The provider's pin and whole-file digest.
    Content(crate::discovery::identity::PinnedContentKey),
    /// A scripted stand-in for the seal twins.
    #[cfg(test)]
    Scripted(crate::discovery::identity::PinnedObjectId),
}

/// Which providers a start attempt mints over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanSealAdmission {
    /// Every complete provider in the current scan (an empty floor, a
    /// horizon with no stayed provider, or a failed peek).
    All,
    /// Only these providers: they stayed the whole settle window.
    Stayed(BTreeSet<ScanSealProvider>),
}

/// One settle decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettleStep {
    /// Attempt the start now over the admitted providers: providers
    /// stayed (and none present at the opening is still settling), the
    /// whole set held, the horizon passed, or the peek failed (the start
    /// then discloses its own refusal).
    Start(ScanSealAdmission),
    /// Hold the start back this pass.
    Wait(SettleProgress),
}

/// What the waiting operator line reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SettleProgress {
    /// The longest consecutive presence of any provider, in peeks.
    pub(crate) longest: u32,
    /// Providers that arrived since the previous peek.
    pub(crate) arrived: usize,
    /// Providers that left since the previous peek.
    pub(crate) departed: usize,
}

impl ScanSealSettle {
    /// Feed one scan's peek (`None` = it minted no subset: the mint
    /// failed or the scan reconciled no provider) and decide.
    pub(crate) fn observe(&mut self, peek: Option<BTreeSet<ScanSealProvider>>) -> SettleStep {
        let Some(set) = peek else {
            self.streaks.clear();
            self.same_runs = 0;
            self.settling = None;
            let step = self.start(ScanSealAdmission::All);
            self.admitted = None;
            return step;
        };
        let (arrived, departed) = match &self.last {
            Some(last) => (set.difference(last).count(), last.difference(&set).count()),
            None => (0, 0),
        };
        if self.last.is_some() && arrived + departed > 0 {
            self.changed = true;
        }
        if self.last.as_ref() == Some(&set) {
            self.same_runs += 1;
        } else {
            self.same_runs = 1;
        }
        self.streaks.retain(|id, _| set.contains(id));
        for id in &set {
            *self.streaks.entry(id.clone()).or_insert(0) += 1;
        }
        self.last = Some(set.clone());
        let stayed: BTreeSet<ScanSealProvider> = self
            .streaks
            .iter()
            .filter(|(_, streak)| **streak >= SCAN_SEAL_STABLE_PEEKS)
            .map(|(id, _)| id.clone())
            .collect();
        if stayed.is_empty() {
            // The opening provider left before a start: the next opening
            // waits for its own younger providers.
            self.settling = None;
        } else {
            // The seal opens: whoever is present and younger now is
            // waited for; later arrivals are never added.
            let settling = self
                .settling
                .get_or_insert_with(|| set.difference(&stayed).cloned().collect());
            settling.retain(|id| set.contains(id) && !stayed.contains(id));
        }
        let longest = self.longest();
        if self.same_runs >= SCAN_SEAL_STABLE_PEEKS {
            // The floor: an unchanged set, every member stayed. It
            // admits exactly that set, so the start mint never plans or
            // pins a provider that appeared after the last peek (one
            // deleted before attach would refuse the start), and later
            // arrivals are named as pending. An empty set has nothing to
            // restrict and seats unrestricted as before.
            return self.start(if stayed.is_empty() {
                ScanSealAdmission::All
            } else {
                ScanSealAdmission::Stayed(stayed)
            });
        }
        if !stayed.is_empty() && self.settling.as_ref().is_some_and(BTreeSet::is_empty) {
            return self.start(ScanSealAdmission::Stayed(stayed));
        }
        // The horizon counts this pass: seat instead of waiting past it.
        if self.waited + 1 >= SCAN_SEAL_MAX_SETTLE_PASSES {
            let admission = if stayed.is_empty() {
                ScanSealAdmission::All
            } else {
                ScanSealAdmission::Stayed(stayed)
            };
            return self.start(admission);
        }
        self.waited += 1;
        SettleStep::Wait(SettleProgress {
            longest,
            arrived,
            departed,
        })
    }

    pub(super) fn start(&mut self, admission: ScanSealAdmission) -> SettleStep {
        // An unrestricted start mints this pass's peeked set: later
        // arrivals are as untracked as after a restricted start.
        self.admitted = match &admission {
            ScanSealAdmission::All => self.last.clone(),
            ScanSealAdmission::Stayed(stayed) => Some(stayed.clone()),
        };
        SettleStep::Start(admission)
    }

    /// The longest consecutive presence of any provider still minted.
    pub(crate) fn longest(&self) -> u32 {
        self.streaks.values().copied().max().unwrap_or(0)
    }

    /// A peek has succeeded at least once.
    pub(crate) fn peeked(&self) -> bool {
        self.last.is_some()
    }

    /// Remember the display paths of the latest successful peek.
    pub(super) fn note_paths(
        &mut self,
        paths: &std::collections::BTreeMap<ScanSealProvider, String>,
    ) {
        self.paths = paths.clone();
    }

    /// Unadmitted-provider pass sightings past the named cap, taken once.
    pub(super) fn take_pending_unnamed(&mut self) -> u64 {
        std::mem::take(&mut self.pending_unnamed)
    }

    /// Providers in `present` that the last start did not admit and that
    /// were not disclosed yet, with their display paths (sorted, each
    /// once per run). Empty when the start admitted every provider.
    pub(super) fn take_pending(&mut self, present: &BTreeSet<ScanSealProvider>) -> Vec<String> {
        let Some(admitted) = &self.admitted else {
            return Vec::new();
        };
        let fresh: Vec<ScanSealProvider> = present
            .iter()
            .filter(|id| !admitted.contains(*id) && !self.pending_noted.contains(*id))
            .cloned()
            .collect();
        let mut paths = Vec::new();
        for id in fresh {
            if self.pending_noted.len() >= SCAN_SEAL_PENDING_NAMED_MAX {
                self.pending_unnamed = self.pending_unnamed.saturating_add(1);
                continue;
            }
            if let Some(path) = self.paths.get(&id) {
                paths.push(path.clone());
            }
            self.pending_noted.insert(id);
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// Test priming: `runs` identical peeks of `set` already observed.
    #[cfg(test)]
    pub(crate) fn primed(
        set: BTreeSet<crate::discovery::identity::PinnedObjectId>,
        runs: u32,
    ) -> Self {
        let set: BTreeSet<_> = set.into_iter().map(ScanSealProvider::Scripted).collect();
        let mut settle = Self::default();
        for _ in 0..runs {
            let _ = settle.observe(Some(set.clone()));
        }
        settle
    }
}

/// The pending disclosure's subject: a provider the scan seal did not
/// admit (it arrived after the seal opened, or was still too young).
pub(crate) const SCAN_SEAL_PENDING_SUBJECT: &str = "key tracking pending";

/// The pending disclosure's reason for one provider path. The presenter
/// shows the first `;` segment.
pub(crate) fn scan_seal_pending_reason(path: &str) -> String {
    format!(
        "{path}: arrived after the seal (per-key tracking started without it); broad \
         inventory still records its calls, mechanisms and API results where it covers them"
    )
}

/// The pending reason for an admitted provider whose file changed
/// between the settle peek and the start mint.
pub(crate) fn scan_seal_changed_before_start_reason(path: &str) -> String {
    format!(
        "{path}: changed before per-key tracking started (not tracked in this run); broad \
         inventory still records its calls, mechanisms and API results where it covers them"
    )
}

/// The aggregate pending reason past the named cap: it counts scan
/// sightings (a provider seen on several passes counts on each), not
/// providers.
pub(crate) fn scan_seal_pending_unnamed_reason(sightings: u64) -> String {
    format!(
        "{sightings} further scan sightings of providers that arrived after the seal \
         (only the first {SCAN_SEAL_PENDING_NAMED_MAX} providers are named); broad inventory \
         still records their calls, mechanisms and API results where it covers them"
    )
}

/// The pending subject when the seated lane is an ordinary one (its
/// journal start refused): a provider it left out has no instance
/// semantics in this run.
pub(crate) const SCAN_SEAL_ORDINARY_PENDING_SUBJECT: &str = "semantic lane pending";

/// The ordinary lane's pending reason for one provider path.
pub(crate) fn scan_seal_ordinary_pending_reason(path: &str) -> String {
    format!(
        "{path}: arrived after the semantic lane started (no instance semantics for it in \
         this run); broad inventory still records its calls, mechanisms and API results where \
         it covers them"
    )
}

/// The ordinary lane's reason for an admitted provider the start mint missed.
pub(crate) fn scan_seal_ordinary_changed_before_start_reason(path: &str) -> String {
    format!(
        "{path}: changed before the semantic lane started (no instance semantics for it in \
         this run); broad inventory still records its calls, mechanisms and API results where \
         it covers them"
    )
}

/// The ordinary lane's aggregate pending reason past the named cap.
pub(crate) fn scan_seal_ordinary_pending_unnamed_reason(sightings: u64) -> String {
    format!(
        "{sightings} further scan sightings of providers that arrived after the semantic lane \
         started (only the first {SCAN_SEAL_PENDING_NAMED_MAX} providers are named); broad \
         inventory still records their calls, mechanisms and API results where it covers them"
    )
}

/// The terminal reason when providers were minted but none stayed long
/// enough. The presenter shows the first `;` segment, so the plain
/// cause and the next step share it.
pub(crate) fn unseated_scan_seal_reason(passes: u64, longest: u32) -> String {
    format!(
        "no provider stayed loaded for {SCAN_SEAL_STABLE_PEEKS} consecutive scans \
         ({passes} scans ran, longest {longest}), next: rerun with a longer --duration or \
         pass --manifest <manifest.json> for per-key rows; broad inventory continues with \
         S1 mechanisms and API results"
    )
}

/// The waiting operator line (stderr, one per held pass).
pub(super) fn scan_seal_waiting_line(progress: SettleProgress) -> String {
    // A stayed provider keeps counting while a younger one settles;
    // the line shows the window, never past it.
    format!(
        "p11scope: key tracking: waiting for stable scans {}/{} (providers changing: +{} -{})",
        progress.longest.min(SCAN_SEAL_STABLE_PEEKS),
        SCAN_SEAL_STABLE_PEEKS,
        progress.arrived,
        progress.departed
    )
}

pub(super) fn commit_semantic_finish(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    lane: &mut crate::inventory_semantics::AttestedSemanticLane,
) -> Result<()> {
    #[cfg(test)]
    if FAIL_TERMINAL_PUBLICATION.with(|fail| fail.replace(false)) {
        anyhow::bail!("injected terminal publication refusal");
    }
    coordinator
        .commit_batch_with_semantics(false, Some(lane))
        .map(|_| ())
}

/// The stderr line a sealed semantic lane starts with: from now on,
/// mechanisms and API results are recorded. Startup only: the seal runs
/// before the display opens, so the classic sink is correct on both
/// paths. A promotion seals its new lane silently (its install and
/// end already disclose through gaps); only the run's first seal
/// readies users and scripts. The key-operations parenthetical follows
/// the sealed lane: a journal lane records them, an ordinary lane
/// records them only with the flag, and a refused request says
/// unavailable (the refusal reason printed just above).
pub(super) const SEMANTIC_SEAL_LINE: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded only with --key-operations)";
pub(super) const SEMANTIC_SEAL_LINE_KEY_OPERATIONS: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: recorded)";
pub(super) const SEMANTIC_SEAL_LINE_KEY_OPERATIONS_REFUSED: &str = "p11scope: semantic lane ready; mechanisms and API results are recorded from now on (key operations: unavailable)";

/// Note the lane seal once, through the classic stderr sink.
pub(super) fn note_semantic_lane_sealed(
    recording_key_operations: bool,
    key_operations_requested: bool,
) {
    let line = if recording_key_operations {
        SEMANTIC_SEAL_LINE_KEY_OPERATIONS
    } else if key_operations_requested {
        SEMANTIC_SEAL_LINE_KEY_OPERATIONS_REFUSED
    } else {
        SEMANTIC_SEAL_LINE
    };
    inventory_diagnostic(line);
    #[cfg(feature = "custody-diag")]
    crate::discovery::engine::inventory_coordinator::semantics::custody_diag::mark_ready();
    #[cfg(test)]
    record_sealed_for_test(line);
}

/// Named gap subject: a stop after a refused `--key-sizes` journal
/// start skipped both the sizes-off and the ordinary retries (D2).
pub(super) const KEY_SIZES_RETRY_SKIPPED_SUBJECT: &str = "key sizes retry skipped";
/// Named gap subject: a stop after a refused journal start skipped
/// the ordinary retry (D2).
pub(super) const KEY_OPERATIONS_RETRY_SKIPPED_SUBJECT: &str = "key operations retry skipped";

/// The stop cause behind a latched stop, for the skipped-retry
/// wording: the run control's sticky variant when one is handed (a
/// `--duration` deadline reads as its own cause), else the operator
/// signal the coordinator counter saw.
pub(super) fn stop_cause(
    run_control: Option<&crate::scope::inventory_cgroup::CollectionControl>,
) -> Option<crate::scope::inventory_cgroup::CollectionStop> {
    run_control.and_then(|control| control.check().err())
}

pub(super) fn stop_cause_word(
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) -> &'static str {
    match cause {
        Some(crate::scope::inventory_cgroup::CollectionStop::Deadline) => "run duration ended",
        _ => "stop requested",
    }
}

pub(super) fn sizes_retry_skipped_reason(
    reason: &str,
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) -> String {
    format!(
        "{}; the key-sizes journal start was refused ({reason}), so neither the sizes-off nor \
         the ordinary retry runs",
        stop_cause_word(cause),
    )
}

pub(super) fn ordinary_retry_skipped_reason(
    reason: &str,
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) -> String {
    format!(
        "{}; the key-operations journal start was refused ({reason}), so the ordinary retry \
         does not run",
        stop_cause_word(cause),
    )
}

/// The standard "key operations unavailable" disclosure with its
/// stderr line: the summary's cause lookup and the scan-seal terminal
/// hook match on this exact subject. Written both when the startup
/// falls through past a refused journal start and when a stop skips
/// the retries (B1): the stop never drops the disclosure.
pub(super) fn note_key_operations_unavailable(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    reason: &str,
) {
    coordinator.note_scope_gap(
        "key operations unavailable".into(),
        format!("{reason}; broad inventory continues with S1 mechanisms and API results"),
    );
    inventory_diagnostic(&format!(
        "p11scope: key operations unavailable: {reason}; broad inventory \
         continues with S1 mechanisms and API results"
    ));
}

/// A stop seen right after a refused journal start (or during the
/// sizes-off re-mint): no retry begins. The refused start still
/// discloses its unavailability first — the sizes gap when sizes were
/// requested, then the key-operations gap — and the run names which
/// retries the stop skipped, with the refusal's reason (D2, B1). The
/// cause words the skip: a run deadline reads as one (N4).
pub(super) fn note_retry_skipped_on_stop(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    key_sizes: bool,
    refusal: &crate::inventory_semantics::SemanticRefusal,
    cause: Option<crate::scope::inventory_cgroup::CollectionStop>,
) {
    let reason = key_operations_refusal_reason(refusal);
    if key_sizes {
        // The sizes start was refused and the sizes-off retry never
        // ran, so there is no second refusal to quote (unlike the
        // double-refused gap below).
        let detail = format!(
            "{reason}; sizes-off retry skipped: {}",
            stop_cause_word(cause)
        );
        coordinator.note_scope_gap("key sizes unavailable".into(), detail.clone());
        inventory_diagnostic(&format!("p11scope: key sizes unavailable: {detail}"));
    }
    note_key_operations_unavailable(coordinator, &reason);
    let (subject, detail) = if key_sizes {
        (
            KEY_SIZES_RETRY_SKIPPED_SUBJECT,
            sizes_retry_skipped_reason(&reason, cause),
        )
    } else {
        (
            KEY_OPERATIONS_RETRY_SKIPPED_SUBJECT,
            ordinary_retry_skipped_reason(&reason, cause),
        )
    };
    coordinator.note_scope_gap(subject.into(), detail);
}

/// Outcome of the sizes-off journal retry: a seated lane, a second
/// refusal (the ordinary retry still follows), or a latched stop.
/// The lane rides boxed: it dwarfs the other variants.
pub(super) enum RetryWithoutSizes {
    Sealed(Box<crate::inventory_semantics::AttestedSemanticLane>),
    Refused(crate::inventory_semantics::SemanticRefusal),
    Stopped,
}

/// Retry one refused sizes-on journal start without sizes: re-mint
/// (the refused start consumed its subsets) and seal the journal
/// with `key_sizes: false`. A refused re-mint refuses with its first
/// code (the mint already disclosed its subset gaps), so the
/// ordinary retry still follows; a stop latching during the re-mint
/// ends the startup with no new work. The caller checks the stop
/// immediately before this retry.
pub(super) fn retry_journal_without_sizes(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    scan_subset: bool,
    stopped: &dyn Fn() -> bool,
) -> RetryWithoutSizes {
    let (attach_subset, convert_subset) =
        match seal_mint_start_subsets(coordinator, scan_subset, false) {
            Ok(pair) => pair,
            Err(refusals) => {
                return RetryWithoutSizes::Refused(
                    refusals
                        .into_iter()
                        .next()
                        .unwrap_or(crate::inventory_semantics::SemanticRefusal::Unavailable),
                );
            }
        };
    if stopped() {
        return RetryWithoutSizes::Stopped;
    }
    let spec = crate::attach::journal::JournalSpec { key_sizes: false };
    match seal_start_live(
        attach_subset,
        convert_subset,
        scope,
        backend,
        Some(&spec),
        stopped,
    ) {
        Ok(lane) => RetryWithoutSizes::Sealed(Box::new(lane)),
        Err(refusal) => RetryWithoutSizes::Refused(refusal),
    }
}

/// Mint the attach + conversion subset pair over the same retained
/// accepted sources, disclosing subset refusals when `record_gaps`;
/// `Err` with the failing mint's codes when either mint fails (the
/// retained inputs moved under the startup). The flag-on ordinary
/// retry re-mints through this after the refused journal start
/// consumed its subsets. The sizes arm's re-mint is provisional (it
/// falls through to the authoritative ordinary mint), so it stays
/// quiet: recording there would leave a `without instance semantics`
/// gap beside a lane the ordinary mint seats.
pub(super) fn seal_mint_start_subsets(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scan_subset: bool,
    record_gaps: bool,
) -> Result<
    (
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
        crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
    ),
    Vec<crate::inventory_semantics::SemanticRefusal>,
> {
    let preparation = seal_prepare_subset(coordinator, scan_subset);
    if record_gaps {
        for refusal in &preparation.refusals {
            coordinator.note_scope_gap(
                "semantic subset refused".into(),
                format!("{refusal}; broad inventory continues without instance semantics"),
            );
        }
    }
    let attach_subset = match preparation.subset {
        Some(subset) => subset,
        None => return Err(preparation.refusals),
    };
    // The second mint over the same retained sources stays the lane's
    // conversion envelope; it fails only when the retained inputs
    // moved under the startup.
    let second = seal_prepare_subset(coordinator, scan_subset);
    let convert_subset = match second.subset {
        Some(subset) => subset,
        None => {
            if record_gaps {
                for refusal in &second.refusals {
                    coordinator.note_scope_gap(
                        "semantic subset refused".into(),
                        format!("{refusal}; broad inventory continues without instance semantics"),
                    );
                }
            }
            return Err(second.refusals);
        }
    };
    Ok((attach_subset, convert_subset))
}

/// `--key-operations` was requested but no semantic subset minted:
/// disclose the failing mint's codes with its path's remedy, since
/// the flag asked for rows no subset can serve. The scan path (no
/// manifests) reruns with `--manifest`; the manifest path (manifests
/// supplied) checks them, since a rerun clause would lie. Quiet when
/// the mint refused silently (nothing discovered yet — the scan mint
/// retries per pass by design). The gap repeats per attempt like its
/// subset sibling; the stderr line speaks only on its first appearance.
pub(super) fn note_key_operations_subset_refused(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    refusals: &[crate::inventory_semantics::SemanticRefusal],
    scan_subset: bool,
) {
    if refusals.is_empty() {
        return;
    }
    let codes = refusals
        .iter()
        .map(|refusal| refusal.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let reason = if scan_subset {
        format!(
            "subset refused ({codes}); provider function tables cannot be verified \
             without operator attestation: rerun with --manifest <manifest.json> \
             for per-key rows; broad inventory continues with S1 mechanisms and API results"
        )
    } else {
        format!(
            "subset refused ({codes}); provider function tables cannot be verified \
             from the supplied --manifest inputs: check the manifest inputs \
             for per-key rows; broad inventory continues with S1 mechanisms and API results"
        )
    };
    let fresh = !coordinator
        .registry()
        .gaps()
        .iter()
        .any(|gap| gap.subject == "key operations unavailable" && gap.reason == reason);
    coordinator.note_scope_gap("key operations unavailable".into(), reason.clone());
    if fresh {
        inventory_diagnostic(&format!("p11scope: key operations unavailable: {reason}"));
    }
}

/// Finite reason for a refused journal start. The build gate's own
/// message is the single source for an omitted-build refusal;
/// otherwise the parsed-bytes verdict decides (see below). Static
/// causes win over the coarse live refusal so a missing pair or a
/// build without the object is never hidden behind it.
pub(super) fn key_operations_refusal_reason(
    refusal: &crate::inventory_semantics::SemanticRefusal,
) -> String {
    if let Err(error) = (crate::attach::journal::JournalSpec { key_sizes: false }).prepare() {
        return format!("{error:#}");
    }
    key_operations_refusal_reason_from(crate::attach::journal_pair_preflight(), refusal)
}

/// Pure verdict behind [`key_operations_refusal_reason`]: a present,
/// flavor-clean pair names the live refusal's own code; every other
/// parsed shape names its static cause. (The omitted build reaches
/// here since F-08 removed the `run` gate; the wrapper above names
/// its build reason first, so this verdict folds it into the live
/// refusal's code only as a backstop.)
pub(super) fn key_operations_refusal_reason_from(
    preflight: crate::attach::JournalPairPreflight,
    refusal: &crate::inventory_semantics::SemanticRefusal,
) -> String {
    match preflight {
        crate::attach::JournalPairPreflight::Available
        | crate::attach::JournalPairPreflight::UnavailableInBuild => refusal.plain_reason(),
        crate::attach::JournalPairPreflight::PairMissing(missing) => {
            format!("journal-pair-missing: {missing}")
        }
        crate::attach::JournalPairPreflight::LoadError(detail) => {
            format!("journal-pair-load-error: {detail}")
        }
        crate::attach::JournalPairPreflight::WrongDomain(detail) => {
            format!("journal-pair-wrong-domain: {detail}")
        }
    }
}

/// The shell lane a refused live startup keeps for its honest
/// `unavailable` summary; `None` when no subset mints.
pub(super) fn fallback_shell(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    scan_subset: bool,
) -> Option<crate::inventory_semantics::AttestedSemanticLane> {
    use crate::inventory_semantics::AttestedSemanticLane;
    seal_prepare_subset(coordinator, scan_subset)
        .subset
        .and_then(|subset| AttestedSemanticLane::start(subset, scope, backend).ok())
        .map(|mut shell| {
            shell.mark_startup_failed();
            shell
        })
}

/// One settle peek's evidence.
#[derive(Debug)]
pub(super) enum ScanSealPeek {
    /// No scan was stashed since the last peek (the pass's scan failed
    /// or never reached the absorb): nothing new to count. The older
    /// stash is never re-counted as a sighting.
    NoNewScan,
    /// This pass's scan mint: its complete-provider set, or `None` when
    /// it minted no subset (the mint failed, or the scan reconciled no
    /// provider and stashed an empty list).
    Scan(Option<std::collections::BTreeMap<ScanSealProvider, String>>),
}

/// The settle peek over the current scan mint. Silent (no gaps): the
/// start path discloses refusals when it runs. Tests script peeks
/// through `seal_startup_test::with_peek`; an empty peek queue drives
/// the production mint, so twins that never peek behave exactly as
/// before.
pub(super) fn scan_seal_peek_sets(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
) -> ScanSealPeek {
    #[cfg(test)]
    if let Some(scripted) = seal_startup_test::take_peek() {
        return ScanSealPeek::Scan(scripted.map(|ids| {
            ids.into_iter()
                .map(|id| {
                    (
                        ScanSealProvider::Scripted(id),
                        format!("/scripted/{}.so", id.0),
                    )
                })
                .collect()
        }));
    }
    // A run that stashes scans counts each stashed scan once. (Without
    // a stash request the mint reads the retained engine snapshot, never
    // a stash; the driver requests it whenever it arms the seal.)
    if coordinator.scan_mint_requested() && !coordinator.take_scan_mint_fresh() {
        return ScanSealPeek::NoNewScan;
    }
    // A scan that reconciled no provider stashed an empty list, which
    // mints no subset: the settle takes it as a failed peek (every
    // streak restarts), never as the older scan.
    ScanSealPeek::Scan(
        coordinator
            .peek_scan_semantic_subset()
            .subset
            .map(|subset| scan_seal_peek_identities(&subset)),
    )
}

/// One mint's providers under their stable identities, with display
/// paths: the production identity the settle compares across mints.
pub(crate) fn scan_seal_peek_identities(
    subset: &crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
) -> std::collections::BTreeMap<ScanSealProvider, String> {
    stable_peek_identities(subset.required().keys().copied(), |id| {
        let key = subset.pins().content_key(id)?;
        let path = subset
            .pins()
            .summary(id)
            .map_or_else(String::new, |summary| summary.path.to_string());
        Some((ScanSealProvider::Content(key), path))
    })
}

/// The content keys a start admission restricts the scan mint to
/// (`None` = every complete provider).
pub(crate) fn scan_seal_admitted_keys(
    admission: &ScanSealAdmission,
) -> Option<BTreeSet<crate::discovery::identity::PinnedContentKey>> {
    match admission {
        ScanSealAdmission::All => None,
        ScanSealAdmission::Stayed(stayed) => {
            let mut keys = BTreeSet::new();
            for provider in stayed {
                match provider {
                    ScanSealProvider::Content(key) => {
                        keys.insert(key.clone());
                    }
                    // Scripted twins map to a deterministic test key, so
                    // the driver's handoff to the coordinator is observed.
                    #[cfg(test)]
                    ScanSealProvider::Scripted(id) => {
                        keys.insert(crate::discovery::identity::PinnedContentKey::for_test(
                            u64::from(id.0),
                            "scripted",
                        ));
                    }
                }
            }
            Some(keys)
        }
    }
}

/// The settle's provider identities for one mint: each required object's
/// pin and whole-file digest. A mint's `PinnedObjectId`s are positions in
/// that mint's own pin store, so they shift between mints whenever any
/// other object is pinned first (live on lu26, 2026-12-05: three unchanged
/// providers peeked as [2,4,5], [0,5,6], [2,7,8], ... on successive scans);
/// comparing them made an unchanged provider set look different on every
/// scan. An object without a digest has no stable identity and is left
/// out (the custody seal refuses such an object anyway).
pub(super) fn stable_peek_identities<K: Ord, V>(
    ids: impl Iterator<Item = crate::discovery::identity::PinnedObjectId>,
    key_of: impl Fn(crate::discovery::identity::PinnedObjectId) -> Option<(K, V)>,
) -> std::collections::BTreeMap<K, V> {
    ids.filter_map(key_of).collect()
}

/// The subset-mint boundary of the lane startup: the coordinator's
/// real mint in production; tests queue scripted preparations
/// through `seal_startup_test::with` instead of attesting manifests.
pub(super) fn seal_prepare_subset(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scan_subset: bool,
) -> crate::discovery::engine::inventory_coordinator::semantics::SubsetPreparation {
    #[cfg(test)]
    if scan_subset {
        seal_startup_test::run_mint_hook(coordinator);
        seal_startup_test::record_prepare_admission(coordinator.scan_mint_admission_for_test());
    }
    #[cfg(test)]
    if let Some(prepared) = seal_startup_test::take_prepared() {
        return prepared;
    }
    if scan_subset {
        coordinator.prepare_scan_semantic_subset()
    } else {
        coordinator.prepare_semantic_subset()
    }
}

/// The seal boundary of the lane startup (BPF): the live lane start
/// in production; tests script the verdict through
/// `seal_startup_test::with` instead of loading BPF. A live run
/// control refuses the start before any capture work begins.
pub(super) fn seal_start_live(
    attach_subset: crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
    convert_subset: crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    journal: Option<&crate::attach::journal::JournalSpec>,
    stopped: &dyn Fn() -> bool,
) -> Result<
    crate::inventory_semantics::AttestedSemanticLane,
    crate::inventory_semantics::SemanticRefusal,
> {
    // The last-line admission check (F1): immediately before new
    // capture work begins, without consuming a verdict or recording
    // a start. Callers recheck after a refusal, so this variant
    // never surfaces as a gap on its own.
    if stopped() {
        return Err(crate::inventory_semantics::SemanticRefusal::Unavailable);
    }
    #[cfg(test)]
    if let Some(verdict) = seal_startup_test::take_start_verdict() {
        seal_startup_test::record_start_pins(attach_subset.pins().clone());
        seal_startup_test::record_start(scope, journal.map(|spec| spec.key_sizes));
        seal_startup_test::record_start_journal(journal.map(|spec| spec.key_sizes));
        return verdict;
    }
    crate::inventory_semantics::AttestedSemanticLane::start_live(
        attach_subset,
        convert_subset,
        scope,
        backend,
        journal,
    )
}
