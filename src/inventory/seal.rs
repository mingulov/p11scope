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

mod settle;
pub(crate) use settle::*;

use crate::discovery::engine::inventory_coordinator::semantics::{NotTracked, StartFiles};
use std::time::{Duration, Instant};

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

/// Why a library that was asked for is not in the lane, as the report says it.
fn left_out_cause(why: NotTracked, started: &str) -> String {
    match why {
        NotTracked::Changed => format!("changed before {started}"),
        NotTracked::NotChecked => format!("could not be checked in time before {started}"),
        NotTracked::Unreadable => format!("could not be read again before {started}"),
        NotTracked::Unusable => format!("could not be used when {started}"),
    }
}

/// The pending reason for a library the start went on without.
pub(crate) fn scan_seal_left_out_reason(path: &str, why: NotTracked) -> String {
    let cause = left_out_cause(why, "per-key tracking started");
    format!(
        "{path}: {cause} (not tracked in this run); broad inventory still records its calls, \
         mechanisms and API results where it covers them"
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

/// The ordinary lane's reason for a library the start went on without.
pub(crate) fn scan_seal_ordinary_left_out_reason(path: &str, why: NotTracked) -> String {
    let cause = left_out_cause(why, "the semantic lane started");
    format!(
        "{path}: {cause} (no instance semantics for it in this run); broad inventory still \
         records its calls, mechanisms and API results where it covers them"
    )
}

/// The reason for a library that was left out of a start that then failed or
/// was stopped: nothing started, so nothing is "before" it.
pub(crate) fn scan_seal_unstarted_left_out_reason(path: &str, why: NotTracked) -> String {
    let cause = match why {
        NotTracked::Changed => "changed",
        NotTracked::NotChecked => "could not be checked in time",
        NotTracked::Unreadable => "could not be read again",
        NotTracked::Unusable => "could not be used",
    };
    format!(
        "{path}: {cause} during the start of the semantic lane, which did not start; broad \
         inventory still records its calls, mechanisms and API results where it covers them"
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
    if longest >= SCAN_SEAL_STABLE_PEEKS {
        return format!(
            "the run ended while key tracking still waited for late providers ({passes} scans \
             ran), next: rerun with a longer --duration or pass --manifest <manifest.json> for \
             per-key rows; broad inventory continues with S1 mechanisms and API results"
        );
    }
    format!(
        "no provider stayed loaded for {SCAN_SEAL_STABLE_PEEKS} consecutive scans \
         ({passes} scans ran, longest {longest}), next: rerun with a longer --duration or \
         pass --manifest <manifest.json> for per-key rows; broad inventory continues with \
         S1 mechanisms and API results"
    )
}

/// The waiting operator line (stderr, one per held pass).
pub(super) fn scan_seal_waiting_line(progress: SettleProgress) -> String {
    let late = if progress.longest >= SCAN_SEAL_STABLE_PEEKS && !progress.time_left.is_zero() {
        format!(
            ", {} s more for late providers",
            progress.time_left.as_secs().saturating_add(1)
        )
    } else {
        String::new()
    };
    // A stayed provider keeps counting while a younger one settles;
    // the line shows the window, never past it. The start and the end of
    // the line are read by the browser and churn tests.
    format!(
        "p11scope: key tracking: waiting for stable scans {}/{}{late} (providers changing: +{} -{})",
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
    run_control: Option<&scopekit_cgroup::walk::CollectionControl>,
) -> Option<scopekit_cgroup::walk::CollectionStop> {
    run_control.and_then(|control| control.check().err())
}

pub(super) fn stop_cause_word(
    cause: Option<scopekit_cgroup::walk::CollectionStop>,
) -> &'static str {
    match cause {
        Some(scopekit_cgroup::walk::CollectionStop::Deadline) => "run duration ended",
        _ => "stop requested",
    }
}

pub(super) fn sizes_retry_skipped_reason(
    reason: &str,
    cause: Option<scopekit_cgroup::walk::CollectionStop>,
) -> String {
    format!(
        "{}; the key-sizes journal start was refused ({reason}), so neither the sizes-off nor \
         the ordinary retry runs",
        stop_cause_word(cause),
    )
}

pub(super) fn ordinary_retry_skipped_reason(
    reason: &str,
    cause: Option<scopekit_cgroup::walk::CollectionStop>,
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
    cause: Option<scopekit_cgroup::walk::CollectionStop>,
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

/// How long one lane start waits for files that are read again, all its tries
/// and kinds together.
pub(crate) const START_FILES_TIME: Duration = Duration::from_secs(5);

/// The one deadline of a lane start, and what the start ended with.
#[derive(Default)]
pub(super) struct LaneStart {
    until: Option<Instant>,
    /// The first try was made.
    tried: bool,
    /// The one try after the deadline was used.
    last_try: bool,
    /// The files of the lane that was started.
    pub(super) seated: Option<StartFiles>,
}

impl LaneStart {
    fn until(&mut self) -> Instant {
        *self
            .until
            .get_or_insert_with(|| crate::clock::now() + START_FILES_TIME)
    }

    /// Loading the programs alone can take longer than the whole time for the
    /// files. The first load is therefore not counted: otherwise no slow
    /// machine would ever have a second try. Every later one is.
    fn made_a_try(&mut self, began: Instant) {
        if !std::mem::replace(&mut self.tried, true) {
            self.until = Some(self.until() + crate::clock::elapsed(&began));
        }
    }

    /// Whether a refused try is made again. After the deadline only one more is,
    /// and only without a library that the refused one still had: otherwise the
    /// wait for that library, which used up the time, would cost all others
    /// theirs. That last try waits for nobody, as the deadline is over.
    fn tries_again(&mut self, left_out: bool, touched: bool) -> bool {
        if crate::clock::now() < self.until() {
            return left_out || touched;
        }
        left_out && !std::mem::replace(&mut self.last_try, true)
    }
}

/// Outcome of one lane start. The lane rides boxed: it dwarfs the others.
pub(super) enum StartOutcome {
    Sealed(Box<crate::inventory_semantics::AttestedSemanticLane>),
    /// Refused, and no further try of this kind helps or has the time.
    Refused(crate::inventory_semantics::SemanticRefusal),
    /// No provider to start over.
    NoSubset(Vec<crate::inventory_semantics::SemanticRefusal>),
    /// A stop latched before the start.
    Stopped,
}

/// Mint and start one lane (journal, journal without sizes, or ordinary) over
/// the providers whose files are proven. A file that changes, or is only
/// touched, while the hooks are set refuses the start of all; it is then tried
/// again until the time of `start` is over, and once more after that when a
/// library was left out. A later kind of start goes on without the files that
/// were left out before. The mint gaps are recorded once.
#[allow(clippy::too_many_arguments)] // The start's own inputs.
pub(super) fn seal_start_unchanged(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scope: &Scope,
    backend: crate::attach::BackendSelection,
    scan_subset: bool,
    record_gaps: bool,
    journal: Option<&crate::attach::journal::JournalSpec>,
    stopped: &dyn Fn() -> bool,
    start: &mut LaneStart,
) -> StartOutcome {
    let mut record_gaps = record_gaps;
    loop {
        let recording = std::mem::take(&mut record_gaps);
        let attach_subset = match seal_mint(coordinator, scan_subset, recording) {
            Ok(subset) => subset,
            Err(refusals) => return StartOutcome::NoSubset(refusals),
        };
        let files = StartFiles::of(&attach_subset);
        if coordinator.leave_unproven_out(&files, scan_subset, start.until(), stopped) {
            continue;
        }
        // The second mint over the same retained sources stays the lane's
        // conversion envelope; it fails only when the retained inputs
        // moved under the startup.
        let convert_subset = match seal_mint(coordinator, scan_subset, recording) {
            Ok(subset) => subset,
            Err(refusals) => return StartOutcome::NoSubset(refusals),
        };
        // The mints and the wait above are slow: recheck before the start.
        if stopped() {
            return StartOutcome::Stopped;
        }
        let began = crate::clock::now();
        let (started, refused_lines) =
            crate::inventory_semantics::collect_start_refused_lines(|| {
                seal_start_live(
                    attach_subset,
                    convert_subset,
                    scope,
                    backend,
                    journal,
                    stopped,
                )
            });
        start.made_a_try(began);
        let refusal = match started {
            Ok(lane) => {
                start.seated = Some(files);
                return StartOutcome::Sealed(Box::new(lane));
            }
            Err(refusal) => refusal,
        };
        if !stopped() {
            let left_out =
                coordinator.leave_unproven_out(&files, scan_subset, start.until(), stopped);
            if start.tries_again(left_out, files.touched()) && !stopped() {
                continue;
            }
        }
        for line in refused_lines {
            crate::inventory_semantics::emit_start_refused_line(line);
        }
        return StartOutcome::Refused(refusal);
    }
}

/// One mint of a start over the retained accepted sources, disclosing its
/// refusals when `record_gaps`; `Err` with their codes when nothing mints. The
/// sizes arm's mint is provisional (it falls through to the authoritative
/// ordinary mint), so it stays quiet: recording there would leave a `without
/// instance semantics` gap beside a lane the ordinary mint seats.
fn seal_mint(
    coordinator: &mut InventoryCoordinator<OsProcessSource>,
    scan_subset: bool,
    record_gaps: bool,
) -> Result<
    crate::discovery::engine::inventory_coordinator::semantics::AttestedSubset,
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
    preparation.subset.ok_or(preparation.refusals)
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

/// The providers a start admission restricts the scan mint to, each with its
/// display path (`None` = every complete provider).
pub(crate) fn scan_seal_admitted(
    admission: &ScanSealAdmission,
    paths: &std::collections::BTreeMap<ScanSealProvider, String>,
) -> Option<crate::discovery::engine::inventory_coordinator::semantics::ScanAdmission> {
    let ScanSealAdmission::Stayed(stayed) = admission else {
        return None;
    };
    let admitted = stayed.iter().map(|provider| {
        let key = match provider {
            ScanSealProvider::Content(key) => key.clone(),
            // Scripted twins map to a deterministic test key, so
            // the driver's handoff to the coordinator is observed.
            #[cfg(test)]
            ScanSealProvider::Scripted(id) => {
                crate::discovery::identity::PinnedContentKey::for_test(u64::from(id.0), "scripted")
            }
        };
        (key, paths.get(provider).cloned().unwrap_or_default())
    });
    Some(admitted.collect())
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
