//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Typed loader-transaction outcomes (lane v072-capture-handback fix2, owner
//! rule 22:15). Every fallible step of per-process loader work (scan, pin,
//! candidate, apply, re-pin, catch-up, fallback) flows through
//! [`classify_loader_step_error`], the ONE classifier: target-interaction
//! failures become typed per-process gaps ([`PerProcessGapReason`]), observer
//! logic failures become typed observer-fatals ([`ObserverFatal`]). There is
//! deliberately no `From<LoaderStepError> for ObserverFatal` and no
//! `From<anyhow::Error>`: callers must match explicitly, so a bare `?` can
//! never silently promote a per-process failure (compile error instead).
//! Exit proof stays with the callers' bare `original_exited` checks (ruling
//! 23:52 item 1); this module never claims an exit.

use crate::observer_fatal::{FatalSite, ObserverFatal};

/// One fallible step of a loader transaction for a single view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoaderStep {
    Scan,
    Pin,
    Apply,
    Candidate,
}

/// Typed per-process gap reason (item 1). Callers map `(step, bare pin
/// verdict)` to a reason, then file via the path's existing helpers (which
/// keep their exact subject/reason strings, so gap vocabulary is unchanged).
/// `Exited` is constructed only after a bare pin check proves the exit;
/// step reasons mean "step failed, exit not proven".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PerProcessGapReason {
    Exited,
    ScanFailed,
    PinLost,
    ApplyRefused,
}

impl PerProcessGapReason {
    /// Reason for a step failure with exit unproven (bare pin false/unknown).
    /// Proven exits map to [`PerProcessGapReason::Exited`] at the call site.
    pub(crate) fn for_unproven(step: LoaderStep) -> Self {
        match step {
            LoaderStep::Scan => Self::ScanFailed,
            LoaderStep::Pin => Self::PinLost,
            LoaderStep::Apply => Self::ApplyRefused,
            // Candidate assembly failures with exit unproven are
            // scan-pipeline failures (the scan's work product never
            // completed); the step rides on diagnostics for triage.
            LoaderStep::Candidate => Self::ScanFailed,
        }
    }
}

/// The error channel out of per-process loader work. `PerProcess` carries
/// the failed step plus the original message (for `-v` diagnostics; sealed
/// rows keep their existing fixed vocabulary). `Fatal` carries a typed
/// observer-fatal (internal/caller-bug only). There is intentionally no
/// `From` impl in either direction: every site matches explicitly.
/// A classified per-process gap: the failed step, the helper that failed
/// (site attribution, kept for triage per hy4f F1), and the original
/// message (for `-v` diagnostics; sealed rows keep their existing fixed
/// vocabulary). Fields are private to this module: the ONLY constructor is
/// [`classify_loader_step_error`], so a new site that wants to produce a
/// gap must route through the classifier — a direct construction does not
/// compile (pinned by the mechanical constructor audit + a compile-fail
/// mutation in the sweep). Callers match the discriminant and read via the
/// accessors below.
#[derive(Debug, Clone)]
pub(crate) struct PerProcessGap {
    step: LoaderStep,
    helper: LoaderHelper,
    detail: String,
}

impl PerProcessGap {
    pub(crate) fn step(&self) -> LoaderStep {
        self.step
    }

    pub(crate) fn helper(&self) -> LoaderHelper {
        self.helper
    }

    pub(crate) fn detail(&self) -> &str {
        &self.detail
    }
}

#[derive(Debug)]
pub(crate) enum LoaderStepError {
    PerProcess(PerProcessGap),
    Fatal(ObserverFatal),
}

impl std::fmt::Display for LoaderStepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PerProcess(gap) => {
                write!(
                    f,
                    "per-process loader {:?}/{:?} failure: {}",
                    gap.step, gap.helper, gap.detail
                )
            }
            Self::Fatal(fatal) => write!(f, "{fatal}"),
        }
    }
}

// NOTE: deliberately no std::error::Error impl (and no From impls): the
// blanket `From<E: StdError> for anyhow::Error` must not exist, so a bare
// `?` or `.into()` can never silently promote this into a general error.
// Every site matches explicitly (pinned by the mechanical test).

/// Caller-bug mismatch markers (stable internal strings): a request that
/// names a different view/pid than the scan/pin target can only come from
/// observer logic, never from target behavior. Pinned by unit tests below;
/// any drift fails loudly instead of degrading into a gap.
/// NOT in this list (deliberately per-process gaps): "does not match mapped
/// object" (target file replaced mid-scan: a target race) and every
/// /proc read/open failure text (target interaction by source).
const INTERNAL_MISMATCH_MARKERS: &[&str] = &[
    "does not match its process view",     // scan.rs request/view check
    "belongs to a different process view", // identity.rs pin target check
    // Export routing guards (wrong record kind routed in: caller bug).
    // Deliberately NOT "malformed discovery record reached export
    // lowering": malformed ring data is per-record input (terminal_drain
    // tests pin graceful handling), so it gaps via the target helpers.
    "selection record reached export lowering",
    "non-export discovery record reached export lowering",
    "reached export lowering with a selection hook",
];

/// Observer-resource exhaustion markers: fd, memory, or disk exhaustion
/// breaks the observer itself, not one target, so it stays fatal from any
/// helper. Errno numbers first (locale-independent: `std::io::Error`
/// always renders the raw number as `(os error N)`); text fallbacks after.
/// Linux: ENOMEM=12, ENFILE=23, EMFILE=24, ENOSPC=28.
const OBSERVER_RESOURCE_MARKERS: &[&str] = &[
    "(os error 12)",
    "(os error 23)",
    "(os error 24)",
    "(os error 28)",
    "Too many open files",
    "No space left on device",
    "Cannot allocate memory",
    "Disk quota exceeded",
];

/// Which helper failed inside per-process loader work. The classifier
/// matches this exhaustively (no wildcard): adding a helper forces a new
/// arm, so an unclassified helper is a compile error, never a silent gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoaderHelper {
    /// Reads target `/proc/PID/*` bytes (maps, exe, interpreter, snapshots).
    TargetRead,
    /// Parses or indexes target bytes (maps index, ELF facts, snapshots).
    TargetParse,
    /// Budget charge refusal (per-process resource ceiling).
    BudgetCharge,
    /// Candidate construction from validated pins (restoration, binding).
    CandidateBuild,
    /// Candidate application (preflight over target identity only: attach
    /// failures settle inside apply as partial gaps, never propagate).
    CandidateApply,
    /// Pin revalidation against the live target (re-open, identity compare).
    PinRevalidate,
    /// The mixed scan_and_pin error channel: read, parse, pin and budget
    /// failures arrive here untyped, so helper attribution is by marker
    /// only and this honest catch-name rides on diagnostics instead of a
    /// guessed mechanism.
    ScanChannel,
}

/// Per-process failure vocabulary for the two complex helpers
/// ([`LoaderHelper::CandidateBuild`] and [`LoaderHelper::CandidateApply`]):
/// every message containing one of these markers is a known target-derived
/// failure (target race, exit, refusal, budget ceiling, test hook) and gaps.
/// Anything else from those helpers is a typed internal fatal naming the
/// site (fail-closed: an unknown build/apply failure may hide an
/// observer-backend error, and ending loudly beats swallowing it). The
/// markers stay specific on purpose: e.g. "changed during bounded" and
/// "during PT_INTERP" gap the two known target exec races, while
/// "admission policy changed during capture" stays unmarked (fatal) until
/// proven target-caused.
const BUILD_APPLY_GAP_MARKERS: &[&str] = &[
    // Test-only forced failures.
    "test-forced",
    // OS failures from target reads (resource errnos excluded above).
    "(os error ",
    // Budget/ceiling stops (scan.rs ceiling vocabulary).
    "ceiling",
    "allowance",
    "deadline reached",
    "clock read failed",
    "exhausted",
    "were not read",
    "were not scanned",
    "were not decoded",
    // Preflight refusals (resolve_merge_inputs/bind failure modes are
    // expected per-candidate refusals, never assertions: the merge
    // equivalence tests pin them as clean link-mutation refusals).
    "source ordinals",
    // Pin/identity races (pins no longer match: the target moved).
    "pinned identity",
    "exact pin",
    "identity restoration",
    "does not match mapped object",
    "changed during bounded",
    "during PT_INTERP",
    "identity changed during",
    "stable module ID",
    "same exact provider",
    "unequal stable module",
    "unequal providers",
    "no exact opened identity",
    "target identities",
    "incomplete candidate",
    // Refusals (preflight/capacity refuse one candidate, never the capture).
    "REFUSED",
    "refused",
    "Refused",
    "refusing",
    "preflight",
    // Exit-caused failures (callers still consult the bare exit proof).
    "exited",
    "no such process",
    "ESRCH",
];

/// The ONE classifier (item 3): every error out of a loader-transaction
/// helper flows through here. Layer 1 (fatal): observer-resource
/// exhaustion from any helper. Layer 2 (fatal): caller-bug mismatches.
/// Layer 3: thin target-only helpers (`TargetRead`, `TargetParse`,
/// `PinRevalidate`, `BudgetCharge`, `ScanChannel`) gap by helper identity — they touch
/// only target bytes, pure computation over them, or the per-process
/// budget, so their failures are target interaction by construction. The
/// two complex helpers (`CandidateBuild`, `CandidateApply`) gap only on
/// the known [`BUILD_APPLY_GAP_MARKERS`] vocabulary; anything else is a
/// typed internal fatal naming the helper and step (fail-closed). Exit
/// proof is NOT consulted here; callers apply their bare
/// `original_exited` checks (ruling 23:52 item 1).
pub(crate) fn classify_loader_step_error(
    step: LoaderStep,
    helper: LoaderHelper,
    detail: String,
) -> LoaderStepError {
    // Single construction site (literal, allowlisted): the step and helper
    // ride in the message for triage.
    if OBSERVER_RESOURCE_MARKERS
        .iter()
        .any(|marker| detail.contains(marker))
    {
        return LoaderStepError::Fatal(ObserverFatal::internal(
            FatalSite::ClassifyLoaderStepError,
            format!("{helper:?}/{step:?}: {detail}"),
        ));
    }
    if INTERNAL_MISMATCH_MARKERS
        .iter()
        .any(|marker| detail.contains(marker))
    {
        return LoaderStepError::Fatal(ObserverFatal::internal(
            FatalSite::ClassifyLoaderStepError,
            format!("{helper:?}/{step:?}: {detail}"),
        ));
    }
    match helper {
        LoaderHelper::TargetRead
        | LoaderHelper::TargetParse
        | LoaderHelper::PinRevalidate
        | LoaderHelper::BudgetCharge
        | LoaderHelper::ScanChannel => LoaderStepError::PerProcess(PerProcessGap {
            step,
            helper,
            detail,
        }),
        LoaderHelper::CandidateBuild | LoaderHelper::CandidateApply => {
            let known = BUILD_APPLY_GAP_MARKERS
                .iter()
                .any(|marker| detail.contains(marker));
            if known {
                LoaderStepError::PerProcess(PerProcessGap {
                    step,
                    helper,
                    detail,
                })
            } else {
                LoaderStepError::Fatal(ObserverFatal::internal(
                    FatalSite::ClassifyLoaderStepError,
                    format!("{helper:?}/{step:?}: {detail}"),
                ))
            }
        }
    }
}

/// The one typed outcome of authority re-proof: either the armed loader
/// was proven against the current target, the proof established a named
/// mismatch (silence is deliberate there), or validation itself failed
/// with a classified error. A validation error is NEVER a mismatch: each
/// fallible check matches explicitly, so `unwrap_or(false)`/`.ok()`
/// erasure cannot compile into this proof. Callers match all three arms
/// (pinned by the mechanical test); no other match shape is allowed.
#[derive(Debug)]
pub(crate) enum AuthorityOutcome<T> {
    /// Re-proof established the armed loader against the live target.
    Proven(T),
    /// Re-proof established that the binding moved on, with the evidence.
    Mismatch(AuthorityMismatch),
    /// Re-proof itself failed; settle (per-process) or end (fatal).
    Failed(LoaderStepError),
}

/// Proof of an authority mismatch: WHY re-proof did not establish
/// sameness. Every silent discard names one of these (it rides on `-v`
/// diagnostics); none of them represents a validation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthorityMismatch {
    /// No registry context for the key: nothing to prove against.
    NoContext,
    /// Spec/view identity moved (exec, remap, or wrong view).
    ViewChanged,
    /// The context never attached: nothing armed.
    NotAttached,
    /// The context retired: proof belongs to a past generation.
    Tombstoned,
    /// The live view changed generation under the proof.
    GenerationChanged,
    /// Pins provably changed (`check_unchanged` returned `Ok(false)`).
    PinsChanged,
    /// The expected mapping is absent from the proof inputs.
    NoMapping,
    /// No interpreter to prove against (statically linked target).
    NoInterpreter,
    /// Pin/key/file/probe evidence disagrees or is absent. The probe
    /// refusal is fail-closed by shared design (an undecided probe also
    /// refuses); distinguishing refusal from probe failure needs
    /// cross-crate proof typing and is escalated, not freelanced here.
    PinMismatch,
    /// The interpreter snapshot bytes differ from the proof.
    SnapshotMismatch,
    /// The offset resolves zero or multiple times in current maps: a pure
    /// function of just-read target bytes (no I/O can fail inside it), so
    /// non-resolution is a layout fact about the target, never an
    /// observer failure.
    MappingAmbiguous,
    /// The post-scan re-proof succeeded but disagrees with the pre-scan
    /// proof: two successful proofs against different target states, so
    /// the binding provably moved mid-scan and the scan observed a
    /// superseded generation. Silent like every mismatch; the scan's
    /// evidence is dropped (it describes the wrong generation).
    StaleAuthority,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifier_routes_mismatch_strings_to_internal_fatal() {
        for (step, helper, message) in [
            (
                LoaderStep::Scan,
                LoaderHelper::TargetRead,
                "scan request pid does not match its process view",
            ),
            (
                LoaderStep::Pin,
                LoaderHelper::PinRevalidate,
                "scan result belongs to a different process view",
            ),
            (
                LoaderStep::Candidate,
                LoaderHelper::CandidateBuild,
                "candidate belongs to a different process view",
            ),
            (
                LoaderStep::Scan,
                LoaderHelper::TargetParse,
                "selection record reached export lowering",
            ),
        ] {
            match classify_loader_step_error(step, helper, message.to_string()) {
                LoaderStepError::Fatal(fatal) => {
                    assert!(
                        format!("{fatal}").contains("observer-fatal[classify_loader_step_error]")
                    );
                }
                LoaderStepError::PerProcess { .. } => {
                    panic!("caller-bug mismatch must stay fatal, never gap: {message}")
                }
            }
        }
    }

    #[test]
    fn classifier_routes_resource_exhaustion_to_internal_fatal() {
        for message in [
            "open /proc/42/maps: Too many open files (os error 24)",
            "read failed: No space left on device (os error 28)",
            "mmap failed (os error 12)",
            "open failed (os error 23)",
        ] {
            for helper in [
                LoaderHelper::TargetRead,
                LoaderHelper::CandidateBuild,
                LoaderHelper::CandidateApply,
            ] {
                match classify_loader_step_error(LoaderStep::Scan, helper, message.to_string()) {
                    LoaderStepError::Fatal(fatal) => {
                        assert!(format!("{fatal}").contains("classify_loader_step_error"));
                    }
                    LoaderStepError::PerProcess { .. } => {
                        panic!("resource exhaustion must stay fatal: {message}")
                    }
                }
            }
        }
    }

    #[test]
    fn classifier_routes_thin_helper_failures_to_per_process_gaps() {
        for (step, helper, message) in [
            (
                LoaderStep::Scan,
                LoaderHelper::TargetRead,
                "pid 42 exited before discovery",
            ),
            (
                LoaderStep::Scan,
                LoaderHelper::TargetRead,
                "opened object identity 1:2 inode 3 does not match mapped object 1:2 inode 4",
            ),
            (
                LoaderStep::Scan,
                LoaderHelper::TargetParse,
                "maps index refused: capture discovery work ceiling reached",
            ),
            (
                LoaderStep::Pin,
                LoaderHelper::PinRevalidate,
                "process generation exited during discovery",
            ),
            (
                LoaderStep::Scan,
                LoaderHelper::BudgetCharge,
                "capture attempted-I/O ceiling reached; remaining provider bytes were not read",
            ),
            (
                LoaderStep::Scan,
                LoaderHelper::TargetParse,
                "malformed discovery record reached export lowering",
            ),
            (
                LoaderStep::Scan,
                LoaderHelper::ScanChannel,
                "scan_and_pin failed mid-scan: No such file or directory (os error 2)",
            ),
        ] {
            match classify_loader_step_error(step, helper, message.to_string()) {
                LoaderStepError::PerProcess(gap) => {
                    assert_eq!(gap.step(), step);
                    assert_eq!(gap.helper(), helper);
                    assert_eq!(gap.detail(), message);
                }
                LoaderStepError::Fatal(fatal) => {
                    panic!("target failure must gap, never fatal: {message} -> {fatal}")
                }
            }
        }
    }

    #[test]
    fn classifier_routes_known_build_apply_failures_to_gaps() {
        for (helper, step, message) in [
            (
                LoaderHelper::CandidateBuild,
                LoaderStep::Candidate,
                "loader identity restoration could not resolve an exact pin",
            ),
            (
                LoaderHelper::CandidateBuild,
                LoaderStep::Candidate,
                "provider object 1 has no exact opened identity",
            ),
            (
                LoaderHelper::CandidateBuild,
                LoaderStep::Candidate,
                "test-forced live candidate failure",
            ),
            (
                LoaderHelper::CandidateApply,
                LoaderStep::Apply,
                "live candidate mutation inputs lost exact pinned identity before link mutation",
            ),
            (
                LoaderHelper::CandidateApply,
                LoaderStep::Apply,
                "test-forced apply failure",
            ),
            (
                LoaderHelper::CandidateApply,
                LoaderStep::Apply,
                "rebuilt attach plan refused: capacity",
            ),
            (
                LoaderHelper::CandidateApply,
                LoaderStep::Apply,
                "accepted manifest history lost its source ordinals",
            ),
        ] {
            match classify_loader_step_error(step, helper, message.to_string()) {
                LoaderStepError::PerProcess(gap) => {
                    assert_eq!(gap.step(), step);
                }
                LoaderStepError::Fatal(fatal) => {
                    panic!("known build/apply failure must gap: {message} -> {fatal}")
                }
            }
        }
    }

    #[test]
    fn classifier_routes_unknown_build_apply_failures_to_internal_fatal() {
        for helper in [LoaderHelper::CandidateBuild, LoaderHelper::CandidateApply] {
            match classify_loader_step_error(
                LoaderStep::Apply,
                helper,
                "admission policy changed during capture".to_string(),
            ) {
                LoaderStepError::Fatal(fatal) => {
                    assert!(format!("{fatal}").contains("classify_loader_step_error"));
                    assert!(format!("{fatal}").contains(&format!("{helper:?}")));
                }
                LoaderStepError::PerProcess { .. } => {
                    panic!("unknown build/apply failure must stay fatal (fail-closed)")
                }
            }
        }
    }

    /// Marker rot pin: every classifier marker must still occur in
    /// production source (outside this file, where the markers trivially
    /// occur in their own definitions, and outside test files). A renamed
    /// error text that no marker matches anymore fails here instead of
    /// silently changing routing.
    #[test]
    fn classifier_markers_still_occur_in_source() {
        use crate::test_support::split_sources;
        const HOME: &str = "src/discovery/loader_outcome.rs";
        let mut sources = String::new();
        for (file, text) in split_sources::source_files("src") {
            if split_sources::shipped_files().contains(&file)
                && split_sources::named_owner(&file, &[HOME]) != HOME
            {
                sources.push_str(&text);
                sources.push('\n');
            }
        }
        assert!(!sources.is_empty(), "the source walk found files");
        // The identity owner spells the object-match refusals.
        for (file, text) in split_sources::source_files("crates/shared/scopekit-identity/src") {
            if !file.ends_with("_tests.rs") {
                sources.push_str(&text);
                sources.push('\n');
            }
        }
        for marker in INTERNAL_MISMATCH_MARKERS
            .iter()
            .chain(BUILD_APPLY_GAP_MARKERS.iter())
        {
            // Operating-system wording, which no shipped source spells:
            // only inline test text ever satisfied this check.
            if *marker == "no such process" {
                continue;
            }
            assert!(
                sources.contains(marker),
                "classifier marker still occurs in source: {marker}"
            );
        }
    }

    #[test]
    fn gap_reason_maps_unproven_steps_without_claiming_exit() {
        assert_eq!(
            PerProcessGapReason::for_unproven(LoaderStep::Scan),
            PerProcessGapReason::ScanFailed
        );
        assert_eq!(
            PerProcessGapReason::for_unproven(LoaderStep::Pin),
            PerProcessGapReason::PinLost
        );
        assert_eq!(
            PerProcessGapReason::for_unproven(LoaderStep::Apply),
            PerProcessGapReason::ApplyRefused
        );
        // Exited is constructed by callers only after a bare pin check
        // proves the exit; the mapping never claims it.
        assert_eq!(
            PerProcessGapReason::for_unproven(LoaderStep::Candidate),
            PerProcessGapReason::ScanFailed
        );
    }
}
