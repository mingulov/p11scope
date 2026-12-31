//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/report_reasons.rs
//!
//! From a filed internal row to its finite public reason: the render
//! fold's recognition, in the fold's order. String matching lives here,
//! and only here; consumers match on the returned variant instead.

use super::ReportReason;
use super::ReportReason::*;

/// The engine's view-capacity sentence with its configured limit value
/// still in place: exact prefix, ASCII digits, exact suffix, whole string
/// consumed. Anything appended, prepended or non-numeric fails — a path
/// can never satisfy this, so the value that normalizes out is the
/// product limit alone, never target data.
fn is_view_capacity_exhaustion(reason: &str) -> bool {
    const PREFIX: &str = "capture process-view capacity ";
    const SUFFIX: &str = " was exhausted; remaining generations were not scanned";
    let Some(rest) = reason.strip_prefix(PREFIX) else {
        return false;
    };
    let Some(value) = rest.strip_suffix(SUFFIX) else {
        return false;
    };
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

/// Split leading ASCII digits: `Some((digits, rest))` when non-empty,
/// else `None`. A path can never satisfy the digit prefix, so the
/// values that normalize out are counts alone, never target data.
fn split_leading_digits(text: &str) -> Option<(&str, &str)> {
    let end = text.bytes().take_while(u8::is_ascii_digit).count();
    if end == 0 {
        return None;
    }
    Some((&text[..end], &text[end..]))
}

/// The engine's three scan-cap sentences with their count values still
/// in place: initial discovery, live selection, and live deferral.
/// Each is exact fixed wording plus ASCII-digit counts, whole string
/// consumed. Anything appended, prepended or non-numeric fails.
fn is_scan_cap_selection(reason: &str) -> bool {
    // All three open with "{total} processes in scope; ".
    let Some((_, rest)) = split_leading_digits(reason) else {
        return false;
    };
    let rest = match rest.strip_prefix(" processes in scope; ") {
        Some(rest) => rest,
        None => return false,
    };
    // Initial: "discovery selected {selected} for deep scanning by
    // provider rarity (limit {cap}); unselected processes may contain
    // undiscovered providers".
    if let Some(rest) = rest.strip_prefix("discovery selected ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest.strip_prefix(" for deep scanning by provider rarity (limit ") {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == "); unselected processes may contain undiscovered providers";
    }
    // Live: "live discovery selected {selected} new candidate(s) for
    // deep scanning by provider rarity (limit {cap})".
    if let Some(rest) = rest.strip_prefix("live discovery selected ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest.strip_prefix(" new candidate") {
            Some(rest) => rest,
            None => return false,
        };
        // Singular "candidate" or plural "candidates"; both are engine
        // forms (1 vs otherwise). Either suffix is fixed wording.
        let rest = rest.strip_prefix('s').unwrap_or(rest);
        let rest = match rest.strip_prefix(" for deep scanning by provider rarity (limit ") {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == ")";
    }
    // Deferred: "live discovery deferred {deferred} unscanned processes
    // to the periodic reconciliation sweep (limit {cap})".
    if let Some(rest) = rest.strip_prefix("live discovery deferred ") {
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        let rest = match rest
            .strip_prefix(" unscanned processes to the periodic reconciliation sweep (limit ")
        {
            Some(rest) => rest,
            None => return false,
        };
        let Some((_, rest)) = split_leading_digits(rest) else {
            return false;
        };
        return rest == ")";
    }
    false
}

/// The engine's newcomer-isolation sentence with its count values
/// still in place: "{pending} new process(es) pending; tick admitted
/// {admitted} for deep scanning (tick limit {limit})". Exact fixed
/// wording plus ASCII-digit counts, whole string consumed. Either
/// number suffix is fixed wording (the scan-cap precedent); anything
/// appended, prepended or non-numeric fails — a path can never
/// satisfy this, so the values that normalize out are counts alone,
/// never target data.
fn is_newcomer_isolation_deferral(reason: &str) -> bool {
    let Some((_, rest)) = split_leading_digits(reason) else {
        return false;
    };
    let rest = match rest.strip_prefix(" new process") {
        Some(rest) => rest,
        None => return false,
    };
    let rest = rest.strip_prefix("es").unwrap_or(rest);
    let rest = match rest.strip_prefix(" pending; tick admitted ") {
        Some(rest) => rest,
        None => return false,
    };
    let Some((_, rest)) = split_leading_digits(rest) else {
        return false;
    };
    let rest = match rest.strip_prefix(" for deep scanning (tick limit ") {
        Some(rest) => rest,
        None => return false,
    };
    let Some((_, rest)) = split_leading_digits(rest) else {
        return false;
    };
    rest == ")"
}

/// Closed allowlist of fixed product-limit skips (OD34/E1): the user must
/// read WHICH limit was hit. Each entry matches an exact internal
/// (subject, reason) pair whose text is fixed product wording with no
/// target-derived data (no path, pid, name or bytes) and maps it to its
/// finite public reason. Everything else keeps today's redaction.
/// The scan-cap entry matches by reason shape alone: its subjects are
/// scope labels (`system`, a cgroup path, `pid N`), and the public
/// name is always the generic discovery subject, so no subject text
/// leaks. The reason template carries only digit counts plus fixed
/// wording; the counts normalize out to the finite sentence. The
/// admission-window entry matches only the exact admission-cap
/// sentence and keeps its exact subject: only the live tick files
/// these sentences (newcomer isolation folds to the quantum arm).
fn limit_skip_reason(subject: &str, reason: &str) -> Option<ReportReason> {
    if subject == "process view" && is_view_capacity_exhaustion(reason) {
        return Some(ProcessViewCapacityExhausted);
    }
    if (subject == "live loader arming" || subject == "owned initial-set discovery")
        && reason == super::LOADER_CONTEXT_CAPACITY_EXHAUSTED
    {
        return Some(LoaderContextCapacityExhausted);
    }
    if subject == "live loader arming" && reason == super::LOADER_CONTEXT_CHILD_RESERVE {
        return Some(LoaderContextChildReserve);
    }
    if subject == "live loader memory discovery" && reason == super::LOADER_SCAN_LEDGER_EXCEEDED {
        return Some(LoaderScanLedgerExceeded);
    }
    if subject == "post-arm provider discovery" && reason == super::LOADER_ARM_LEDGER_FULL {
        return Some(LoaderArmLedgerFull);
    }
    if subject == "live discovery work budget" && reason == super::DISCOVERY_WORK_CEILING_DEFERRED {
        return Some(DiscoveryWorkCeilingDeferred);
    }
    if subject == "live discovery tick"
        && (matches!(
            reason,
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                | "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
        ) || is_newcomer_isolation_deferral(reason))
    {
        return Some(TickQuantumDeferred);
    }
    if subject == "live discovery tick"
        && reason
            == "new processes pending beyond the tick admission limit; deferred to the next tick"
    {
        return Some(AdmissionWindowPending);
    }
    if is_scan_cap_selection(reason) {
        return Some(DeepScanSelectionCapped);
    }
    None
}

/// Whether an internal skip is one of the six mid-flight generation
/// pairs: a short-lived process exited or changed while discovery was
/// mid-read (candidate, preflight, stale report, terminal record, or
/// an unreadable member). Exact subject and reason, never prefix or
/// substring: near misses stay generic.
/// A proven-exit exit-rescan record: the mem-open subject of one pid and
/// the engine's own reason. Neither text is published.
fn is_exit_rescan_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject)
        && reason.starts_with(crate::discovery::exit_rescan::EXIT_RESCAN_REASON)
}

/// A held exit-rescan record never proven exited: the exact engine
/// reason on one pid's mem-open subject. Neither text is published.
fn is_exit_rescan_unproven_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject)
        && reason == crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON
}

fn is_mem_open_subject(subject: &str) -> bool {
    subject
        .strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

fn is_mid_flight_pair(subject: &str, reason: &str) -> bool {
    matches!(
        (subject, reason),
        (
            "live discovery generation",
            "candidate generation changed before mutation; canonical identity, plan, and links were unchanged",
        ) | (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during inventory preflight",
        ) | (
            "live inventory generation",
            "an exact retained or newly opened process generation changed during post-retirement preflight",
        ) | (
            "live discovery generation",
            "a stale generation report was contradicted or unprovable on pin recheck; retirement deferred",
        ) | (
            "live discovery record",
            "a structurally valid private terminal record failed exact live resolution",
        ) | (
            "process view",
            "a process in scope could not be retained or scanned before it changed; a provider only that generation mapped was never discovered",
        )
    )
}

/// Whether an internal skip is one of the two no-unique-loader-context
/// pairs (exact): kept distinct from the ceiling row, a different
/// operator action.
fn is_loader_context_pair(subject: &str, reason: &str) -> bool {
    matches!(
        (subject, reason),
        (
            "live export hook",
            "a refreshed provider had no unique attached loader context",
        ) | (
            "live manifest getter hook",
            "a manifest getter's process had no unique attached loader context",
        )
    )
}

/// Why another file under a known number got no hooks, without the path of it.
fn file_refusal(reason: &str) -> Option<ReportReason> {
    use p11scope_providers::FileRefusal;
    [
        (FileRefusal::NotProven, FileNotProven),
        (FileRefusal::OtherFile, FileOtherFile),
        (FileRefusal::ThirdFile, FileThirdFile),
        (FileRefusal::Forged, FileForged),
        (FileRefusal::OpenForWriting, FileOpenForWriting),
        (FileRefusal::StillChanging, FileStillChanging),
    ]
    .into_iter()
    .find(|(refusal, _)| reason.contains(refusal.text()))
    .map(|(_, variant)| variant)
}

impl ReportReason {
    /// The finite public reason a filed internal row folds to, in the
    /// fold's order: product limits first, then the per-subject closed
    /// vocabularies, then function rows, then the text folds. `None`
    /// keeps the generic redaction. Handoff rows never route here: the
    /// seals file them as public rows directly, and the internal handoff
    /// note folds to the generic reason as before.
    pub(crate) fn from_internal_row(subject: &str, reason: &str) -> Option<ReportReason> {
        // Fixed product-limit skips name their limit; the allowlist holds
        // exact pairs only, disjoint from function subjects and the gated null.
        if let Some(reason) = limit_skip_reason(subject, reason) {
            return Some(reason);
        }
        if subject == crate::render::CAPTURE_START_SUBJECT
            && reason == super::STOPPED_BEFORE_ATTACH_REASON
        {
            return Some(StoppedBeforeAttach);
        }
        // Run-tree gaps keep their subject and their finite reason; the
        // survivor count rides in `evidence.run_tree_handed_back`, never in
        // the reason. Anything else under the subject falls through to the
        // fail-closed generic below instead of breaking the closed vocabulary.
        if subject == crate::render::RUN_TREE_SUBJECT {
            return match reason {
                super::RUN_TREE_SURVIVORS => Some(RunTreeSurvivors),
                super::RUN_TREE_DEGRADED => Some(RunTreeDegraded),
                super::RUN_TREE_MEMBERSHIP_UNKNOWN => Some(RunTreeMembershipUnknown),
                _ => None,
            };
        }
        // Coverage-retire gaps keep their subject and their finite
        // reasons; the affected-slot count rides in
        // `evidence.coverage_retired_slots`, the interval in the record's
        // `coverage_retired` unobserved window. Anything else under the
        // subject falls through to the fail-closed generic below instead
        // of breaking the closed vocabulary.
        if subject == crate::render::COVERAGE_RETIRED_SUBJECT {
            return match reason {
                super::COVERAGE_RETIRED_REASON => Some(CoverageRetired),
                super::REWRITTEN_FILE_REASON => Some(RewrittenFile),
                super::REWRITTEN_FILE_PAUSE_REASON => Some(RewrittenFilePause),
                super::REWRITTEN_FILE_LEFT_REASON => Some(RewrittenFileLeft),
                super::UNREAD_FILE_REASON => Some(UnreadFile),
                super::SECOND_COPY_REASON => Some(SecondCopy),
                _ => None,
            };
        }
        // Owned-pause arm failures keep their subject and their finite
        // reasons; anything else under the subject falls through to the
        // fail-closed generic below instead of breaking the closed vocabulary.
        if subject == crate::render::PAUSE_SKIP_SUBJECT {
            return match reason {
                super::PAUSE_ARM_FAILED_REASON => Some(PauseArmFailed),
                super::PAUSE_RELEASE_UNPROVEN_REASON => Some(PauseReleaseUnproven),
                super::PAUSE_STOP_DOUBT_SEEN_REASON => Some(PauseStopDoubtSeen),
                super::PAUSE_STOP_DOUBT_UNREAD_REASON => Some(PauseStopDoubtUnread),
                super::PAUSE_STOP_DOUBT_HOOKS_REASON => Some(PauseStopDoubtHooks),
                super::PAUSE_STOP_DOUBT_REMOVAL_REASON => Some(PauseStopDoubtRemoval),
                super::PAUSE_STOP_DOUBT_KEY_REASON => Some(PauseStopDoubtKey),
                super::PAUSE_STOP_DOUBT_ARM_REASON => Some(PauseStopDoubtArm),
                _ => None,
            };
        }
        // First-map-stop unavailability keeps its subject and its one
        // finite reason (no call count is claimed); anything else under
        // the subject falls through to the fail-closed generic below.
        if subject == crate::render::MEMBER_STOP_SKIP_SUBJECT {
            if reason == super::MEMBER_STOP_UNAVAILABLE_REASON {
                return Some(MemberStopUnavailable);
            }
            return None;
        }
        // Learned-file gaps keep their subject and their twenty-four finite
        // reasons; the counts ride in the `evidence.learned_*` keys.
        // Anything else under the subject falls through to the fail-closed
        // generic below instead of breaking the closed vocabulary.
        if subject == crate::render::LEARNED_SKIP_SUBJECT {
            return match reason {
                super::LEARNED_FIRST_RUN_REASON => Some(LearnedFirstRun),
                super::LEARNED_OVERFLOW_REASON => Some(LearnedOverflow),
                super::LEARNED_CAP_REASON => Some(LearnedCap),
                super::LEARNED_TABLE_CAP_REASON => Some(LearnedTableCap),
                super::LEARNED_TABLE_UNBOUND_REASON => Some(LearnedTableUnbound),
                super::LEARNED_TABLE_LATE_REASON => Some(LearnedTableLate),
                super::LEARNED_TABLE_FILE_ONLY_REASON => Some(LearnedTableFileOnly),
                super::LEARNED_TABLE_SEARCH_ENDED_REASON => Some(LearnedTableSearchEnded),
                super::LEARNED_TABLE_TOO_MANY_REASON => Some(LearnedTableTooMany),
                super::LEARNED_TABLE_CUT_SHORT_REASON => Some(LearnedTableCutShort),
                super::LEARNED_UNAVAILABLE_REASON => Some(LearnedUnavailable),
                super::LEARNED_REPLACED_DELETED_REASON => Some(LearnedReplacedDeleted),
                super::LEARNED_UNNAMED_FILE_REASON => Some(LearnedUnnamedFile),
                super::LEARNED_DISABLED_REASON => Some(LearnedDisabled),
                super::LEARNED_MOUNT_NAMESPACE_REASON => Some(LearnedMountNamespace),
                super::LEARNED_UNMARKED_REASON => Some(LearnedUnmarked),
                super::LEARNED_UNJOINED_REASON => Some(LearnedUnjoined),
                super::LEARNED_NOTE_AMBIGUOUS_REASON => Some(LearnedNoteAmbiguous),
                super::LEARNED_NOTE_UNPINNED_REASON => Some(LearnedNoteUnpinned),
                super::LEARNED_PROOF_PAST_RETENTION_REASON => Some(LearnedProofPastRetention),
                super::LEARNED_PROOF_SCATTERED_REASON => Some(LearnedProofScattered),
                super::LEARNED_PROOF_WITNESS_REASON => Some(LearnedProofWitness),
                super::LEARNED_PROOF_REFUSED_REASON => Some(LearnedProofRefused),
                super::LEARNED_PROOF_BUDGET_REASON => Some(LearnedProofBudget),
                _ => None,
            };
        }
        // Metrics short-lived scope gaps keep their subject and their
        // one finite reason; the gap count rides in
        // `evidence.pid_descendant_gaps`. Anything else under the
        // subject falls through to the fail-closed generic below
        // instead of breaking the closed vocabulary.
        if subject == crate::render::METRICS_SHORT_LIVED_SUBJECT {
            if reason == super::METRICS_SHORT_LIVED_REASON {
                return Some(MetricsShortLived);
            }
            return None;
        }
        // The rows about the last look keep their name and their words, with the
        // number of programs that p11scope counted.
        if let Some((why, _)) = p11scope_unseen::read_last_look_row(subject, reason) {
            return Some(if why == super::LAST_LOOK_ENDED_REASON {
                LastLookEnded
            } else if why == super::LAST_LOOK_LOADED_REASON {
                LastLookLoaded
            } else {
                LastLookUnchecked
            });
        }
        let function = crate::kinds::function_id(subject).is_some();
        // A gated null fact: the mislabel guard renamed an unlinked table's null
        // slot to `unknown`, and the nullness itself is still evidence worth
        // keeping — without claiming which function was null.
        let gated_null =
            subject == crate::plan::UNKNOWN_FUNCTION_NAME && reason == super::NULL_POINTER_REASON;
        if subject == "live inventory pass" || subject == "live process admission" {
            // Dropped inventory passes and held-back processes (one producer
            // each) publish the generic discovery reason the schema and the
            // evidence checker accept, decided by subject before any
            // reason-text match: the error chain may quote another
            // category's text. The chain itself stays in diagnostics.
            return None;
        }
        if function {
            if reason == super::NULL_POINTER_REASON {
                return Some(NullPointer);
            }
            return Some(EntryUnavailable);
        }
        if gated_null {
            return Some(NullPointer);
        }
        // Gap-noise folds, after the function arms so a function subject
        // always keeps its entry row. The ceiling matches by its fixed
        // reason sentence, bare or wrapped in a scan refusal, whatever
        // subject filed it; the public reason is fixed, so no subject
        // text can leak through the fold.
        if is_mid_flight_pair(subject, reason) {
            return Some(MidFlight);
        }
        if is_exit_rescan_pair(subject, reason) {
            return Some(ExitRescan);
        }
        if is_exit_rescan_unproven_pair(subject, reason) {
            return Some(ExitRescanUnproven);
        }
        if reason.contains(crate::discovery::scan::WORK_CEILING_REASON) {
            return Some(ScanBudget);
        }
        if is_loader_context_pair(subject, reason) {
            return Some(LoaderContext);
        }
        if subject == "physical static probe gap"
            && reason
                == "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete"
        {
            return Some(StaticGapIncomplete);
        }
        if subject == "physical static probe gap"
            && reason
                == "static probes detached and final exact pairs reattached; the physical coverage interval remains in history"
        {
            return Some(StaticGapRecovered);
        }
        if let Some(variant) = file_refusal(reason) {
            return Some(variant);
        }
        if reason.contains(crate::discovery::identity::NO_ANSWER) {
            return Some(SharedOverlayUncertainty);
        }
        if reason.starts_with(crate::discovery::identity::TOLD_LATE) {
            return Some(SameFileFoundLate);
        }
        if reason.contains("physical identity is ambiguous") {
            return Some(PhysicalIdentityAmbiguity);
        }
        if crate::discovery::scan::names_unknown_tables(reason) {
            return Some(TableUnavailable);
        }
        if reason == super::LOADER_ON_OVERLAY_REASON {
            return Some(LoaderOnOverlay);
        }
        if reason.starts_with(super::LOADER_HOOK_UNSET_REASON) {
            return Some(LoaderHookUnset);
        }
        if reason == super::LIST_NOT_SEEN_REASON {
            return Some(ListNotSeen);
        }
        if reason == crate::discovery::scan::MAPPINGS_KEPT_CHANGING_REASON {
            return Some(MappingsKeptChanging);
        }
        if reason.starts_with(super::MANIFEST_OBJECT_UNAVAILABLE) {
            return Some(ManifestObjectUnavailable);
        }
        if reason.starts_with(super::PREARM_OBJECT_UNAVAILABLE) {
            return Some(PrearmObjectUnavailable);
        }
        if reason.starts_with(super::DISCOVERY_TRANSPORT_UNAVAILABLE)
            || (subject == "live discovery transport" && reason.contains("transport failure"))
        {
            return Some(DiscoveryTransportUnavailable);
        }
        None
    }
}
