//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/render/verdict.rs

use super::*;

/// The engine's view-capacity sentence with its configured limit value
/// still in place: exact prefix, ASCII digits, exact suffix, whole string
/// consumed. Anything appended, prepended or non-numeric fails — a path
/// can never satisfy this, so the value that normalizes out is the
/// product limit alone, never target data.
pub(in crate::render) fn is_view_capacity_exhaustion(reason: &str) -> bool {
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
pub(in crate::render) fn limit_skip_reason(subject: &str, reason: &str) -> Option<&'static str> {
    if subject == "process view" && is_view_capacity_exhaustion(reason) {
        return Some(PROCESS_VIEW_CAPACITY_EXHAUSTED);
    }
    if (subject == "live loader arming" || subject == "owned initial-set discovery")
        && reason == LOADER_CONTEXT_CAPACITY_EXHAUSTED
    {
        return Some(LOADER_CONTEXT_CAPACITY_EXHAUSTED);
    }
    if subject == "live loader arming" && reason == LOADER_CONTEXT_CHILD_RESERVE {
        return Some(LOADER_CONTEXT_CHILD_RESERVE);
    }
    if subject == "live loader memory discovery" && reason == LOADER_SCAN_LEDGER_EXCEEDED {
        return Some(LOADER_SCAN_LEDGER_EXCEEDED);
    }
    if subject == "post-arm provider discovery" && reason == LOADER_ARM_LEDGER_FULL {
        return Some(LOADER_ARM_LEDGER_FULL);
    }
    if subject == "live discovery work budget" && reason == DISCOVERY_WORK_CEILING_DEFERRED {
        return Some(DISCOVERY_WORK_CEILING_DEFERRED);
    }
    if subject == "live discovery tick"
        && (matches!(
            reason,
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                | "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
        ) || is_newcomer_isolation_deferral(reason))
    {
        return Some(TICK_QUANTUM_DEFERRED);
    }
    if subject == "live discovery tick"
        && reason
            == "new processes pending beyond the tick admission limit; deferred to the next tick"
    {
        return Some(ADMISSION_WINDOW_PENDING);
    }
    if is_scan_cap_selection(reason) {
        return Some(DEEP_SCAN_SELECTION_CAPPED);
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
pub(in crate::render) fn is_exit_rescan_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject)
        && reason.starts_with(crate::discovery::exit_rescan::EXIT_RESCAN_REASON)
}

/// A held exit-rescan record never proven exited: the exact engine
/// reason on one pid's mem-open subject. Neither text is published.
pub(in crate::render) fn is_exit_rescan_unproven_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject)
        && reason == crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON
}

pub(in crate::render) fn is_mem_open_subject(subject: &str) -> bool {
    subject
        .strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

pub(in crate::render) fn is_mid_flight_pair(subject: &str, reason: &str) -> bool {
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
pub(in crate::render) fn is_loader_context_pair(subject: &str, reason: &str) -> bool {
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
fn file_refusal(reason: &str) -> Option<&'static str> {
    use p11scope_providers::FileRefusal;
    [
        FileRefusal::NotProven,
        FileRefusal::OtherFile,
        FileRefusal::ThirdFile,
        FileRefusal::Forged,
        FileRefusal::OpenForWriting,
        FileRefusal::StillChanging,
    ]
    .map(FileRefusal::text)
    .into_iter()
    .find(|text| reason.contains(text))
}

/// Convert an untyped internal discovery loss into the finite public capture
/// record. Detailed paths, process identities, and error chains remain in
/// diagnostics; capture output keeps only the categorical loss needed to make
/// completeness honest.
pub fn capture_skipped_out(s: &Skipped) -> SkippedOut {
    // Fixed product-limit skips name their limit; the allowlist holds
    // exact pairs only, disjoint from function subjects and the gated null.
    if let Some(reason) = limit_skip_reason(&s.subject, &s.reason) {
        return SkippedOut {
            name: DISCOVERY_SUBJECT.into(),
            reason: reason.into(),
        };
    }
    if s.subject == CAPTURE_START_SUBJECT && s.reason == STOPPED_BEFORE_ATTACH_REASON {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // Run-tree gaps keep their subject and their finite reason; the
    // survivor count rides in `evidence.run_tree_handed_back`, never in
    // the reason. Anything else under the subject falls through to the
    // fail-closed generic below instead of breaking the closed vocabulary.
    if s.subject == RUN_TREE_SUBJECT
        && matches!(
            s.reason.as_str(),
            RUN_TREE_SURVIVORS | RUN_TREE_DEGRADED | RUN_TREE_MEMBERSHIP_UNKNOWN
        )
    {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // Coverage-retire gaps keep their subject and their finite
    // reasons; the affected-slot count rides in
    // `evidence.coverage_retired_slots`, the interval in the record's
    // `coverage_retired` unobserved window. Anything else under the
    // subject falls through to the fail-closed generic below instead
    // of breaking the closed vocabulary.
    if s.subject == COVERAGE_RETIRED_SUBJECT
        && matches!(
            s.reason.as_str(),
            COVERAGE_RETIRED_REASON
                | REWRITTEN_FILE_REASON
                | REWRITTEN_FILE_PAUSE_REASON
                | REWRITTEN_FILE_LEFT_REASON
                | UNREAD_FILE_REASON
                | SECOND_COPY_REASON
        )
    {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // Owned-pause arm failures keep their subject and their finite
    // reasons; anything else under the subject falls through to the
    // fail-closed generic below instead of breaking the closed vocabulary.
    if s.subject == PAUSE_SKIP_SUBJECT && s.reason.as_str() == PAUSE_ARM_FAILED_REASON {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    if s.subject == PAUSE_SKIP_SUBJECT
        && (s.reason == PAUSE_RELEASE_UNPROVEN_REASON
            || PAUSE_STOP_DOUBT_REASONS.contains(&s.reason.as_str()))
    {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // First-map-stop unavailability keeps its subject and its one
    // finite reason (no call count is claimed); anything else under
    // the subject falls through to the fail-closed generic below.
    if s.subject == MEMBER_STOP_SKIP_SUBJECT && s.reason.as_str() == MEMBER_STOP_UNAVAILABLE_REASON
    {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // Learned-file gaps keep their subject and their twenty-three finite
    // reasons; the counts ride in the `evidence.learned_*` keys.
    // Anything else under the subject falls through to the fail-closed
    // generic below instead of breaking the closed vocabulary.
    if s.subject == LEARNED_SKIP_SUBJECT
        && matches!(
            s.reason.as_str(),
            LEARNED_FIRST_RUN_REASON
                | LEARNED_OVERFLOW_REASON
                | LEARNED_CAP_REASON
                | LEARNED_TABLE_CAP_REASON
                | LEARNED_TABLE_UNBOUND_REASON
                | LEARNED_TABLE_LATE_REASON
                | LEARNED_TABLE_FILE_ONLY_REASON
                | LEARNED_TABLE_SEARCH_ENDED_REASON
                | LEARNED_TABLE_TOO_MANY_REASON
                | LEARNED_TABLE_CUT_SHORT_REASON
                | LEARNED_UNAVAILABLE_REASON
                | LEARNED_REPLACED_DELETED_REASON
                | LEARNED_UNNAMED_FILE_REASON
                | LEARNED_DISABLED_REASON
                | LEARNED_MOUNT_NAMESPACE_REASON
                | LEARNED_UNMARKED_REASON
                | LEARNED_UNJOINED_REASON
                | LEARNED_NOTE_AMBIGUOUS_REASON
                | LEARNED_NOTE_UNPINNED_REASON
                | LEARNED_PROOF_PAST_RETENTION_REASON
                | LEARNED_PROOF_SCATTERED_REASON
                | LEARNED_PROOF_WITNESS_REASON
                | LEARNED_PROOF_REFUSED_REASON
                | LEARNED_PROOF_BUDGET_REASON
        )
    {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // Metrics short-lived scope gaps keep their subject and their
    // one finite reason; the gap count rides in
    // `evidence.pid_descendant_gaps`. Anything else under the
    // subject falls through to the fail-closed generic below
    // instead of breaking the closed vocabulary.
    if s.subject == METRICS_SHORT_LIVED_SUBJECT && s.reason.as_str() == METRICS_SHORT_LIVED_REASON {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    // The rows about the last look keep their name and their words, with the
    // number of programs that p11scope counted.
    if p11scope_unseen::read_last_look_row(&s.subject, &s.reason).is_some() {
        return SkippedOut {
            name: s.subject.clone(),
            reason: s.reason.clone(),
        };
    }
    let function = kinds::function_id(&s.subject).is_some();
    // A gated null fact: the mislabel guard renamed an unlinked table's null
    // slot to `unknown`, and the nullness itself is still evidence worth
    // keeping — without claiming which function was null.
    let gated_null = s.subject == crate::plan::UNKNOWN_FUNCTION_NAME && s.reason == "null pointer";
    let reason = if s.subject == "live inventory pass" || s.subject == "live process admission" {
        // Dropped inventory passes and held-back processes (one producer
        // each) publish the generic discovery reason the schema and the
        // evidence checker accept, decided by subject before any
        // reason-text match: the error chain may quote another
        // category's text. The chain itself stays in diagnostics.
        DISCOVERY_UNAVAILABLE
    } else if function {
        if s.reason == "null pointer" {
            "null pointer"
        } else {
            ENTRY_UNAVAILABLE
        }
    } else if gated_null {
        "null pointer"
    // Gap-noise folds, after the function arms so a function subject
    // always keeps its entry row. The ceiling matches by its fixed
    // reason sentence, bare or wrapped in a scan refusal, whatever
    // subject filed it; the public reason is fixed, so no subject
    // text can leak through the fold.
    } else if is_mid_flight_pair(&s.subject, &s.reason) {
        MID_FLIGHT_REASON
    } else if is_exit_rescan_pair(&s.subject, &s.reason) {
        EXIT_RESCAN_PUBLIC_REASON
    } else if is_exit_rescan_unproven_pair(&s.subject, &s.reason) {
        EXIT_RESCAN_UNPROVEN_PUBLIC_REASON
    } else if s
        .reason
        .contains(crate::discovery::scan::WORK_CEILING_REASON)
    {
        SCAN_BUDGET_REASON
    } else if is_loader_context_pair(&s.subject, &s.reason) {
        LOADER_CONTEXT_REASON
    } else if s.subject == "physical static probe gap"
        && s.reason
            == "an actual static detach opened a physical coverage interval whose final exact pairs or clock remain incomplete"
    {
        STATIC_GAP_INCOMPLETE
    } else if s.subject == "physical static probe gap"
        && s.reason
            == "static probes detached and final exact pairs reattached; the physical coverage interval remains in history"
    {
        STATIC_GAP_RECOVERED
    } else if let Some(text) = file_refusal(&s.reason) {
        text
    } else if s.reason.contains(crate::discovery::identity::NO_ANSWER) {
        SHARED_OVERLAY_UNCERTAINTY
    } else if s.reason.contains("physical identity is ambiguous") {
        PHYSICAL_IDENTITY_AMBIGUITY
    } else if crate::discovery::scan::names_unknown_tables(&s.reason) {
        TABLE_UNAVAILABLE
    } else if s.reason == LOADER_ON_OVERLAY_REASON {
        LOADER_ON_OVERLAY_REASON
    } else if s.reason.starts_with(LOADER_HOOK_UNSET_REASON) {
        LOADER_HOOK_UNSET_REASON
    } else if s.reason == LIST_NOT_SEEN_REASON {
        LIST_NOT_SEEN_REASON
    } else if s.reason == crate::discovery::scan::MAPPINGS_KEPT_CHANGING_REASON {
        MAPPINGS_KEPT_CHANGING
    } else if s.reason.starts_with("manifest object unavailable") {
        MANIFEST_OBJECT_UNAVAILABLE
    } else if s.reason.starts_with("prearm object unavailable") {
        PREARM_OBJECT_UNAVAILABLE
    } else if s.reason.starts_with("discovery transport unavailable")
        || (s.subject == "live discovery transport" && s.reason.contains("transport failure"))
    {
        DISCOVERY_TRANSPORT_UNAVAILABLE
    } else {
        DISCOVERY_UNAVAILABLE
    };
    SkippedOut {
        name: if function || gated_null {
            s.subject.clone()
        } else {
            DISCOVERY_SUBJECT.into()
        },
        reason: reason.into(),
    }
}
