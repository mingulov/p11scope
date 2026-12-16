//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render.rs

use super::*;

/// Target-controlled bytes reach a terminal here. Only control characters —
/// C0, DEL, C1 (including CSI U+009B) — are rewritten; legitimate non-ASCII
/// pathnames still render as themselves. JSON is unaffected.
pub(crate) fn escape_controls(s: &str) -> std::borrow::Cow<'_, str> {
    if !s.chars().any(char::is_control) {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Terminal verdict detail (SYSPLAN residual F-02): `completeness` alone can
/// no longer distinguish a clean-but-unproven drain from a concrete gap.
pub const VERDICT_CLEAN_PROVEN: &str = "clean_proven";
pub const VERDICT_CLEAN_BUT_UNPROVEN: &str = "clean_but_unproven";
pub const VERDICT_CONCRETE_GAP: &str = "concrete_gap";
/// No observation loss and no semantic degradation: the counts are exact,
/// only a name, owner, mechanism, or semantic interpretation is withheld
/// (review answer (a)). Still `PARTIAL`.
pub const VERDICT_ATTRIBUTION_ONLY: &str = "attribution_only";

/// Whether this build's architecture carries the quiescence proof. The
/// argument rests on x86's lock-prefixed add being a full barrier; arm64
/// JITs the non-fetch add without barriers, so it stays unproven there.
pub(crate) const DRAIN_PROOF_ARCH: bool = cfg!(target_arch = "x86_64");

/// The skip reason of a NULL function-table entry. A NULL pointer can never
/// be called, so no call can be missed through it: it is a published fact,
/// never an observation gap.
pub(crate) const NULL_POINTER_REASON: &str = "null pointer";

/// One closed gap class: its status and the evidence fields that put it
/// there, in the fixed order `Evidence::gap_classes` checks them.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GapClass {
    pub status: &'static str,
    pub causes: Vec<&'static str>,
}

/// The verdict's inputs split into what they mean (review answer (a)):
/// `observation` — could a call or record be missing, or a count be wrong
/// (`exact` | `lossy`); `attribution` — is a name, owner, mechanism, or
/// semantic interpretation withheld while counts stay exact (`attested` |
/// `withheld`); `semantics` — are the event-derived sections degraded
/// (`complete` | `degraded` | `not_applicable` when no slot carries
/// semantics); `open_calls` — calls entered but not returned at the snapshot;
/// `settlement` — whether the terminal drain is proven (`proven` |
/// `unproven`); `stdout_data_sink` — whether stdout carried the capture's
/// data, the only case in which slow-sink drops are an observation loss.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GapClasses {
    pub observation: GapClass,
    pub attribution: GapClass,
    pub semantics: GapClass,
    pub open_calls: u64,
    pub settlement: &'static str,
    pub stdout_data_sink: bool,
}

impl Default for GapClasses {
    fn default() -> Self {
        Self {
            observation: GapClass {
                status: "exact",
                causes: Vec::new(),
            },
            attribution: GapClass {
                status: "attested",
                causes: Vec::new(),
            },
            semantics: GapClass {
                status: "complete",
                causes: Vec::new(),
            },
            open_calls: 0,
            settlement: "unproven",
            stdout_data_sink: false,
        }
    }
}

/// Every `P11SCOPE_*` switch that can change capture behavior, with its
/// effect. `--help` and `docs/usage.md` list exactly these (plus the
/// build/lane inputs usage.md owns); capture evidence records the active
/// value of each (SYSPLAN residual F-26). Test-only re-exec markers and
/// lane-internal plumbing are not operator switches and stay out.
pub const P11SCOPE_ENV_VARS: &[(&str, &str)] = &[
    (
        "P11SCOPE_BROAD_ADMIT",
        "experiment-only broad provider admission; anything but exactly \
         \"1\" keeps the narrow default",
    ),
    (
        "P11SCOPE_LOADER_ENV_SANITIZED",
        "p11scope-discover loader-environment marker; a forged value is \
         rejected, never trusted",
    ),
    (
        "P11SCOPE_DISABLE_FILE_LEARNING",
        "disables kernel file-open learning under --system; exactly \"1\" \
         disables it, anything else keeps learning on",
    ),
];

/// One capture-visible environment switch and its active value: `None`
/// when unset (SYSPLAN residual F-26).
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct EnvEvidence {
    pub name: &'static str,
    pub effect: &'static str,
    pub value: Option<String>,
}

/// Snapshots [`P11SCOPE_ENV_VARS`] through `get`, so tests inject a fake
/// environment instead of mutating the process's.
pub fn snapshot_env(get: impl Fn(&str) -> Option<String>) -> Vec<EnvEvidence> {
    P11SCOPE_ENV_VARS
        .iter()
        .map(|(name, effect)| EnvEvidence {
            name,
            effect,
            value: get(name),
        })
        .collect()
}

/// Snapshots [`P11SCOPE_ENV_VARS`] from the process environment.
pub fn snapshot_process_env() -> Vec<EnvEvidence> {
    snapshot_env(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
}

/// A `--allow-uretprobe-on-confined-target` override, recorded durably
/// (SYSPLAN residual F-01): the flag that accepted the risk plus the
/// hazard preflight's reason for requiring it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct UretprobeOverride {
    pub flag: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SkippedOut {
    pub name: String,
    pub reason: String,
}

/// Settled transient pin omissions: a planned object whose row a merge
/// omitted while pinless, proven whole at capture end (same identity
/// regained, no per-object loss moved). A note, never a skip: it carries
/// the proof (identity, window, loss counts at both ends) and never feeds
/// shares, verdicts, `gap_classes` or `completeness`.
pub const PIN_OMISSION_NOTE_KIND: &str = "transient_pin_omission";

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PinOmissionNote {
    pub kind: &'static str,
    /// The planned path, as the omitted row named it.
    pub path: String,
    pub dev: (u64, u64),
    pub ino: u64,
    pub sha256: String,
    pub omitted_ns: u64,
    pub rejoined_ns: u64,
    pub settled_ns: u64,
    pub duration_ns: u64,
    /// Per-module loss surfaces at omission vs settle: equal pairs prove
    /// nothing for this object moved while its row was omitted.
    pub module_entries_skipped_at_omission: usize,
    pub module_entries_skipped_at_settle: usize,
    pub module_history_skips_at_omission: usize,
    pub module_history_skips_at_settle: usize,
    pub module_refused_at_omission: bool,
    pub module_refused_at_settle: bool,
    pub module_lowered_at_omission: bool,
    pub module_lowered_at_settle: bool,
}

pub(crate) const RUN_TREE_SUBJECT: &str = "run process tree";
pub(crate) const RUN_TREE_SURVIVORS: &str = "process-tree members were still present when the command exited; their calls after the run end are out of scope";
pub(crate) const RUN_TREE_DEGRADED: &str = "only the started command is observed";
pub(crate) const RUN_TREE_MEMBERSHIP_UNKNOWN: &str = "handed-back descendants are unknown";
/// Owned-pause gaps file under this subject with finite reasons
/// (schema v3): the failed arm's count rides in
/// `evidence.pause_partial`, never in the reason.
pub(crate) const PAUSE_SKIP_SUBJECT: &str = "owned pause";
pub(crate) const PAUSE_ARM_FAILED_REASON: &str =
    "the pause arm failed before the first epoch; the owned child ran without pause protection";
pub(crate) const PAUSE_RELEASE_UNPROVEN_REASON: &str = "the release after a failed pause arm could not be proven; the owned child may have waited stopped";
/// Run first-map stop gaps file under this subject with one finite
/// reason (schema v3): no call count is claimed, never guessed.
pub(crate) const MEMBER_STOP_SKIP_SUBJECT: &str = "run first-map stop";
pub(crate) const MEMBER_STOP_UNAVAILABLE_REASON: &str =
    "the run first-map stop was unavailable; descendants ran without first-map protection";
/// Learned-file gaps file under this subject with eighteen finite reasons
/// (schema v3): the staged-file count rides in
/// `evidence.learned_staged_files`, the loss in
/// `evidence.learned_event_loss`, the cap excess in
/// `evidence.learned_cap_skipped`, never in the reason. The table
/// cap shares the file cap's counter: the row names which budget
/// refused.
pub(crate) const LEARNED_SKIP_SUBJECT: &str = "learned provider file";
pub(crate) const LEARNED_FIRST_RUN_REASON: &str =
    "a provider file was learned after its first use; its earlier calls were not observed";
pub(crate) const LEARNED_OVERFLOW_REASON: &str =
    "file-learning events were lost; some provider files may not have been learned";
pub(crate) const LEARNED_CAP_REASON: &str =
    "file learning reached its 32-file per-capture cap; further provider files were not learned";
pub(crate) const LEARNED_TABLE_CAP_REASON: &str = "table learning reached its 32-module per-capture cap; further provider tables were not learned";
pub(crate) const LEARNED_TABLE_UNBOUND_REASON: &str =
    "a learned provider's tables lost their pinned identity; its calls were not observed";
pub(crate) const LEARNED_UNAVAILABLE_REASON: &str =
    "file learning was unavailable; short-lived first loads of new provider files were not learned";
pub(crate) const LEARNED_REPLACED_DELETED_REASON: &str =
    "a provider file was replaced or deleted before staging; it was not learned";
pub(crate) const LEARNED_DISABLED_REASON: &str = "file learning was disabled by the operator; short-lived first loads of new provider files were not learned";
pub(crate) const LEARNED_MOUNT_NAMESPACE_REASON: &str = "file learning cannot see filesystems outside the observer's mount namespace; provider files opened only there were not learned";
pub(crate) const LEARNED_UNMARKED_REASON: &str = "some filesystems were not marked for file learning, or a re-mark pass was still pending or could not start; short-lived first loads of new provider files opened only there were not learned";
pub(crate) const LEARNED_UNJOINED_REASON: &str =
    "a learned loader note never joined a planned row; its file is listed unattached";
pub(crate) const LEARNED_NOTE_AMBIGUOUS_REASON: &str =
    "a learned note key names more than one live file; the note is listed without file details";
pub(crate) const LEARNED_NOTE_UNPINNED_REASON: &str =
    "no live pin remains for a learned note key; the note is listed without file details";
pub(crate) const LEARNED_PROOF_PAST_RETENTION_REASON: &str = "a provider file's tables extended past the proof's byte retention, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_SCATTERED_REASON: &str = "a provider file's section and dynamic-segment views disagreed, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_WITNESS_REASON: &str = "a provider file's exports witness faulted mid-walk, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_REFUSED_REASON: &str = "a provider file refused examination, so its exports could not be established; it was not learned";
pub(crate) const LEARNED_PROOF_BUDGET_REASON: &str = "a provider file exhausted the hash-work budget, so its exports could not be established; it was not learned";
/// Metrics-lane short-lived scope gaps file under this subject with
/// one finite reason (schema v3): metrics captures never arm file
/// learning, so providers mapped only by short-lived processes that
/// exited before any scan examined them are never attached there.
/// The gap count rides in `evidence.pid_descendant_gaps`, never in
/// the reason. Filed only in the metrics lane, and only when the
/// capture actually lost short-lived processes: profile and trace
/// learn (with their own rows), owned runs learn from their own
/// tree, and a metrics capture that scanned every short-lived
/// mapper attached its providers through the scan.
pub(crate) const METRICS_SHORT_LIVED_SUBJECT: &str = "metrics short-lived scope";
pub(crate) const METRICS_SHORT_LIVED_REASON: &str = "providers loaded only by short-lived processes are not attached in metrics mode (no file learning)";
/// The presented path for a discovery row published without file
/// details (an unjoined learned note with no live pin to name):
/// transparent, never a rival claim, always beside the named gap
/// that explains the missing identity.
pub(crate) const UNKNOWN_MODULE_PATH: &str = "unknown";
pub(super) const DISCOVERY_UNAVAILABLE: &str = "discovery unavailable";
/// Gap-noise folds: mid-flight exits, scan-budget stops and
/// loader-context misses project to these finite public reasons
/// instead of the generic redaction. Each folds exact internal pairs
/// only (the ceiling by its fixed reason sentence, whatever subject
/// filed it); function subjects always keep their entry row, and
/// folding renames rows, never drops them.
pub(super) const MID_FLIGHT_REASON: &str = "process exited mid-flight";
pub(super) const SCAN_BUDGET_REASON: &str = "scan budget exhausted";
pub(super) const LOADER_CONTEXT_REASON: &str = "no unique attached loader context";
pub(super) const ENTRY_UNAVAILABLE: &str = "function entry unavailable";
pub(super) const TABLE_UNAVAILABLE: &str = "function table unavailable in file-backed data";
pub(super) const SHARED_OVERLAY_UNCERTAINTY: &str = "shared-overlay physical identity is uncertain; a distinct byte-identical instance may be unobserved";
pub(super) const PHYSICAL_IDENTITY_AMBIGUITY: &str =
    "physical identity is ambiguous; the collision group was not attached";
pub(super) const UNSUPPORTED_TABLE_VERSION: &str =
    "unsupported function-table version; the scanner does not walk this layout";
pub(super) const STATIC_GAP_INCOMPLETE: &str = "static probe coverage gap incomplete";
pub(super) const STATIC_GAP_RECOVERED: &str = "static probes detached and exact pairs reattached";
pub(super) const PROCESS_VIEW_CAPACITY_EXHAUSTED: &str =
    "capture process-view capacity was exhausted; remaining generations were not scanned";
pub(super) const LOADER_CONTEXT_CAPACITY_EXHAUSTED: &str =
    "loader context capacity 256 is exhausted";
pub(super) const LOADER_CONTEXT_CHILD_RESERVE: &str = "loader contexts 249-256 are reserved for the run's own command; a descendant arm past 248 was refused";
pub(super) const LOADER_SCAN_LEDGER_EXCEEDED: &str =
    "a deferred loader memory scan exceeded the bounded loader-context ledger";
pub(super) const LOADER_ARM_LEDGER_FULL: &str = "the bounded loader-arm catch-up ledger was full";
/// The renewing work-ceiling gap's finite public reason (controller
/// ruling 11:38): the engine's fixed internal sentence, copied here
/// so public output never drifts with internal rewording. Matches
/// the exact static producer pair only; path-bearing lookalikes
/// keep the generic fallback.
pub(super) const DISCOVERY_WORK_CEILING_DEFERRED: &str = "capture discovery work ceiling reached; the interval's remaining work was deferred to the next interval";
pub(super) const MANIFEST_OBJECT_UNAVAILABLE: &str = "manifest object unavailable";
pub(super) const PREARM_OBJECT_UNAVAILABLE: &str = "prearm object unavailable";
pub(super) const DISCOVERY_TRANSPORT_UNAVAILABLE: &str = "discovery transport unavailable";
pub(super) const DEEP_SCAN_SELECTION_CAPPED: &str = "discovery deep-scan selection was capped; unselected processes may contain undiscovered providers";
/// The tick deep-scan quantum's finite public reason: a tick that
/// exhausted its deep-scan budget deferred its remaining views
/// (refreshed views or still-unadmitted newcomers) to the next tick.
pub(super) const TICK_QUANTUM_DEFERRED: &str =
    "tick deep-scan quantum exhausted; the tick's remaining views were deferred to the next tick";
/// The tick admission window's finite public reason: newcomers
/// pending beyond the tick's admission budget deferred to the next
/// tick, whether held at the window or by newcomer isolation.
pub(super) const ADMISSION_WINDOW_PENDING: &str =
    "tick admission window exhausted; pending new processes were deferred to the next tick";

/// The engine's view-capacity sentence with its configured limit value
/// still in place: exact prefix, ASCII digits, exact suffix, whole string
/// consumed. Anything appended, prepended or non-numeric fails — a path
/// can never satisfy this, so the value that normalizes out is the
/// product limit alone, never target data.
pub(super) fn is_view_capacity_exhaustion(reason: &str) -> bool {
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
pub(super) fn split_leading_digits(text: &str) -> Option<(&str, &str)> {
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
pub(super) fn is_scan_cap_selection(reason: &str) -> bool {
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
pub(super) fn is_newcomer_isolation_deferral(reason: &str) -> bool {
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
/// admission-window entry likewise folds one count-bearing shape
/// (newcomer isolation), but keeps its exact subject: only the live
/// tick files these sentences.
pub(super) fn limit_skip_reason(subject: &str, reason: &str) -> Option<&'static str> {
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
        && matches!(
            reason,
            "tick deep-scan quantum exhausted; refreshed views deferred to the next tick"
                | "tick deep-scan quantum exhausted; remaining new processes deferred to the next tick"
        )
    {
        return Some(TICK_QUANTUM_DEFERRED);
    }
    if subject == "live discovery tick"
        && (reason
            == "new processes pending beyond the tick admission limit; deferred to the next tick"
            || is_newcomer_isolation_deferral(reason))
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
pub(super) fn is_exit_rescan_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject)
        && reason.starts_with(crate::discovery::exit_rescan::EXIT_RESCAN_REASON)
}

/// A held exit-rescan record never proven exited: the exact engine
/// reason on one pid's mem-open subject. Neither text is published.
pub(super) fn is_exit_rescan_unproven_pair(subject: &str, reason: &str) -> bool {
    is_mem_open_subject(subject)
        && reason == crate::discovery::exit_rescan::EXIT_RESCAN_UNPROVEN_REASON
}

pub(super) fn is_mem_open_subject(subject: &str) -> bool {
    subject
        .strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
}

pub(super) fn is_mid_flight_pair(subject: &str, reason: &str) -> bool {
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
pub(super) fn is_loader_context_pair(subject: &str, reason: &str) -> bool {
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
    // Coverage-retire gaps keep their subject and their one finite
    // reason; the affected-slot count rides in
    // `evidence.coverage_retired_slots`, the interval in the record's
    // `coverage_retired` unobserved window. Anything else under the
    // subject falls through to the fail-closed generic below instead
    // of breaking the closed vocabulary.
    if s.subject == COVERAGE_RETIRED_SUBJECT && s.reason.as_str() == COVERAGE_RETIRED_REASON {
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
    if s.subject == PAUSE_SKIP_SUBJECT && s.reason.as_str() == PAUSE_RELEASE_UNPROVEN_REASON {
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
    // Learned-file gaps keep their subject and their eighteen finite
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
                | LEARNED_UNAVAILABLE_REASON
                | LEARNED_REPLACED_DELETED_REASON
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
    } else if s
        .reason
        .contains("cannot prove physical identity across overlay instances")
    {
        SHARED_OVERLAY_UNCERTAINTY
    } else if s.reason.contains("physical identity is ambiguous") {
        PHYSICAL_IDENTITY_AMBIGUITY
    } else if s.reason.contains("unsupported function-table version") {
        UNSUPPORTED_TABLE_VERSION
    } else if s
        .reason
        .contains("table header extends past the object's file-backed data")
        || s.reason
            .contains("no function table was found in its file-backed data")
    {
        TABLE_UNAVAILABLE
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

pub(super) fn label(r: &SlotReport) -> String {
    let names = crate::plan::presented_label(&r.names, &r.ordinals, r.file_offset);
    if r.aliased {
        format!("{names} (aliased)")
    } else {
        names
    }
}

/// The function table's provider cell: the owning module's file name,
/// `two providers` when two files claim the row, or `unknown` when no
/// file is proven. Escaped and truncated to the column width, so long
/// paths never break the table's alignment.
/// Whether a function row's attributed module is the witness-proven
/// pre-copy-up lower file's row: verbose text marks those rows so two
/// rows sharing one merge path stay distinguishable.
pub(super) fn row_module_is_pre_copy_up(row: &SlotReport, modules: &[DiscoveredModule]) -> bool {
    row.module.is_some_and(|id| {
        modules
            .iter()
            .any(|module| module.id == id && module.layer == Some(ModuleLayer::PreCopyUp))
    })
}

pub(super) fn provider_cell(row: &SlotReport, modules: &[DiscoveredModule]) -> String {
    const WIDTH: usize = 16;
    let cell = if row.module_ambiguous {
        "two providers".to_string()
    } else if let Some(id) = row.module {
        modules
            .iter()
            .find(|module| module.id == id)
            .map(|module| {
                module
                    .path
                    .rsplit('/')
                    .find(|part| !part.is_empty())
                    .unwrap_or(&module.path)
                    .to_string()
            })
            .unwrap_or_else(|| "unknown".to_string())
    } else {
        "unknown".to_string()
    };
    let escaped = escape_controls(&cell);
    if escaped.chars().count() <= WIDTH {
        escaped.into_owned()
    } else {
        let mut short: String = escaped.chars().take(WIDTH - 3).collect();
        short.push_str("...");
        short
    }
}

pub(crate) fn fmt_ns(ns: Option<u64>) -> String {
    match ns {
        None => "-".into(),
        Some(v) if v < 1_000 => format!("{v}ns"),
        Some(v) if v < 1_000_000 => format!("{:.1}us", v as f64 / 1e3),
        Some(v) if v < 1_000_000_000 => format!("{:.1}ms", v as f64 / 1e6),
        Some(v) => format!("{:.2}s", v as f64 / 1e9),
    }
}

pub(super) fn scope_label(scope: &str) -> &'static str {
    match scope {
        "pid" => "PID",
        "cgroup" => "cgroup",
        "system" => "system",
        _ => "selected",
    }
}

/// Named module gaps shown in the terminal summary: at most this many
/// `modules_skipped` lines plus an "and K more" line.
pub(crate) const MODULE_GAPS_SHOWN: usize = 5;

/// Attached providers named inside one closure-array gap line: the top
/// three by counted calls plus an "and K more" suffix.
pub(super) const GAP_PROVIDERS_SHOWN: usize = 3;

/// Concise module gaps shown in default text: at most this many
/// `modules_skipped` lines plus an "and K more" line. Verbose shows
/// up to `MODULE_GAPS_SHOWN`; quiet shows none.
pub(crate) const CONCISE_MODULE_GAPS_SHOWN: usize = 2;

/// Display severity of one `modules_skipped` row, most
/// decision-relevant first: a whole-refused provider (no calls counted
/// at all) reads before a partially covered one (some endpoints still
/// watched), which reads before a refused proxy closure (its forwarded
/// calls are counted at the attached providers below it).
pub(super) fn skipped_severity_rank(reason: &str) -> u8 {
    if crate::plan::is_partial_coverage(reason) {
        1
    } else if crate::plan::is_closure_array_refusal(reason) {
        2
    } else {
        0
    }
}

/// `modules_skipped` in display order: severity rank first, plan order
/// within a rank (the sort is stable, so ties keep their plan order).
pub(super) fn ordered_module_gaps(skipped: &[SkippedOut]) -> Vec<&SkippedOut> {
    let mut ordered: Vec<&SkippedOut> = skipped.iter().collect();
    ordered.sort_by_key(|row| skipped_severity_rank(&row.reason));
    ordered
}

/// Display rows for the module gap lists: severity order, with a
/// same-path occurrence marker (`same-path file i of n`, in display
/// order) whenever a path repeats in the full list. Numbering counts
/// every row, so a shown subset still reads "1 of 3" beside
/// "and 1 more". Unique paths print bare. The capture records no
/// per-skipped file identity, so the marker distinguishes the rows,
/// not the underlying files.
pub(super) fn display_module_gaps(skipped: &[SkippedOut]) -> Vec<(String, &SkippedOut)> {
    let ordered = ordered_module_gaps(skipped);
    let mut totals = std::collections::BTreeMap::<&str, usize>::new();
    for row in &ordered {
        *totals.entry(row.name.as_str()).or_insert(0) += 1;
    }
    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    ordered
        .into_iter()
        .map(|row| {
            let occurrence = seen.entry(row.name.as_str()).or_insert(0);
            *occurrence += 1;
            let total = totals.get(row.name.as_str()).copied().unwrap_or(1);
            let name = if total > 1 {
                format!("{} (same-path file {occurrence} of {total})", row.name)
            } else {
                row.name.clone()
            };
            (name, row)
        })
        .collect()
}

/// The concise twin of [`module_gap_lines`]: the most decision-relevant
/// refused or partially covered providers with file, plain status and
/// the `--module` remedy, so a concise PARTIAL names its target
/// without requiring `-v`. Identical proxy-closure refusals fold into
/// one short line per distinct reason (see [`folded_closure_line`])
/// instead of repeating the long planner reason per file; the header
/// counts covered rows, so a fold reads "showing 3 of 3", never a
/// hidden remainder. Empty when nothing was refused.
pub(super) fn concise_module_gap_lines(ev: &Evidence, reports: &[SlotReport]) -> String {
    let total = ev.discovery.modules_skipped.len();
    if total == 0 {
        return String::new();
    }
    let display = display_module_gaps(&ev.discovery.modules_skipped);
    // Foldable members by exact reason, in display order. A fold
    // renders where its first member sits, so severity order survives.
    let mut folds: std::collections::BTreeMap<&str, Vec<usize>> = std::collections::BTreeMap::new();
    for (index, (_, row)) in display.iter().enumerate() {
        if crate::plan::is_closure_array_refusal(&row.reason) {
            folds.entry(row.reason.as_str()).or_default().push(index);
        }
    }
    let mut rendered: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    // Rendered lines with the row count each covers (1, or the fold size).
    let mut lines: Vec<(String, usize)> = Vec::new();
    for (name, row) in display.iter() {
        if !crate::plan::is_closure_array_refusal(&row.reason) {
            lines.push((
                format!(
                    "  {}: {}\n",
                    escape_controls(name),
                    gap_line_body(ev, reports, row)
                ),
                1,
            ));
            continue;
        }
        if !rendered.insert(row.reason.as_str()) {
            continue;
        }
        let members: Vec<(&str, &SkippedOut)> = folds
            .get(row.reason.as_str())
            .map(|indices| {
                indices
                    .iter()
                    .map(|&i| (display[i].0.as_str(), display[i].1))
                    .collect()
            })
            .unwrap_or_default();
        lines.push((folded_closure_line(&members), members.len().max(1)));
    }
    let shown = lines.len().min(CONCISE_MODULE_GAPS_SHOWN);
    let covered: usize = lines.iter().take(shown).map(|(_, count)| count).sum();
    let mut out = format!("Module gaps (showing {covered} of {total}):\n");
    for (line, _) in lines.iter().take(shown) {
        out.push_str(line);
    }
    if total > covered {
        out.push_str(&format!("  and {} more\n", total - covered));
    }
    out
}

/// One folded concise line for identical proxy-closure refusals: the
/// count, the shared library family, the status, and the forwarding
/// parenthetical — never the long planner reason (that stays in
/// `-v`). A lone member names its file; members disagreeing on a
/// family fall back to "provider files" instead of naming a wrong one.
pub(super) fn folded_closure_line(members: &[(&str, &SkippedOut)]) -> String {
    const SHORT: &str = "forwarding layer; calls it forwards count at attached providers";
    let first = members.first().map(|(_, row)| row);
    let status = match first {
        Some(row) if crate::plan::is_partial_coverage(&row.reason) => "partially covered",
        _ => "not attached",
    };
    if members.len() == 1 {
        let name = members[0].0;
        return format!("  {}: {status} ({SHORT})\n", escape_controls(name));
    }
    let raws: Vec<&str> = members.iter().map(|(_, row)| row.name.as_str()).collect();
    match shared_library_stem(&raws) {
        Some(stem) => format!(
            "  {} {} files {status} ({SHORT})\n",
            members.len(),
            escape_controls(&stem)
        ),
        None => format!("  {} provider files {status} ({SHORT})\n", members.len()),
    }
}

/// The shared `lib<stem>.so*` family of folded file names, if every
/// member agrees: `lib` stripped, cut at `.so`. `None` on any
/// disagreement or degenerate stem, so the fold falls back to
/// "provider files" instead of naming a wrong family.
pub(super) fn shared_library_stem(names: &[&str]) -> Option<String> {
    let mut stems = names.iter().map(|name| {
        let base = name.rsplit('/').next().unwrap_or(name);
        let base = base.strip_prefix("lib").unwrap_or(base);
        base.split(".so").next().unwrap_or("").to_string()
    });
    let first = stems.next()?;
    if first.is_empty() || stems.any(|stem| stem != first) {
        return None;
    }
    Some(first)
}

/// The named module gaps behind a PARTIAL verdict: every refused or
/// partially covered module with its reason in plain words, what is still
/// counted, and the hint. Empty when nothing was refused. Paths and reasons
/// come from target-namespace labels, so every one is control-escaped.
pub(super) fn module_gap_lines(ev: &Evidence, reports: &[SlotReport]) -> String {
    let total = ev.discovery.modules_skipped.len();
    if total == 0 {
        return String::new();
    }
    let shown = total.min(MODULE_GAPS_SHOWN);
    let mut out = format!("Module gaps (showing {shown} of {total}):\n");
    for (name, skipped) in display_module_gaps(&ev.discovery.modules_skipped)
        .into_iter()
        .take(shown)
    {
        out.push_str(&format!(
            "  {}: {}\n",
            escape_controls(&name),
            gap_line_body(ev, reports, skipped)
        ));
    }
    if total > shown {
        out.push_str(&format!("  and {} more\n", total - shown));
    }
    out
}

/// Files the operator excluded with `--exclude-module`, never silent: each
/// with its path, identity, and mapping process count, plus any inputs that
/// matched nothing. A declared choice, not a loss — calls into excluded
/// files were not observed, and the rest of the capture can still be exact.
pub(super) fn excluded_lines(ev: &Evidence) -> String {
    let mut out = String::new();
    let total = ev.discovery.excluded_modules.len();
    if total > 0 {
        if total == 1 {
            out.push_str("Excluded by you (1 file):\n");
        } else {
            out.push_str(&format!("Excluded by you ({total} files):\n"));
        }
        for excluded in &ev.discovery.excluded_modules {
            let processes = if excluded.processes == 1 {
                "1 process mapped it".to_string()
            } else {
                format!("{} processes mapped it", excluded.processes)
            };
            out.push_str(&format!(
                "  {}: excluded by you (device {} inode {}, {processes}); calls into this file were not observed\n",
                escape_controls(&excluded.path),
                excluded.dev,
                excluded.ino,
            ));
        }
    }
    if !ev.discovery.unmatched_excludes.is_empty() {
        out.push_str(&format!(
            "Unmatched exclusions ({}): {}\n",
            ev.discovery.unmatched_excludes.len(),
            ev.discovery
                .unmatched_excludes
                .iter()
                .map(|input| escape_controls(input))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    out
}

/// One named gap line's body: the status, the planner's reason, and the
/// hint. A forwarding (proxy closure) layer points at the attached providers
/// whose totals would count any calls it forwards to them — the listed
/// counts are the providers' own, never proven forwarded — and states plainly
/// that calls the layer answers itself are not counted (through a template
/// that was not attached, for a prefix); a refused provider points at `--module`
/// (unless the reason already carries that hint, as shared-scope refusals do).
pub(super) fn gap_line_body(ev: &Evidence, reports: &[SlotReport], skipped: &SkippedOut) -> String {
    let status = if crate::plan::is_partial_coverage(&skipped.reason) {
        "partially covered"
    } else {
        "not attached"
    };
    let mut body = format!("{status} - {}", escape_controls(&skipped.reason));
    if crate::plan::is_closure_array_refusal(&skipped.reason) {
        body.push_str(&closure_forwarding_hint(ev, reports, &skipped.name));
        body.push_str(". Calls the forwarding layer answers itself are not counted.");
    } else if crate::plan::is_closure_array_prefix(&skipped.reason) {
        body.push_str(&closure_forwarding_hint(ev, reports, &skipped.name));
        body.push_str(
            ". Calls the forwarding layer answers itself through a template \
             that was not attached are not counted.",
        );
    } else if !skipped.reason.contains("--module") {
        body.push_str(&format!(
            "; capture it alone with --module {}",
            escape_controls(&skipped.name)
        ));
    }
    body
}

/// Where a refused proxy layer's forwarded calls are counted: the attached
/// providers with their completed calls, top three plus "and K more" — or,
/// when nothing below it counted, an explicit statement to that effect.
/// The skipped layer itself is never listed: a prefix-admitted layer's own
/// stub slots count under its own module id, and naming it as a provider
/// below itself would be circular. A refused layer holds no slots, so the
/// exclusion is a no-op there.
pub(super) fn closure_forwarding_hint(
    ev: &Evidence,
    reports: &[SlotReport],
    skipped_name: &str,
) -> String {
    let skipped_id = ev
        .discovery
        .modules
        .iter()
        .find(|module| module.path == skipped_name)
        .map(|module| module.id);
    let mut calls = std::collections::BTreeMap::<ModuleId, u64>::new();
    for report in reports {
        if let Some(module) = report.module {
            if Some(module) == skipped_id {
                continue;
            }
            let total = calls
                .get(&module)
                .copied()
                .unwrap_or(0)
                .saturating_add(report.calls);
            calls.insert(module, total);
        }
    }
    let mut providers: Vec<(&str, u64)> = calls
        .iter()
        .filter(|(_, calls)| **calls > 0)
        .filter_map(|(id, calls)| {
            ev.discovery
                .modules
                .iter()
                .find(|module| module.id == *id)
                .map(|module| (module.path.as_str(), *calls))
        })
        .collect();
    providers.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(right.0)));
    if providers.is_empty() {
        if ev.discovery.modules.is_empty() {
            return "; no provider below it was captured".into();
        }
        return "; no other attached provider counted calls; the layer's own calls stay in the totals"
            .into();
    }
    let mut list: Vec<String> = providers
        .iter()
        .take(GAP_PROVIDERS_SHOWN)
        .map(|(path, calls)| {
            format!(
                "{}: {calls} call{}",
                escape_controls(path),
                if *calls == 1 { "" } else { "s" }
            )
        })
        .collect();
    let more = providers.len().saturating_sub(GAP_PROVIDERS_SHOWN);
    if more > 0 {
        list.push(format!("and {more} more"));
    }
    format!(
        "; any calls it forwards to them are counted in the attached providers' totals ({})",
        list.join(", ")
    )
}

/// Modules whose attached counts are forwarding-layer observations, never
/// logical calls: closure-array layers admitted beside watched providers.
/// Identified structurally — never by path, name or vendor — from the
/// deciding admission class first (this also catches whole-admitted
/// closures under counter/broad policies, which carry no gap) and from
/// the planner's closure gaps beside it. The split additionally needs any
/// watched, attributed, active non-layer row in the same capture — not
/// necessarily the provider below the layer, any active non-layer module
/// flips the gate — and no refused (whole, non-closure) provider gap: a
/// refused backend keeps the layer logical, since a disclosed overcount
/// beats hiding the application's calls. Without an active attributed row
/// (a lone remote client, a quiet provider, or backend rows observed only
/// through unattributed rows) the layer's calls are the only attributed
/// observation and stay logical, so the set is empty. Render rows carry no
/// caller in any scope, so the gate applies capture-wide. Modules the
/// operator declared with `--forwarding-module` join the same candidate
/// set under the same gate: a single-table shim (pkcs11-spy shape) splits
/// exactly like a closure array once declared, and never without it.
pub(super) fn forwarding_module_ids(
    ev: &Evidence,
    reports: &[SlotReport],
) -> std::collections::BTreeSet<ModuleId> {
    let mut names = std::collections::BTreeSet::new();
    for skipped in &ev.discovery.modules_skipped {
        if crate::plan::is_closure_array_prefix(&skipped.reason)
            || crate::plan::is_closure_array_refusal(&skipped.reason)
        {
            names.insert(skipped.name.as_str());
        }
    }
    let mut candidates: std::collections::BTreeSet<ModuleId> = ev
        .discovery
        .modules
        .iter()
        .filter(|module| {
            module.admission_class == Some("closure_array") || names.contains(module.path.as_str())
        })
        .map(|module| module.id)
        .collect();
    for id in &ev.discovery.forwarding_declared {
        candidates.insert(*id);
    }
    let backend_refused = ev.discovery.modules_skipped.iter().any(|skipped| {
        !crate::plan::is_partial_coverage(&skipped.reason)
            && !crate::plan::is_closure_array_refusal(&skipped.reason)
    });
    if backend_refused {
        return std::collections::BTreeSet::new();
    }
    let provider_active = reports.iter().any(|row| {
        row.module.is_some_and(|id| !candidates.contains(&id))
            && (row.calls > 0 || row.errors > 0 || row.in_flight > 0)
    });
    if !provider_active {
        return std::collections::BTreeSet::new();
    }
    candidates
}

/// True when a slot row counts calls at a forwarding layer. Attributed
/// rows match by module id; unattributed rows (ambiguous or unresolved
/// ownership) match by the attach target's file identity, since the
/// counts are real even when the owner was not proven.
pub(super) fn row_is_forwarding(
    report: &SlotReport,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    modules: &[DiscoveredModule],
) -> bool {
    if forwarding.is_empty() {
        return false;
    }
    if let Some(id) = report.module {
        return forwarding.contains(&id);
    }
    if let Some(target) = &report.target_object {
        return modules.iter().any(|module| {
            forwarding.contains(&module.id) && module.dev == target.dev && module.ino == target.ino
        });
    }
    false
}

/// Advisory hint when two attached non-layer modules show coincident call
/// vectors: every per-function count of one is exactly contained in the
/// other (the undeclared-shim shape — every shim call re-observed at the
/// backend). The observer never splits on coincidence (a real provider
/// pair can coincide); it names both modules and the `--forwarding-module`
/// remedy instead. Text-only, like the `--manifest` hints; JSON stays
/// complete on the per-layer facts and this changes no count. The
/// contained side needs at least three calls across at least two
/// functions, so a lone shared probe (init/finalize on two providers)
/// stays silent. Declared and closure layers never suggest.
pub(super) fn forwarding_suggestion(
    reports: &[SlotReport],
    modules: &[DiscoveredModule],
    forwarding: &std::collections::BTreeSet<ModuleId>,
) -> Option<String> {
    use std::collections::BTreeMap;
    let mut vectors: BTreeMap<ModuleId, BTreeMap<String, u64>> = BTreeMap::new();
    for row in reports {
        let Some(id) = row.module else {
            continue;
        };
        if forwarding.contains(&id) || row.calls == 0 {
            continue;
        }
        let mut names = row.names.clone();
        names.sort();
        *vectors
            .entry(id)
            .or_default()
            .entry(names.join(" + "))
            .or_default() += row.calls;
    }
    let ids: Vec<ModuleId> = vectors.keys().copied().collect();
    let mut pairs: Vec<(ModuleId, ModuleId)> = Vec::new();
    for (i, left) in ids.iter().enumerate() {
        for right in &ids[i + 1..] {
            let inner = &vectors[left];
            let outer = &vectors[right];
            let contained = |inner: &BTreeMap<String, u64>, outer: &BTreeMap<String, u64>| {
                inner.len() >= 2
                    && inner.values().sum::<u64>() >= 3
                    && inner
                        .iter()
                        .all(|(name, calls)| outer.get(name).unwrap_or(&0) >= calls)
            };
            if contained(inner, outer) || contained(outer, inner) {
                pairs.push((*left, *right));
            }
        }
    }
    let (first, second) = *pairs.first()?;
    let path = |id: ModuleId| {
        modules
            .iter()
            .find(|module| module.id == id)
            .map(|module| module.path.as_str())
            .unwrap_or("?")
    };
    let mut hint = format!(
        "Possible forwarding: calls at {} coincide with calls at {}; if one forwards to the other, declare it with --forwarding-module <path-or-name> so headline totals count each application call once.",
        path(first),
        path(second)
    );
    if pairs.len() > 1 {
        hint.push_str(&format!(
            " ({} more module pair{} coincide)",
            pairs.len() - 1,
            if pairs.len() == 2 { "" } else { "s" }
        ));
    }
    Some(hint)
}

/// Declared-but-unmatched forwarding inputs, echoed whenever present: a
/// `--forwarding-module` input that matched no mapped file must never
/// silently do nothing. The JSON twin is the `unmatched_forwarding` key;
/// never a coverage gap, so it never forces `PARTIAL`.
pub(super) fn unmatched_forwarding_lines(ev: &Evidence) -> String {
    if ev.discovery.unmatched_forwarding.is_empty() {
        return String::new();
    }
    format!(
        "Unmatched forwarding declarations ({}): {}\n",
        ev.discovery.unmatched_forwarding.len(),
        ev.discovery.unmatched_forwarding.join(", ")
    )
}

/// Narrowing inputs that matched no mapped file, echoed whenever
/// present: a `--module` input that matched nothing must never print
/// as a silent empty capture. The JSON twin is the `unmatched_modules`
/// key; never a coverage gap, so it never forces `PARTIAL`.
pub(super) fn unmatched_module_lines(ev: &Evidence) -> String {
    if ev.discovery.unmatched_modules.is_empty() {
        return String::new();
    }
    format!(
        "Unmatched --module inputs ({}): {}\n",
        ev.discovery.unmatched_modules.len(),
        ev.discovery
            .unmatched_modules
            .iter()
            .map(|input| escape_controls(input))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Ownership-gap rows behind the headline: logical rows only, since
/// the gap lines explain headline attribution. Forwarding rows are
/// stated in the forwarding line, never summed here.
pub(super) fn owner_gap_total(
    reports: &[SlotReport],
    forwarding: &std::collections::BTreeSet<ModuleId>,
    modules: &[DiscoveredModule],
    gap: fn(&SlotReport) -> bool,
) -> (bool, u64) {
    let mut any = false;
    let mut total = 0u64;
    for row in reports {
        if gap(row) && !row_is_forwarding(row, forwarding, modules) {
            any = true;
            total = total.saturating_add(row.calls);
        }
    }
    (any, total)
}

/// Per-layer completed/error/in-flight totals over slot rows: logical
/// (provider) calls first, forwarding-layer calls second. One logical
/// call observed at both layers counts once, in the logical total.
pub(super) fn layer_call_totals(
    reports: &[SlotReport],
    forwarding: &std::collections::BTreeSet<ModuleId>,
    modules: &[DiscoveredModule],
) -> [(u64, u64, u64); 2] {
    let mut totals = [(0u64, 0u64, 0u64); 2];
    for report in reports {
        let slot = if row_is_forwarding(report, forwarding, modules) {
            &mut totals[1]
        } else {
            &mut totals[0]
        };
        slot.0 = slot.0.saturating_add(report.calls);
        slot.1 = slot.1.saturating_add(report.errors);
        slot.2 = slot.2.saturating_add(report.in_flight);
    }
    totals
}

/// True when at least one mapped provider has no manifest source at all.
pub(super) fn has_unattested_provider(ev: &Evidence) -> bool {
    !ev.discovery.modules.is_empty()
        && ev
            .discovery
            .modules
            .iter()
            .any(|module| !module.sources.contains(&"manifest"))
}

/// Whether this row's names leave open a mechanism argument the
/// observer could decode with a layout proof: an unnamed slot
/// (nothing rules a mechanism argument out) or a named
/// mechanism-carrying function (`C_*Init` and the direct operations,
/// per the shared [`kinds::descriptor`] table).
pub(super) fn report_may_carry_mechanism(report: &SlotReport) -> bool {
    report.names.is_empty()
        || report.names.iter().any(|name| {
            name == crate::plan::UNKNOWN_FUNCTION_NAME
                || crate::kinds::descriptor(name)
                    .is_some_and(|semantics| semantics.mechanism_arg != ARG_NONE)
        })
}

/// Observed activity (completed or in-flight calls) on slots whose
/// layout the scan never proved, where a mechanism argument is still
/// possible: the only case where `--manifest` could attribute this
/// window's mechanisms. Named non-carrying calls on unproven slots
/// are excluded: a manifest could not decode a mechanism they never
/// carried.
pub(super) fn unproven_mechanism_activity(reports: &[SlotReport]) -> bool {
    reports.iter().any(|report| {
        (report.calls > 0 || report.in_flight > 0)
            && !report.semantic_authorized
            && report_may_carry_mechanism(report)
    })
}

/// Observed activity where a mechanism argument is possible on any
/// slot, proven or not: separates "carrying calls were seen but
/// nothing was attributed" from "no carrying call was seen at all".
pub(super) fn mechanism_activity(reports: &[SlotReport]) -> bool {
    reports.iter().any(|report| {
        (report.calls > 0 || report.in_flight > 0) && report_may_carry_mechanism(report)
    })
}

/// Plain-words companion to the `semantic_unverified_slots` verdict
/// fragment: how many mapped providers have no manifest at all, by path.
/// Prints only when unverified slots remain and at least one mapped
/// provider lacks any manifest source; partial manifest coverage keeps
/// the machine fragment alone. Human text only; the JSON is unchanged.
/// Concise states the fact; the `--manifest` remedy lives once in the
/// coverage line, with verbose repeating it here only when the
/// observed calls could use one.
pub(super) fn unattributed_provider_line(
    ev: &Evidence,
    verbose: bool,
    reports: &[SlotReport],
) -> String {
    if ev.semantic_unverified_slots == 0 || !has_unattested_provider(ev) {
        return String::new();
    }
    let modules = &ev.discovery.modules;
    // Same-path providers (one file seen through two mounts) keep their
    // identity beside the path, like the inventory provider lines.
    let mut path_counts: std::collections::BTreeMap<&str, usize> =
        std::collections::BTreeMap::new();
    for module in modules
        .iter()
        .filter(|module| !module.sources.contains(&"manifest"))
    {
        *path_counts.entry(module.path.as_str()).or_default() += 1;
    }
    let mut unattested: Vec<String> = modules
        .iter()
        .filter(|module| !module.sources.contains(&"manifest"))
        .map(|module| {
            if path_counts
                .get(module.path.as_str())
                .is_some_and(|count| *count > 1)
            {
                format!(
                    "{} [dev {}:{} ino {}]",
                    module.path, module.dev.0, module.dev.1, module.ino
                )
            } else {
                module.path.clone()
            }
        })
        .collect();
    if unattested.is_empty() {
        return String::new();
    }
    unattested.sort();
    let shown: Vec<&str> = unattested.iter().take(3).map(String::as_str).collect();
    let names = if unattested.len() > 3 {
        format!("{}, and {} more", shown.join(", "), unattested.len() - 3)
    } else {
        shown.join(", ")
    };
    let remedy = if verbose && unproven_mechanism_activity(reports) {
        " - rerun with --manifest for provider files with unverified tables (see Coverage) to confirm their layouts for mechanism decoding"
    } else {
        ""
    };
    format!(
        "Attribution: {} of {} mapped provider file{} {} no manifest ({}); counts are exact, \
         names are unconfirmed{remedy}.\n",
        unattested.len(),
        modules.len(),
        if modules.len() == 1 { "" } else { "s" },
        if unattested.len() == 1 { "has" } else { "have" },
        escape_controls(&names),
    )
}

/// Plain-words per-layer split for forwarding-layer activity: each
/// forwarding layer with its own completed calls, stated separately from
/// — never summed into — the logical headline above it. Empty when no
/// forwarding layer recorded activity, so single-layer captures read
/// exactly as before.
pub(super) fn forwarding_layer_lines(
    reports: &[SlotReport],
    ev: &Evidence,
    forwarding: &std::collections::BTreeSet<ModuleId>,
    (fwd_calls, fwd_errors, fwd_open): (u64, u64, u64),
) -> String {
    if fwd_calls == 0 && fwd_errors == 0 && fwd_open == 0 {
        return String::new();
    }
    let mut per_layer = std::collections::BTreeMap::<ModuleId, (u64, u64, u64)>::new();
    for report in reports {
        if !row_is_forwarding(report, forwarding, &ev.discovery.modules) {
            continue;
        }
        // Attributed rows group under their module; unattributed rows
        // group under the forwarding layer their attach target
        // identifies (the same file-identity match as
        // `row_is_forwarding`), so the per-layer line names the
        // matched layer.
        let key = report
            .module
            .or_else(|| {
                report.target_object.as_ref().and_then(|target| {
                    ev.discovery
                        .modules
                        .iter()
                        .filter(|module| {
                            forwarding.contains(&module.id)
                                && module.dev == target.dev
                                && module.ino == target.ino
                        })
                        .map(|module| module.id)
                        .next()
                })
            })
            .unwrap_or(ModuleId(u32::MAX));
        let slot = per_layer.entry(key).or_insert((0, 0, 0));
        slot.0 = slot.0.saturating_add(report.calls);
        slot.1 = slot.1.saturating_add(report.errors);
        slot.2 = slot.2.saturating_add(report.in_flight);
    }
    let mut layers: Vec<String> = per_layer
        .iter()
        .filter(|(_, (calls, errors, open))| *calls > 0 || *errors > 0 || *open > 0)
        .map(|(id, (calls, errors, open))| {
            let path = ev
                .discovery
                .modules
                .iter()
                .find(|module| module.id == *id)
                .map(|module| escape_controls(&module.path).into_owned())
                .unwrap_or_else(|| "an unattributed forwarding target".into());
            let mut detail = format!("{path} recorded {calls} completed forwarding-layer calls");
            if *errors > 0 {
                detail.push_str(&format!(", {errors} returned errors"));
            }
            if *open > 0 {
                detail.push_str(&format!(", {open} entries without an observed return"));
            }
            detail
        })
        .collect();
    layers.sort();
    if layers.is_empty() {
        return String::new();
    }
    format!(
        "Forwarding layers counted separately (not in the totals above): {}.\n\
         The totals above count calls at the attached providers; \
         calls a layer answered itself or forwarded to a provider that was not attached, \
         including its errors, appear only here, \
         and a layer call that reaches several providers counts at each.\n",
        layers.join("; ")
    )
}

/// Human context from aggregate map rows and the existing evidence verdict.
/// Scope is a kind, never a target PID, path or application identity.
/// Renders at the run-scoped verbosity; see [`scope_summary_with_verbosity`].
pub fn scope_summary(scope: &str, reports: &[SlotReport], ev: &Evidence) -> String {
    scope_summary_with_verbosity(scope, reports, ev, crate::cli::text_verbosity())
}

/// [`scope_summary`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps totals, plain coverage reasons, the
/// attribution hint and the first module gaps; verbose adds every
/// module gap and owner-gap lines; quiet keeps totals and coverage
/// only.
pub fn scope_summary_with_verbosity(
    scope: &str,
    reports: &[SlotReport],
    ev: &Evidence,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    use crate::cli::TextVerbosity;
    let verbose = verbosity == TextVerbosity::Verbose;
    // Headline totals count logical calls once: a call observed at both
    // a forwarding layer and the provider it forwards into counts in the
    // provider (logical) total only. Forwarding-layer calls are stated
    // separately below, never summed in.
    let forwarding = forwarding_module_ids(ev, reports);
    let [(calls, errors, open), (fwd_calls, fwd_errors, fwd_open)] =
        layer_call_totals(reports, &forwarding, &ev.discovery.modules);
    let mut text = String::new();
    if verbosity != TextVerbosity::Quiet {
        if scope != "pid" {
            text.push_str("Aggregate across the selected scope; counts are not per application.\n");
        }
        if calls == 0 && fwd_calls == 0 {
            // One coverage statement: counts-complete windows (COMPLETE
            // or attribution-only PARTIAL) read as a quiet result here,
            // with the coverage line below carrying the verdict. Only
            // observation/semantics gaps claim "coverage incomplete".
            let counts_complete =
                ev.completeness == "COMPLETE" || ev.verdict_detail == VERDICT_ATTRIBUTION_ONLY;
            text.push_str(if counts_complete {
                "No completed calls observed during this window.\n"
            } else {
                "No completed calls observed; coverage incomplete.\n"
            });
            // A quiet window over mapped providers is usually correct —
            // the target simply made no PKCS#11 calls — but it reads as a
            // failure. Say when providers are typically called and name
            // the wider target a narrower scope should try. Only when
            // coverage is COMPLETE: under PARTIAL the assertion would
            // overclaim calls explicitly not counted.
            if ev.completeness == "COMPLETE" && !ev.discovery.modules.is_empty() {
                text.push_str(
                    "No PKCS#11 calls were made in this window; providers are often called only at startup. ",
                );
                if scope == "system" {
                    text.push_str("Attach before the targets start.\n");
                } else {
                    text.push_str(
                        "Attach before the target starts, or use --system when a related process may call them.\n",
                    );
                }
            }
        }
    }
    text.push_str(&totals_line(calls, errors, open));
    text.push('\n');
    text.push_str(&forwarding_layer_lines(
        reports,
        ev,
        &forwarding,
        (fwd_calls, fwd_errors, fwd_open),
    ));
    text.push_str(&coverage_line(ev, verbose));
    text.push('\n');
    if verbosity != TextVerbosity::Quiet {
        text.push_str(&unattributed_provider_line(ev, verbose, reports));
        if let Some(hint) = forwarding_suggestion(reports, &ev.discovery.modules, &forwarding) {
            text.push_str(&hint);
            text.push('\n');
        }
    }
    if verbose {
        text.push_str(&module_gap_lines(ev, reports));
    } else if verbosity == TextVerbosity::Concise {
        text.push_str(&concise_module_gap_lines(ev, reports));
    }
    text.push_str(&excluded_lines(ev));
    text.push_str(&unmatched_forwarding_lines(ev));
    text.push_str(&unmatched_module_lines(ev));
    if verbose {
        for ((has_owner_gap, total), description) in [
            (
                owner_gap_total(reports, &forwarding, &ev.discovery.modules, |row| {
                    row.module_ambiguous
                }),
                "ambiguous",
            ),
            (
                owner_gap_total(reports, &forwarding, &ev.discovery.modules, |row| {
                    row.module_unresolved
                }),
                "unresolved",
            ),
        ] {
            if has_owner_gap {
                text.push_str(&format!(
                    "{total} completed calls have {description} module ownership.\n"
                ));
            }
        }
    }
    text
}

/// Concise text shows at most this many failure reasons per function;
/// verbose lists every distinct code. Shared with the trace tail's
/// per-caller roll-up, so both views bound concise reasons the same way.
pub(crate) const CONCISE_REASONS_PER_FUNCTION: usize = 3;

/// `" — calls may be missing (12 call records lost); names unconfirmed
/// (…)"` — one group per class with a cause, from `ev.gap_classes` —
/// or the unproven-drain sentence when the terminal seal is the only
/// reason. Empty when `COMPLETE`. Concise text is plain words only;
/// verbose pairs each machine name beside its plain words.
pub(super) fn verdict_reasons(ev: &Evidence, verbose: bool) -> String {
    verdict_reason_body(ev, verbose).map_or_else(String::new, |body| format!(" - {body}"))
}

/// The [`verdict_reasons`] groups without the leading separator, so
/// the coverage line can reuse or replace them. `None` when `COMPLETE`
/// or when no reason renders at all.
pub(super) fn verdict_reason_body(ev: &Evidence, verbose: bool) -> Option<String> {
    if ev.completeness == "COMPLETE" {
        return None;
    }
    let classes = &ev.gap_classes;
    let mut groups: Vec<String> = [
        ("observation", &classes.observation),
        ("attribution", &classes.attribution),
        ("semantics", &classes.semantics),
    ]
    .into_iter()
    .filter_map(|(label, class)| {
        let fragments = cause_fragments(ev, &class.causes, verbose);
        (!fragments.is_empty()).then(|| {
            format!(
                "{} ({})",
                verdict_group_label(label, class.status, verbose),
                fragments.join(", ")
            )
        })
    })
    .collect();
    if groups.is_empty() && !ev.drain_proven {
        groups.push(if verbose {
            "end of capture not fully confirmed - last calls may be missing \
             (terminal drain unproven)"
                .into()
        } else {
            "end of capture not fully confirmed (last calls may be missing)".into()
        });
    }
    if groups.is_empty() {
        None
    } else {
        Some(groups.join("; "))
    }
}

/// One verdict group's plain label: what the class means for the
/// counts. An unexpected label/status pair renders verbatim so it
/// always surfaces.
pub(super) fn verdict_group_label(label: &str, status: &str, verbose: bool) -> String {
    let plain = match (label, status) {
        ("observation", "lossy") => "calls may be missing",
        ("attribution", "withheld") => "names unconfirmed",
        ("semantics", "degraded") => "call details degraded",
        _ => return format!("{label} {status}"),
    };
    if verbose {
        format!("{plain} ({label} {status})")
    } else {
        plain.to_string()
    }
}

/// The reducer-state counters the live line aggregates into one
/// "semantic state gaps" fragment.
pub(super) fn semantic_state_counter(ev: &Evidence, cause: &str) -> Option<u64> {
    Some(match cause {
        "process_tracking_failures" => ev.process_tracking_failures,
        "process_tracking_evictions" => ev.process_tracking_evictions,
        "state_reconciliations" => ev.state_reconciliations,
        "session_cancel_ambiguities" => ev.session_cancel_ambiguities,
        "session_cancel_unknown_flags" => ev.session_cancel_unknown_flags,
        "operation_state_imports" => ev.operation_state_imports,
        "auth_state_ambiguities" => ev.auth_state_ambiguities,
        "async_target_failures" => ev.async_target_failures,
        "async_orphans" => ev.async_orphans,
        "async_duplicates" => ev.async_duplicates,
        "async_evictions" => ev.async_evictions,
        "fork_state_ambiguities" => ev.fork_state_ambiguities,
        "semantic_state_drops" => ev.semantic_state_drops,
        "pending_at_end" => ev.pending_at_end,
        _ => return None,
    })
}

/// The concise identity-refusal fragment: the counter counts refusal
/// attempts — including repeats for one leader — not distinct
/// processes. Shared by the kernel-control cause and the
/// missed-provider-load shortcut, so the shortcut never hides a spent
/// budget behind the pause remedy. `None` while nothing was refused.
pub(super) fn identity_refusal_fragment(
    control: &crate::metrics::KernelControlEvidence,
) -> Option<String> {
    if control.identity_unavailable == 0 {
        return None;
    }
    let plain = format!(
        "{} {}",
        control.identity_unavailable,
        if control.identity_unavailable == 1 {
            "process identity refusal"
        } else {
            "process identity refusals"
        }
    );
    Some(if control.identity_budget_exhausted {
        format!("{plain} (lifetime budget of {IMAGE_IDENTITY_TICKET_LIMIT} identities spent)")
    } else {
        plain
    })
}

/// One ring's measured unexplained remainder: records the kernel
/// submitted that userspace neither consumed nor finds queued. Zero
/// when the ring has no account or the remainder is unmeasured: an
/// unknown remainder is unknown, never a gap.
pub(super) fn ring_unexplained(account: &Option<RingAccountEvidence>) -> u64 {
    account
        .as_ref()
        .and_then(|account| account.unexplained)
        .unwrap_or(0)
}

/// Whether the pause-partial and loader-discovery rows fold into one:
/// every loader root is the unconfirmed hold's unproven timing (no
/// arming, strategy or state root), every recorded load resolved
/// benignly (covering the pause-exempt owned child), and the
/// member-stop backstop held at least one provider mapper until
/// attach with none resumed unattached and no learned-file row
/// anywhere. The backstop proof is at-least-one per capture, not per
/// counted load: the folded row's count rides `pause_partial` while
/// proven holds are counted separately in `member_stop_attached`. The
/// verdict and the JSON causes never fold, only the text rows.
pub(super) fn pause_loader_backstop_fold(ev: &Evidence) -> bool {
    if ev.pause_partial == 0 || ev.loader_discovery.complete() {
        return false;
    }
    let loader = &ev.loader_discovery;
    if loader.strategies.dlopen_return > 0 || loader.strategies.unavailable > 0 {
        return false;
    }
    if loader.state_read_failures > 0 {
        return false;
    }
    if loader.dlopen_timing.none > 0 || loader.dlopen_timing.known_pre_relocation > 0 {
        return false;
    }
    if loader.initial_set_timing.none > 0 || loader.initial_set_timing.known_pre_relocation > 0 {
        return false;
    }
    if loader.initial_set_capture.none == 0 && loader.initial_set_timing.unproven == 0 {
        return false;
    }
    if loader.benign_hits != loader.hits {
        return false;
    }
    if ev.member_stop_attached == 0 || ev.member_stop_unattached > 0 {
        return false;
    }
    if ev
        .skipped
        .iter()
        .any(|skip| skip.name == LEARNED_SKIP_SUBJECT)
    {
        return false;
    }
    true
}

mod quiescence;
pub use self::quiescence::{QuiescenceState, StopQuiescence};
