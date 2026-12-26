//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/render.rs

use super::*;

/// The declared slow-sink policy: a stalled stdout flush waits at most the
/// per-tick budget, then its pending bytes are dropped with counters, never
/// held unboundedly. The capture continues; the evidence says what left
/// through the sink and what did not.
pub const SINK_POLICY_BOUNDED_WAIT_DROP: &str = "bounded-wait-drop";

/// Why the capture loop ended, as published in [`PhaseMonoNs`]. Closed
/// set, pinned by the capture-evidence oracle.
pub const LOOP_END_EXPIRY: &str = "expiry";
pub const LOOP_END_OPERATOR_STOP: &str = "operator_stop";
pub const LOOP_END_TARGET_EXIT: &str = "target_exit";
pub const LOOP_END_LIMIT_REACHED: &str = "limit_reached";
pub const LOOP_END_ERROR: &str = "error";
/// The loop had not ended when snapshotted — mid-loop frames, or a capture
/// that never reached its loop.
pub const LOOP_END_UNSTARTED: &str = "unstarted";

/// Authoritative observer phase timestamps (T2, G-14): CLOCK_MONOTONIC
/// readings the observer takes itself at attach completion, capture-loop
/// start, and capture-loop end. `None` (JSON null) when the phase was never
/// reached — never 0, never an FD estimate. Measurement scripts prefer these
/// over retrospective FD estimates whenever present.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct PhaseMonoNs {
    pub attach_mono_ns: Option<u64>,
    pub loop_start_mono_ns: Option<u64>,
    pub loop_end_mono_ns: Option<u64>,
    /// One of the `LOOP_END_*` labels.
    pub loop_end_reason: &'static str,
}

impl Default for PhaseMonoNs {
    fn default() -> Self {
        Self {
            attach_mono_ns: None,
            loop_start_mono_ns: None,
            loop_end_mono_ns: None,
            loop_end_reason: LOOP_END_UNSTARTED,
        }
    }
}

/// In-observer per-phase wall time in milliseconds, cumulative over the
/// capture. Discovery is measured directly here (Task 3.1 G-discovery-
/// tick-slice), not as a residual of totals; `discovery` covers every
/// discovery drain (tick + terminal), while `discovery_terminal` covers
/// only the pre-detach terminal drain, so the per-frame tick slice is
/// `discovery - discovery_terminal`.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct SchedulingPhaseMs {
    pub discovery: u64,
    pub discovery_terminal: u64,
    pub drain: u64,
    pub maps: u64,
    pub render: u64,
    /// Producer-detach phase wall time within the published window.
    /// The terminal callback publishes before the producers detach
    /// (quiesce-then-publish), so post-stop-gate reads are 0 by
    /// design: the teardown rides the worker final line plus the
    /// `STOPGATE_TIMING` `cleanup_ms` evidence instead.
    pub detach: u64,
}

/// Per-stage wall time in milliseconds, cumulative over the capture, in
/// [`crate::timing::StageKind::ALL`] order. Each total is the saturating sum
/// of that stage's recorded leaf spans only; spans whose clock read failed
/// contribute nothing (see `stage_unknown_clock`). Independent measurements
/// from `phase_ms` (different clocks, leaf spans vs wall brackets): they do
/// not sum to any phase and no identity is asserted between them.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct StageMs {
    pub scan: u64,
    pub pin: u64,
    pub bind: u64,
    pub plan: u64,
    pub merge: u64,
    pub projection: u64,
    pub attach: u64,
    pub drain: u64,
    pub cleanup: u64,
}

/// Per-stage recorded span counts, same keys as [`StageMs`]. A stage that
/// never ran publishes total `0` with `0` invocations (an exact empty sum,
/// not a missing sample).
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct StageInvocations {
    pub scan: u64,
    pub pin: u64,
    pub bind: u64,
    pub plan: u64,
    pub merge: u64,
    pub projection: u64,
    pub attach: u64,
    pub drain: u64,
    pub cleanup: u64,
}

/// The capture's longest single recorded span: its longest indivisible
/// operation. All three fields are `null` when no span was recorded —
/// a missing sample, never an invented zero.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct LongestOpEvidence {
    /// The stage key (`scan`, `pin`, `bind`, `plan`, `merge`,
    /// `projection`, `attach`, `drain`, `cleanup`), or `null`.
    pub stage: Option<&'static str>,
    /// The leaf operation label (e.g. `"attach_targets"`), or `null`.
    pub op: Option<&'static str>,
    /// Whole milliseconds (floor), or `null`.
    pub duration_ms: Option<u64>,
}

/// The bounded inter-drain gap distribution. Quantiles are bucket
/// upper-bound estimates in milliseconds (see
/// [`crate::timing::GAP_BUCKET_BOUNDS_MS`]); a quantile above the bucketed
/// range, or with no samples at all, publishes `null` — missing, never
/// zero. The maximum is exact and agrees with `max_inter_drain_gap_ms`
/// whenever samples exist.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct InterDrainGapEvidence {
    /// Gaps sampled (drains minus one; the first drain samples no gap).
    pub samples: u64,
    pub p50_ms: Option<u64>,
    pub p99_ms: Option<u64>,
    pub max_ms: Option<u64>,
}

/// Newcomer/refresh queue-age evidence in whole milliseconds. Ages run from
/// first-seen (arrival mark) to first-observed-ready (admission) or to the
/// drop tick. Clock-unknown samples count in the `*_unknown` counters and
/// never enter a mean or maximum.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct NewcomerQueueEvidence {
    /// Admissions with a known first-seen mark.
    pub admitted: u64,
    /// Admissions without one (clock unavailable or mark dropped).
    pub admitted_unknown: u64,
    /// Maximum known admission age, or `null` when none was sampled.
    pub max_admitted_age_ms: Option<u64>,
    /// Mean known admission age (floor), or `null` when none was sampled.
    pub mean_admitted_age_ms: Option<u64>,
    /// Pids still waiting at the snapshot (the union of the pending
    /// refresh queue and the deferred diff-discovered newcomers).
    pub pending: u64,
    /// Oldest known pending age at the snapshot, or `null` when no
    /// pending pid has a known mark.
    pub oldest_pending_age_ms: Option<u64>,
    /// Queue-cap drops with a known age (loss markers kept alongside).
    pub dropped: u64,
    /// Queue-cap drops without one.
    pub dropped_unknown: u64,
    /// Maximum known drop age, or `null` when none was sampled.
    pub max_dropped_age_ms: Option<u64>,
    /// Arrival marks dropped past the mark cap (bounded memory).
    pub marks_dropped: u64,
}

/// One capture-process resource sample. Every field is `null` when its
/// read or parse failed — a missing sample, never a zero.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ResourceSampleEvidence {
    pub rss_kb: Option<u64>,
    pub utime_ms: Option<u64>,
    pub stime_ms: Option<u64>,
    pub read_bytes: Option<u64>,
    pub write_bytes: Option<u64>,
}

/// The capture's resource timeline: `/proc/self` samples at capture start,
/// attach readiness, and loop end, plus the bounded periodic summary (one
/// sample every [`crate::timing::RESOURCE_SAMPLE_EVERY_N_TICKS`] ticks;
/// only the count and latest sample publish) and the process peak RSS.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ResourceEvidence {
    /// Periodic samples taken.
    pub samples: u64,
    /// Process peak RSS: the kernel high-water mark (`VmHWM`), or the
    /// periodic-sample maximum when the peak read failed, or `null`
    /// when neither read RSS. It includes the EVENTS ring's double user
    /// mapping (about twice the ring size), which is not extra memory:
    /// the ring is charged once.
    pub max_rss_kb: Option<u64>,
    pub start: ResourceSampleEvidence,
    pub readiness: ResourceSampleEvidence,
    pub end: ResourceSampleEvidence,
    /// The latest periodic sample (all `null` when none was taken).
    pub last_periodic: ResourceSampleEvidence,
}

/// Consumer-scheduling evidence (Task 3.1 repair): which bound broke when
/// the event path lost data, and how the capture loop spent its time.
/// The loss splits are identities, not estimates: capture + detach shares
/// always sum to the published loss counter.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SchedulingEvidence {
    /// Extra event-ring polls after a quantum stopped with backlog queued.
    pub drain_repolls: u64,
    /// Ticks that stopped draining with backlog left under the per-tick
    /// record/wall budget.
    pub drain_budget_exhaustions: u64,
    /// Ring loss sampled at capture-loop end, before producer detach.
    pub capture_event_loss: u64,
    /// Ring loss accrued after the capture loop ended through the
    /// terminal snapshot (the quiesce + terminal-drain window): the
    /// terminal reading minus the loop-end reading. Excludes anything
    /// lost during or after the post-publication producer detach.
    pub detach_event_loss: u64,
    /// Discovery-ring loss at capture-loop end, before producer detach.
    pub capture_discovery_loss: u64,
    /// Discovery-ring loss accrued after the capture loop ended through
    /// the terminal snapshot (the quiesce + terminal-drain window): the
    /// terminal reading minus the loop-end reading. Excludes anything
    /// lost during or after the post-publication producer detach.
    pub detach_discovery_loss: u64,
    /// Explicit record bound of the post-detach terminal event drain.
    pub terminal_drain_bound: u64,
    /// The terminal drain stopped at its bound with backlog still queued.
    pub terminal_drain_truncated: bool,
    /// Declared slow-sink policy; always [`SINK_POLICY_BOUNDED_WAIT_DROP`].
    pub sink_policy: &'static str,
    /// Total milliseconds stdout flushes stalled under backpressure.
    pub sink_stall_ms: u64,
    /// Flushes that exceeded the per-tick stall budget and dropped bytes.
    pub sink_timeouts: u64,
    /// Stdout bytes discarded by the slow-sink policy.
    pub sink_dropped_bytes: u64,
    /// Cumulative per-phase wall time.
    pub phase_ms: SchedulingPhaseMs,
    /// Authoritative observer phase timestamps (T2, G-14).
    pub phase_mono_ns: PhaseMonoNs,
    /// Largest gap between consecutive event drains during the capture
    /// loop. The undrained detach window and terminal drain never extend
    /// it (frozen at loop end): the detach window is separately counted
    /// (capture/detach split) and timed (detach phase).
    pub max_inter_drain_gap_ms: u64,
    /// Live discovery frames that spent their work budget and deferred the
    /// rest of their discovery work, in order, to the next frame (H-1). A
    /// scheduling fact, never a loss: work still undone after the terminal
    /// drain is published as a loss instead.
    pub discovery_deferrals: u64,
    /// Per-stage wall time (Phase 2): the discovery batch split into
    /// scan/pin/bind/plan/merge/projection/attach plus drain and cleanup.
    pub stage_ms: StageMs,
    /// Per-stage recorded span counts.
    pub stage_invocations: StageInvocations,
    /// Stage spans dropped for a failed clock read (in no total).
    pub stage_unknown_clock: u64,
    /// Time of whole discovery frames that no stage covers. Shown in the
    /// diagnostics lines; not part of the published schema.
    #[serde(skip)]
    pub stage_untimed_ms: u64,
    /// The longest single recorded span.
    pub longest_op: LongestOpEvidence,
    /// The inter-drain gap distribution (bounded histogram).
    pub inter_drain_gap: InterDrainGapEvidence,
    /// Newcomer/refresh queue ages.
    pub newcomer_queue: NewcomerQueueEvidence,
    /// Capture-process resource timeline.
    pub resource: ResourceEvidence,
    /// Batch-tail publications executed.
    pub tail_publishes: u64,
    /// Batch-tail publications skipped as provably redundant (B1).
    pub tail_skips: u64,
}

impl Default for SchedulingEvidence {
    fn default() -> Self {
        Self {
            drain_repolls: 0,
            drain_budget_exhaustions: 0,
            capture_event_loss: 0,
            detach_event_loss: 0,
            capture_discovery_loss: 0,
            detach_discovery_loss: 0,
            terminal_drain_bound: 0,
            terminal_drain_truncated: false,
            sink_policy: SINK_POLICY_BOUNDED_WAIT_DROP,
            sink_stall_ms: 0,
            sink_timeouts: 0,
            sink_dropped_bytes: 0,
            phase_ms: SchedulingPhaseMs::default(),
            phase_mono_ns: PhaseMonoNs::default(),
            max_inter_drain_gap_ms: 0,
            discovery_deferrals: 0,
            stage_ms: StageMs::default(),
            stage_invocations: StageInvocations::default(),
            stage_unknown_clock: 0,
            stage_untimed_ms: 0,
            longest_op: LongestOpEvidence::default(),
            inter_drain_gap: InterDrainGapEvidence::default(),
            newcomer_queue: NewcomerQueueEvidence::default(),
            resource: ResourceEvidence::default(),
            tail_publishes: 0,
            tail_skips: 0,
        }
    }
}

/// One refreshing screen for consumers without a retained scope kind.
/// Rows with no activity are omitted; the evidence line renders under
/// `-v` only. Mechanism rows are never shown here; `live_scoped`
/// renders them.
pub fn live(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
) -> String {
    live_scoped(
        reports,
        ev,
        elapsed,
        module,
        mode,
        policy,
        "selected",
        &BTreeMap::new(),
    )
}

/// Derive the extra observation gap from the protected snapshot. This is
/// reapplied after terminal verdict recomputation, without changing the
/// existing Evidence layout or the legacy cause/class accounting.
pub(crate) fn apply_counter_snapshot(
    ev: &mut Evidence,
    snapshot: &crate::metrics::CaptureSnapshot,
) {
    if snapshot.has_counter_gap() {
        let observation = &mut ev.gap_classes.observation;
        if !observation.causes.contains(&"counter_collection") {
            observation.causes.push("counter_collection");
        }
        observation.status = "lossy";
        ev.completeness = "PARTIAL";
        ev.verdict_detail = VERDICT_CONCRETE_GAP;
    }
}

/// Derive the legacy read gap from the protected snapshot, mirroring the
/// counter gap above. A legacy slot or evidence read failure never blanks
/// the capture; it reports zeros as unknown with this named gap.
pub(crate) fn apply_legacy_gaps(ev: &mut Evidence, snapshot: &crate::metrics::CaptureSnapshot) {
    if snapshot.has_legacy_gap() {
        let observation = &mut ev.gap_classes.observation;
        if !observation.causes.contains(&"legacy_collection") {
            observation.causes.push("legacy_collection");
        }
        observation.status = "lossy";
        ev.completeness = "PARTIAL";
        ev.verdict_detail = VERDICT_CONCRETE_GAP;
    }
}

/// Derive the zero-snapshot terminal gap from the degraded snapshot,
/// mirroring the collection gap above. A terminal read failure with no
/// snapshot behind it still seals the report: no aggregate rows, the
/// failed read's finite name, PARTIAL with a concrete gap.
pub(crate) fn apply_snapshot_failure(
    ev: &mut Evidence,
    snapshot: &crate::metrics::CaptureSnapshot,
) {
    if let Some(failure) = snapshot.snapshot_failure() {
        ev.snapshot_failure = Some(failure);
        let observation = &mut ev.gap_classes.observation;
        if !observation.causes.contains(&"snapshot_failure") {
            observation.causes.push("snapshot_failure");
        }
        observation.status = "lossy";
        ev.completeness = "PARTIAL";
        ev.verdict_detail = VERDICT_CONCRETE_GAP;
    }
}

/// Snapshot frame plus the pid-scope caller line, so profile stdout
/// names the caller program. `None` caller renders no line. Carries
/// capture-wide session/login counts; see
/// [`live_scoped_with_verbosity_and_sessions`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn live_snapshot_scoped(
    snapshot: &crate::metrics::CaptureSnapshot,
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
    caller: Option<&CaptureCaller>,
    sessions: &crate::semantics::SessionStats,
    logins: &BTreeMap<u32, u64>,
    count_internal: bool,
) -> String {
    let mut frame = live_scoped_with_caller_and_internal(
        snapshot.reports(),
        ev,
        elapsed,
        module,
        mode,
        policy,
        scope,
        mechanisms,
        caller,
        crate::cli::text_verbosity(),
        sessions,
        logins,
        count_internal,
    );
    if let Some(summary) = snapshot.counter_summary() {
        // Concise frames end with the `-v` hint: the counter block reads
        // before it so the hint stays the frame's last line (and a
        // `--select-endpoint` report line inserted before the hint lands
        // after this block). Verbose and quiet frames carry no trailing
        // hint, so they keep the plain append.
        let hint = format!("{}\n", crate::cli::VERBOSE_HINT);
        if let Some(body) = frame.strip_suffix(hint.as_str()) {
            frame = format!("{body}{summary}{hint}");
        } else {
            frame.push_str(&summary);
        }
    }
    frame
}

/// The capture renderer receives only the validated scope kind.
/// `mechanisms` is the same per-id map the JSON `mechanisms[]` carries
/// (`State::mechanisms`): a nonempty map renders a compact name/calls/errors
/// table under the function table, while an empty map with observed calls
/// renders one plain line saying why no mechanisms are named. No parameters
/// are shown, so no decoder policy applies here.
#[allow(clippy::too_many_arguments)]
pub fn live_scoped(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
) -> String {
    live_scoped_with_verbosity(
        reports,
        ev,
        elapsed,
        module,
        mode,
        policy,
        scope,
        mechanisms,
        crate::cli::text_verbosity(),
    )
}

/// The pid-scope caller line for profile stdout, without the PID number
/// (allowlist v1: the pid is a stderr diagnostic only). `None` for
/// aggregate scopes, which name no single caller. The exe is
/// target-controlled, so it is control-escaped at this boundary, like
/// the stderr target line.
pub fn caller_text_line(caller: Option<&CaptureCaller>) -> Option<String> {
    let caller = caller?;
    match (&caller.exe, caller.exe_unknown_reason) {
        (Some(exe), _) => Some(match &caller.exec_to_exe {
            Some(to) => format!(
                "caller: {} (exec'd to {} during the capture)",
                escape_controls(exe),
                escape_controls(to)
            ),
            None => format!("caller: {}", escape_controls(exe)),
        }),
        (None, Some(reason)) => Some(format!("caller unknown: {reason}")),
        (None, None) => Some("caller unknown: caller unresolved".to_string()),
    }
}

/// [`live_scoped_with_verbosity_and_sessions`] plus the pid-scope caller
/// line after the header, so profile stdout names the caller program
/// like JSON `capture.caller` does. `None` caller renders no line.
#[allow(clippy::too_many_arguments)]
pub fn live_scoped_with_caller(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
    caller: Option<&CaptureCaller>,
    verbosity: crate::cli::TextVerbosity,
    sessions: &crate::semantics::SessionStats,
    logins: &BTreeMap<u32, u64>,
) -> String {
    live_scoped_with_caller_and_internal(
        reports, ev, elapsed, module, mode, policy, scope, mechanisms, caller, verbosity, sessions,
        logins, false,
    )
}

/// [`live_scoped_with_caller`] with the internal-calls display for
/// `--count-internal-calls` captures.
#[allow(clippy::too_many_arguments)] // Render seam: the internal flag joins the frame inputs.
pub fn live_scoped_with_caller_and_internal(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
    caller: Option<&CaptureCaller>,
    verbosity: crate::cli::TextVerbosity,
    sessions: &crate::semantics::SessionStats,
    logins: &BTreeMap<u32, u64>,
    count_internal: bool,
) -> String {
    let frame = live_scoped_with_internal(
        reports,
        ev,
        elapsed,
        module,
        mode,
        policy,
        scope,
        mechanisms,
        verbosity,
        sessions,
        logins,
        count_internal,
    );
    let Some(line) = caller_text_line(caller) else {
        return frame;
    };
    // After the header so the header stays first and the caller answers
    // the demo question next, at every verbosity (quiet included).
    if let Some((header, rest)) = frame.split_once('\n') {
        format!("{header}\n{line}\n{rest}")
    } else {
        format!("{frame}{line}\n")
    }
}

pub(super) const LATE_FIRST_PROVIDER_LINE: &str = "In metrics mode with --system, a running program that loads its first provider may stay unseen for minutes; profile mode finds it sooner.";

/// A metrics capture learns no files, so a system-wide one says how late a
/// program's first provider may be found. Quiet text says it only where the
/// coverage line would claim that there are no provider files.
fn late_first_provider_line(
    ev: &Evidence,
    mode: &str,
    scope: &str,
    verbosity: crate::cli::TextVerbosity,
) -> Option<&'static str> {
    let quiet = verbosity == crate::cli::TextVerbosity::Quiet;
    // Listed files are looked at in every new process, not found by a scan.
    let listed = ev.discovery.discovery_mode.as_deref() == Some("module-only");
    (mode == "metrics"
        && scope == "system"
        && !listed
        && (!quiet || ev.discovery.modules.is_empty()))
    .then_some(LATE_FIRST_PROVIDER_LINE)
}

/// One plain line naming a refused pause and why. `None` unless a
/// lifecycle failure ended the run; an unrecognized reason still
/// surfaces verbatim rather than vanishing.
pub(super) fn pause_refusal_line(ev: &Evidence) -> Option<String> {
    ev.pause_refused.map(|reason| match reason {
        "interrupted" => "pause refused: interrupted by operator stop".to_string(),
        "refused" => "pause refused: protection could not be completed".to_string(),
        other => format!("pause refused: {other}"),
    })
}

/// [`live_scoped`] at an explicit verbosity: the tests' race-free
/// handle. Concise keeps the header, totals, plain coverage reasons
/// and the function/mechanism tables plus the `-v` hint; verbose is
/// the full frame with Evidence and machine reason names; quiet keeps
/// the header, totals and coverage only. The function table renders
/// only when some row has activity; the header carries the privacy
/// mode under verbose only. Sessions/logins render empty here; the
/// profile lane passes real counts through
/// [`live_scoped_with_verbosity_and_sessions`].
#[allow(clippy::too_many_arguments)]
pub fn live_scoped_with_verbosity(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
    verbosity: crate::cli::TextVerbosity,
) -> String {
    live_scoped_with_verbosity_and_sessions(
        reports,
        ev,
        elapsed,
        module,
        mode,
        policy,
        scope,
        mechanisms,
        verbosity,
        &crate::semantics::SessionStats::default(),
        &BTreeMap::new(),
    )
}

/// The `C_Login` user-type number as a plain word: PKCS#11
/// CKU_SO/CKU_USER/CKU_CONTEXT_SPECIFIC. A vendor-extended type
/// renders numerically, never guessed.
pub(super) fn login_user_type_name(user_type: u32) -> String {
    match user_type {
        0 => "SO".to_string(),
        1 => "user".to_string(),
        2 => "context-specific".to_string(),
        other => format!("type {other}"),
    }
}

/// The capture-wide sessions/logins line for the profile text, from
/// the reducer state the JSON `sessions`/`logins` already carry — no
/// new capture, no schema change. `None` when no session was opened
/// or inherited and no login was seen. The counts are event-derived;
/// under a PARTIAL verdict the coverage line governs them, which is
/// why this rides beside the mechanism section rather than the
/// header totals. Verbose adds the inherited/closed accounting.
pub(super) fn session_login_line(
    sessions: &crate::semantics::SessionStats,
    logins: &BTreeMap<u32, u64>,
    verbose: bool,
) -> Option<String> {
    if sessions.opened == 0 && sessions.inherited == 0 && logins.is_empty() {
        return None;
    }
    let balance = sessions
        .opened
        .saturating_add(sessions.inherited)
        .saturating_sub(sessions.closed);
    let mut line = if sessions.opened > 0 {
        let mut head = format!("sessions: {} opened", sessions.opened);
        if verbose && sessions.async_opened > 0 {
            head.push_str(&format!(" ({} async)", sessions.async_opened));
        }
        if verbose {
            head.push_str(&format!(
                ", {} inherited, {} closed",
                sessions.inherited, sessions.closed
            ));
        }
        head.push_str(&format!(
            ", peak {} at once, {balance} still open",
            sessions.peak_concurrent
        ));
        head
    } else if sessions.inherited > 0 {
        let mut head = format!("sessions: {} inherited", sessions.inherited);
        if verbose {
            head.push_str(&format!(", {} closed", sessions.closed));
        }
        head.push_str(&format!(
            ", peak {} at once, {balance} still open",
            sessions.peak_concurrent
        ));
        head
    } else {
        "sessions: none opened".to_string()
    };
    if !logins.is_empty() {
        let parts: Vec<String> = logins
            .iter()
            .map(|(user_type, n)| format!("{} x{n}", login_user_type_name(*user_type)))
            .collect();
        line.push_str(&format!("; logins: {}", parts.join(", ")));
    }
    Some(line)
}

/// [`live_scoped_with_verbosity`] with capture-wide session/login
/// counts for the profile text. See [`session_login_line`].
#[allow(clippy::too_many_arguments)]
pub fn live_scoped_with_verbosity_and_sessions(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
    verbosity: crate::cli::TextVerbosity,
    sessions: &crate::semantics::SessionStats,
    logins: &BTreeMap<u32, u64>,
) -> String {
    live_scoped_with_internal(
        reports, ev, elapsed, module, mode, policy, scope, mechanisms, verbosity, sessions, logins,
        false,
    )
}

/// [`live_scoped_with_verbosity_and_sessions`] with the internal-calls
/// display: with the option, rows with only internal calls appear and
/// an INTERNAL column breaks them down; without it the coverage area
/// names any excluded total instead.
#[allow(clippy::too_many_arguments)] // Render seam: the internal flag joins the frame inputs.
pub fn live_scoped_with_internal(
    reports: &[SlotReport],
    ev: &Evidence,
    elapsed: Duration,
    module: &str,
    mode: &str,
    policy: CapturePolicy,
    scope: &str,
    mechanisms: &BTreeMap<u64, MechStat>,
    verbosity: crate::cli::TextVerbosity,
    sessions: &crate::semantics::SessionStats,
    logins: &BTreeMap<u32, u64>,
    count_internal: bool,
) -> String {
    let mut s = String::new();
    // Concise states the scope once, in the header; the privacy mode
    // is verbose detail.
    let privacy = if verbosity == crate::cli::TextVerbosity::Verbose {
        format!(" - privacy={}", policy.privacy_mode())
    } else {
        String::new()
    };
    s.push_str(&format!(
        "p11scope - {} scope - up {:02}:{:02}:{:02} - mode {}{} - {}\n",
        scope_label(scope),
        elapsed.as_secs() / 3600,
        (elapsed.as_secs() % 3600) / 60,
        elapsed.as_secs() % 60,
        escape_controls(mode),
        privacy,
        escape_controls(module),
    ));
    s.push_str(&scope_summary_with_verbosity_and_internal(
        scope,
        reports,
        ev,
        verbosity,
        count_internal,
    ));
    if let Some(late) = late_first_provider_line(ev, mode, scope, verbosity) {
        s.push_str(late);
        s.push('\n');
    }
    if let Some(refusal) = pause_refusal_line(ev) {
        s.push_str(&refusal);
        s.push('\n');
    }
    if verbosity == crate::cli::TextVerbosity::Quiet {
        return s;
    }
    let mut rows: Vec<&SlotReport> = reports
        .iter()
        .filter(|r| r.calls > 0 || r.in_flight > 0 || (count_internal && r.internal_calls > 0))
        .collect();
    rows.sort_by(|a, b| b.calls.cmp(&a.calls).then(a.names.cmp(&b.names)));
    // No table at all when nothing was called — neither legends nor
    // header. One latency legend otherwise, above the table.
    if !rows.is_empty() {
        s.push_str("CALLS = completed calls; ERR = returned errors; IN-FLIGHT = entries without an observed return.\n");
        s.push_str("Latency units: ns/us/ms/s (microseconds shown as us); ~ = log2-bucket approximation, lower bound.\n");
        if count_internal {
            s.push_str("INTERNAL = suppressed same-provider calls (--count-internal-calls); never in CALLS.\n");
        }
        // The name field fits the longest rendered name in this frame (min 28),
        // so marked rows keep the columns aligned without fixed padding.
        let mut rendered: Vec<(String, &SlotReport)> = Vec::with_capacity(rows.len());
        for r in rows {
            let mut name = label(r);
            if let Some(init) = initialization_out(&r.names, &r.rv_counts) {
                name.push_str(init.text_suffix());
            }
            if verbosity == crate::cli::TextVerbosity::Verbose
                && row_module_is_pre_copy_up(r, &ev.discovery.modules)
            {
                name.push_str(" (file before copy-up)");
            }
            rendered.push((escape_controls(&name).into_owned(), r));
        }
        let width = rendered
            .iter()
            .map(|(name, _)| name.len())
            .max()
            .unwrap_or(0)
            .max(28);
        s.push_str(&format!(
            "{:<w$} {:<16} {:>8} {:>6} {:>9} {:>9} {:>9} {:>9}{}\n",
            "FUNCTION",
            "PROVIDER",
            "CALLS",
            "ERR",
            "p50~",
            "p95~",
            "p99~",
            "IN-FLIGHT",
            if count_internal { " INTERNAL" } else { "" },
            w = width
        ));
        for (name, r) in &rendered {
            let percentiles = if r.mode.has_histogram() {
                [
                    percentile_ns(&r.buckets, 0.50),
                    percentile_ns(&r.buckets, 0.95),
                    percentile_ns(&r.buckets, 0.99),
                ]
            } else {
                [None; 3]
            };
            s.push_str(&format!(
                "{:<w$} {:<16} {:>8} {:>6} {:>9} {:>9} {:>9} {:>9}{}\n",
                name,
                provider_cell(r, &ev.discovery.modules),
                r.calls,
                r.errors,
                fmt_ns(percentiles[0]),
                fmt_ns(percentiles[1]),
                fmt_ns(percentiles[2]),
                r.in_flight,
                if count_internal {
                    format!(" {:>8}", r.internal_calls)
                } else {
                    String::new()
                },
                w = width
            ));
        }
        // Why the calls failed, per function: the `CKR_*` breakdown
        // behind each row's ERR count. Absent without failures.
        let reason_lines =
            error_reason_lines(&rendered, verbosity == crate::cli::TextVerbosity::Verbose);
        if !reason_lines.is_empty() {
            s.push_str("ERROR REASONS:\n");
            for line in reason_lines {
                s.push_str(&line);
                s.push('\n');
            }
        }
    }
    if !mechanisms.is_empty() {
        s.push_str(&format!(
            "{:<28} {:>8} {:>6}\n",
            "MECHANISM", "CALLS", "ERR"
        ));
        let mut rows: Vec<(&u64, &MechStat)> = mechanisms.iter().collect();
        rows.sort_by(|(a_id, a), (b_id, b)| b.calls.cmp(&a.calls).then(a_id.cmp(b_id)));
        for (id, stat) in rows {
            let name = mechanism_label(*id);
            s.push_str(&format!(
                "{:<28} {:>8} {:>6}\n",
                escape_controls(&name),
                stat.calls,
                stat.errors
            ));
        }
        if ev.mechanism_id_overflow > 0 {
            s.push_str(&format!(
                "plus {} further mechanism observation{} beyond the 256-id table (see Coverage).\n",
                ev.mechanism_id_overflow,
                if ev.mechanism_id_overflow == 1 {
                    ""
                } else {
                    "s"
                },
            ));
        }
        if ev.unregistered_standard_layout_mechanisms > 0 {
            s.push_str(&format!(
                "mechanism value not in the registry (names unconfirmed): {}\n",
                ev.unregistered_standard_layout_mechanisms,
            ));
        }
        if ev.standard_layout_slots > 0 {
            let evidence = if ev.standard_layout_evidence.is_empty() {
                "standard layout".to_string()
            } else {
                ev.standard_layout_evidence.join(", ")
            };
            s.push_str(&format!(
                "mechanism names from the standard table (layout evidence: {evidence})\n"
            ));
        }
    } else if reports.iter().any(|r| r.calls > 0 || r.in_flight > 0) {
        // No attributed mechanisms despite observed calls: name the gap in
        // one plain line instead of omitting the section. The manifest
        // remedy fires only when the observed calls could use one:
        // mechanism-carrying (or unnamed) calls on layout-unproven
        // slots of unattested providers. Proven layouts, and windows
        // whose calls carry no mechanism, say so plainly instead.
        if ev.semantic_unverified_slots > 0
            && has_unattested_provider(ev)
            && unproven_mechanism_activity(reports)
        {
            // Concise points at Coverage for the one remedy; verbose
            // repeats the remedy here beside the fact.
            let remedy = if verbosity == crate::cli::TextVerbosity::Verbose {
                "; add --manifest for provider files with unverified tables to confirm their layouts"
            } else {
                ""
            };
            s.push_str(&format!(
                "Mechanisms: none attributed - {} function{} named from the standard table, \
                 unconfirmed{remedy} (see Coverage).\n",
                ev.semantic_unverified_slots,
                if ev.semantic_unverified_slots == 1 {
                    ""
                } else {
                    "s"
                },
            ));
        } else if mechanism_activity(reports) {
            s.push_str("Mechanisms: none recorded for the observed calls.\n");
        } else {
            s.push_str("Mechanisms: no calls that carry a mechanism were seen.\n");
        }
        if ev.unregistered_standard_layout_mechanisms > 0 {
            s.push_str(&format!(
                "mechanism value not in the registry (names unconfirmed): {}\n",
                ev.unregistered_standard_layout_mechanisms,
            ));
        }
    }
    // Capture-wide sessions/logins beside the mechanism section (quiet
    // returned above). Absent without sessions or logins.
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let session_line = session_login_line(sessions, logins, verbose);
    let counted_across = !mechanisms.is_empty() || session_line.is_some();
    s.extend(session_line.map(|line| line + "\n"));
    // The mechanism, session and login counts are sums over providers too.
    let passed_on = crate::provider_sum::passed_on_sentence(reports, ev);
    if let Some(sentence) = passed_on.filter(|_| counted_across) {
        s.push_str(sentence);
        s.push('\n');
    }
    s.push_str(&counts_only_line(ev, reports));
    if verbosity == crate::cli::TextVerbosity::Verbose {
        let mut evidence_line = format!(
            "Evidence: {}/{} probes attached, {} slots ({} active), {} aliased, {} skipped, {} in-flight",
            ev.attached_probes,
            ev.slots * 2,
            ev.slots,
            ev.active_slots,
            ev.aliased.len(),
            ev.skipped.len(),
            ev.in_flight_at_end,
        );
        if ev.semantic_history_drops > 0 {
            evidence_line.push_str(&format!(
                ", semantic_history_drops={}",
                ev.semantic_history_drops
            ));
        }
        let mut info_fragments: Vec<String> = Vec::new();
        for (label, count) in [
            ("orphan ops", ev.orphan_ops),
            ("unmatched closes", ev.unmatched_closes),
            ("shape decode gaps", ev.shape_decode_failures),
            (
                "process trackers using /proc",
                ev.process_tracking_fallbacks,
            ),
        ] {
            if count > 0 {
                info_fragments.push(format!("info {count} {label}"));
            }
        }
        if !info_fragments.is_empty() {
            evidence_line.push_str(", ");
            evidence_line.push_str(&info_fragments.join(" "));
        }
        // F-13: why the verdict is what it is, from the classes the verdict used,
        // so a gate can never force PARTIAL without being named here.
        evidence_line.push_str(&format!(
            " -> {}{}\n",
            ev.completeness,
            verdict_reasons(ev, true)
        ));
        s.push_str(&escape_controls(evidence_line.trim_end()));
        s.push('\n');
    } else {
        s.push_str(crate::cli::VERBOSE_HINT);
        s.push('\n');
    }
    s
}
