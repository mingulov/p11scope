//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `trace` renderer: one line per completed call, in arrival order — the
//! per-investigation counterpart to `profile`'s aggregate report
//! (see `docs/usage.md` and `docs/privacy/allowlist-v1.md`).
//! Reuses `render::param_combo_json` for parameter decoding so
//! the same privacy allowlist governs both renderers by construction,
//! not by two independently-maintained implementations, and reuses
//! `semantics::State`'s session-pseudonym machinery so a raw handle is
//! never rendered.

use crate::attach::CapturePolicy;
use crate::plan::AttachPlan;
use crate::render;
use crate::semantics::ProcessKey;
use crate::semantics::State;
use p11scope_ebpf_common::{Event, SESSION_NONE, capture, lifecycle, shape};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::UNIX_EPOCH;

/// `pid_tgid` (`bpf_get_current_pid_tgid()`) -> (pid, tid): tgid (process
/// id) in the high 32 bits, thread id in the low 32.
fn pid_tid(pid_tgid: u64) -> (u32, u32) {
    ((pid_tgid >> 32) as u32, pid_tgid as u32)
}

/// Function name(s) at a slot, from the current plan snapshot — the same
/// grouping `render::label` uses for aliased slots, joined the same way.
fn function_name(slots: &[Option<TraceSlot>], slot: u32) -> String {
    slots
        .get(slot as usize)
        .and_then(Option::as_ref)
        .map(|slot| slot.label.clone())
        .unwrap_or_else(|| format!("slot#{slot}"))
}

/// Table label for any observed mechanism id: the shared
/// [`crate::mechanism_names::mechanism_name`] registry (the same
/// single table profile text and JSON resolve through — one owner,
/// never a second copy here), else the bare hex id (`0x{id:x}`).
/// Unknown values stay hex, never guessed; the allowlist row for
/// trace text pins that spelling.
fn mechanism_label(id: u64) -> String {
    crate::mechanism_names::mechanism_name(id)
        .map(str::to_string)
        .unwrap_or_else(|| format!("0x{id:x}"))
}

/// Standard PKCS#11 hash-algorithm mechanism ids that can appear as the
/// `hashAlg` field of `CK_RSA_PKCS_PSS_PARAMS`. Fixed, standardized
/// values (OASIS PKCS#11 v3.02 `pkcs11t.h`), not vendor-specific — safe
/// to hardcode. Unrecognized ids render as `0x…`, never guessed.
fn hash_alg_name(id: u64) -> String {
    match id {
        0x0000_0220 => "SHA1".into(),
        0x0000_0255 => "SHA224".into(),
        id if id == pkcs11_types::CkMechanismType::SHA256.0 => "SHA256".into(),
        id if id == pkcs11_types::CkMechanismType::SHA384.0 => "SHA384".into(),
        id if id == pkcs11_types::CkMechanismType::SHA512.0 => "SHA512".into(),
        _ => format!("0x{id:x}"),
    }
}

/// Standard `CKG_MGF1_*` values (OASIS PKCS#11 v3.02 `pkcs11t.h`).
fn mgf_name(id: u64) -> String {
    match id {
        0x1 => "MGF1_SHA1".into(),
        0x2 => "MGF1_SHA256".into(),
        0x3 => "MGF1_SHA384".into(),
        0x4 => "MGF1_SHA512".into(),
        0x5 => "MGF1_SHA224".into(),
        _ => format!("0x{id:x}"),
    }
}

/// Mechanism + decoded parameters, e.g. `CKM_RSA_PKCS_PSS(hash=SHA256
/// mgf=MGF1_SHA256 salt=32)`. The decode itself is `render::
/// param_combo_json` — the exact function `profile`'s JSON report calls
/// — so a shape this phase does not decode (or ever stops decoding)
/// yields no parameters here either, by construction.
fn render_mechanism(ev: &Event) -> String {
    let label = mechanism_label(ev.mechanism);
    if ev.shape == shape::NONE {
        return label;
    }
    let Some(v) = render::param_combo_json(ev.shape, ev.p0, ev.p1, ev.p2, 1) else {
        return label;
    };
    let params = match v.get("shape").and_then(|s| s.as_str()) {
        Some("rsa_pkcs_pss") => {
            format!(
                "hash={} mgf={} salt={}",
                hash_alg_name(ev.p0),
                mgf_name(ev.p1),
                ev.p2
            )
        }
        Some("gcm") => format!("iv_len={} aad_len={} tag_bits={}", ev.p0, ev.p1, ev.p2),
        _ => return label,
    };
    format!("{label}({params})")
}

fn rv_name(rv: u64) -> String {
    // One source of truth: the shared `CKR_*` lookup. Trace keeps its
    // historical `CKR_UNKNOWN` rendering for unregistered codes; profile
    // renders those as verbatim hex instead (see `render`).
    crate::semantics_edge::rv_name(rv).unwrap_or_else(|| "CKR_UNKNOWN".to_string())
}

fn fmt_wall_time(wall_ns: u128) -> String {
    let secs_total = (wall_ns / 1_000_000_000) as u64;
    let sub_ns = (wall_ns % 1_000_000_000) as u32;
    let secs_of_day = secs_total % 86_400;
    let (h, m, s) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    format!("{h:02}:{m:02}:{s:02}.{:06}", sub_ns / 1_000)
}

/// One trace line, in the design spec's shape:
/// `HH:MM:SS.ffffff Unknown executable (PID P, TID T) [sess#N] FUNCTION[ MECHANISM] → CKR_x DURATION`.
/// A pure function — no I/O, no shared state — so it is directly
/// testable: given a known `Event` and its resolved wall-clock time,
/// function name, and session pseudonym, it always renders the same line.
pub fn format_line(ev: &Event, wall_ns: u128, function: &str, session: Option<u64>) -> String {
    format_line_with_executable(
        ev,
        wall_ns,
        function,
        session,
        crate::trace_identity::TraceExecutableView::unknown(
            crate::trace_identity::TraceIdentityUnknown::NotSeeded,
        ),
    )
}

fn quote_executable(value: &str) -> String {
    // JSON Unicode escapes preserve the value while keeping splitlines-based
    // consumers on the one LF-delimited record the capture actually emitted.
    serde_json::to_string(&render::escape_controls(value))
        .expect("JSON string")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// The tail every trace line builder appends after its caller
/// label: ` sess#N FUNCTION[ MECHANISM] -> RV DURATION`. One
/// implementation shared by both builders, so the mechanism guard —
/// print the name whenever the event carries the id, whatever the
/// return code — lives in exactly one place.
fn push_line_tail(line: &mut String, ev: &Event, function: &str, session: Option<u64>) {
    if let Some(n) = session {
        line.push_str(&format!(" sess#{n}"));
    }
    // The function label comes from the target's own tables, so this
    // terminal boundary escapes controls the way inspect already does.
    line.push_str(&format!(" {}", render::escape_controls(function)));
    if ev.capture & capture::MECHANISM_MASK == capture::MECHANISM_VALUE {
        line.push(' ');
        line.push_str(&render_mechanism(ev));
    }
    line.push_str(&format!(
        " -> {} {}",
        rv_name(ev.rv),
        render::fmt_ns(Some(ev.duration_ns))
    ));
}

pub(crate) fn format_line_with_executable(
    ev: &Event,
    wall_ns: u128,
    function: &str,
    session: Option<u64>,
    executable: crate::trace_identity::TraceExecutableView<'_>,
) -> String {
    let (pid, tid) = pid_tid(ev.pid_tgid);
    let mut line = if let Some(path) = executable.path() {
        let basename = path
            .rsplit('/')
            .find(|part| !part.is_empty())
            .unwrap_or(path);
        let basename = quote_executable(basename);
        let path = quote_executable(path);
        format!(
            "{} {basename} (PID {pid}, TID {tid}) exe={path}",
            fmt_wall_time(wall_ns)
        )
    } else {
        format!(
            "{} Unknown executable (PID {pid}, TID {tid})",
            fmt_wall_time(wall_ns)
        )
    };
    push_line_tail(&mut line, ev, function, session);
    line
}

/// One trace line labeled with the owned run's command: the resolved
/// spawn path p11scope executed itself, in the same quoted shape as a
/// verified label. Used only when the identity proof has no path and
/// the event is the child's own.
fn format_line_with_owned(
    ev: &Event,
    wall_ns: u128,
    function: &str,
    session: Option<u64>,
    path: &str,
) -> String {
    let (pid, tid) = pid_tid(ev.pid_tgid);
    let basename = path
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or(path);
    let mut line = format!(
        "{} {} (PID {pid}, TID {tid}) exe={}",
        fmt_wall_time(wall_ns),
        quote_executable(basename),
        quote_executable(path),
    );
    push_line_tail(&mut line, ev, function, session);
    line
}

/// `LOST n events` when the ring buffer dropped anything — mandatory
/// whenever `n > 0`; a trace that lost events must never end silently.
/// `None` when nothing was lost, so a caller can skip printing rather
/// than testing the string for a sentinel.
pub fn lost_line(n: u64) -> Option<String> {
    (n > 0).then(|| format!("LOST {n} events"))
}

/// `TRUNCATED at {limit} events`, citing the effective cap: the explicit
/// `--max-events` value when the operator passed one, the default cap
/// otherwise — never blaming a flag that was never given (SYSPLAN
/// residual F-17).
pub fn truncated_line(limit: u64, explicit: bool) -> String {
    if explicit {
        format!("TRUNCATED at {limit} events (--max-events {limit})")
    } else {
        format!("TRUNCATED at {limit} events (default cap; pass --max-events <n> to change it)")
    }
}

pub fn capture_line(policy: CapturePolicy) -> String {
    format!("CAPTURE privacy={}", policy.privacy_mode())
}

/// Context for completed event lines without a producer-backed image label.
/// This header is human text; terminal EVIDENCE and count records stay intact.
pub fn identity_note() -> &'static str {
    "Trace - completed call events in arrival order\nExecutable labels use verified observed paths; event PID/TID remain diagnostic identifiers."
}

/// The event clock, stated once: trace stamps are UTC wall time
/// anchored to the kernel monotonic clock at the first event.
pub fn zone_note() -> &'static str {
    "Trace times are UTC."
}

/// The whole trace header: the CAPTURE line, the identity note, the
/// zone note, and the unverified note when the plan watches any.
/// Oracles tolerate each context line, so this is the one assembly
/// point — never a second inline copy.
pub(crate) fn header(policy: CapturePolicy, plan: &AttachPlan) -> String {
    let mut header = format!(
        "{}\n{}\n{}",
        capture_line(policy),
        identity_note(),
        zone_note()
    );
    if watches_unverified(plan) {
        header.push('\n');
        header.push_str(unverified_note());
    }
    header
}

/// The header note printed once, instead of a per-line marker, when the
/// capture watches functions whose semantics are not authorized: those
/// calls show names without decoded parameters.
pub fn unverified_note() -> &'static str {
    "Calls on unverified functions are not decoded (names only)."
}

/// True when the trace header must say once that unverified calls are
/// not decoded: the plan watches an unauthorized function, or it is
/// still empty — an owned run discovers its provider after release,
/// and scan-found slots are never authorized, so the note errs toward
/// disclosure.
pub(crate) fn watches_unverified(plan: &AttachPlan) -> bool {
    plan.slots.is_empty() || plan.semantic_unverified_slot_count() > 0
}

/// One rendered caller identity: the process plus its verified-or-owned
/// executable path (`None` for unknown callers).
type CallerKey = (u32, Option<String>);

/// One counted line: the function label plus its return code.
type FunctionRv = (String, u64);

/// Maximum distinct failing callers retained in [`CallerReasons`]
/// (Opus residual pin 5): further callers fold into one bounded
/// "(other callers)" row per (function, rv) with a counted EVIDENCE gap,
/// so the roll-up stays proportional to retained callers, never to the
/// 10M-event trace stream.
pub(crate) const MAX_CALLER_REASONS_CALLERS: usize = 4096;

/// The roll-up cell naming the folded overflow: lines whose caller
/// arrived past [`MAX_CALLER_REASONS_CALLERS`], counted per
/// (function, rv) without retaining their caller identity.
const OTHER_CALLERS_CELL: &str = "(other callers)";

/// Per-caller CKR attribution accumulated over rendered trace lines:
/// caller → (function, rv) → count. A pure projection of the failing
/// line stream — every counted line was rendered, every rendered failing
/// line is counted (retained per caller under the cap, folded past it) —
/// so the terminal roll-up can never disagree with the lines above it.
/// Success and pending returns are never reasons and leave no entry.
/// Threads group into their process (TID stays line detail). Labels
/// rendered from these keys reuse the line quoting, so a roll-up row
/// names exactly the caller the lines named.
#[derive(Debug, Default)]
pub(crate) struct CallerReasons {
    calls: BTreeMap<CallerKey, BTreeMap<FunctionRv, u64>>,
    /// Folded (function, rv) counts for rendered failing lines whose
    /// caller arrived past [`MAX_CALLER_REASONS_CALLERS`]: bounded by
    /// distinct functions × return codes, never by caller count.
    overflow: BTreeMap<FunctionRv, u64>,
    /// Rendered failing lines folded into `overflow` (exact, saturating).
    folded_lines: u64,
}

impl CallerReasons {
    pub(crate) fn note(&mut self, pid: u32, path: Option<&str>, function: &str, rv: u64) {
        // Success and pending returns are never reasons: skip them at
        // the intake so a clean caller leaves no entry at all. The
        // roll-up drops them too, so output is unchanged either way.
        if rv == pkcs11_types::CkRv::OK.0 || rv == pkcs11_types::CkRv::PENDING.0 {
            return;
        }
        let key = (pid, path.map(str::to_string));
        if !self.calls.contains_key(&key) && self.calls.len() >= MAX_CALLER_REASONS_CALLERS {
            self.overflow
                .entry((function.to_string(), rv))
                .and_modify(|count| *count = count.saturating_add(1))
                .or_insert(1);
            self.folded_lines = self.folded_lines.saturating_add(1);
            return;
        }
        self.calls
            .entry(key)
            .or_default()
            .entry((function.to_string(), rv))
            .and_modify(|count| *count = count.saturating_add(1))
            .or_insert(1);
    }

    /// Retained distinct failing callers (outer entries, at most the
    /// cap) — the R11 outer size for the memory-counter lane.
    #[cfg_attr(not(test), allow(dead_code))] // Staged R11 size API; the memory-counter lane consumes it.
    pub(crate) fn caller_entries(&self) -> usize {
        self.calls.len()
    }

    /// Retained (function, rv) rows across callers, folded overflow rows
    /// included — the R11 inner size for the memory-counter lane.
    #[cfg_attr(not(test), allow(dead_code))] // Staged R11 size API; the memory-counter lane consumes it.
    pub(crate) fn row_entries(&self) -> usize {
        self.calls
            .values()
            .map(BTreeMap::len)
            .sum::<usize>()
            .saturating_add(self.overflow.len())
    }

    /// True once a rendered failing line folded past the caller cap.
    pub(crate) fn overflowed(&self) -> bool {
        self.folded_lines > 0
    }

    /// Rendered failing lines folded into "(other callers)" (exact,
    /// saturating). A distinct overflow-caller count is intentionally not
    /// tracked: retaining those identities would be the unbounded
    /// structure the cap removes.
    pub(crate) fn folded_lines(&self) -> u64 {
        self.folded_lines
    }

    /// Distinct folded (function, rv) pairs — the EVIDENCE row count.
    pub(crate) fn folded_rows(&self) -> usize {
        self.overflow.len()
    }
}

/// A roll-up row's caller cell: the line's caller identity without
/// the TID (threads group into their process), quoted exactly as the
/// lines quote it — basename derivation, JSON quoting and control
/// escaping all shared, never a second spelling.
fn caller_cell(pid: u32, path: Option<&str>) -> String {
    match path {
        Some(path) => {
            let basename = path
                .rsplit('/')
                .find(|part| !part.is_empty())
                .unwrap_or(path);
            format!(
                "{} (PID {pid}) exe={}",
                quote_executable(basename),
                quote_executable(path)
            )
        }
        None => format!("Unknown executable (PID {pid})"),
    }
}

/// One (caller, function) row's sorted failure reasons plus its failure
/// total, for worst-first ordering.
struct FunctionRow {
    function: String,
    failures: u64,
    reasons: Vec<(u64, u64)>,
}

/// One caller's sorted function rows plus its failure total.
struct CallerRow<'a> {
    pid: u32,
    path: Option<&'a str>,
    total: u64,
    rows: Vec<FunctionRow>,
    /// True for the folded overflow: renders under [`OTHER_CALLERS_CELL`]
    /// after every retained caller, never among them.
    overflow: bool,
}

/// Groups one (function, rv) count map into failure-sorted function rows
/// plus the failure total, worst-first. Shared by retained callers and
/// the "(other callers)" fold so both order and bound reasons the same
/// way. Success and pending returns are never reasons.
fn function_rows(calls: &BTreeMap<FunctionRv, u64>) -> (Vec<FunctionRow>, u64) {
    let ok = pkcs11_types::CkRv::OK.0;
    let pending = pkcs11_types::CkRv::PENDING.0;
    let mut functions: Vec<FunctionRow> = Vec::new();
    for ((function, rv), count) in calls {
        if *count == 0 || *rv == ok || *rv == pending {
            continue;
        }
        match functions.iter_mut().find(|row| row.function == *function) {
            Some(row) => row.reasons.push((*rv, *count)),
            None => functions.push(FunctionRow {
                function: function.clone(),
                failures: 0,
                reasons: vec![(*rv, *count)],
            }),
        }
    }
    let mut total = 0u64;
    for row in &mut functions {
        row.reasons
            .sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        row.failures = row
            .reasons
            .iter()
            .fold(0u64, |sum, (_, count)| sum.saturating_add(*count));
        total = total.saturating_add(row.failures);
    }
    functions.sort_by(|a, b| {
        b.failures
            .cmp(&a.failures)
            .then(a.function.cmp(&b.function))
    });
    (functions, total)
}

/// Terminal `CALLER ERROR REASONS:` section over the rendered lines:
/// one row per failing (caller, function) pair with its `CKR_*` reasons
/// (concise keeps three plus an `and N more` tail, verbose lists every
/// distinct code), or a named gap when counted errors left no failure
/// reasons among the rendered lines. Empty for a clean trace, so clean
/// tails stay byte-identical. Success and pending returns are never
/// reasons; unregistered codes keep the trace `CKR_UNKNOWN` spelling,
/// matching the lines this section summarizes. Rows read worst-first:
/// callers by failure count, then pid and path; functions within a
/// caller by failure count, then name; reasons by count, then code. Past
/// the caller cap the folded lines render last as "(other callers)" rows,
/// one per function with the same reason bounding.
fn caller_reason_lines(
    reasons: &CallerReasons,
    verbose: bool,
    truncated: bool,
    errors: u64,
) -> Vec<String> {
    // Per caller: per function failure reasons, worst-first; the caller
    // totals below sort the callers the same way.
    let mut callers: Vec<CallerRow<'_>> = Vec::new();
    for ((pid, path), calls) in &reasons.calls {
        let (functions, total) = function_rows(calls);
        if functions.is_empty() {
            continue;
        }
        callers.push(CallerRow {
            pid: *pid,
            path: path.as_deref(),
            total,
            rows: functions,
            overflow: false,
        });
    }
    callers.sort_by(|a, b| {
        b.total
            .cmp(&a.total)
            .then(a.pid.cmp(&b.pid))
            .then(a.path.cmp(&b.path))
    });
    // The fold renders after every retained caller, so the overflow is
    // unmistakable and retained detail keeps its worst-first order.
    if !reasons.overflow.is_empty() {
        let (functions, total) = function_rows(&reasons.overflow);
        if !functions.is_empty() {
            callers.push(CallerRow {
                pid: 0,
                path: None,
                total,
                rows: functions,
                overflow: true,
            });
        }
    }
    let mut lines = Vec::new();
    if callers.is_empty() {
        if errors == 0 {
            return lines;
        }
        lines.push("CALLER ERROR REASONS:".to_string());
        let noun = if errors == 1 { "error" } else { "errors" };
        lines.push(format!(
            "({errors} {noun} counted; no failure reasons among rendered lines)"
        ));
    } else {
        lines.push("CALLER ERROR REASONS:".to_string());
        for caller in &callers {
            let cell = if caller.overflow {
                OTHER_CALLERS_CELL.to_string()
            } else {
                caller_cell(caller.pid, caller.path)
            };
            for row in &caller.rows {
                let shown = if verbose {
                    row.reasons.len()
                } else {
                    row.reasons
                        .len()
                        .min(crate::render::CONCISE_REASONS_PER_FUNCTION)
                };
                let mut text = format!("{cell}: {}: ", render::escape_controls(&row.function));
                for (i, &(rv, count)) in row.reasons[..shown].iter().enumerate() {
                    if i > 0 {
                        text.push_str(", ");
                    }
                    text.push_str(&format!("{} x{count}", rv_name(rv)));
                }
                if shown < row.reasons.len() {
                    text.push_str(&format!(", and {} more", row.reasons.len() - shown));
                }
                lines.push(text);
            }
        }
    }
    if truncated {
        lines.push("(caller reasons cover rendered lines only; trace truncated)".to_string());
    }
    lines
}

/// The human tail a trace ends with, after the machine-readable
/// terminal records: totals over every provider in the profile wording
/// (with the passing-on sentence when more than one had calls), one coverage
/// line, the per-caller error-reason roll-up when the rendered lines
/// hold failures, and the `-v` hint in default text only.
pub(crate) fn terminal_summary(
    sum: &crate::provider_sum::ProviderSum,
    ev: &render::Evidence,
    verbosity: crate::cli::TextVerbosity,
    callers: &CallerReasons,
) -> Vec<String> {
    let notes = ev.discovery.unused_module_notes.iter();
    let mut lines: Vec<String> = notes.map(|(_, line)| line.clone()).collect();
    lines.push(render::totals_line(sum.calls, sum.errors, sum.in_flight));
    lines.extend(sum.calls_sentence().map(str::to_string));
    lines.push(render::coverage_line(
        ev,
        verbosity == crate::cli::TextVerbosity::Verbose,
    ));
    if verbosity != crate::cli::TextVerbosity::Quiet {
        lines.extend(render::early_calls_line(ev));
    }
    lines.extend(caller_reason_lines(
        callers,
        verbosity == crate::cli::TextVerbosity::Verbose,
        ev.trace_truncated,
        sum.errors,
    ));
    if verbosity == crate::cli::TextVerbosity::Concise {
        lines.push(crate::cli::VERBOSE_HINT.to_string());
    }
    lines
}

/// Final machine-readable evidence record for a normally stopped trace.
/// Detaching perf links does not prove already-running callbacks quiesced;
/// only the stop gate's proven quiescence does (`ev.drain_proven`, owner
/// ruling B). Without it this record stays PARTIAL with `final_drain: false`.
/// A truncated trace (`ev.trace_truncated`) is PARTIAL even behind a proven
/// drain: its line stream is short (DR-RETRO-C6-1).
pub fn evidence_line(ev: &render::Evidence, policy: CapturePolicy) -> String {
    evidence_line_inner(ev, policy, None)
}

/// Trace terminal record with the caller-reasons overflow gap: past the
/// caller cap the record carries a counted `caller_reasons_overflow`
/// object (`folded_lines`, `folded_rows`); under the cap the field is
/// absent and the record matches [`evidence_line`] exactly.
pub(crate) fn evidence_line_with_caller_overflow(
    ev: &render::Evidence,
    policy: CapturePolicy,
    callers: &CallerReasons,
) -> String {
    let overflow = callers.overflowed().then(|| {
        serde_json::json!({
            "folded_lines": callers.folded_lines(),
            "folded_rows": callers.folded_rows(),
        })
    });
    evidence_line_inner(ev, policy, overflow)
}

fn evidence_line_inner(
    ev: &render::Evidence,
    policy: CapturePolicy,
    caller_reasons_overflow: Option<serde_json::Value>,
) -> String {
    let mut value = render::versioned_evidence(ev);
    let object = value
        .as_object_mut()
        .expect("Evidence serializes as an object");
    object.insert(
        "privacy_mode".into(),
        serde_json::Value::String(policy.privacy_mode().into()),
    );
    // The sealed verdict, re-gated on the latch and on truncation so an
    // unsealed snapshot can never publish COMPLETE: only a proven stop-gate
    // drain (owner ruling B) makes the final drain true, and only an
    // untruncated one may with it be COMPLETE.
    let complete = ev.drain_proven && !ev.trace_truncated && ev.completeness == "COMPLETE";
    object.insert(
        "completeness".into(),
        serde_json::Value::String(if complete { "COMPLETE" } else { "PARTIAL" }.into()),
    );
    object.insert("capture_aborted".into(), serde_json::Value::Null);
    object.insert(
        "final_drain".into(),
        serde_json::Value::Bool(ev.drain_proven),
    );
    object.insert("counters_available".into(), serde_json::Value::Bool(true));
    object.insert(
        "trace_truncated".into(),
        serde_json::Value::Bool(ev.trace_truncated),
    );
    if let Some(overflow) = caller_reasons_overflow {
        object.insert("caller_reasons_overflow".into(), overflow);
    }
    format!("EVIDENCE {value}")
}

#[derive(Serialize)]
struct CountEvidence {
    stats_entered: u64,
    stats_returned: u64,
    raw_calls: u64,
}

/// Final aggregate count record for trace. `raw_calls` is maintained by the
/// drain before output truncation; STATS values come from the same reports as
/// terminal evidence and are summed with saturation.
pub(crate) fn count_evidence_line(
    reports: &[crate::metrics::SlotReport],
    raw_calls: u64,
) -> String {
    let sum = crate::provider_sum::ProviderSum::of_rows(reports, &[]);
    let value = CountEvidence {
        stats_entered: sum.calls.saturating_add(sum.in_flight),
        stats_returned: sum.calls,
        raw_calls,
    };
    format!(
        "COUNT_EVIDENCE {}",
        serde_json::to_string(&value).expect("count evidence serializes")
    )
}

/// Turns completed events into trace lines, tracking the two bits of
/// state a pure per-line formatter cannot carry itself: the wall-clock
/// anchor (kernel timestamps are boot-relative monotonic, not epoch —
/// see `p11scope_ebpf_common::Event::ts_ns`) and the session-pseudonym
/// lookup, which `semantics::State` owns.
#[derive(Clone)]
struct TraceSlot {
    /// `plan::presented_label`: names, or `function #<ordinal> (unnamed)` when unnamed.
    label: String,
    semantics: p11scope_ebpf_common::SlotSemantics,
    standard_layout: bool,
}

fn trace_slots(plan: &AttachPlan) -> Vec<Option<TraceSlot>> {
    let mut slots = Vec::new();
    for slot in &plan.slots {
        let index = slot.index as usize;
        if index >= slots.len() {
            slots.resize_with(index + 1, || None);
        }
        slots[index] = Some(TraceSlot {
            label: plan.label_of(slot),
            semantics: plan.effective_semantics(slot),
            standard_layout: plan.is_standard_layout_slot(slot.index),
        });
    }
    slots
}

/// The session label a trace line shows: open events use the live-only
/// lookup (a reopened handle is a new session), every other event the
/// tombstone-backed one (late calls on retired sessions keep `sess#N`).
fn line_pseudonym(
    state: &State,
    opens: bool,
    process: ProcessKey,
    slot: u32,
    raw: u64,
) -> Option<u64> {
    if opens {
        state.live_session_pseudonym_process(process, slot, raw)
    } else {
        state.session_pseudonym_process(process, slot, raw)
    }
}

pub struct Tracer {
    slots: Vec<Option<TraceSlot>>,
    raw_calls: u64,
    caller_reasons: CallerReasons,
    /// (first observed event's kernel monotonic ts_ns, wall-clock ns at
    /// that same moment) — every later line's wall time is this anchor
    /// plus the kernel-monotonic delta, so line-to-line spacing tracks
    /// the kernel clock exactly; only the anchor itself carries the
    /// small, constant "poll processing lag" of the first event.
    anchor: Option<(u64, u128)>,
    /// The owned run's child pid and resolved spawn path, naming lines
    /// the identity proof cannot resolve. Set for owned runs only, and
    /// applied to the child's own pid only — never to another process.
    owned: Option<(u32, String)>,
}

impl Tracer {
    pub fn new(plan: &AttachPlan) -> Self {
        Self {
            slots: trace_slots(plan),
            raw_calls: 0,
            caller_reasons: CallerReasons::default(),
            anchor: None,
            owned: None,
        }
    }

    /// Names the owned run's command on lines the identity proof
    /// cannot resolve. `path` is the canonical spawn path p11scope
    /// resolved and executed itself — first-hand, never observed —
    /// and only the child's own pid is labeled with it.
    pub fn set_owned_command(&mut self, pid: u32, path: String) {
        self.owned = Some((pid, path));
    }

    /// Replaces the minimal display metadata from the same plan snapshot that
    /// updates semantic state; no immutable plan borrow survives a live sync.
    /// Whether the last plan sync described this slot.
    #[cfg(test)]
    pub(crate) fn knows_slot(&self, index: usize) -> bool {
        self.slots.get(index).is_some_and(Option::is_some)
    }

    pub fn sync_plan(&mut self, plan: &AttachPlan) {
        self.slots = trace_slots(plan);
    }

    /// Counts one well-formed event consumed by trace before truncation or
    /// semantic reduction. Fork lifecycle records are transport events, not
    /// calls, and are intentionally excluded.
    pub(crate) fn count_raw_call(&mut self, ev: &Event) {
        if matches!(ev.event_type, p11scope_ebpf_common::event_type::CALL) {
            self.raw_calls = self.raw_calls.saturating_add(1);
        }
    }

    pub(crate) fn raw_calls(&self) -> u64 {
        self.raw_calls
    }

    /// The per-caller return-code roll-up over the lines this tracer
    /// rendered, for the terminal summary. Projection only: no event
    /// the stream did not render is counted.
    pub(crate) fn caller_reasons(&self) -> &CallerReasons {
        &self.caller_reasons
    }

    fn wall_ns_for(&mut self, ts_ns: u64) -> u128 {
        match self.anchor {
            Some((mono0, wall0)) => wall0 + u128::from(ts_ns.saturating_sub(mono0)),
            None => {
                let wall0 = crate::clock::system_now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                self.anchor = Some((ts_ns, wall0));
                wall0
            }
        }
    }

    /// Feeds one completed event through the semantic state (session
    /// pseudonym allocation, same as `profile`) and returns its rendered
    /// trace line. The session's pseudonym is resolved *before*
    /// `observe`-ing a `C_CloseSession` event — `State::observe` retires
    /// the mapping on a successful close, and the closing call's own
    /// line must still show which session closed.
    pub fn on_event(&mut self, ev: &Event, state: &mut State) -> String {
        self.on_event_process(ev, ProcessKey::from_pid(pid_tid(ev.pid_tgid).0), state)
    }

    pub(crate) fn on_rejected_history(&mut self, ev: &Event) -> String {
        let mut raw = *ev;
        raw.capture = 0;
        let wall = self.wall_ns_for(ev.ts_ns);
        let function = self.qualified_function(ev.slot);
        let (pid, _) = pid_tid(ev.pid_tgid);
        let owned = self.owned_label(ev).map(str::to_string);
        self.caller_reasons
            .note(pid, owned.as_deref(), &function, ev.rv);
        if let Some(path) = self.owned_label(ev) {
            return format_line_with_owned(&raw, wall, &function, None, path);
        }
        format_line(&raw, wall, &function, None)
    }

    fn qualified_function(&self, index: u32) -> String {
        // No per-line marker: the header note says once that unverified
        // calls are not decoded, and the terminal evidence counts them.
        function_name(&self.slots, index)
    }

    /// The owned command's spawn path for this event, when the run is
    /// owned and the event is the child's own — otherwise `None`, and
    /// the line stays unknown rather than mislabeled.
    fn owned_label(&self, ev: &Event) -> Option<&str> {
        let (pid, _) = pid_tid(ev.pid_tgid);
        self.owned
            .as_ref()
            .filter(|(owned_pid, _)| *owned_pid == pid)
            .map(|(_, path)| path.as_str())
    }

    pub fn on_event_process(
        &mut self,
        ev: &Event,
        process: ProcessKey,
        state: &mut State,
    ) -> String {
        self.on_event_process_with_executable(
            ev,
            process,
            state,
            crate::trace_identity::TraceExecutableView::unknown(
                crate::trace_identity::TraceIdentityUnknown::NotSeeded,
            ),
        )
        .0
    }

    pub(crate) fn on_event_process_with_executable(
        &mut self,
        ev: &Event,
        process: ProcessKey,
        state: &mut State,
        executable: crate::trace_identity::TraceExecutableView<'_>,
    ) -> (String, bool) {
        let slot = self
            .slots
            .get(ev.slot as usize)
            .and_then(Option::as_ref)
            .cloned();
        let semantic = slot
            .as_ref()
            .is_some_and(|slot| slot.semantics != p11scope_ebpf_common::SlotSemantics::COUNT_ONLY);
        // An open event never operates on an existing session, so its
        // line skips the retired-tombstone fallback: a reopened handle
        // prints its fresh label, never the retired one.
        let opens = slot
            .as_ref()
            .is_some_and(|slot| slot.semantics.lifecycle == lifecycle::OPEN_SESSION);
        let pre = (semantic && ev.session != SESSION_NONE)
            .then(|| line_pseudonym(state, opens, process, ev.slot, ev.session))
            .flatten();
        let moved = state.observe_process(process, ev);
        let session = pre.or_else(|| {
            (semantic && ev.session != SESSION_NONE)
                .then(|| line_pseudonym(state, opens, process, ev.slot, ev.session))
                .flatten()
        });
        let wall_ns = self.wall_ns_for(ev.ts_ns);
        let function = self.qualified_function(ev.slot);
        let mut rendered = *ev;
        if !semantic {
            rendered.capture = 0;
        }
        // Membership gate (ruling 2026-11-11 clause 2): a mechanism
        // value outside the registered CKM_* registry read through a
        // standard-layout-only slot never prints as a number.
        if slot.as_ref().is_some_and(|slot| slot.standard_layout)
            && rendered.capture & capture::MECHANISM_MASK == capture::MECHANISM_VALUE
            && crate::mechanism_names::mechanism_name(rendered.mechanism).is_none()
        {
            rendered.capture =
                (rendered.capture & !capture::MECHANISM_MASK) | capture::MECHANISM_NONE;
        }
        // The roll-up counts exactly this line, under exactly the caller
        // identity the line shows: the verified path when present, else
        // the owned command's spawn path for the child's own pid, else
        // unknown — the same precedence as the branch below.
        let (pid, _) = pid_tid(ev.pid_tgid);
        match executable.path() {
            Some(path) => self.caller_reasons.note(pid, Some(path), &function, ev.rv),
            None => {
                let owned = self.owned_label(ev).map(str::to_string);
                self.caller_reasons
                    .note(pid, owned.as_deref(), &function, ev.rv);
            }
        }
        if executable.path().is_none()
            && let Some(path) = self.owned_label(ev)
        {
            return (
                format_line_with_owned(&rendered, wall_ns, &function, session, path),
                moved,
            );
        }
        (
            format_line_with_executable(&rendered, wall_ns, &function, session, executable),
            moved,
        )
    }
}

#[cfg(test)]
mod trace_identity_renderer_tests;

/// A fixed original wall/monotonic anchor for output-only test fixtures.
/// Production tracers keep deriving their first anchor from `SystemTime`.
#[cfg(test)]
pub(crate) fn tracer_with_test_wall_anchor(
    plan: &AttachPlan,
    mono_ns: u64,
    wall_ns: u128,
) -> Tracer {
    let mut tracer = Tracer::new(plan);
    tracer.anchor = Some((mono_ns, wall_ns));
    tracer
}

#[cfg(test)]
#[path = "trace/tests/slot_report.rs"]
mod slot_report;

#[cfg(test)]
mod tests;
