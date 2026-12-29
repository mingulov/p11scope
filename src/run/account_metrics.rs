//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::*;
use std::collections::BTreeMap;
use crate::process::Life;

/// Counter read inputs for this capture: counter policies with a Counters
/// plan read through bounded inputs (rows from the endpoint budget, RV
/// keys from the shared pool, charges on the Engine's counter pool).
/// Anything else reads the legacy path exactly as before.
pub(super) fn counter_inputs_for_capture(
    policy: CapturePolicy,
    engine: &Engine,
) -> Option<metrics::CounterCaptureInputs> {
    let mode = policy.counter_mode()?;
    let crate::plan::AdmissionPolicy::Counters(budget) = engine.plan().admission_policy() else {
        return None;
    };
    Some(metrics::CounterCaptureInputs::new(
        mode,
        budget.endpoint_limit() as usize,
        crate::attach::counter_banks::COUNTER_RV_KEY_POOL,
        engine.counter_reserver(),
    ))
}

/// Best-effort capture diagnostic on stderr through the bounded
/// transport: a full pipe or stalled terminal never parks the capture
/// thread, and a failed write is dropped, never panicked — diagnostic
/// delivery never determines the exit status (Sol-full F3).
/// Target-controlled bytes stay escaped by the caller at this
/// terminal boundary, exactly as before.
pub(super) fn emit_capture_diagnostic(line: &str) {
    let _ = crate::sink::try_stderr_line(line);
}

/// One non-wire K0 debug line (T-2): selection-time comparable losses
/// plus close-time truncation, exit-only total and per-route exit-only
/// counts, and comparable losses. Space-free arrays: the live cells
/// split the line on whitespace. Shared by the normal close and the
/// terminal-failure arm so both print the same shape.
pub(super) fn format_k0_debug_line(
    before: &[u64; 2],
    facts: &render::CaptureFacts,
    after: &[u64; 2],
) -> String {
    let routes = facts.exit_ended_by_route();
    format!(
        "k0-debug: before_comparable=[{},{}] after_truncated={} after_exit={} after_exit_routes=[{},{},{}] after_comparable=[{},{}]",
        before[0],
        before[1],
        facts.discovery_losses()[3],
        facts.exit_ended_truncations(),
        routes[0],
        routes[1],
        routes[2],
        after[0],
        after[1],
    )
}

/// Prints every attach failure — shared by `profile` and `trace`, which
/// each attach the same way. A capture that attached at least one probe
/// still gets each per-slot failure printed (it is real evidence of a
/// PARTIAL capture, kept as-is). But when literally nothing attached,
/// N copies of the same generic per-slot line leave the operator to
/// work out on their own that this means "the environment can't do BPF
/// attach at all" — so that case also gets one synthesized, actionable
/// summary line naming the likely causes, not just a wall of identical
/// failures. This is in addition to `Session::start`'s own hint (fired
/// only when the *earlier* map-creation/program-load stage fails
/// outright); this one covers the case where that stage succeeds but
/// every individual uprobe attach is refused (e.g. `perf_event_open`
/// blocked by `perf_event_paranoid`).
pub(super) fn report_attach_failures(session: &Session, plan: &crate::plan::AttachPlan) {
    let library_of = |slot| {
        let slot = plan.slots.iter().find(|it| it.index == slot)?;
        Some(slot.object_path.as_str())
    };
    for line in attach_failure_lines(session.attach_failures(), library_of) {
        emit_capture_diagnostic(&line);
    }
    for kept in session.kept_hooks().values() {
        emit_capture_diagnostic(&format!("p11scope: {}", render::escape_controls(kept)));
    }
    if session.attached_probes() == 0
        && let Some((_, first)) = session.attach_failures().first()
    {
        emit_capture_diagnostic(&format_total_attach_refusal(
            session.attach_failures().len(),
            session.attached_probes() + session.attach_failures().len(),
            first,
        ));
    }
}

/// One line for each failure, but one for all functions of a library whose file
/// cannot be linked.
pub(super) fn attach_failure_lines<'a>(
    failures: &[(u32, String)],
    library_of: impl Fn(u32) -> Option<&'a str>,
) -> Vec<String> {
    let unsafe_to_link = scopekit_uprobe_multi::UnsafeToClose.to_string();
    let mut lines = Vec::new();
    let mut refused: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for (slot, message) in failures {
        match library_of(*slot).filter(|_| message.contains(&unsafe_to_link)) {
            Some(library) => drop(refused.entry(library).or_default().insert(*slot)),
            None => lines.push(format_attach_failure(*slot, message)),
        }
    }
    lines.extend(refused.into_iter().map(|(library, slots)| {
        let library = render::escape_controls(library);
        let count = slots.len();
        format!("attach failed ({count} functions of {library}): {unsafe_to_link}")
    }));
    lines
}

/// The per-slot attach diagnostic. The failure message embeds the module's
/// `/proc/<pid>/maps` filename (attach.rs builds it from `slot.object_path`),
/// which the target controls, so this terminal boundary escapes control bytes
/// — and the stored `attach_failures` evidence keeps the same escaped form.
pub(super) fn format_attach_failure(slot: u32, message: &str) -> String {
    format!(
        "attach failed (slot {slot}): {}",
        render::escape_controls(message)
    )
}

/// Gives unsafe rendering the same diagnostic shape expectations that
/// `Session::start` published to `MECH_SHAPE`.
pub(super) fn load_mech_shapes(state: &mut semantics::State) -> Result<()> {
    let registry = pkcs11_types::mechanism_registry::MechanismRegistry::load(None)
        .map_err(|e| anyhow!("loading mechanism registry: {e}"))?;
    // Render may only claim a published shape for ids the publication
    // actually fit: approved-but-unpublished ids read "no diagnostic
    // shape", never "decode failed".
    state.set_mech_shapes(crate::shapes::published_expected_shapes(&registry));
    Ok(())
}

pub(super) fn identify_tracked(
    domain: u64,
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    ev: &p11scope_ebpf_common::Event,
) -> Option<semantics::ProcessKey> {
    if !state.accepts_domain(domain) || ev.event_type != p11scope_ebpf_common::event_type::CALL {
        if ev.event_type == p11scope_ebpf_common::event_type::CALL {
            tracker.note_unadmitted_call((ev.pid_tgid >> 32) as u32);
        }
        state.reject_history(ev);
        return None;
    }
    let (key, retired, reseed) =
        tracker.admit_history(domain, (ev.pid_tgid >> 32) as u32, ev.image, ev.ts_ns);
    // An exec bump retires its superseded generation through the batch
    // path: the old key's R10 entry is freed with the refund landing only
    // on actual removal, so a later exit of the final generation cannot
    // strand it. No tombstones: the old key carries the superseded exec
    // id and could never match. Admit and birth already refuse old-key
    // events and FORKs.
    if !retired.is_empty() {
        state.retire_processes_for_exec(&retired.into_iter().collect::<BTreeSet<_>>());
    }
    if let Some(key) = key {
        tracker.history_call(key);
        tracker.history_root(key, ev.root_affiliation);
        if reseed {
            reseed_reopened_pseudonym(tracker, state, key);
        }
    } else {
        tracker.note_unadmitted_call((ev.pid_tgid >> 32) as u32);
        state.reject_unadmitted(ev);
    }
    key
}

/// Reseeds a reopened or late generation's session-pseudonym counter
/// from the history task's sticky copy: the counter was freed at
/// retire, and numbering must continue instead of reusing a retired
/// session's label. Seeds only when absent; a live counter always wins.
/// Never called for exec bumps: the new image restarts at #1.
pub(super) fn reseed_reopened_pseudonym(
    tracker: &process::Tracker,
    state: &mut semantics::State,
    key: semantics::ProcessKey,
) {
    if let Some(counter) = tracker.sticky_pseudonym_counter(key) {
        state.seed_next_pseudonym(key, counter);
    }
}

/// Stashes the process's just-moved pseudonym counter on its never-freed
/// history task. Called only when reduction reports an increment (a
/// session opened or inherited), never on the steady CALL path.
pub(super) fn stash_pseudonym_counter(
    tracker: &mut process::Tracker,
    state: &semantics::State,
    key: semantics::ProcessKey,
) {
    if let Some(counter) = state.next_pseudonym_value(key) {
        tracker.save_pseudonym_counter(key, counter);
    }
}

/// Legacy test-only injected retirement. Production requires the non-cloneable
/// completed root-tail token below.
#[cfg(test)]
pub(super) fn apply_confirmed_retirement(
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    key: semantics::ProcessKey,
) {
    if let Some(key) = tracker.confirm_history_retirement(key) {
        state.retire_process(key);
    }
}

pub(super) fn apply_original_root_retirement(
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    tail: crate::events::ConsumedOriginalRootTail,
) -> Result<()> {
    anyhow::ensure!(
        state.accepts_domain(tail.domain()),
        "foreign root retirement state"
    );
    for key in tracker.complete_root(&tail)? {
        state.retire_process(key);
    }
    Ok(())
}

/// The loop-end marker for a target that exited mid-capture: the
/// measurement harness timestamps this stderr line as the actual
/// early-exit boundary (F-74), instead of assuming the full window.
/// The one readiness line, printed on stderr once probes are attached and the
/// capture loop starts. The live frame is TTY-only, so scripts and supervisors
/// wait for this line instead of guessing when calls start being observed.
/// Extra capture diagnostics on stderr: verbose text or the explicit
/// opt-in switch. Default stderr keeps the readiness line and real
/// warnings only; progress, statistics and all-clear lines stay behind
/// this gate.
pub(crate) fn capture_diagnostics_on() -> bool {
    crate::cli::text_is_verbose()
        || crate::env_switches::is_one("P11SCOPE_CAPTURE_DIAGNOSTICS")
}

/// The explicit opt-in switch alone, without `-v`: hook-attach receipts
/// gate on this so verbose text never carries them.
pub(crate) fn capture_diagnostics_env_on() -> bool {
    crate::env_switches::is_one("P11SCOPE_CAPTURE_DIAGNOSTICS")
}

/// A0 assembly: the profile/trace capture lens over the live owners.
/// The R10/R12 sample is O(entries): call only on the 60 s emit path
/// and at end of capture, never on the hot path. The RSS is read
/// BEFORE the sample is built, so the sample's own BTreeSet/Vec
/// allocations and `/proc` probes never skew the line (Important 3).
/// The baseline is the loop-start RSS the caller sampled once (gated
/// on diagnostics; the floor row).
pub(super) fn capture_memory_lens(
    engine: &Engine,
    state: &semantics::State,
    tracker: &process::Tracker,
    baseline_rss_kb: Option<u64>,
) -> crate::memory_counters::ProfileLens {
    let (self_rss_kb, self_hwm_kb) = crate::memory_counters::self_rss_hwm_kb().unzip();
    let (live, dead, dead_rows, sample_us) =
        state.memory_sample(&crate::memory_counters::proc_pid_live);
    let (tie, unmatched, reopened, late) = tracker.exit_gap_counts();
    let (engine_pending, overflow) = engine.exit_tap_stats();
    crate::memory_counters::ProfileLens {
        history: engine.memory_history_lens(),
        state: state.memory_lens(),
        dead: dead_rows,
        live_processes: live,
        dead_processes: dead,
        sample_us,
        self_rss_kb,
        self_hwm_kb,
        tasks: tracker.memory_tasks_row(),
        exit_gaps: crate::memory_counters::ExitGapCounts {
            tie,
            unmatched,
            reopened,
            late,
            overflow,
            tracker_pending: tracker.pending_exit_taps() as u64,
            engine_pending: engine_pending as u64,
            retired_evictions: state.retired_session_evictions(),
        },
        baseline_rss_kb,
    }
}

/// A0 assembly: the trace R11 lens over the live tracer, read only
/// through B0's size accessors (spec §3.5; A0 never touches
/// `trace.rs` internals).
pub(super) fn tracer_memory_lens(tracer: &trace::Tracer) -> crate::memory_counters::TracerLens {
    let reasons = tracer.caller_reasons();
    crate::memory_counters::TracerLens::from_sizes(
        reasons.caller_entries(),
        reasons.row_entries(),
        reasons.overflowed(),
        reasons.folded_lines(),
        reasons.folded_rows(),
    )
}

/// A0 periodic emit: one `-v` stderr `p11scope: memory` line every
/// 60 s. The closure builds the snapshot only when due, so ticks
/// between lines pay one `Instant` comparison.
pub(super) fn maybe_emit_memory_line(
    cadence: &mut crate::memory_counters::MemoryCadence,
    snapshot: impl FnOnce(u64) -> crate::memory_counters::MemorySnapshot,
) {
    if !capture_diagnostics_on() {
        return;
    }
    let now = crate::clock::now();
    if !cadence.due(now) {
        return;
    }
    cadence.mark(now);
    crate::memory_counters::emit_line(&snapshot(cadence.elapsed_secs(now)));
}

/// A0 (R5): measure the sealed report tree only when diagnostics are
/// on; the off path never runs the closure, so the default path pays
/// nothing for the R5 counter.
pub(super) fn seal_value_bytes_if_diagnostics(
    diagnostics_on: bool,
    measure: impl FnOnce() -> u64,
) -> Option<u64> {
    if diagnostics_on {
        Some(measure())
    } else {
        None
    }
}

/// The one startup line, printed on stderr as the first action of
/// every live capture, before the slow discovery/attach work: the
/// flagship command spends tens of seconds between launch and the
/// readiness line with no feedback, which reads as hung.
/// Default-visible,
/// quiet-visible and JSON-safe (stderr only, never stdout); the
/// readiness needle keeps its own prefix so harnesses waiting for
/// `p11scope: capturing: ` see no earlier false trip.
pub(crate) fn capture_starting_line() -> String {
    "p11scope: starting: loading probes and scanning processes (a busy machine can take a minute or more); stop with Ctrl-C"
        .to_string()
}

pub(crate) fn capture_ready_line(attached_probes: usize, owned: bool) -> String {
    if attached_probes == 0 {
        return if owned {
            "p11scope: capturing: waiting for the command to load a provider; stop with Ctrl-C"
                .to_string()
        } else {
            "p11scope: capturing: waiting for a provider to load; stop with Ctrl-C".to_string()
        };
    }
    format!(
        "p11scope: capturing: {attached_probes} probe{} attached; stop with Ctrl-C",
        if attached_probes == 1 { "" } else { "s" },
    )
}

/// The pid-scope target exited between attach and the exe-link read.
pub(crate) const TARGET_CALLER_EXITED: &str = "target exited before its exe link was read";

/// The pid-scope target answered but its exe link could not be read
/// (hidden by a `/proc` hidepid mount, or denied).
pub(crate) const TARGET_CALLER_EXE_UNREADABLE: &str = "target exe link unreadable";

/// One coherent executable observation: the exe path and the file identity
/// behind it, taken through the same held descriptor, so the pair always
/// describes a single object. Private exec evidence, never serialized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExeObservation {
    /// The exe path, lossy UTF-8 from the held descriptor's link.
    pub(super) path: String,
    /// The `(st_dev, st_ino)` behind `path`, or `None` when the fstat
    /// failed; an unknown identity withholds exec proof.
    pub(super) id: Option<(u64, u64)>,
}

/// Acquire the target's executable object once: open `/proc/<pid>/exe`
/// (following the magic link) as an `O_PATH` descriptor, then derive both
/// the path (via `/proc/self/fd/<fd>`) and the identity (`fstat`) through
/// that same held descriptor — never by reopening the returned pathname.
/// An exec racing the acquisition still yields a coherent pair (wholly the
/// old or the new object), never the old path with the new image's
/// identity. `None` when the object cannot be acquired; the caller then
/// withholds exec proof.
pub(super) fn read_exe_observation(path: &str) -> Option<ExeObservation> {
    read_exe_observation_with(path, || {})
}

/// [`read_exe_observation`] with a hook fired after the descriptor is open
/// but before the path and identity are derived: tests park a gated exec
/// there to prove the pair stays coherent.
pub(super) fn read_exe_observation_with(
    path: &str,
    after_open: impl FnOnce(),
) -> Option<ExeObservation> {
    let cpath = CString::new(path).ok()?;
    // SAFETY: `open(2)` with `O_PATH|O_CLOEXEC` on a NUL-terminated path
    // returns a new descriptor or -1; the magic link is followed, so the
    // descriptor names the executable object itself.
    let raw = unsafe { libc::open(cpath.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if raw < 0 {
        return None;
    }
    // SAFETY: `raw` is a new owned descriptor from the successful `open`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    after_open();
    // Both derivations run through the held descriptor: an exec (or a
    // rename) racing them cannot split the pair across two objects.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat(2)` on a live descriptor with a valid out-pointer.
    let id = if unsafe { libc::fstat(fd.as_raw_fd(), &mut status) } == 0 {
        Some((status.st_dev as u64, status.st_ino as u64))
    } else {
        None
    };
    let link = format!("/proc/self/fd/{}", fd.as_raw_fd());
    let exe = std::fs::read_link(&link)
        .ok()?
        .to_string_lossy()
        .into_owned();
    Some(ExeObservation { path: exe, id })
}

/// Resolve the pid-scope target's caller identity from
/// `/proc/<pid>/exe`: the executable object is acquired once through a
/// held `O_PATH` descriptor, and the link text and the exe file identity
/// (device and inode) are both derived through it, or the finite reason
/// it could not be read. The read is bound to the target's retained pin
/// when one is held: a generation change under the read discards even a
/// readable path, so a recycled pid never misattaches an unrelated
/// program's exe. Without a pin, only a proven exit (`kill(pid, 0)`
/// `ESRCH`, a zombie/dead `/proc` stat, or a stat `NotFound`) names the
/// exit; the `NotFound` arm counts as an exit only because pid scope
/// already refused an invisible pid when the view opened. A `/proc` miss
/// on a live pid stays unreadable, never presumed exited. The pid itself
/// never enters the report — stderr diagnostics name it beside this
/// identity. No cwd, cmdline, environ, argument, or payload read; the
/// Reconcile the attach-time caller with the end-of-capture re-read,
/// claiming a transition only when the end read was bracketed by a
/// retained pin. Without a pin a recycled pid could name an unrelated
/// program, so the transition stays unset; the attach-time identity is
/// untouched (it still names the program that made the calls).
pub(super) fn reconcile_end_caller_exec(
    attach: &render::CaptureCaller,
    end: render::CaptureCaller,
    end_pinned: bool,
) -> render::CaptureCaller {
    let mut reconciled = render::reconcile_caller_exec(attach, end);
    if !end_pinned {
        reconciled.exec_to_exe = None;
    }
    reconciled
}

/// exit proof reuses the existing signal and stat checks.
pub(crate) fn resolve_pid_caller(
    pid: u32,
    pin: Option<&crate::process::PidPin>,
) -> render::CaptureCaller {
    resolve_pid_caller_with(
        pid,
        read_exe_observation,
        // A finished program that nobody has collected still has its number:
        // it has ended too, and is not hidden.
        |pid| crate::process::number_is_free(pid) || crate::process::look(pid).gone(),
        || pin.map_or(Life::Runs, |pin| pin.life()),
    )
}

/// [`resolve_pid_caller`] over an injected observation, so every outcome
/// is unit-testable without live `/proc` state. The `life` bracket
/// mirrors `ProcessView::run_while_same`: not proven running before the read,
/// or after it, discards the path and names why. The observation carries
/// path and identity together from one held object, inside the same
/// bracket.
pub(super) fn resolve_pid_caller_with(
    pid: u32,
    read_exe: impl Fn(&str) -> Option<ExeObservation>,
    proven_exited: impl Fn(u32) -> bool,
    mut life: impl FnMut() -> Life,
) -> render::CaptureCaller {
    let unnamed = |reason| render::CaptureCaller {
        exe: None,
        exe_unknown_reason: Some(reason),
        exe_id: None,
        exec_to_exe: None,
    };
    // Unproven, a name could be another process's, and no exit is known.
    let not_running = |life| match life {
        Life::Runs => None,
        Life::Ended(_) => Some(unnamed(TARGET_CALLER_EXITED)),
        Life::Unknown(_) => Some(unnamed(TARGET_CALLER_EXE_UNREADABLE)),
    };
    if let Some(caller) = not_running(life()) {
        return caller;
    }
    let path = format!("/proc/{pid}/exe");
    let observed = read_exe(&path);
    if let Some(caller) = not_running(life()) {
        return caller;
    }
    if let Some(observed) = observed {
        return render::CaptureCaller {
            exe: Some(observed.path),
            exe_unknown_reason: None,
            exe_id: observed.id,
            exec_to_exe: None,
        };
    }
    let reason = if proven_exited(pid) {
        TARGET_CALLER_EXITED
    } else {
        TARGET_CALLER_EXE_UNREADABLE
    };
    unnamed(reason)
}

/// The pid-scope target line, printed on stderr beside the readiness
/// line: the operator's own target pid plus its exe, or the named
/// reason the exe stayed unknown. Unconditional, never `-v`-gated:
/// without it a pid-scope capture never names its target. The exe is
/// target-controlled, so it is control-escaped at this boundary.
pub(crate) fn target_caller_line(pid: u32, caller: &render::CaptureCaller) -> String {
    match (&caller.exe, caller.exe_unknown_reason) {
        (Some(exe), _) => format!(
            "p11scope: target: pid {pid} exe {}",
            crate::render::escape_controls(exe)
        ),
        (None, Some(reason)) => {
            format!("p11scope: target: pid {pid} caller unknown: {reason}")
        }
        (None, None) => format!("p11scope: target: pid {pid} caller unknown: caller unresolved"),
    }
}

/// The pid-scope end-of-capture stderr note, emitted beside the terminal
/// report when the end-of-capture exe re-read proved the target exec'd:
/// the operator's own target pid beside the attach-time program, with
/// the end-of-capture program beside it — matching the JSON caller,
/// which keeps the attach-time exe. Both exes are target-controlled, so
/// both are control-escaped at this boundary.
pub(crate) fn target_exec_line(pid: u32, from_exe: &str, to_exe: &str) -> String {
    format!(
        "p11scope: target: pid {pid} exe {} (exec'd to {} during the capture)",
        crate::render::escape_controls(from_exe),
        crate::render::escape_controls(to_exe)
    )
}

pub(super) fn loader_readiness_line(active_hooks: usize) -> String {
    format!("p11scope: loader readiness: {active_hooks} active hook(s)")
}

/// `p11scope: timing: startup …` hook-recount cost (startup T1): `-v`-only.
pub(super) fn startup_hook_recount_line(elapsed_ms: Option<u64>) -> String {
    match elapsed_ms {
        Some(ms) => format!("p11scope: timing: startup hook_recount={ms}ms"),
        None => "p11scope: timing: startup hook_recount=n/a".to_string(),
    }
}

/// Gate the loader-hook recount (startup T2): the recount closure runs
/// only when diagnostics are on, so the off path provably never touches
/// the engine.
pub(super) fn loader_readiness_hooks(
    diagnostics_on: bool,
    recount: impl FnOnce() -> usize,
) -> Option<usize> {
    if diagnostics_on {
        Some(recount())
    } else {
        None
    }
}

/// Inserts a report line before the trailing `-v` hint of a concise
/// frame, or appends it to a frame without one (quiet, verbose).
/// Matched on the shared hint constant, never a copy of its text.
pub(super) fn insert_before_hint(frame: &str, line: &str) -> String {
    let hint = format!("{}\n", crate::cli::VERBOSE_HINT);
    if let Some(body) = frame.strip_suffix(hint.as_str()) {
        return format!("{body}{line}\n{hint}");
    }
    if frame.ends_with('\n') || frame.is_empty() {
        format!("{frame}{line}\n")
    } else {
        format!("{frame}\n{line}\n")
    }
}

/// The disclosure line, printed on stderr before the readiness line, when
/// an `auto` session runs per-offset links instead of uprobe-multi
/// (DR-CLASSIC-PID0): the reason is also `evidence.attach_backend.fallback`.
pub(crate) fn attach_fallback_line(fallback: Option<&str>) -> Option<String> {
    fallback.map(|reason| format!("p11scope: attach backend: per-offset links ({reason})"))
}

/// A non-owned target's exit ends the capture: one plain line naming
/// it. Owned runs name the child's status instead, so they never
/// print this marker.
pub(super) fn target_exit_marker() -> String {
    "p11scope: capture ended: target exited".to_string()
}

/// The plain-words stderr line emitted beside the target-exit marker when
/// the expected-target-exit wait tripped its no-progress bound: the target
/// exited but its cleanup never drained, so the capture ends with the
/// calls collected so far. `None` on the ordinary all-clear path.
pub(super) fn target_exit_cleanup_pending_line(tripped: bool) -> Option<String> {
    tripped.then(|| {
        "p11scope: the target exited but its cleanup was still pending with no progress for 6 s; \
         the capture ends with the calls collected so far"
            .to_string()
    })
}

/// The owned child's nonzero status, named on stderr beside the
/// capture's own diagnostics. `None` for a clean exit or a
/// handed-back child, which need no line.
pub(super) fn child_exit_status_line(exit_code: Option<i32>) -> Option<String> {
    match exit_code {
        Some(code) if code != 0 => Some(format!("command exited with status {code}")),
        _ => None,
    }
}

pub(super) const PROFILE_CADENCE: Duration = Duration::from_secs(1);

pub(super) const TRACE_CADENCE: Duration = Duration::from_millis(200);

pub(crate) const DEFAULT_TRACE_MAX_EVENTS: u64 = 10_000_000;

pub(super) fn resolve_trace_max_events(max_events: Option<u64>) -> u64 {
    max_events.unwrap_or(DEFAULT_TRACE_MAX_EVENTS)
}

pub(super) fn resolve_drain_cadence(kind: Kind, drain_interval: Option<Duration>) -> Duration {
    drain_interval.unwrap_or(match kind {
        Kind::Profile => PROFILE_CADENCE,
        Kind::Trace => TRACE_CADENCE,
    })
}

pub(crate) fn resolve_ring_bytes(ring_bytes: Option<u32>) -> u32 {
    ring_bytes.unwrap_or(p11scope_ebpf_common::RING_BYTES)
}

/// A journal (Joint key-operations) capture loads the joint-sized EVENTS
/// ring (currently equal to the default, never smaller) unless
/// `--ring-bytes` names a size; every other capture keeps
/// [`resolve_ring_bytes`].
pub(crate) fn resolve_journal_ring_bytes(ring_bytes: Option<u32>) -> u32 {
    ring_bytes.unwrap_or(p11scope_ebpf_common::JOINT_RING_BYTES)
}

/// Default EVENTS ring of a non-journal aggregate capture (`--mode
/// metrics`, counter modes). The BPF producers write no per-call record
/// under `FLAG_POLICY_AGGREGATE` (mainly FORK markers remain), so the
/// 32 MiB per-call sizing would only lock memory; these captures keep the
/// earlier 4 MiB default. Userspace only: the loader sets `max_entries`.
pub(crate) const AGGREGATE_RING_BYTES: u32 = 4 * 1024 * 1024;

const _: () = assert!(
    AGGREGATE_RING_BYTES.is_power_of_two()
        && AGGREGATE_RING_BYTES <= p11scope_ebpf_common::RING_BYTES
);

/// The one EVENTS ring size a capture loads and discloses: an explicit
/// `--ring-bytes` wins, then a journal capture takes the joint ring, then
/// an aggregate policy takes [`AGGREGATE_RING_BYTES`], else the default.
pub(crate) fn resolve_capture_ring_bytes(
    policy: CapturePolicy,
    journal: bool,
    ring_bytes: Option<u32>,
) -> u32 {
    match ring_bytes {
        Some(bytes) => bytes,
        None if journal => resolve_journal_ring_bytes(None),
        None if policy.is_aggregate() => AGGREGATE_RING_BYTES,
        None => resolve_ring_bytes(None),
    }
}

/// Both readers of the calls, the semantic state and a trace's tracer, read by
/// `plan` from here on. A reader left behind loses the mechanisms and sessions
/// of calls, so they are only moved together.
pub(super) fn readers_follow(
    state: &mut semantics::State,
    tracer: Option<&mut trace::Tracer>,
    plan: &crate::plan::AttachPlan,
) {
    state.sync_plan(plan);
    if let Some(tracer) = tracer {
        tracer.sync_plan(plan);
    }
}

pub(super) struct CaptureConsumers<'state> {
    pub(super) state: &'state mut semantics::State,
    pub(super) tracker: &'state mut process::Tracker,
    pub(super) tracer: Option<&'state mut trace::Tracer>,
    pub(super) malformed_records: &'state mut u64,
    pub(super) scheduling: &'state mut SchedulingAccumulator,
    /// The terminal stop-gate outcome; the terminal drains set its post-Q
    /// flags and the snapshot seals the verdict from it.
    pub(super) stop_quiescence: render::StopQuiescence,
}

impl CaptureConsumers<'_> {
    /// Reads the calls from here on by `plan`. Several steps of a tick attach
    /// hooks (a stopped child, a learned file, a discovery pass), so the plan
    /// itself is asked, not only the step that ran last.
    pub(super) fn follow_plan(&mut self, plan: &crate::plan::AttachPlan, changed: bool) {
        if !changed && self.state.follows(plan) {
            return;
        }
        readers_follow(self.state, self.tracer.as_deref_mut(), plan);
    }
}

pub(super) type ProfileTickContext<'tick, 'owned> = (
    &'tick mut Engine,
    &'tick mut Session,
    &'tick mut Option<&'owned mut Owned>,
);

pub(super) type ProfileTerminalContext<
    'engine,
    'session,
    'owned_ref,
    'owned,
    'stdout_ref,
    'stdout_open,
    'output,
    'collection,
> = (
    &'engine mut Engine,
    &'session mut Session,
    &'owned_ref mut Option<&'owned mut Owned>,
    &'stdout_ref mut crate::sink::SinkWriter<crate::sink::StdoutInner>,
    &'stdout_open mut bool,
    &'output mut Option<AtomicFile>,
    &'collection mut metrics::CaptureCollection,
);

pub(super) type TraceTickContext<
    'engine,
    'session,
    'owned_ref,
    'owned,
    'remaining,
    'loss,
    'stdout_ref,
    'stdout_open,
    'out_file,
    'identities,
> = (
    &'engine mut Engine,
    &'session mut Session,
    &'owned_ref mut Option<&'owned mut Owned>,
    &'remaining mut Option<u64>,
    &'loss mut u64,
    &'stdout_ref mut crate::sink::SinkWriter<crate::sink::StdoutInner>,
    &'stdout_open mut bool,
    &'out_file mut Option<TraceFileWriter>,
    &'identities mut Option<crate::trace_identity::TraceIdentityStore>,
);

#[derive(Debug)]
pub(super) enum CaptureTick<T> {
    Continue { paused: bool, snapshot: T },
    End(CaptureEnd),
}

pub(super) fn capture_tick_with<'state, C, T>(
    context: &mut C,
    consumers: &mut CaptureConsumers<'state>,
    discovery: impl for<'tick> FnOnce(
        &'tick mut C,
        &mut CaptureConsumers<'state>,
    ) -> Result<
        (bool, bool, &'tick crate::plan::AttachPlan),
        ObserverFatal,
    >,
    end: impl FnOnce(&mut C) -> Result<Option<CaptureEnd>, ObserverFatal>,
    drain: impl FnOnce(
        &mut C,
        &mut CaptureConsumers<'state>,
    ) -> Result<Option<CaptureEnd>, ObserverFatal>,
    snapshot: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<T, ObserverFatal>,
    check: impl FnOnce(&mut C) -> Result<(), ObserverFatal>,
) -> Result<CaptureTick<T>, ObserverFatal> {
    let paused = {
        let (plan_changed, paused, plan) = discovery(context, consumers)?;
        consumers.follow_plan(plan, plan_changed);
        paused
    };
    if let Some(end) = end(context)? {
        return Ok(CaptureTick::End(end));
    }
    if let Some(end) = drain(context, consumers)? {
        return Ok(CaptureTick::End(end));
    }
    let snapshot = snapshot(context, consumers)?;
    check(context)?;
    Ok(CaptureTick::Continue { paused, snapshot })
}

pub(super) fn stage_ms_of(stages: &crate::timing::StageTimings) -> render::StageMs {
    use crate::timing::StageKind::*;
    let ms = |stage| stages.total_ns(stage) / 1_000_000;
    render::StageMs {
        scan: ms(Scan),
        pin: ms(Pin),
        bind: ms(Bind),
        plan: ms(Plan),
        merge: ms(Merge),
        projection: ms(Projection),
        attach: ms(Attach),
        drain: ms(Drain),
        cleanup: ms(Cleanup),
    }
}

pub(super) fn stage_invocations_of(
    stages: &crate::timing::StageTimings,
) -> render::StageInvocations {
    use crate::timing::StageKind::*;
    let count = |stage| stages.invocations(stage);
    render::StageInvocations {
        scan: count(Scan),
        pin: count(Pin),
        bind: count(Bind),
        plan: count(Plan),
        merge: count(Merge),
        projection: count(Projection),
        attach: count(Attach),
        drain: count(Drain),
        cleanup: count(Cleanup),
    }
}

pub(super) fn longest_op_of(stages: &crate::timing::StageTimings) -> render::LongestOpEvidence {
    stages
        .longest()
        .map_or_else(render::LongestOpEvidence::default, |longest| {
            render::LongestOpEvidence {
                stage: Some(longest.stage.as_str()),
                op: Some(longest.op),
                duration_ms: Some(longest.duration_ns / 1_000_000),
            }
        })
}

pub(super) fn resource_sample_of(
    sample: &crate::timing::ResourceSample,
) -> render::ResourceSampleEvidence {
    render::ResourceSampleEvidence {
        rss_kb: sample.rss_kb,
        utime_ms: sample.utime_ms,
        stime_ms: sample.stime_ms,
        read_bytes: sample.read_bytes,
        write_bytes: sample.write_bytes,
    }
}

pub(super) fn resource_evidence_of(
    timeline: &crate::timing::ResourceTimeline,
    peak_rss_kb: Option<u64>,
) -> render::ResourceEvidence {
    // The published maximum is the true process peak: the kernel
    // high-water mark covers the intra-tick transients (a full sweep
    // blocks a tick for seconds) and the post-loop finalization the
    // sparse periodic samples never see. When the peak read failed
    // (non-Linux, a failed /proc read), the periodic maximum is the
    // honest fallback, never a zero.
    let max_rss_kb = match (peak_rss_kb, timeline.max_rss_kb) {
        (Some(peak), Some(sampled)) => Some(peak.max(sampled)),
        (Some(peak), None) => Some(peak),
        (None, sampled) => sampled,
    };
    render::ResourceEvidence {
        samples: timeline.periodic_samples,
        max_rss_kb,
        start: resource_sample_of(&timeline.start),
        readiness: resource_sample_of(&timeline.readiness),
        end: resource_sample_of(&timeline.end),
        last_periodic: resource_sample_of(&timeline.last_periodic),
    }
}

/// Emits the §8.2 pid-filter cache breakdown, only when
/// `P11SCOPE_DEFER_STATS=1`: default stderr is unchanged.
pub(super) fn emit_pidcache_stats(engine: &crate::discovery::engine::Engine) {
    if crate::env_switches::is_one("P11SCOPE_DEFER_STATS") {
        let _ = crate::sink::try_stderr_line(&engine.pid_cache_stats_line());
    }
}

/// Emits the Phase-2 timing summary: the newcomer-queue line always
/// (the stop-race oracle cross-checks stderr pending against the
/// report), the rest verbose-only.
pub(super) fn emit_timing_summaries(scheduling: &render::SchedulingEvidence, summaries: &[String]) {
    let queue = &scheduling.newcomer_queue;
    let drops = queue.dropped + queue.dropped_unknown;
    let stalled = crate::longrun::newcomer_stalled(queue.pending, queue.oldest_pending_age_ms);
    for summary in timing_summaries_to_emit(summaries, capture_diagnostics_on(), drops, stalled) {
        let _ = crate::sink::try_stderr_line(summary);
    }
}

/// The [`emit_timing_summaries`] gate as a pure predicate, so tests
/// pin it without capturing stderr. Default stderr keeps only a
/// newcomer-queue line that reports drops or a stall — a real
/// warning; all-clear statistics print under `-v` or
/// `P11SCOPE_CAPTURE_DIAGNOSTICS=1`, which is how the stop-race
/// oracle runs.
pub(super) fn timing_summaries_to_emit(
    summaries: &[String],
    diagnostics: bool,
    newcomer_drops: u64,
    newcomer_stalled: bool,
) -> Vec<&String> {
    summaries
        .iter()
        .filter(|summary| {
            diagnostics
                || (summary.contains("timing: newcomer queue:")
                    && (newcomer_drops > 0 || newcomer_stalled))
        })
        .collect()
}

/// The concise operator-visible timing summary (Phase 2): stage totals,
/// the longest indivisible operation, the inter-drain gap distribution,
/// newcomer queue ages, and capture-process resources. Missing samples
/// render as `n/a`, never as zero. One short `p11scope: timing:` stderr
/// line per group, so a terminal never wraps a 400-column line; the
/// newcomer-queue ages stay on one line, which the stop-race oracle
/// reads from runs launched with `P11SCOPE_CAPTURE_DIAGNOSTICS=1`.
pub(crate) fn timing_summary_lines(scheduling: &render::SchedulingEvidence) -> Vec<String> {
    fn ms(value: Option<u64>) -> String {
        value.map_or_else(|| "n/a".to_string(), |ms| format!("{ms}ms"))
    }
    fn kb(value: Option<u64>) -> String {
        value.map_or_else(|| "n/a".to_string(), |kb| kb.to_string())
    }
    let stages = &scheduling.stage_ms;
    let longest = &scheduling.longest_op;
    let longest_text = match (longest.stage, longest.op, longest.duration_ms) {
        (Some(stage), Some(op), Some(duration)) => format!("{stage}/{op}@{duration}ms"),
        _ => "n/a".to_string(),
    };
    let gap = &scheduling.inter_drain_gap;
    let queue = &scheduling.newcomer_queue;
    let resource = &scheduling.resource;
    // The default-stderr gate keeps this line for unknown drops
    // alone, so the printed figure names them beside the known
    // drops — never a lone "dropped 0" that reads all-clear.
    let dropped_text = if queue.dropped_unknown > 0 {
        format!("{} (+{} unknown)", queue.dropped, queue.dropped_unknown)
    } else {
        queue.dropped.to_string()
    };
    vec![
        format!(
            "p11scope: timing: stages scan={}ms pin={}ms bind={}ms plan={}ms merge={}ms projection={}ms",
            stages.scan, stages.pin, stages.bind, stages.plan, stages.merge, stages.projection,
        ),
        format!(
            "p11scope: timing: stages attach={}ms drain={}ms cleanup={}ms, no stage={}ms (unknown-clock spans: {}); longest op: {}",
            stages.attach,
            stages.drain,
            stages.cleanup,
            scheduling.stage_untimed_ms,
            scheduling.stage_unknown_clock,
            longest_text,
        ),
        format!(
            "p11scope: timing: inter-drain gap p50/p99/max: {}/{}/{} ({} samples)",
            ms(gap.p50_ms),
            ms(gap.p99_ms),
            ms(gap.max_ms),
            gap.samples,
        ),
        format!(
            "p11scope: timing: newcomer queue: admitted {} (max/mean age {}/{}), pending {} (oldest {}), dropped {} (max age {})",
            queue.admitted,
            ms(queue.max_admitted_age_ms),
            ms(queue.mean_admitted_age_ms),
            queue.pending,
            ms(queue.oldest_pending_age_ms),
            dropped_text,
            ms(queue.max_dropped_age_ms),
        ),
        format!(
            "p11scope: timing: tails: {} published, {} skipped; rss start/readiness/end/max: {}/{}/{}/{} kB",
            scheduling.tail_publishes,
            scheduling.tail_skips,
            kb(resource.start.rss_kb),
            kb(resource.readiness.rss_kb),
            kb(resource.end.rss_kb),
            kb(resource.max_rss_kb),
        ),
    ]
}
