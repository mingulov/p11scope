//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/run.rs

use super::*;

/// The discovery pass a capture tick runs, when the gate admits one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DiscoveryPass {
    /// The frame's full pass, once per drain interval: `drain_discovery_tick`.
    Frame,
    /// Between frames, the pause service alone, for a stop the helper has
    /// already requested: `service_pending_stop` (F-T4-2).
    PendingStop,
    /// Between frames, one bounded retained-FIFO quantum — at most 256
    /// ordinary dispatches or one selected pressure-service transaction —
    /// then yield: `service_backlog_quantum` (H5 Decision 3). Never rearms
    /// or claims an owned pause, never changes the frame clock/counter,
    /// never reads aggregate maps or renders.
    Backlog,
}

/// The capture tick's discovery gate.
///
/// The full pass runs once per frame. 64db33a took discovery, the
/// aggregate-map reads and the render off the per-tick drain path, where a
/// discovery sweep stalled event draining. A pause stop cannot wait for that
/// cadence. The helper's SIGSTOP starts a 500 ms causal deadline, and the
/// drain interval is 1 s by default and up to 60 s. A stop serviced at the
/// next frame misses the deadline, so its cycle fails (`auto` goes partial,
/// `always` aborts), and the child stays stopped until that frame. Between
/// frames the gate therefore asks `stop_pending`, and only there, and admits
/// the pause service alone when a stop is pending. With no frame due and no
/// stop pending, a tick runs no discovery.
pub(super) fn discovery_due(
    since_frame: Duration,
    drain: Duration,
    stop_pending: impl FnOnce() -> bool,
    backlog_pending: impl FnOnce() -> bool,
) -> Option<DiscoveryPass> {
    if since_frame >= drain {
        Some(DiscoveryPass::Frame)
    } else if stop_pending() {
        Some(DiscoveryPass::PendingStop)
    } else if backlog_pending() {
        Some(DiscoveryPass::Backlog)
    } else {
        None
    }
}

/// One profile tick's frame decisions, all from one read of the time since
/// the last frame (F-T8-1). The gate hands that read to `discovery_due`. The
/// map snapshot and the render follow the same verdict, so a tick does the
/// whole frame (its discovery pass, a fresh snapshot, the render and the
/// frame-clock reset) or none of it.
///
/// Reading the clock again at the snapshot and at the render let a tick whose
/// work crossed the frame boundary (an event drain of up to 50 ms, or a
/// pending-stop service) render the frame and reset the clock without its
/// discovery pass. Under sustained load that skipped nearly every frame's
/// pass: ordinary discovery, the forced-sweep cadence, and the pause's
/// re-arm. Trace needs no such split: its frame pass is its only frame
/// decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProfileFrame {
    /// The tick's one read, for the discovery gate.
    pub(super) since_frame: Duration,
    /// Read the aggregate maps fresh instead of reusing the cached snapshot.
    pub(super) fresh_snapshot: bool,
    /// Render the frame and reset the frame clock.
    pub(super) render: bool,
}

pub(super) fn profile_frame_decisions(
    mut since_frame: impl FnMut() -> Duration,
    drain: Duration,
) -> ProfileFrame {
    let since_frame = since_frame();
    let frame_due = since_frame >= drain;
    ProfileFrame {
        since_frame,
        fresh_snapshot: frame_due,
        render: frame_due,
    }
}

/// Request one ordinary frame after loss or native-retirement settlement. Preserve
/// the render's clock and avoid another clock read on the ordinary cadence.
pub(super) fn request_profile_recovery_frame(
    frame_clock: &mut Instant,
    drain: Duration,
    immediate: bool,
    now: impl FnOnce() -> Instant,
) {
    if immediate {
        *frame_clock = now() - drain;
    }
}

/// One profile tick's aggregate-map snapshot: a frame tick reads the maps
/// fresh; any other tick reuses the cached snapshot (reading fresh when no
/// snapshot was cached yet). Shared by the profile loop and the cadence
/// tests, so the cached-vs-fresh composition is production code.
///
/// The nested `if` shape below is intentional and pinned by
/// `the_profile_loop_decides_each_frame_from_one_clock_read`, which
/// asserts on this function's source text: keep it, do not collapse.
#[allow(clippy::collapsible_if)]
pub(super) fn profile_tick_snapshot<T: Clone>(
    tick_frame: ProfileFrame,
    cache: &mut Option<T>,
    fresh: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if !tick_frame.fresh_snapshot {
        if let Some(cached) = cache.as_ref() {
            return Ok(cached.clone());
        }
    }
    let snapshot = fresh()?;
    *cache = Some(snapshot.clone());
    Ok(snapshot)
}

/// One rendered profile frame's tail: account the Render phase, then run the
/// frame's heap hook before the next frame allocates. The loop passes
/// `crate::inventory::reclaim_pass_heap` — the frame freed its pin batch, so
/// the peak goes back to the kernel (see that helper) — and the frame tests
/// pass a counting hook, so the once-per-rendered-frame composition is
/// production code. Returns true when the stdout sink closed with no file
/// output, i.e. the loop must end the capture.
pub(super) fn finish_profile_render_frame(
    scheduling: &mut SchedulingAccumulator,
    render_start: Instant,
    stdout_open: bool,
    has_output: bool,
    reclaim: impl FnOnce(),
) -> bool {
    scheduling.add_phase(SchedulingPhase::Render, crate::clock::elapsed(&render_start));
    reclaim();
    !stdout_open && !has_output
}

/// The gate's between-frames question for an owned explicit pause: should
/// this tick service a pending stop? A pending operator stop wins: the tick
/// services nothing, the loop's end check ends the capture, and cleanup
/// resumes a held child and reports the stop it never confirmed. Otherwise
/// the coordinator answers, at the cost of one authorization read while an
/// epoch is armed and nothing while it is not.
pub(super) fn pause_stop_due(coordinator: &PauseCoordinator, io: &mut impl PauseIo) -> bool {
    matches!(io.cancelled(), Ok(false)) && coordinator.stop_pending(io)
}

/// The pause coordinator's share of either discovery pass: arm, then service.
/// Re-arming is idempotent while the epoch is open and refused once the
/// coordinator has retired the policy. That refusal returns `Ok(false)`, and
/// it is exactly when the ordinary cadence takes over again.
pub(super) fn service_pause(
    coordinator: &mut PauseCoordinator,
    io: &mut impl PauseIo,
) -> std::result::Result<bool, PauseError> {
    match coordinator.arm(io)? {
        ArmResult::Disabled => Ok(false),
        ArmResult::Armed => coordinator.service(io).map(|()| true),
    }
}

/// `pause_stop_due` for the capture loops. `never` and unowned captures
/// return before any I/O.
pub(super) fn owned_stop_pending(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: Option<&Owned>,
    interrupted: &SignalState,
) -> bool {
    let Some(owned) = owned.filter(|owned| owned.policy != cli::PausePolicy::Never) else {
        return false;
    };
    let Some(child) = owned.child.as_ref() else {
        return false;
    };
    let marker = marker_never_seen();
    let cancelled = cancelled_by(interrupted);
    let mut io = SessionPauseIo::new(engine, session, child, &marker, &cancelled);
    pause_stop_due(&owned.coordinator, &mut io)
}

/// A frame's discovery pass, and the one place the pause policy changes the
/// frame's discovery.
///
/// `pause=never` — and any explicit policy that could not (or may no longer)
/// arm — keeps the existing refresh cadence through `Engine::drain_discovery`.
/// An ARMED explicit pause instead delegates to the coordinator, whose own
/// 1 ms bounded loop owns the window; it returns to this loop only after owner
/// closure. A stop that lands between frames does not wait for this pass: the
/// gate (`discovery_due`) hands it to `service_pending_stop` on the next tick.
///
/// Each drain owns its taken map handle for the duration of the call and
/// returns it before the caller does anything else: there is never a second
/// simultaneous ring reader, and no thread, channel, or async runtime is
/// involved. The idle wait observes EVENTS readability with `poll` (wake on
/// data or timeout), which consumes nothing and adds no second reader.
pub(super) fn drain_discovery_tick(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
    force_full: bool,
) -> Result<(bool, bool)> {
    let Some(owned) = owned else {
        return Ok((engine.drain_discovery_shallow_from(session, force_full)?, false));
    };
    if owned.policy == cli::PausePolicy::Never {
        return Ok((engine.drain_discovery_shallow_from(session, force_full)?, false));
    }
    let serviced = {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(interrupted);
        let child = owned
            .child
            .as_ref()
            .expect("the owned child is retained until finalization");
        let mut io = SessionPauseIo::new(engine, session, child, &marker, &cancelled);
        service_pause(&mut owned.coordinator, &mut io)
            .map(|serviced| serviced.then(|| io.plan_changed()))
    };
    match serviced {
        Ok(Some(changed)) => Ok((changed, true)),
        Ok(None) => Ok((engine.drain_discovery_from(session)?, false)),
        Err(error) => {
            if hand_back_cancelled_cycle(&mut owned.coordinator, &error, interrupted.interrupted())
            {
                return Ok((engine.drain_discovery_from(session)?, false));
            }
            let always = error.required() && !error.lifecycle();
            if error.lifecycle() {
                owned
                    .coordinator
                    .note_failed_cycle(interrupted.interrupted());
            }
            retire_pause_policy(error)?;
            if always {
                owned.coordinator.note_unavailable();
            }
            Ok((engine.drain_discovery_from(session)?, false))
        }
    }
}

impl TickPauseIo for SessionPauseIo<'_> {
    fn plan_changed(&self) -> bool {
        SessionPauseIo::plan_changed(self)
    }
}

/// The between-frames pass's whole pause step (F-T4-2), generic over the
/// pause I/O so the capture loops (session adapter) and the held-child tests
/// run the same code. It runs the frame pass's own pause entry,
/// `service_pause`, without the frame's ordinary discovery, so a disabled or
/// retired policy leaves discovery to the next frame. An error is retired
/// exactly as a frame retires it (`retire_pause_policy`: lifecycle ends the
/// capture, `always` degrades to unpaused with a gap), except a
/// stop-cancelled `auto` cycle, which hands the tick back so the loop
/// observes the stop and still writes the report. The tick's
/// `(plan_changed, paused)` reports whatever the call applied either way.
pub(super) fn pending_stop_pass(
    coordinator: &mut PauseCoordinator,
    io: &mut impl TickPauseIo,
) -> Result<(bool, bool)> {
    let paused = match service_pause(coordinator, io) {
        Ok(serviced) => serviced,
        Err(error) => {
            let cancelled = io.cancelled().unwrap_or(false);
            if hand_back_cancelled_cycle(coordinator, &error, cancelled) {
                return Ok((io.plan_changed(), false));
            }
            let always = error.required() && !error.lifecycle();
            if error.lifecycle() {
                coordinator.note_failed_cycle(cancelled);
            }
            retire_pause_policy(error)?;
            if always {
                coordinator.note_unavailable();
            }
            false
        }
    };
    Ok((io.plan_changed(), paused))
}

/// `pending_stop_pass` for the capture loops, through the session adapter.
pub(super) fn service_pending_stop(
    engine: &mut Engine,
    session: &mut dyn EngineSession,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
) -> Result<(bool, bool)> {
    let Some(owned) = owned else {
        return Ok((false, false));
    };
    let marker = marker_never_seen();
    let cancelled = cancelled_by(interrupted);
    let child = owned
        .child
        .as_ref()
        .expect("the owned child is retained until finalization");
    let mut io = SessionPauseIo::new(engine, session, child, &marker, &cancelled);
    pending_stop_pass(&mut owned.coordinator, &mut io)
}

/// `auto` is explicit best effort: a nonfatal coordinator failure has already
/// retired the policy and accounted itself as one partial attempt, so the
/// capture continues on the ordinary cadence and renders `pause: partial`
/// rather than failing. A lifecycle failure is never downgraded that way —
/// it stops the command after safe cleanup (§10.3). A required (`always`)
/// non-lifecycle failure degrades to unpaused with a named
/// `pause_unavailable` gap (never-stop): the caller records one
/// unavailable attempt and the capture continues, reporting `PARTIAL`.
pub(super) fn retire_pause_policy(error: PauseError) -> Result<()> {
    if error.lifecycle() {
        return Err(pause_failure(error));
    }
    // The pause error chain can quote discovery-batch application failures,
    // which handle target-named records; escape at this terminal boundary too.
    if error.required() {
        emit_capture_diagnostic(&format!(
            "p11scope: pause unavailable: {}; collecting unpaused and reporting pause_unavailable",
            render::escape_controls(&error.to_string())
        ));
        return Ok(());
    }
    emit_capture_diagnostic(&format!(
        "p11scope: pause: {}; the capture continues unpaused and reports pause: partial",
        render::escape_controls(&error.to_string())
    ));
    Ok(())
}

/// Classifies the first terminal condition observed on a capture tick. Signal
/// wins over duration or target exit when both become visible together.
pub(super) fn capture_end(
    engine: &Engine,
    owned: Option<&Owned>,
    interrupted: &SignalState,
    elapsed: Duration,
    duration: Option<Duration>,
) -> Result<Option<CaptureEnd>> {
    if interrupted.interrupted() {
        return Ok(Some(CaptureEnd::Signal));
    }
    let original_exited = owned
        .and_then(|owned| owned.child.as_ref())
        .map(|child| child.pin().original_exited().map_err(anyhow::Error::msg))
        .transpose()?
        .unwrap_or(false);
    Ok(if original_exited || engine.expected_target_exit() || engine.named_target_exited() {
        Some(CaptureEnd::TargetExit)
    } else if should_stop(interrupted, elapsed, duration) {
        Some(CaptureEnd::DurationExpired)
    } else {
        None
    })
}

/// Idle readiness timeout: with no backlog and no frame due, the loop
/// waits on EVENTS readability up to this long instead of idling out
/// the frame, so a burst landing mid-wait is drained on arrival rather
/// than after a full sleep (audit F1). The timeout also keeps the
/// frame, duration and signal cadence bounded when nothing arrives, and
/// with it the pause. While a pause epoch is armed, every tick between
/// frames asks the gate (`discovery_due`) for a pending stop, and a frame
/// tick services the pause in its own pass. A stopped child is therefore
/// serviced on the next tick, in milliseconds, instead of waiting out a
/// frame (F-T4-2).
/// Margin: one full timeout at the fastest measured unpaced burst
/// (A2b, 127648/s) admits 256 records, far under the default
/// 11155-record ring (368-byte records) — but that bounds the REQUESTED wait only, never
/// the OS scheduling delay, which the ring must also absorb.
pub(crate) const READY_IDLE_POLL: Duration = Duration::from_millis(2);

/// Discovery frames between forced full inventory sweeps: shallow frames
/// skip a quiet sweep, and every Nth frame sweeps regardless, bounding
/// any deferral to N frame intervals.
pub(crate) const FULL_DISCOVERY_EVERY_N_FRAMES: u64 = 5;

/// Whether a frame forces a full inventory sweep: every Nth frame, with
/// the first forced sweep deferred past attach. Attach just completed a
/// full discovery, so forcing frame 1 re-sweeps cold seconds-old state
/// and blocks the drain path ~2.5s (the system max-gap spike); frame N
/// re-verifies warm instead.
pub(super) fn force_full_frame(frame_tick: u64) -> bool {
    frame_tick.is_multiple_of(FULL_DISCOVERY_EVERY_N_FRAMES)
}

/// One gated discovery pass with its frame count applied: the pass plus
/// the forced-sweep verdict for it. Shared by both capture loops and the
/// cadence tests, so the frame counter and the cadence cannot drift apart
/// between the loops and the tests.
pub(super) struct CountedPass {
    pub(super) pass: DiscoveryPass,
    /// Whether this pass's discovery forces a full inventory sweep. Only a
    /// frame pass can force one; a pending-stop pass reports false.
    pub(super) force_full: bool,
}

/// Advances trace's frame clock on a frame pass: trace has no render
/// block, so the frame's discovery pass itself advances the clock, and a
/// pending-stop pass between frames leaves it alone. Shared by the trace
/// loop and the cadence tests, so the clock and the cadence cannot drift
/// apart between the loop and the tests.
pub(super) fn advance_trace_frame_clock(
    frame_clock: &mut Instant,
    pass: DiscoveryPass,
    now: Instant,
) {
    if pass == DiscoveryPass::Frame {
        *frame_clock = now;
    }
}

/// Counts one gated discovery pass: only a frame pass counts a frame, and
/// its forced-sweep verdict travels with it, so a pending-stop or backlog
/// pass neither shifts the cadence nor forces a sweep.
pub(super) fn count_discovery_pass(frame_tick: &mut u64, pass: DiscoveryPass) -> CountedPass {
    match pass {
        DiscoveryPass::Frame => {
            *frame_tick += 1;
            CountedPass {
                pass,
                force_full: force_full_frame(*frame_tick),
            }
        }
        DiscoveryPass::PendingStop => CountedPass {
            pass,
            force_full: false,
        },
        DiscoveryPass::Backlog => CountedPass {
            pass,
            force_full: false,
        },
    }
}

/// How long a tick sleeps: the pause slice still wins, a drain that
/// stopped with backlog queued sleeps nothing, and an idle tick waits
/// only until the next frame or readiness re-poll, whichever is first.
pub(super) fn ready_sleep_duration(
    paused: bool,
    backlog: bool,
    frame_due_in: Duration,
) -> Duration {
    if paused {
        Duration::from_millis(1)
    } else if backlog {
        Duration::ZERO
    } else {
        frame_due_in.min(READY_IDLE_POLL)
    }
}

/// How long calls gather after a tick that took some, before the wait for the
/// next one. The kernel wakes the reader for a call that lands in a ring read
/// empty, and the calling program pays for it: a reader that sleeps again after
/// every call makes every call pay.
pub(super) const READY_GATHER: Duration = Duration::from_millis(1);

/// The smallest EVENTS ring calls gather in. A smaller one (`--ring-bytes`)
/// could fill meanwhile and is read at once.
pub(super) const READY_GATHER_MIN_RING: u32 = 4 << 20;

/// The part of `sleep` in which a new call does not end the wait.
pub(super) fn gather_duration(
    paused: bool,
    took_calls: bool,
    ring_bytes: u32,
    sleep: Duration,
) -> Duration {
    if paused || !took_calls || ring_bytes < READY_GATHER_MIN_RING {
        Duration::ZERO
    } else {
        READY_GATHER.min(sleep)
    }
}

/// Waits up to `sleep` for a ring: for `gather` only the `others` end the wait,
/// then `events` does too.
pub(super) fn gather_then_wait(
    events: BorrowedFd<'_>,
    others: &[BorrowedFd<'_>],
    gather: Duration,
    sleep: Duration,
) {
    if !wait_until_ready(others, gather) {
        let all: Vec<_> = std::iter::once(events).chain(others.iter().copied()).collect();
        wait_until_ready(&all, sleep.saturating_sub(gather));
    }
}

/// Idle wait with ring readiness: block until the EVENTS ring is
/// readable or `timeout` elapses, whichever comes first. A fixed sleep
/// is a requested wait, not a scheduling bound — a burst landing
/// mid-sleep waits out the whole sleep even though data is already
/// queued (audit F1). `poll` wakes on the first submitted record
/// instead (the eBPF side submits with flags 0, so every commit wakes
/// waiters), while the timeout preserves the frame, duration and
/// signal cadence of the old sleep. Still single-threaded with a
/// single ring consumer: polling observes readiness without consuming
/// anything, and tick order (discovery before semantic consumption)
/// is unchanged.
/// `poll` takes whole milliseconds; round a nonzero timeout up so a
/// sub-millisecond idle waits 1 ms instead of truncating to `poll(0)`
/// (return immediately, spinning the loop until the frame lands).
pub(super) fn poll_timeout_ms(timeout: Duration) -> i32 {
    timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
}

///
/// Returns whether data or a signal ended the wait before its time.
pub(super) fn wait_until_ready(fds: &[BorrowedFd<'_>], timeout: Duration) -> bool {
    if timeout.is_zero() {
        return false;
    }
    let mut pollfds: Vec<libc::pollfd> = fds
        .iter()
        .map(|fd| libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    let timeout_ms = poll_timeout_ms(timeout);
    // SAFETY: `pollfds` is an initialized array of exactly its length; the
    // fds are the capture's ring maps, open for the whole capture.
    let ready = unsafe {
        libc::poll(
            pollfds.as_mut_ptr(),
            pollfds.len() as libc::nfds_t,
            timeout_ms,
        )
    };
    if ready >= 0 {
        return ready > 0;
    }
    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
        // A signal is pending; the next tick's checks observe it sooner
        // than the old full sleep would have allowed.
        return true;
    }
    // Unreachable in practice (the map fd cannot fail while the capture
    // owns it): preserve the old sleep exactly rather than spin or
    // abort the capture on an unexpected error.
    crate::clock::sleep(timeout);
    false
}

/// The discovery ring loss at loop end, read fresh from the producer (M-1).
/// The Engine's copy is the snapshot its last batch took, up to a frame old:
/// loss produced after it was reported as terminal "detach" loss, although
/// the stop gate admits no producer after loop end. The cached copy is the
/// fallback when the read fails, and a fresh read never reports less.
pub(super) fn loop_end_discovery_loss(fresh: Result<u64>, cached: u64) -> u64 {
    fresh.map_or(cached, |fresh| fresh.max(cached))
}

/// Staged DISCOVERY items as the terminal batch's leading records and its
/// malformed count.
pub(super) fn split_staged_discovery(
    items: Vec<crate::events::DiscoveryItem>,
) -> (Vec<p11scope_ebpf_common::DiscoveryRecord>, u64) {
    let mut records = Vec::new();
    let mut malformed = 0u64;
    for item in items {
        match item {
            crate::events::DiscoveryItem::Record(record) => records.push(record),
            crate::events::DiscoveryItem::Malformed => malformed = malformed.saturating_add(1),
        }
    }
    (records, malformed)
}

/// One tick's discovery staging allowance (H5): the drain quantum, bounded
/// by the shared discovery allowance minus what the session already staged
/// and what the Engine still holds. Staging stops instead of over-admitting;
/// excess records stay in the kernel ring with producer-side overflow.
pub(super) fn discovery_stage_quantum(staged_len: usize, engine_held: usize) -> usize {
    crate::discovery::engine::DISCOVERY_HELD_CAP
        .saturating_sub(staged_len)
        .saturating_sub(engine_held)
        .min(crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM)
}

/// Stages one tick's discovery share: pinned quanta from the ring into
/// the session FIFO until the ring runs dry or the shared allowance
/// fills. One [`discovery_stage_quantum`] per round; a round that stages
/// less than its quantum found the ring dry (or the cap) and ends the
/// drain. Rounds
/// strictly consume allowance, so the drain always terminates (at most
/// the allowance in quanta); staging applies nothing, so no round runs
/// discovery work. Returns the tick's staged total.
pub(crate) fn drain_discovery_rounds(
    session: &mut dyn EngineSession,
    engine_held: usize,
) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let quantum = discovery_stage_quantum(session.staged_discovery_len(), engine_held);
        if quantum == 0 {
            break;
        }
        let outcome = session.stage_discovery(quantum, engine_held)?;
        total = total.saturating_add(outcome.staged);
        if outcome.staged < quantum {
            break;
        }
    }
    Ok(total)
}

/// Stages one quiescence poll's discovery items up to the shared allowance.
/// Stops at the cap instead of growing past it; the first unstaged record
/// stays unread in the ring, and the caller stops draining discovery on
/// later polls once `overflow` is set. At the cap the transport positions
/// decide: a proven-empty transport is the exact-N lossless positive and
/// trips nothing, while anything still unread trips `overflow`. Staged
/// malformed items hold credits like staged records until the quiesced
/// batch accounts them.
pub(super) fn stage_quiesced_discovery_items<D>(
    transport: &mut D,
    mut next: impl FnMut(&mut D) -> Option<crate::events::DiscoveryItem>,
    mut transport_empty: impl FnMut(&D) -> bool,
    staged_records: &mut Vec<p11scope_ebpf_common::DiscoveryRecord>,
    staged_malformed: &mut u64,
    cap: usize,
    overflow: &mut bool,
) {
    for _ in 0..crate::discovery::engine::LIVE_DISCOVERY_DRAIN_QUANTUM {
        if staged_records
            .len()
            .saturating_add(*staged_malformed as usize)
            >= cap
        {
            if transport_empty(transport) {
                return;
            }
            *overflow = true;
            return;
        }
        match next(transport) {
            Some(crate::events::DiscoveryItem::Record(record)) => staged_records.push(record),
            Some(crate::events::DiscoveryItem::Malformed) => {
                *staged_malformed = staged_malformed.saturating_add(1);
            }
            None => break,
        }
    }
}

/// The control-latency signal printed on stderr the moment a signalled
/// loop exits, before detach work: the harness timestamps its arrival.
pub(super) fn cancel_marker(signal: Option<libc::c_int>, ticks: u64) -> String {
    format!(
        "p11scope: cancel: loop exited on signal {} after {ticks} ticks",
        signal.unwrap_or(-1)
    )
}

#[derive(Clone, Copy)]
pub(super) enum CancellationPhase {
    Capture,
    Finalization,
}

/// The real main-thread acknowledgement seam. Keep it outlined so an
/// independently owned probe can observe entry even when stderr is blocked.
/// Signal handlers only set atomics; a capture poll calls this once.
#[inline(never)]
pub(super) fn report_capture_cancel(signal: libc::c_int, ticks: u64, phase: CancellationPhase) {
    let marker = match phase {
        CancellationPhase::Capture => cancel_marker(Some(signal), ticks),
        CancellationPhase::Finalization => format!(
            "p11scope: cancel: signal {signal} observed during finalization after {ticks} ticks"
        ),
    };
    let _ = crate::sink::try_stderr_line(&marker);
}

pub(super) fn observe_capture_cancel(
    interrupted: &SignalState,
    cancellation: &CaptureCancellation,
    ticks: u64,
    phase: CancellationPhase,
) {
    if let Some(signal) = cancellation.observe(interrupted.first_signal()) {
        report_capture_cancel(signal, ticks, phase);
    }
}

/// One readiness drain: the single-quantum steps below, re-polled while
/// backlog remains. `may_remain` is live scheduling truth — the line
/// limit reports none, since the terminal drain owns what is still queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct ReadyOutcome {
    pub(crate) malformed: u64,
    pub(crate) repolls: u64,
    pub(crate) budget_exhausted: bool,
    pub(crate) may_remain: bool,
}

pub(crate) struct ReadyBudget {
    pub(super) max_records: usize,
    pub(super) wall: Duration,
    pub(super) start: Instant,
}

impl ReadyBudget {
    pub(super) fn tick() -> Self {
        Self {
            max_records: DRAIN_TICK_MAX_RECORDS,
            wall: DRAIN_TICK_WALL,
            start: crate::clock::now(),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(max_records: usize, wall: Duration) -> Self {
        Self {
            max_records,
            wall,
            start: Instant::now(),
        }
    }

    pub(super) fn exhausted(&self, taken: usize) -> bool {
        taken >= self.max_records || crate::clock::elapsed(&self.start) >= self.wall
    }
}

/// Readiness loop over one-quantum steps: re-poll while backlog remains,
/// yield between quanta for interrupts/duration, stop at the per-tick
/// budget with the backlog flagged. The terminal drain takes exactly one
/// poll — its bound is explicit, and backlog past it is truncation.
/// The first poll always runs, so a tick always makes progress.
pub(super) fn poll_ready(
    terminal: bool,
    budget: &ReadyBudget,
    quantum_records: usize,
    should_yield: &mut impl FnMut() -> bool,
    mut step: impl FnMut() -> Result<(u64, bool)>,
) -> Result<ReadyOutcome> {
    let mut outcome = ReadyOutcome::default();
    let mut taken = 0usize;
    loop {
        let (malformed, may_remain) = step()?;
        outcome.malformed = outcome.malformed.saturating_add(malformed);
        if !may_remain {
            outcome.may_remain = false;
            return Ok(outcome);
        }
        outcome.may_remain = true;
        if terminal {
            return Ok(outcome);
        }
        taken = taken.saturating_add(quantum_records);
        if should_yield() {
            return Ok(outcome);
        }
        if budget.exhausted(taken) {
            outcome.budget_exhausted = true;
            return Ok(outcome);
        }
        outcome.repolls = outcome.repolls.saturating_add(1);
    }
}
