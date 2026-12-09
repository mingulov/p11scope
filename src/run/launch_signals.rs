//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

/// All three operator stop signals end a capture the same clean way. SIGTERM
/// is what a supervisor (systemd, a container runtime, `timeout`) sends,
/// SIGHUP is what a closed terminal or a dropped ssh session sends, and
/// every default disposition here would kill the process mid-write. SIGINT
/// and SIGTERM are always caught; SIGHUP is installed only over the default
/// disposition (see `install_stop_flag`), so an inherited ignore survives.
pub(super) const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

/// Installs handlers that only ever update atomic signal state — no allocation,
/// no I/O, no locks, and no child signaling or cleanup. Every capture loop
/// polls this state cooperatively, the same way it polls `--duration`
/// elapsing, so Ctrl-C, SIGTERM, or a hangup ends a capture the same clean
/// way: stop polling, print the final frame, write `-o` if given — never
/// torn down mid-write.
///
/// A stop flag that only a [`SignalState`] can mint: the field is
/// private to this module, so production code outside `run.rs` cannot
/// fabricate one, and inside `run.rs` the constructor below is the
/// only production minter (pinned by count). Sinks and the engine
/// take this instead of a bare flag, so passing a fresh decoy flag
/// does not compile. Copies share provenance: every copy traces to
/// the single mint, which is what the count pins.
#[derive(Clone)]
pub(crate) struct StopToken(pub(super) Arc<AtomicBool>);

impl StopToken {
    /// The live stop predicate: sinks consult this on every flush
    /// instead of holding an unwrapped flag, so a construct-time
    /// snapshot of the shared flag is not expressible — the only
    /// value a sink can consult is the minted token itself.
    pub(crate) fn is_stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Unwraps the shared flag for the discovery engine, the sole
    /// production consumer: the engine's cancel threads through its
    /// scan helpers as a borrowed flag, which a token cannot name.
    /// Nothing else unwraps a token (pinned by count in the engine
    /// tests); sinks hold the token and consult [`StopToken::is_stopped`].
    pub(crate) fn into_inner(self) -> Arc<AtomicBool> {
        self.0
    }

    /// Test-only shared handle: engine tests drive the same flag the
    /// engine watches (e.g. also handing it to a preflight change).
    #[cfg(test)]
    pub(crate) fn clone_inner(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.0)
    }
}

/// Test-only minter: a real [`SignalState`], observed iff asked, so
/// other modules' tests drive tokens through the real machinery
/// instead of fabricating flags (which they cannot do).
#[cfg(test)]
pub(crate) fn mint_test_stop_token(observed: bool) -> StopToken {
    let state = SignalState::new();
    if observed {
        state.observe(libc::SIGINT);
    }
    state.stop_token()
}

/// Test-only observation handle for a minted token: the real
/// [`SignalState`] behind it, so seam tests construct first and
/// observe afterwards, proving later observations reach the sink —
/// a construct-time snapshot would fail them.
#[cfg(test)]
pub(crate) struct TestStopHandle {
    pub(super) state: Arc<SignalState>,
}

/// Test-only minter with a retained observation handle: the state
/// behind the token stays alive for a later real `observe`.
#[cfg(test)]
pub(crate) fn mint_observable_test_stop() -> (StopToken, TestStopHandle) {
    let state = Arc::new(SignalState::new());
    let token = state.stop_token();
    (token, TestStopHandle { state })
}

#[cfg(test)]
impl TestStopHandle {
    pub(crate) fn observe_sigint(&self) {
        self.state.observe(libc::SIGINT);
    }
}

/// `signal_hook::low_level::register` is used instead of a hand-rolled
/// `libc::signal` handler: the callback is the signal-safe minimum, while the
/// capture loop retains the first identity and counts repeated Ctrl-C.
/// The sink watches the same observation through `cancel_flag`, so a
/// slow-stdout flush sheds promptly instead of waiting out its budget.
pub(super) struct SignalState {
    pub(super) state: AtomicU64,
    pub(super) cancel: Arc<AtomicBool>,
    /// CLOCK_MONOTONIC ns of the last counted SIGINT delivery; 0 = none.
    pub(super) last_sigint_ns: AtomicU64,
}

impl SignalState {
    pub(super) fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            cancel: Arc::new(AtomicBool::new(false)),
            last_sigint_ns: AtomicU64::new(0),
        }
    }

    /// The flag the stdout sink watches: set on the first observed stop
    /// signal, alongside the identity above. Signal-safe to share; the
    /// sink only loads it.
    pub(super) fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    /// Mints the stop token handed to sinks and the engine. The only
    /// production minter (pinned by count with the type above).
    pub(crate) fn stop_token(&self) -> StopToken {
        StopToken(Arc::clone(&self.cancel))
    }

    /// A delivery with no timestamp: always a distinct stop request.
    #[cfg(test)]
    pub(super) fn observe(&self, signal: libc::c_int) {
        self.observe_delivery(signal, None);
    }

    /// One real delivery, stamped with CLOCK_MONOTONIC ns by the handler
    /// (`None` when the clock is unreadable, or in tests: always distinct).
    /// A SIGINT within [`DUPLICATE_STOP_WINDOW`] of the last counted one is
    /// the same stop request delivered twice and is not counted again, so it
    /// cannot escalate to the second-Ctrl-C force stop. Signal-safe: atomics
    /// only; the compare-exchange keeps two handlers racing on two threads
    /// from both counting.
    pub(super) fn observe_delivery(&self, signal: libc::c_int, at_ns: Option<u64>) {
        self.cancel.store(true, Ordering::SeqCst);
        if signal == libc::SIGINT
            && let Some(now) = at_ns
        {
            let now = now.max(1);
            let window = DUPLICATE_STOP_WINDOW.as_nanos() as u64;
            match self
                .last_sigint_ns
                .compare_exchange(0, now, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => {}
                Err(last) if now.saturating_sub(last) < window => {
                    // Same identity bookkeeping as any delivery, no count.
                    self.record_first(signal);
                    return;
                }
                Err(_) => self.last_sigint_ns.store(now, Ordering::SeqCst),
            }
        }
        let _ = self
            .state
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
                let first = state & 0xff;
                let count = (state >> 8) & 3;
                let first = if first == 0 { signal as u64 } else { first };
                let count = if signal == libc::SIGINT {
                    count.saturating_add(1).min(2)
                } else {
                    count
                };
                Some((state & HANDOFF_CLAIMED) | first | (count << 8))
            });
    }

    /// Records `signal` as the first identity if none is recorded yet.
    pub(super) fn record_first(&self, signal: libc::c_int) {
        let _ = self
            .state
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
                (state & 0xff == 0).then_some(state | signal as u64)
            });
    }

    pub(super) fn first_signal(&self) -> Option<libc::c_int> {
        match self.state.load(Ordering::SeqCst) & 0xff {
            0 => None,
            signal => Some(signal as libc::c_int),
        }
    }

    pub(super) fn sigint_deliveries(&self) -> u8 {
        ((self.state.load(Ordering::SeqCst) >> 8) & 3) as u8
    }

    /// A second Ctrl-C was delivered: blocking waits (link detach,
    /// child settlement) abandon instead of waiting them out. Only
    /// SIGINT counts — a second SIGTERM never escalates — and an
    /// immediate duplicate delivery is one stop request (see
    /// `observe_delivery`), so it cannot trip this. Every abandon
    /// check reads this one threshold.
    pub(super) fn second_sigint_seen(&self) -> bool {
        self.sigint_deliveries() >= 2
    }

    pub(super) fn interrupted(&self) -> bool {
        self.first_signal().is_some()
    }

    /// Atomically claims the clean-duration handoff boundary. A signal
    /// observed before this CAS wins; a signal observed after it is after the
    /// child has been authorized for handoff.
    pub(super) fn claim_handoff(&self) -> bool {
        self.state
            .compare_exchange(0, HANDOFF_CLAIMED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

pub(super) const HANDOFF_CLAIMED: u64 = 1 << 10;

/// Two deliveries of SIGINT this close together are one stop request: a
/// relay that signals both the process and its group (GNU `timeout` without
/// `--foreground`) delivers twice within microseconds, while a person's
/// second Ctrl-C takes far longer.
pub(super) const DUPLICATE_STOP_WINDOW: Duration = Duration::from_millis(100);

/// Reads one signal's current disposition without changing it. A null new
/// action makes `sigaction` report only. An unreadable disposition (an
/// invalid signal, which the callers never pass) reports as the default,
/// which is the install-everything direction.
pub(crate) fn current_disposition(signal: libc::c_int) -> libc::sighandler_t {
    // SAFETY: zeroed sigaction is the documented output buffer, and a null
    // new action reads the current disposition without installing.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    let read = unsafe { libc::sigaction(signal, std::ptr::null(), &mut current) };
    if read != 0 {
        return libc::SIG_DFL;
    }
    current.sa_sigaction
}

/// Whether the hangup handler is installed over SIGHUP's observed
/// disposition. After `execve` only `SIG_DFL` and `SIG_IGN` can be
/// inherited; an inherited ignore (`nohup p11scope ...`) is preserved so
/// the capture keeps running after logout, and anything else — the default
/// in practice — takes the handler. A pure function so the decision is
/// directly unit-testable without sending a real hangup.
pub(crate) fn should_install_hangup_handler(disposition: libc::sighandler_t) -> bool {
    disposition != libc::SIG_IGN
}

/// The signal dispositions p11scope itself inherited, captured in `main`
/// before any handler is installed. The owned command restores exactly
/// these for every signal the observer changes, so the observed program
/// behaves as if started directly: an ignore (`nohup`, a backgrounded
/// non-interactive shell) stays ignored, a default stays default. SIGPIPE
/// is not captured — the Rust runtime overwrote the original before `main`
/// — and always resets to the default in the child, matching
/// `std::process::Command`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct StartupSignalDispositions {
    pub(super) int_ignored: bool,
    pub(super) term_ignored: bool,
    pub(super) hup_ignored: bool,
}

impl StartupSignalDispositions {
    pub(super) fn all_default() -> Self {
        Self {
            int_ignored: false,
            term_ignored: false,
            hup_ignored: false,
        }
    }

    pub(super) fn ignored(&self, signal: libc::c_int) -> bool {
        match signal {
            libc::SIGINT => self.int_ignored,
            libc::SIGTERM => self.term_ignored,
            libc::SIGHUP => self.hup_ignored,
            _ => false,
        }
    }
}

/// Bit-packed startup dispositions: bit 0 is set once captured, bits 1-3
/// record SIGINT/SIGTERM/SIGHUP ignored. An atomic so the pre-fork read in
/// `OwnedChild::spawn` takes no lock.
pub(super) static STARTUP_SIGNAL_DISPOSITIONS: AtomicU8 = AtomicU8::new(0);

pub(super) const STARTUP_CAPTURED: u8 = 1 << 0;

pub(super) const STARTUP_INT_IGNORED: u8 = 1 << 1;

pub(super) const STARTUP_TERM_IGNORED: u8 = 1 << 2;

pub(super) const STARTUP_HUP_IGNORED: u8 = 1 << 3;

/// Captures the dispositions p11scope itself inherited, for the owned
/// command to restore. Called once by `main` before any handler installs.
/// Anything but `SIG_IGN` reads as the default: after `execve` only the
/// two exist, and a caught disposition here would mean a late call, in
/// which case the child must still drop the handler.
pub fn capture_startup_signal_dispositions() {
    let mut packed = STARTUP_CAPTURED;
    if current_disposition(libc::SIGINT) == libc::SIG_IGN {
        packed |= STARTUP_INT_IGNORED;
    }
    if current_disposition(libc::SIGTERM) == libc::SIG_IGN {
        packed |= STARTUP_TERM_IGNORED;
    }
    if current_disposition(libc::SIGHUP) == libc::SIG_IGN {
        packed |= STARTUP_HUP_IGNORED;
    }
    STARTUP_SIGNAL_DISPOSITIONS.store(packed, Ordering::SeqCst);
}

/// The startup dispositions to restore in the fork child: the captured
/// inheritance, or all-default when the embedder never captured (library
/// use without `main` keeps the historical reset-to-default behavior).
pub(super) fn startup_dispositions_for_child() -> StartupSignalDispositions {
    let packed = STARTUP_SIGNAL_DISPOSITIONS.load(Ordering::SeqCst);
    if packed & STARTUP_CAPTURED == 0 {
        return StartupSignalDispositions::all_default();
    }
    StartupSignalDispositions {
        int_ignored: packed & STARTUP_INT_IGNORED != 0,
        term_ignored: packed & STARTUP_TERM_IGNORED != 0,
        hup_ignored: packed & STARTUP_HUP_IGNORED != 0,
    }
}

#[cfg(test)]
pub(super) fn clear_startup_signal_dispositions_for_test() {
    STARTUP_SIGNAL_DISPOSITIONS.store(0, Ordering::SeqCst);
}

/// Registers one stop-signal handler, failing startup with a named
/// error — never a silent drop, which would leave that signal killing
/// the run with no report. Shared by the capture install below and
/// inventory's `StopFlag::install_for`, so the fail-loudly guard
/// exists once and the install-failure test kills mutants here for
/// both paths. The callback must be async-signal-safe (atomic
/// operations, `clock_gettime`, `_exit` only); each caller says what
/// its own callback does.
pub(crate) fn register_stop_handler(
    signal: libc::c_int,
    handler: impl Fn() + Send + Sync + 'static,
) -> Result<signal_hook::SigId> {
    // SAFETY: every caller passes an async-signal-safe callback (see
    // above); `register` itself only installs it.
    unsafe { signal_hook::low_level::register(signal, handler) }
        .with_context(|| format!("installing handler for signal {signal}"))
}

pub(super) fn install_stop_flag() -> Result<Arc<SignalState>> {
    // Plain assert, not debug-only: release-mode unit tests must keep
    // the guard too. Still test-only via the gate below.
    #[cfg(test)]
    assert!(
        SIGNAL_TEST_HOLDING.with(|held| held.get()),
        "install_stop_flag in tests must hold ActualSignalTestGuard (see the site table)",
    );
    install_stop_flag_for(&STOP_SIGNALS)
}

/// Install the stop handlers for each of `signals` (an ignored SIGHUP
/// is left alone). The list is a parameter so the failure path is
/// testable, like inventory's `install_for`.
pub(super) fn install_stop_flag_for(signals: &[libc::c_int]) -> Result<Arc<SignalState>> {
    let state = Arc::new(SignalState::new());
    for signal in signals.iter().copied() {
        if signal == libc::SIGHUP && !should_install_hangup_handler(current_disposition(signal)) {
            continue;
        }
        // A hangup is recorded as SIGTERM: the same stop path, the same
        // forwarded signal, the same outcome and exit status.
        let recorded = if signal == libc::SIGHUP {
            libc::SIGTERM
        } else {
            signal
        };
        let observed = Arc::clone(&state);
        // The callback performs only atomic operations and
        // `clock_gettime`, which is async-signal-safe.
        register_stop_handler(signal, move || {
            observed.observe_delivery(recorded, crate::attach::monotonic_ns())
        })?;
    }
    Ok(state)
}

/// Whether a capture loop should stop this tick: interrupted (Ctrl-C,
/// SIGTERM, or a hangup, which is recorded as SIGTERM) or `--duration`
/// elapsed. A pure function so the stop path is directly testable without
/// sending a real signal — set the state, confirm this returns `true`
/// regardless of `elapsed`/`duration`.
pub(super) fn should_stop(
    interrupted: &SignalState,
    elapsed: Duration,
    duration: Option<Duration>,
) -> bool {
    interrupted.interrupted() || duration.is_some_and(|d| elapsed >= d)
}

/// The slow `capture` startup stages before attach. The stop flag is
/// installed before the first one and each stage checks it: a signal
/// in any of them ends startup with the named error (exit 1), never
/// the default disposition's silent 130/143.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StartupStage {
    Policy,
    Pidns,
    NamedView,
    HostProbe,
    UretprobePreflight,
    Discovery,
}
