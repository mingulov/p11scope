//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

mod new_program;
mod owned;
mod spawn;
pub(in crate::run) use new_program::ProgramLook;
pub(crate) use owned::OriginalRootExit;
#[cfg(test)]
pub(in crate::run) use owned::settle_owned_child;
pub(in crate::run) use owned::{Owned, observe_fork};

pub(super) const TERM_GRACE: Duration = Duration::from_secs(5);

pub(super) const WAIT_SLICE: Duration = Duration::from_millis(10);

pub(super) const FINAL_KILL_GRACE: Duration = Duration::from_secs(5);

pub(super) static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Owns exactly one fork generation until it is reaped or deliberately handed
/// back still running. The child enters a private session before blocking on
/// the CLOEXEC pre-exec barrier, holding no inherited descriptor but its own
/// handoff pipes and launch file.
pub(crate) struct OwnedChild {
    pub(super) pid: u32,
    pub(super) pin: std::sync::Arc<PidPin>,
    pub(super) generation: NonZeroU64,
    pub(super) release_writer: Option<OwnedFd>,
    pub(super) exec_reader: Option<OwnedFd>,
    pub(super) prepared: Option<PreparedExecutable>,
    /// Whether the launch target exceeded [`MAX_LAUNCH_SNAPSHOT_BYTES`]:
    /// `prepared` is `None` for size declines (as for non-ELF targets),
    /// and the engine names the size decline truthfully instead of the
    /// generic non-ELF reason.
    pub(super) launch_exceeds_snapshot_cap: bool,
    pub(super) released: bool,
    /// `CLOCK_MONOTONIC` instant the barrier release completed (the exec was
    /// confirmed, and its record is older), bounding pre-release attach stamps for the pre-arm
    /// exactness proof. `None` until a proven release, or when the clock
    /// read failed: unboundable, never exact. No attach runs while the
    /// release blocks, so a stamp at or before this instant predates the
    /// release itself.
    pub(super) release_ns: Option<u64>,
    /// The CLOEXEC exec pipe reached EOF with no errno frame and `/proc`
    /// shows the new program (or the child died), so the child has left this
    /// process's pre-exec image and can no longer take a release byte and
    /// start the command late. Only such a child is ever resumed or asked to
    /// stop gracefully, and what `/proc` says of it is about the new program.
    pub(super) exec_confirmed: bool,
    /// What `/proc` showed of the program when the exec was confirmed.
    pub(super) program: Option<ProgramLook>,
    /// What the next looks at its program show, instead of `/proc`.
    #[cfg(test)]
    pub(super) scripted_looks: std::collections::VecDeque<ProgramLook>,
    pub(super) reaped: bool,
    pub(super) reaped_exit_code: Option<i32>,
    /// Whether the reap observed `CLD_KILLED`/`CLD_DUMPED` (a signal
    /// death) rather than `CLD_EXITED` (a voluntary exit): the
    /// flattened `reaped_exit_code` alone cannot tell a voluntary
    /// 200 from a signal death. `None` until reaped.
    pub(super) reaped_signalled: Option<bool>,
    /// Whether the observer's graceful settlement successfully sent
    /// SIGTERM / SIGKILL before the reap: a pre-signal death (the
    /// initial probe's reap, or a reap after a failed send) is never
    /// the observer's kill, however signalled its code.
    pub(super) sent_term: bool,
    pub(super) sent_kill: bool,
    pub(super) handed_off: bool,
    pub(super) interrupt_count: u8,
    pub(super) settlement_deadline: Option<Instant>,
}

impl OwnedChild {
    #[cfg(test)]
    pub(crate) fn spawn(program: OsString, args: Vec<OsString>) -> io::Result<Self> {
        Self::spawn_verbose_as(program, args, false, None)
    }

    /// Spawns with an explicit `--user` selection: `None` keeps the default
    /// (under sudo the invoker, otherwise the observer itself).
    pub(crate) fn spawn_verbose_as(
        program: OsString,
        args: Vec<OsString>,
        verbose: bool,
        user: Option<&OsStr>,
    ) -> io::Result<Self> {
        let identity = ChildIdentity::for_run_selection(user)?;
        // One read: the filtered environment and the removal notice name the
        // same variables, so a concurrent `setenv` cannot split them.
        let variables: Vec<(OsString, OsString)> = crate::env_switches::vars_os().collect();
        Self::spawn_prepared(program, args, verbose, identity, variables)
    }

    /// Test seam: the spawn core with an explicit identity and environment,
    /// so spawn-level tests pin the wiring without touching the process
    /// environment or the account database.
    #[cfg(test)]
    pub(super) fn spawn_for_test(
        program: OsString,
        args: Vec<OsString>,
        identity: ChildIdentity,
        variables: Vec<(OsString, OsString)>,
    ) -> io::Result<Self> {
        Self::spawn_prepared(program, args, false, identity, variables)
    }

    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    pub(crate) fn release_ns(&self) -> Option<u64> {
        self.release_ns
    }

    pub(crate) fn seed_pin(&self) -> std::sync::Arc<PidPin> {
        self.pin.clone()
    }

    pub(crate) fn pin(&self) -> &PidPin {
        &self.pin
    }

    pub(crate) fn generation(&self) -> NonZeroU64 {
        self.generation
    }

    pub(crate) fn prepared_executable(&self) -> Option<&PreparedExecutable> {
        self.prepared.as_ref()
    }

    /// Whether the launch target exceeded the snapshot cap (so `prepared`
    /// is `None` for size, not for kind): the engine names the size
    /// decline truthfully.
    pub(crate) fn launch_exceeds_snapshot_cap(&self) -> bool {
        self.launch_exceeds_snapshot_cap
    }

    #[cfg(test)]
    pub(crate) fn release(&mut self) -> Result<(), ExecHandoffError> {
        self.release_until(Instant::now() + EXEC_HANDOFF_TIMEOUT, || None)
    }

    #[cfg(test)]
    pub(crate) fn release_until(
        &mut self,
        deadline: Instant,
        cancelled: impl FnMut() -> Option<i32>,
    ) -> Result<(), ExecHandoffError> {
        self.release_until_with_pending(deadline, cancelled, || {})
    }

    /// `release_until` for a capture that gets the kernel's record of the exec.
    /// `recorded` says whether it is there; `None`: there will be none.
    pub(crate) fn release_until_recorded(
        &mut self,
        deadline: Instant,
        cancelled: impl FnMut() -> Option<i32>,
        recorded: impl FnMut() -> Option<bool>,
    ) -> Result<(), ExecHandoffError> {
        self.release_and_await(deadline, cancelled, || {}, recorded)
    }

    #[cfg(test)]
    pub(super) fn release_until_with_pending(
        &mut self,
        deadline: Instant,
        cancelled: impl FnMut() -> Option<i32>,
        pending: impl FnMut(),
    ) -> Result<(), ExecHandoffError> {
        self.release_and_await(deadline, cancelled, pending, || None)
    }

    fn release_and_await(
        &mut self,
        deadline: Instant,
        mut cancelled: impl FnMut() -> Option<i32>,
        mut pending: impl FnMut(),
        recorded: impl FnMut() -> Option<bool>,
    ) -> Result<(), ExecHandoffError> {
        if self.released {
            return Ok(());
        }
        let writer = self
            .release_writer
            .take()
            .ok_or_else(|| ExecHandoffError::Io {
                phase: "state",
                source: io::Error::other("release was already attempted without acknowledgement"),
            })?;
        let reader = self
            .exec_reader
            .take()
            .ok_or_else(|| ExecHandoffError::Io {
                phase: "state",
                source: io::Error::other("unreleased child has no exec pipe"),
            })?;
        if let Some(signal) = cancelled() {
            return Err(ExecHandoffError::Cancelled(signal));
        }
        if crate::clock::now() >= deadline {
            return Err(ExecHandoffError::Deadline);
        }
        let old = self.look_at_program()?;
        let byte = 1u8;
        write_release_with(deadline, &mut cancelled, || {
            // SAFETY: writer is live and byte is valid for one-byte write.
            let written =
                unsafe { libc::write(writer.as_raw_fd(), (&byte as *const u8).cast(), 1) };
            if written >= 0 {
                Ok(written as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        })?;
        drop(writer);
        // From here the release byte is the child's to take. A handoff that
        // ends without a confirmed exec kills the child where it stands, so
        // nothing later (a resume included) lets it run the abandoned command.
        // An exec errno frame needs no kill: that child can only _exit(127).
        let awaited = self.await_exec(
            &reader,
            old,
            deadline,
            &mut cancelled,
            &mut pending,
            recorded,
        );
        if let Err(error) = &awaited
            && !self.exec_confirmed
            && !matches!(error, ExecHandoffError::Exec(_))
        {
            self.abandon_unconfirmed_exec();
        }
        awaited
    }

    /// Waits on the exec pipe after the release byte was written: EOF with no
    /// errno frame says that the exec succeeds, and the new program in `/proc`
    /// that it is done. An errno frame is an exec failure.
    pub(super) fn await_exec(
        &mut self,
        reader: &OwnedFd,
        old: ProgramLook,
        deadline: Instant,
        mut cancelled: impl FnMut() -> Option<i32>,
        mut pending: impl FnMut(),
        mut recorded: impl FnMut() -> Option<bool>,
    ) -> Result<(), ExecHandoffError> {
        let mut bytes = [0u8; std::mem::size_of::<i32>()];
        let mut used = 0;
        loop {
            let drained = drain_exec_with(&mut bytes, &mut used, |buffer| {
                // SAFETY: the remaining byte range is writable and reader is live.
                let read = unsafe {
                    libc::read(reader.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len())
                };
                if read >= 0 {
                    Ok(read as usize)
                } else {
                    Err(io::Error::last_os_error())
                }
            })?;
            match drained {
                ExecDrain::Errno(errno) if errno == SCRIPT_IDENTITY_MISMATCH => {
                    return Err(ExecHandoffError::Io {
                        phase: "script identity",
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "the script changed between the observer's check and exec; \
                             refusing to run a file the observer did not check",
                        ),
                    });
                }
                ExecDrain::Errno(errno) => {
                    return Err(ExecHandoffError::Exec(ExecFailure {
                        errno,
                        exit_code: 127,
                    }));
                }
                ExecDrain::EmptyEof => {
                    self.await_new_program(old, deadline, &mut cancelled, &mut recorded)?;
                    if let Some(signal) = cancelled() {
                        return Err(ExecHandoffError::Cancelled(signal));
                    }
                    self.released = true;
                    self.release_ns = crate::attach::monotonic_ns();
                    return Ok(());
                }
                ExecDrain::Pending => pending(),
            }
            let mut pollfds = [
                libc::pollfd {
                    fd: reader.as_raw_fd(),
                    events: libc::POLLIN | libc::POLLHUP,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self
                        .pin
                        .pidfd()
                        .map_err(|source| ExecHandoffError::Io {
                            phase: "pidfd access",
                            source,
                        })?
                        .as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let revents = poll_handoff_with(deadline, &mut cancelled, |timeout_ms| {
                // SAFETY: pollfds is a live two-entry array for this call.
                let polled =
                    unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as _, timeout_ms) };
                if polled >= 0 {
                    Ok([pollfds[0].revents, pollfds[1].revents])
                } else {
                    Err(io::Error::last_os_error())
                }
            })?;
            for (pollfd, revents) in pollfds.iter().zip(revents) {
                if revents & (libc::POLLNVAL | libc::POLLERR) != 0 {
                    return Err(ExecHandoffError::Io {
                        phase: "poll",
                        source: io::Error::other(format!(
                            "descriptor {} reported revents {:#x}",
                            pollfd.fd, revents
                        )),
                    });
                }
            }
        }
    }

    pub(crate) fn revalidate_after_exec(&self) -> io::Result<bool> {
        let Some(prepared) = &self.prepared else {
            return Ok(false);
        };
        if !self.pin.still_the_same() || !prepared.unchanged()? {
            return Ok(false);
        }
        let metadata = std::fs::metadata(format!("/proc/{}/exe", self.pid))?;
        // The program may have started another one in its place since then.
        Ok(
            FileIdentity::of(&metadata) == prepared.identity
                && self.runs_the_confirmed_program()?,
        )
    }

    pub(crate) fn wait_for(
        &mut self,
        duration: Option<Duration>,
        kill_on_timeout: bool,
    ) -> io::Result<ChildOutcome> {
        if self.reaped {
            return Err(io::Error::other("owned child was already reaped"));
        }
        let deadline = duration.and_then(|duration| crate::clock::now().checked_add(duration));
        if self.wait_ready_until(deadline)? {
            return self
                .try_reap_until(deadline)?
                .map(ChildOutcome::Exited)
                .ok_or_else(|| {
                    io::Error::other("pidfd was ready without a reapable child status")
                });
        }
        if !kill_on_timeout {
            return Ok(ChildOutcome::TimedOutRunning);
        }
        self.terminate_and_reap().map(ChildOutcome::Exited)
    }

    pub(crate) fn forward_signal(&mut self, signal: i32) -> io::Result<ForwardAction> {
        self.ensure_active_generation()?;
        if signal == libc::SIGINT {
            self.interrupt_count = self.interrupt_count.saturating_add(1);
            if self.interrupt_count > 1 {
                signal_group(self.pid, libc::SIGKILL)?;
                return Ok(ForwardAction::Escalated);
            }
        }
        signal_group(self.pid, signal)?;
        Ok(ForwardAction::Forwarded)
    }

    pub(crate) fn terminate_and_reap(&mut self) -> io::Result<i32> {
        self.terminate_with_grace(TERM_GRACE)
    }

    pub(super) fn terminate_with_grace(&mut self, grace: Duration) -> io::Result<i32> {
        if self.reaped {
            return Err(io::Error::other("owned child was already reaped"));
        }
        self.begin_settlement(grace.saturating_add(FINAL_KILL_GRACE));
        if !self.exec_confirmed {
            // Still this process's pre-exec fork: resuming it or asking it to
            // stop could let it take a written release byte and run the
            // command. Kill it where it stands.
            return self.kill_and_reap_tail();
        }
        let initial = self.try_reap();
        let active = if matches!(&initial, Ok(None)) {
            Some(self.ensure_active_generation())
        } else {
            None
        };
        let deadline = self.settlement_deadline;
        if let Some(code) =
            initial_settlement_probe_with(initial, active, deadline, || self.try_reap())?
        {
            return Ok(code);
        }
        // Same resume-first as the signal path: a stopped child cannot
        // observe SIGTERM and would burn the grace window into SIGKILL.
        self.resume_if_stopped();
        let term_deadline = self.phase_deadline(grace);
        if let Err(group) = signal_group(self.pid, libc::SIGTERM) {
            if self.wait_ready_until(Some(term_deadline))?
                && let Some(code) = self.try_reap_until(Some(term_deadline))?
            {
                return if self.released {
                    Err(io::Error::other(format!(
                        "owned process-group SIGTERM failed before exact child reap: {group}"
                    )))
                } else {
                    Ok(code)
                };
            }
            if self.released {
                return Err(group);
            }
            return self.kill_and_reap_tail();
        }
        self.sent_term = true;
        if self.wait_ready_until(Some(term_deadline))? {
            return self.try_reap_until(Some(term_deadline))?.ok_or_else(|| {
                io::Error::other("pidfd was ready without a reapable child status after SIGTERM")
            });
        }
        self.kill_and_reap_tail()
    }

    pub(super) fn kill_and_reap_tail(&mut self) -> io::Result<i32> {
        self.begin_settlement(FINAL_KILL_GRACE);
        if let Some(code) = self.try_reap()? {
            return Ok(code);
        }
        let group_error = signal_group(self.pid, libc::SIGKILL).err();
        let direct_error = self.pin.send_signal(libc::SIGKILL).err();
        if group_error.is_none() || direct_error.is_none() {
            self.sent_kill = true;
        }
        if let Some(error) = direct_error {
            if let Some(code) = self.try_reap()? {
                return if self.released
                    && let Some(group) = group_error.as_ref()
                {
                    Err(io::Error::other(format!(
                        "owned process-group SIGKILL failed after exact child exit: {group}"
                    )))
                } else {
                    Ok(code)
                };
            }
            return Err(io::Error::other(format!(
                "direct original-pidfd SIGKILL failed: {error}{}",
                group_error
                    .map(|group| format!("; process-group SIGKILL also failed: {group}"))
                    .unwrap_or_default()
            )));
        }
        if !self.wait_ready_until(self.settlement_deadline)? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original child did not become reapable before the settlement deadline",
            ));
        }
        let code = self
            .try_reap_until(self.settlement_deadline)?
            .ok_or_else(|| {
                io::Error::other("pidfd was ready without a reapable child status after SIGKILL")
            })?;
        if self.released
            && let Some(group) = group_error
        {
            return Err(io::Error::other(format!(
                "owned process-group SIGKILL failed after exact child reap: {group}"
            )));
        }
        Ok(code)
    }

    pub(super) fn reap_after_escalation(&mut self) -> io::Result<i32> {
        self.begin_settlement(FINAL_KILL_GRACE);
        if !self.wait_ready_until(self.settlement_deadline)? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "child reap timeout",
            ));
        }
        self.try_reap_until(self.settlement_deadline)?
            .ok_or_else(|| {
                io::Error::other("pidfd was ready without a reapable child status after escalation")
            })
    }

    pub(crate) fn still_running(&self) -> bool {
        !self.reaped && self.pin.still_the_same()
    }

    /// SIGCONT the owned child through its pidfd, best effort, and only once
    /// its exec is confirmed. A child held in T cannot observe SIGTERM/SIGINT,
    /// so every graceful settle path resumes first; on a running child this
    /// is a no-op, and on an exited child the error is ignored. A pre-exec
    /// child is never resumed: with the release byte written, resuming it
    /// would run the command the handoff abandoned.
    pub(super) fn resume_if_stopped(&self) {
        if self.exec_confirmed {
            let _ = self.pin.send_signal(libc::SIGCONT);
        }
    }

    /// The release byte left this process but no exec was confirmed: the
    /// child may be stopped, descheduled, or about to take the byte. A
    /// pending SIGKILL ends it before it next runs user code, so unless it
    /// had already finished exec'ing, the abandoned command never starts.
    /// Best effort and never a reap: settlement still reaps this exact child
    /// after coordinator cleanup, and kills it again if this did not land.
    pub(super) fn abandon_unconfirmed_exec(&self) {
        let _ = signal_group(self.pid, libc::SIGKILL);
        let _ = self.pin.send_signal(libc::SIGKILL);
    }

    pub(crate) fn is_reaped(&self) -> bool {
        self.reaped
    }

    /// Task 8 uses this only after pause authorization, links, and stop debt
    /// are closed. Drop then intentionally leaves the running process alone.
    pub(crate) fn hand_off_running(&mut self) -> io::Result<u32> {
        if !self.released || !self.still_running() {
            return Err(io::Error::other(
                "only a released, still-running owned child can be handed off",
            ));
        }
        self.handed_off = true;
        Ok(self.pid)
    }

    pub(super) fn begin_settlement(&mut self, budget: Duration) -> Instant {
        *self.settlement_deadline.get_or_insert_with(|| {
            crate::clock::now()
                .checked_add(budget)
                .unwrap_or_else(crate::clock::now)
        })
    }

    pub(super) fn phase_deadline(&self, budget: Duration) -> Instant {
        let phase = crate::clock::now()
            .checked_add(budget)
            .unwrap_or_else(crate::clock::now);
        self.settlement_deadline
            .map_or(phase, |settlement| settlement.min(phase))
    }

    pub(super) fn wait_ready_until(&self, deadline: Option<Instant>) -> io::Result<bool> {
        loop {
            let timeout =
                deadline.map(|deadline| deadline.saturating_duration_since(crate::clock::now()));
            match self.pin.wait_ready(timeout) {
                Ok(true) => return Ok(true),
                Ok(false) => return Ok(false),
                Err(error) if error.raw_os_error() == Some(libc::EINTR) => {
                    if deadline.is_some_and(|deadline| crate::clock::now() >= deadline) {
                        return Ok(false);
                    }
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(super) fn try_reap(&mut self) -> io::Result<Option<i32>> {
        // SAFETY: zeroed siginfo_t is the documented waitid output buffer.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let pidfd = self.pin.pidfd()?;
        // SAFETY: P_PIDFD identifies the retained original child descriptor;
        // WNOHANG makes this an exact nonblocking reap attempt.
        if unsafe {
            crate::process::child::waitid(
                libc::P_PIDFD,
                pidfd.as_raw_fd() as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: waitid initialized the CLD_* siginfo union fields when si_pid is nonzero.
        let pid = unsafe { info.si_pid() };
        if pid == 0 {
            return Ok(None);
        }
        let status = unsafe { info.si_status() };
        let (code, signalled) = match info.si_code {
            libc::CLD_EXITED => (status, false),
            libc::CLD_KILLED | libc::CLD_DUMPED => (128 + status, true),
            other => {
                return Err(io::Error::other(format!(
                    "unexpected waitid child status code {other}"
                )));
            }
        };
        self.reaped = true;
        self.reaped_exit_code = Some(code);
        self.reaped_signalled = Some(signalled);
        Ok(Some(code))
    }

    pub(super) fn try_reap_until(&mut self, deadline: Option<Instant>) -> io::Result<Option<i32>> {
        retry_reap_with(deadline, || self.try_reap())
    }

    pub(super) fn ensure_active_generation(&self) -> io::Result<()> {
        if self.reaped || !self.pin.still_the_same() {
            Err(io::Error::other(
                "owned child generation is no longer active",
            ))
        } else {
            Ok(())
        }
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.reaped || self.handed_off {
            return;
        }
        // Closing an unreleased barrier makes the child exit 127. If it does
        // not, a pre-exec child is killed where it stands and the exact fork
        // child is reaped; a released command is detached alive below.
        self.release_writer.take();
        self.exec_reader.take();
        if self.try_reap().ok().flatten().is_some() {
            return;
        }
        if self.exec_confirmed {
            // A released command outlives its observer: resume a child the
            // pause holds stopped and detach without killing or reaping.
            // Structured paths settle or hand off explicitly; this is the
            // panic path, where the process is exiting and init adopts the
            // survivor. The pre-exec child below never ran the command.
            self.resume_if_stopped();
            return;
        }
        self.begin_settlement(FINAL_KILL_GRACE);
        let _ = signal_group(self.pid, libc::SIGKILL);
        let _ = self.pin.send_signal(libc::SIGKILL);
        if self
            .wait_ready_until(self.settlement_deadline)
            .unwrap_or(false)
        {
            let _ = self.try_reap_until(self.settlement_deadline);
        }
    }
}

pub(super) fn allocate_generation() -> io::Result<NonZeroU64> {
    let generation = NEXT_GENERATION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1).filter(|next| *next != 0)
        })
        .map_err(|_| io::Error::other("owned pause generation space exhausted"))?;
    NonZeroU64::new(generation)
        .ok_or_else(|| io::Error::other("owned pause generation must be nonzero"))
}

pub(super) fn pipe_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    // SAFETY: fds points to two writable integers; pipe2 initializes both.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful pipe2 returned two distinct owned descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

pub(super) fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    // SAFETY: F_GETFL reads flags for the live descriptor.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: F_SETFL updates only status flags and preserves every existing flag.
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) unsafe fn child_exec_failure_errno(fd: i32, errno: i32) -> ! {
    let errno = errno.to_ne_bytes();
    // SAFETY: this child-only error path writes one fixed stack buffer then exits.
    unsafe {
        let mut written = 0;
        while written < errno.len() {
            let result = libc::write(fd, errno[written..].as_ptr().cast(), errno.len() - written);
            if result > 0 {
                written += result as usize;
                continue;
            }
            if result < 0 && *libc::__errno_location() == libc::EINTR {
                continue;
            }
            break;
        }
        // A forked child before exec: only raw async-signal-safe calls here.
        #[allow(clippy::disallowed_methods)]
        libc::_exit(127);
    }
}

pub(super) fn kill_and_reap_fork_child(pid: u32) -> io::Result<()> {
    // The exact fork child is still unreaped, so its numeric PID cannot have
    // been reused. This is intentionally not a general signal fallback.
    crate::process::child::kill(pid as libc::pid_t, libc::SIGKILL);
    reap_fork_child(pid, crate::clock::now() + FINAL_KILL_GRACE)
}

pub(super) fn reap_fork_child(pid: u32, deadline: Instant) -> io::Result<()> {
    crate::process::child::poll_until(deadline, Duration::from_millis(1), || {
        // SAFETY: this process is the parent of the exact unreaped fork child.
        let waited = unsafe {
            crate::process::child::waitpid(pid as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG)
        };
        if waited == pid as libc::pid_t {
            return Some(Ok(()));
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Some(Err(error));
            }
        }
        None
    })
    .unwrap_or_else(|| {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "original fork child cleanup deadline expired",
        ))
    })
}

pub(super) fn signal_group(pid: u32, signal: i32) -> io::Result<()> {
    // SAFETY: the child called setsid before its barrier, so -pid selects only
    // the process group owned by this child lifecycle.
    if crate::process::child::kill(-(pid as libc::pid_t), signal) == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
