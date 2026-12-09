//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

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
    /// `CLOCK_MONOTONIC` instant the barrier release completed (exec EOF
    /// observed), bounding pre-release attach stamps for the pre-arm
    /// exactness proof. `None` until a proven release, or when the clock
    /// read failed: unboundable, never exact. No attach runs while the
    /// release blocks, so a stamp at or before this instant predates the
    /// child's first free userspace.
    pub(super) release_ns: Option<u64>,
    /// The CLOEXEC exec pipe reached EOF with no errno frame, so the child
    /// has left this process's pre-exec image (it exec'd, or it died) and can
    /// no longer take a release byte and start the command late. Only such a
    /// child is ever resumed or asked to stop gracefully.
    pub(super) exec_confirmed: bool,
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
        let variables: Vec<(OsString, OsString)> = std::env::vars_os().collect();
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

    pub(super) fn spawn_prepared(
        program: OsString,
        args: Vec<OsString>,
        verbose: bool,
        identity: ChildIdentity,
        variables: Vec<(OsString, OsString)>,
    ) -> io::Result<Self> {
        let resolved = resolve_program(&program)?;
        let launch_file = File::open(&resolved)?;
        let (launch_kind, opened_identity) = classify_launch_file(&launch_file)?;
        // A script runs by path — the kernel resolves its `#!`, which a
        // descriptor path cannot carry — so the child re-verifies the
        // path still names this opened file after the barrier hold.
        let script_exec: Option<(CString, FileIdentity)> = if launch_kind == LaunchKind::Script {
            let path = CString::new(resolved.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "script path contains NUL")
            })?;
            Some((path, opened_identity))
        } else {
            None
        };
        let prepared = PreparedExecutable::resolve(resolved.as_os_str())
            .ok()
            .flatten();
        let program = CString::new(program.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "program contains NUL"))?;
        let args: Vec<CString> = std::iter::once(program.clone())
            .chain(
                args.into_iter()
                    .map(|arg| {
                        CString::new(arg.as_bytes()).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "argument contains NUL")
                        })
                    })
                    .collect::<io::Result<Vec<_>>>()?,
            )
            .collect();
        let argv: Vec<*const libc::c_char> = args
            .iter()
            .map(|arg| arg.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        let mut environment = child_environment(variables.iter().cloned())?;
        if let Some(drop) = identity.restored() {
            strip_drop_mail(&mut environment);
            strip_drop_xdg_runtime_dir(&mut environment);
            apply_env_overrides(&mut environment, &drop_env_overrides(drop))?;
        }
        // M10 (CLI-1): the removal notice is a -v detail, like the identity
        // notices below; without -v the spawn stays quiet.
        if let Some(notice) = verbose_removal_notice(verbose, variables.iter().cloned()) {
            emit_capture_diagnostic(&notice);
        }
        let envp: Vec<*const libc::c_char> = environment
            .iter()
            .map(|entry| entry.as_ptr())
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        let launch_proc_path = CString::new(format!("/proc/self/fd/{}", launch_file.as_raw_fd()))
            .expect("a decimal file descriptor path cannot contain NUL");
        let (release_reader, release_writer) = pipe_pair()?;
        let (exec_reader, exec_writer) = pipe_pair()?;
        set_nonblocking(&exec_reader)?;
        // Allocate before fork so exhaustion cannot create an unguarded child.
        let generation = allocate_generation()?;
        // SAFETY: an all-zero sigaction is SIG_DFL with an empty mask and no
        // flags; prepared here so the child only passes it to sigaction.
        let default_action: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: as above, but naming SIG_IGN; prepared here for the same
        // reason, so restoring an inherited ignore stays signal-safe.
        let mut ignore_action: libc::sigaction = unsafe { std::mem::zeroed() };
        ignore_action.sa_sigaction = libc::SIG_IGN;
        // Read before the fork: the child takes no locks.
        let startup = startup_dispositions_for_child();
        #[cfg(test)]
        // SAFETY: getpid has no preconditions.
        let test_parent = unsafe { libc::getpid() };
        #[cfg(test)]
        let test_parent_death = TEST_PARENT_DEATH_SIGNAL.with(std::cell::Cell::get);
        // The `-v` identity line, after every fallible setup step: it names a
        // child that is actually about to be forked, and only on an
        // account-drop path. The non-drop path stays silent.
        if verbose {
            let command = OsStr::from_bytes(program.to_bytes());
            if let Some(drop) = identity.sudo_drop.as_ref() {
                emit_capture_diagnostic(&sudo_drop_notice(command, &drop.user, identity.uid));
            } else if let Some(run_as) = identity.run_as.as_ref() {
                emit_capture_diagnostic(&run_as_notice(command, &run_as.user, identity.uid));
            }
        }

        // SAFETY: all allocations and C strings were prepared above. The child
        // executes only async-signal-safe syscalls before exec/_exit.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            unsafe {
                // Production: arm the resume guarantee before anything a
                // test or the pause can observe (setsid marks the child as
                // ready to stop), so a child stopped at any point already
                // resumes when the observer dies.
                if let Err(errno) = arm_parent_death_continue() {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                }
                // Test builds: after the production arm, so the SIGKILL
                // arm wins unless the spawn opted out of it.
                #[cfg(test)]
                if test_parent_death && let Err(errno) = die_with_test_parent(test_parent) {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                }
                // The observer's stop handlers belong to the observer, and the
                // command inherits exactly what the observer inherited:
                // restore the startup dispositions captured in `main`, so
                // until it execs this child neither runs a handler nor
                // swallows a stop signal meant to end it. SIGPIPE always
                // resets to the default: the runtime ignored it before
                // `main`, and the default matches `std::process::Command`.
                // Applied before setsid, so a session leader has already
                // settled them; exec resets caught signals anyway.
                for signal in STOP_SIGNALS {
                    let action = if startup.ignored(signal) {
                        &ignore_action
                    } else {
                        &default_action
                    };
                    if libc::sigaction(signal, action, std::ptr::null_mut()) != 0 {
                        child_exec_failure_errno(exec_writer.as_raw_fd(), last_errno());
                    }
                }
                if libc::sigaction(libc::SIGPIPE, &default_action, std::ptr::null_mut()) != 0 {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), last_errno());
                }
                // Before setsid and before anything can block: keep only
                // stdio, this child's two pipe ends and the launch file
                // (this also drops the parent's ends of both pipes). A
                // session leader has closed everything else, so a stop sent
                // once the child leads its session cannot freeze inherited
                // descriptors in it. After the dispositions above, so the
                // inherited window for observer handlers is unchanged.
                if let Err(errno) = close_inherited_descriptors(
                    [
                        release_reader.as_raw_fd(),
                        exec_writer.as_raw_fd(),
                        launch_file.as_raw_fd(),
                    ],
                    true,
                ) {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                }
                if libc::setsid() < 0 {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), last_errno());
                }
                if let Err(errno) = harden_owned_child(&identity) {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                }
                // Again after the identity change, which clears it when the
                // credentials change: production first, then the test arm.
                if let Err(errno) = arm_parent_death_continue() {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                }
                #[cfg(test)]
                if test_parent_death && let Err(errno) = die_with_test_parent(test_parent) {
                    child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                }
                let mut byte = 0u8;
                loop {
                    let read =
                        libc::read(release_reader.as_raw_fd(), (&mut byte as *mut u8).cast(), 1);
                    if read == 1 {
                        break;
                    }
                    if read == 0 {
                        libc::_exit(127);
                    }
                    let errno = last_errno();
                    if errno != libc::EINTR {
                        child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                    }
                }
                if let Some((script_path, opened)) = script_exec.as_ref() {
                    // A script runs by path so the kernel resolves its
                    // `#!` exactly as a direct launch would; the path must
                    // still name the opened file after the barrier hold.
                    if let Some(errno) = launch_path_check(script_path, *opened) {
                        child_exec_failure_errno(exec_writer.as_raw_fd(), errno);
                    }
                    libc::execve(script_path.as_ptr(), argv.as_ptr(), envp.as_ptr());
                } else {
                    libc::execve(launch_proc_path.as_ptr(), argv.as_ptr(), envp.as_ptr());
                }
                child_exec_failure_errno(exec_writer.as_raw_fd(), last_errno());
            }
        }

        #[cfg(test)]
        run_after_fork_hook();
        drop(release_reader);
        drop(exec_writer);
        let pid = pid as u32;
        let pin = match PidPin::open(pid).and_then(|pin| pin.probe_signal_authority().map(|_| pin))
        {
            Ok(pin) => pin,
            Err(error) => {
                drop(release_writer);
                drop(exec_reader);
                // The unreaped fork child cannot be numerically reused. This
                // cleanup is the only path before an original pidfd exists.
                let cleanup = kill_and_reap_fork_child(pid);
                return Err(match cleanup {
                    Ok(()) => io::Error::other(error),
                    Err(cleanup) => io::Error::other(format!(
                        "{error}; cleaning up the original fork child also failed: {cleanup}"
                    )),
                });
            }
        };
        Ok(Self {
            pid,
            pin: std::sync::Arc::new(pin),
            generation,
            release_writer: Some(release_writer),
            exec_reader: Some(exec_reader),
            prepared,
            // TODO(P2): the architecture packet owns the bounded resolve
            // (header + program-table + interpreter reads); until it lands,
            // size declines fall back to ordinary live discovery with a
            // truthful PARTIAL reason in the engine. The interpreter-size
            // decline stays with P2's bounded read; only the target size
            // is named here.
            launch_exceeds_snapshot_cap: opened_identity.size > MAX_LAUNCH_SNAPSHOT_BYTES,
            released: false,
            release_ns: None,
            exec_confirmed: false,
            reaped: false,
            reaped_exit_code: None,
            reaped_signalled: None,
            sent_term: false,
            sent_kill: false,
            handed_off: false,
            interrupt_count: 0,
            settlement_deadline: None,
        })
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

    pub(crate) fn release_until(
        &mut self,
        deadline: Instant,
        cancelled: impl FnMut() -> Option<i32>,
    ) -> Result<(), ExecHandoffError> {
        self.release_until_with_pending(deadline, cancelled, || {})
    }

    pub(super) fn release_until_with_pending(
        &mut self,
        deadline: Instant,
        mut cancelled: impl FnMut() -> Option<i32>,
        mut pending: impl FnMut(),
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
        if Instant::now() >= deadline {
            return Err(ExecHandoffError::Deadline);
        }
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
        let awaited = self.await_exec(&reader, deadline, &mut cancelled, &mut pending);
        if let Err(error) = &awaited
            && !self.exec_confirmed
            && !matches!(error, ExecHandoffError::Exec(_))
        {
            self.abandon_unconfirmed_exec();
        }
        awaited
    }

    /// Waits on the exec pipe after the release byte was written: EOF with no
    /// errno frame confirms the exec, and an errno frame is an exec failure.
    pub(super) fn await_exec(
        &mut self,
        reader: &OwnedFd,
        deadline: Instant,
        mut cancelled: impl FnMut() -> Option<i32>,
        mut pending: impl FnMut(),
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
                    self.exec_confirmed = true;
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
        Ok(FileIdentity::of(&metadata) == prepared.identity)
    }

    pub(crate) fn wait_for(
        &mut self,
        duration: Option<Duration>,
        kill_on_timeout: bool,
    ) -> io::Result<ChildOutcome> {
        if self.reaped {
            return Err(io::Error::other("owned child was already reaped"));
        }
        let deadline = duration.and_then(|duration| Instant::now().checked_add(duration));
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
            Instant::now()
                .checked_add(budget)
                .unwrap_or_else(Instant::now)
        })
    }

    pub(super) fn phase_deadline(&self, budget: Duration) -> Instant {
        let phase = Instant::now()
            .checked_add(budget)
            .unwrap_or_else(Instant::now);
        self.settlement_deadline
            .map_or(phase, |settlement| settlement.min(phase))
    }

    pub(super) fn wait_ready_until(&self, deadline: Option<Instant>) -> io::Result<bool> {
        loop {
            let timeout =
                deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));
            match self.pin.wait_ready(timeout) {
                Ok(true) => return Ok(true),
                Ok(false) => return Ok(false),
                Err(error) if error.raw_os_error() == Some(libc::EINTR) => {
                    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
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
            libc::waitid(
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
        libc::_exit(127);
    }
}

pub(super) fn kill_and_reap_fork_child(pid: u32) -> io::Result<()> {
    // The exact fork child is still unreaped, so its numeric PID cannot have
    // been reused. This is intentionally not a general signal fallback.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    reap_fork_child(pid, Instant::now() + FINAL_KILL_GRACE)
}

pub(super) fn reap_fork_child(pid: u32, deadline: Instant) -> io::Result<()> {
    loop {
        // SAFETY: this process is the parent of the exact unreaped fork child.
        let waited =
            unsafe { libc::waitpid(pid as libc::pid_t, std::ptr::null_mut(), libc::WNOHANG) };
        if waited == pid as libc::pid_t {
            return Ok(());
        }
        if waited < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error);
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "original fork child cleanup deadline expired",
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(super) fn signal_group(pid: u32, signal: i32) -> io::Result<()> {
    // SAFETY: the child called setsid before its barrier, so -pid selects only
    // the process group owned by this child lifecycle.
    if unsafe { libc::kill(-(pid as libc::pid_t), signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The owned child and the coordinator that protects its live windows, plus
/// the settled child disposition the final evidence reports. Crate-private:
/// nothing here is reachable from outside the library.
pub(super) struct Owned {
    pub(super) child: Option<OwnedChild>,
    pub(super) pending_handoff: Option<OwnedChild>,
    pub(super) coordinator: PauseCoordinator,
    pub(super) policy: cli::PausePolicy,
    pub(super) kill_on_timeout: bool,
    pub(super) pid: u32,
    pub(super) exit_code: Option<i32>,
    pub(super) requested_kill: bool,
    pub(super) still_running: bool,
    /// Settlement failed after capture: the child's final disposition is
    /// unknown. The terminal still seals the report (with
    /// `child_still_running` absent and a named gap) instead of
    /// suppressing it; the run returns the settlement error to exit
    /// nonzero.
    pub(super) settlement_unknown: bool,
    /// The terminal handoff note the settlement returned when it
    /// committed a handoff: the terminal path prints it once, so the
    /// operator reads the true reason, never a reworded guess.
    pub(super) handoff_note: Option<String>,
    /// A capture error ended the run and its live child was handed back:
    /// the observer failed, so the run exits 1 even though the child
    /// survives.
    pub(super) error_handoff: bool,
    /// The run's own pre-spawn scope start: the claim start the terminal
    /// pre-arm hold composes with the coordinator's proven segment.
    pub(super) prearm_scope_start_ns: Option<u64>,
    /// Barrier-release instant bounding pre-release attach stamps: the
    /// terminal proof requires every declared first-stamp at or before it.
    /// Copied from the child after a proven release; `None` (unreleased or
    /// clock failure) withholds every proof.
    pub(super) prearm_release_ns: Option<u64>,
    /// The run's dedicated cgroup (`None` on the degraded exact-PID
    /// path): held to the run's end so members stay in scope, then
    /// removed best-effort. A nonempty directory (handed-back
    /// survivors) survives the removal and is disclosed, never forced.
    pub(super) run_cgroup: Option<crate::scope::RunCgroup>,
    /// A degraded run's retired group, held for cleanup-only: it still
    /// holds the placed child, so it drops after the reap (when the
    /// directory is empty again) instead of leaking. Never a scope and
    /// never a survivor source; the active group above reports those.
    /// Never read: the `Drop` removal is the whole point.
    #[allow(dead_code)]
    pub(super) run_cgroup_retired: Option<crate::scope::RunCgroup>,
    /// Run-tree first-map stop (`None` unless the run holds its own
    /// cgroup scope): members stop at their first map of an uncleared
    /// executable file until its provider probes attach. Independent of
    /// the pause policy: the pause chain holds the owned child, this
    /// holds its descendants. Dropping it resumes every member it
    /// still holds.
    pub(super) member_stops: Option<crate::attach::member_stop::MemberStopHooks>,
}

/// Non-cloneable terminal authority: exact original reap AND that owner's
/// successful loader acknowledgement. The original child stays owned until
/// reduction completes or this optional retirement is explicitly abandoned.
pub(crate) struct OriginalRootExit {
    pub(super) _child: OwnedChild,
    pub(super) seed: crate::attach::RootSeed,
}

impl OriginalRootExit {
    pub(super) fn take(
        child: &mut Option<OwnedChild>,
        seed: &mut Option<crate::attach::RootSeed>,
    ) -> Result<Option<Self>> {
        let (Some(owner), Some(ack)) = (child.as_ref(), seed.as_ref()) else {
            return Ok(None);
        };
        anyhow::ensure!(
            ack.acknowledges(owner),
            "root seed acknowledges a different original owner"
        );
        owner.pin().pidfd()?;
        if !owner.is_reaped() || owner.handed_off {
            return Ok(None);
        }
        Ok(Some(Self {
            _child: child.take().unwrap(),
            seed: seed.take().unwrap(),
        }))
    }
    pub(crate) fn domain(&self) -> &crate::events::EventsDomain {
        self.seed.domain()
    }
    #[cfg(test)]
    pub(crate) fn test_reaped(domain: crate::events::EventsDomain) -> Self {
        // A controlled fresh child and actual P_PIDFD reap; only the map/seed
        // acknowledgement is synthetic, never kernel qualification.
        let mut child = OwnedChild::spawn("/bin/true".into(), vec![]).unwrap();
        let ack = crate::attach::RootSeed::test_acknowledgement(&child, domain);
        child.release().unwrap();
        child.terminate_and_reap().unwrap();
        Self::take(&mut Some(child), &mut Some(ack))
            .unwrap()
            .unwrap()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // An error return that skipped settlement (a settlement step that
        // failed before its handoff committed) leaves a started command
        // running: `OwnedChild`'s drop resumes it and lets it live, so the
        // operator must still learn its PID.
        if let Some(note) = self.child.as_ref().and_then(unsettled_child_note) {
            emit_capture_diagnostic(&note);
        }
    }
}

impl Owned {
    /// Ends the run-member stops: the hook switches off and detaches,
    /// every held or pending member resumes, and the watchdog ends in
    /// order. Runs at the capture loop's end, before the terminal
    /// quiesce, so no member is stopped while no stop service runs.
    /// Idempotent.
    pub(super) fn end_member_stops(&mut self, engine: &mut Engine) {
        if let Some(mut hooks) = self.member_stops.take() {
            engine.release_member_stops(&mut hooks);
        }
    }

    /// Closes the pause epoch and settles the child, *before* any terminal
    /// evidence is built: `child_still_running` is a fact the final document
    /// reports, never a guess made after it was written. Resume comes first,
    /// so a child still held by an accepted stop is never waited on.
    pub(super) fn finish(
        &mut self,
        engine: &mut Engine,
        session: &mut Session,
        end: CaptureEnd,
        signals: &SignalState,
    ) -> Result<()> {
        // Handed-back survivors first: tree members still present when
        // the run ends are disclosed by count (never PIDs) before any
        // settlement below reaps the direct child. The count rides in
        // the gap reason; `None` (degraded exact-PID path) discloses
        // nothing on top of the degradation gap.
        // No member stays stopped past the capture: new stops switch
        // off and every held member resumes before settlement (already
        // done at the loop's end; this covers the paths that skip it).
        self.end_member_stops(engine);
        if let Some(group) = self.run_cgroup.as_ref() {
            let (count, gap) = run_tree_survivors_gap(group.survivors_excluding(self.pid));
            if let Some(reason) = gap {
                engine.note_run_tree_gap(&reason, count);
            }
        }
        let Some(child) = self.child.as_ref() else {
            return Ok(());
        };
        let natural_exit = finish_observation_natural_exit(end, child.pin().original_exited());
        engine.finish_owned_selection_coverage(natural_exit);
        // Request the stop gate before pause cleanup instead of detaching
        // there: the links move to the background cleanup worker after
        // publication, once the held child is resumed.
        session.stop_gate().request_stop();
        let cleanup = {
            let marker = marker_never_seen();
            let cancelled = cancelled_by(signals);
            let mut io = SessionPauseIo::new(engine, session, child, &marker, &cancelled);
            self.coordinator.cleanup(&mut io)
        };
        let settled = settle_owned_child(
            &mut self.child,
            end,
            cleanup.is_ok(),
            self.kill_on_timeout,
            signals,
            &mut self.pending_handoff,
            &mut self.exit_code,
            &mut self.requested_kill,
            &mut self.still_running,
        )
        .map(|note| {
            self.error_handoff = end == CaptureEnd::Error && note.is_some();
            self.handoff_note = note;
        });
        if settled.is_err() {
            // The child's disposition could not be settled: the terminal
            // still seals with status unknown (see `settlement_unknown`).
            self.settlement_unknown = true;
        }
        // A reaped child is an expected target exit: without the mark, a
        // terminal pass that runs after the release bails on the empty
        // PID scope instead of sealing the report. A handed-back (living)
        // child keeps no mark — it is still running.
        if self.exit_code.is_some() {
            engine.note_owned_target_reaped();
        }
        // Both outcomes are retained: a cleanup failure must not be lost
        // behind a reap failure, or the other way round (design §10.3).
        // The exit observation is not combined here: an unreadable pin
        // already invalidated the coverage above, and must not veto the
        // settlement — or the report the settlement publishes — behind it.
        combine_finish_errors(cleanup.map_err(pause_failure), settled)
    }
}

/// Settles the owned child for one capture end. Returns the terminal
/// handoff note when a handoff was committed — `None` for every end that
/// reaps or kills instead. A `--duration` handoff is staged here and
/// committed by the caller, but its note is already exact.
#[allow(clippy::too_many_arguments)]
pub(super) fn settle_owned_child(
    retained: &mut Option<OwnedChild>,
    end: CaptureEnd,
    cleanup_ok: bool,
    kill_on_timeout: bool,
    signals: &SignalState,
    pending: &mut Option<OwnedChild>,
    exit_code: &mut Option<i32>,
    requested_kill: &mut bool,
    still_running: &mut bool,
) -> Result<Option<String>> {
    *requested_kill = false;
    let end = if end == CaptureEnd::DurationExpired && signals.interrupted() {
        CaptureEnd::Signal
    } else {
        end
    };
    // Observer-side ends never kill: a capture error or an exhausted event
    // budget hands a live child back running (reaping only a natural exit),
    // so the observed program outlives the failed capture. A failed pause
    // cleanup is an observer failure too: without --kill-on-timeout, an
    // expired duration then settles the same way (resumed, handed back
    // live, never killed); its handoff claim keeps a racing stop signal
    // on the signal path.
    let observer_end = matches!(end, CaptureEnd::Error | CaptureEnd::LimitReached)
        || (end == CaptureEnd::DurationExpired
            && !cleanup_ok
            && !kill_on_timeout
            && signals.claim_handoff());
    if observer_end {
        return settle_observer_end_without_kill(
            retained,
            end,
            signals,
            pending,
            exit_code,
            requested_kill,
            still_running,
        );
    }
    // An expired `--duration` with a clean pause cleanup stages its
    // handoff for the outer commit.
    let can_hand_off = cleanup_ok && end.allows_handoff(kill_on_timeout) && signals.claim_handoff();
    if can_hand_off {
        let outcome = stage_handoff(retained, pending)?;
        match outcome {
            ChildOutcome::Exited(code) => {
                *exit_code = Some(code);
                *still_running = false;
                return Ok(None);
            }
            ChildOutcome::TimedOutRunning => {
                let pid = pending
                    .as_ref()
                    .map(|child| child.pid())
                    .context("owned child missing during settlement")?;
                *exit_code = None;
                *still_running = true;
                return Ok(Some(format_handoff_note(pid)));
            }
        }
    }
    let child = retained
        .as_mut()
        .context("owned child missing during settlement")?;
    // A requested timeout kill of a live child is a normal end. Probe
    // liveness before the reap: a child that already exited keeps its
    // own status unmarked. Only a death by the observer's own signal
    // counts as our kill: a voluntary exit (however high its code)
    // and a spontaneous signal death before our signal was sent both
    // propagate unmarked.
    let requested = end == CaptureEnd::DurationExpired && kill_on_timeout;
    let was_alive = requested && child.still_running();
    let settled: Result<ChildOutcome> =
        if (end == CaptureEnd::Signal || signals.interrupted()) && child.still_running() {
            settle_after_signal(child, signals)
        } else {
            child
                .terminate_and_reap()
                .map(ChildOutcome::Exited)
                .map_err(|error| anyhow!("run: reaping the owned child: {error}"))
        };
    if let Ok(ChildOutcome::Exited(code)) = &settled {
        let signalled = child.reaped_signalled == Some(true);
        let term_kill = *code == 128 + libc::SIGTERM && child.sent_term;
        let kill_kill = *code == 128 + libc::SIGKILL && child.sent_kill;
        *requested_kill = was_alive && signalled && (term_kill || kill_kill);
    }
    record_settlement_result(child, settled, exit_code, still_running).map(|()| None)
}

pub(super) fn observe_fork(
    domain: u64,
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    scope: &Scope,
    ev: &p11scope_ebpf_common::Event,
) -> bool {
    use p11scope_ebpf_common::event_type;
    if !matches!(
        ev.event_type,
        event_type::FORK | event_type::FORK_INTO_CGROUP
    ) {
        return false;
    }
    // System scope admits fork children exactly like cgroup scope: the whole
    // machine is in scope, so no destination check can fail.
    let multi_scope = matches!(scope, Scope::Cgroup { .. } | Scope::System);
    if ev.root_affiliation == 0 && (ev.event_type == event_type::FORK_INTO_CGROUP || !multi_scope) {
        return true;
    }
    let parent_pid = (ev.pid_tgid >> 32) as u32;
    if !state.accepts_domain(domain)
        || parent_pid == 0
        || ev.session == 0
        || ev.session > u64::from(u32::MAX)
        || ev.session as u32 == parent_pid
        || ev.image.task_cookie == 0
        || ev.child_image.task_cookie == 0
        || ev.image.task_cookie == ev.child_image.task_cookie
    {
        state.reject_history(ev);
        return true;
    }
    let (parent, retired, reseed_parent) =
        tracker.admit_history(domain, (ev.pid_tgid >> 32) as u32, ev.image, ev.ts_ns);
    // Batch retire, as in `identify_tracked`: a FORK can be the first
    // post-exec event, and its superseded generation must free R10 too.
    // No tombstones, as in `identify_tracked`.
    if !retired.is_empty() {
        state.retire_processes_for_exec(&retired.into_iter().collect::<BTreeSet<_>>());
    }
    if let Some(parent) = parent {
        tracker.history_root(parent, ev.root_affiliation);
        if reseed_parent {
            reseed_reopened_pseudonym(tracker, state, parent);
        }
    }
    if ev.event_type == event_type::FORK_INTO_CGROUP || !multi_scope {
        return true;
    }
    let (child, retired, reseed_child) =
        tracker.admit_history(domain, ev.session as u32, ev.child_image, ev.ts_ns);
    // Batch retire, as in `identify_tracked`: the child side of a FORK
    // can equally carry an exec bump. No tombstones, as in
    // `identify_tracked`.
    if !retired.is_empty() {
        state.retire_processes_for_exec(&retired.into_iter().collect::<BTreeSet<_>>());
    }
    if let Some(child) = child
        && reseed_child
    {
        reseed_reopened_pseudonym(tracker, state, child);
    }
    if let (Some(parent), Some(child)) = (parent, child)
        && tracker.history_birth(parent, child)
    {
        if state.fork_process(parent, child) {
            stash_pseudonym_counter(tracker, state, child);
        }
        return true;
    }
    state.reject_history(ev);
    true
}
