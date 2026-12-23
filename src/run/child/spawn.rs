//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run/child.rs

use super::*;

impl OwnedChild {
    pub(in crate::run) fn spawn_prepared(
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
        let pid = unsafe { crate::process::child::fork() };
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
                        // Forked child before exec: raw async-signal-safe calls only.
                        #[allow(clippy::disallowed_methods)]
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
                    // Forked child before exec: raw async-signal-safe calls only.
                    #[allow(clippy::disallowed_methods)]
                    libc::execve(script_path.as_ptr(), argv.as_ptr(), envp.as_ptr());
                } else {
                    // Forked child before exec: raw async-signal-safe calls only.
                    #[allow(clippy::disallowed_methods)]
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
            program: None,
            #[cfg(test)]
            scripted_looks: Default::default(),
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
}
