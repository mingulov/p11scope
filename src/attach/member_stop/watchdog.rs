//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Member-stop watchdog: a small process outside the run cgroup that
//! resumes the run's stopped members when the observer dies without its
//! cleanup (`SIGKILL`, `abort`, an OOM kill). The observer holds the
//! write end of a pipe whose read end is the watchdog's stdin. An orderly
//! end writes [`DONE`] before closing it (the observer has resumed every
//! member itself); end of file without it means the observer died, and
//! the watchdog sends `SIGCONT` to every member of the run cgroup tree
//! that is stopped (`T`), several times over [`SWEEP_DELAYS_MS`], so a
//! stop the dying observer's hook placed in flight is resumed too.
//!
//! Every member is pinned by pidfd before it is read, and is signalled
//! through that pidfd only while `/proc` still shows it stopped and in
//! the run cgroup tree, so a recycled PID is never signalled. The owned
//! direct child is never signalled: the hook exempts it, the pause chain
//! holds it, and its own `PR_SET_PDEATHSIG` resumes it after an observer
//! death. A member the user stopped on purpose (job control) also
//! resumes, but only on that abnormal path. The watchdog reads only
//! `cgroup.procs`, each member's `stat` state and its `cgroup` line;
//! nothing is reported. A handle the observer drops without an explicit
//! end (an error return) ends it in order, like [`Watchdog::finish`].

use crate::caps::{CAP_KILL_BIT, CAP_SYS_PTRACE_BIT};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::RunTree;

/// The hidden first argument that turns `p11scope` into the watchdog.
pub(crate) const WATCHDOG_ARG: &str = "--p11scope-internal-member-stop-watchdog";
/// The line the watchdog prints once it holds its pipe and ignores the
/// terminal signals: the observer activates no stop before it.
const READY: &str = "p11scope-member-stop-watchdog-ready";
/// The orderly-end byte.
pub(crate) const DONE: u8 = b'D';
/// When the abnormal-end sweeps run, from end of file. A dying
/// observer's hook stays attached until its last thread has exited, so a
/// member resumed by an early sweep can stop once more; the later sweeps
/// resume it, and the last one bounds how late a stopped member is still
/// resumed (measured: every member ran again 0.2-0.5 s after a `SIGKILL`
/// under load).
pub(crate) const SWEEP_DELAYS_MS: [u64; 8] = [0, 20, 50, 100, 200, 400, 800, 1600];
/// The prefix of a line the watchdog prints before its ready line: a
/// setup step that failed (the observer prints it under `-v`).
const NOTE: &str = "p11scope-member-stop-watchdog-note: ";
/// Bounded walk of the run cgroup tree: members may create subgroups.
const MAX_GROUPS: usize = 256;
const MAX_DEPTH: usize = 8;
/// Bounded per-group process list read.
const MAX_PROCS_BYTES: u64 = 4 * 1024 * 1024;
/// How long the observer waits for the ready line.
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an orderly end waits for the watchdog to exit.
const EXIT_WAIT: Duration = Duration::from_secs(1);
/// The test harness entry's environment variable (cgroup root, run
/// cgroup path and exempt tgid, one per line).
#[cfg(test)]
pub(crate) const TEST_ENTRY_ENV: &str = "P11SCOPE_MEMBER_STOP_WATCHDOG_TEST";
#[cfg(test)]
pub(crate) const TEST_ENTRY: &str = "attach::member_stop::watchdog::tests::watchdog_harness_entry";

/// How the observer starts the watchdog: the observer's own executable
/// with [`WATCHDOG_ARG`], or (lib tests) the test executable running the
/// harness entry.
#[derive(Debug, Clone)]
pub(crate) enum WatchdogLauncher {
    SelfExe,
    #[cfg(test)]
    TestHarness,
}

/// Why the watchdog did not start. A refusal to execute is almost always the
/// mode of p11scope's own file: `run` has dropped the right that lets root
/// execute a file others may not, and the watchdog is that file again.
fn start_refused(error: &std::io::Error) -> String {
    let mut text = format!("starting the member-stop watchdog: {error}");
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        let program = std::env::current_exe().map_or_else(
            |_| "the p11scope program file".into(),
            |path| path.display().to_string(),
        );
        text.push_str(&format!(
            "; calls of programs the run starts may be missed. p11scope must be able to \
             execute its own file again: chmod 755 {program}"
        ));
    }
    text
}

/// The observer's handle on a running watchdog.
pub(crate) struct Watchdog {
    child: std::process::Child,
    alive: Option<std::process::ChildStdin>,
}

impl Drop for Watchdog {
    /// A handle neither finished nor abandoned (an error return while the
    /// hooks start, an unwind) is an orderly end: the observer is alive,
    /// so the watchdog must not sweep, and it is reaped (bounded).
    fn drop(&mut self) {
        if let Some(mut alive) = self.alive.take() {
            let _ = alive.write_all(&[DONE]);
            drop(alive);
            // Bounded (B2): reap, kill, reap. A SIGKILL-surviving watchdog
            // (D-state) stays alive past this; the handle then drops and
            // its zombie reaps at process exit. Drop cannot
            // background-reap without an owned handle, and this path runs
            // only on error/unwind while hooks start — never a hang, at
            // most a brief zombie in that corner.
            let _ = self.reap_or_kill_bounded();
        }
    }
}

impl Watchdog {
    /// Starts the watchdog in its own session (a process-group kill of
    /// the observer does not reach it) and waits for its ready line.
    /// `exempt_tgid` (the owned direct child) is never swept.
    pub(crate) fn start(
        launcher: &WatchdogLauncher,
        tree: &RunTree,
        exempt_tgid: u32,
    ) -> Result<Self, String> {
        use std::os::unix::process::CommandExt as _;
        let mut command = match launcher {
            WatchdogLauncher::SelfExe => {
                let mut command = crate::process::child::command("/proc/self/exe");
                command
                    .arg(WATCHDOG_ARG)
                    .arg(&tree.cgroup_root)
                    .arg(&tree.run_cgroup)
                    .arg(exempt_tgid.to_string());
                command
            }
            #[cfg(test)]
            WatchdogLauncher::TestHarness => {
                let exe =
                    std::env::current_exe().map_err(|error| format!("test executable: {error}"))?;
                let mut command = std::process::Command::new(exe);
                command
                    .args(["--exact", TEST_ENTRY, "--nocapture", "--test-threads=1"])
                    .env(
                        TEST_ENTRY_ENV,
                        format!(
                            "{}\n{}\n{exempt_tgid}",
                            tree.cgroup_root.display(),
                            tree.run_cgroup.display()
                        ),
                    );
                command
            }
        };
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        // SAFETY: `setsid` is async-signal-safe and touches no memory.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().map_err(|error| start_refused(&error))?;
        let alive = child.stdin.take();
        let stdout = child.stdout.take();
        let ready = stdout
            .ok_or_else(|| "watchdog stdout missing".to_string())
            .and_then(wait_ready);
        match ready {
            Ok(notes) => {
                if crate::run::capture_diagnostics_on() {
                    for note in notes {
                        eprintln!("p11scope: member-stop watchdog: {note}");
                    }
                }
            }
            Err(error) => {
                let _ = child.kill();
                // Bounded (B2): a D-state child that survives the kill is
                // reaped in the background — startup never hangs on it.
                if !reap_child(&mut child) {
                    spawn_background_reap(Self { child, alive: None });
                }
                return Err(error);
            }
        }
        Ok(Self { child, alive })
    }

    /// The watchdog's process id.
    #[cfg(test)]
    pub(crate) fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Whether the watchdog has exited (its guard is gone).
    pub(crate) fn lost(&mut self) -> bool {
        !matches!(self.child.try_wait(), Ok(None))
    }

    /// Orderly end: the observer resumed every member itself. Writes
    /// [`DONE`], closes the pipe and reaps the watchdog (bounded); a
    /// SIGKILL-surviving watchdog (D-state) is reaped in the background
    /// like [`Self::abandon`], so finish never hangs (B2).
    pub(crate) fn finish(mut self) {
        if let Some(mut alive) = self.alive.take() {
            let _ = alive.write_all(&[DONE]);
        }
        if !self.reap_or_kill_bounded() {
            spawn_background_reap(self);
        }
    }

    /// Closes the pipe without [`DONE`]: the watchdog sweeps as it would
    /// after an observer death. The wait is bounded; a watchdog still
    /// sweeping after it is reaped in the background when its sweeps
    /// end, so no zombie waits for the observer's exit.
    pub(crate) fn abandon(mut self) {
        self.alive = None;
        if !self.reap() {
            // A failed spawn drops the handle (a zombie until process
            // exit, never a hang); the caller has nothing safer to do.
            let _ = spawn_background_reap(self);
        }
    }

    /// [`Self::abandon`] without waiting for the sweeps to end.
    #[cfg(test)]
    pub(crate) fn abandon_without_wait(mut self) {
        self.alive = None;
        // Reaped in the background so no zombie outlives the test.
        let _ = spawn_background_reap(self);
    }

    /// Waits (bounded) for the watchdog to exit and reaps it. True when
    /// it was reaped.
    fn reap(&mut self) -> bool {
        reap_child(&mut self.child)
    }

    /// After an orderly end: reap bounded; a watchdog that does not exit
    /// in time is killed and reaped bounded again. True when reaped. A
    /// SIGKILL-surviving watchdog (D-state) stays alive past this — the
    /// owned paths background-reap it instead of hanging (B2).
    fn reap_or_kill_bounded(&mut self) -> bool {
        if self.reap() {
            return true;
        }
        let _ = self.child.kill();
        self.reap()
    }
}

/// Waits (bounded by [`EXIT_WAIT`]) for the child to exit and reaps it.
/// True when reaped.
fn reap_child(child: &mut std::process::Child) -> bool {
    let end = crate::clock::now() + EXIT_WAIT;
    crate::process::child::poll_until(end, Duration::from_millis(5), || {
        (!matches!(child.try_wait(), Ok(None))).then_some(())
    })
    .is_some()
}

/// Background-reaps an owned watchdog that outlived its bounded waits
/// (SIGKILL-surviving D-state): the run never waits for it, and no zombie
/// outlives the observer once it exits. Spawning never blocks; if the spawn
/// itself fails, the handle drops (a zombie until process exit, never a hang).
/// True when the background reap was armed.
fn spawn_background_reap(watchdog: Watchdog) -> bool {
    let worker = if reap_spawn_test_failure() {
        Err(std::io::Error::other("injected reap spawn failure"))
    } else {
        crate::threads::builder()
            .name("p11scope-watchdog-reap".into())
            .spawn(move || {
                let mut this = watchdog;
                let _ = this.child.wait();
            })
    };
    match worker {
        // Detached: the handle is never joined. The waiter reaps the
        // child once it exits.
        Ok(_detached) => true,
        // The watchdog drops with the failed spawn: a zombie until
        // process exit, never a hang (and never a panic).
        Err(_) => false,
    }
}

fn reap_spawn_test_failure() -> bool {
    #[cfg(test)]
    {
        reap_spawn_test::take_failure()
    }
    #[cfg(not(test))]
    {
        false
    }
}

#[cfg(test)]
pub(crate) mod reap_spawn_test {
    use std::cell::Cell;
    thread_local! {
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }
    pub(super) fn take_failure() -> bool {
        FAIL.with(|flag| flag.replace(false))
    }
    pub(crate) fn fail_next<R>(run: impl FnOnce() -> R) -> R {
        struct Restore(bool);
        impl Drop for Restore {
            fn drop(&mut self) {
                FAIL.with(|flag| flag.set(self.0));
            }
        }
        let _restore = Restore(FAIL.with(|flag| flag.replace(true)));
        run()
    }
}

/// Reads the child's stdout until the ready line, within [`READY_TIMEOUT`]
/// and a bounded byte count (the test harness prints its own lines first).
fn wait_ready(stdout: std::process::ChildStdout) -> Result<Vec<String>, String> {
    use std::os::fd::AsRawFd as _;
    let deadline = crate::clock::now() + READY_TIMEOUT;
    let mut stdout = stdout;
    let mut seen = Vec::new();
    let mut buffer = [0u8; 512];
    while seen.len() < 64 * 1024 {
        let left = deadline.saturating_duration_since(crate::clock::now());
        if left.is_zero() {
            return Err("the member-stop watchdog did not get ready in time".into());
        }
        let mut poll = libc::pollfd {
            fd: stdout.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = i32::try_from(left.as_millis()).unwrap_or(i32::MAX).max(1);
        // SAFETY: one valid pollfd for the duration of the call.
        let polled = unsafe { libc::poll(&mut poll, 1, millis) };
        if polled < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("waiting for the member-stop watchdog: {error}"));
        }
        if polled == 0 {
            continue;
        }
        let read = stdout
            .read(&mut buffer)
            .map_err(|error| format!("reading the member-stop watchdog: {error}"))?;
        if read == 0 {
            return Err("the member-stop watchdog exited before it was ready".into());
        }
        seen.extend_from_slice(&buffer[..read]);
        if seen
            .split(|byte| *byte == b'\n')
            .any(|line| line == READY.as_bytes())
        {
            return Ok(ready_notes(&seen));
        }
    }
    Err("the member-stop watchdog printed no ready line".into())
}

/// Whether a `mountinfo` listing mounts `/proc` with `hidepid` set (any
/// value but `off`), as `ProtectProc=` does.
fn proc_hides_pids(mountinfo: &str) -> bool {
    scopekit_procfs::mountinfo::rows(mountinfo.as_bytes()).any(|row| {
        row.fstype == b"proc"
            && row.mount_point == b"/proc"
            && row.super_options.is_some_and(|options| {
                options.split(|byte| *byte == b',').any(|option| {
                    option
                        .strip_prefix(b"hidepid=")
                        .is_some_and(|value| value != b"off" && value != b"0")
                })
            })
    })
}

/// The capability set the watchdog keeps: `CAP_KILL`, and `CAP_SYS_PTRACE`
/// when `/proc` hides other users' processes (`hidepid`), because
/// `/proc/<pid>` visibility then goes through the ptrace access check.
fn watchdog_keep_set(proc_hides_pids: bool) -> u64 {
    let ptrace = if proc_hides_pids {
        1u64 << CAP_SYS_PTRACE_BIT
    } else {
        0
    };
    (1u64 << CAP_KILL_BIT) | ptrace
}

/// The setup notes printed before the ready line.
fn ready_notes(seen: &[u8]) -> Vec<String> {
    seen.split(|byte| *byte == b'\n')
        .take_while(|line| *line != READY.as_bytes())
        .filter_map(|line| line.strip_prefix(NOTE.as_bytes()))
        .map(|note| String::from_utf8_lossy(note).into_owned())
        .collect()
}

/// The `p11scope` entry: `Some(exit code)` when the first argument is
/// [`WATCHDOG_ARG`], else `None` (an ordinary command).
pub(crate) fn entry(mut args: impl Iterator<Item = std::ffi::OsString>) -> Option<i32> {
    let _program = args.next();
    if args.next().as_deref() != Some(std::ffi::OsStr::new(WATCHDOG_ARG)) {
        return None;
    }
    let (Some(root), Some(run), Some(exempt), None) =
        (args.next(), args.next(), args.next(), args.next())
    else {
        return Some(2);
    };
    let Some(exempt) = exempt.to_str().and_then(|text| text.parse::<u32>().ok()) else {
        return Some(2);
    };
    Some(watchdog_main(
        RunTree {
            cgroup_root: PathBuf::from(root),
            run_cgroup: PathBuf::from(run),
        },
        exempt,
    ))
}

/// The watchdog process: ignores the terminal and termination signals
/// (it must outlive the observer's own end), prints its ready line, then
/// blocks on the pipe. `exempt_tgid` is never signalled.
pub(crate) fn watchdog_main(tree: RunTree, exempt_tgid: u32) -> i32 {
    // It only reads `/proc` and the cgroup tree and sends SIGCONT: it
    // keeps `CAP_KILL` (a `--user` member runs under another uid), plus
    // `CAP_SYS_PTRACE` only when `/proc` hides other users' processes,
    // and never gains privilege again (a setcap observer re-executed
    // here would otherwise hold its whole file grant for the run). A
    // failed step leaves it working with more privilege: noted.
    let mut notes = Vec::new();
    let hides = std::fs::read_to_string("/proc/self/mountinfo")
        .map(|mountinfo| proc_hides_pids(&mountinfo))
        .unwrap_or_else(|error| {
            notes.push(format!("reading mountinfo: {error}"));
            // Doubt keeps the access a hidden /proc would need.
            true
        });
    if let Err(error) = crate::caps::drop_to_keep(watchdog_keep_set(hides)) {
        notes.push(format!("dropping capabilities: {error}"));
    }
    // SAFETY: `PR_SET_NO_NEW_PRIVS` takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        notes.push(format!(
            "setting no_new_privs: {}",
            std::io::Error::last_os_error()
        ));
    }
    for signal in [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGTSTP,
        libc::SIGTTIN,
        libc::SIGTTOU,
        libc::SIGPIPE,
    ] {
        // SAFETY: installs SIG_IGN; no handler code runs.
        unsafe {
            libc::signal(signal, libc::SIG_IGN);
        }
    }
    {
        let mut stdout = std::io::stdout().lock();
        // On lines of their own (the test harness prints a partial line
        // before them).
        let mut lines = String::from("\n");
        for note in &notes {
            lines.push_str(&format!("{NOTE}{note}\n"));
        }
        if writeln!(stdout, "{lines}{READY}")
            .and_then(|()| stdout.flush())
            .is_err()
        {
            return 1;
        }
    }
    // The observer read the ready line; later output has no reader.
    if let Ok(null) = std::fs::OpenOptions::new().write(true).open("/dev/null") {
        use std::os::fd::AsRawFd as _;
        // SAFETY: duplicates a valid descriptor over stdout.
        unsafe {
            libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO);
        }
    }
    if wait_for_end() {
        return 0;
    }
    let start = crate::clock::now();
    for delay in SWEEP_DELAYS_MS {
        let at = start + Duration::from_millis(delay);
        let now = crate::clock::now();
        if at > now {
            crate::clock::sleep(at - now);
        }
        resume_stopped_members(&tree, exempt_tgid);
    }
    0
}

/// Blocks until the pipe ends. True for an orderly end ([`DONE`] seen).
fn wait_for_end() -> bool {
    let mut stdin = std::io::stdin().lock();
    let mut done = false;
    let mut byte = [0u8; 64];
    loop {
        match stdin.read(&mut byte) {
            Ok(0) => return done,
            Ok(read) => done |= byte[..read].contains(&DONE),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return done,
        }
    }
}

/// One sweep: every stopped member of the run cgroup tree resumes,
/// except `exempt_tgid`. Returns how many were signalled.
pub(crate) fn resume_stopped_members(tree: &RunTree, exempt_tgid: u32) -> usize {
    let mut resumed = 0;
    for pid in run_tree_pids(&tree.run_cgroup) {
        if pid == exempt_tgid {
            continue;
        }
        if resume_if_stopped_member(pid, tree) {
            resumed += 1;
        }
    }
    resumed
}

/// The PIDs listed by the run cgroup and its subgroups (bounded walk).
fn run_tree_pids(run_cgroup: &Path) -> Vec<u32> {
    let mut pids = Vec::new();
    let mut groups = vec![(run_cgroup.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((group, depth)) = groups.pop() {
        visited += 1;
        if visited > MAX_GROUPS {
            break;
        }
        if let Ok(file) = std::fs::File::open(group.join("cgroup.procs")) {
            let mut text = String::new();
            if file.take(MAX_PROCS_BYTES).read_to_string(&mut text).is_ok() {
                pids.extend(
                    text.lines()
                        .filter_map(|line| line.trim().parse::<u32>().ok()),
                );
            }
        }
        if depth + 1 >= MAX_DEPTH {
            continue;
        }
        if let Ok(entries) = std::fs::read_dir(&group) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    groups.push((entry.path(), depth + 1));
                }
            }
        }
    }
    pids
}

/// Pins `pid`, then signals it only while `/proc` shows it stopped and in
/// the run cgroup tree. With the pidfd held, a live `pid` cannot name
/// another process; a dead one makes the signal fail harmlessly.
pub(crate) fn resume_if_stopped_member(pid: u32, tree: &RunTree) -> bool {
    let Ok(pin) = crate::process::PidPin::open(pid) else {
        return false;
    };
    if pin.probe_signal_authority().is_err() {
        return false;
    }
    if !process_stopped(pid) || tree.contains_pinned(&pin) != Ok(true) {
        return false;
    }
    pin.send_signal(libc::SIGCONT).is_ok()
}

/// Whether any task of `pid` shows the stopped state `T` in its
/// `/proc/<pid>/task/<tid>/stat`: a thread group whose main thread exited
/// (`pthread_exit`) reads `Z` for its leader while its other threads are
/// stopped.
pub(crate) fn process_stopped(pid: u32) -> bool {
    crate::discovery::pause::read_task_states(pid)
        .is_ok_and(|states| states.values().any(|state| *state == b'T'))
}

#[cfg(test)]
mod tests;
