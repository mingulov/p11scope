//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! The owned-child lifecycle and the capture loops the binary runs.
//!
//! There is exactly one profile loop and one trace loop here, shared by
//! `profile`, `trace`, and `run`: `capture` drives them against an external
//! `--pid`/`--cgroup` target, `run_owned` drives the same two loops against a
//! child this process forked, paused, and reaps. Only `run_owned`,
//! `OwnedRunOutcome`, and `capture` are re-exported from `src/lib.rs`; the
//! child, the pause coordinator, its clocks, maps, drains, guards and injected
//! actions stay crate-private.

use crate::attach::{CapturePolicy, Scope, Session};
use crate::cli::{self, CaptureArgs, Kind, RunArgs, ScopeArg};
use crate::discovery::attribution;
use crate::discovery::caller_registry::OsProcessSource;
use crate::discovery::engine::inventory_coordinator::InventoryCoordinator;
use crate::discovery::engine::{Engine, EngineSession};
use crate::discovery::pause::{
    ArmResult, PauseCoordinator, PauseError, PauseIo, PauseRefusal, PauseStatus, SessionPauseIo,
};
use crate::observer_fatal::ObserverFatal;
use crate::output::AtomicFile;
#[cfg(test)]
use crate::output::fault_seam;
use crate::output::{FinishReportStream, TraceFileWriter};
use crate::process::{PidPin, ProcessView, ProcessViewId};
use crate::{metrics, process, render, scope, semantics, trace, uretprobe_hazard};
use anyhow::{Context as _, Result, anyhow};
use p11scope_manifest::elf::{ElfAbi, ElfSnapshot};
use std::collections::BTreeSet;
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::io::{Seek as _, SeekFrom, Write};
use std::num::NonZeroU64;
use std::ops::ControlFlow;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod cancellation;
use cancellation::CaptureCancellation;
mod diagnostics;
use diagnostics::terminal_diagnostics;

#[cfg(test)]
mod root_fence_runtime;

const TERM_GRACE: Duration = Duration::from_secs(5);
const EXEC_HANDOFF_TIMEOUT: Duration = Duration::from_secs(5);
const WAIT_SLICE: Duration = Duration::from_millis(10);
const FINAL_KILL_GRACE: Duration = Duration::from_secs(5);
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChildOutcome {
    Exited(i32),
    TimedOutRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ForwardAction {
    Forwarded,
    Escalated,
}

#[derive(Debug)]
pub(crate) struct ExecFailure {
    pub(crate) errno: i32,
    pub(crate) exit_code: i32,
}

impl std::fmt::Display for ExecFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The errno in words (`Permission denied`), without std's
        // trailing "(os error N)": the number is already named.
        let os = io::Error::from_raw_os_error(self.errno).to_string();
        let text = os
            .strip_suffix(&format!(" (os error {})", self.errno))
            .unwrap_or(&os);
        write!(
            formatter,
            "exec failed with errno {} ({text}) and exit status {}",
            self.errno, self.exit_code
        )
    }
}

impl std::error::Error for ExecFailure {}

#[derive(Debug)]
pub(crate) enum ExecHandoffError {
    Exec(ExecFailure),
    Cancelled(i32),
    Deadline,
    Io {
        phase: &'static str,
        source: io::Error,
    },
}

impl std::fmt::Display for ExecHandoffError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exec(failure) => failure.fmt(formatter),
            Self::Cancelled(signal) => {
                write!(formatter, "exec handoff cancelled by signal {signal}")
            }
            Self::Deadline => formatter.write_str("exec handoff deadline expired"),
            Self::Io { phase, source } => write!(formatter, "exec handoff {phase}: {source}"),
        }
    }
}

impl std::error::Error for ExecHandoffError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Exec(failure) => Some(failure),
            Self::Io { source, .. } => Some(source),
            Self::Cancelled(_) | Self::Deadline => None,
        }
    }
}

#[derive(Debug)]
enum ExecDrain {
    Pending,
    EmptyEof,
    Errno(i32),
}

fn drain_exec_with(
    bytes: &mut [u8; std::mem::size_of::<i32>()],
    used: &mut usize,
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
) -> Result<ExecDrain, ExecHandoffError> {
    loop {
        match read(&mut bytes[*used..]) {
            Ok(0) if *used == 0 => return Ok(ExecDrain::EmptyEof),
            Ok(0) => {
                return Err(ExecHandoffError::Io {
                    phase: "exec protocol",
                    source: io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        format!("short exec errno frame ({used}/4 bytes)"),
                    ),
                });
            }
            Ok(read) if read <= bytes.len() - *used => {
                *used += read;
                if *used == bytes.len() {
                    return Ok(ExecDrain::Errno(i32::from_ne_bytes(*bytes)));
                }
            }
            Ok(_) => {
                return Err(ExecHandoffError::Io {
                    phase: "exec read",
                    source: io::Error::other("exec reader returned more bytes than requested"),
                });
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => {
                return Ok(ExecDrain::Pending);
            }
            Err(error) if error.raw_os_error() == Some(libc::EAGAIN) => {
                return Ok(ExecDrain::Pending);
            }
            Err(source) => {
                return Err(ExecHandoffError::Io {
                    phase: "exec read",
                    source,
                });
            }
        }
    }
}

fn write_release_with(
    deadline: Instant,
    mut cancelled: impl FnMut() -> Option<i32>,
    mut write: impl FnMut() -> io::Result<usize>,
) -> Result<(), ExecHandoffError> {
    loop {
        if let Some(signal) = cancelled() {
            return Err(ExecHandoffError::Cancelled(signal));
        }
        if Instant::now() >= deadline {
            return Err(ExecHandoffError::Deadline);
        }
        match write() {
            Ok(1) => return Ok(()),
            Ok(_) => {
                return Err(ExecHandoffError::Io {
                    phase: "release write",
                    source: io::Error::new(io::ErrorKind::WriteZero, "short release write"),
                });
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(source) => {
                return Err(ExecHandoffError::Io {
                    phase: "release write",
                    source,
                });
            }
        }
    }
}

fn poll_handoff_with(
    deadline: Instant,
    mut cancelled: impl FnMut() -> Option<i32>,
    mut poll: impl FnMut(i32) -> io::Result<[i16; 2]>,
) -> Result<[i16; 2], ExecHandoffError> {
    loop {
        if let Some(signal) = cancelled() {
            return Err(ExecHandoffError::Cancelled(signal));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ExecHandoffError::Deadline);
        }
        let timeout = remaining.min(WAIT_SLICE);
        let timeout_ms = i32::try_from(timeout.as_millis().max(1)).unwrap_or(i32::MAX);
        match poll(timeout_ms) {
            Ok(revents) => return Ok(revents),
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(source) => {
                return Err(ExecHandoffError::Io {
                    phase: "poll",
                    source,
                });
            }
        }
    }
}

fn retry_reap_with(
    deadline: Option<Instant>,
    mut reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<Option<i32>> {
    loop {
        match reap() {
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => {
                if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "reap retry deadline expired after EINTR",
                    ));
                }
            }
            result => return result,
        }
    }
}

fn exact_exit_after_error_with(
    error: io::Error,
    deadline: Option<Instant>,
    reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<i32> {
    match retry_reap_with(deadline, reap) {
        Ok(Some(code)) => Ok(code),
        Ok(None) => Err(error),
        Err(reap) => Err(io::Error::other(format!(
            "{error}; exact original-child reap also failed: {reap}"
        ))),
    }
}

fn initial_settlement_probe_with(
    initial: io::Result<Option<i32>>,
    active: Option<io::Result<()>>,
    deadline: Option<Instant>,
    reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<Option<i32>> {
    match initial? {
        Some(code) => Ok(Some(code)),
        None => match active.expect("an empty initial reap has an active-generation result") {
            Ok(()) => Ok(None),
            Err(error) => exact_exit_after_error_with(error, deadline, reap).map(Some),
        },
    }
}

fn initial_signal_forward_with(
    forward: io::Result<ForwardAction>,
    deadline: Option<Instant>,
    reap: impl FnMut() -> io::Result<Option<i32>>,
) -> io::Result<Option<i32>> {
    match forward {
        Ok(_) => Ok(None),
        Err(error) => exact_exit_after_error_with(error, deadline, reap).map(Some),
    }
}

#[derive(Debug)]
pub(crate) struct PreparedExecutable {
    path: PathBuf,
    file: File,
    identity: FileIdentity,
    interpreter: PathBuf,
    interpreter_file: File,
    interpreter_identity: FileIdentity,
    abi: ElfAbi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    ctime: i64,
    ctime_ns: i64,
}

impl FileIdentity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            ctime: metadata.ctime(),
            ctime_ns: metadata.ctime_nsec(),
        }
    }
}

/// Launch binaries over this size are never snapshotted whole: preparation
/// declines (ordinary live discovery runs instead) and classification
/// verifies from bounded sniffs. Restores the retired 256 MiB object
/// bound for these operator-chosen reads only — scanned objects stay
/// size-gate-free.
const MAX_LAUNCH_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;

impl PreparedExecutable {
    /// Resolves normal PATH spelling in the parent, then accepts only a direct
    /// conventional x86 ELF with one same-ABI absolute PT_INTERP. Shebang and non-ELF forms
    /// deliberately return `None` and use ordinary live discovery, as do
    /// binaries past the launch snapshot cap.
    pub(crate) fn resolve(program: &OsStr) -> io::Result<Option<Self>> {
        let path = resolve_program(program)?;
        let file = File::open(&path)?;
        let metadata = file.metadata()?;
        if metadata.len() > MAX_LAUNCH_SNAPSHOT_BYTES {
            return Ok(None);
        }
        let snapshot = match ElfSnapshot::read(&file) {
            Ok(snapshot) => snapshot,
            Err(_) => return Ok(None),
        };
        let Some(interpreter) = snapshot.interpreter() else {
            return Ok(None);
        };
        let interpreter = PathBuf::from(OsStr::from_bytes(interpreter));
        if !interpreter.is_absolute() {
            return Ok(None);
        }
        let interpreter_file = File::open(&interpreter)?;
        let interpreter_metadata = interpreter_file.metadata()?;
        if interpreter_metadata.len() > MAX_LAUNCH_SNAPSHOT_BYTES {
            return Ok(None);
        }
        let interpreter_snapshot = match ElfSnapshot::read(&interpreter_file) {
            Ok(snapshot) => snapshot,
            Err(_) => return Ok(None),
        };
        if interpreter_snapshot.abi() != snapshot.abi() {
            return Ok(None);
        }
        Ok(Some(Self {
            path,
            file,
            identity: FileIdentity::of(&metadata),
            interpreter,
            interpreter_file,
            interpreter_identity: FileIdentity::of(&interpreter_metadata),
            abi: snapshot.abi(),
        }))
    }

    #[allow(dead_code)] // asserted by this module's own resolution tests
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn interpreter(&self) -> &Path {
        &self.interpreter
    }

    #[allow(dead_code)] // asserted by this module's own resolution tests
    pub(crate) fn file(&self) -> &File {
        &self.file
    }

    pub(crate) fn interpreter_file(&self) -> &File {
        &self.interpreter_file
    }

    pub(crate) fn abi(&self) -> ElfAbi {
        self.abi
    }

    pub(crate) fn unchanged(&self) -> io::Result<bool> {
        Ok(
            FileIdentity::of(&std::fs::metadata(&self.path)?) == self.identity
                && FileIdentity::of(&self.file.metadata()?) == self.identity
                && FileIdentity::of(&std::fs::metadata(&self.interpreter)?)
                    == self.interpreter_identity
                && FileIdentity::of(&self.interpreter_file.metadata()?)
                    == self.interpreter_identity,
        )
    }
}

fn resolve_program(program: &OsStr) -> io::Result<PathBuf> {
    resolve_program_in_path(program, std::env::var_os("PATH").as_deref())
}

/// PATH search over an injectable search path (production passes
/// `$PATH`), so the search loop is testable without mutating the
/// process environment. Like `execvp`, an earlier directory's readable
/// but non-executable shadow is skipped for a later executable
/// candidate (Sol-full F8). Descriptor pinning stays with the callers —
/// they open the returned path and exec through the pinned fd (ELF) or
/// the re-verified path (scripts) — and the launch-file guard stays in
/// [`classify_launch_file`]. When candidates exist but none is
/// executable, the refusal keeps `PermissionDenied` (again like
/// `execvp`); a name found nowhere is `NotFound`.
fn resolve_program_in_path(program: &OsStr, path: Option<&OsStr>) -> io::Result<PathBuf> {
    if program.as_bytes().contains(&b'/') {
        return std::fs::canonicalize(program);
    }
    let mut refused_for_mode = false;
    for directory in std::env::split_paths(path.unwrap_or_default()) {
        let candidate = directory.join(program);
        let metadata = match std::fs::metadata(&candidate) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !metadata.is_file() {
            continue;
        }
        if metadata.mode() & 0o111 == 0 {
            refused_for_mode = true;
            continue;
        }
        return std::fs::canonicalize(candidate);
    }
    if refused_for_mode {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owned command must be a regular executable file",
        ));
    }
    Err(io::Error::from(io::ErrorKind::NotFound))
}

/// What an owned launch file is: a directly-executable ELF, or a
/// `#!` script the kernel runs through its interpreter. Anything else
/// cannot run here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchKind {
    Elf,
    Script,
}

/// Whether `launch_file` starts with a `#!` line: a bounded two-byte
/// sniff, so only the magic is read, never the token or the body.
fn is_script_launch(launch_file: &File) -> bool {
    use std::os::unix::fs::FileExt as _;
    let mut magic = [0u8; 2];
    launch_file.read_at(&mut magic, 0).is_ok() && magic == *b"#!"
}

/// Whether `launch_file` plausibly starts a conventional x86 ELF: magic,
/// 32/64-bit class, little-endian, i386/x86-64 machine — the structural
/// gate without the table walk, read from the first 20 bytes. Used only
/// past the launch snapshot cap, where a whole read is refused: the
/// kernel decides the rest at exec.
fn is_elf_launch(launch_file: &File) -> bool {
    use std::os::unix::fs::FileExt as _;
    let mut header = [0u8; 20];
    if launch_file.read_at(&mut header, 0).unwrap_or(0) != 20 {
        return false;
    }
    let class = header[4];
    let machine = u16::from_le_bytes([header[18], header[19]]);
    header.starts_with(b"\x7fELF")
        && (class == 1 || class == 2)
        && header[5] == 1
        && (machine == 3 || machine == 62)
}

/// The launch-file checks: a regular executable file, and either ELF
/// or a `#!` script. The single metadata read also yields the opened
/// identity a script exec re-verifies at the barrier, so the kind and
/// the identity describe the same file. Shared by the fail-fast
/// pre-fork refusal and `OwnedChild::spawn`'s own guard, so the early
/// refusal never weakens the guard at the fork.
fn classify_launch_file(launch_file: &File) -> io::Result<(LaunchKind, FileIdentity)> {
    let metadata = launch_file.metadata()?;
    if !metadata.is_file() || metadata.mode() & 0o111 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owned command must be a regular executable file",
        ));
    }
    let identity = FileIdentity::of(&metadata);
    if metadata.len() > MAX_LAUNCH_SNAPSHOT_BYTES {
        // Past the cap no whole read runs: classify from bounded
        // sniffs (the kernel decides the rest at exec), refusing only
        // files with neither magic.
        if is_script_launch(launch_file) {
            return Ok((LaunchKind::Script, identity));
        }
        if is_elf_launch(launch_file) {
            return Ok((LaunchKind::Elf, identity));
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "owned command must be an ELF executable or a #! script",
        ));
    }
    match ElfSnapshot::read(launch_file) {
        Ok(_) => Ok((LaunchKind::Elf, identity)),
        Err(_) if is_script_launch(launch_file) => Ok((LaunchKind::Script, identity)),
        Err(error) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("owned command must be an ELF executable or a #! script: {error}"),
        )),
    }
}

/// The exec-frame errno the pre-exec child sends when a script's path
/// no longer names the file the observer opened. Negative, so it can
/// never be confused with a kernel errno from execve itself.
const SCRIPT_IDENTITY_MISMATCH: i32 = -1;

/// Checks that `path` still names the file the observer opened: device,
/// inode, size and ctime all equal the opened identity (`None`). Raw
/// syscalls only, so the pre-exec child can call it after dropping
/// privileges and before exec. Fail-closed either way: a path the
/// dropped child cannot stat returns its errno (what execve itself would
/// report, e.g. `EACCES` for a directory the target account cannot
/// search), and a different file returns `SCRIPT_IDENTITY_MISMATCH`.
fn launch_path_check(path: &CStr, opened: FileIdentity) -> Option<i32> {
    // SAFETY: stat writes only its output struct; the path pointer lives.
    let mut current: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::stat(path.as_ptr(), &mut current) } != 0 {
        // SAFETY: errno is thread-local and read right after the failure.
        let errno = unsafe { last_errno() };
        return Some(if errno > 0 { errno } else { libc::EACCES });
    }
    let same = current.st_dev == opened.device
        && current.st_ino == opened.inode
        && current.st_size as u64 == opened.size
        && current.st_ctime == opened.ctime
        && current.st_ctime_nsec == opened.ctime_ns;
    (!same).then_some(SCRIPT_IDENTITY_MISMATCH)
}

/// Where snapd installs its command launchers: symlinks to `/usr/bin/snap`,
/// which starts the application through `snap-confine`.
const SNAP_LAUNCHER_DIR: &str = "/snap/bin";
/// The system launcher directory snapd manages on some installations:
/// the same launchers, the same confined start.
const SNAP_SYSTEM_LAUNCHER_DIR: &str = "/var/lib/snapd/snap/bin";
/// The snap binary every launcher resolves to.
const SNAP_BINARY: &str = "/usr/bin/snap";

/// The attach alternative named by the launcher refusals: a process that
/// is already running is observed by PID or by provider, never launched.
const ATTACH_HINT: &str = "start the application normally and attach to it: find it with \
    `p11scope inspect --system`, then `p11scope profile --pid <pid>` or `p11scope profile \
    --system --module <provider.so>`";

/// A PATH candidate the real exec path would run: `metadata` (which follows
/// symlinks) succeeds, it is a regular file, and it has an execute bit.
/// Mirrors [`resolve_program_in_path`]'s skip rule (Sol-full F8), so the snap
/// pre-check refuses exactly when resolution would land in `/snap/bin`: a
/// dangling, non-executable or non-file shadow is skipped for the later
/// runnable candidate.
fn snap_path_candidate_is_runnable(candidate: &Path) -> bool {
    std::fs::metadata(candidate)
        .map(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Filesystem probes for the snap pre-check, injectable for tests:
/// `exists` is lstat existence, `is_runnable` is stat + file + exec
/// (mirroring resolution), `resolve` follows the whole chain
/// (production: `canonicalize`).
struct SnapProbes<'a> {
    exists: &'a dyn Fn(&Path) -> bool,
    is_runnable: &'a dyn Fn(&Path) -> bool,
    resolve: &'a dyn Fn(&Path) -> Option<PathBuf>,
}

/// `candidate` absolutized against `cwd` with `.` and `..` collapsed
/// lexically, without touching the filesystem: the launcher itself is a
/// symlink, so canonicalization would lose its directory.
fn snap_spelling_absolute(candidate: &Path, cwd: &Path) -> PathBuf {
    use std::path::Component;
    let absolute = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    let mut parts: Vec<Component> = Vec::new();
    for component in absolute.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}

/// Whether `candidate` names a file directly inside a snap launcher
/// directory, after lexical normalization — so `..` and relative
/// spellings match, and a `..` escape does not.
fn snap_launcher_dir_contains(candidate: &Path, cwd: &Path) -> bool {
    let parent = snap_spelling_absolute(candidate, cwd)
        .parent()
        .map(Path::to_path_buf);
    parent.is_some_and(|parent| {
        parent == Path::new(SNAP_LAUNCHER_DIR) || parent == Path::new(SNAP_SYSTEM_LAUNCHER_DIR)
    })
}

/// The shared tail of every snap refusal: why the launch cannot work,
/// the recommended attach path first, the in-snap binary second with
/// its confinement cost. The example names Firefox's binary only for
/// Firefox; every other snap gets the generic in-snap path.
fn snap_refusal_tail(name: &str) -> String {
    let example = if name == "firefox" {
        "`p11scope run -- /snap/firefox/current/usr/lib/firefox/firefox`"
    } else {
        "`p11scope run -- /snap/<snap>/current/<program>`"
    };
    format!(
        "snap starts it through snap-confine, whose file capabilities the owned child's \
         no_new_privs withholds, so it cannot start under `p11scope run`. Recommended: \
         {ATTACH_HINT}. Alternatively, name the program inside the snap directly ({example}), \
         but that runs outside snap confinement; browser sandboxes are weaker under \
         no_new_privs, so use a throwaway profile."
    )
}

/// A snap launcher (or any name resolving to the snap binary) refused by name.
fn snap_refusal_error(name: &str, launcher: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{name} is a snap application ({launcher}): {}",
            snap_refusal_tail(name)
        ),
    )
}

/// `snap run` refused by name: `app` is the snap application when the
/// arguments name one.
fn snap_run_refusal_error(app: Option<&str>, resolved: &str) -> io::Error {
    let (head, name) = match app {
        Some(app) => (
            format!("{app} is a snap application (`snap run {app}`)"),
            app,
        ),
        None => (
            format!("`snap run` starts a snap application ({resolved})"),
            "snap run",
        ),
    };
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{head}: {}", snap_refusal_tail(name)),
    )
}

/// Refuses a snap command before the fork. snapd starts every snap
/// application through `snap-confine`, which needs its file capabilities;
/// the owned child runs with no_new_privs, which withholds them, so the
/// launch can only fail later inside snap-confine. Three rules: a
/// launcher inside a snap bin directory (named directly or found first
/// on `path`), any other spelling resolving to the snap binary, and
/// `snap run` itself (`snap` with other subcommands is not a confined
/// launch). The filesystem probes are injectable for tests; `cwd`
/// anchors relative spellings.
fn snap_launcher_refusal(
    program: &OsStr,
    args: &[OsString],
    path: Option<&OsStr>,
    cwd: &Path,
    probes: &SnapProbes,
) -> Option<io::Error> {
    let direct = program.as_bytes().contains(&b'/');
    // The candidate the shell would run: the direct spelling, or the
    // first runnable PATH hit (mirroring resolution's skip rule).
    let candidate = if direct {
        Path::new(program).to_path_buf()
    } else {
        std::env::split_paths(path.unwrap_or_default())
            .map(|directory| directory.join(program))
            .find(|candidate| (probes.is_runnable)(candidate))?
    };
    if snap_launcher_dir_contains(&candidate, cwd) && (!direct || (probes.exists)(&candidate)) {
        let name = candidate.file_name()?.to_string_lossy().into_owned();
        return Some(snap_refusal_error(&name, &candidate.display().to_string()));
    }
    let resolved = (probes.resolve)(&candidate)?;
    let snap = (probes.resolve)(Path::new(SNAP_BINARY))?;
    if resolved != snap {
        return None;
    }
    let file_name = candidate.file_name()?.to_string_lossy();
    if file_name != "snap" {
        return Some(snap_refusal_error(
            &file_name,
            &candidate.display().to_string(),
        ));
    }
    if !args.first().is_some_and(|arg| arg == "run") {
        return None;
    }
    let app = args
        .iter()
        .skip(1)
        .find(|arg| !arg.as_bytes().starts_with(b"-"))
        .map(|app| app.to_string_lossy().into_owned());
    Some(snap_run_refusal_error(
        app.as_deref(),
        &candidate.display().to_string(),
    ))
}

/// The `#!` interpreter of a script launch file, when it has one.
fn script_interpreter(launch_file: &File) -> Option<String> {
    use std::os::unix::fs::FileExt as _;
    let mut head = [0u8; 256];
    let read = launch_file.read_at(&mut head, 0).ok()?;
    let line = head[..read].strip_prefix(b"#!")?;
    let line = line.split(|byte| *byte == b'\n').next()?;
    let interpreter = line
        .split(|byte| byte.is_ascii_whitespace())
        .find(|word| !word.is_empty())?;
    Some(String::from_utf8_lossy(interpreter).into_owned())
}

/// Whether the mode bits grant (`uid`, `gid`) read access to a file
/// owned by (`meta_uid`, `meta_gid`): owner bits, else the primary
/// group's, else other's. Supplementary groups are ignored (fail-closed:
/// the `#!` token stays hidden when the check cannot prove the invoker
/// could read it). Root reads anything.
fn invoker_can_read_file(meta_uid: u32, meta_gid: u32, mode: u32, uid: u32, gid: u32) -> bool {
    if uid == 0 {
        return true;
    }
    if uid == meta_uid {
        mode & 0o400 != 0
    } else if gid == meta_gid {
        mode & 0o040 != 0
    } else {
        mode & 0o004 != 0
    }
}

/// The `#!` interpreter token of a script launch file, when the
/// invoker could read the file itself. The refusal runs as the
/// observer (possibly root via sudo): an unknown invoker or unreadable
/// metadata hides the token (fail-closed). Only the first
/// whitespace-delimited word is ever shown, never flag values.
fn visible_script_token(launch_file: &File, invoker: Option<(u32, u32)>) -> Option<String> {
    let token = script_interpreter(launch_file)?;
    let visible = launch_file
        .metadata()
        .ok()
        .and_then(|meta| {
            let (uid, gid) = invoker?;
            Some(invoker_can_read_file(
                meta.uid(),
                meta.gid(),
                meta.mode(),
                uid,
                gid,
            ))
        })
        .unwrap_or(false);
    visible.then_some(token)
}

/// A script that starts a snap application, refused with the snap reason.
/// `token` is `None` when the invoker could not read the file: the
/// refusal then names no interpreter. Control bytes in the token, the
/// name, the launcher and the path render escaped: the refusal is
/// printed to a terminal.
fn script_snap_refusal_error(
    resolved: &Path,
    token: Option<&str>,
    name: &str,
    launcher: &Path,
) -> io::Error {
    let resolved_text = resolved.display().to_string();
    let resolved = crate::render::escape_controls(&resolved_text);
    let name = crate::render::escape_controls(name);
    let launcher_text = launcher.display().to_string();
    let launcher = crate::render::escape_controls(&launcher_text);
    let head = match token {
        Some(token) => {
            let token = crate::render::escape_controls(token);
            format!(
                "{resolved} is a script for {token} that starts the snap application {name} \
                 ({launcher})"
            )
        }
        None => {
            format!("{resolved} is a script that starts the snap application {name} ({launcher})")
        }
    };
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{head}: {}", snap_refusal_tail(&name)),
    )
}

/// The invoker identity the runnable pre-check reads files as,
/// fail-closed: an unresolvable `--user` leaves no invoker, so
/// interpreter tokens hide instead of leaking through the observer's
/// own readability.
fn invoker_for_runnable_check(user: Option<&OsStr>) -> Option<(u32, u32)> {
    ChildIdentity::for_run_selection(user)
        .ok()
        .map(|identity| (identity.uid, identity.gid))
}

/// Refuses a command that cannot run as an owned target by name, before
/// anything is forked. Name errors precede hazard errors: what cannot
/// run is refused before any kernel verdict is consulted.
fn check_owned_target_runnable(
    program: &OsStr,
    args: &[OsString],
    user: Option<&OsStr>,
) -> io::Result<()> {
    let probes = SnapProbes {
        exists: &|candidate: &Path| std::fs::symlink_metadata(candidate).is_ok(),
        is_runnable: &snap_path_candidate_is_runnable,
        resolve: &|candidate: &Path| std::fs::canonicalize(candidate).ok(),
    };
    check_owned_target_runnable_with(
        program,
        args,
        std::env::var_os("PATH").as_deref(),
        &std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/")),
        invoker_for_runnable_check(user),
        &probes,
    )
}

/// [`check_owned_target_runnable`] with injectable environment (search
/// path, working directory, invoker identity) and filesystem probes, so
/// tests pin the refusal without touching `/snap/bin` or the process
/// environment. Production passes the real values; behavior is identical.
fn check_owned_target_runnable_with(
    program: &OsStr,
    args: &[OsString],
    path: Option<&OsStr>,
    cwd: &Path,
    invoker: Option<(u32, u32)>,
    probes: &SnapProbes,
) -> io::Result<()> {
    if let Some(refusal) = snap_launcher_refusal(program, args, path, cwd, probes) {
        return Err(refusal);
    }
    let resolved = resolve_program_in_path(program, path)?;
    let launch_file = File::open(&resolved)?;
    // Anything but a runnable ELF or script refuses here, by name,
    // before anything is forked.
    let (kind, _) = classify_launch_file(&launch_file)?;
    // A script that starts a snap application (Ubuntu's /usr/bin/firefox
    // wrapper) still cannot run here: snap-confine needs its file
    // capabilities, which the owned child's no_new_privs withholds. Lstat
    // only: the launcher is a symlink, and its target's state is
    // irrelevant to the refusal.
    if kind == LaunchKind::Script
        && let Some(file_name) = resolved.file_name()
    {
        let launcher = Path::new(SNAP_LAUNCHER_DIR).join(file_name);
        if (probes.exists)(&launcher) {
            let name = file_name.to_string_lossy();
            let token = visible_script_token(&launch_file, invoker);
            return Err(script_snap_refusal_error(
                &resolved,
                token.as_deref(),
                &name,
                &launcher,
            ));
        }
    }
    Ok(())
}

/// The credential selection for the owned child, before any account
/// lookup: `sudo_drop` names the sudo path, where the parent still has
/// to resolve the invoker's account below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SelectedIdentity {
    uid: libc::uid_t,
    gid: libc::gid_t,
    sudo_drop: bool,
}

/// One passwd row an account-drop path consumes: the account name, home
/// directory, login shell, and ids. Values come from the account database,
/// never from the environment — the child-environment rule that values
/// are never read still holds, because nothing here reads env values.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PasswdRecord {
    name: OsString,
    home: OsString,
    shell: OsString,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

/// The target account's session as an account-drop path restores it:
/// passwd identity plus the supplementary group list (mirroring initgroups,
/// so the primary group is included) and the runtime directory, but only
/// when that directory is provably the account's own. Both the sudo-drop
/// path (the invoker) and `--user` (the named account) restore this shape.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InvokerAccount {
    user: OsString,
    home: OsString,
    shell: OsString,
    groups: Vec<libc::gid_t>,
    xdg_runtime_dir: Option<OsString>,
}

/// Account-database probes for target-account resolution, injectable for
/// tests: `passwd` reads one passwd row by uid, `passwd_by_name` by name,
/// `grouplist` reads the initgroups list for a name, `dir_owner` reports
/// `(is_dir, owner)` for a path. Production passes the real database;
/// behavior is identical.
struct InvokerProbes<'a> {
    passwd: &'a dyn Fn(libc::uid_t) -> Option<PasswdRecord>,
    passwd_by_name: &'a dyn Fn(&OsStr) -> Option<PasswdRecord>,
    grouplist: &'a dyn Fn(&OsStr, libc::gid_t) -> Option<Vec<libc::gid_t>>,
    dir_owner: &'a dyn Fn(&Path) -> Option<(bool, libc::uid_t)>,
}

/// What `setgroups` accepts on Linux (`NGROUPS_MAX`); a longer resolved
/// list is refused in the parent with the plain groups message rather
/// than failing inside the fork child.
const MAX_SUPPLEMENTARY_GROUPS: usize = 65536;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ChildIdentity {
    uid: libc::uid_t,
    gid: libc::gid_t,
    sudo_drop: Option<InvokerAccount>,
    run_as: Option<InvokerAccount>,
}

impl ChildIdentity {
    /// The restored account session, if either account-drop path selected
    /// one: at most one of `sudo_drop` and `run_as` is ever set, because
    /// an explicit `--user` replaces the sudo default.
    fn restored(&self) -> Option<&InvokerAccount> {
        self.sudo_drop.as_ref().or(self.run_as.as_ref())
    }

    #[cfg(test)]
    fn for_invoker() -> io::Result<Self> {
        Self::for_run_selection(None)
    }

    /// The owned child's identity: an explicit `--user` resolves that
    /// account, otherwise the default (under sudo the invoker with its
    /// restored session, otherwise the observer itself).
    fn for_run_selection(user: Option<&OsStr>) -> io::Result<Self> {
        let mut uids = [0; 3];
        let mut gids = [0; 3];
        // SAFETY: each call receives three valid output pointers.
        if unsafe { libc::getresuid(&mut uids[0], &mut uids[1], &mut uids[2]) } != 0
            || unsafe { libc::getresgid(&mut gids[0], &mut gids[1], &mut gids[2]) } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Self::for_run_selection_with(
            uids,
            gids,
            std::env::var_os("SUDO_UID").as_deref(),
            std::env::var_os("SUDO_GID").as_deref(),
            user,
            &InvokerProbes {
                passwd: &production_passwd_lookup,
                passwd_by_name: &production_passwd_by_name,
                grouplist: &production_group_lookup,
                dir_owner: &production_dir_owner,
            },
        )
    }

    #[cfg(test)]
    fn for_invoker_with(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        sudo_uid: Option<&OsStr>,
        sudo_gid: Option<&OsStr>,
        probes: &InvokerProbes,
    ) -> io::Result<Self> {
        Self::for_run_selection_with(uids, gids, sudo_uid, sudo_gid, None, probes)
    }

    fn for_run_selection_with(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        sudo_uid: Option<&OsStr>,
        sudo_gid: Option<&OsStr>,
        user: Option<&OsStr>,
        probes: &InvokerProbes,
    ) -> io::Result<Self> {
        if let Some(user) = user {
            return Self::for_explicit_user(uids, gids, user, probes);
        }
        let selected = Self::from_ids(uids, gids, sudo_uid, sudo_gid)?;
        let sudo_drop = if selected.sudo_drop {
            Some(resolve_invoker_account_with(
                selected.uid,
                selected.gid,
                probes,
            )?)
        } else {
            None
        };
        Ok(Self {
            uid: selected.uid,
            gid: selected.gid,
            sudo_drop,
            run_as: None,
        })
    }

    /// The `--user` selection (owner decision RUN-USER, like `strace -u`):
    /// the named account with its groups and home environment, resolved
    /// here in the parent. Needs root; `--user root` stays root on purpose.
    /// A set-id observer is refused exactly like the default path refuses
    /// it, before the root check.
    fn for_explicit_user(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        user: &OsStr,
        probes: &InvokerProbes,
    ) -> io::Result<Self> {
        if uids != [uids[1]; 3] || gids != [gids[1]; 3] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing owned child with set-id observer credentials",
            ));
        }
        if uids[1] != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "--user needs root (sudo)",
            ));
        }
        let display = crate::render::escape_controls(&user.to_string_lossy()).into_owned();
        let unknown = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("--user {display}: unknown account"),
            )
        };
        // An all-digit value names a uid; anything else names an account.
        // Linux argv cannot carry NUL, but the lookup treats one as unknown
        // rather than truncating the name.
        let bytes = std::os::unix::ffi::OsStrExt::as_bytes(user);
        let record = if !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit) {
            // Like `from_ids`, uid 2^32-1 is no account: `setresuid(-1)`
            // would be a silent no-change, so refuse before any lookup.
            let uid: libc::uid_t = bytes
                .iter()
                .fold(0u64, |acc, digit| {
                    acc.saturating_mul(10)
                        .saturating_add(u64::from(digit - b'0'))
                })
                .try_into()
                .map_err(|_| unknown())
                .and_then(|uid: libc::uid_t| {
                    (uid != u32::MAX).then_some(uid).ok_or_else(unknown)
                })?;
            (probes.passwd)(uid).filter(|record| record.uid == uid)
        } else {
            (probes.passwd_by_name)(user)
        };
        // M3: gid 2^32-1 is no account either (like uid MAX, setresgid(-1)
        // would be a silent no-change).
        let record = record
            .filter(|record| {
                !record.name.is_empty() && record.uid != u32::MAX && record.gid != u32::MAX
            })
            .ok_or_else(unknown)?;
        // M4: only "root" and "0" may resolve to uid 0; any other spelling
        // naming uid 0 (an alias, "00", "000") refuses as unknown.
        if record.uid == 0 && bytes != b"root" && bytes != b"0" {
            return Err(unknown());
        }
        let session = finish_account_session(record.uid, &record, probes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("--user {display}: cannot resolve supplementary groups"),
            )
        })?;
        Ok(Self {
            uid: record.uid,
            gid: record.gid,
            sudo_drop: None,
            run_as: Some(session),
        })
    }

    fn from_ids(
        uids: [libc::uid_t; 3],
        gids: [libc::gid_t; 3],
        sudo_uid: Option<&OsStr>,
        sudo_gid: Option<&OsStr>,
    ) -> io::Result<SelectedIdentity> {
        if uids != [uids[1]; 3] || gids != [gids[1]; 3] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing owned child with set-id observer credentials",
            ));
        }
        if uids[1] != 0 {
            if gids[1] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing owned child with root group credentials",
                ));
            }
            return Ok(SelectedIdentity {
                uid: uids[1],
                gid: gids[1],
                sudo_drop: false,
            });
        }
        let parse = |name: &str, value: Option<&OsStr>| -> io::Result<u32> {
            let value = value
                .filter(|value| {
                    !value.as_bytes().is_empty() && value.as_bytes().iter().all(u8::is_ascii_digit)
                })
                .and_then(|value| value.to_str())
                .and_then(|value| value.parse().ok())
                .filter(|value| *value != 0 && *value != u32::MAX)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("root observer requires a valid non-root {name}"),
                    )
                })?;
            Ok(value)
        };
        Ok(SelectedIdentity {
            uid: parse("SUDO_UID", sudo_uid)?,
            gid: parse("SUDO_GID", sudo_gid)?,
            sudo_drop: true,
        })
    }
}

/// Resolves the sudo-drop target account in the parent, before the fork;
/// the child only applies the resolved list through raw syscalls (name
/// service calls are not async-signal-safe). The passwd row must exist
/// and name `gid` as its primary group (message unchanged), and the
/// initgroups list must resolve to a non-empty settable list. An
/// unresolvable account refuses with a plain message before anything is
/// forked, attached, or released.
fn resolve_invoker_account_with(
    uid: libc::uid_t,
    gid: libc::gid_t,
    probes: &InvokerProbes,
) -> io::Result<InvokerAccount> {
    // M2: the row must name the requested uid, not just a non-empty name.
    let record = (probes.passwd)(uid).filter(|record| !record.name.is_empty() && record.uid == uid);
    let Some(record) = record else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SUDO_UID/SUDO_GID do not name one existing account",
        ));
    };
    if record.gid != gid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SUDO_UID/SUDO_GID do not name one existing account",
        ));
    }
    finish_account_session(uid, &record, probes).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cannot resolve supplementary groups for the sudo invoker",
        )
    })
}

/// The initgroups list plus the provable runtime directory for a resolved
/// passwd row, shared by the sudo-drop and `--user` paths. `None` names a
/// group list that cannot be applied (unresolvable, empty, or past the
/// kernel limit); each caller phrases that refusal for its own selection.
/// An unprovable runtime dir is skipped, never a refusal.
fn finish_account_session(
    uid: libc::uid_t,
    record: &PasswdRecord,
    probes: &InvokerProbes,
) -> Option<InvokerAccount> {
    let mut groups = (probes.grouplist)(&record.name, record.gid).unwrap_or_default();
    groups.sort_unstable();
    groups.dedup();
    if groups.is_empty() || groups.len() > MAX_SUPPLEMENTARY_GROUPS {
        return None;
    }
    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    let xdg_runtime_dir = match (probes.dir_owner)(&runtime_dir) {
        Some((true, owner)) if owner == uid => Some(runtime_dir.into_os_string()),
        _ => None,
    };
    Some(InvokerAccount {
        user: record.name.clone(),
        home: record.home.clone(),
        shell: record.shell.clone(),
        groups,
        xdg_runtime_dir,
    })
}

/// The `--user` preflight `main` runs before `run_owned` does anything:
/// needs root, a non-set-id observer, and a resolvable account with a
/// settable group list. On success the spawn resolves the same selection
/// again; a database change in between still refuses at the spawn, with
/// the same plain message but the spawn's exit status.
pub fn check_run_user(user: &OsStr) -> Result<(), String> {
    ChildIdentity::for_run_selection(Some(user))
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Copies one passwd string field out of the `getpwuid_r` buffer.
unsafe fn passwd_field(value: *mut libc::c_char) -> Option<OsString> {
    if value.is_null() {
        return None;
    }
    // SAFETY: the caller guarantees a live NUL-terminated string.
    let bytes = unsafe { std::ffi::CStr::from_ptr(value) }.to_bytes();
    Some(OsStr::from_bytes(bytes).to_os_string())
}

fn production_passwd_lookup(uid: libc::uid_t) -> Option<PasswdRecord> {
    passwd_lookup(|account, buffer, len, result| {
        // SAFETY: account, buffer, and result are valid writable storage for getpwuid_r.
        unsafe { libc::getpwuid_r(uid, account, buffer, len, result) }
    })
}

/// One passwd row by account name, for `--user`, via `getpwnam_r`. A name
/// that cannot reach the lookup (an embedded NUL, impossible from argv)
/// resolves to no account rather than a truncated one.
fn production_passwd_by_name(user: &OsStr) -> Option<PasswdRecord> {
    let name = CString::new(user.as_bytes()).ok()?;
    passwd_lookup(|account, buffer, len, result| {
        // SAFETY: account, buffer, and result are valid writable storage
        // for getpwnam_r; name is NUL-terminated.
        unsafe { libc::getpwnam_r(name.as_ptr(), account, buffer, len, result) }
    })
}

/// One passwd row through a reentrant lookup, growing the buffer on
/// `ERANGE` up to 1 MiB. Returns `None` on any lookup failure.
fn passwd_lookup(
    fill: impl Fn(*mut libc::passwd, *mut libc::c_char, usize, *mut *mut libc::passwd) -> libc::c_int,
) -> Option<PasswdRecord> {
    let mut capacity = 16 * 1024;
    loop {
        let mut account = unsafe { std::mem::zeroed::<libc::passwd>() };
        let mut result = std::ptr::null_mut();
        let mut buffer = vec![0; capacity];
        let status = fill(
            &mut account,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut result,
        );
        if status == libc::ERANGE {
            capacity *= 2;
            if capacity > 1024 * 1024 {
                return None;
            }
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: on success the pointers name NUL-terminated strings owned by `buffer`.
        return Some(PasswdRecord {
            name: unsafe { passwd_field(account.pw_name) }?,
            home: unsafe { passwd_field(account.pw_dir) }?,
            shell: unsafe { passwd_field(account.pw_shell) }?,
            uid: account.pw_uid,
            gid: account.pw_gid,
        });
    }
}

/// The initgroups list for `user` with primary group `gid`, mirroring
/// what a direct login would set: `getgrouplist` includes `gid` itself.
fn production_group_lookup(user: &OsStr, gid: libc::gid_t) -> Option<Vec<libc::gid_t>> {
    let name = CString::new(user.as_bytes()).ok()?;
    let mut capacity: usize = 16;
    loop {
        let mut groups = vec![0 as libc::gid_t; capacity];
        let mut count = capacity as libc::c_int;
        // SAFETY: name is NUL-terminated; groups and count are valid writable storage.
        let status =
            unsafe { libc::getgrouplist(name.as_ptr(), gid, groups.as_mut_ptr(), &mut count) };
        if status == -1 {
            let needed = usize::try_from(count).unwrap_or(0);
            if needed <= capacity || needed > MAX_SUPPLEMENTARY_GROUPS {
                return None;
            }
            capacity = needed;
            continue;
        }
        groups.truncate(usize::try_from(count).unwrap_or(0).min(groups.len()));
        return Some(groups);
    }
}

fn production_dir_owner(path: &Path) -> Option<(bool, libc::uid_t)> {
    // M1: the runtime dir proves only under a trusted /run/user (root-owned,
    // not group/other-writable, not a symlink); a symlink at the target is
    // not a dir (lstat, never stat).
    if !runtime_dir_parent_trusted(Path::new("/run/user")) {
        return None;
    }
    let metadata = std::fs::symlink_metadata(path).ok()?;
    Some((metadata.is_dir(), metadata.uid()))
}

/// Whether a `/run/user`-style parent may vouch for a runtime dir: a real
/// dir (not a symlink), owned by root, not group/other-writable.
fn runtime_dir_parent_trusted(parent: &Path) -> bool {
    let Ok(metadata) = std::fs::symlink_metadata(parent) else {
        return false;
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return false;
    }
    if metadata.uid() != 0 {
        return false;
    }
    metadata.mode() & 0o022 == 0
}

/// Whether `run` withholds an environment variable from its owned child.
/// The child otherwise inherits the observer's environment unchanged, so the
/// workload behaves exactly as without p11scope. Only p11scope's own control
/// inputs are withheld, by name (values are never inspected here):
/// - `SUDO_*`: the whole sudo namespace (`SUDO_UID`/`SUDO_GID` consumed as
///   the default target-account selection, plus `SUDO_USER`,
///   `SUDO_COMMAND`, `SUDO_HOME`, `SUDO_TTY`, and any future addition).
///   They describe the observer's launch, not the workload; a bare
///   execution has none, so keeping any of them would mislead the child.
/// - `P11SCOPE_*`: p11scope's own control namespace (observer and test
///   controls); never workload input, and passing them on would confuse a
///   nested p11scope run.
fn child_env_controlled(name: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let bytes = name.as_bytes();
    bytes.starts_with(b"SUDO_") || bytes.starts_with(b"P11SCOPE_")
}

/// The owned child's environment: the observer's variables unchanged,
/// except [`child_env_controlled`]. Names are matched; values pass
/// through opaquely and are never read or logged.
fn child_environment(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> io::Result<Vec<CString>> {
    variables
        .into_iter()
        .filter(|(name, _)| !child_env_controlled(name))
        .map(|(name, value)| {
            let mut entry = name.into_vec();
            entry.push(b'=');
            entry.extend(value.into_vec());
            CString::new(entry).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "environment contains NUL")
            })
        })
        .collect()
}

/// The one stderr line naming variables withheld from the owned child,
/// or `None` when nothing was withheld. Names only, sorted and escaped;
/// values are never included (environment values are never captured).
fn child_env_removal_notice(
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Option<String> {
    let mut removed: Vec<String> = variables
        .into_iter()
        .filter(|(name, _)| child_env_controlled(name))
        .map(|(name, _)| crate::render::escape_controls(&name.to_string_lossy()).into_owned())
        .collect();
    removed.sort();
    removed.dedup();
    if removed.is_empty() {
        return None;
    }
    Some(format!(
        "p11scope: run: removed {} environment variable{} from the child: {}",
        removed.len(),
        if removed.len() == 1 { "" } else { "s" },
        removed.join(", ")
    ))
}

/// The `-v` removal notice for a spawn: `Some` only when verbose and a
/// controlled variable was actually withheld. Without `-v` the spawn
/// stays quiet even when variables were removed.
fn verbose_removal_notice(
    verbose: bool,
    variables: impl IntoIterator<Item = (OsString, OsString)>,
) -> Option<String> {
    verbose
        .then(|| child_env_removal_notice(variables))
        .flatten()
}

/// The sudo-drop environment overrides: `USER`/`LOGNAME` always, `HOME`
/// and `SHELL` from the invoker's passwd row when the row names them,
/// `XDG_RUNTIME_DIR` when the runtime directory is provably the
/// invoker's own. Names and values alike come from the account database
/// and these fixed override names — never from reading the inherited
/// environment's values. An empty passwd field leaves the inherited
/// value alone rather than writing an empty one.
fn drop_env_overrides(drop: &InvokerAccount) -> Vec<(OsString, OsString)> {
    let mut overrides = Vec::with_capacity(5);
    overrides.push((OsString::from("USER"), drop.user.clone()));
    overrides.push((OsString::from("LOGNAME"), drop.user.clone()));
    if !drop.home.is_empty() {
        overrides.push((OsString::from("HOME"), drop.home.clone()));
    }
    if !drop.shell.is_empty() {
        overrides.push((OsString::from("SHELL"), drop.shell.clone()));
    }
    if let Some(dir) = &drop.xdg_runtime_dir {
        overrides.push((OsString::from("XDG_RUNTIME_DIR"), dir.clone()));
    }
    overrides
}

/// Drops `MAIL` from an already-filtered child environment. The account
/// database names no mailbox, so on an account-drop path the inherited
/// value (under sudo, root's mailbox) would misdescribe the new account;
/// without a drop the inherited value already describes the child and is
/// kept. Name-matched; the value is never read.
fn strip_drop_mail(environment: &mut Vec<CString>) {
    environment.retain(|entry| {
        entry
            .to_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .is_none_or(|name| name != b"MAIL")
    });
}

/// Drops an inherited `XDG_RUNTIME_DIR` from an already-filtered child
/// environment on every account-drop path, before the overrides re-add
/// only a provable directory. The inherited value names the observer's
/// runtime dir (under sudo, root's `/run/user/0`), which would misdescribe
/// the new account; without a drop the inherited value already describes
/// the child and is kept. Name-matched; the value is never read.
fn strip_drop_xdg_runtime_dir(environment: &mut Vec<CString>) {
    environment.retain(|entry| {
        entry
            .to_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .is_none_or(|name| name != b"XDG_RUNTIME_DIR")
    });
}

/// Applies account-drop overrides to an already-filtered child environment:
/// every entry naming an overridden variable is replaced by the
/// account-database value. An empty override list changes nothing, so
/// the non-drop path keeps byte-identical passthrough.
fn apply_env_overrides(
    environment: &mut Vec<CString>,
    overrides: &[(OsString, OsString)],
) -> io::Result<()> {
    if overrides.is_empty() {
        return Ok(());
    }
    environment.retain(|entry| {
        let name = entry
            .to_bytes()
            .split(|byte| *byte == b'=')
            .next()
            .unwrap_or_default();
        !overrides.iter().any(|(key, _)| key.as_bytes() == name)
    });
    for (name, value) in overrides {
        let mut entry = name.clone().into_vec();
        entry.push(b'=');
        entry.extend(value.clone().into_vec());
        environment.push(CString::new(entry).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment override contains NUL",
            )
        })?);
    }
    Ok(())
}

/// The one `-v` line naming the sudo-drop identity. Plain text, one
/// line, stderr only: the command spelling is the operator's own argv
/// and the user is the passwd name, never `SUDO_USER`, with its uid.
/// Both are escaped, so a hostile argv or account name cannot inject a
/// terminal escape.
fn sudo_drop_notice(program: &OsStr, user: &OsStr, uid: libc::uid_t) -> String {
    format!(
        "running {} as {} (uid {}) (groups and home restored)",
        crate::render::escape_controls(&program.to_string_lossy()),
        crate::render::escape_controls(&user.to_string_lossy()),
        uid
    )
}

/// The one `-v` line naming the `--user` identity: the requested account
/// with its uid, likewise escaped and stderr-only.
fn run_as_notice(program: &OsStr, user: &OsStr, uid: libc::uid_t) -> String {
    format!(
        "running {} as {} (uid {})",
        crate::render::escape_controls(&program.to_string_lossy()),
        crate::render::escape_controls(&user.to_string_lossy()),
        uid
    )
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

unsafe fn last_errno() -> i32 {
    // SAFETY: errno storage is thread-local and readable in this post-fork thread.
    unsafe { *libc::__errno_location() }
}

/// Closes every descriptor from 3 up except `keep`, then marks the kept ones
/// close-on-exec, in a fork child before it can block (DR-RUN-FD).
///
/// Close-on-exec alone is not enough before the exec. A child waiting behind
/// its release barrier, or stopped there, never execs, and until it does it
/// pins whatever the parent had open at the fork: in particular the handoff
/// pipes of a sibling another thread was spawning at that moment. That
/// sibling's exec EOF then never arrives, and its release runs into the
/// deadline although its command is already running.
///
/// Async-signal-safe: stack data and raw syscalls only. Keep entries below 3
/// are ignored: stdio is never closed, and Rust std reopens /dev/null on any
/// closed fd 0-2 at startup, so a keep below 3 can only name stdio itself.
unsafe fn close_inherited_descriptors<const N: usize>(
    mut keep: [i32; N],
    use_close_range: bool,
) -> std::result::Result<(), i32> {
    // Insertion sort: N is tiny and this runs after fork.
    for index in 1..N {
        let mut at = index;
        while at > 0 && keep[at - 1] > keep[at] {
            keep.swap(at - 1, at);
            at -= 1;
        }
    }
    let mut closer = GapCloser {
        use_close_range,
        enum_dir: ENUM_DIR_UNOPENED,
    };
    let mut first = 3u32;
    for fd in keep {
        let Ok(fd) = u32::try_from(fd) else {
            continue;
        };
        if fd < first {
            continue;
        }
        if fd > first {
            unsafe { closer.close(first, fd - 1, &keep) }?;
        }
        first = fd + 1;
    }
    unsafe { closer.close(first, u32::MAX, &keep) }?;
    for fd in keep {
        if fd > 2 && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(unsafe { last_errno() });
        }
    }
    // The enumeration handle is this close's own tool, not a kept pipe: the
    // pre-exec child must not hold it at its barrier.
    if closer.enum_dir > 2 {
        unsafe { libc::close(closer.enum_dir) };
    }
    Ok(())
}

/// `GapCloser::enum_dir` before the fallback first needs it.
const ENUM_DIR_UNOPENED: i32 = -2;

/// The closer's per-run state, on the fork child's stack. `close_range` is
/// tried until it is refused; from then on every gap uses the fallback, so a
/// later `close_range` success can never close the enumeration handle. That
/// handle opens only on the first refusal: the common path costs no
/// `/proc` lookup per spawn.
struct GapCloser {
    use_close_range: bool,
    /// The child's own `/proc/self/fd` handle: `ENUM_DIR_UNOPENED` until the
    /// fallback first runs, then the handle or -1 (unavailable: each gap
    /// degrades to the bounded sweep).
    enum_dir: i32,
}

impl GapCloser {
    /// Closes `first..=last`. A fork child has a private descriptor table, so
    /// plain `close_range` (no CLOSE_RANGE_UNSHARE) closes exactly this
    /// child's copies. Where `close_range` is unavailable (ENOSYS before
    /// Linux 5.9) or denied (a seccomp policy answering EPERM), close exactly
    /// the enumerated open descriptors in range: a bounded sweep to the soft
    /// RLIMIT_NOFILE would miss inheritable descriptors above the current
    /// limit (opened before the limit was lowered) and leak them into the
    /// workload. Only when `/proc` is unavailable, sweep one by one to the
    /// hard limit. Async-signal-safe: raw syscalls and stack data only.
    unsafe fn close(
        &mut self,
        first: u32,
        last: u32,
        keep: &[i32],
    ) -> std::result::Result<(), i32> {
        if self.use_close_range {
            if unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) } == 0 {
                return Ok(());
            }
            let errno = unsafe { last_errno() };
            if errno != libc::ENOSYS && errno != libc::EPERM {
                return Err(errno);
            }
            self.use_close_range = false;
        }
        if self.enum_dir == ENUM_DIR_UNOPENED {
            self.enum_dir = unsafe { open_own_fd_enumeration(keep) };
        }
        if unsafe { close_enumerated_range(first, last, self.enum_dir) } {
            return Ok(());
        }
        unsafe { close_sweep_range(first, last) }
    }
}

/// Opens the fork child's own `/proc/self/fd` for the fallback enumeration.
/// Runs in the child: a pre-fork handle would view the parent's live table,
/// which churns under parallelism and diverges as this child closes, so
/// entries would be missed. When the table is dense under a lowered
/// RLIMIT_NOFILE and no free number exists (EMFILE), closes one sacrificial
/// non-keep descriptor below the soft limit — doomed anyway — to free a
/// number first. Async-signal-safe: raw syscalls and stack data only, no
/// allocation. Returns -1 when `/proc` is unavailable or no number can be
/// freed, in which case the fallback degrades to the bounded sweep.
unsafe fn open_own_fd_enumeration(keep: &[i32]) -> i32 {
    // "/proc/self/fd" with its NUL, passed to raw open without allocation.
    const SELF_FD: &[u8; 14] = b"/proc/self/fd\0";
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    // SAFETY: raw open of a static path; O_CLOEXEC so the handle never
    // survives an untimely exec.
    let dir = unsafe { libc::open(SELF_FD.as_ptr().cast(), flags) };
    if dir >= 0 {
        return dir;
    }
    if unsafe { last_errno() } != libc::EMFILE {
        return -1;
    }
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut limit,
        )
    } != 0
    {
        return -1;
    }
    // EMFILE means every number below the soft limit is open, so a victim
    // is found within a handful of probes (or every one is a keep, and
    // there is honestly no room).
    let soft = limit.rlim_cur.min(1 << 20) as u32;
    let mut victim = 3u32;
    while victim < soft {
        if !keep.contains(&(victim as i32)) {
            // SAFETY: fcntl probe of one number, then its close.
            if unsafe { libc::fcntl(victim as i32, libc::F_GETFD) } >= 0 {
                unsafe { libc::close(victim as i32) };
                break;
            }
        }
        victim += 1;
    }
    if victim >= soft {
        return -1;
    }
    // SAFETY: as above; the freed number below the soft limit is taken.
    let dir = unsafe { libc::open(SELF_FD.as_ptr().cast(), flags) };
    if dir >= 0 { dir } else { -1 }
}

/// Closes exactly the open descriptors in `first..=last` but `enum_dir`
/// itself, listed from the child's own `/proc/self/fd` handle with raw
/// `getdents64` into a stack buffer (the way glibc's closefrom does it).
/// Async-signal-safe: raw syscalls and stack data only, no allocation.
/// Collects the whole in-range set before closing anything. procfs positions
/// this directory by descriptor number, so closing mid-scan would not skip
/// entries there; collecting first just keeps the scan independent of that
/// filesystem detail, at the price of a bounded set. Returns false on any
/// enumeration error or an overfull set (more than 8192 in range), so the
/// caller falls back to the bounded sweep.
unsafe fn close_enumerated_range(first: u32, last: u32, enum_dir: i32) -> bool {
    if enum_dir < 0 {
        return false;
    }
    // Rewind: every gap scans the handle from the start (a previous gap left
    // it at EOF). A failed rewind degrades to the bounded sweep.
    // SAFETY: lseek on the live enumeration handle with constant arguments.
    if unsafe { libc::lseek(enum_dir, 0, libc::SEEK_SET) } != 0 {
        return false;
    }
    let mut listed = [0u32; 8192];
    let mut count = 0usize;
    let mut entries = [0u8; 4096];
    loop {
        // SAFETY: getdents64 fills the stack buffer; enum_dir is the live
        // child-owned handle, never closed before this scan.
        let filled = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                enum_dir,
                entries.as_mut_ptr(),
                entries.len(),
            )
        };
        if filled == 0 {
            break;
        }
        if filled < 0 {
            return false;
        }
        let filled = filled as usize;
        let mut at = 0;
        while at + 19 < filled {
            // linux_dirent64: d_ino u64, d_off i64, d_reclen u16 at 16,
            // d_type u8 at 18, NUL-terminated d_name at 19. Plain byte
            // reads: the stack buffer is only 1-aligned.
            let reclen = u16::from_ne_bytes([entries[at + 16], entries[at + 17]]) as usize;
            if reclen == 0 {
                return false;
            }
            let name = at + 19;
            let limit = at.saturating_add(reclen).min(filled);
            let mut end = name;
            while end < limit && entries[end] != 0 {
                end += 1;
            }
            if end < limit {
                let mut fd = 0u64;
                let mut digits = 0u32;
                for byte in &entries[name..end] {
                    // Non-numeric names (`.`, `..`) never name a descriptor.
                    if !byte.is_ascii_digit() {
                        digits = 0;
                        break;
                    }
                    fd = fd
                        .saturating_mul(10)
                        .saturating_add(u64::from(*byte - b'0'));
                    if fd > u64::from(u32::MAX) {
                        digits = 0;
                        break;
                    }
                    digits += 1;
                }
                if digits > 0 {
                    let fd = fd as u32;
                    if fd >= first && fd <= last && fd != enum_dir as u32 {
                        if count == listed.len() {
                            return false;
                        }
                        listed[count] = fd;
                        count += 1;
                    }
                }
            }
            at = at.saturating_add(reclen);
        }
        // Well-formed batches tile exactly; a short batch is malformed.
        if at != filled {
            return false;
        }
    }
    for listed in &listed[..count] {
        // Each number was listed exactly once above; Linux close never
        // needs a retry.
        unsafe { libc::close(*listed as i32) };
    }
    true
}

/// Sweeps `first..=last` closed one descriptor at a time, up to the hard
/// RLIMIT_NOFILE capped at 2^20 (fs.nr_open). Last resort when `/proc` is
/// unavailable: the hard limit still bounds every number the process could
/// hold below fs.nr_open, but not an inheritable descriptor above it (only
/// the enumeration reaches those). Async-signal-safe.
unsafe fn close_sweep_range(first: u32, last: u32) -> std::result::Result<(), i32> {
    let mut limit = libc::rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe {
        libc::syscall(
            libc::SYS_prlimit64,
            0,
            libc::RLIMIT_NOFILE,
            std::ptr::null::<libc::rlimit64>(),
            &mut limit,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let end = limit.rlim_max.min(1 << 20) as u32;
    let mut fd = first;
    while fd < end && fd <= last {
        // EBADF for a free slot is expected; Linux close never needs a retry.
        unsafe { libc::close(fd as i32) };
        fd += 1;
    }
    Ok(())
}

unsafe fn harden_owned_child(identity: &ChildIdentity) -> std::result::Result<(), i32> {
    if unsafe { libc::syscall(libc::SYS_prctl, libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if let Some(drop) = identity.restored() {
        // Before setresgid/setresuid: only root may change the group list.
        // The list was resolved in the parent (name service calls are not
        // async-signal-safe); the child only applies it.
        if unsafe { libc::syscall(libc::SYS_setgroups, drop.groups.len(), drop.groups.as_ptr()) }
            != 0
        {
            return Err(unsafe { last_errno() });
        }
    }
    if unsafe {
        libc::syscall(
            libc::SYS_setresgid,
            identity.gid,
            identity.gid,
            identity.gid,
        )
    } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_setresuid,
                identity.uid,
                identity.uid,
                identity.uid,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    if unsafe { libc::syscall(libc::SYS_capset, &mut header, data.as_ptr()) } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_prctl,
                libc::PR_CAP_AMBIENT,
                libc::PR_CAP_AMBIENT_CLEAR_ALL,
                0,
                0,
                0,
            )
        } != 0
    {
        return Err(unsafe { last_errno() });
    }
    let mut uids = [0; 3];
    let mut gids = [0; 3];
    let mut actual_caps = [CapData {
        effective: u32::MAX,
        permitted: u32::MAX,
        inheritable: u32::MAX,
    }; 2];
    if unsafe {
        libc::syscall(
            libc::SYS_getresuid,
            uids.as_mut_ptr(),
            uids.as_mut_ptr().add(1),
            uids.as_mut_ptr().add(2),
        )
    } != 0
        || unsafe {
            libc::syscall(
                libc::SYS_getresgid,
                gids.as_mut_ptr(),
                gids.as_mut_ptr().add(1),
                gids.as_mut_ptr().add(2),
            )
        } != 0
        || unsafe { libc::syscall(libc::SYS_capget, &mut header, actual_caps.as_mut_ptr()) } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if uids != [identity.uid; 3]
        || gids != [identity.gid; 3]
        || !unsafe { child_groups_match(identity) }
        || actual_caps
            .iter()
            .any(|caps| caps.effective != 0 || caps.permitted != 0 || caps.inheritable != 0)
        || unsafe { libc::syscall(libc::SYS_prctl, libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
    {
        return Err(libc::EPERM);
    }
    Ok(())
}

/// Proves the child runs with the intended group list. The non-drop
/// child keeps whatever it inherited, so there is nothing to prove;
/// the account-dropped child must show exactly the restored list. The
/// count check is unbounded; the exact sorted compare runs when the
/// list fits a small stack buffer (beyond that the count stands alone).
/// The parent sorts the expected list; the child sorts its readback the
/// same way. Async-signal-safe: stack data and raw syscalls only —
/// `identity` is read-only mapped memory, never a lock.
unsafe fn child_groups_match(identity: &ChildIdentity) -> bool {
    const STACK_GROUPS: usize = 128;
    let Some(drop) = identity.restored() else {
        return true;
    };
    let expected = drop.groups.as_slice();
    // SAFETY: raw getgroups syscalls; the stack buffer is valid writable storage.
    let count = unsafe { libc::syscall(libc::SYS_getgroups, 0, std::ptr::null::<libc::gid_t>()) };
    if count < 0 || usize::try_from(count).unwrap_or(usize::MAX) != expected.len() {
        return false;
    }
    if expected.len() > STACK_GROUPS {
        return true;
    }
    let mut actual = [0 as libc::gid_t; STACK_GROUPS];
    let read = unsafe { libc::syscall(libc::SYS_getgroups, expected.len(), actual.as_mut_ptr()) };
    if read < 0 || usize::try_from(read).unwrap_or(usize::MAX) != expected.len() {
        return false;
    }
    let actual = &mut actual[..expected.len()];
    for index in 1..actual.len() {
        let mut at = index;
        while at > 0 && actual[at - 1] > actual[at] {
            actual.swap(at - 1, at);
            at -= 1;
        }
    }
    let actual: &[libc::gid_t] = actual;
    actual == expected
}

#[cfg(test)]
thread_local! {
    /// Runs once in the parent right after the next fork on this thread,
    /// while the new child's handoff pipe ends are still open here: the
    /// window in which a concurrent sibling fork inherits them.
    static AFTER_FORK_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// The production parent-death signal for an owned child: SIGCONT. When
/// the observer dies — exit, abort, SIGKILL, panic — the kernel delivers
/// it to the child: a child the pause holds stopped resumes, and a
/// running child never notices (SIGCONT to an unstopped process is a
/// no-op). Never a killing signal: the observed program outlives its
/// observer. No parent-pid check: if the observer were already gone,
/// nothing could have stopped this child, so a lost resume is
/// impossible. Applied first thing in the fork child and again after the
/// identity change, which may clear it. Test builds overwrite this with
/// the SIGKILL arm below unless they opt out with
/// [`spawn_with_production_parent_death`].
unsafe fn arm_parent_death_continue() -> std::result::Result<(), i32> {
    // SAFETY: raw prctl syscall only; async-signal-safe after fork.
    if unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGCONT,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    Ok(())
}

/// Test builds only: tie an owned fork child's life to the test thread that
/// forked it. A test binary killed without unwinding (a harness `timeout`,
/// SIGINT, SIGKILL, an abort) runs no `Drop`, and an owned child leads its
/// own session, so nothing else ends it: a running pre-exec child still
/// exits on release-pipe EOF, but one a test left stopped (SIGSTOP) or a
/// released command lives on, adopted by init (DR-LEAKED-STOPPED-HOLD).
/// SIGKILL is the parent-death signal because it also ends a stopped child.
/// Applied first thing in the fork child and again after the identity
/// change, which may clear it, in both cases after the production SIGCONT
/// arm above so the test arm wins. A parent that
/// already died before the prctl is caught by the parent-pid check, and a
/// probe that observes production parent-death behaviour
/// opts out with [`spawn_with_production_parent_death`].
#[cfg(test)]
unsafe fn die_with_test_parent(parent: libc::pid_t) -> std::result::Result<(), i32> {
    // SAFETY: raw prctl/getppid syscalls only; async-signal-safe after fork.
    if unsafe {
        libc::syscall(
            libc::SYS_prctl,
            libc::PR_SET_PDEATHSIG,
            libc::SIGKILL,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(unsafe { last_errno() });
    }
    if unsafe { libc::getppid() } != parent {
        unsafe { libc::_exit(127) };
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Whether the next `OwnedChild::spawn` on this thread ties the child
    /// to this thread's life ([`die_with_test_parent`]). On by default in
    /// test builds.
    static TEST_PARENT_DEATH_SIGNAL: std::cell::Cell<bool> =
        const { std::cell::Cell::new(true) };
}

/// Spawns as a release build does, without the test-only parent-death
/// signal: for probes that observe what happens to an owned child when the
/// observer itself dies.
#[cfg(test)]
pub(crate) fn spawn_with_production_parent_death(
    program: OsString,
    args: Vec<OsString>,
) -> io::Result<OwnedChild> {
    TEST_PARENT_DEATH_SIGNAL.with(|on| on.set(false));
    let spawned = OwnedChild::spawn(program, args);
    TEST_PARENT_DEATH_SIGNAL.with(|on| on.set(true));
    spawned
}

#[cfg(test)]
fn run_after_fork_hook() {
    if let Some(hook) = AFTER_FORK_HOOK.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// Owns exactly one fork generation until it is reaped or deliberately handed
/// back still running. The child enters a private session before blocking on
/// the CLOEXEC pre-exec barrier, holding no inherited descriptor but its own
/// handoff pipes and launch file.
pub(crate) struct OwnedChild {
    pid: u32,
    pin: std::sync::Arc<PidPin>,
    generation: NonZeroU64,
    release_writer: Option<OwnedFd>,
    exec_reader: Option<OwnedFd>,
    prepared: Option<PreparedExecutable>,
    /// Whether the launch target exceeded [`MAX_LAUNCH_SNAPSHOT_BYTES`]:
    /// `prepared` is `None` for size declines (as for non-ELF targets),
    /// and the engine names the size decline truthfully instead of the
    /// generic non-ELF reason.
    launch_exceeds_snapshot_cap: bool,
    released: bool,
    /// `CLOCK_MONOTONIC` instant the barrier release completed (exec EOF
    /// observed), bounding pre-release attach stamps for the pre-arm
    /// exactness proof. `None` until a proven release, or when the clock
    /// read failed: unboundable, never exact. No attach runs while the
    /// release blocks, so a stamp at or before this instant predates the
    /// child's first free userspace.
    release_ns: Option<u64>,
    /// The CLOEXEC exec pipe reached EOF with no errno frame, so the child
    /// has left this process's pre-exec image (it exec'd, or it died) and can
    /// no longer take a release byte and start the command late. Only such a
    /// child is ever resumed or asked to stop gracefully.
    exec_confirmed: bool,
    reaped: bool,
    reaped_exit_code: Option<i32>,
    /// Whether the reap observed `CLD_KILLED`/`CLD_DUMPED` (a signal
    /// death) rather than `CLD_EXITED` (a voluntary exit): the
    /// flattened `reaped_exit_code` alone cannot tell a voluntary
    /// 200 from a signal death. `None` until reaped.
    reaped_signalled: Option<bool>,
    /// Whether the observer's graceful settlement successfully sent
    /// SIGTERM / SIGKILL before the reap: a pre-signal death (the
    /// initial probe's reap, or a reap after a failed send) is never
    /// the observer's kill, however signalled its code.
    sent_term: bool,
    sent_kill: bool,
    handed_off: bool,
    interrupt_count: u8,
    settlement_deadline: Option<Instant>,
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
    fn spawn_for_test(
        program: OsString,
        args: Vec<OsString>,
        identity: ChildIdentity,
        variables: Vec<(OsString, OsString)>,
    ) -> io::Result<Self> {
        Self::spawn_prepared(program, args, false, identity, variables)
    }

    fn spawn_prepared(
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

    fn release_until_with_pending(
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
    fn await_exec(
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

    fn terminate_with_grace(&mut self, grace: Duration) -> io::Result<i32> {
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

    fn kill_and_reap_tail(&mut self) -> io::Result<i32> {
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

    fn reap_after_escalation(&mut self) -> io::Result<i32> {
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
    fn resume_if_stopped(&self) {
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
    fn abandon_unconfirmed_exec(&self) {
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

    fn begin_settlement(&mut self, budget: Duration) -> Instant {
        *self.settlement_deadline.get_or_insert_with(|| {
            Instant::now()
                .checked_add(budget)
                .unwrap_or_else(Instant::now)
        })
    }

    fn phase_deadline(&self, budget: Duration) -> Instant {
        let phase = Instant::now()
            .checked_add(budget)
            .unwrap_or_else(Instant::now);
        self.settlement_deadline
            .map_or(phase, |settlement| settlement.min(phase))
    }

    fn wait_ready_until(&self, deadline: Option<Instant>) -> io::Result<bool> {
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

    fn try_reap(&mut self) -> io::Result<Option<i32>> {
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

    fn try_reap_until(&mut self, deadline: Option<Instant>) -> io::Result<Option<i32>> {
        retry_reap_with(deadline, || self.try_reap())
    }

    fn ensure_active_generation(&self) -> io::Result<()> {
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

fn allocate_generation() -> io::Result<NonZeroU64> {
    let generation = NEXT_GENERATION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1).filter(|next| *next != 0)
        })
        .map_err(|_| io::Error::other("owned pause generation space exhausted"))?;
    NonZeroU64::new(generation)
        .ok_or_else(|| io::Error::other("owned pause generation must be nonzero"))
}

fn pipe_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1; 2];
    // SAFETY: fds points to two writable integers; pipe2 initializes both.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful pipe2 returned two distinct owned descriptors.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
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

unsafe fn child_exec_failure_errno(fd: i32, errno: i32) -> ! {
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

fn kill_and_reap_fork_child(pid: u32) -> io::Result<()> {
    // The exact fork child is still unreaped, so its numeric PID cannot have
    // been reused. This is intentionally not a general signal fallback.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    reap_fork_child(pid, Instant::now() + FINAL_KILL_GRACE)
}

fn reap_fork_child(pid: u32, deadline: Instant) -> io::Result<()> {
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

fn signal_group(pid: u32, signal: i32) -> io::Result<()> {
    // SAFETY: the child called setsid before its barrier, so -pid selects only
    // the process group owned by this child lifecycle.
    if unsafe { libc::kill(-(pid as libc::pid_t), signal) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaptureEnd {
    DurationExpired,
    TargetExit,
    Signal,
    LimitReached,
    Error,
}

impl CaptureEnd {
    fn allows_handoff(self, kill_on_timeout: bool) -> bool {
        matches!(self, Self::DurationExpired) && !kill_on_timeout
    }

    /// The closed `LOOP_END_*` label this ending publishes (T2, G-14).
    fn reason_label(self) -> &'static str {
        match self {
            Self::DurationExpired => render::LOOP_END_EXPIRY,
            Self::Signal => render::LOOP_END_OPERATOR_STOP,
            Self::TargetExit => render::LOOP_END_TARGET_EXIT,
            Self::LimitReached => render::LOOP_END_LIMIT_REACHED,
            Self::Error => render::LOOP_END_ERROR,
        }
    }

    /// Maps the capture end onto the pre-arm watch end cause (packet 6.13,
    /// R2-D1-7): the scope's lifetime ending normally closes watches with
    /// `scope_end`; an operator signal or capture error stops them.
    fn prearm_end_cause(self) -> crate::render::PrearmWatchEnd {
        match self {
            Self::DurationExpired | Self::TargetExit | Self::LimitReached => {
                crate::render::PrearmWatchEnd::ScopeEnd
            }
            Self::Signal | Self::Error => crate::render::PrearmWatchEnd::Stop,
        }
    }
}

/// Modules with observed use at capture end (packet 6.13, R2-D1-4): any
/// report with completed, error or in-flight calls counts for its
/// attributed module. Ambiguous use (a shared target with no sole owner)
/// counts for every owner the target resolves to; truly unresolvable use
/// counts for every module — a quiet claim needs proven no-use, and
/// unknown association never proves it (physical counts are still
/// preserved in the reports themselves).
fn prearm_used_modules(
    reports: &[crate::metrics::SlotReport],
    plan: &crate::plan::AttachPlan,
    pinned: &crate::discovery::identity::PinnedObjects,
) -> BTreeSet<crate::plan::ModuleId> {
    let mut used = BTreeSet::new();
    let mut unattributable = false;
    for report in reports {
        if report.calls == 0 && report.errors == 0 && report.in_flight == 0 {
            continue;
        }
        match report.module {
            Some(module) => {
                used.insert(module);
            }
            None => {
                let owners = prearm_report_owners(report, plan, pinned);
                if owners.is_empty() {
                    unattributable = true;
                } else {
                    used.extend(owners);
                }
            }
        }
    }
    if unattributable {
        used.extend(plan.modules.iter().map(|module| module.id));
    }
    used
}

/// Owner modules of one ownerless report, resolved through its recorded
/// target identity and offset back into the plan's slots.
fn prearm_report_owners(
    report: &crate::metrics::SlotReport,
    plan: &crate::plan::AttachPlan,
    pinned: &crate::discovery::identity::PinnedObjects,
) -> BTreeSet<crate::plan::ModuleId> {
    let Some(target) = report.target_object.as_ref() else {
        return BTreeSet::new();
    };
    let mut owners = BTreeSet::new();
    for slot in &plan.slots {
        let Some(pin) = pinned.summary(slot.object) else {
            continue;
        };
        if (pin.key.device.major, pin.key.device.minor) == (target.dev.0, target.dev.1)
            && pin.key.inode == target.ino
            && slot.file_offset == report.file_offset
        {
            owners.extend(slot.module_ids.iter().copied());
        }
    }
    owners
}

/// The terminal watch-close boundary (packet 6.13 round-2, F3): the first
/// effective STOP when the gate recorded one, else the loop-end stamp. The
/// minimum wins, so a later publication sample never extends the published
/// interval past the earliest stop. A stop requested at an unknown instant
/// stays unknown (round-3 re-audit finding 2): the blind tail is never
/// backfilled with a later request or the loop-end sample.
fn prearm_stop_ns(first_stop: crate::attach::FirstStop, loop_end_ns: Option<u64>) -> Option<u64> {
    use crate::attach::FirstStop;
    match (first_stop, loop_end_ns) {
        (FirstStop::Known(first), Some(loop_end)) => Some(first.min(loop_end)),
        (FirstStop::Known(first), None) => Some(first),
        (FirstStop::NotRequested, loop_end) => loop_end,
        (FirstStop::Unknown, _) => None,
    }
}

/// Terminal kernel health for pre-arm watch close (packet 6.13): sampled
/// beside the reports, before the watches close on it. This feeds watch
/// health only — the trace publication sample stays after
/// `settle_terminal_drain` (trace terminal-order contract, round-4
/// re-audit finding 2).
fn prearm_terminal_kernel(session: &Session) -> Result<metrics::KernelEvidence> {
    metrics::kernel_evidence(session)
}

/// The pre-arm hold claim for the terminal proofs builder: whether this
/// capture owns its child (the only scope whose pre-spawn start, barrier,
/// and pause segment compose the from-start claim), plus the run's own
/// pre-spawn scope start composed with the coordinator's proven end and gap
/// flag when the pause gate proved a hold, and the barrier-release instant
/// bounding pre-release attach stamps. Captures without an owned child
/// thread `(None, false, None)`, so their windows stay disclosed.
fn owned_prearm_hold(
    owned: Option<&Owned>,
) -> (
    Option<crate::discovery::pause::PauseGateHold>,
    bool,
    Option<u64>,
) {
    let (hold, scope_start_ns, release_ns) = match owned {
        None => (None, None, None),
        Some(owned) => (
            owned.coordinator.pause_hold(),
            owned.prearm_scope_start_ns,
            owned.prearm_release_ns,
        ),
    };
    compose_prearm_hold(hold, scope_start_ns, release_ns, owned.is_some())
}

/// Pure composition for the terminal hold claim (pinned below): only an
/// owned run forwards a hold, and the forwarded hold always carries the
/// run's pre-spawn scope start — which bridges the barrier-held prefix
/// before the pause segment — in place of the coordinator's arm bound.
/// The barrier-release bound travels alongside: the builder requires every
/// declared first-stamp at or before it, since the child may run its
/// command before the first *verified* pause stop.
fn compose_prearm_hold(
    hold: Option<crate::discovery::pause::PauseGateHold>,
    scope_start_ns: Option<u64>,
    release_ns: Option<u64>,
    owned_run: bool,
) -> (
    Option<crate::discovery::pause::PauseGateHold>,
    bool,
    Option<u64>,
) {
    if !owned_run {
        return (None, false, None);
    }
    let Some(mut hold) = hold else {
        return (None, true, release_ns);
    };
    hold.start_ns = scope_start_ns;
    (Some(hold), true, release_ns)
}

/// Closes pre-arm watches at terminal publication (packet 6.13, R2-D1-4/7):
/// idle qualification over observed use and terminal health, the end for
/// the capture end, and the attach-key assembly merge onto the discovery
/// records — all before the evidence seals. Watches close at the frozen
/// first-stop boundary `stop_ns`, never at a later publication read, so the
/// published interval excludes the blind tail. Generic captures without
/// watches still assemble their attach/window keys.
#[allow(clippy::too_many_arguments)]
fn finish_prearm_terminal(
    engine: &mut Engine,
    session: &impl EngineSession,
    attach_failures: &[(u32, String)],
    end: CaptureEnd,
    reports: &[metrics::SlotReport],
    kernel: &metrics::KernelEvidence,
    malformed_records: u64,
    stop_ns: Option<u64>,
    hold: Option<crate::discovery::pause::PauseGateHold>,
    owned_run: bool,
    release_ns: Option<u64>,
) {
    let used = if engine.has_prearm_watches() {
        prearm_used_modules(reports, engine.plan(), engine.pinned())
    } else {
        BTreeSet::new()
    };
    engine.finish_prearm_capture(
        session,
        end.prearm_end_cause(),
        &used,
        attach_failures,
        stop_ns,
        kernel,
        malformed_records,
        hold,
        owned_run,
        release_ns,
    );
}

/// All three operator stop signals end a capture the same clean way. SIGTERM
/// is what a supervisor (systemd, a container runtime, `timeout`) sends,
/// SIGHUP is what a closed terminal or a dropped ssh session sends, and
/// every default disposition here would kill the process mid-write. SIGINT
/// and SIGTERM are always caught; SIGHUP is installed only over the default
/// disposition (see `install_stop_flag`), so an inherited ignore survives.
const STOP_SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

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
pub(crate) struct StopToken(Arc<AtomicBool>);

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
    state: Arc<SignalState>,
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
struct SignalState {
    state: AtomicU64,
    cancel: Arc<AtomicBool>,
    /// CLOCK_MONOTONIC ns of the last counted SIGINT delivery; 0 = none.
    last_sigint_ns: AtomicU64,
}

impl SignalState {
    fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
            cancel: Arc::new(AtomicBool::new(false)),
            last_sigint_ns: AtomicU64::new(0),
        }
    }

    /// The flag the stdout sink watches: set on the first observed stop
    /// signal, alongside the identity above. Signal-safe to share; the
    /// sink only loads it.
    fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    /// Mints the stop token handed to sinks and the engine. The only
    /// production minter (pinned by count with the type above).
    pub(crate) fn stop_token(&self) -> StopToken {
        StopToken(Arc::clone(&self.cancel))
    }

    /// A delivery with no timestamp: always a distinct stop request.
    #[cfg(test)]
    fn observe(&self, signal: libc::c_int) {
        self.observe_delivery(signal, None);
    }

    /// One real delivery, stamped with CLOCK_MONOTONIC ns by the handler
    /// (`None` when the clock is unreadable, or in tests: always distinct).
    /// A SIGINT within [`DUPLICATE_STOP_WINDOW`] of the last counted one is
    /// the same stop request delivered twice and is not counted again, so it
    /// cannot escalate to the second-Ctrl-C force stop. Signal-safe: atomics
    /// only; the compare-exchange keeps two handlers racing on two threads
    /// from both counting.
    fn observe_delivery(&self, signal: libc::c_int, at_ns: Option<u64>) {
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
    fn record_first(&self, signal: libc::c_int) {
        let _ = self
            .state
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |state| {
                (state & 0xff == 0).then_some(state | signal as u64)
            });
    }

    fn first_signal(&self) -> Option<libc::c_int> {
        match self.state.load(Ordering::SeqCst) & 0xff {
            0 => None,
            signal => Some(signal as libc::c_int),
        }
    }

    fn sigint_deliveries(&self) -> u8 {
        ((self.state.load(Ordering::SeqCst) >> 8) & 3) as u8
    }

    /// A second Ctrl-C was delivered: blocking waits (link detach,
    /// child settlement) abandon instead of waiting them out. Only
    /// SIGINT counts — a second SIGTERM never escalates — and an
    /// immediate duplicate delivery is one stop request (see
    /// `observe_delivery`), so it cannot trip this. Every abandon
    /// check reads this one threshold.
    fn second_sigint_seen(&self) -> bool {
        self.sigint_deliveries() >= 2
    }

    fn interrupted(&self) -> bool {
        self.first_signal().is_some()
    }

    /// Atomically claims the clean-duration handoff boundary. A signal
    /// observed before this CAS wins; a signal observed after it is after the
    /// child has been authorized for handoff.
    fn claim_handoff(&self) -> bool {
        self.state
            .compare_exchange(0, HANDOFF_CLAIMED, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

const HANDOFF_CLAIMED: u64 = 1 << 10;

/// Two deliveries of SIGINT this close together are one stop request: a
/// relay that signals both the process and its group (GNU `timeout` without
/// `--foreground`) delivers twice within microseconds, while a person's
/// second Ctrl-C takes far longer.
const DUPLICATE_STOP_WINDOW: Duration = Duration::from_millis(100);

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
struct StartupSignalDispositions {
    int_ignored: bool,
    term_ignored: bool,
    hup_ignored: bool,
}

impl StartupSignalDispositions {
    fn all_default() -> Self {
        Self {
            int_ignored: false,
            term_ignored: false,
            hup_ignored: false,
        }
    }

    fn ignored(&self, signal: libc::c_int) -> bool {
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
static STARTUP_SIGNAL_DISPOSITIONS: AtomicU8 = AtomicU8::new(0);
const STARTUP_CAPTURED: u8 = 1 << 0;
const STARTUP_INT_IGNORED: u8 = 1 << 1;
const STARTUP_TERM_IGNORED: u8 = 1 << 2;
const STARTUP_HUP_IGNORED: u8 = 1 << 3;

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
fn startup_dispositions_for_child() -> StartupSignalDispositions {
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
fn clear_startup_signal_dispositions_for_test() {
    STARTUP_SIGNAL_DISPOSITIONS.store(0, Ordering::SeqCst);
}

// Class guard (test builds only): set while the current test
// thread holds `ActualSignalTestGuard`.
#[cfg(test)]
thread_local! {
    static SIGNAL_TEST_HOLDING: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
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

fn install_stop_flag() -> Result<Arc<SignalState>> {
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
fn install_stop_flag_for(signals: &[libc::c_int]) -> Result<Arc<SignalState>> {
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
fn should_stop(interrupted: &SignalState, elapsed: Duration, duration: Option<Duration>) -> bool {
    interrupted.interrupted() || duration.is_some_and(|d| elapsed >= d)
}

/// The slow `capture` startup stages before attach. The stop flag is
/// installed before the first one and each stage checks it: a signal
/// in any of them ends startup with the named error (exit 1), never
/// the default disposition's silent 130/143.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartupStage {
    Policy,
    Pidns,
    NamedView,
    HostProbe,
    UretprobePreflight,
    Discovery,
}

/// `profile` and `trace` against an external target: install the stop
/// flag first, then decide the policy, run the preflights, discover
/// and pin what is in scope, and run the same loop `run` runs — with
/// no owned child, so no pause is ever possible.
pub fn capture(a: &CaptureArgs) -> Result<()> {
    capture_with_host(a, &crate::attach::require_multi_capable_host)
}

/// Attach-start context for every failure except the already-complete
/// missing-process line, which passes through untouched.
fn attach_session_context(error: anyhow::Error) -> anyhow::Error {
    if error.is::<crate::process::MissingNamedProcess>() {
        error
    } else {
        error.context("starting attach session")
    }
}

/// The never-stop fallback when the named pid's view will not open but
/// the pid may still be alive: name the cause and the degraded mode.
/// States the fallback, never the outcome — a later failure can still
/// abort before any report, so this must not promise one.
fn named_view_open_fallback_line(pid: u32, error: &str) -> String {
    format!("p11scope: --pid {pid}: {error}; continuing without the named process view")
}

fn capture_with_host(
    a: &CaptureArgs,
    host: &dyn Fn() -> crate::attach::MultiHostVerdict,
) -> Result<()> {
    // M-1: own Ctrl-C/SIGTERM/SIGHUP on the first line, before the
    // policy checks, the preflights, the host capability probe (which
    // loads BPF and can take a noticeable slice of startup), the `-o`
    // temp file, and discovery. Only process start through argument
    // parsing and the pre-install checks in `main` (CLI parsing, the
    // capability drop, validations, dispatch) precedes it. A default
    // disposition there would strand the temp files, and an inherited
    // SIG_IGN (a backgrounded launch ignores SIGINT) would lose a
    // stop landing before the handler is installed: the run would
    // then run on until `--duration` ends instead of exiting promptly
    // (without a duration it waits for a provider until one arrives).
    // A stop that lands before the attach is honoured just after
    // discovery (which cannot be interrupted part-way), by returning
    // an error that drops the sink.
    let stop = install_stop_flag()?;
    let kind = a.kind;
    refuse_if_interrupted_at_stage(&stop, StartupStage::Policy)?;
    let policy = capture_policy(
        kind,
        a.metrics,
        a.unsafe_requested,
        a.counter_mode,
        a.track_short_lived,
        a.select_endpoint.as_deref(),
    )?;
    refuse_if_interrupted_at_stage(&stop, StartupStage::Pidns)?;
    if let Some(warning) = pid_namespace_preflight(&a.scope, crate::pidns::numbering())? {
        emit_capture_diagnostic(&warning);
    }
    if let Some(line) = crate::pidns::container_only_warning_live(crate::pidns::numbering()) {
        emit_capture_diagnostic(&line);
    }
    refuse_if_interrupted_at_stage(&stop, StartupStage::NamedView)?;
    let (scope, named_view) = match &a.scope {
        ScopeArg::Pid(p) => {
            // Never-stop: a named pid that exits before the view opens
            // reports an empty PARTIAL plan via discovery (which gaps the
            // race like a cgroup member) instead of aborting with no report.
            match ProcessView::open(ProcessViewId(0), *p) {
                Ok(view) => (Scope::Pid(*p), Some(view)),
                Err(error) => {
                    // A pid with no live process fails here with the one
                    // operator line: attach would refuse it below anyway.
                    if crate::process::generation_gone(*p) {
                        return Err(crate::process::MissingNamedProcess { pid: *p }.into());
                    }
                    emit_capture_diagnostic(&named_view_open_fallback_line(*p, &error));
                    (Scope::Pid(*p), None)
                }
            }
        }
        ScopeArg::Cgroup(c) => (scope::capture_cgroup(c)?, None),
        // No named view and no cgroup path: discovery sweeps /proc itself.
        ScopeArg::System => (Scope::System, None),
    };
    refuse_if_interrupted_at_stage(&stop, StartupStage::HostProbe)?;
    let _host = host()?;
    match (kind, a.duration) {
        (Kind::Trace, None) => emit_capture_diagnostic(&no_duration_notice()),
        (Kind::Profile, None) => emit_capture_diagnostic(&no_profile_duration_notice()),
        _ => {}
    }
    warn_unsafe_policy(policy);
    refuse_if_interrupted_at_stage(&stop, StartupStage::UretprobePreflight)?;
    let return_admission = preflight_uretprobe_hazard(
        match &a.scope {
            ScopeArg::Pid(pid) => Some(*pid),
            ScopeArg::Cgroup(_) | ScopeArg::System => None,
        },
        a.allow_confined_uretprobe,
    )?;
    let accepted = return_admission.override_reason().map(str::to_owned);
    let accepted_uretprobe_risk = accepted.is_some();
    // Durable, not just stderr (SYSPLAN residual F-01): the override flag +
    // hazard reason travel with the evidence this capture renders.
    let uretprobe_override = accepted.map(|reason| render::UretprobeOverride {
        flag: "--allow-uretprobe-on-confined-target",
        reason,
    });
    // Before the discovery scan: a bad `-o` path must fail fast (F-Scale-6)
    // instead of after a scan — and still before any probe is on. The profile
    // sink stays an atomically-published temp file; opening it early only
    // moves the trust failure earlier.
    let out = OutputSink::open(kind, a.out.as_deref(), a.out_is_stdout)?;
    // Capture-process resource baseline, before the discovery scan charges
    // its first byte: threaded to the loops as the timeline's start point.
    let resource_start = crate::timing::read_resource_sample();
    // FD wall (scan-1k guard): one pidfd per retained view plus the fixed
    // BPF/pin set crosses soft 1024 at ~700 views, killing fanotify and
    // later attaches with EMFILE. Raise soft to hard before the scan opens
    // anything; the effective value is a -v line, never a fatal.
    let nofile = crate::fd_budget::raise_nofile_soft_to_hard();
    if capture_diagnostics_on() {
        emit_capture_diagnostic(&crate::fd_budget::nofile_startup_line(&nofile));
    }
    // The slow startup (discovery scan, then attach) follows: one
    // stderr line first so the run never looks hung. After the fast
    // fail-fast checks above, before the first slow step.
    emit_capture_diagnostic(&capture_starting_line());
    let cancel = stop.cancel_flag();
    refuse_if_interrupted_at_stage(&stop, StartupStage::Discovery)?;
    let discovered = Engine::discover_with_cancel(a, &scope, named_view, &cancel);
    refuse_if_interrupted_before_attach(&stop)?;
    let mut engine = discovered?;
    engine.retain_return_probe_admission(return_admission);
    // 7.10b: arm extensive mode before the session publishes its
    // CONFIG bit; inventory never reaches this flow. Counter policies
    // never arm (the CLI combination already refused). The engine
    // splits the gap and PID consumers by scope itself; profile/trace
    // captures have no owned target.
    engine.arm_extensive(
        extensive_effective(a.track_short_lived, policy),
        policy,
        None,
    );
    // Kernel file-open learning: the fanotify drain proves opened
    // files on held bytes for system scope; first loads of brand-new
    // providers stay a named gap, later runs are caught. Detailed
    // policies only: aggregate metrics and counter captures keep
    // their existing gaps and pay no fanotify cost. Armed before the
    // session starts so the group and its filesystem marks exist
    // under the startup grant; the reader thread spawns only after
    // the post-setup capability shed (below), so it never retains
    // the transient CAP_SYS_ADMIN. Other scopes and an unavailable
    // drain keep ordinary discovery.
    if file_learning_armed(policy) {
        engine.start_file_learning();
    }
    // Zero modules is not an error (spec §4.10): the capture still runs, still
    // writes its report, and says here how to find out why it found nothing.
    // A named pid that died after scope resolution fails below with the one
    // missing-process line instead; the hint would only restate it.
    let named_pid_gone =
        matches!(&a.scope, ScopeArg::Pid(pid) if crate::process::generation_gone(*pid));
    if engine.plan().modules.is_empty() && !named_pid_gone {
        // DR-K8S-5: a nested observer that found nothing cannot tell "no
        // providers" from "providers only on the invisible host" — but
        // an idle node at start is normal (pods arrive later), so a
        // --system capture still proceeds as an ordinary empty capture
        // (PARTIAL with the pid_namespace cause) and watches for
        // late providers. Only --pid (which can never match) and a
        // --cgroup capture with an unproven member refuse by name
        // (nonzero, no report); a proven --cgroup emptiness ends as an
        // ordinary empty capture naming its proof.
        let what = match &a.scope {
            ScopeArg::Pid(pid) => format!("--pid {pid}"),
            ScopeArg::Cgroup(_) => "a --cgroup capture".to_string(),
            ScopeArg::System => "a --system capture".to_string(),
        };
        refuse_nested_empty_capture_for_scope(crate::pidns::numbering(), &a.scope, &what, &engine)?;
    }
    let empty_hint =
        (engine.plan().modules.is_empty() && !named_pid_gone).then(|| match &a.scope {
            ScopeArg::Cgroup(path) if cgroup_empty_proof(&a.scope, &engine) => {
                proven_cgroup_empty_hint(path, engine.scanned_view_count())
            }
            _ => empty_plan_hint(&a.scope, engine.plan()),
        });
    for line in capture_start_hint_lines(empty_hint, named_pid_gone, &engine.plan().skipped) {
        emit_capture_diagnostic(&line);
    }
    let mut session = engine
        .start_session(policy, a.ring_bytes, a.attach_backend)
        .map_err(attach_session_context)?;
    session
        .drop_post_setup_capabilities(false)
        .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))?;
    // The learn reader spawns only now, with this thread's post-shed
    // capability sets: a pre-shed spawn would keep the transient
    // CAP_SYS_ADMIN for the whole capture (capabilities are
    // per-thread). Marks were placed at arming and keep delivering.
    engine.begin_file_learning_drain();
    run_loop(
        &mut engine,
        &mut session,
        &scope,
        kind,
        policy,
        a.duration,
        a.max_events,
        out,
        &stop,
        None,
        a.drain_interval,
        a.ring_bytes,
        uretprobe_override,
        resource_start,
        a.select_endpoint.as_deref(),
        None,
    )?;
    // A non-child's exit and explicit risk acceptance are observable facts.
    // Neither establishes its seccomp state, an affected kernel, or causation.
    if accepted_uretprobe_risk && engine.expected_target_exit() {
        emit_capture_diagnostic(
            "p11scope: WARNING: the target exited during this capture after return-probe \
             risk was explicitly accepted. A non-child's exit status is unavailable; this \
             does not establish whether return probes caused the exit. See the recorded \
             override reason for the assessed risk",
        );
    }
    Ok(())
}

/// A stop signal observed before the capture attached ends startup with an
/// error naming it (M-1): nothing was captured, so there is no report to
/// write, and returning drops the `-o` sink, which removes its temp file (or
/// a trace file it created) and leaves a previous file untouched. Once the
/// session is attached, the capture loop's own stop path takes over and
/// publishes the report as usual.
/// A stop that landed before the attach, honored after discovery:
/// typed so tests match the refusal rather than its text (NB2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StartupInterrupted {
    pub signal: libc::c_int,
}

impl std::fmt::Display for StartupInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "interrupted by {} during startup, before anything was attached: nothing was \
             captured and no report was written",
            stop_signal_name(self.signal)
        )
    }
}

impl std::error::Error for StartupInterrupted {}

fn refuse_if_interrupted_before_attach(stop: &SignalState) -> Result<()> {
    match stop.first_signal() {
        None => Ok(()),
        Some(signal) => Err(StartupInterrupted { signal }.into()),
    }
}

/// A stop observed at a named slow startup stage ends startup with
/// the same named error: nothing was captured, so there is no report
/// to write. Every stage maps to that one error and the ordering test
/// pins each call site, which is what would catch a missing check —
/// the exhaustive match alone would not.
fn refuse_if_interrupted_at_stage(stop: &SignalState, stage: StartupStage) -> Result<()> {
    match stage {
        StartupStage::Policy
        | StartupStage::Pidns
        | StartupStage::NamedView
        | StartupStage::HostProbe
        | StartupStage::UretprobePreflight
        | StartupStage::Discovery => refuse_if_interrupted_before_attach(stop),
    }
}

/// The no-duration notice (SYSPLAN residual F-17): "until interrupted" is
/// only half the story — the event cap still applies, so the notice names
/// the effective default rather than promising unbounded streaming.
fn no_duration_notice() -> String {
    format!(
        "p11scope: no --duration given; trace streams until interrupted (Ctrl-C) or the \
         process exits (event cap still applies: default {DEFAULT_TRACE_MAX_EVENTS} events, \
         --max-events to change)"
    )
}

/// The profile counterpart: no event cap applies to an aggregate
/// capture, so the notice only names the interrupt that ends it.
fn no_profile_duration_notice() -> String {
    "p11scope: no --duration given; profile captures until interrupted (Ctrl-C) or the \
     process exits"
        .to_string()
}

/// 7.10b widening: whether `--track-short-lived` actually arms the
/// kernel exe-identity read for this capture. The read is granted on
/// every Detailed (non-counter) lane and scope that publishes a hint:
/// profile, trace and metrics lanes over cgroup/system scopes (gap
/// splits) and over exact-PID scope, including owned `run` (the PID
/// target-exec split). Counter policies never arm (the CLI
/// combination already refused); inventory never reaches this flow.
pub(crate) fn extensive_effective(track_short_lived: bool, policy: CapturePolicy) -> bool {
    track_short_lived && policy.allows_track_short_lived()
}

/// Kernel file-open learning arms only under detailed policies:
/// aggregate metrics and counter captures publish no per-file
/// discovery records for a learned file to join, so they keep their
/// existing short-lived gaps and pay no fanotify cost.
pub(crate) fn file_learning_armed(policy: CapturePolicy) -> bool {
    matches!(
        policy,
        CapturePolicy::Allowlisted | CapturePolicy::UnsafeUnvalidatedMetadata
    )
}

/// 7.10b: the owned-`run` extensive-arm decision: whether the flag is
/// effective under this policy, plus the direct child as the explicit
/// owned target (which arms the PID target-exec consumer for the child
/// even under the run-tree cgroup scope; it never arms the gap
/// consumer). The run arm site passes both through to
/// `engine.arm_extensive` unchanged.
fn owned_extensive_arm(
    track_short_lived: bool,
    policy: CapturePolicy,
    pid: u32,
) -> (bool, Option<u32>) {
    (extensive_effective(track_short_lived, policy), Some(pid))
}

pub(crate) fn capture_policy(
    kind: Kind,
    metrics: bool,
    unsafe_requested: bool,
    counter_mode: Option<p11scope_ebpf_common::CounterMode>,
    track_short_lived: bool,
    select_endpoint: Option<&str>,
) -> Result<CapturePolicy> {
    // 6.15: endpoint selection details a counter broad only. The CLI
    // refuses this first; the policy re-checks so no programmatic
    // caller can arm a selection the driver cannot resolve.
    if select_endpoint.is_some() && counter_mode.is_none() {
        anyhow::bail!(
            "--select-endpoint requires --counter-mode counts|timestamps|latency on --mode metrics"
        );
    }
    if let Some(mode) = counter_mode {
        if kind != Kind::Profile || !metrics {
            anyhow::bail!(
                "--counter-mode {} requires --mode metrics on profile or run",
                mode.name()
            );
        }
        if unsafe_requested {
            anyhow::bail!("--counter-mode cannot be combined with --unsafe-unvalidated-metadata");
        }
        // 6.14 Option B: extensive mode arms Detailed captures only.
        // Refused by name before build/flavor checks so no counter
        // session can ever arm the exe-identity read.
        if track_short_lived {
            anyhow::bail!(
                "--track-short-lived cannot be combined with --counter-mode {}: \
                 extensive mode arms Detailed captures only",
                mode.name()
            );
        }
        // Builds without counter objects (SMALL) refuse here by
        // name: the statics are empty there, and preparation never runs
        // to refuse instead.
        if let Err(refusal) = crate::attach::counter_banks::check_counter_build(
            env!("P11SCOPE_COUNTER_OBJECTS_ENABLED"),
            env!("P11SCOPE_COUNTER_OBJECTS_OUTPUTS"),
        ) {
            anyhow::bail!("{refusal}");
        }
        // The bytes rule before discovery: the counter object's own flavor,
        // so stale bytes refuse before any scan or attach.
        crate::attach::checked_counter_flavor(
            mode,
            crate::attach::counter_banks::counter_object_for_mode(mode),
        )?;
        return Ok(CapturePolicy::Counter(mode));
    }
    let mode = match (kind, metrics) {
        (Kind::Trace, _) => "trace",
        (Kind::Profile, true) => "metrics",
        (Kind::Profile, false) => "profile",
    };
    // The bytes rule before anything else runs: a stale or mismatched
    // embedded object refuses here with both values named.
    let flavor = crate::attach::checked_embedded_flavor()?;
    CapturePolicy::from_cli(mode, unsafe_requested, flavor.unsafe_present)
}

/// The `-o` sink, opened by the caller *before* the attach so a bad path fails
/// early rather than after a session is loaded and probes are on. The profile
/// report is published atomically; the trace stream is appended to as lines
/// arrive.
enum OutputSink {
    None,
    Profile(Box<AtomicFile>),
    /// Truncated only once the trace loop begins (M-2).
    Trace(crate::output::PrivateStream),
    /// Trace `-o -`: no file; stdout takes the file's role as the
    /// complete sink, so the terminal EVIDENCE stays on stdout.
    /// Bounded-wait-drop still applies under backpressure, like every
    /// stdout delivery: after a stop, a stalled reader sheds with
    /// counters instead of receiving every byte.
    TraceStdout,
}

impl OutputSink {
    fn open(kind: Kind, out: Option<&Path>, out_is_stdout: bool) -> Result<Self> {
        match (kind, out) {
            (Kind::Trace, None) if out_is_stdout => Ok(Self::TraceStdout),
            (_, None) => Ok(Self::None),
            (Kind::Profile, Some(path)) => AtomicFile::create(path)
                .map(|file| Self::Profile(Box::new(file)))
                .map_err(anyhow::Error::msg),
            (Kind::Trace, Some(path)) => crate::output::create_private_stream(path)
                .map(Self::Trace)
                .map_err(anyhow::Error::msg)
                .context("creating trace output"),
        }
    }
}

/// Counter read inputs for this capture: counter policies with a Counters
/// plan read through bounded inputs (rows from the endpoint budget, RV
/// keys from the shared pool, charges on the Engine's counter pool).
/// Anything else reads the legacy path exactly as before.
fn counter_inputs_for_capture(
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

/// Picks the loop `kind` selects. The only place either loop is entered, so
/// there is exactly one profile loop and one trace loop in this binary.
#[allow(clippy::too_many_arguments)]
fn run_loop(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    kind: Kind,
    policy: CapturePolicy,
    duration: Option<Duration>,
    max_events: Option<u64>,
    out: OutputSink,
    interrupted: &SignalState,
    owned: Option<&mut Owned>,
    drain_interval: Option<Duration>,
    ring_bytes: Option<u32>,
    uretprobe_override: Option<render::UretprobeOverride>,
    resource_start: crate::timing::ResourceSample,
    select_endpoint: Option<&str>,
    owned_command: Option<&str>,
) -> Result<render::Evidence> {
    report_attach_failures(session);
    // Authoritative attach stamp (T2, G-14): the session is fully attached
    // on every path that reaches a loop; later discovery-driven attaches
    // do not re-stamp it.
    session.note_attach_complete();
    // A live discovery frame checks the operator's stop between work items
    // and defers the rest, so the loop's end check comes sooner (H-1).
    engine.set_cancel_flag(interrupted.stop_token());
    let drain = resolve_drain_cadence(kind, drain_interval);
    let evidence = match kind {
        Kind::Profile => {
            let out = match out {
                OutputSink::Profile(file) => Some(*file),
                _ => None,
            };
            let counter_inputs = counter_inputs_for_capture(policy, engine);
            capture_profile(
                engine,
                session,
                scope,
                policy,
                duration,
                out,
                interrupted,
                owned,
                drain,
                ring_bytes,
                uretprobe_override,
                resource_start,
                counter_inputs,
                select_endpoint,
            )
        }
        Kind::Trace => {
            let (out, stdout_is_file) = match out {
                OutputSink::Trace(file) => (Some(file), false),
                OutputSink::TraceStdout => (None, true),
                _ => (None, false),
            };
            capture_trace(
                engine,
                session,
                scope,
                policy,
                duration,
                max_events,
                out,
                stdout_is_file,
                interrupted,
                owned,
                drain,
                ring_bytes,
                uretprobe_override,
                resource_start,
                owned_command,
            )
        }
    };
    // U-19: flush the live discovery-noise summary on every exit, a failed
    // or second-signal-abandoned capture included, before its error returns.
    engine.report_discovery_noise();
    evidence
}

/// Test-only profile loop over an already-started Engine/Session: the
/// privileged CLI cells inject discovery (the counter fixture exports no
/// PKCS#11 surface for real discovery), then run this real loop to `-o`
/// JSON. Production `capture()` runs the same `run_loop` after real
/// discovery.
#[cfg(test)]
pub(crate) fn run_profile_loop_for_test(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    policy: CapturePolicy,
    duration: Duration,
    out_path: &std::path::Path,
    select_endpoint: Option<&str>,
) -> Result<render::Evidence> {
    let stop = SignalState::new();
    let out = OutputSink::open(Kind::Profile, Some(out_path), false)?;
    let resource_start = crate::timing::read_resource_sample();
    run_loop(
        engine,
        session,
        scope,
        Kind::Profile,
        policy,
        Some(duration),
        None,
        out,
        &stop,
        None,
        None,
        None,
        None,
        resource_start,
        select_endpoint,
        None,
    )
}

/// What `run` reports back to its caller. `evidence` is the exact finalized
/// capture evidence the document was rendered from.
#[derive(Debug, Clone)]
pub struct OwnedRunOutcome {
    /// The child's status as a shell would report it (128 + signal when
    /// signalled). `None` exactly when the child was handed back still
    /// running: an expired `--duration` without `--kill-on-timeout`
    /// (also when its pause cleanup failed), an exhausted event budget,
    /// or a capture error.
    pub child_exit_code: Option<i32>,
    /// True when `--kill-on-timeout` was requested and the timeout kill
    /// reaped a live child by signal: a normal end, reported as
    /// success even though the child's own status is a signal death.
    pub requested_timeout_kill: bool,
    /// Mirrors `evidence.child_still_running`.
    pub child_still_running: bool,
    /// The child this run owned. A handed-back child must be nameable or the
    /// operator cannot find what `run` left alive. Not a rendered field.
    pub child_pid: u32,
    /// The capture failed and the live child was handed back: an observer
    /// failure, so the run exits 1.
    pub error_handoff: bool,
    pub evidence: render::Evidence,
}

impl OwnedRunOutcome {
    /// The process exit code for this run: a capture error that handed
    /// the child back is an observer failure (1); a requested timeout
    /// kill and any other handed-back child are observer success (0);
    /// otherwise the child's own status, as a shell would report it. A
    /// failed pause cleanup never reaches here: it returns an error, so
    /// that run exits 1 whatever was handed back.
    pub fn exit_code(&self) -> i32 {
        if self.error_handoff {
            1
        } else if self.requested_timeout_kill {
            0
        } else {
            self.child_exit_code.unwrap_or(0)
        }
    }
}

/// The owned child and the coordinator that protects its live windows, plus
/// the settled child disposition the final evidence reports. Crate-private:
/// nothing here is reachable from outside the library.
struct Owned {
    child: Option<OwnedChild>,
    pending_handoff: Option<OwnedChild>,
    coordinator: PauseCoordinator,
    policy: cli::PausePolicy,
    kill_on_timeout: bool,
    pid: u32,
    exit_code: Option<i32>,
    requested_kill: bool,
    still_running: bool,
    /// Settlement failed after capture: the child's final disposition is
    /// unknown. The terminal still seals the report (with
    /// `child_still_running` absent and a named gap) instead of
    /// suppressing it; the run returns the settlement error to exit
    /// nonzero.
    settlement_unknown: bool,
    /// The terminal handoff note the settlement returned when it
    /// committed a handoff: the terminal path prints it once, so the
    /// operator reads the true reason, never a reworded guess.
    handoff_note: Option<String>,
    /// A capture error ended the run and its live child was handed back:
    /// the observer failed, so the run exits 1 even though the child
    /// survives.
    error_handoff: bool,
    /// The run's own pre-spawn scope start: the claim start the terminal
    /// pre-arm hold composes with the coordinator's proven segment.
    prearm_scope_start_ns: Option<u64>,
    /// Barrier-release instant bounding pre-release attach stamps: the
    /// terminal proof requires every declared first-stamp at or before it.
    /// Copied from the child after a proven release; `None` (unreleased or
    /// clock failure) withholds every proof.
    prearm_release_ns: Option<u64>,
    /// The run's dedicated cgroup (`None` on the degraded exact-PID
    /// path): held to the run's end so members stay in scope, then
    /// removed best-effort. A nonempty directory (handed-back
    /// survivors) survives the removal and is disclosed, never forced.
    run_cgroup: Option<crate::scope::RunCgroup>,
    /// A degraded run's retired group, held for cleanup-only: it still
    /// holds the placed child, so it drops after the reap (when the
    /// directory is empty again) instead of leaking. Never a scope and
    /// never a survivor source; the active group above reports those.
    /// Never read: the `Drop` removal is the whole point.
    #[allow(dead_code)]
    run_cgroup_retired: Option<crate::scope::RunCgroup>,
    /// Run-tree first-map stop (`None` unless the run holds its own
    /// cgroup scope): members stop at their first map of an uncleared
    /// executable file until its provider probes attach. Independent of
    /// the pause policy: the pause chain holds the owned child, this
    /// holds its descendants. Dropping it resumes every member it
    /// still holds.
    member_stops: Option<crate::attach::member_stop::MemberStopHooks>,
}

/// Non-cloneable terminal authority: exact original reap AND that owner's
/// successful loader acknowledgement. The original child stays owned until
/// reduction completes or this optional retirement is explicitly abandoned.
pub(crate) struct OriginalRootExit {
    _child: OwnedChild,
    seed: crate::attach::RootSeed,
}
impl OriginalRootExit {
    fn take(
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

fn pause_failure(error: PauseError) -> anyhow::Error {
    anyhow!("pause: {error}")
}

/// Whether the finished capture ended with its owned target naturally
/// exited: only a proven exit (`Ok(true)`) counts. An unreadable pin —
/// notably `Interrupted` when a second signal lands in the readiness
/// poll — proves nothing and stays `false`, the same fail-closed reading
/// the engine uses for poll failures (`Engine::original_exited`); the
/// selection coverage invalidates instead of the error vetoing
/// settlement and publication, so teardown still publishes the report
/// it owes (SG-I7).
fn finish_observation_natural_exit(end: CaptureEnd, observation: Result<bool, String>) -> bool {
    end == CaptureEnd::TargetExit && matches!(observation, Ok(true))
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

/// The stderr line for a started command that the run neither reaped nor
/// handed off, or `None` when there is no such child (never released, a
/// pre-exec fork the drop kills, already reaped or exited).
fn unsettled_child_note(child: &OwnedChild) -> Option<String> {
    (child.exec_confirmed && child.still_running()).then(|| {
        format!(
            "p11scope: run ended before settling its command; left live child pid {} \
             running (still running outside this capture)",
            child.pid()
        )
    })
}

impl Owned {
    /// Ends the run-member stops: the hook switches off and detaches,
    /// every held or pending member resumes, and the watchdog ends in
    /// order. Runs at the capture loop's end, before the terminal
    /// quiesce, so no member is stopped while no stop service runs.
    /// Idempotent.
    fn end_member_stops(&mut self, engine: &mut Engine) {
        if let Some(mut hooks) = self.member_stops.take() {
            engine.release_member_stops(&mut hooks);
        }
    }

    /// Closes the pause epoch and settles the child, *before* any terminal
    /// evidence is built: `child_still_running` is a fact the final document
    /// reports, never a guess made after it was written. Resume comes first,
    /// so a child still held by an accepted stop is never waited on.
    fn finish(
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

/// The observer-side handoff note: names the surviving PID so a capture
/// error (or an exhausted event budget) never exits 1 silent about the
/// command it left running.
fn format_observer_end_handoff_note(end: CaptureEnd, pid: u32) -> String {
    let reason = match end {
        CaptureEnd::Error => "capture failed",
        CaptureEnd::LimitReached => "event budget exhausted",
        CaptureEnd::DurationExpired => "duration expired but pause cleanup failed",
        CaptureEnd::TargetExit | CaptureEnd::Signal => {
            unreachable!("observer-side settlement reached for {end:?}")
        }
    };
    format!(
        "p11scope: {reason}; handed back live child pid {pid} \
         (still running outside this capture)"
    )
}

/// Settles an observer-side end (`Error`, `LimitReached`, or an expired
/// `--duration` whose pause cleanup failed) without killing:
/// a stop the operator requested still settles through the signal path so
/// the forwarded signal reaches the child as today; anything else reaps a
/// natural exit and hands a live child back running. A pre-exec child is
/// still this process's fork, never the command: it is killed where it
/// stands so nothing can release it late. Returns the terminal handoff
/// note when a live child was handed back — `None` otherwise.
#[allow(clippy::too_many_arguments)]
fn settle_observer_end_without_kill(
    retained: &mut Option<OwnedChild>,
    end: CaptureEnd,
    signals: &SignalState,
    pending: &mut Option<OwnedChild>,
    exit_code: &mut Option<i32>,
    requested_kill: &mut bool,
    still_running: &mut bool,
) -> Result<Option<String>> {
    *requested_kill = false;
    {
        let child = retained
            .as_mut()
            .context("owned child missing during settlement")?;
        if signals.interrupted() && child.still_running() {
            let settled = settle_after_signal(child, signals);
            return record_settlement_result(child, settled, exit_code, still_running)
                .map(|()| None);
        }
        // Resume before the liveness check, so a child the pause holds
        // stopped is handed back running, never left in T.
        child.resume_if_stopped();
        if !child.exec_confirmed {
            let settled = child
                .terminate_and_reap()
                .map(ChildOutcome::Exited)
                .map_err(|error| anyhow!("run: reaping the owned child: {error}"));
            return record_settlement_result(child, settled, exit_code, still_running)
                .map(|()| None);
        }
    }
    match stage_handoff(retained, pending)? {
        ChildOutcome::Exited(code) => {
            *exit_code = Some(code);
            *still_running = false;
            Ok(None)
        }
        ChildOutcome::TimedOutRunning => {
            commit_staged_observer_handoff(pending, end, exit_code, still_running)
        }
    }
}

/// Settles the owned child for one capture end. Returns the terminal
/// handoff note when a handoff was committed — `None` for every end that
/// reaps or kills instead. A `--duration` handoff is staged here and
/// committed by the caller, but its note is already exact.
#[allow(clippy::too_many_arguments)]
fn settle_owned_child(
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

fn record_settlement_result(
    child: &OwnedChild,
    settled: Result<ChildOutcome>,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) -> Result<()> {
    match settled {
        Ok(ChildOutcome::Exited(code)) => {
            *exit_code = Some(code);
            *still_running = false;
            Ok(())
        }
        Ok(ChildOutcome::TimedOutRunning) => {
            *exit_code = None;
            *still_running = true;
            Ok(())
        }
        Err(error) => {
            if child.is_reaped() {
                *exit_code = child.reaped_exit_code;
                *still_running = false;
            }
            Err(anyhow!("run: reaping the owned child: {error}"))
        }
    }
}

fn stage_handoff(
    retained: &mut Option<OwnedChild>,
    pending: &mut Option<OwnedChild>,
) -> Result<ChildOutcome> {
    let child = retained
        .as_mut()
        .context("owned child missing during handoff")?;
    match child
        .wait_for(Some(Duration::ZERO), false)
        .map_err(|error| anyhow!("run: waiting for the owned child: {error}"))?
    {
        outcome @ ChildOutcome::TimedOutRunning => {
            *pending = retained.take();
            Ok(outcome)
        }
        outcome => Ok(outcome),
    }
}

fn commit_handoff(pending: &mut Option<OwnedChild>) -> Result<()> {
    let Some(child) = pending.as_mut() else {
        return Ok(());
    };
    child
        .hand_off_running()
        .map(|_| ())
        .map_err(|error| anyhow!("run: handing back the owned child: {error}"))?;
    pending.take();
    Ok(())
}

/// Commits a staged duration handoff after publication: a live child is
/// handed back running (the stored note stays for the terminal print).
/// A child that exited after the report sealed keeps the sealed
/// handed-back disposition: this reaps the zombie but records nothing
/// over the sealed claim, so the report and the exit agree, and names
/// the raced exit with its status for the terminal print. A pre-seal
/// exit never reaches here: the terminal refresh reaps it before the
/// seal, so the report and the exit carry its natural status.
fn commit_staged_duration_handoff(
    pending: &mut Option<OwnedChild>,
    handoff_note: &mut Option<String>,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) -> Result<()> {
    if pending.is_none() {
        return Ok(());
    }
    if commit_handoff(pending).is_ok() {
        *exit_code = None;
        *still_running = true;
        return Ok(());
    }
    // The child exited after the report sealed: the sealed handed-back
    // claim stands, so this records nothing — it reaps the zombie and
    // names the raced exit with its status for the terminal print.
    let pid = pending
        .as_ref()
        .map(|child| child.pid())
        .context("owned child missing during settlement")?;
    let child = pending
        .as_mut()
        .context("owned child missing during settlement")?;
    let settled = child.terminate_and_reap();
    let reaped = child.is_reaped();
    if reaped {
        // The spent owner must not stay staged.
        drop(pending.take());
    }
    match settled {
        Ok(code) => {
            *handoff_note = Some(format_handed_back_exit_note(pid, code));
            Ok(())
        }
        Err(error) => {
            if reaped {
                // Dead, but its status is unnameable: drop the live
                // note rather than print it for a reaped child. The
                // returned error names the reaping failure instead.
                *handoff_note = None;
            }
            Err(anyhow!("run: reaping the owned child: {error}"))
        }
    }
}

/// Reaps a staged duration handoff whose child already exited, before
/// the terminal evidence seals: the sealed `child_still_running` /
/// `handoff_child_pid` and the process exit then agree on the natural
/// status. Mirrors the observer-side race arm (reap, record, clear the
/// staging, no live-handoff note) but never hands a live child back:
/// a live child — or a liveness probe that errors — stays staged for
/// the outer commit, which names a post-seal exit plainly instead of
/// recording it over the sealed claim. Infallible by design: failing
/// the seal here would drop the report the run owes.
fn reap_exited_staged_handoff_before_seal(
    pending: &mut Option<OwnedChild>,
    handoff_note: &mut Option<String>,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) {
    let Some(child) = pending.as_mut() else {
        return;
    };
    // A signal-free probe: a zero timeout with no kill never touches a
    // live child; an exited child is reaped by this wait itself.
    let Ok(outcome) = child.wait_for(Some(Duration::ZERO), false) else {
        return;
    };
    let exited @ ChildOutcome::Exited(_) = outcome else {
        return;
    };
    let _ = record_settlement_result(child, Ok(exited), exit_code, still_running);
    debug_assert!(child.is_reaped());
    *handoff_note = None;
    drop(pending.take());
}

/// Commits a staged observer-side handoff: a live child is handed back
/// running, while a child that exited between the stage and the commit
/// keeps its natural exit, reaped here instead of failing the
/// settlement. Returns this end's terminal handoff note on a committed
/// handoff — `None` on a reaped exit — so the terminal path prints the
/// true reason exactly once.
fn commit_staged_observer_handoff(
    pending: &mut Option<OwnedChild>,
    end: CaptureEnd,
    exit_code: &mut Option<i32>,
    still_running: &mut bool,
) -> Result<Option<String>> {
    let pid = pending
        .as_ref()
        .map(|child| child.pid())
        .context("owned child missing during settlement")?;
    if commit_handoff(pending).is_ok() {
        *exit_code = None;
        *still_running = true;
        return Ok(Some(format_observer_end_handoff_note(end, pid)));
    }
    // The child exited between the stage and the commit: reap the
    // natural exit instead of failing the settlement.
    let child = pending
        .as_mut()
        .context("owned child missing during settlement")?;
    let settled = child
        .terminate_and_reap()
        .map(ChildOutcome::Exited)
        .map_err(|error| anyhow!("run: reaping the owned child: {error}"));
    let reaped = child.is_reaped();
    let outcome = record_settlement_result(child, settled, exit_code, still_running);
    if reaped {
        // The spent owner must not stay staged: the outer commit would
        // refuse the reaped child and fail an already-published run.
        drop(pending.take());
    }
    outcome.map(|()| None)
}

fn settle_after_signal(child: &mut OwnedChild, signals: &SignalState) -> Result<ChildOutcome> {
    settle_after_signal_with_grace(child, signals, TERM_GRACE)
}

fn settle_after_signal_with_grace(
    child: &mut OwnedChild,
    signals: &SignalState,
    grace: Duration,
) -> Result<ChildOutcome> {
    settle_after_signal_with_grace_and(child, signals, grace, || {})
}

fn settle_after_signal_with_grace_and(
    child: &mut OwnedChild,
    signals: &SignalState,
    grace: Duration,
    mut after_fallback_term: impl FnMut(),
) -> Result<ChildOutcome> {
    child.begin_settlement(grace.saturating_mul(2).saturating_add(FINAL_KILL_GRACE));
    let signal = signals
        .first_signal()
        .ok_or_else(|| anyhow!("run: signal settlement lost the first signal identity"))?;
    if !child.exec_confirmed {
        // Graceful settlement is for a command that is running. A child whose
        // exec was never confirmed is still this process's pre-exec fork:
        // resuming or signalling it could let it take a written release byte
        // and run the command. Kill it where it stands.
        return child
            .kill_and_reap_tail()
            .map(ChildOutcome::Exited)
            .map_err(|error| anyhow!("run: settling after signal: {error}"));
    }
    // A child held in T (pause, or anything else) cannot observe the
    // forwarded signal; resume it first so SIGTERM can land instead of
    // pending through both grace windows into SIGKILL. Best effort and a
    // no-op on a running child.
    child.resume_if_stopped();
    let forward = child.forward_signal(signal);
    let deadline = child.settlement_deadline;
    if let Some(code) = initial_signal_forward_with(forward, deadline, || child.try_reap())
        .map_err(|error| anyhow!("run: forwarding signal {signal}: {error}"))?
    {
        return Ok(ChildOutcome::Exited(code));
    }
    let mut deadline = child.phase_deadline(grace);
    let mut second_sigint_forwarded = false;
    let mut fallback_term_forwarded = false;
    loop {
        if signal == libc::SIGINT && !second_sigint_forwarded && signals.second_sigint_seen() {
            match child.forward_signal(libc::SIGINT) {
                Ok(ForwardAction::Escalated) => {
                    return child
                        .reap_after_escalation()
                        .map(ChildOutcome::Exited)
                        .map_err(|error| anyhow!("run: settling after signal: {error}"));
                }
                Ok(ForwardAction::Forwarded) => second_sigint_forwarded = true,
                Err(error) => {
                    if let ChildOutcome::Exited(code) = child
                        .wait_for(Some(Duration::ZERO), false)
                        .map_err(|reap| anyhow!("run: waiting after signal: {reap}"))?
                    {
                        return Ok(ChildOutcome::Exited(code));
                    }
                    return Err(anyhow!("run: forwarding second SIGINT: {error}"));
                }
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if fallback_term_forwarded {
                break;
            }
            if let Err(error) = child.forward_signal(libc::SIGTERM) {
                // A child can exit between the grace wait and fallback TERM.
                // Reap it at this phase boundary instead of reporting a
                // forwarding failure for a natural exit.
                if let ChildOutcome::Exited(code) = child
                    .wait_for(Some(Duration::ZERO), false)
                    .map_err(|reap| anyhow!("run: waiting after signal: {reap}"))?
                {
                    return Ok(ChildOutcome::Exited(code));
                }
                return Err(anyhow!("run: forwarding fallback SIGTERM: {error}"));
            }
            fallback_term_forwarded = true;
            deadline = child.phase_deadline(grace);
            after_fallback_term();
            continue;
        }
        match child
            .wait_for(Some(remaining.min(Duration::from_millis(10))), false)
            .map_err(|error| anyhow!("run: waiting after signal: {error}"))?
        {
            ChildOutcome::Exited(code) => return Ok(ChildOutcome::Exited(code)),
            ChildOutcome::TimedOutRunning => {}
        }
    }
    child
        .kill_and_reap_tail()
        .map(ChildOutcome::Exited)
        .map_err(|error| anyhow!("run: settling after signal: {error}"))
}

/// Settles a staged handoff the run could not commit. `Ok(true)` when it
/// handed the live child back (the stored note then names it), `Ok(false)`
/// when nothing was staged or the staged child had already exited and was
/// reaped instead.
fn abort_pending_handoff(pending: &mut Option<OwnedChild>) -> Result<bool> {
    let Some(child) = pending.as_mut() else {
        return Ok(false);
    };
    // A staged child is the observed program, still owed its life: resume
    // a pause-held child and hand it back. Only a child that already
    // exited (or never ran) is reaped here instead.
    child.resume_if_stopped();
    if child.hand_off_running().is_ok() {
        pending.take();
        return Ok(true);
    }
    let mut child = pending.take().expect("pending handoff is present");
    child
        .terminate_and_reap()
        .map(|_| false)
        .map_err(|error| anyhow!("run: aborting pending handoff: {error}"))
}

/// The error-return settlement after the capture loop: aborts a staged
/// handoff and names whatever child the run handed back, whether the
/// abort handed it back just now or an observer-side end committed it
/// at settlement. A staged child the abort reaped (or failed to settle)
/// is not handed back, so its stored note is dropped, never printed.
fn abort_pending_and_name(owned: &mut Owned) -> Result<()> {
    let had_pending = owned.pending_handoff.is_some();
    let aborted = abort_pending_handoff(&mut owned.pending_handoff);
    if had_pending && !matches!(aborted, Ok(true)) {
        owned.handoff_note = None;
    }
    emit_stored_handoff_note(owned);
    aborted.map(|_| ())
}

/// The exit status `main` reports for a failed command: 130 when a second
/// SIGINT abandoned link cleanup anywhere on the stop path (SG-I7), like a
/// shell-interrupted command; 1 otherwise.
pub fn failure_exit_code(error: &anyhow::Error) -> i32 {
    if cleanup_interrupted(error) {
        128 + libc::SIGINT
    } else {
        1
    }
}

/// Whether the second-signal abandon is the whole failure: the stop path
/// already printed the progress and "cleanup incomplete", so `main` adds
/// no error line. A primary failure behind it still gets its line.
pub fn failure_already_reported(error: &anyhow::Error) -> bool {
    error.root_cause().is::<crate::attach::CleanupInterrupted>()
}

fn cleanup_interrupted(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<crate::attach::CleanupInterrupted>()
        .is_some()
}

/// Keeps a second-signal abandon typed when it is the secondary failure:
/// the combined error carries it as an outer context so `main` still exits
/// 130, while the primary failure keeps its message. That outer context
/// already names the abandon, so the secondary's rendering drops it rather
/// than print it twice (DR-RETRO-C6-2).
fn also_failed(primary: anyhow::Error, secondary: anyhow::Error, what: &str) -> anyhow::Error {
    if !cleanup_interrupted(&secondary) {
        return primary.context(format!("{what} also failed: {secondary:#}"));
    }
    let abandon = crate::attach::CleanupInterrupted.to_string();
    let rest: Vec<String> = secondary
        .chain()
        .map(ToString::to_string)
        .filter(|layer| *layer != abandon)
        .collect();
    let combined = if rest.is_empty() {
        primary.context(format!("{what} also failed"))
    } else {
        primary.context(format!("{what} also failed: {}", rest.join(": ")))
    };
    if cleanup_interrupted(&combined) {
        combined
    } else {
        combined.context(crate::attach::CleanupInterrupted)
    }
}

fn combine_handoff_failure(primary: anyhow::Error, abort: Result<()>) -> anyhow::Error {
    match abort {
        Ok(()) => primary,
        Err(abort) => also_failed(primary, abort, "aborting pending handoff"),
    }
}

fn combine_setup_failure(primary: anyhow::Error, child: &mut OwnedChild) -> anyhow::Error {
    match child.terminate_and_reap() {
        Ok(_) => primary,
        Err(cleanup) => primary.context(format!(
            "settling the original child after setup failure also failed: {cleanup}"
        )),
    }
}

fn combine_preflight_failure_with(
    primary: anyhow::Error,
    mut detach: impl FnMut() -> Result<()>,
    mut settle: impl FnMut() -> Result<()>,
) -> anyhow::Error {
    let primary = combine_detach::<()>(Err(primary), detach()).unwrap_err();
    combine_finish_errors(Err(primary), settle()).unwrap_err()
}

fn combine_finish_errors(cleanup: Result<()>, settled: Result<()>) -> Result<()> {
    match (cleanup, settled) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(cleanup), Err(settled)) => {
            Err(also_failed(cleanup, settled, "owned child settlement"))
        }
    }
}

fn combine_capture_failure(
    mut capture: anyhow::Error,
    finish: Result<()>,
    detach: Result<()>,
) -> anyhow::Error {
    if let Err(error) = finish {
        capture = also_failed(capture, error, "owned cleanup/settlement");
    }
    if let Err(error) = detach {
        capture = also_failed(capture, error, "detaching capture producers");
    }
    capture
}

fn combine_detach<T>(terminal: Result<T>, detach: Result<()>) -> Result<T> {
    match (terminal, detach) {
        (result, Ok(())) => result,
        (Ok(_), Err(detach)) if cleanup_interrupted(&detach) => {
            Err(detach.context("run: detaching capture producers"))
        }
        (Ok(_), Err(detach)) => Err(anyhow!("run: detaching capture producers: {detach:#}")),
        (Err(terminal), Err(detach)) => {
            Err(also_failed(terminal, detach, "detaching capture producers"))
        }
    }
}

/// Names a handed-back survivor on stderr with the note the settlement
/// stored when it committed the handoff. Takes the note, so each
/// committed handoff prints at most once whichever path reaches here
/// first (an error path, a quiesce-error settle, an error-end loop
/// settlement, the error-return abort or the terminal block). A handoff
/// that is only staged (a duration expiry awaiting its outer commit)
/// prints nothing yet: its child is handed back by that commit or by
/// the error-return abort, and that site prints the note.
fn emit_stored_handoff_note(owned: &mut Owned) {
    if let Some(note) = take_committed_handoff_note(&owned.pending_handoff, &mut owned.handoff_note)
    {
        emit_capture_diagnostic(&note);
    }
}

/// The stored note, taken, once its handoff is committed; `None` while a
/// handoff is still staged (the note stays for the commit's print).
fn take_committed_handoff_note(
    pending_handoff: &Option<OwnedChild>,
    handoff_note: &mut Option<String>,
) -> Option<String> {
    if pending_handoff.is_some() {
        return None;
    }
    handoff_note.take()
}

fn finish_capture_error(
    error: ObserverFatal,
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    signals: &SignalState,
) -> anyhow::Error {
    // Seal-at-site: per-process fatal arms file their already-collected
    // evidence before propagating, so no settlement seal is needed here.
    let finish = match owned {
        Some(owned) => {
            let finish = owned.finish(engine, session, CaptureEnd::Error, signals);
            // The error path never reaches the terminal print: name the
            // handed-back survivor here, before the error surfaces.
            emit_stored_handoff_note(owned);
            finish
        }
        None => Ok(()),
    };
    let detach = session.detach_producers_driven(
        || signals.second_sigint_seen(),
        terminal_diagnostics().as_mut(),
    );
    combine_capture_failure(error.into_inner(), finish, detach)
}

/// Settles an owned-handoff failure (exec barrier release, post-release
/// pause revalidation, pause arm) the way a capture-loop failure settles:
/// the owned child still gets pause cleanup and policy settlement,
/// producers still detach, and every error is retained. Settlement runs
/// through context callbacks (like `finish_capture_with`) so ordinary
/// tests drive the real combiner without an attach session.
///
/// The handoff error stays the outer error; a partial report seals from
/// whatever was captured before the failure, naming the failed step. The
/// failed step rides in the report context, not in this combiner.
fn finish_handoff_error_with<C>(
    error: anyhow::Error,
    context: &mut C,
    note_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C) -> Result<()>,
    publish: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> anyhow::Error {
    note_gap(context);
    let finish = settle(context);
    // Settlement gates the seal (the child's disposition is a fact the
    // document reports, never a guess), exactly like the loop-error and
    // quiesce-error paths. A failed settlement skips publication here;
    // the settlement-gate lane owns that report.
    let published = match &finish {
        Ok(()) => Some(publish(context)),
        Err(_) => None,
    };
    let detach = detach(context);
    // A handoff failure combines exactly like a quiesce failure: the
    // first error stays outer, settlement, publication and detach append
    // behind it in that order.
    combine_quiesce_failure(error, finish, published, detach)
}

/// Drives one owned-handoff step with its report: the fault hook `handoff`
/// runs first, and both outcomes publish — the healthy twin its full
/// report, the failure twin a partial report naming the failed step —
/// before the outcome returns. Production wires the failure arm to
/// `finish_handoff_error_with`; the healthy arm proceeds to the capture
/// loop, which seals the full report there. Test seam only.
#[cfg(test)]
fn drive_owned_handoff_with<C>(
    context: &mut C,
    handoff: impl FnOnce(&mut C) -> Result<()>,
    note_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C) -> Result<()>,
    publish_full: impl FnOnce(&mut C) -> Result<()>,
    publish_partial: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> Result<()> {
    match handoff(context) {
        Ok(()) => {
            publish_full(context)?;
            Ok(())
        }
        Err(error) => Err(finish_handoff_error_with(
            error,
            context,
            note_gap,
            settle,
            publish_partial,
            detach,
        )),
    }
}

/// Finite handoff step names for the partial-report gap. The stderr error
/// carries the step's details; the report names the step.
const HANDOFF_STEP_PAUSE_ARM: &str = "pause arm";
const HANDOFF_STEP_EXEC: &str = "exec handoff";
const HANDOFF_STEP_POST_RELEASE: &str = "post-release pause revalidation";

/// Finite owned-handoff gap vocabulary (schema v3): every reason the
/// handoff seals file in `evidence.skipped[]`, so a handoff `-o` JSON
/// validates against the published closed enum. The failed step rides
/// in `name` (one of `HANDOFF_STEP_*`); drain and read failures ride
/// under their own gap subjects below.
const HANDOFF_REASON_STEP_PROFILE: &str = "the owned startup step failed before the capture loop; the report holds what was captured up to the failure";
const HANDOFF_REASON_STEP_TRACE: &str = "the owned startup step failed before the capture loop; the trace holds what was captured up to the failure";
const HANDOFF_REASON_IDENTITY: &str =
    "the terminal identity recheck failed; provider sameness is unproven";
const HANDOFF_REASON_TAIL_RETIRE: &str =
    "the reaped child's tail could not be retired; its events may be missing or double-counted";
const HANDOFF_REASON_TAIL_CANCELLED: &str =
    "the reaped child's tail drain was cancelled; its events are unproven";
/// The root-tail drain deadline passed (never a cancellation: a deadline
/// is never relabeled as one).
const HANDOFF_REASON_TAIL_DEADLINE: &str =
    "the reaped child's tail drain reached its deadline; its events are unproven";
const HANDOFF_REASON_TAIL_DRAIN: &str =
    "the reaped child's tail drain failed; its events are unproven";
const HANDOFF_REASON_EVENTS_DRAIN: &str =
    "the terminal event drain failed; calls past the failure are unproven";
const HANDOFF_REASON_EVENTS_OPEN: &str =
    "the EVENTS reader could not be opened; calls are unproven";
const HANDOFF_REASON_COUNTER: &str = "the terminal counter read failed; counts are unproven";
const HANDOFF_REASON_RING_LOSS: &str = "the ring-loss line could not be emitted; loss is unproven";
const HANDOFF_REASON_KERNEL: &str = "the terminal kernel evidence read failed; loss is unproven";
/// Gap subjects the handoff seals file under (the oracle bounds these
/// beside `discovery subject`; the failed step itself rides in `name`
/// under one of `HANDOFF_STEP_*`).
const HANDOFF_GAP_PROVIDER_IDENTITY: &str = "provider identity";
const HANDOFF_GAP_ORIGINAL_ROOT_TAIL: &str = "original root tail";
const HANDOFF_GAP_EVENTS_DRAIN: &str = "events drain";
const HANDOFF_GAP_COUNTER_COLLECTION: &str = "counter collection";
const HANDOFF_GAP_RING_LOSS: &str = "ring loss report";
const HANDOFF_GAP_KERNEL_EVIDENCE: &str = "kernel evidence";

/// Production context for an owned-handoff failure seal: the attached
/// session and settled child plus the report inputs the capture loop
/// would have carried into its terminal.
struct HandoffReportContext<'a> {
    engine: &'a mut Engine,
    session: &'a mut Session,
    owned: &'a mut Owned,
    signals: &'a SignalState,
    out: &'a mut OutputSink,
    kind: Kind,
    policy: CapturePolicy,
    scope: &'a Scope,
    ring_bytes: Option<u32>,
    drain: Duration,
    max_events: Option<u64>,
    uretprobe_override: Option<render::UretprobeOverride>,
    owned_command: Option<&'a str>,
    resource_start: crate::timing::ResourceSample,
    wall_start: SystemTime,
    step: &'static str,
}

/// Settles an owned-handoff failure and seals its partial report: the
/// child still gets pause cleanup and policy settlement (kill, reap or
/// hand-back, exactly as the error path settles today), the report seals
/// from whatever was captured with the failed step named and quiescence
/// unproven, producers still detach, and the original handoff error
/// returns the run nonzero. Mirrors the loop-error and quiesce-error
/// paths; settlement gates the seal there as here.
#[allow(clippy::too_many_arguments)]
fn finish_owned_handoff_error(
    error: anyhow::Error,
    step: &'static str,
    engine: &mut Engine,
    session: &mut Session,
    owned: &mut Owned,
    signals: &SignalState,
    out: &mut OutputSink,
    kind: Kind,
    policy: CapturePolicy,
    scope: &Scope,
    ring_bytes: Option<u32>,
    drain: Duration,
    max_events: Option<u64>,
    uretprobe_override: Option<render::UretprobeOverride>,
    owned_command: Option<&str>,
    resource_start: crate::timing::ResourceSample,
    wall_start: SystemTime,
) -> anyhow::Error {
    let mut context = HandoffReportContext {
        engine,
        session,
        owned,
        signals,
        out,
        kind,
        policy,
        scope,
        ring_bytes,
        drain,
        max_events,
        uretprobe_override,
        owned_command,
        resource_start,
        wall_start,
        step,
    };
    let error = finish_handoff_error_with(
        error,
        &mut context,
        |context| {
            let reason = match context.kind {
                Kind::Profile => HANDOFF_REASON_STEP_PROFILE,
                Kind::Trace => HANDOFF_REASON_STEP_TRACE,
            };
            context.engine.note_handoff_failure(context.step, reason)
        },
        |context| {
            let settled = context.owned.finish(
                &mut *context.engine,
                &mut *context.session,
                CaptureEnd::Error,
                context.signals,
            );
            emit_stored_handoff_note(context.owned);
            settled
        },
        seal_owned_handoff_partial,
        |context| {
            context.session.detach_producers_driven(
                || context.signals.second_sigint_seen(),
                terminal_diagnostics().as_mut(),
            )
        },
    );
    // U-19, as in `run_loop`: the handoff never reached a loop, so its
    // discovery noise flushes here, on the error return.
    context.engine.report_discovery_noise();
    error
}

/// Seals the handoff partial report for the context's kind, from whatever
/// the failure left behind. Drain and read failures become named gaps,
/// never an aborted seal: the run's error already names the handoff
/// failure, and the report names what is missing or unknown.
fn seal_owned_handoff_partial(context: &mut HandoffReportContext) -> Result<()> {
    report_attach_failures(context.session);
    match context.kind {
        Kind::Profile => seal_owned_handoff_profile(context),
        Kind::Trace => seal_owned_handoff_trace(context),
    }
}

/// Seals a profile-kind handoff report: discovery and (for event
/// policies) the EVENTS ring drain best-effort into fresh consumers,
/// counters read best-effort, and the `-o` JSON (or the stdout frame
/// when no `-o` was given) seals PARTIAL with the failed step named
/// and quiescence unproven.
fn seal_owned_handoff_profile(context: &mut HandoffReportContext) -> Result<()> {
    let mut terminal_gap_due = false;
    // A typed terminal fatal defers like the ordinary terminal pipeline:
    // the partial report below still seals (with the gap filed by the
    // seal site), and the fatal returns after publication.
    let mut deferred_fatal: Option<anyhow::Error> = None;
    let _plan_changed = match seal_terminal_discovery_or_gap(
        || terminal_gap_due = true,
        || {
            context
                .engine
                .drain_discovery_terminal(&mut *context.session)
        },
    ) {
        Ok(changed) => {
            if terminal_gap_due {
                context.engine.note_terminal_discovery_failure();
            }
            changed
        }
        Err(error) => {
            // The seal wrapper only errs fatals, so this downcast
            // cannot fail in practice; a non-fatal here stops instead
            // of being mislabeled deferred.
            let fatal = error.downcast::<ObserverFatal>()?;
            deferred_fatal = Some(anyhow::Error::from(terminal_discovery_fatal_after_gap(
                context.engine,
                terminal_gap_due,
                fatal,
            )));
            true
        }
    };
    let profile = context.policy.uses_events();
    let mode = if profile { "profile" } else { "metrics" };
    let domain = context.session.events_domain();
    let mut state =
        semantics::State::for_capture(context.engine.plan(), context.policy, domain.clone());
    state.set_cgroup_label_root(std::path::PathBuf::from("/sys/fs/cgroup"));
    let mut tracker = process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.note_resource(crate::timing::ResourcePoint::Start, context.resource_start);
    scheduling.note_attach(context.session.attach_mono_ns());
    let mut malformed_records: u64 = 0;
    let mut handoff_gaps: Vec<render::SkippedOut> = Vec::new();
    // The pid-scope target, named once here as the loop would have named
    // it at its start; the seal below re-reads the same pin and
    // reconciles, so a mid-capture exec replaces this attach-time name
    // with the end-of-capture executable.
    let target_caller = match context.scope {
        Scope::Pid(pid) => {
            let owned_pin = context.owned.child.as_ref().map(|child| child.pin());
            let engine_pin = context.engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let caller = resolve_pid_caller(*pid, pin);
            emit_capture_diagnostic(&target_caller_line(*pid, &caller));
            Some(caller)
        }
        Scope::Cgroup { .. } | Scope::System => None,
    };
    // A held-fd fstat failure is a provider-changed gap (fail closed on
    // identity), never an aborted seal; a changed provider is already an
    // `Ok(false)` the evidence reports through its latch.
    if let Err(error) = context.engine.pinned().check_unchanged() {
        emit_capture_diagnostic(&format!(
            "p11scope: provider identity recheck failed; sealing the report from partial state: {}",
            crate::render::escape_controls(&error),
        ));
        handoff_gaps.push(render::SkippedOut {
            name: HANDOFF_GAP_PROVIDER_IDENTITY.to_string(),
            reason: HANDOFF_REASON_IDENTITY.to_string(),
        });
    }
    if profile {
        let root = drain_original_root_events(
            &mut *context.session,
            Some(&mut *context.owned),
            context.signals,
            |domain, event| {
                reduce_profile_event(domain, &mut tracker, &mut state, context.scope, event)
            },
        );
        match root {
            Ok(OriginalRootDrain::Absent) => {}
            Ok(OriginalRootDrain::Completed { malformed, tail }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                if let Err(error) = apply_original_root_retirement(&mut tracker, &mut state, *tail)
                {
                    emit_capture_diagnostic(&format!(
                        "p11scope: original-root retirement failed; sealing the report from \
                         partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_RETIRE.to_string(),
                    });
                }
            }
            Ok(OriginalRootDrain::Cancelled {
                malformed,
                remaining,
            }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_CANCELLED.to_string(),
                });
            }
            // The root-tail deadline abandons the tail: the remaining records
            // go to the ordinary terminal drain, and the unretired tail files
            // its own deadline reason (never relabeled as a cancellation).
            Ok(OriginalRootDrain::DeadlineAbandoned {
                malformed,
                remaining,
            }) => {
                malformed_records = malformed_records.saturating_add(malformed);
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_DEADLINE.to_string(),
                });
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root drain failed; sealing the report from partial \
                     state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_DRAIN.to_string(),
                });
            }
        }
        match context.session.event_drain() {
            Ok(drain) => {
                match drain_profile_events(
                    drain,
                    &mut state,
                    &mut tracker,
                    context.scope,
                    Some(crate::events::TERMINAL_DRAIN_BOUND),
                ) {
                    Ok((malformed, may_remain)) => {
                        malformed_records = malformed_records.saturating_add(malformed);
                        scheduling.note_terminal_drain(may_remain);
                    }
                    Err(error) => {
                        emit_capture_diagnostic(&format!(
                            "p11scope: terminal event drain failed; sealing the report from \
                             partial state: {}",
                            crate::render::escape_controls(&format!("{error:#}")),
                        ));
                        handoff_gaps.push(render::SkippedOut {
                            name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                            reason: HANDOFF_REASON_EVENTS_DRAIN.to_string(),
                        });
                    }
                }
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal event drain failed; sealing the report from partial \
                     state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                    reason: HANDOFF_REASON_EVENTS_OPEN.to_string(),
                });
            }
        }
    }
    let mut collection =
        metrics::CaptureCollection::new(counter_inputs_for_capture(context.policy, context.engine));
    let mut snapshot_opt = None;
    let (reports, kernel_evidence) = match collection.terminal(
        context.session,
        context.engine.plan(),
        context.engine.pinned(),
        profile,
    ) {
        Ok(snapshot) => {
            let kernel = snapshot.kernel_evidence();
            let reports = snapshot.reports().to_vec();
            snapshot_opt = Some(snapshot);
            (reports, kernel)
        }
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal counter read failed; sealing the report from partial \
                 state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            handoff_gaps.push(render::SkippedOut {
                name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                reason: HANDOFF_REASON_COUNTER.to_string(),
            });
            (Vec::new(), metrics::KernelEvidence::default())
        }
    };
    let (prearm_hold, prearm_owned_run, prearm_release_ns) =
        owned_prearm_hold(Some(&*context.owned));
    finish_prearm_terminal(
        &mut *context.engine,
        &*context.session,
        context.session.attach_failures(),
        CaptureEnd::Error,
        &reports,
        &kernel_evidence,
        malformed_records,
        None,
        prearm_hold,
        prearm_owned_run,
        prearm_release_ns,
    );
    context.engine.settle_terminal_drain();
    scheduling.note_terminal(
        kernel_evidence.ring_loss,
        context.engine.capture_facts().discovery_losses()[0],
    );
    scheduling.sync_discovery_deferrals(context.engine);
    scheduling.sync_engine_stages(context.engine);
    scheduling.sync_newcomer_stats(context.engine, crate::attach::monotonic_ns());
    scheduling.sync_tail_stats(context.engine);
    let capture_tracking_degraded = initial_tracking_evidence(
        context.scope,
        context
            .session
            .process_creation_tracking_unavailable()
            .is_some(),
        context.session.lifecycle_tracking_unavailable().is_some(),
    );
    let ring_outcome = note_terminal_ring_reading(&mut *context.engine, &*context.session);
    let mut ev = evidence_for(
        context.engine,
        context.engine.capture_facts(),
        context.session.attached_probes(),
        context.session.dynamic_per_offset_attached(),
        context.session.static_multi_attached() || context.session.dynamic_multi_attached(),
        context.session.attach_backend_evidence(),
        context.session.object_capture_evidence(),
        context.session.attach_failures(),
        &reports,
        kernel_evidence,
        tracker.evidence(),
        malformed_records,
        &state,
        context.engine.pinned().provider_changed(),
        profile,
        context.owned.coordinator.counters(),
        context.owned.coordinator.engine_incomplete_retirements(),
        context.owned.coordinator.refusal(),
        Some(context.owned.still_running),
        capture_tracking_degraded,
        scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
        context.uretprobe_override.clone(),
        context.owned.still_running.then_some(context.owned.pid),
        None,
        context.session.unpublished_mechanisms(),
    );
    // The failed step, named in the finite vocabulary; the stderr error
    // carries the step's details. Every drain and read failure above
    // rides beside it, so the verdict stays a concrete gap.
    ev.skipped.push(render::SkippedOut {
        name: context.step.to_string(),
        reason: HANDOFF_REASON_STEP_PROFILE.to_string(),
    });
    ev.skipped.extend(handoff_gaps);
    apply_terminal_ring_outcome(&mut ev, ring_outcome);
    // No stop gate ran: quiescence is unproven, never reached.
    ev.apply_stop_quiescence(render::StopQuiescence {
        state: render::QuiescenceState::Unproven,
        post_q_events: false,
        post_q_discovery: false,
    });
    ev.settle_terminal(profile);
    if let Some(snapshot) = snapshot_opt.as_ref() {
        render::apply_counter_snapshot(&mut ev, snapshot);
        render::apply_legacy_gaps(&mut ev, snapshot);
    }
    // The end-of-capture exe re-read, mirroring the capture loop's
    // terminal: a mid-capture exec keeps the attach-time name (calls the
    // first program made are never relabeled) and discloses the
    // end-of-capture program, and the stderr note names both. The
    // transition is claimed only when the re-read binds the same
    // retained pin, so a recycled pid with no pin can never misattach
    // an unrelated program's exe.
    let terminal_caller: Option<render::CaptureCaller> = match (context.scope, &target_caller) {
        (Scope::Pid(pid), Some(attach)) => {
            let owned_pin = context.owned.child.as_ref().map(|child| child.pin());
            let engine_pin = context.engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let reconciled =
                reconcile_end_caller_exec(attach, resolve_pid_caller(*pid, pin), pin.is_some());
            if let (Some(from), Some(to)) =
                (reconciled.exe.as_deref(), reconciled.exec_to_exe.as_deref())
            {
                emit_capture_diagnostic(&target_exec_line(*pid, from, to));
            }
            Some(reconciled)
        }
        _ => target_caller.clone(),
    };
    let facts = context.engine.capture_facts();
    let frame = render::live_scoped_with_caller(
        &reports,
        &ev,
        context.wall_start.elapsed().unwrap_or(Duration::ZERO),
        &facts.heading(),
        mode,
        context.policy,
        context.scope.kind(),
        state.mechanisms(),
        terminal_caller.as_ref(),
        crate::cli::text_verbosity(),
        &state.sessions(),
        state.logins(),
    );
    // The `-o` file is the report when one was given; the stdout frame is
    // display only then. Without `-o` the frame is the report, so its
    // write is the seal.
    let live_display = LiveDisplay::for_capture(true);
    let mut stdout_open = true;
    let stdout_result = (|| -> Result<()> {
        let mut stdout_sink = crate::sink::watched_stdout_sink(context.signals.stop_token())
            .map_err(|error| {
                anyhow::anyhow!("run: opening stdout for the handoff report: {error}")
            })?;
        stdout_sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
        if let Some(bytes) = live_display.frame_bytes(&frame, true) {
            write_stdout(&mut stdout_sink, &mut stdout_open, bytes.as_bytes())?;
            flush_stdout(&mut stdout_sink, &mut stdout_open)?;
        }
        collect_sink_drops(&mut stdout_sink, &mut scheduling, &mut None, Instant::now());
        Ok(())
    })();
    let taken = std::mem::replace(context.out, OutputSink::None);
    if let OutputSink::Profile(boxed) = taken {
        let out_file: AtomicFile = *boxed;
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim()
            .to_string();
        let started = fmt_rfc3339(context.wall_start);
        let ended = fmt_rfc3339(SystemTime::now());
        let capture = render::CaptureMeta {
            started: &started,
            ended: &ended,
            kernel: &kernel,
            policy: context.policy,
            scope: context.scope.kind(),
            caller: terminal_caller,
            // The loader's own resolver: an owned run takes no journal, so the
            // disclosure is the ring that was loaded (4 MiB for metrics).
            ring_bytes: resolve_capture_ring_bytes(context.policy, false, context.ring_bytes),
            drain_interval_ms: context.drain.as_millis() as u64,
        };
        // B2: stream sections; only the evidence envelope is
        // materialized, moved (never cloned) into the single envelope
        // builder. The early site applies the two snapshot transforms
        // only when a snapshot exists, never with a ledger.
        let written = if profile {
            let envelope = render::evidence_envelope(
                render::VersionedEvidence::wrap(&ev).into_value(),
                snapshot_opt.as_ref(),
                None,
            );
            let streamed = render::StreamedProfileReport::new(
                &reports, &ev, &envelope, &state, &capture, None, false,
            );
            write_streamed_report_with_recovery(out_file, &streamed)
        } else {
            let envelope = render::evidence_envelope(
                render::metrics_evidence_base_value(&ev),
                snapshot_opt.as_ref(),
                None,
            );
            let streamed =
                render::StreamedMetricsReport::new(&reports, &ev, &envelope, &capture, None, false);
            write_streamed_report_with_recovery(out_file, &streamed)
        };
        let commit = written.and_then(|file| file.commit().map_err(anyhow::Error::msg));
        // The file is the report; a display-only stdout failure never
        // fails a sealed file.
        return match (commit, deferred_fatal) {
            (Ok(()), None) => Ok(()),
            (Ok(()), Some(fatal)) => Err(fatal),
            (Err(error), None) => Err(error),
            (Err(error), Some(fatal)) => Err(also_failed(fatal, error, "handoff report commit")),
        };
    }
    // Without `-o` the frame is the report.
    match (stdout_result, deferred_fatal) {
        (Ok(()), None) => Ok(()),
        (Ok(()), Some(fatal)) => Err(fatal),
        (Err(error), None) => Err(error),
        (Err(error), Some(fatal)) => Err(also_failed(fatal, error, "handoff stdout report")),
    }
}

/// Seals a trace-kind handoff report: the `-o` stream begins (or the
/// report continues stdout-only when the stream cannot begin), the
/// header emits, the EVENTS ring drains best-effort with each line
/// streamed as it arrives, and the terminal COUNT and EVIDENCE seal
/// PARTIAL with the failed step named and quiescence unproven.
/// Streamed lines are the report; a terminal failure still returns the
/// lines' error beside the handoff error.
fn seal_owned_handoff_trace(context: &mut HandoffReportContext) -> Result<()> {
    let taken = std::mem::replace(context.out, OutputSink::None);
    let stdout_is_file = matches!(taken, OutputSink::TraceStdout);
    let out: Option<(PathBuf, std::fs::File)> = match taken {
        OutputSink::Trace(stream) => {
            let dest = stream.final_path().to_path_buf();
            match stream.begin() {
                Ok(file) => Some((dest, file)),
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: creating trace output failed; continuing the handoff trace on \
                     stdout: {}",
                        crate::render::escape_controls(&error),
                    ));
                    None
                }
            }
        }
        OutputSink::TraceStdout | OutputSink::None => None,
        OutputSink::Profile(_) => {
            return Err(anyhow::anyhow!(
                "run: handoff report kind mismatch (profile sink for a trace)"
            ));
        }
    };
    // The whole stream lifetime runs inside the scope: whatever the
    // body below returns, the sink ends with its checked finish.
    crate::output::with_trace_file_sink(
        out.map(|(dest, file)| (dest, buffered_sink(file))),
        |out_file| {
            // A dead stdout at creation still routes through the shared emitter
            // with a fallback null sink held closed, so the file-only path keeps
            // the byte-exact terminal accounting below.
            let (mut stdout_sink, mut stdout_open) = match crate::sink::watched_stdout_sink(
                context.signals.stop_token(),
            ) {
                Ok(sink) => (sink, true),
                Err(error) => {
                    if out_file.is_none() {
                        return Err(anyhow::Error::new(error)
                            .context("run: opening stdout for the handoff trace"));
                    }
                    emit_capture_diagnostic(&format!(
                        "p11scope: stdout unavailable for the handoff trace; continuing file-only: {}",
                        crate::render::escape_controls(&error.to_string()),
                    ));
                    let fallback = crate::sink::watched_null_sink(context.signals.stop_token())
                        .map_err(|error| {
                            anyhow::anyhow!("run: opening stdout fallback: {error}")
                        })?;
                    (fallback, false)
                }
            };
            stdout_sink.begin_tick(crate::sink::SINK_TICK_BUDGET);
            let header = trace::header(context.policy, context.engine.plan());
            if let Err(error) =
                emit_trace_line(&header, &mut stdout_sink, &mut stdout_open, out_file)
            {
                if out_file.is_some() {
                    stdout_open = false;
                    emit_trace_line(&header, &mut stdout_sink, &mut stdout_open, out_file)?;
                } else {
                    return Err(error);
                }
            }
            let trace_limit = resolve_trace_max_events(context.max_events);
            let mut remaining = Some(trace_limit);
            let domain = context.session.events_domain();
            let mut state = semantics::State::for_capture(
                context.engine.plan(),
                context.policy,
                domain.clone(),
            );
            let mut tracker =
                process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
            let mut tracer = trace::Tracer::new(context.engine.plan());
            if let Some(command) = context.owned_command {
                tracer.set_owned_command(context.owned.pid, command.to_string());
            }
            let mut scheduling = SchedulingAccumulator::default();
            scheduling.note_resource(crate::timing::ResourcePoint::Start, context.resource_start);
            scheduling.note_attach(context.session.attach_mono_ns());
            let mut malformed_records: u64 = 0;
            let mut last_reported_loss: u64 = 0;
            let mut handoff_gaps: Vec<render::SkippedOut> = Vec::new();
            if let Err(error) = report_trace_loss(
                context.session,
                &mut last_reported_loss,
                &mut stdout_sink,
                &mut stdout_open,
                out_file,
            ) {
                emit_capture_diagnostic(&format!(
                    "p11scope: trace loss report failed; continuing the handoff trace: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_RING_LOSS.to_string(),
                    reason: HANDOFF_REASON_RING_LOSS.to_string(),
                });
            }
            // The reaped child's tail drains here, exactly as the profile handoff
            // and the terminal trace drain it: tail events stream through the
            // trace reducer, a completed tail retires, and every other outcome
            // files its named gap instead of losing the tail silently.
            let mut root_write_error = None;
            #[cfg(feature = "h6-reexec-diagnostic")]
            let reexec_diagnostic = context.session.reexec_diagnostic();
            match drain_original_root_events(
                &mut *context.session,
                Some(&mut *context.owned),
                context.signals,
                |domain, event| {
                    reduce_trace_event_with_identities(
                        domain,
                        (
                            &mut remaining,
                            &mut state,
                            &mut tracker,
                            context.scope,
                            &mut tracer,
                        ),
                        None,
                        #[cfg(feature = "h6-reexec-diagnostic")]
                        reexec_diagnostic.as_ref(),
                        (&mut stdout_sink, &mut stdout_open, out_file),
                        &mut root_write_error,
                        event,
                    )
                },
            ) {
                Ok(OriginalRootDrain::Absent) => {}
                Ok(OriginalRootDrain::Completed { malformed, tail }) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                    if let Err(error) =
                        apply_original_root_retirement(&mut tracker, &mut state, *tail)
                    {
                        emit_capture_diagnostic(&format!(
                            "p11scope: original-root retirement failed; sealing the handoff trace from \
                     partial state: {}",
                            crate::render::escape_controls(&format!("{error:#}")),
                        ));
                        handoff_gaps.push(render::SkippedOut {
                            name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                            reason: HANDOFF_REASON_TAIL_RETIRE.to_string(),
                        });
                    }
                }
                Ok(OriginalRootDrain::Cancelled {
                    malformed,
                    remaining,
                }) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                    let _ = crate::sink::try_stderr_line(&format!(
                        "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_CANCELLED.to_string(),
                    });
                }
                // The root-tail deadline abandons the tail: the remaining records
                // go to the ordinary terminal drain, and the unretired tail files
                // its own deadline reason (never relabeled as a cancellation).
                Ok(OriginalRootDrain::DeadlineAbandoned {
                    malformed,
                    remaining,
                }) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                    let _ = crate::sink::try_stderr_line(&format!(
                        "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_DEADLINE.to_string(),
                    });
                }
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: original-root drain failed; sealing the handoff trace from partial \
                 state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                        reason: HANDOFF_REASON_TAIL_DRAIN.to_string(),
                    });
                }
            }
            if let Some(error) = root_write_error {
                emit_capture_diagnostic(&format!(
                    "p11scope: original-root tail lines could not be emitted; sealing the handoff \
             trace from partial state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_ORIGINAL_ROOT_TAIL.to_string(),
                    reason: HANDOFF_REASON_TAIL_DRAIN.to_string(),
                });
            }
            match drain_trace_events(
                &mut *context.session,
                &mut remaining,
                &mut state,
                &mut tracker,
                context.scope,
                &mut tracer,
                None,
                &mut stdout_sink,
                &mut stdout_open,
                out_file,
                &mut scheduling,
                &mut || false,
                EventsDrainBound::Terminal,
            ) {
                Ok(malformed) => {
                    malformed_records = malformed_records.saturating_add(malformed);
                }
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal event drain failed; sealing the handoff trace from \
                 partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_EVENTS_DRAIN.to_string(),
                        reason: HANDOFF_REASON_EVENTS_DRAIN.to_string(),
                    });
                }
            }
            collect_sink_drops(&mut stdout_sink, &mut scheduling, &mut None, Instant::now());
            if let Err(error) = context.engine.pinned().check_unchanged() {
                emit_capture_diagnostic(&format!(
                    "p11scope: provider identity recheck failed; sealing the handoff trace from \
             partial state: {}",
                    crate::render::escape_controls(&error),
                ));
                handoff_gaps.push(render::SkippedOut {
                    name: HANDOFF_GAP_PROVIDER_IDENTITY.to_string(),
                    reason: HANDOFF_REASON_IDENTITY.to_string(),
                });
            }
            let reports = match metrics::read(context.session, context.engine.plan()) {
                Ok(reports) => reports,
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal counter read failed; sealing the handoff trace from \
                 partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_COUNTER_COLLECTION.to_string(),
                        reason: HANDOFF_REASON_COUNTER.to_string(),
                    });
                    Vec::new()
                }
            };
            let kernel_evidence = match metrics::kernel_evidence(context.session) {
                Ok(kernel) => kernel,
                Err(error) => {
                    emit_capture_diagnostic(&format!(
                        "p11scope: terminal kernel evidence read failed; sealing the handoff trace \
                 from partial state: {}",
                        crate::render::escape_controls(&format!("{error:#}")),
                    ));
                    handoff_gaps.push(render::SkippedOut {
                        name: HANDOFF_GAP_KERNEL_EVIDENCE.to_string(),
                        reason: HANDOFF_REASON_KERNEL.to_string(),
                    });
                    metrics::KernelEvidence::default()
                }
            };
            let (prearm_hold, prearm_owned_run, prearm_release_ns) =
                owned_prearm_hold(Some(&*context.owned));
            finish_prearm_terminal(
                &mut *context.engine,
                &*context.session,
                context.session.attach_failures(),
                CaptureEnd::Error,
                &reports,
                &kernel_evidence,
                malformed_records,
                None,
                prearm_hold,
                prearm_owned_run,
                prearm_release_ns,
            );
            context.engine.settle_terminal_drain();
            scheduling.note_terminal(
                kernel_evidence.ring_loss,
                context.engine.capture_facts().discovery_losses()[0],
            );
            scheduling.sync_discovery_deferrals(context.engine);
            scheduling.sync_engine_stages(context.engine);
            scheduling.sync_newcomer_stats(context.engine, crate::attach::monotonic_ns());
            scheduling.sync_tail_stats(context.engine);
            let capture_tracking_degraded = initial_tracking_evidence(
                context.scope,
                context
                    .session
                    .process_creation_tracking_unavailable()
                    .is_some(),
                context.session.lifecycle_tracking_unavailable().is_some(),
            );
            let ring_outcome = note_terminal_ring_reading(&mut *context.engine, &*context.session);
            let mut ev = evidence_for(
                context.engine,
                context.engine.capture_facts(),
                context.session.attached_probes(),
                context.session.dynamic_per_offset_attached(),
                context.session.static_multi_attached() || context.session.dynamic_multi_attached(),
                context.session.attach_backend_evidence(),
                context.session.object_capture_evidence(),
                context.session.attach_failures(),
                &reports,
                kernel_evidence,
                tracker.evidence(),
                malformed_records,
                &state,
                context.engine.pinned().provider_changed(),
                true,
                context.owned.coordinator.counters(),
                context.owned.coordinator.engine_incomplete_retirements(),
                context.owned.coordinator.refusal(),
                Some(context.owned.still_running),
                capture_tracking_degraded,
                scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
                context.uretprobe_override.clone(),
                context.owned.still_running.then_some(context.owned.pid),
                None,
                context.session.unpublished_mechanisms(),
            );
            ev.stdout_data_sink = out_file.is_none();
            ev.trace_truncated = remaining == Some(0);
            ev.skipped.push(render::SkippedOut {
                name: context.step.to_string(),
                reason: HANDOFF_REASON_STEP_TRACE.to_string(),
            });
            ev.skipped.extend(handoff_gaps);
            apply_terminal_ring_outcome(&mut ev, ring_outcome);
            ev.apply_stop_quiescence(render::StopQuiescence {
                state: render::QuiescenceState::Unproven,
                post_q_events: false,
                post_q_discovery: false,
            });
            ev.settle_terminal(true);
            if malformed_records > 0 {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: {malformed_records} malformed ring-buffer records discarded this capture"
                ));
            }
            // A terminal failure is already typed (the save happened at the
            // failing write or flush inside): no second finish, which would
            // only append a plain echo. On success the stream was finished
            // inside the accounted emission above.
            emit_trace_terminal_accounted(
                &mut ev,
                context.policy,
                trace_limit,
                context.max_events.is_some(),
                &reports,
                &tracer,
                &mut scheduling,
                &mut stdout_sink,
                &mut stdout_open,
                out_file,
                stdout_is_file,
                crate::cli::text_verbosity(),
            )?;
            Ok(())
        },
    )
}

fn finish_capture_loop(
    result: Result<CaptureEnd, ObserverFatal>,
    engine: &mut Engine,
    session: &mut Session,
    mut owned: Option<&mut Owned>,
    signals: &SignalState,
) -> Result<CaptureEnd> {
    let end = match result {
        Ok(end) => end,
        Err(error) => return Err(finish_capture_error(error, engine, session, owned, signals)),
    };
    if let Some(owned) = owned.take() {
        if let Err(error) = owned.finish(engine, session, end, signals) {
            // A handoff the settlement committed before the failure must
            // still name its survivor. The report still seals (with child
            // status unknown when the settlement failed): detach runs after
            // the terminal in the caller, so it must not run here.
            emit_stored_handoff_note(owned);
            return Err(error);
        }
        // An error end may never reach the terminal block (a sealed
        // failed-loop report returns an error after publication), so
        // its survivor is named at settlement.
        if end == CaptureEnd::Error {
            emit_stored_handoff_note(owned);
        }
    }
    Ok(end)
}

/// Settles a quiesce-block failure the way a capture-loop failure
/// settles: the owned child still gets pause cleanup and policy
/// settlement (with the loop's real end, so a `--duration` handoff
/// survives a quiesce failure), producers still detach, and every error
/// — quiesce, loop, settlement, detach — is retained. Settlement and
/// detach run through context callbacks (like `finish_capture_with`) so
/// ordinary tests drive the real combiner without an attach session.
/// Combines a quiesce failure with the settlement, publication and detach
/// outcomes behind it, in that order. A detached-abandon keeps its typed
/// outer layer through `also_failed`, so the exit stays 130.
fn combine_quiesce_failure(
    quiesce: anyhow::Error,
    finish: Result<()>,
    published: Option<Result<()>>,
    detach: Result<()>,
) -> anyhow::Error {
    let mut capture = quiesce;
    if let Err(error) = finish {
        capture = also_failed(capture, error, "owned cleanup/settlement");
    }
    if let Some(Err(error)) = published {
        capture = also_failed(capture, error, "terminal publication");
    }
    if let Err(error) = detach {
        capture = also_failed(capture, error, "detaching capture producers");
    }
    capture
}

fn finish_quiesce_error<C>(
    error: anyhow::Error,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    context: &mut C,
    loop_gap: impl FnOnce(&mut C),
    settle: impl FnOnce(&mut C, CaptureEnd) -> Result<()>,
    publish: impl FnOnce(&mut C) -> Result<()>,
    detach: impl FnOnce(&mut C) -> Result<()>,
) -> anyhow::Error {
    match loop_result {
        Ok(end) => {
            let finish = settle(context, end);
            // A quiesce failure after a clean loop end still publishes: the
            // report seals from partial state (drain unproven) so a second
            // signal during teardown keeps the "report already written"
            // contract. A failed settlement seals with child status unknown
            // instead of skipping publication; every error is kept.
            let published = Some(publish(context));
            let detach = detach(context);
            combine_quiesce_failure(error, finish, published, detach)
        }
        Err(loop_error) => {
            let combined = also_failed(loop_error.into_inner(), error, "terminal quiescence");
            // The failed loop is a named gap in the sealed report, exactly
            // as on the `finish_capture_with` path: an unproven quiescence
            // alone would let the verdict read clean-but-unproven.
            loop_gap(context);
            let finish = settle(context, CaptureEnd::Error);
            // Every stop seals from partial state even behind a failed
            // loop, signalled or not: calls happened, so the report shows
            // what was captured and the error names what failed. A failed
            // settlement seals with child status unknown, exactly as above;
            // both errors stay in the returned chain.
            let published = Some(publish(context));
            let detach = detach(context);
            combine_quiesce_failure(combined, finish, published, detach)
        }
    }
}

/// A terminal discovery batch that degrades to a named gap: a poisoned
/// terminal batch must not suppress the report, whether the stop was a
/// signal, the child's own exit or the duration. The caller files the
/// gap through `note_gap` (the engine keeps the committed plan, and the
/// gap's truncation fails a strict lossless verdict) and the terminal
/// seal proceeds.
fn seal_terminal_discovery_or_gap(
    mut note_gap: impl FnMut(),
    apply: impl FnOnce() -> Result<bool>,
) -> Result<bool> {
    match apply() {
        Ok(changed) => Ok(changed),
        Err(error) => {
            // A typed observer-fatal files the same named gap (named and
            // counted in the report), then propagates to the deferring
            // caller: terminal draining and publication still run from
            // partial state, and the fatal returns after publication so
            // the run exits nonzero. It is never degraded to a silent
            // gap-only outcome. Every other error degrades below exactly
            // as before.
            if error.is::<ObserverFatal>() {
                note_gap();
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal discovery hit an observer-wide failure; sealing the report from partial state: {}",
                    crate::render::escape_controls(&format!("{error:#}")),
                ));
                return Err(error);
            }
            note_gap();
            emit_capture_diagnostic(&format!(
                "p11scope: terminal discovery failed; sealing the report from partial state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            // Earlier quanta in the same drain may already have committed
            // plan changes before this quantum failed: report changed so
            // the seal syncs to the engine's committed plan. Syncing an
            // unchanged plan is a harmless refresh.
            Ok(true)
        }
    }
}

/// Consume a terminal typed fatal after the gap flag: file the named
/// terminal-discovery-failure row when due (counted once), name the
/// fatal in the report, and hand the fatal back so the caller returns
/// it after publication. All three production seal sites (owned
/// handoff, profile drain, trace drain) route fatal propagation
/// through here, so none can skip the naming. Taking `ObserverFatal`
/// (not `anyhow::Error`) keeps untyped errors out of the defer path:
/// only a downcast-proven fatal is ever deferred past publication.
fn terminal_discovery_fatal_after_gap(
    engine: &mut Engine,
    gap_due: bool,
    fatal: ObserverFatal,
) -> ObserverFatal {
    if gap_due {
        engine.note_terminal_discovery_failure();
    }
    engine.note_terminal_observer_fatal(&fatal);
    fatal
}

/// Seals a terminal read from the last good value when the final read
/// fails: on `Ok(value)` returns `(value, None)`; on `Err` with a last
/// good value, runs the caller's diagnostic (naming the failure and the
/// fallback) and returns `(last_good.clone(), Some(error))` — the caller
/// still seals from it, files its named gap, then returns the error to
/// exit nonzero. With no last good value there is nothing to seal from
/// and the error is returned.
fn seal_terminal_or_last_good<T: Clone>(
    last_good: Option<&T>,
    acquired: Result<T>,
    diagnose: impl FnOnce(&anyhow::Error),
) -> Result<(T, Option<anyhow::Error>)> {
    match (acquired, last_good) {
        (Ok(value), _) => Ok((value, None)),
        (Err(error), Some(last)) => {
            diagnose(&error);
            Ok((last.clone(), Some(error)))
        }
        (Err(error), None) => Err(error),
    }
}

/// Seals the profile/metrics terminal snapshot: a failed terminal read
/// seals stale from the last good snapshot when one exists, and
/// events-only (empty reports, unknown kernel evidence) when none was
/// ever acquired. Both fallbacks name the failure for the caller's gap
/// and keep the error for the nonzero exit — a run that collected data
/// always writes its report (data-always).
fn seal_terminal_snapshot(
    last_good: Option<&metrics::CaptureSnapshot>,
    acquired: Result<metrics::CaptureSnapshot>,
) -> (metrics::CaptureSnapshot, Option<anyhow::Error>) {
    match seal_terminal_or_last_good(last_good, acquired, |error| {
        emit_capture_diagnostic(&format!(
            "p11scope: terminal snapshot failed; sealing the report from the last good snapshot: {}",
            crate::render::escape_controls(&format!("{error:#}")),
        ));
    }) {
        Ok(pair) => pair,
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: terminal snapshot failed with no last good snapshot; sealing the report with unknown aggregate counts: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            (metrics::CaptureSnapshot::empty(), Some(error))
        }
    }
}

/// An opened capture stdout: the sink, whether fd 1 backs it (false
/// when the run degraded to a closed null sink), and the deferred
/// failure the terminal reports after publication so a degraded run
/// still exits nonzero.
struct OpenedCaptureStdout {
    sink: crate::sink::SinkWriter<crate::sink::StdoutInner>,
    open: bool,
    deferred: Option<anyhow::Error>,
}

/// Opens the capture stdout, degrading to a closed null sink when fd 1
/// is unusable: the capture still runs (the other transports publish)
/// with a named gap, and the terminal fails after publication so the
/// run exits nonzero. Only a `/dev/null` failure itself still aborts
/// before the loop — the caller routes that through settlement.
/// Both the live sink and the degraded fallback leave here watching
/// the capture's stop flag, so a stop sheds slow flushes promptly
/// instead of waiting out budgets. Takes the token (not a bare flag),
/// so only the shared minted flag can reach either path.
fn open_capture_stdout(
    note_gap: impl FnOnce(),
    open: impl FnOnce() -> std::io::Result<crate::sink::SinkWriter<crate::sink::StdoutInner>>,
    stop: StopToken,
) -> std::io::Result<OpenedCaptureStdout> {
    match open() {
        Ok(sink) => {
            let mut sink = sink;
            sink.watch_stop(stop);
            Ok(OpenedCaptureStdout {
                sink,
                open: true,
                deferred: None,
            })
        }
        Err(error) => {
            note_gap();
            emit_capture_diagnostic(&format!(
                "p11scope: capture stdout unavailable ({}); continuing without stdout",
                crate::render::escape_controls(&error.to_string()),
            ));
            let sink = crate::sink::watched_null_sink(stop)?;
            Ok(OpenedCaptureStdout {
                sink,
                open: false,
                deferred: Some(anyhow::Error::new(error).context("opening capture stdout")),
            })
        }
    }
}

/// Reports a failure deferred past publication (an unusable capture
/// stdout the run degraded around): the sealed result stands, but the
/// run still exits nonzero naming what was degraded.
fn combine_deferred_failure<T>(sealed: Result<T>, deferred: Option<anyhow::Error>) -> Result<T> {
    match (sealed, deferred) {
        (result, None) => result,
        (Ok(_), Some(deferred)) => Err(deferred),
        (Err(sealed), Some(deferred)) => Err(also_failed(deferred, sealed, "terminal publication")),
    }
}

/// A terminal provider-identity revalidation whose `fstat` itself failed
/// degrades to a named gap with fail-closed identity: the provider
/// counts as changed, the seal proceeds from partial state, and the
/// caller fails after publication so the run still exits nonzero. A
/// proven outcome — changed or not — keeps its existing path untouched.
fn terminal_identity_or_gap(
    note_gap: impl FnOnce(),
    check: std::result::Result<bool, String>,
) -> Result<()> {
    match check {
        Ok(_) => Ok(()),
        Err(failure) => {
            note_gap();
            emit_capture_diagnostic(&format!(
                "p11scope: provider identity revalidation failed; sealing the report with the provider treated as changed: {}",
                crate::render::escape_controls(&failure),
            ));
            Err(anyhow::Error::msg(failure).context("revalidating pinned provider identity"))
        }
    }
}

/// Combines optional terminal errors into one, keeping every layer: `None`
/// when all succeeded, the single failure otherwise, `also_failed` chains
/// when several failed.
fn combine_terminal_errors(
    errors: impl IntoIterator<Item = Option<anyhow::Error>>,
) -> Option<anyhow::Error> {
    let mut combined = None;
    for error in errors.into_iter().flatten() {
        combined = Some(match combined {
            None => error,
            Some(prior) => also_failed(prior, error, "terminal seal"),
        });
    }
    combined
}

/// The profile terminal's stored seal errors, in step order: the
/// snapshot read that fell back to the last good snapshot, the degraded
/// snapshot's own read error (a terminal that never acquired one), then
/// the pinned-identity check. A degraded snapshot coinciding with a
/// pinned failure keeps both, and a later publication failure combines
/// with all of them, so no failed step is dropped (data always).
fn terminal_seal_errors(
    snapshot_error: Option<anyhow::Error>,
    snapshot: &metrics::CaptureSnapshot,
    pinned_error: Option<anyhow::Error>,
) -> Option<anyhow::Error> {
    let degraded_error = snapshot
        .terminal_error()
        .map(|error| anyhow::Error::msg(error.to_string()));
    combine_terminal_errors([snapshot_error, degraded_error, pinned_error])
}

/// Keeps the stored terminal seal errors alongside a later publication
/// failure, instead of the `?` dropping the stored ones: the combined
/// error names every failed step.
fn terminal_publication_error(
    stored: Option<anyhow::Error>,
    error: anyhow::Error,
) -> anyhow::Error {
    match stored {
        None => error,
        Some(prior) => also_failed(prior, error, "terminal publication"),
    }
}

/// A marker probe is not wired in this slice, so the coordinator is told the
/// protected marker was never reached. ponytail: fixed `false` until the Gate B
/// protected-marker probe lands; swap for the real read then.
fn marker_never_seen() -> impl Fn() -> std::result::Result<bool, String> {
    || Ok(false)
}

/// The coordinator's cancellation signal is the same stop flag the loops poll,
/// so an accepted stop is never slept through inside a bounded pause cycle.
fn cancelled_by(interrupted: &SignalState) -> impl Fn() -> std::result::Result<bool, String> + '_ {
    move || Ok(interrupted.interrupted())
}

/// The one narrow public production facade `p11scope run` uses: it owns the
/// child from fork to reap (or to a deliberate still-running hand-off),
/// applies the pause policy, runs live discovery and the capture loop, and
/// writes the final artifact.
pub fn run_owned(args: &RunArgs) -> Result<OwnedRunOutcome> {
    let stop = install_stop_flag()?;
    let outcome = run_owned_inner(args, stop.clone());
    match (args.pause, outcome) {
        // `always` never falls back to a successful unpaused run: whatever
        // could not be completed, the refusal says pause was required.
        (cli::PausePolicy::Always, Err(error)) => Err(always_wrap(&stop, error)),
        (_, outcome) => outcome,
    }
}

/// Names the `always` failure for what it was: a signalled run was
/// interrupted mid-capture, only an unsignalled one refused.
fn always_wrap(interrupted: &SignalState, error: anyhow::Error) -> anyhow::Error {
    if let Some(signal) = interrupted.first_signal() {
        return error.context(format!(
            "run --pause always: interrupted by {} while pause protection was active",
            stop_signal_name(signal)
        ));
    }
    error.context(
        "run --pause always: required pause protection could not be completed, so the run \
         refused rather than capturing unpaused",
    )
}

fn stop_signal_name(signal: libc::c_int) -> String {
    match signal {
        libc::SIGINT => "SIGINT".to_string(),
        libc::SIGTERM => "SIGTERM".to_string(),
        other => format!("signal {other}"),
    }
}

fn run_owned_inner(args: &RunArgs, stop: Arc<SignalState>) -> Result<OwnedRunOutcome> {
    run_owned_inner_with_host(args, stop, &crate::attach::require_multi_capable_host)
}

/// One categorical I/O kind word for a run-tree gap reason: names the
/// denial class, never a path.
fn io_kind_word(kind: std::io::ErrorKind) -> &'static str {
    match kind {
        std::io::ErrorKind::PermissionDenied => "permission denied",
        std::io::ErrorKind::NotFound => "not found",
        std::io::ErrorKind::ReadOnlyFilesystem => "read-only filesystem",
        std::io::ErrorKind::AlreadyExists => "already exists",
        _ => "I/O error",
    }
}

/// One run-tree degradation diagnostic: the failed step plus the I/O kind
/// when the failure carries one, always ending in the honest scope.
/// Diagnostics-only — the report keeps the finite
/// `RUN_TREE_DEGRADED` reason while this line carries the detail.
fn run_tree_gap_reason(step: &str, error: &anyhow::Error) -> String {
    match error
        .chain()
        .find_map(|cause| cause.downcast_ref::<std::io::Error>())
        .map(std::io::Error::kind)
    {
        Some(kind) => format!(
            "{step} ({}); only the started command is observed",
            io_kind_word(kind)
        ),
        None => format!("{step}; only the started command is observed"),
    }
}

/// Builds the owned capture scope from a placed run cgroup: the cgroup
/// scope with the active group on success, else the exact child PID
/// with the finite scope-build gap reason and the group retired for
/// cleanup-only (it still holds the placed child, so dropping it here
/// would leak the directory: the removal fails on the nonempty dir and
/// nobody retries after the reap). The failed step prints on stderr;
/// the report keeps the finite vocabulary.
fn run_tree_scope_or_exact(
    child_pid: u32,
    group: crate::scope::RunCgroup,
) -> (
    Scope,
    Option<crate::scope::RunCgroup>,
    Option<crate::scope::RunCgroup>,
    Option<String>,
) {
    match crate::scope::capture_cgroup(group.path()) {
        Ok(scope) => (scope, Some(group), None, None),
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: {}",
                run_tree_gap_reason("the run cgroup is not a usable scope", &error)
            ));
            (
                Scope::Pid(child_pid),
                None,
                Some(group),
                Some(crate::render::RUN_TREE_DEGRADED.to_string()),
            )
        }
    }
}

/// Whether a run-tree discovery keeps its cgroup scope: the held
/// child must have a live member view after discovery, or the run
/// would capture an empty tree believing it is the command. Only a
/// cgroup scope with no live view degrades (exact-PID scopes never
/// consult discovery membership); the caller drops the group,
/// re-discovers the exact child, and files the finite gap.
fn run_tree_unretained_gap(scope: &Scope, retained: bool) -> Option<&'static str> {
    if matches!(scope, Scope::Cgroup { .. }) && !retained {
        Some(crate::render::RUN_TREE_DEGRADED)
    } else {
        None
    }
}

/// Turns a run-end membership read into the published fact and gap: the
/// survivor count when measured, a finite handed-back gap above zero,
/// and a fail-closed gap when the membership itself could not be read.
/// The count rides beside the reason in `run_tree_handed_back`.
fn run_tree_survivors_gap(read: std::io::Result<u64>) -> (Option<u64>, Option<String>) {
    match read {
        Ok(0) => (Some(0), None),
        Ok(survivors) => (
            Some(survivors),
            Some(crate::render::RUN_TREE_SURVIVORS.to_string()),
        ),
        Err(_) => (
            None,
            Some(crate::render::RUN_TREE_MEMBERSHIP_UNKNOWN.to_string()),
        ),
    }
}

/// Settles an owned-run pause preflight: success passes the coordinator
/// through; an `auto` failure degrades to one counted partial attempt (the
/// child runs free); any other failure propagates to the caller, which
/// fails the run (and, for `always`, names the refusal).
fn settle_pause_preflight(
    policy: cli::PausePolicy,
    preflight: Result<PauseCoordinator, anyhow::Error>,
    pid: u32,
    generation: u64,
) -> Result<PauseCoordinator, anyhow::Error> {
    match preflight {
        Ok(coordinator) => Ok(coordinator),
        Err(error) if policy == cli::PausePolicy::Auto => {
            // Best effort: an `auto` preflight that cannot even start
            // degrades to an unpaused run with one counted partial
            // attempt, never a dead child. `always` still refuses below.
            emit_capture_diagnostic(&format!(
                "p11scope: pause: {}; the capture continues unpaused and reports pause: partial",
                render::escape_controls(&error.to_string())
            ));
            Ok(PauseCoordinator::degraded_auto(pid, generation))
        }
        Err(error) => Err(error),
    }
}

/// Starts the run-tree first-map stop hooks on the run's cgroup scope.
/// A load refusal keeps the run (learning still covers later mappers)
/// and files the named backstop-unavailable gap: descendants ran
/// without first-map protection, with no call count claimed.
fn start_run_member_stops(
    engine: &mut Engine,
    dir: &File,
    tree: crate::attach::member_stop::RunTree,
    owned_tgid: u32,
) -> Option<crate::attach::member_stop::MemberStopHooks> {
    start_run_member_stops_with(engine, || {
        crate::attach::member_stop::MemberStopHooks::start(
            dir,
            tree,
            owned_tgid,
            &crate::attach::member_stop::WatchdogLauncher::SelfExe,
        )
    })
}

fn start_run_member_stops_with(
    engine: &mut Engine,
    start: impl FnOnce() -> anyhow::Result<crate::attach::member_stop::MemberStopHooks>,
) -> Option<crate::attach::member_stop::MemberStopHooks> {
    match start() {
        Ok(hooks) => Some(hooks),
        Err(error) => {
            if capture_diagnostics_on() {
                emit_capture_diagnostic(&format!(
                    "p11scope: run member first-map stop unavailable: {error:#}"
                ));
            }
            engine.note_member_stop_unavailable();
            None
        }
    }
}

fn run_owned_inner_with_host(
    args: &RunArgs,
    stop: Arc<SignalState>,
    host: &dyn Fn() -> crate::attach::MultiHostVerdict,
) -> Result<OwnedRunOutcome> {
    let policy = capture_policy(
        args.kind,
        args.metrics,
        args.unsafe_requested,
        args.counter_mode,
        args.track_short_lived,
        args.select_endpoint.as_deref(),
    )?;
    // 7.10b widening: an owned run accepts `--track-short-lived`; the
    // counter-mode combination already refused above in `capture_policy`.
    // DR-K8S-1: `run` controls its own child by PID, numbered in this
    // observer's namespace (whatever shape the capture scope takes);
    // refuse before anything is forked.
    crate::pidns::require_numbering_agrees(crate::pidns::numbering(), "run")?;
    warn_unsafe_policy(policy);
    let mut command = args.command.iter().cloned();
    let program = command
        .next()
        .ok_or_else(|| anyhow!("run: no command to exec"))?;
    // An exec failure is its own finite category (design §10.3). Resolving the
    // command first means a command that cannot run is refused by name before
    // anything is forked, attached, or released past its barrier. The
    // canonical path also labels the trace lines the identity proof cannot
    // resolve.
    let resolved_command = resolve_program(&program)
        .map_err(|error| anyhow!("run: exec {}: {error}", Path::new(&program).display()))?;
    let owned_command = resolved_command.to_string_lossy();
    // Name errors precede hazard errors: what cannot run is refused
    // by name before any kernel verdict is consulted, exactly as
    // `spawn` would refuse it at the fork.
    check_owned_target_runnable(&program, &args.command[1..], args.user.as_deref())
        .map_err(|error| anyhow!("run: starting the owned child: {error}"))?;
    let _host = host()?;
    // Before the fork: the owned child can install a seccomp filter after
    // attach, so no startup /proc reading can qualify it — only a kernel
    // proven to exempt the trampoline proceeds by default (F-01). An
    // initial unconfined status cannot qualify that future state.
    let return_admission = preflight_uretprobe_hazard(None, args.allow_confined_uretprobe)?;
    let uretprobe_override =
        return_admission
            .override_reason()
            .map(|reason| render::UretprobeOverride {
                flag: "--allow-uretprobe-on-confined-target",
                reason: reason.to_owned(),
            });

    // The slow startup (BPF loads, spawn, discovery, attach)
    // follows: one stderr line first so the run never looks hung.
    // After the fast name/host/hazard refusals above.
    emit_capture_diagnostic(&capture_starting_line());
    // The overlay-witness BPF session load is process setup, not query
    // work: run it before the child exists, never lazily inside a
    // pause-cycle engine apply it can outlast (see preload_session).
    crate::discovery::overlay_witness::preload_session();
    // Pre-spawn scope start for pre-arm windows (packet 6.13, R2-D1-5): the
    // unobserved outer bound cannot understate the spawn-to-attach gap.
    let scope_start_ns = crate::attach::monotonic_ns();
    // The run tree scope: a dedicated cgroup under the observer's own
    // cgroup; that is the root only when the observer itself runs in the
    // root cgroup, holding the owned child before release, so every
    // descendant is born in scope while ancestor limits and unit kill
    // semantics stay intact. Any failure below degrades to the exact
    // child with a named gap — never a refusal of a runnable command.
    let (pre_tree_group, mut run_tree_gap) = match crate::scope::RunCgroup::create_under_observer(
        std::path::Path::new("/sys/fs/cgroup"),
    ) {
        Ok(mut group) => {
            group.set_verbose(args.verbose);
            (Some(group), None)
        }
        Err(error) => {
            emit_capture_diagnostic(&format!(
                "p11scope: {}",
                run_tree_gap_reason("the run cgroup could not be created", &error)
            ));
            (None, Some(crate::render::RUN_TREE_DEGRADED.to_string()))
        }
    };
    let mut child = OwnedChild::spawn_verbose_as(
        program,
        command.collect(),
        args.verbose,
        args.user.as_deref(),
    )
    .map_err(|error| anyhow!("run: starting the owned child: {error}"))?;
    let pid = child.pid();
    // The barrier still holds the child: placement lands before its
    // first userspace instruction, and every failure still precedes
    // discovery, attach and the release. A group that fails after the
    // placement write is retired for cleanup-only (it may still hold
    // the child), never dropped while occupied.
    let (mut scope, mut run_cgroup, mut retired_cgroup) = match pre_tree_group {
        Some(group) => match group.place(pid) {
            Ok(()) => {
                let (scope, active, retired, gap) = run_tree_scope_or_exact(pid, group);
                run_tree_gap = gap;
                (scope, active, retired)
            }
            Err(error) => {
                emit_capture_diagnostic(&format!(
                    "p11scope: {}",
                    run_tree_gap_reason(
                        "the started command could not be placed in the run cgroup",
                        &error
                    )
                ));
                run_tree_gap = Some(crate::render::RUN_TREE_DEGRADED.to_string());
                // The write may have landed before the readback refused:
                // retire for cleanup-only so a possibly occupied dir is
                // removed after the reap, not leaked.
                (Scope::Pid(pid), None, Some(group))
            }
        },
        None => (Scope::Pid(pid), None, None),
    };
    let view = ProcessView::open(ProcessViewId(0), pid).map_err(|error| {
        combine_setup_failure(anyhow!("run: opening the owned child: {error}"), &mut child)
    })?;
    let capture_args = CaptureArgs {
        track_short_lived: args.track_short_lived,
        verbose: false,
        quiet: false,
        kind: args.kind,
        modules: args.modules.clone(),
        exclude_modules: args.exclude_modules.clone(),
        manifests: args.manifests.clone(),
        prearm_modules: args.prearm_modules.clone(),
        forwarding_modules: args.forwarding_modules.clone(),
        hooks: args.hooks.clone(),
        scope: ScopeArg::Pid(pid),
        metrics: args.metrics,
        counter_mode: args.counter_mode,
        select_endpoint: args.select_endpoint.clone(),
        duration: args.duration,
        out: args.out.clone(),
        output_owner: args.output_owner,
        out_is_stdout: args.out_is_stdout,
        max_events: args.max_events,
        max_scan_pids: args.max_scan_pids,
        ring_bytes: args.ring_bytes,
        drain_interval: args.drain_interval,
        unsafe_requested: args.unsafe_requested,
        allow_confined_uretprobe: args.allow_confined_uretprobe,
        attach_backend: args.attach_backend,
    };
    // Initial capture still uses the one `discover_plan` pass and keeps its
    // accepted state inside `Engine`; nothing below rescans or reopens.
    let resource_start = crate::timing::read_resource_sample();
    // A handoff failure seals its report from here, before any loop starts:
    // this stamp is the report's capture start, as the loop's own stamp is
    // on the terminal path.
    let wall_start = SystemTime::now();
    let cancel = stop.cancel_flag();
    let mut engine = Engine::discover_with_cancel(&capture_args, &scope, Some(view), &cancel)
        .map_err(|error| combine_setup_failure(error, &mut child))?;
    // On the run-tree scope discovery opens its own member views: the
    // held child must be among them, or the run would capture an empty
    // tree believing it is the command. The barrier still holds the
    // child, so an unretained child degrades to the exact child with
    // the finite gap — never a refusal of a runnable command. The
    // group is retired for cleanup-only (it still holds the placed
    // child); the re-discovery below observes only the started command.
    if run_tree_unretained_gap(&scope, engine.retains_pid(pid)).is_some() {
        let stale = anyhow!("the owned child has no live member view");
        emit_capture_diagnostic(&format!(
            "p11scope: {}",
            run_tree_gap_reason(
                "the started command was not retained in the run cgroup scope",
                &stale
            )
        ));
        retired_cgroup = run_cgroup.take();
        scope = Scope::Pid(pid);
        run_tree_gap = Some(crate::render::RUN_TREE_DEGRADED.to_string());
        let view = ProcessView::open(ProcessViewId(0), pid).map_err(|error| {
            combine_setup_failure(anyhow!("run: opening the owned child: {error}"), &mut child)
        })?;
        engine = Engine::discover_with_cancel(&capture_args, &scope, Some(view), &cancel)
            .map_err(|error| combine_setup_failure(error, &mut child))?;
    }
    if let Some(reason) = run_tree_gap {
        engine.note_run_tree_gap(&reason, None);
    }
    engine.set_scope_start_ns(scope_start_ns);
    engine.retain_return_probe_admission(return_admission);
    // The stop flag arrives from `run_owned`, which keeps its own clone so a
    // signalled `always` failure can be named an interruption, not a refusal.
    // Before the attach, and before the child crosses its barrier: a bad `-o`
    // path must never cost a released child or a loaded session.
    let mut out = OutputSink::open(args.kind, args.out.as_deref(), args.out_is_stdout)
        .map_err(|error| combine_setup_failure(error, &mut child))?;

    // 7.10b: arm extensive mode before the session publishes its
    // CONFIG bit. Counter policies never arm (the CLI combination
    // already refused). An owned `run` passes its direct child as the
    // explicit owned target, which arms the PID target-exec consumer
    // for the child even under the run-tree cgroup scope; it never
    // arms the gap consumer.
    let (extensive, owned) = owned_extensive_arm(args.track_short_lived, policy, pid);
    engine.arm_extensive(extensive, policy, owned);
    // `start_owned_session` arms the pre-exec loader context before the
    // barrier when exact PT_INTERP binding is safe, and otherwise leaves
    // `initial_set_capture = none` with sticky `PARTIAL`.
    let mut session = engine
        .start_owned_session(policy, &mut child, args.ring_bytes, args.attach_backend)
        .map_err(attach_session_context)
        .map_err(|error| combine_setup_failure(error, &mut child))?;
    // Owned keeps CAP_SYS_ADMIN when held and never sheds it; a setcap
    // run needs none (bisected to be50cad25; controller ruling 2026-11-08, F1).
    session
        .drop_post_setup_capabilities(true)
        .map_err(|error| anyhow::anyhow!("post-setup capability drop: {error}"))
        .map_err(|error| combine_setup_failure(error, &mut child))?;

    let preflight = {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(&stop);
        let mut io = SessionPauseIo::new(&mut engine, &mut session, &child, &marker, &cancelled);
        PauseCoordinator::preflight(args.pause, &child, &mut io).map_err(pause_failure)
    };
    let coordinator = match settle_pause_preflight(
        args.pause,
        preflight,
        child.pid(),
        child.generation().get(),
    ) {
        Ok(coordinator) => coordinator,
        Err(error) => {
            return Err(combine_preflight_failure_with(
                error,
                || {
                    session.detach_producers_driven(
                        || stop.second_sigint_seen(),
                        terminal_diagnostics().as_mut(),
                    )
                },
                || {
                    child
                        .terminate_and_reap()
                        .map(|_| ())
                        .map_err(|error| anyhow!("run: settling the original child: {error}"))
                },
            ));
        }
    };
    let mut owned = Owned {
        child: Some(child),
        pending_handoff: None,
        coordinator,
        policy: args.pause,
        kill_on_timeout: args.kill_on_timeout,
        pid,
        exit_code: None,
        requested_kill: false,
        still_running: false,
        settlement_unknown: false,
        handoff_note: None,
        error_handoff: false,
        prearm_scope_start_ns: scope_start_ns,
        prearm_release_ns: None,
        run_cgroup,
        run_cgroup_retired: retired_cgroup,
        member_stops: None,
    };

    // Arm before the barrier: the owned window has to be protected from the
    // child's first loader event, not from the first tick after it. Owned is
    // already constructed so an arm failure uses coordinator-first cleanup.
    {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(&stop);
        let child = owned
            .child
            .as_ref()
            .expect("owned child is present before arm");
        let mut io = SessionPauseIo::new(&mut engine, &mut session, child, &marker, &cancelled);
        if let Err(error) = owned.coordinator.arm(&mut io) {
            // Never-stop: an Always arm failure that is not lifecycle
            // collects unpaused with a pause_unavailable gap instead of
            // aborting before the capture. Lifecycle still aborts.
            if error.lifecycle() {
                return Err(finish_owned_handoff_error(
                    pause_failure(error),
                    HANDOFF_STEP_PAUSE_ARM,
                    &mut engine,
                    &mut session,
                    &mut owned,
                    &stop,
                    &mut out,
                    args.kind,
                    policy,
                    &scope,
                    args.ring_bytes,
                    resolve_drain_cadence(args.kind, args.drain_interval),
                    args.max_events,
                    uretprobe_override.clone(),
                    Some(&owned_command),
                    resource_start,
                    wall_start,
                ));
            }
            let always = error.required();
            retire_pause_policy(error).map_err(|error| {
                finish_owned_handoff_error(
                    error,
                    HANDOFF_STEP_PAUSE_ARM,
                    &mut engine,
                    &mut session,
                    &mut owned,
                    &stop,
                    &mut out,
                    args.kind,
                    policy,
                    &scope,
                    args.ring_bytes,
                    resolve_drain_cadence(args.kind, args.drain_interval),
                    args.max_events,
                    uretprobe_override.clone(),
                    Some(&owned_command),
                    resource_start,
                    wall_start,
                )
            })?;
            if always {
                owned.coordinator.note_unavailable();
            }
        }
    }

    // The pause chain stops only the owned child; its descendants stop
    // at their first map of each uncleared executable file instead, so
    // a short-lived member's provider attaches before its first call.
    // Started before the barrier release, so no member predates it. A
    // load refusal keeps the run (learning still covers later mappers).
    // Independent of the pause policy: `--pause never` leaves the owned
    // child unpaused, but descendants still stop at first map — without
    // this a never-pause tree reaches its provider calls before the
    // probes attach.
    if let Some(group) = owned.run_cgroup.as_ref()
        && let Scope::Cgroup { dir, .. } = &scope
    {
        let tree = crate::attach::member_stop::RunTree::of(group);
        owned.member_stops = start_run_member_stops(&mut engine, dir, tree, pid);
    }

    let release = owned
        .child
        .as_mut()
        .expect("owned child is present before release")
        .release_until(Instant::now() + EXEC_HANDOFF_TIMEOUT, || {
            stop.first_signal()
        })
        .map_err(|failure| anyhow!("run: {failure}"));
    if let Err(error) = release {
        return Err(finish_owned_handoff_error(
            error,
            HANDOFF_STEP_EXEC,
            &mut engine,
            &mut session,
            &mut owned,
            &stop,
            &mut out,
            args.kind,
            policy,
            &scope,
            args.ring_bytes,
            resolve_drain_cadence(args.kind, args.drain_interval),
            args.max_events,
            uretprobe_override.clone(),
            Some(&owned_command),
            resource_start,
            wall_start,
        ));
    }
    owned.prearm_release_ns = owned.child.as_ref().and_then(|child| child.release_ns());
    {
        let marker = marker_never_seen();
        let cancelled = cancelled_by(&stop);
        let child = owned
            .child
            .as_ref()
            .expect("owned child is present after release");
        let mut io = SessionPauseIo::new(&mut engine, &mut session, child, &marker, &cancelled);
        let revalidated = post_release_pass(&mut owned.coordinator, &mut io);
        if let Err(error) = revalidated {
            return Err(finish_owned_handoff_error(
                error,
                HANDOFF_STEP_POST_RELEASE,
                &mut engine,
                &mut session,
                &mut owned,
                &stop,
                &mut out,
                args.kind,
                policy,
                &scope,
                args.ring_bytes,
                resolve_drain_cadence(args.kind, args.drain_interval),
                args.max_events,
                uretprobe_override.clone(),
                Some(&owned_command),
                resource_start,
                wall_start,
            ));
        }
    }

    let evidence = run_loop(
        &mut engine,
        &mut session,
        &scope,
        args.kind,
        policy,
        args.duration,
        args.max_events,
        out,
        &stop,
        Some(&mut owned),
        args.drain_interval,
        args.ring_bytes,
        uretprobe_override,
        resource_start,
        args.select_endpoint.as_deref(),
        Some(&owned_command),
    )
    .map_err(|error| combine_handoff_failure(error, abort_pending_and_name(&mut owned)))?;
    if let Err(error) = commit_staged_duration_handoff(
        &mut owned.pending_handoff,
        &mut owned.handoff_note,
        &mut owned.exit_code,
        &mut owned.still_running,
    ) {
        return Err(combine_handoff_failure(
            error,
            abort_pending_and_name(&mut owned),
        ));
    }
    // A signalled death is reported as one. `run` owns this child, so its
    // status is available and folding a SIGSYS into a bare exit code would be
    // the tool hiding a kill it may itself have caused (uretprobe_hazard §1).
    if let Some(code) = owned.exit_code
        && let Some(explanation) =
            uretprobe_hazard::describe_owned_child_death(code, evidence.attached_probes)
    {
        emit_capture_diagnostic(&format!("p11scope: {explanation}"));
    }
    // A handed-back child is named on the terminal path (SYSPLAN residual
    // F-15): the evidence already carries `handoff_child_pid`, and the
    // operator reading stderr gets the same PID plus the handoff state.
    // The note is the one the settlement stored when it committed the
    // handoff, so an event-budget handoff never prints the duration text.
    // Still exit 0 — a deliberate handoff is observer success.
    emit_stored_handoff_note(&mut owned);
    // A nonzero child status is named on stderr: the observer exits
    // with it, and that exit must never be silent about whose status
    // it is. A clean exit needs no line; a handed-back child has none.
    if let Some(line) = child_exit_status_line(owned.exit_code) {
        emit_capture_diagnostic(&line);
    }
    Ok(OwnedRunOutcome {
        child_exit_code: owned.exit_code,
        requested_timeout_kill: owned.requested_kill,
        child_still_running: owned.still_running,
        child_pid: owned.pid,
        error_handoff: owned.error_handoff,
        evidence,
    })
}

/// Refuses before a single probe is installed when this kernel would kill the
/// target for carrying a uretprobe, and warns instead when the operator has
/// accepted that.
///
/// `target` is the one pid a `--pid` capture probes; `None` means the scope
/// attaches process-wide, so the processes that would run the trampoline
/// cannot be enumerated — or, for `run`, that the owned child arms any
/// filter after exec, which is after attach, so there is nothing to read
/// yet and only a proven-clean kernel proceeds. The death report stays as
/// the second layer for override runs.
fn preflight_uretprobe_hazard(
    target: Option<u32>,
    overridden: bool,
) -> Result<uretprobe_hazard::ReturnProbeAdmission> {
    let admission =
        uretprobe_hazard::admit(target, overridden).map_err(uretprobe_hazard::refusal_error)?;
    if let Some(reason) = admission.override_reason() {
        emit_capture_diagnostic(&format!(
            "p11scope: WARNING: {reason}. Continuing because \
             --allow-uretprobe-on-confined-target was given"
        ));
    }
    Ok(admission)
}

/// DR-K8S-1: a PID scope is refused unless `/proc` PIDs are proven to be the
/// kernel's (`pid-namespace-mismatch`), before anything is discovered or
/// attached; any other scope proceeds, with the stderr warning that its
/// evidence (`pid_namespace`, an observation gap) backs.
fn pid_namespace_preflight(
    scope: &ScopeArg,
    numbering: &crate::pidns::PidNumbering,
) -> Result<Option<String>> {
    let what = match scope {
        ScopeArg::Pid(pid) => format!("--pid {pid}"),
        ScopeArg::Cgroup(_) => "a --cgroup capture".to_string(),
        ScopeArg::System => "a --system capture".to_string(),
    };
    // DR-RETRO-PIDNS-2: a /proc with no entry for this observer refuses
    // every scope by name, before the self-probe could fail misleadingly.
    crate::pidns::require_self_served(numbering, &what)?;
    if let ScopeArg::Pid(_) = scope {
        crate::pidns::require_numbering_agrees(numbering, &what)?;
    }
    Ok(crate::pidns::nested_warning(numbering))
}

/// One class per empty-plan skip: found-but-refused providers, mapped
/// files the scan could not examine, and discovery stops (ceilings,
/// stops, unavailable maps). Shared by [`empty_plan_hint`] and the
/// DR-K8S-5 `--cgroup` proof ([`empty_plan_is_clean`]) so the stderr
/// line and the refusal gate count found providers the same way.
struct EmptyPlanClasses<'a> {
    confirmed: Vec<&'a crate::discovery::scan::Skipped>,
    unexamined: Vec<&'a crate::discovery::scan::Skipped>,
    discovery_stops: Vec<&'a crate::discovery::scan::Skipped>,
}

impl EmptyPlanClasses<'_> {
    fn is_clean(&self) -> bool {
        self.confirmed.is_empty() && self.unexamined.is_empty() && self.discovery_stops.is_empty()
    }
}

/// Classifies an empty plan's skips for the nothing-found line:
/// refused whole modules are confirmed providers (admitted, then
/// refused), as is a K1 skip — the witness runs only after hook
/// exports were found, or the operator named the file with
/// `--module`. Every other non-benign skip is a mapped file the scan
/// could not examine, whose provider-ness is exactly what cannot be
/// determined — except `capture discovery` stops, which read as
/// discovery events, never file counts. The counted `table decode`
/// summary is an aggregate over per-file rows the scan already
/// emitted, never a file. Verified absence (an examined file with no
/// table, a hint verified absent), a function entry in a decoded
/// table, and a proxy closure still awaiting publication keep the
/// nothing-found hint.
fn classify_empty_plan(plan: &crate::plan::AttachPlan) -> EmptyPlanClasses<'_> {
    use crate::discovery::scan::Skipped;
    let mut confirmed: Vec<&Skipped> = plan
        .modules_skipped
        .iter()
        .filter(|skip| crate::plan::skip_is_found_provider(&skip.reason))
        .collect();
    let mut unexamined: Vec<&Skipped> = Vec::new();
    let mut discovery_stops: Vec<&Skipped> = Vec::new();
    for skip in &plan.skipped {
        if skip
            .reason
            .contains(crate::discovery::overlay_witness::ORIGINAL_FILE_UNPROVEN)
        {
            confirmed.push(skip);
        } else if empty_plan_skip_is_verified_absence(skip)
            || crate::kinds::function_id(&skip.subject).is_some()
        {
            // Verified not-a-provider, or a function entry in a decoded
            // table (not a file the scan failed to use): no provider
            // count, no unexamined file.
        } else if skip.subject == "capture discovery" {
            // A scan ceiling, stop or unavailable map is a discovery
            // event, not a mapped file: it never joins the file count.
            discovery_stops.push(skip);
        } else if skip.subject == crate::discovery::scan::UNDECODED_GAP_SUBJECT {
            // The counted undecoded remainder is an aggregate, not a
            // mapped file: every file it counts already carries its own
            // per-file ceiling row, so the summary never joins the file
            // count.
        } else {
            unexamined.push(skip);
        }
    }
    EmptyPlanClasses {
        confirmed,
        unexamined,
        discovery_stops,
    }
}

/// Whether an empty plan names nothing but verified absence: no
/// found-but-refused provider, no unexamined file, no discovery stop.
/// The DR-K8S-5 `--cgroup` carve-out requires this — anything else
/// means a member was not fully proven readable.
fn empty_plan_is_clean(plan: &crate::plan::AttachPlan) -> bool {
    classify_empty_plan(plan).is_clean()
}

/// P1-3: the empty-plan line. A plan with zero modules but provider
/// skips names what was found and why it cannot be counted, instead
/// of claiming nothing was found (see [`classify_empty_plan`]).
/// Subjects and reasons are target-controlled bytes: escaped at this
/// terminal boundary.
fn empty_plan_hint(scope: &ScopeArg, plan: &crate::plan::AttachPlan) -> String {
    let EmptyPlanClasses {
        confirmed,
        unexamined,
        discovery_stops,
    } = classify_empty_plan(plan);
    if confirmed.is_empty() && unexamined.is_empty() && discovery_stops.is_empty() {
        return no_modules_hint(scope);
    }
    let scope_bit = match scope {
        ScopeArg::Pid(pid) => format!("in pid {pid}"),
        ScopeArg::Cgroup(path) => format!("in cgroup {}", path.display()),
        ScopeArg::System => "system-wide".to_string(),
    };
    let pointer = match scope {
        ScopeArg::Pid(pid) => {
            format!("`p11scope inspect --pid {pid}` or `p11scope doctor --pid {pid}` to see why")
        }
        ScopeArg::Cgroup(path) => format!(
            "`p11scope inspect --pid <n>` for a process in it or `p11scope doctor --cgroup {}` \
             to see why",
            path.display()
        ),
        ScopeArg::System => {
            "`p11scope inspect --system` for the whole-machine catalog, `p11scope inspect --pid \
             <n>` for one process, or `p11scope doctor` to see why"
                .to_string()
        }
    };
    let mut segments = Vec::new();
    if !confirmed.is_empty() {
        let noun = if confirmed.len() == 1 {
            "provider"
        } else {
            "providers"
        };
        segments.push(format!(
            "found {} PKCS#11 {noun} {scope_bit} but could not count calls: {}",
            confirmed.len(),
            empty_plan_pairs(&confirmed, false),
        ));
    }
    if !unexamined.is_empty() {
        let noun = if unexamined.len() == 1 {
            "file"
        } else {
            "files"
        };
        if confirmed.is_empty() {
            segments.push(format!(
                "no PKCS#11 modules discovered {scope_bit}, but {} mapped {noun} could not be \
                 examined, so providers among them would be missed: {}",
                unexamined.len(),
                empty_plan_pairs(&unexamined, false),
            ));
        } else {
            segments.push(format!(
                "{} mapped {noun} could not be examined: {}",
                unexamined.len(),
                empty_plan_pairs(&unexamined, false),
            ));
        }
    }
    if !discovery_stops.is_empty() {
        if segments.is_empty() {
            segments.push(format!(
                "no PKCS#11 modules discovered {scope_bit}, but capture discovery stopped \
                 before it could examine every mapping: {}",
                empty_plan_pairs(&discovery_stops, true),
            ));
        } else {
            segments.push(format!(
                "capture discovery stopped early: {}",
                empty_plan_pairs(&discovery_stops, true),
            ));
        }
    }
    format!("p11scope: {}; run {pointer}", segments.join("; "))
}

/// Verified nothing-found for one scan skip: the file was examined and
/// holds no table, or the operator's hint was verified absent from the
/// maps. Unknown future reasons fail closed (counted as unexamined).
fn empty_plan_skip_is_verified_absence(skip: &crate::discovery::scan::Skipped) -> bool {
    skip.reason
        .contains(crate::discovery::scan::NO_TABLE_FOUND_MARKER)
        || skip.reason == crate::discovery::scan::HINT_NOT_MAPPED_REASON
}

/// One `subject — reason` pair per skip, control-escaped, at most two
/// shown plus an "and K more" tail (the concise module-gaps width).
/// With `reasons_only` (discovery stops, whose segment lead already
/// names the subject), only the bare reasons are listed.
fn empty_plan_pairs(skips: &[&crate::discovery::scan::Skipped], reasons_only: bool) -> String {
    const SHOWN: usize = 2;
    let shown: Vec<String> = skips
        .iter()
        .take(SHOWN)
        .map(|skip| {
            if reasons_only {
                crate::render::escape_controls(&skip.reason).into_owned()
            } else {
                format!(
                    "{} - {}",
                    crate::render::escape_controls(&skip.subject),
                    crate::render::escape_controls(&skip.reason),
                )
            }
        })
        .collect();
    if skips.len() > SHOWN {
        format!("{}; and {} more", shown.join("; "), skips.len() - SHOWN)
    } else {
        shown.join("; ")
    }
}

/// Zero modules is not an error; point the operator at the discovery diagnostics.
fn no_modules_hint(scope: &ScopeArg) -> String {
    match scope {
        ScopeArg::Pid(pid) => format!(
            "p11scope: no PKCS#11 modules discovered in pid {pid}; run \
             `p11scope inspect --pid {pid}` or `p11scope doctor --pid {pid}` to see why"
        ),
        ScopeArg::Cgroup(path) => format!(
            "p11scope: no PKCS#11 modules discovered in cgroup {0}; run \
             `p11scope inspect --pid <n>` for a process in it or \
             `p11scope doctor --cgroup {0}` to see why",
            path.display()
        ),
        ScopeArg::System => "p11scope: no PKCS#11 modules discovered system-wide; run \
             `p11scope inspect --system` for the whole-machine catalog, \
             `p11scope inspect --pid <n>` for one process, or `p11scope doctor` to see why"
            .to_string(),
    }
}

/// stderr lines for capture startup, in emit order: the empty-plan line
/// (built by the caller) when nothing attached, then one line per distinct replaced file whenever
/// the plan's skips carry the replaced-file reason — even when other modules
/// did attach. Empty when a named pid died (its missing-process line speaks
/// instead) or when no replaced file was skipped.
fn capture_start_hint_lines(
    empty_hint: Option<String>,
    named_pid_gone: bool,
    skipped: &[crate::discovery::scan::Skipped],
) -> Vec<String> {
    if named_pid_gone {
        return Vec::new();
    }
    let mut lines = Vec::new();
    lines.extend(empty_hint);
    lines.extend(replaced_file_hint_lines(skipped));
    lines
}

/// stderr lines naming the distinct replaced provider files behind this
/// capture's discovery gaps, so a profile/trace report still names
/// the file instead of only pointing at inspect/doctor. One line per
/// distinct file, the first eight in sorted order with any rest counted;
/// every subject is control-escaped for the terminal. Empty when no plan
/// skip carries the replaced-file reason.
fn replaced_file_hint_lines(skipped: &[crate::discovery::scan::Skipped]) -> Vec<String> {
    const SHOWN: usize = 8;
    let mut files: Vec<&str> = skipped
        .iter()
        .filter(|skip| skip.reason == crate::discovery::scan::REPLACED_PROVIDER_REASON)
        .map(|skip| skip.subject.as_str())
        .collect();
    files.sort_unstable();
    files.dedup();
    let mut lines: Vec<String> = files
        .iter()
        .take(SHOWN)
        .map(|file| {
            format!(
                "p11scope: {}: {}; restart the process to count its calls",
                render::escape_controls(file),
                crate::discovery::scan::REPLACED_PROVIDER_REASON
            )
        })
        .collect();
    if files.len() > SHOWN {
        lines.push(format!(
            "p11scope: ... and {} more replaced files not shown",
            files.len() - SHOWN
        ));
    }
    lines
}

/// DR-K8S-5 `--cgroup` proof: whether this empty capture proved every
/// cgroup member visible and readable from the observer's namespace.
/// Only `--cgroup` can prove it: its membership is the held cgroup's
/// `cgroup.procs` listing, where an invisible member reads as `0`
/// (a loud loss, never a silent pid) and every listed member is
/// either scanned into a view, provably gone, or a loud skip — so a
/// clean plan with an available scan is proof, not absence of data.
/// Any member unproven, unreadable or invisible fails this, as does
/// every non-cgroup scope.
fn cgroup_empty_proof(scope: &ScopeArg, engine: &Engine) -> bool {
    if !matches!(scope, ScopeArg::Cgroup(_)) {
        return false;
    }
    if !engine.plan().modules.is_empty() {
        return false;
    }
    if engine.scan_unavailable_now().is_some() {
        return false;
    }
    empty_plan_is_clean(engine.plan())
}

/// DR-K8S-5 naming: the engine state that left this empty plan
/// unproven — the scan-unavailable reason first (it poisons every gap
/// below it), else the highest-priority classified plan gap (confirmed
/// provider, unexamined file, discovery stop, in that order). `None`
/// when the plan is clean: a scope the proof never covers refuses
/// unnamed, exactly as before.
fn nested_empty_gap<'a>(
    scan_unavailable: Option<&'a str>,
    plan: &'a crate::plan::AttachPlan,
) -> Option<crate::pidns::NestedEmptyGap<'a>> {
    if let Some(reason) = scan_unavailable {
        return Some(crate::pidns::NestedEmptyGap::ScanUnavailable(reason));
    }
    let classes = classify_empty_plan(plan);
    classes
        .confirmed
        .iter()
        .chain(classes.unexamined.iter())
        .chain(classes.discovery_stops.iter())
        .next()
        .map(|skip| crate::pidns::NestedEmptyGap::PlanGap {
            subject: skip.subject.as_str(),
            reason: skip.reason.as_str(),
        })
}

/// DR-K8S-5 refusal with the `--system` and `--cgroup` carve-outs:
/// an idle node at capture start is normal (pods arrive later), so a
/// nested observer's `--system` capture always proceeds as an
/// ordinary empty capture — PARTIAL with the `pid_namespace`
/// observation cause — and the forced sweeps attach providers that
/// appear mid-run. A `--cgroup` capture that proved every member
/// visible and readable proceeds the same way. What still refuses is
/// emptiness that cannot be told apart from invisibility: a `--pid`
/// capture (already refused at preflight; kept here as defense in
/// depth) and a `--cgroup` capture with an unproven member.
fn refuse_nested_empty_capture_for_scope(
    numbering: &crate::pidns::PidNumbering,
    scope: &ScopeArg,
    what: &str,
    engine: &Engine,
) -> Result<()> {
    if matches!(scope, ScopeArg::System) {
        return Ok(());
    }
    if cgroup_empty_proof(scope, engine) {
        return Ok(());
    }
    let gap = nested_empty_gap(engine.scan_unavailable_now(), engine.plan());
    crate::pidns::refuse_nested_empty_capture(
        numbering,
        what,
        engine.plan().modules.is_empty(),
        gap,
    )
}

/// The carved-out empty line: the existing nothing-found sentence
/// plus the proof (data-always): how many members were scanned.
fn proven_cgroup_empty_hint(path: &Path, scanned: usize) -> String {
    let members = if scanned == 1 {
        "1 process scanned".to_string()
    } else {
        format!("{scanned} processes scanned")
    };
    format!(
        "p11scope: no PKCS#11 modules discovered in cgroup {0} ({members}); run \
         `p11scope inspect --pid <n>` for a process in it or \
         `p11scope doctor --cgroup {0}` to see why",
        path.display()
    )
}

/// Best-effort capture diagnostic on stderr through the bounded
/// transport: a full pipe or stalled terminal never parks the capture
/// thread, and a failed write is dropped, never panicked — diagnostic
/// delivery never determines the exit status (Sol-full F3).
/// Target-controlled bytes stay escaped by the caller at this
/// terminal boundary, exactly as before.
fn emit_capture_diagnostic(line: &str) {
    let _ = crate::sink::try_stderr_line(line);
}

/// One non-wire K0 debug line (T-2): selection-time comparable losses
/// plus close-time truncation, exit-only total and per-route exit-only
/// counts, and comparable losses. Space-free arrays: the live cells
/// split the line on whitespace. Shared by the normal close and the
/// terminal-failure arm so both print the same shape.
fn format_k0_debug_line(
    before: &[u64; 4],
    facts: &render::CaptureFacts,
    after: &[u64; 4],
) -> String {
    let routes = facts.exit_ended_by_route();
    format!(
        "k0-debug: before_comparable=[{},{},{},{}] after_truncated={} after_exit={} after_exit_routes=[{},{},{}] after_comparable=[{},{},{},{}]",
        before[0],
        before[1],
        before[2],
        before[3],
        facts.discovery_losses()[3],
        facts.exit_ended_truncations(),
        routes[0],
        routes[1],
        routes[2],
        after[0],
        after[1],
        after[2],
        after[3],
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
fn report_attach_failures(session: &Session) {
    for (idx, msg) in session.attach_failures() {
        emit_capture_diagnostic(&format_attach_failure(*idx, msg));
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

/// The per-slot attach diagnostic. The failure message embeds the module's
/// `/proc/<pid>/maps` filename (attach.rs builds it from `slot.object_path`),
/// which the target controls, so this terminal boundary escapes control bytes
/// — and the stored `attach_failures` evidence keeps the same escaped form.
fn format_attach_failure(slot: u32, message: &str) -> String {
    format!(
        "attach failed (slot {slot}): {}",
        render::escape_controls(message)
    )
}

/// The live-handoff terminal note (SYSPLAN residual F-15): names the orphan
/// PID plus the handoff state, so a duration expiry without
/// `--kill-on-timeout` never exits 0 unnamed.
fn format_handoff_note(pid: u32) -> String {
    format!(
        "p11scope: duration expired without --kill-on-timeout; handed back live child \
         pid {pid} (handoff committed, still running outside this capture)"
    )
}

/// The raced-exit terminal note: the handed-back child exited after the
/// report sealed, so the sealed handed-back claim stands and this names
/// the exit with its status instead of recording it over the seal.
fn format_handed_back_exit_note(pid: u32, code: i32) -> String {
    format!(
        "p11scope: duration expired without --kill-on-timeout; child pid {pid} \
         exited during hand-back with status {code} (the report already written lists it as handed back)"
    )
}

/// The zero-probes summary; `first` is the first per-slot failure message and
/// carries the same target-controlled path bytes.
fn format_total_attach_refusal(failed: usize, attempted: usize, first: &str) -> String {
    format!(
        "p11scope: {failed}/{attempted} attach attempts failed, every one the same way - this \
         almost always means the environment cannot attach BPF uprobes at all: missing \
         CAP_BPF/CAP_SYS_ADMIN (or root), a kernel lockdown mode, or a restrictive \
         kernel.perf_event_paranoid sysctl. First underlying error: {}",
        render::escape_controls(first)
    )
}

/// Gives unsafe rendering the same diagnostic shape expectations that
/// `Session::start` published to `MECH_SHAPE`.
fn load_mech_shapes(state: &mut semantics::State) -> Result<()> {
    let registry = pkcs11_types::mechanism_registry::MechanismRegistry::load(None)
        .map_err(|e| anyhow!("loading mechanism registry: {e}"))?;
    // Render may only claim a published shape for ids the publication
    // actually fit: approved-but-unpublished ids read "no diagnostic
    // shape", never "decode failed".
    state.set_mech_shapes(crate::shapes::published_expected_shapes(&registry));
    Ok(())
}

fn warn_unsafe_policy(policy: CapturePolicy) {
    if policy.uses_unsafe_decoders() {
        emit_capture_diagnostic(
            "p11scope: WARNING: unsafe-unvalidated-metadata follows caller-supplied pointer \
             topology and is only for trusted, ABI-valid workloads",
        );
    }
}

fn identify_tracked(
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
fn reseed_reopened_pseudonym(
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
fn stash_pseudonym_counter(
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
fn apply_confirmed_retirement(
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    key: semantics::ProcessKey,
) {
    if let Some(key) = tracker.confirm_history_retirement(key) {
        state.retire_process(key);
    }
}
fn apply_original_root_retirement(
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

enum OriginalRootDrain {
    Absent,
    Completed {
        malformed: u64,
        tail: Box<crate::events::ConsumedOriginalRootTail>,
    },
    Cancelled {
        malformed: u64,
        remaining: usize,
    },
    /// The root-tail deadline passed: retirement is abandoned exactly as on
    /// a signal and the report is still published; the remaining records
    /// go to the ordinary terminal drain.
    DeadlineAbandoned {
        malformed: u64,
        remaining: usize,
    },
}

impl OriginalRootDrain {
    fn abandoned(reason: crate::events::RootTailAbandon, malformed: u64, remaining: usize) -> Self {
        match reason {
            crate::events::RootTailAbandon::Cancelled => Self::Cancelled {
                malformed,
                remaining,
            },
            crate::events::RootTailAbandon::Deadline => Self::DeadlineAbandoned {
                malformed,
                remaining,
            },
        }
    }
}

/// The only production root-tail orchestration. A live handoff or an unowned
/// session has no witness. No ordinary EVENTS read occurs while this tail is
/// active, and all failure returns explicitly abandon optional retirement.
fn drain_original_root_events(
    session: &mut Session,
    owned: Option<&mut Owned>,
    signals: &SignalState,
    reduce: impl FnMut(u64, p11scope_ebpf_common::Event) -> Result<()>,
) -> Result<OriginalRootDrain> {
    let Some(owned) = owned else {
        return Ok(OriginalRootDrain::Absent);
    };
    let mut seed = session.take_root_seed();
    let Some(exit) = OriginalRootExit::take(&mut owned.child, &mut seed)
        .context("root_tail_incomplete: original ownership")?
    else {
        return Ok(OriginalRootDrain::Absent);
    };
    let tail = crate::events::OwnedRootTail::new(
        exit,
        Instant::now() + crate::events::ROOT_TAIL_FENCE_TIMEOUT,
    );
    let drain = session
        .event_drain()
        .context("root_tail_incomplete: EVENTS reader")?;
    drain_original_root_events_from(drain, tail, signals, reduce)
}

fn drain_original_root_events_from<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    mut tail: crate::events::OwnedRootTail,
    signals: &SignalState,
    mut reduce: impl FnMut(u64, p11scope_ebpf_common::Event) -> Result<()>,
) -> Result<OriginalRootDrain> {
    drain.begin_root_tail(&mut tail)?;
    let domain = drain.domain_id();
    loop {
        if let Some((reason, remaining)) =
            tail.abandonment(signals.interrupted(), Some(Instant::now()))?
        {
            // The original child and domain stay retained until this explicit
            // abandonment; this outcome cannot carry a retirement token.
            return Ok(OriginalRootDrain::abandoned(
                reason,
                drain.take_malformed_delta(),
                remaining,
            ));
        }
        match drain.poll_root_tail(&mut tail, crate::events::LIVE_POLL_QUANTUM, |ev| {
            reduce(domain, ev)
        })? {
            crate::events::RootTailProgress::Reached => {
                // A reached prefix ignores the deadline: completing it is
                // never worse than abandoning it.
                if let Some((reason, remaining)) = tail.abandonment(signals.interrupted(), None)? {
                    return Ok(OriginalRootDrain::abandoned(
                        reason,
                        drain.take_malformed_delta(),
                        remaining,
                    ));
                }
                return Ok(OriginalRootDrain::Completed {
                    malformed: drain.take_malformed_delta(),
                    tail: Box::new(tail.complete()?),
                });
            }
            crate::events::RootTailProgress::Yielded => {}
            crate::events::RootTailProgress::Pending => {
                std::thread::sleep(Duration::from_millis(1))
            }
        }
    }
}

/// The existing profile and trace finalization paths share this root-error gate.
fn terminal_after_root<T>(
    root: Result<OriginalRootDrain>,
    diagnostics: &mut dyn Write,
    finalize: impl FnOnce((u64, Option<crate::events::ConsumedOriginalRootTail>)) -> Result<T>,
) -> Result<T> {
    let (malformed, completed, diagnostic) = match root? {
        OriginalRootDrain::Absent => (0, None, Ok(())),
        OriginalRootDrain::Completed { malformed, tail } => (malformed, Some(*tail), Ok(())),
        OriginalRootDrain::Cancelled {
            malformed,
            remaining,
        } => (
            malformed,
            None,
            writeln!(
                diagnostics,
                "p11scope: root_tail_incomplete: cancelled; remaining={remaining}"
            )
            .context("writing incomplete root-tail diagnostic"),
        ),
        OriginalRootDrain::DeadlineAbandoned {
            malformed,
            remaining,
        } => (
            malformed,
            None,
            writeln!(
                diagnostics,
                "p11scope: root_tail_incomplete: deadline; remaining={remaining}"
            )
            .context("writing incomplete root-tail diagnostic"),
        ),
    };
    // Even a diagnostic write failure must not hide a concurrent genuine
    // finalization/output error. The existing finalizer owns both output paths.
    match (finalize((malformed, completed)), diagnostic) {
        (result, Ok(())) => result,
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(diagnostic)) => {
            Err(error.context(format!("root-tail diagnostic also failed: {diagnostic:#}")))
        }
    }
}

fn observe_fork(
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

fn initial_tracking_evidence(
    scope: &Scope,
    process_creation_tracking_unavailable: bool,
    lifecycle_tracking_unavailable: bool,
) -> bool {
    match scope {
        Scope::Pid(_) => lifecycle_tracking_unavailable,
        Scope::Cgroup { .. } | Scope::System => {
            process_creation_tracking_unavailable || lifecycle_tracking_unavailable
        }
    }
}

/// The discovery pass a capture tick runs, when the gate admits one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiscoveryPass {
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

// Proof service follows the existing discovery cadence. Both sides of the
// complete tick share the actual frame's ticket and ordinary discovery budget.
fn with_trace_identity_frame<S: crate::attach::detailed_identity::TraceIo, T>(
    engine: &mut Engine,
    session: &mut S,
    pass: Option<DiscoveryPass>,
    identities: &mut Option<crate::trace_identity::TraceIdentityStore>,
    tick: impl FnOnce(
        &mut Engine,
        &mut S,
        &mut Option<crate::trace_identity::TraceIdentityStore>,
    ) -> Result<T>,
) -> Result<T> {
    if !matches!(pass, Some(DiscoveryPass::Frame)) || identities.is_none() {
        return tick(engine, session, identities);
    }
    engine.with_trace_frame(session, |engine, session, work| {
        if let Some(store) = identities.as_mut() {
            engine.service_trace_images(session, work, |receipt| {
                let _ = store.admit(receipt);
            });
        }
        let result = tick(engine, session, identities);
        if let Some(store) = identities.as_mut() {
            // The scheduler refuses expired/exhausted/closed work. This second
            // service cannot create a new allowance or repair an earlier row.
            engine.service_trace_images(session, work, |receipt| {
                let _ = store.admit(receipt);
            });
        }
        result
    })
}

fn begin_trace_identity_stop<S: crate::attach::detailed_identity::TraceIo>(
    engine: &mut Engine,
    session: &S,
    identities: &mut Option<crate::trace_identity::TraceIdentityStore>,
    terminal: &mut Option<crate::attach::detailed_identity::TraceWorkTicket>,
    remaining: Duration,
) {
    if identities.is_some() && terminal.is_none() {
        *terminal = Some(engine.begin_trace_terminal_work(remaining));
    }
    service_trace_identity_terminal(engine, session, identities, terminal);
}

fn service_trace_identity_terminal<S: crate::attach::detailed_identity::TraceIo>(
    engine: &mut Engine,
    session: &S,
    identities: &mut Option<crate::trace_identity::TraceIdentityStore>,
    terminal: &mut Option<crate::attach::detailed_identity::TraceWorkTicket>,
) {
    if let (Some(store), Some(work)) = (identities.as_mut(), terminal.as_mut()) {
        engine.service_trace_images(session, work, |receipt| {
            let _ = store.admit(receipt);
        });
    }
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
fn discovery_due(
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
struct ProfileFrame {
    /// The tick's one read, for the discovery gate.
    since_frame: Duration,
    /// Read the aggregate maps fresh instead of reusing the cached snapshot.
    fresh_snapshot: bool,
    /// Render the frame and reset the frame clock.
    render: bool,
}

fn profile_frame_decisions(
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
fn request_profile_recovery_frame(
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
fn profile_tick_snapshot<T: Clone>(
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
fn finish_profile_render_frame(
    scheduling: &mut SchedulingAccumulator,
    render_start: Instant,
    stdout_open: bool,
    has_output: bool,
    reclaim: impl FnOnce(),
) -> bool {
    scheduling.add_phase(SchedulingPhase::Render, render_start.elapsed());
    reclaim();
    !stdout_open && !has_output
}

/// The gate's between-frames question for an owned explicit pause: should
/// this tick service a pending stop? A pending operator stop wins: the tick
/// services nothing, the loop's end check ends the capture, and cleanup
/// resumes a held child and reports the stop it never confirmed. Otherwise
/// the coordinator answers, at the cost of one authorization read while an
/// epoch is armed and nothing while it is not.
fn pause_stop_due(coordinator: &PauseCoordinator, io: &mut impl PauseIo) -> bool {
    matches!(io.cancelled(), Ok(false)) && coordinator.stop_pending(io)
}

/// The pause coordinator's share of either discovery pass: arm, then service.
/// Re-arming is idempotent while the epoch is open and refused once the
/// coordinator has retired the policy. That refusal returns `Ok(false)`, and
/// it is exactly when the ordinary cadence takes over again.
fn service_pause(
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
fn owned_stop_pending(
    engine: &mut Engine,
    session: &mut Session,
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
fn drain_discovery_tick(
    engine: &mut Engine,
    session: &mut Session,
    owned: Option<&mut Owned>,
    interrupted: &SignalState,
    force_full: bool,
) -> Result<(bool, bool)> {
    let Some(owned) = owned else {
        return Ok((engine.drain_discovery_shallow(session, force_full)?, false));
    };
    if owned.policy == cli::PausePolicy::Never {
        return Ok((engine.drain_discovery_shallow(session, force_full)?, false));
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
        Ok(None) => Ok((engine.drain_discovery(session)?, false)),
        Err(error) => {
            if hand_back_cancelled_cycle(&mut owned.coordinator, &error, interrupted.interrupted())
            {
                return Ok((engine.drain_discovery(session)?, false));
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
            Ok((engine.drain_discovery(session)?, false))
        }
    }
}

/// The pause I/O a capture tick drives: the coordinator's seam, plus whether
/// this tick's batch application changed the attach plan (the loop then
/// syncs its semantic consumers before draining events).
trait TickPauseIo: PauseIo {
    fn plan_changed(&self) -> bool;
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
fn pending_stop_pass(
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

/// An operator stop that lands inside a best-effort (`auto`) pause cycle
/// cancels it with a lifecycle error; that is a signal end, not a capture
/// failure. Returns `true` when the step hands back so the loop observes the
/// stop and still writes the report: the stop is pending, the failure is a
/// lifecycle one, and the coordinator closed the attempt as one counted
/// partial, which it does only under `auto`. Required (`always`) pauses keep
/// refusing: the caller propagates the failure. The failure text is still
/// emitted on hand-back, so a lifecycle failure that merely coincided with
/// the stop (a resume or authorization-read failure) is never dropped
/// silently.
fn hand_back_cancelled_cycle(
    coordinator: &mut PauseCoordinator,
    error: &PauseError,
    cancelled: bool,
) -> bool {
    if !(cancelled && error.lifecycle()) || !coordinator.note_cancelled_cycle() {
        return false;
    }
    // The pause error chain can quote target-named records; escape at this
    // terminal boundary as `retire_pause_policy` does.
    emit_capture_diagnostic(&format!(
        "p11scope: pause: {}; the run ends on the stop and reports pause: partial",
        render::escape_controls(&error.to_string())
    ));
    true
}

/// The post-release revalidation step of an owned run, generic over the
/// pause I/O so `run_owned` and the held-child tests run the same code. A
/// lifecycle failure ends the run (the caller finishes the capture with the
/// error), except a stop-cancelled `auto` cycle: the first hold right after
/// release is serviced here, so the same hand-back as a capture tick applies
/// and the capture loop then ends on the stop with its report. A nonfatal
/// failure is retired as a capture tick retires it (`auto`: partial;
/// `always`: collected unpaused and counted unavailable).
fn post_release_pass(coordinator: &mut PauseCoordinator, io: &mut impl PauseIo) -> Result<()> {
    if let Err(error) = coordinator.revalidate_after_release(io) {
        let cancelled = io.cancelled().unwrap_or(false);
        if hand_back_cancelled_cycle(coordinator, &error, cancelled) {
            return Ok(());
        }
        let always = error.required() && !error.lifecycle();
        if error.lifecycle() {
            coordinator.note_failed_cycle(cancelled);
        }
        retire_pause_policy(error)?;
        if always {
            coordinator.note_unavailable();
        }
    }
    Ok(())
}

/// `pending_stop_pass` for the capture loops, through the session adapter.
fn service_pending_stop(
    engine: &mut Engine,
    session: &mut Session,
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
fn retire_pause_policy(error: PauseError) -> Result<()> {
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
fn capture_end(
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
    Ok(if original_exited || engine.expected_target_exit() {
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
fn force_full_frame(frame_tick: u64) -> bool {
    frame_tick.is_multiple_of(FULL_DISCOVERY_EVERY_N_FRAMES)
}

/// One gated discovery pass with its frame count applied: the pass plus
/// the forced-sweep verdict for it. Shared by both capture loops and the
/// cadence tests, so the frame counter and the cadence cannot drift apart
/// between the loops and the tests.
struct CountedPass {
    pass: DiscoveryPass,
    /// Whether this pass's discovery forces a full inventory sweep. Only a
    /// frame pass can force one; a pending-stop pass reports false.
    force_full: bool,
}

/// Advances trace's frame clock on a frame pass: trace has no render
/// block, so the frame's discovery pass itself advances the clock, and a
/// pending-stop pass between frames leaves it alone. Shared by the trace
/// loop and the cadence tests, so the clock and the cadence cannot drift
/// apart between the loop and the tests.
fn advance_trace_frame_clock(frame_clock: &mut Instant, pass: DiscoveryPass, now: Instant) {
    if pass == DiscoveryPass::Frame {
        *frame_clock = now;
    }
}

/// Counts one gated discovery pass: only a frame pass counts a frame, and
/// its forced-sweep verdict travels with it, so a pending-stop or backlog
/// pass neither shifts the cadence nor forces a sweep.
fn count_discovery_pass(frame_tick: &mut u64, pass: DiscoveryPass) -> CountedPass {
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
fn ready_sleep_duration(paused: bool, backlog: bool, frame_due_in: Duration) -> Duration {
    if paused {
        Duration::from_millis(1)
    } else if backlog {
        Duration::ZERO
    } else {
        frame_due_in.min(READY_IDLE_POLL)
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
fn poll_timeout_ms(timeout: Duration) -> i32 {
    timeout.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
}

fn wait_until_ready(fds: &[BorrowedFd<'_>], timeout: Duration) {
    if timeout.is_zero() {
        return;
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
    if unsafe {
        libc::poll(
            pollfds.as_mut_ptr(),
            pollfds.len() as libc::nfds_t,
            timeout_ms,
        )
    } >= 0
    {
        return;
    }
    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
        // A signal is pending; the next tick's checks observe it sooner
        // than the old full sleep would have allowed.
        return;
    }
    // Unreachable in practice (the map fd cannot fail while the capture
    // owns it): preserve the old sleep exactly rather than spin or
    // abort the capture on an unexpected error.
    std::thread::sleep(timeout);
}

/// The discovery ring loss at loop end, read fresh from the producer (M-1).
/// The Engine's copy is the snapshot its last batch took, up to a frame old:
/// loss produced after it was reported as terminal "detach" loss, although
/// the stop gate admits no producer after loop end. The cached copy is the
/// fallback when the read fails, and a fresh read never reports less.
fn loop_end_discovery_loss(fresh: Result<u64>, cached: u64) -> u64 {
    fresh.map_or(cached, |fresh| fresh.max(cached))
}

/// Stashes the session's ring readings in the engine for the per-ring
/// cross-check: kernel submitted totals plus userspace consumed totals
/// and ring positions, read together so the triple is contemporaneous.
/// Best effort like every diagnostic read: a failed produced read keeps
/// the prior stash instead of zeroing it, and files the live cross-check
/// stale instead of silently keeping it.
fn note_session_ring_reading(engine: &mut Engine, session: &Session) {
    match session.produced_snapshot() {
        Ok(produced) => {
            engine.note_ring_reading(produced, session.ring_consumed(), session.ring_positions());
        }
        Err(_) => engine.note_ring_reading_failed(),
    }
}

/// Stashes the session's terminal ring reading and reports the
/// acquisition outcome for the seal: the [`Session`] caller of
/// [`terminal_ring_outcome_from`].
fn note_terminal_ring_reading(engine: &mut Engine, session: &Session) -> TerminalRingOutcome {
    terminal_ring_outcome_from(
        session.produced_snapshot(),
        engine,
        session.ring_consumed(),
        session.ring_positions(),
    )
}

/// The terminal ring acquisition's outcome: fresh measured evidence, or
/// a stale or skewed cross-check the seal files instead of certifying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TerminalRingOutcome {
    /// The final produced read was accepted and the triple conserves.
    Fresh,
    /// The final produced read failed; the stash is the prior triple,
    /// explicitly stale.
    StaleRead,
    /// The final produced snapshot regressed; the prior triple was
    /// retained instead of mixing old produced with new consumed.
    StaleRegression,
    /// The stashed triple shows consumed plus queued above produced on
    /// a measured ring: counter skew, not an unexplained count.
    Skewed,
}

/// Folds one terminal produced-read result into the engine's ring stash
/// and reports the acquisition outcome for the seal. The [`Session`]
/// wrapper is the production caller; tests inject the read result
/// directly through this seam.
fn terminal_ring_outcome_from(
    read: Result<crate::attach::ProducedSnapshot>,
    engine: &mut Engine,
    consumed: crate::ring_accounting::RingConsumed,
    positions: crate::ring_accounting::RingPositions,
) -> TerminalRingOutcome {
    let Ok(produced) = read else {
        return TerminalRingOutcome::StaleRead;
    };
    if !engine.note_terminal_ring_reading(produced, consumed, positions) {
        return TerminalRingOutcome::StaleRegression;
    }
    if engine.terminal_ring_skewed() {
        return TerminalRingOutcome::Skewed;
    }
    TerminalRingOutcome::Fresh
}

/// Files a stale or skewed terminal ring cross-check on published
/// evidence: PARTIAL via the `skipped` cause with the existing generic
/// vocabulary, like every terminal seal failure, with the specific
/// cross-check named on stderr. A fresh outcome files nothing.
fn apply_terminal_ring_outcome(evidence: &mut render::Evidence, outcome: TerminalRingOutcome) {
    let detail = match outcome {
        TerminalRingOutcome::Fresh => return,
        TerminalRingOutcome::StaleRead => {
            "the final produced-counter read failed; the published account is the prior reading"
        }
        TerminalRingOutcome::StaleRegression => {
            "the final produced snapshot regressed; the published account retains the prior triple"
        }
        TerminalRingOutcome::Skewed => {
            "userspace consumed more than the kernel submitted; the cross-check is skewed"
        }
    };
    evidence.skipped.push(render::SkippedOut {
        name: "discovery subject".into(),
        reason: "discovery unavailable".into(),
    });
    emit_capture_diagnostic(&format!(
        "p11scope: final ring cross-check filed stale: {detail}"
    ));
}

/// Staged DISCOVERY items as the terminal batch's leading records and its
/// malformed count.
fn split_staged_discovery(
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
fn discovery_stage_quantum(staged_len: usize, engine_held: usize) -> usize {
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
fn stage_quiesced_discovery_items<D>(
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
fn cancel_marker(signal: Option<libc::c_int>, ticks: u64) -> String {
    format!(
        "p11scope: cancel: loop exited on signal {} after {ticks} ticks",
        signal.unwrap_or(-1)
    )
}

#[derive(Clone, Copy)]
enum CancellationPhase {
    Capture,
    Finalization,
}

/// The real main-thread acknowledgement seam. Keep it outlined so an
/// independently owned probe can observe entry even when stderr is blocked.
/// Signal handlers only set atomics; a capture poll calls this once.
#[inline(never)]
fn report_capture_cancel(signal: libc::c_int, ticks: u64, phase: CancellationPhase) {
    let marker = match phase {
        CancellationPhase::Capture => cancel_marker(Some(signal), ticks),
        CancellationPhase::Finalization => format!(
            "p11scope: cancel: signal {signal} observed during finalization after {ticks} ticks"
        ),
    };
    let _ = crate::sink::try_stderr_line(&marker);
}

fn observe_capture_cancel(
    interrupted: &SignalState,
    cancellation: &CaptureCancellation,
    ticks: u64,
    phase: CancellationPhase,
) {
    if let Some(signal) = cancellation.observe(interrupted.first_signal()) {
        report_capture_cancel(signal, ticks, phase);
    }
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
        || std::env::var("P11SCOPE_CAPTURE_DIAGNOSTICS").as_deref() == Ok("1")
}

/// The explicit opt-in switch alone, without `-v`: hook-attach receipts
/// gate on this so verbose text never carries them.
pub(crate) fn capture_diagnostics_env_on() -> bool {
    std::env::var("P11SCOPE_CAPTURE_DIAGNOSTICS").as_deref() == Ok("1")
}

/// A0 assembly: the profile/trace capture lens over the live owners.
/// The R10/R12 sample is O(entries): call only on the 60 s emit path
/// and at end of capture, never on the hot path. The RSS is read
/// BEFORE the sample is built, so the sample's own BTreeSet/Vec
/// allocations and `/proc` probes never skew the line (Important 3).
/// The baseline is the loop-start RSS the caller sampled once (gated
/// on diagnostics; the floor row).
fn capture_memory_lens(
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
fn tracer_memory_lens(tracer: &trace::Tracer) -> crate::memory_counters::TracerLens {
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
fn maybe_emit_memory_line(
    cadence: &mut crate::memory_counters::MemoryCadence,
    snapshot: impl FnOnce(u64) -> crate::memory_counters::MemorySnapshot,
) {
    if !capture_diagnostics_on() {
        return;
    }
    let now = Instant::now();
    if !cadence.due(now) {
        return;
    }
    cadence.mark(now);
    crate::memory_counters::emit_line(&snapshot(cadence.elapsed_secs(now)));
}

/// A0 (R5): measure the sealed report tree only when diagnostics are
/// on; the off path never runs the closure, so the default path pays
/// nothing for the R5 counter.
fn seal_value_bytes_if_diagnostics(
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
struct ExeObservation {
    /// The exe path, lossy UTF-8 from the held descriptor's link.
    path: String,
    /// The `(st_dev, st_ino)` behind `path`, or `None` when the fstat
    /// failed; an unknown identity withholds exec proof.
    id: Option<(u64, u64)>,
}

/// Acquire the target's executable object once: open `/proc/<pid>/exe`
/// (following the magic link) as an `O_PATH` descriptor, then derive both
/// the path (via `/proc/self/fd/<fd>`) and the identity (`fstat`) through
/// that same held descriptor — never by reopening the returned pathname.
/// An exec racing the acquisition still yields a coherent pair (wholly the
/// old or the new object), never the old path with the new image's
/// identity. `None` when the object cannot be acquired; the caller then
/// withholds exec proof.
fn read_exe_observation(path: &str) -> Option<ExeObservation> {
    read_exe_observation_with(path, || {})
}

/// [`read_exe_observation`] with a hook fired after the descriptor is open
/// but before the path and identity are derived: tests park a gated exec
/// there to prove the pair stays coherent.
fn read_exe_observation_with(path: &str, after_open: impl FnOnce()) -> Option<ExeObservation> {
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
fn reconcile_end_caller_exec(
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
        // A zombie still answers `kill(pid, 0)`, so the signal proof
        // alone would mislabel an unreaped exit as hidepid: the stat
        // verdict covers it (a fallback pin cannot see zombies either).
        |pid| crate::process::process_proven_exited(pid) || crate::process::generation_dead(pid),
        || pin.is_none_or(|pin| pin.still_the_same()),
    )
}

/// [`resolve_pid_caller`] over an injected observation, so every outcome
/// is unit-testable without live `/proc` state. The `still_same` bracket
/// mirrors `ProcessView::run_while_same`: false before the read, or
/// after it, discards the path and names the exit. The observation carries
/// path and identity together from one held object, inside the same
/// bracket.
fn resolve_pid_caller_with(
    pid: u32,
    read_exe: impl Fn(&str) -> Option<ExeObservation>,
    proven_exited: impl Fn(u32) -> bool,
    mut still_same: impl FnMut() -> bool,
) -> render::CaptureCaller {
    let exited = || render::CaptureCaller {
        exe: None,
        exe_unknown_reason: Some(TARGET_CALLER_EXITED),
        exe_id: None,
        exec_to_exe: None,
    };
    if !still_same() {
        return exited();
    }
    let path = format!("/proc/{pid}/exe");
    let observed = read_exe(&path);
    if !still_same() {
        return exited();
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
    render::CaptureCaller {
        exe: None,
        exe_unknown_reason: Some(reason),
        exe_id: None,
        exec_to_exe: None,
    }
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

fn loader_readiness_line(active_hooks: usize) -> String {
    format!("p11scope: loader readiness: {active_hooks} active hook(s)")
}

/// `p11scope: timing: startup …` hook-recount cost (startup T1): `-v`-only.
fn startup_hook_recount_line(elapsed_ms: Option<u64>) -> String {
    match elapsed_ms {
        Some(ms) => format!("p11scope: timing: startup hook_recount={ms}ms"),
        None => "p11scope: timing: startup hook_recount=n/a".to_string(),
    }
}

/// Gate the loader-hook recount (startup T2): the recount closure runs
/// only when diagnostics are on, so the off path provably never touches
/// the engine.
fn loader_readiness_hooks(diagnostics_on: bool, recount: impl FnOnce() -> usize) -> Option<usize> {
    if diagnostics_on {
        Some(recount())
    } else {
        None
    }
}

/// Inserts a report line before the trailing `-v` hint of a concise
/// frame, or appends it to a frame without one (quiet, verbose).
/// Matched on the shared hint constant, never a copy of its text.
fn insert_before_hint(frame: &str, line: &str) -> String {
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
fn target_exit_marker() -> String {
    "p11scope: capture ended: target exited".to_string()
}

/// The plain-words stderr line emitted beside the target-exit marker when
/// the expected-target-exit wait tripped its no-progress bound: the target
/// exited but its cleanup never drained, so the capture ends with the
/// calls collected so far. `None` on the ordinary all-clear path.
fn target_exit_cleanup_pending_line(tripped: bool) -> Option<String> {
    tripped.then(|| {
        "p11scope: the target exited but its cleanup was still pending with no progress for 6 s; \
         the capture ends with the calls collected so far"
            .to_string()
    })
}

/// The owned child's nonzero status, named on stderr beside the
/// capture's own diagnostics. `None` for a clean exit or a
/// handed-back child, which need no line.
fn child_exit_status_line(exit_code: Option<i32>) -> Option<String> {
    match exit_code {
        Some(code) if code != 0 => Some(format!("command exited with status {code}")),
        _ => None,
    }
}

const PROFILE_CADENCE: Duration = Duration::from_secs(1);
const TRACE_CADENCE: Duration = Duration::from_millis(200);
pub(crate) const DEFAULT_TRACE_MAX_EVENTS: u64 = 10_000_000;

fn resolve_trace_max_events(max_events: Option<u64>) -> u64 {
    max_events.unwrap_or(DEFAULT_TRACE_MAX_EVENTS)
}

fn resolve_drain_cadence(kind: Kind, drain_interval: Option<Duration>) -> Duration {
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

/// Default EVENTS ring of a selected-detail or counter-detail window's
/// child capture: the pre-v0.7.0 4 MiB. A window covers a selected subset
/// for a bounded time, and every window's child is charged against the
/// shared semantic pool, so the 32 MiB per-call default would lower how
/// many windows fit (an effective limit). An explicit `--ring-bytes` still
/// sizes it.
pub(crate) const DETAIL_CHILD_RING_BYTES: u32 = 4 * 1024 * 1024;
const _: () = assert!(DETAIL_CHILD_RING_BYTES.is_power_of_two());

/// The one EVENTS ring size of a detail-window child capture: both the
/// admission charge (`detail_child_envelope`) and the child's load must
/// use it, so the estimate is the ring that is loaded.
pub(crate) fn resolve_detail_child_ring_bytes(ring_bytes: Option<u32>) -> u32 {
    ring_bytes.unwrap_or(DETAIL_CHILD_RING_BYTES)
}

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

struct CaptureConsumers<'state> {
    state: &'state mut semantics::State,
    tracker: &'state mut process::Tracker,
    tracer: Option<&'state mut trace::Tracer>,
    malformed_records: &'state mut u64,
    scheduling: &'state mut SchedulingAccumulator,
    /// The terminal stop-gate outcome; the terminal drains set its post-Q
    /// flags and the snapshot seals the verdict from it.
    stop_quiescence: render::StopQuiescence,
}

type ProfileTickContext<'tick, 'owned> = (
    &'tick mut Engine,
    &'tick mut Session,
    &'tick mut Option<&'owned mut Owned>,
);

type ProfileTerminalContext<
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

type TraceTickContext<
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
enum CaptureTick<T> {
    Continue { paused: bool, snapshot: T },
    End(CaptureEnd),
}

fn capture_tick_with<'state, C, T>(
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
        if plan_changed {
            consumers.state.sync_plan(plan);
            if let Some(tracer) = consumers.tracer.as_deref_mut() {
                tracer.sync_plan(plan);
            }
        }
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

/// Stop-gate quiescence state for the Detailed terminal path: the capture
/// runs, requests the stop, then either observes quiescence (Q) or exhausts
/// its owner budget without proof.
#[allow(dead_code)] // Running/StopRequested name the pre-poll phases for later stop-gate tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopState {
    Running,
    StopRequested,
    Quiesced { at: Instant },
    QuiescenceUnproven { waited: Duration },
}

/// The userspace stop-gate surface `quiesce_with` drives, so ordinary tests
/// run the same code against a scripted fake.
pub(crate) trait StopGateLike {
    fn request_stop(&self);
    fn quiescent(&self) -> bool;
}

impl StopGateLike for crate::attach::StopGate {
    fn request_stop(&self) {
        crate::attach::StopGate::request_stop(self);
    }
    fn quiescent(&self) -> bool {
        crate::attach::StopGate::quiescent(self)
    }
}

/// Requests the stop, then polls `quiescent()` until Q or the owner
/// `budget` elapses, running `service` (the EVENTS/DISCOVERY drains, which
/// admit no producers) between polls. The clock is injected so ordinary
/// tests drive the budget without sleeping.
pub(crate) fn quiesce_with(
    gate: &impl StopGateLike,
    budget: Duration,
    mut service: impl FnMut(),
    mut now: impl FnMut() -> Instant,
) -> StopState {
    gate.request_stop();
    let start = now();
    loop {
        if gate.quiescent() {
            return StopState::Quiesced { at: now() };
        }
        let waited = now().saturating_duration_since(start);
        if waited >= budget {
            return StopState::QuiescenceUnproven { waited };
        }
        service();
    }
}

/// Owner stop budget (plan 2026-09-23): the quiescence wait ends after 5 s
/// without proof, and the stop is reported as `QuiescenceUnproven` keeping
/// the existing PARTIAL evidence.
pub(crate) const STOP_QUIESCE_BUDGET: Duration = Duration::from_secs(5);

/// The producer positions read at Q: both terminal drains stop here, in
/// bounded quanta. `None` is unproven quiescence, which keeps today's path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TerminalQuiescence {
    pub(crate) events_q: usize,
    pub(crate) discovery_q: usize,
}

/// Which bound an EVENTS drain runs under. The live tick passes `Live`;
/// the terminal drain passes `Terminal` on unproven quiescence (today's
/// path: one explicitly bounded poll) or `Quiesced` on proven Q (drain to
/// the Q positions, flagging a post-Q record through the latched bool).
pub(crate) enum EventsDrainBound<'a> {
    Live,
    Terminal,
    Quiesced {
        events_q: usize,
        post_q_record: &'a mut bool,
    },
}

/// Named reason for the post-Q invariant violation: a record past the Q
/// positions after proven quiescence. The report stays PARTIAL (the kept
/// unproven marker); this names the concrete violation on stderr.
pub(crate) const POST_Q_RECORD_REASON: &str =
    "post-quiescence record past the Q positions (ungated writer)";

/// Reports the post-Q invariant violation for one ring: PARTIAL with the
/// named reason. The terminal evidence is already PARTIAL via the kept
/// unproven marker; the reason says which ring broke quiescence.
fn report_post_q_record(ring: &str) {
    let _ = crate::sink::try_stderr_line(&format!(
        "p11scope: terminal {ring} drain: {POST_Q_RECORD_REASON}"
    ));
}

/// Routes one ring's post-Q result into the terminal evidence: the named
/// stderr reason plus the published flag that keeps `drain_proven` false
/// (owner ruling B). The flag is sticky: a later clean quantum never
/// clears it.
fn note_post_q_record(flag: &mut bool, ring: &str, crossed: bool) {
    if crossed {
        report_post_q_record(ring);
        *flag = true;
    }
}

/// The terminal quiesce step's outcome: the Q positions (proven Q only)
/// and the published stop-gate evidence.
type QuiesceOutcome = (Option<TerminalQuiescence>, render::StopQuiescence);

/// The published stop-gate outcome for a terminal `StopState`. Only
/// `Quiesced` is a proven Q; the post-Q flags start clear and the
/// terminal drains set them.
pub(crate) fn stop_quiescence_for(state: StopState) -> render::StopQuiescence {
    render::StopQuiescence {
        state: match state {
            StopState::Quiesced { .. } => render::QuiescenceState::Proven,
            StopState::QuiescenceUnproven { .. } => render::QuiescenceState::Unproven,
            StopState::Running | StopState::StopRequested => render::QuiescenceState::NotReached,
        },
        post_q_events: false,
        post_q_discovery: false,
    }
}

/// The operator-visible line for unproven quiescence: the stop waited
/// out its owner budget with calls still in flight (a leaked admission
/// stalls here for the full budget with no other symptom).
fn quiescence_unproven_line(waited: Duration, in_flight: u64) -> String {
    format!(
        "p11scope: terminal quiescence unproven after {waited:?}, {in_flight} calls still in flight"
    )
}

/// Reports an unproven quiescence on the operator-visible path. No
/// report-schema change: a `stop_quiescence` report field belongs to a
/// later task.
fn report_quiescence_unproven(waited: Duration, in_flight: u64) {
    let _ = crate::sink::try_stderr_line(&quiescence_unproven_line(waited, in_flight));
}

fn finish_capture_with<C, T>(
    context: &mut C,
    loop_result: Result<CaptureEnd, ObserverFatal>,
    loop_gap: impl FnOnce(&mut C),
    finish: impl FnOnce(&mut C, Result<CaptureEnd, ObserverFatal>) -> Result<CaptureEnd>,
    detach: impl FnOnce(&mut C) -> Result<()>,
    terminal: impl FnOnce(&mut C, CaptureEnd, bool) -> Result<T>,
) -> Result<T> {
    // Quiesce-then-publish: the terminal drain, snapshot and publication
    // run BEFORE the producers detach, so the report never waits on link
    // teardown. The flag says detach has not run yet; quiescence reaches
    // the terminal callback through its captured `TerminalQuiescence`.
    let loop_error = match loop_result {
        Ok(end) => {
            match finish(context, Ok(end)) {
                Ok(end) => {
                    let terminal_result = terminal(context, end, false);
                    let detach_result = detach(context);
                    return combine_detach(terminal_result, detach_result);
                }
                Err(finish_error) => {
                    // The child disposition is unknown (settlement failed)
                    // or pause cleanup failed: the report still seals from
                    // what was captured (the terminal reads the settlement
                    // flag for unknown status), then detach runs, and every
                    // error is kept for the nonzero exit.
                    let terminal_result = terminal(context, end, false);
                    let detach_result = detach(context);
                    return Err(combine_quiesce_failure(
                        finish_error,
                        Ok(()),
                        Some(terminal_result.map(|_| ())),
                        detach_result,
                    ));
                }
            }
        }
        Err(loop_error) => loop_error,
    };
    // A failed capture loop behind a successful quiescence still seals
    // what was captured, signalled or not: calls happened, so the report
    // shows them and the run's error names what failed. Settlement runs
    // as an error end first; a failed settlement seals with child status
    // unknown instead of suppressing the report. The loop error stays the
    // outer error, so the exit status still reports it.
    loop_gap(context);
    let finish_result = finish(context, Ok(CaptureEnd::Error));
    let published = terminal(context, CaptureEnd::Error, false).map(|_| ());
    let detach_result = detach(context);
    Err(combine_quiesce_failure(
        loop_error.into_inner(),
        finish_result.map(|_| ()),
        Some(published),
        detach_result,
    ))
}

/// Typed terminal-discovery outcome: one sequence for every outcome.
/// The discovery phase always returns its partial progress — whether the
/// plan changed, the plan to synchronize — plus an optional typed fatal.
/// A fatal never takes a separate early path: the wrapper synchronizes
/// the committed plan, root/event draining and publication run from
/// partial state, and the fatal returns only after publication. Only a
/// non-fatal (generic) discovery error stops the terminal, per the owner
/// 2026-11-09 ruling.
struct TerminalDiscoveryOutcome<'a> {
    plan_changed: bool,
    plan: &'a crate::plan::AttachPlan,
    fatal: Option<ObserverFatal>,
}

// Explicit phase callbacks keep the terminal sequence visible at each caller.
#[allow(clippy::too_many_arguments)]
fn drain_capture_terminal_with<'state, C, T>(
    context: &mut C,
    consumers: &mut CaptureConsumers<'state>,
    quiesced: Option<TerminalQuiescence>,
    diagnostics: &mut dyn Write,
    discovery: impl for<'phase> FnOnce(
        &'phase mut C,
        &mut CaptureConsumers<'state>,
        Option<TerminalQuiescence>,
    ) -> Result<TerminalDiscoveryOutcome<'phase>>,
    root: impl FnOnce(
        &mut C,
        &mut CaptureConsumers<'state>,
    ) -> (Result<OriginalRootDrain>, Option<anyhow::Error>),
    root_gap: impl FnOnce(&mut C),
    drain: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<()>,
    drain_gap: impl FnOnce(&mut C),
    snapshot_and_publish: impl FnOnce(&mut C, &mut CaptureConsumers<'state>) -> Result<T>,
) -> Result<T> {
    // One sequence for every outcome: the committed plan (possibly
    // changed by earlier terminal quanta) always synchronizes before
    // root/event draining and publication, and a typed fatal returns
    // only after publication so the run exits nonzero. The seal site
    // already filed and named the gap. Generic discovery failures keep
    // stopping the terminal (owner ruling 2026-11-09: only discovery
    // stops; root/drain seal).
    let outcome = discovery(context, consumers, quiesced)?;
    if outcome.plan_changed {
        consumers.state.sync_plan(outcome.plan);
        if let Some(tracer) = consumers.tracer.as_deref_mut() {
            tracer.sync_plan(outcome.plan);
        }
    }
    let discovery_error = outcome.fatal;
    let (root_result, mut root_write_error) = root(context, consumers);
    let root_result = root_result
        .map_err(|error| combine_trace_errors(Err(error), root_write_error.take()).unwrap_err());
    // A failed original-root tail drain still seals: the gap names the
    // unfinished tail, the seal proceeds with no completed tail, and the
    // error returns after publication so the run exits nonzero.
    let mut root_error = None;
    let root_result = match root_result {
        Ok(drain) => Ok(drain),
        Err(error) => {
            root_gap(context);
            emit_capture_diagnostic(&format!(
                "p11scope: terminal original-root drain failed; sealing the report from partial state: {}",
                crate::render::escape_controls(&format!("{error:#}")),
            ));
            root_error = Some(error);
            Ok(OriginalRootDrain::Absent)
        }
    };
    let sealed = terminal_after_root(root_result, diagnostics, |(malformed, completed)| {
        *consumers.malformed_records += malformed;
        let retirement = if let Some(completed) = completed {
            apply_original_root_retirement(consumers.tracker, consumers.state, completed)
        } else {
            Ok(())
        };
        combine_trace_errors(retirement, root_write_error)?;
        // A failed terminal events drain still seals: the gap names the
        // unfinished drain, publication runs from partial state, and the
        // drain error returns so the run exits nonzero.
        match drain(context, consumers) {
            Ok(()) => snapshot_and_publish(context, consumers),
            Err(drain_error) => {
                drain_gap(context);
                emit_capture_diagnostic(&format!(
                    "p11scope: terminal events drain failed; sealing the report from partial state: {}",
                    crate::render::escape_controls(&format!("{drain_error:#}")),
                ));
                match snapshot_and_publish(context, consumers) {
                    Ok(_) => Err(drain_error),
                    Err(publish_error) => Err(also_failed(
                        drain_error,
                        publish_error,
                        "terminal publication",
                    )),
                }
            }
        }
    });
    let sealed = match (sealed, root_error) {
        (result, None) => result,
        (Ok(_), Some(error)) => Err(error),
        (Err(sealed_error), Some(root)) => Err(also_failed(root, sealed_error, "terminal seal")),
    };
    match (sealed, discovery_error) {
        (result, None) => result,
        (Ok(_), Some(fatal)) => Err(anyhow::Error::from(fatal)),
        (Err(sealed_error), Some(fatal)) => Err(also_failed(
            anyhow::Error::from(fatal),
            sealed_error,
            "terminal seal",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_profile(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    policy: CapturePolicy,
    duration: Option<Duration>,
    mut output: Option<AtomicFile>,
    interrupted: &SignalState,
    mut owned: Option<&mut Owned>,
    drain: Duration,
    ring_bytes: Option<u32>,
    uretprobe_override: Option<render::UretprobeOverride>,
    resource_start: crate::timing::ResourceSample,
    counter_inputs: Option<metrics::CounterCaptureInputs>,
    select_endpoint: Option<&str>,
) -> Result<render::Evidence> {
    // Opened by the caller before the attach; published by `commit()` only
    // once the final report is written.
    let has_output = output.is_some();
    let cancellation = CaptureCancellation::default();
    let live_display = LiveDisplay::for_capture(owned.is_some());
    let OpenedCaptureStdout {
        sink: mut stdout_sink,
        open: stdout_open_init,
        deferred: mut stdout_error,
    } = match open_capture_stdout(
        || engine.note_stdout_unavailable(),
        crate::sink::stdout_sink,
        interrupted.stop_token(),
    ) {
        Ok(opened) => opened,
        Err(error) => {
            return Err(finish_capture_error(
                ObserverFatal::new(
                    "run:open-stdout",
                    anyhow::Error::new(error).context("opening capture stdout"),
                ),
                engine,
                session,
                owned.as_deref_mut(),
                interrupted,
            ));
        }
    };
    let stdout: &mut crate::sink::SinkWriter<crate::sink::StdoutInner> = &mut stdout_sink;
    let profile = policy.uses_events();
    let mode = if profile { "profile" } else { "metrics" };
    if !profile {
        // No EVENTS consumer, no transfer: disable tap intake so exits
        // cost one branch instead of filling the bounded queue.
        engine.disable_exit_taps();
    }
    let mut collection = metrics::CaptureCollection::new(counter_inputs);

    // Only `--mode profile` decodes the event stream; `--mode metrics` never
    // drains the ring buffer, so it stays the lighter, maps-only level.
    let domain = session.events_domain();
    let mut state = semantics::State::for_capture(engine.plan(), policy, domain.clone());
    state.set_cgroup_label_root(std::path::PathBuf::from("/sys/fs/cgroup"));
    let mut process_tracker =
        process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
    if policy.uses_unsafe_decoders()
        && let Err(error) = load_mech_shapes(&mut state)
    {
        return Err(finish_capture_error(
            ObserverFatal::new("run:load-mech-shapes", error),
            engine,
            session,
            owned.as_deref_mut(),
            interrupted,
        ));
    }
    let clock = Instant::now();
    let mut mem_cadence = crate::memory_counters::MemoryCadence::new();
    // A0 floor row: the observer's own RSS once attach is done, before
    // the first tick grows anything (the discovery-baseline proxy A1
    // refines against smaps). Gated on diagnostics: the default path
    // pays no `/proc/self/status` read per capture (Minor 1).
    let mem_baseline_rss_kb =
        crate::memory_counters::baseline_rss_if_diagnostics(capture_diagnostics_on());
    let drain_events = |session: &mut Session,
                        state: &mut semantics::State,
                        tracker: &mut process::Tracker,
                        acc: &mut SchedulingAccumulator,
                        bound: EventsDrainBound<'_>|
     -> Result<u64> {
        let (terminal, quiesced) = match bound {
            EventsDrainBound::Live => (session.producers_detached(), None),
            EventsDrainBound::Terminal => (true, None),
            EventsDrainBound::Quiesced {
                events_q,
                post_q_record,
            } => (true, Some((events_q, post_q_record))),
        };
        let drain = session.event_drain()?;
        if let Some((events_q, post_q_record)) = quiesced {
            let phase_start = Instant::now();
            let span_start = crate::attach::monotonic_ns();
            let drained = drain_profile_events_to_position(drain, events_q, state, tracker, scope);
            acc.span_stage(
                crate::timing::StageKind::Drain,
                "drain_profile_q",
                span_start,
                crate::attach::monotonic_ns(),
            );
            let (malformed, post_q) = drained?;
            *post_q_record |= post_q;
            acc.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
            acc.note_drain_at(Instant::now());
            acc.note_terminal_drain(false);
            return Ok(malformed);
        }
        let budget = ReadyBudget::tick();
        let phase_start = Instant::now();
        let span_start = crate::attach::monotonic_ns();
        let polled = poll_ready(
            terminal,
            &budget,
            crate::events::LIVE_POLL_QUANTUM,
            &mut || interrupted.interrupted() || duration.is_some_and(|d| clock.elapsed() >= d),
            || {
                select_and_drain_events(
                    &mut *drain,
                    |_: &crate::events::OwnedDrain| crate::events::poll_quantum(terminal),
                    |drain, quantum| drain_profile_events(drain, state, tracker, scope, quantum),
                )
            },
        );
        acc.span_stage(
            crate::timing::StageKind::Drain,
            if terminal {
                "drain_profile_terminal"
            } else {
                "drain_profile_live"
            },
            span_start,
            crate::attach::monotonic_ns(),
        );
        let outcome = polled?;
        acc.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
        acc.note_drain_at(Instant::now());
        if terminal {
            acc.note_terminal_drain(outcome.may_remain);
        } else {
            acc.note_live_drain(&outcome);
        }
        Ok(outcome.malformed)
    };
    let mut malformed_records: u64 = 0;
    let capture_tracking_degraded = initial_tracking_evidence(
        scope,
        session.process_creation_tracking_unavailable().is_some(),
        session.lifecycle_tracking_unavailable().is_some(),
    );
    let mut stdout_open = stdout_open_init;
    let wall_start = SystemTime::now();
    let mut scheduling = SchedulingAccumulator::default();
    scheduling.note_resource(crate::timing::ResourcePoint::Start, resource_start);
    scheduling.note_attach(session.attach_mono_ns());
    let mut last_sink_note = None;
    let mut last_frame = Instant::now() - drain;
    let mut frames = 0u64;
    let mut ticks = 0u64;
    let mut pin_gate = crate::timing::PinSweepGate::new();
    let mut last_snapshot: Option<metrics::CaptureSnapshot> = None;
    #[cfg(test)]
    crate::first_use_probe::discovery_loss(
        crate::first_use_probe::DiscoveryStage::BeforeLoop,
        session,
    );
    // Authoritative loop-start stamp (T2, G-14): the last clock read before
    // the first tick.
    scheduling.note_loop_start(crate::attach::monotonic_ns());
    scheduling.sample_resource(crate::timing::ResourcePoint::Readiness);
    if let Some(line) = attach_fallback_line(session.backend_fallback()) {
        emit_capture_diagnostic(&line);
    }
    // The pid-scope target, resolved once probes are attached (usually
    // alive; an exit between attach and the read is named via the exit
    // reason): stderr names it beside the readiness line. The read is
    // bound to the target's retained pin — the owned child's pin on the
    // degraded run path, else the named view's — so a recycled pid never
    // misattaches an unrelated program's exe. The terminal block re-reads
    // the same pin and reconciles: a mid-capture exec replaces this
    // attach-time name with the end-of-capture executable.
    let target_caller = match scope {
        Scope::Pid(pid) => {
            let owned_pin = owned
                .as_ref()
                .and_then(|owned| owned.child.as_ref())
                .filter(|child| child.pid() == *pid)
                .map(|child| child.pin());
            let engine_pin = engine.pid_target_pin(*pid);
            let pin = owned_pin.or(engine_pin.as_deref());
            let caller = resolve_pid_caller(*pid, pin);
            emit_capture_diagnostic(&target_caller_line(*pid, &caller));
            Some(caller)
        }
        Scope::Cgroup { .. } | Scope::System => None,
    };
    // Per-scope arming order: a `--pid` capture and an owned `run`
    // finish the deferred initial arming (and the endpoint selection
    // below) before the `capturing:` line, so a workload gated on that
    // line is counted from its first call and no post-ready window
    // exists — including the K0 detail window, whose selection-time
    // read must precede a gated child's first call. (An owned child
    // that ignores the line still starts before selection; its early
    // calls can fall outside the detail.) Wide scopes keep the
    // completion after the ready line (the desktop startup win); their
    // completion names a window gap only when it added counting
    // coverage (a new plan slot). Failures degrade to named PARTIAL
    // gaps; a stop between views — Ctrl-C or the `--duration` deadline
    // — ends arming early the same way, and the loop's own stop path
    // below still writes the report. Owned runs never pend, so the
    // completion is a no-op there. The cleanup pass can change the plan
    // silently, so the semantic state re-syncs exactly as on a
    // plan-changed tick; nothing has been observed yet, so the purge is
    // empty.
    let arm_before_ready = matches!(scope, Scope::Pid(_)) || owned.is_some();
    if !arm_before_ready {
        emit_capture_diagnostic(&capture_ready_line(
            session.attached_probes(),
            owned.is_some(),
        ));
    }
    engine.complete_initial_arming(&mut *session, &|| {
        interrupted.interrupted() || duration.is_some_and(|limit| clock.elapsed() >= limit)
    })?;
    state.sync_plan(engine.plan());
    // 6.15: resolve the CLI endpoint selection once, against the live
    // broad plan, before the loop, and open the K0 detail window over
    // a resolution with the selection-time broad read. The attempt —
    // resolved slot or named refusal — records into the additive
    // ledger the report composes; aggregate capture is untouched on
    // every path. It resolves here, after the deferred initial arming
    // completes, so it reads the post-completion plan exactly as when
    // the start armed inline — and under `--pid` that is still before
    // the `capturing:` line, so the detail window is open before a
    // gated workload can call.
    let mut selection_ledger = metrics::selected_detail_driver::SelectionLedger::new();
    let mut k0_window: Option<metrics::selected_detail_driver::K0Window> = None;
    if let Some(name) = select_endpoint
        && let Some(resolved) = metrics::selected_detail_driver::run_metrics_selection_stage(
            name,
            engine.plan(),
            scope,
            owned.as_ref().map(|owned| owned.pid),
            &mut selection_ledger,
        )
    {
        let crate::plan::AdmissionPolicy::Counters(budget) = engine.plan().admission_policy()
        else {
            unreachable!("resolve_selection admits Counters plans only");
        };
        k0_window = metrics::selected_detail_driver::open_k0_production(
            resolved,
            budget.endpoint_limit() as usize,
            crate::attach::counter_banks::COUNTER_RV_KEY_POOL,
            engine.counter_reserver(),
            session,
            engine.plan(),
            engine.pinned(),
            session.pid_lifecycle_facts(),
            metrics::selected_detail_driver::k0_comparable_losses(&engine.capture_facts()),
            owned.is_some(),
            &mut selection_ledger,
        );
    }
    // A selection that never opened a window says so once, here:
    // the JSON ledger alone left `--select-endpoint` a silent
    // no-op. The close path stays quiet for these (no window opened).
    if let Some(name) = select_endpoint
        && k0_window.is_none()
        && let Some((_, Some(refusal))) = selection_ledger.selection_outcome()
    {
        emit_capture_diagnostic(
            &metrics::selected_detail_driver::format_selection_refused_line(
                name,
                refusal,
                owned.is_some(),
            ),
        );
    }
    if arm_before_ready {
        emit_capture_diagnostic(&capture_ready_line(
            session.attached_probes(),
            owned.is_some(),
        ));
    }
    // The loader-hook recount is gated on diagnostics and deferred past
    // the ready line (startup T2): the off path never touches the engine.
    {
        let diagnostics_on = capture_diagnostics_on();
        let recount_start = if diagnostics_on {
            crate::attach::monotonic_ns()
        } else {
            None
        };
        if let Some(active_loader_hooks) =
            loader_readiness_hooks(diagnostics_on, || engine.active_loader_hook_count(session))
        {
            let hook_recount_ms = match (recount_start, crate::attach::monotonic_ns()) {
                (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
                _ => None,
            };
            emit_capture_diagnostic(&loader_readiness_line(active_loader_hooks));
            emit_capture_diagnostic(&startup_hook_recount_line(hook_recount_ms));
        }
    }
    #[cfg(test)]
    crate::first_use_probe::loop_started(&session.events_domain(), scheduling.loop_start_mono_ns);
    #[rustfmt::skip]
    let loop_result = (|| -> Result<CaptureEnd, ObserverFatal> {
    loop {
        stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
        ticks += 1;
        let tick_start = Instant::now();
        let elapsed = clock.elapsed();
        if interrupted.interrupted() {
            session.stop_gate().request_stop();
            observe_capture_cancel(interrupted, &cancellation, ticks, CancellationPhase::Capture);
            break Ok(CaptureEnd::Signal);
        }
        // One frame-clock read decides this tick's whole frame (F-T8-1).
        let tick_frame = profile_frame_decisions(|| last_frame.elapsed(), drain);
        let tick = {
            let mut context = (&mut *engine, &mut *session, &mut owned);
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut process_tracker,
                tracer: None,
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            let frame_tick = &mut frames;
            let snapshot_cache = &mut last_snapshot;
            capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut ProfileTickContext<'_, '_>, consumers: &mut CaptureConsumers<'_>| {
                    // Stopped run members first: their providers stage
                    // and attach before they run (no-op without stops).
                    if let Some(hooks) = context
                        .2
                        .as_deref_mut()
                        .and_then(|owned| owned.member_stops.as_mut())
                    {
                        context.0.service_member_stops(hooks, context.1, None);
                    }
                    // Learned files stage before the pass decision, so a
                    // staging owed this tick can expedite this tick's frame.
                    context.0.service_learned_files();
                    context.0.apply_learned_staging(context.1);
                    // Owned-tree watch likewise: unseen members are
                    // noticed and their provider files proven by direct
                    // scan every few ticks (E1). No-op except on the
                    // owned run-tree scope.
                    context
                        .0
                        .owned_tree_watch(crate::attach::monotonic_ns());
                    // Fresh every tick: only this tick's backlog pass may
                    // schedule a zero sleep below.
                    consumers.scheduling.note_discovery_backlog(false);
                    // Eager, not lazy: a second gate closure would fight the
                    // stop closure for the context borrow, and this reads no
                    // clock — the tick's one frame read stays the gate's.
                    let discovery_pending = context
                        .0
                        .discovery_backlog_pending(context.1.staged_discovery_len());
                    let Some(pass) = discovery_due(tick_frame.since_frame, drain, || {
                        owned_stop_pending(context.0, context.1, context.2.as_deref(), interrupted)
                    }, || discovery_pending) else {
                        return Ok((false, false, context.0.plan()));
                    };
                    #[cfg(test)]
                    crate::first_use_probe::discovery_loss(
                        crate::first_use_probe::DiscoveryStage::BeforeFirstDiscovery,
                        context.1,
                    );
                    let phase_start = Instant::now();
                    let counted = count_discovery_pass(frame_tick, pass);
                    let (plan_changed, paused) = match counted.pass {
                        // Discovery passes drive the engine batch channel: a
                        // typed fatal rides through, anything else is an
                        // observer-side pass failure at this site.
                        DiscoveryPass::Frame => drain_discovery_tick(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                            counted.force_full,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                        })?,
                        DiscoveryPass::PendingStop => service_pending_stop(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                        })?,
                        DiscoveryPass::Backlog => {
                            // One bounded retained quantum, then yield: the
                            // outcome's dispatch flag is the same resync
                            // signal a frame carries. Only a pass that both
                            // progressed and left more work schedules a zero
                            // sleep; a stuck pass returns to the wait.
                            let outcome = context
                                .0
                                .service_backlog_quantum(context.1)
                                .map_err(|error| {
                                    ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                                })?;
                            consumers
                                .scheduling
                                .note_discovery_backlog(outcome.pending && outcome.progressed);
                            (outcome.changed, false)
                        }
                    };
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Discovery, phase_start.elapsed());
                    #[cfg(test)]
                    crate::first_use_probe::discovery_loss(
                        crate::first_use_probe::DiscoveryStage::AfterFirstDiscovery,
                        context.1,
                    );
                    Ok((plan_changed, paused, context.0.plan()))
                },
                |context| {
                    let end = capture_end(
                        context.0,
                        context.2.as_deref(),
                        interrupted,
                        elapsed,
                        duration,
                    )
                    .map_err(|error| ObserverFatal::new("loop:end-decision", error))?;
                    if end == Some(CaptureEnd::Signal) {
                        context.1.stop_gate().request_stop();
                        observe_capture_cancel(interrupted, &cancellation, ticks, CancellationPhase::Capture);
                    }
                    Ok(end)
                },
                |context, consumers| {
                    if profile {
                        *consumers.malformed_records += drain_events(
                            context.1,
                            consumers.state,
                            consumers.tracker,
                            consumers.scheduling,
                            EventsDrainBound::Live,
                        )
                        .map_err(|error| {
                            ObserverFatal::new("loop:drain-events", error)
                        })?;
                        // Exit transfer after the EVENTS drain, inside the
                        // same gate: exits the discovery pass just tapped
                        // stamp the current producer position and retire on
                        // the next drain (newly tapped exits wait one tick;
                        // the terminal transfer below has no next drain, so
                        // it runs ahead instead). A positions failure skips
                        // the transfer; the drain above already ran.
                        if let Ok(positions) = context.1.event_drain_positions() {
                            transfer_exit_taps(
                                context.0,
                                consumers.tracker,
                                positions.producer,
                            );
                        }
                    }
                    if !consumers.scheduling.longrun_first_loss_sampled {
                        let event_loss = if profile {
                            metrics::lost_events(context.1).ok()
                        } else {
                            None
                        };
                        consumers.scheduling.note_longrun_first_loss(
                            event_loss,
                            context.0.capture_facts().discovery_losses()[0],
                            profile,
                        );
                    }
                    Ok(None)
                },
                |context, consumers| {
                    profile_tick_snapshot(tick_frame, snapshot_cache, || {
                        let phase_start = Instant::now();
                        let snapshot = collection.fresh(
                            context.1, context.0.plan(), context.0.pinned(), profile,
                        )?;
                        consumers
                            .scheduling
                            .add_phase(SchedulingPhase::Maps, phase_start.elapsed());
                        Ok(snapshot)
                    })
                    .map_err(|error| ObserverFatal::new("loop:snapshot", error))
                },
                |context| {
                    let pinned = context.0.pinned();
                    if pin_gate.should_sweep(pinned.revision(), tick_frame.render) {
                        pinned.check_unchanged().map(|_| ()).map_err(|error| {
                            ObserverFatal::new(
                                "loop:pin-check",
                                anyhow::Error::msg(error),
                            )
                        })
                    } else {
                        Ok(())
                    }
                },
            )?
        };
        let (paused, snapshot) = match tick {
            CaptureTick::Continue { paused, snapshot } => (paused, snapshot),
            CaptureTick::End(end) => break Ok(end),
        };
        let reports = snapshot.reports();
        let kernel_evidence = snapshot.kernel_evidence();
        // Last-good identity sample for the long-run verdict: a tick
        // whose COOKIE_CTL cell read unknown keeps the previous
        // sample instead of overwriting it with unread zeros.
        scheduling.sync_identity_evidence(&kernel_evidence);

        if tick_frame.render {
            last_frame = Instant::now();
            let render_start = Instant::now();
            scheduling.sync_discovery_deferrals(engine);
            scheduling.sync_engine_stages(engine);
            scheduling.sync_newcomer_stats(engine, crate::attach::monotonic_ns());
            scheduling.sync_tail_stats(engine);
            note_session_ring_reading(engine, session);
            let mut ev = evidence_for(
                engine,
                engine.capture_facts(),
                session.attached_probes(),
                session.dynamic_per_offset_attached(),
                session.static_multi_attached() || session.dynamic_multi_attached(),
                session.attach_backend_evidence(),
                session.object_capture_evidence(),
                session.attach_failures(),
                reports,
                kernel_evidence,
                process_tracker.evidence(),
                malformed_records,
                &state,
                engine.pinned().provider_changed(),
                profile,
                owned.as_deref().map_or_else(Default::default, |owned| owned.coordinator.counters()),
                owned
                    .as_deref()
                    .map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
                owned
                    .as_deref()
                    .and_then(|owned| owned.coordinator.refusal()),
                owned.as_deref().map(|owned| owned.still_running),
                capture_tracking_degraded,
                scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
                uretprobe_override.clone(),
                owned
                    .as_deref()
                    .and_then(|owned| owned.still_running.then_some(owned.pid)),
                None,
                session.unpublished_mechanisms(),
            );
            render::apply_counter_snapshot(&mut ev, &snapshot);
            render::apply_legacy_gaps(&mut ev, &snapshot);
            render::apply_snapshot_failure(&mut ev, &snapshot);
            let frame = render::live_snapshot_scoped(
                &snapshot,
                &ev,
                elapsed,
                &engine.capture_facts().heading(),
                mode,
                policy,
                scope.kind(),
                state.mechanisms(),
                target_caller.as_ref(),
                &state.sessions(),
                state.logins(),
            );
            if let Some(bytes) = live_display.frame_bytes(&frame, false) {
                write_stdout(stdout, &mut stdout_open, bytes.as_bytes())
                    .map_err(|error| ObserverFatal::new("loop:stdout", error))?;
                flush_stdout(stdout, &mut stdout_open)
                    .map_err(|error| ObserverFatal::new("loop:stdout", error))?;
            }
            // The frame freed its pin batch; hand the peak back before the
            // next frame allocates (see `reclaim_pass_heap`).
            if finish_profile_render_frame(
                &mut scheduling,
                render_start,
                stdout_open,
                has_output,
                crate::inventory::reclaim_pass_heap,
            ) {
                break Ok(CaptureEnd::Error);
            }
        }
        request_profile_recovery_frame(
            &mut last_frame,
            drain,
            engine.take_immediate_exec_recovery_frame()
                | engine.take_learned_frame()
                | engine.take_handles_freed_frame(),
            Instant::now,
        );
        collect_sink_drops(
            stdout,
            &mut scheduling,
            &mut last_sink_note,
            Instant::now(),
        );
        scheduling.note_longrun_tick(ticks, tick_start.elapsed());
        scheduling.maybe_sample_resource_periodic();
        maybe_emit_memory_line(&mut mem_cadence, |elapsed| {
            crate::memory_counters::MemorySnapshot::for_profile(
                elapsed,
                capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
                resolve_capture_ring_bytes(policy, false, ring_bytes),
                None,
            )
        });
        // Stage the discovery ring on every tick: discovery is applied once
        // per drain interval, and a busy host overflows the ring in between
        // (RB-2). Rounds drain the ring to empty-or-allowance in pinned
        // quanta, so one tick absorbs a burst instead of one ninth of the
        // ring. Staging applies nothing. The quanta and the readiness
        // poll share one allowance with what the Engine still holds (H5).
        // The session enforces the shared allowance structurally from
        // the same Engine-held count the quanta were sized from.
        drain_discovery_rounds(session, engine.discovery_held_len())
            .map_err(|error| ObserverFatal::new("loop:drain-rounds", error))?;
        wait_until_ready(
            &session.readiness_fds_with_held(engine.discovery_held_len()),
            ready_sleep_duration(
                paused,
                scheduling.last_drain_had_backlog() || scheduling.last_discovery_backlog(),
                drain.saturating_sub(last_frame.elapsed()),
            ),
        );
    }
    })();
    // First stop observation: request the stop immediately (before child
    // waits, drains and snapshots) and emit the existing stop marker as
    // the acknowledgement, adjacent to the request.
    session.stop_gate().request_stop();
    observe_capture_cancel(
        interrupted,
        &cancellation,
        ticks,
        if matches!(loop_result, Ok(CaptureEnd::Signal)) {
            CancellationPhase::Capture
        } else {
            CancellationPhase::Finalization
        },
    );
    let poll_terminal_cancellation = || {
        observe_capture_cancel(
            interrupted,
            &cancellation,
            ticks,
            CancellationPhase::Finalization,
        );
    };
    // The loop ended: no run member is stopped past it (the terminal
    // quiesce below runs no stop service).
    if let Some(owned) = owned.as_deref_mut() {
        owned.end_member_stops(engine);
    }
    if matches!(loop_result, Ok(CaptureEnd::TargetExit)) {
        // Owned runs name the child's status instead of this marker.
        if owned.is_none() {
            let _ = crate::sink::try_stderr_line(&target_exit_marker());
        }
        if let Some(line) = target_exit_cleanup_pending_line(engine.expected_target_exit_tripped())
        {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
    // Authoritative loop-end stamp (T2, G-14): one clock read beside the
    // loss sampling, with the loop's real ending (an Err result is an
    // error ending — the loop still ended).
    let loop_end_ns = crate::attach::monotonic_ns();
    // F3: watches close at the first effective STOP, not at this later
    // loop-end sample.
    let watch_stop_ns = prearm_stop_ns(session.stop_gate().first_stop(), loop_end_ns);
    let loop_end_reason = match &loop_result {
        Ok(end) => end.reason_label(),
        Err(_) => render::LOOP_END_ERROR,
    };
    let loop_event_loss = if profile {
        metrics::lost_events(session).ok()
    } else {
        Some(0)
    };
    note_session_ring_reading(engine, session);
    scheduling.note_loop_end(
        loop_event_loss.unwrap_or(0),
        loop_end_discovery_loss(
            session
                .counter_snapshot()
                .map(|snapshot| snapshot.ring_loss),
            engine.capture_facts().discovery_losses()[0],
        ),
        loop_end_ns,
        loop_end_reason,
    );
    // Diagnostics are optional; closed/slow stderr cannot skip owned cleanup.
    scheduling.sample_resource(crate::timing::ResourcePoint::End);
    // Final identity/newcomer sync for the long-run verdict: the
    // per-tick samples above are the last good state, and this
    // independent control read refreshes it without the evidence
    // cells, so an unrelated cell failure cannot discard a readable
    // spent budget. The result always lands: success refreshes the
    // sample, failure marks the tail unread so a prior healthy sample
    // cannot yield clean, and a run that never sampled identity health
    // reports it unknown, never clean.
    scheduling.sync_identity_health_result(metrics::kernel_control(session));
    scheduling.sync_newcomer_stats(engine, crate::attach::monotonic_ns());
    // Findings always warn; a clean or unavailable detector is diagnostics.
    // Measured ring loss always warns too: produced/consumed/dropped are
    // never silent.
    let ring_accounts = engine.capture_facts().ring_readings().accounts();
    if capture_diagnostics_on()
        || scheduling.longrun_has_findings(loop_event_loss.is_some())
        || ring_accounts.has_loss()
    {
        let _ = crate::sink::try_stderr_line(&scheduling.longrun_line(loop_event_loss.is_some()));
        if let Some(line) = crate::ring_accounting::loop_end_line(&ring_accounts) {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
    // The table's end-of-capture census: diagnostics only, never on
    // the findings path above.
    if capture_diagnostics_on() {
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: capture end: {}",
            engine.handle_table().diagnostic_line()
        ));
    }
    // K0: snapshot the exec witness while the tap is still live.
    // Quiescence invalidates the PID lifecycle tap (and the later
    // terminal drain would too), so a snapshot past this point always
    // reads terminal and would void every window as caller-changed.
    // The close compares this against the selection-time facts.
    let mut k0_close_facts = k0_window.as_ref().map(|_| session.pid_lifecycle_facts());
    // K0 shutdown tail: discovery records drained after the snapshot —
    // quiescence-staged and terminal-drained — bypass the terminal tap,
    // so the close scans them PID-matched for exec/exit/fault.
    let k0_tail_records =
        std::cell::RefCell::<Vec<p11scope_ebpf_common::DiscoveryRecord>>::new(Vec::new());
    let k0_tail_malformed = std::cell::Cell::new(0u64);
    // A0 (R5): the sealed report `Value`'s heap, measured at the seal
    // site below; `None` without `-o` (no tree is built).
    let mut seal_value_bytes: Option<u64> = None;
    // Poll for quiescence (owner budget), servicing the drains between
    // polls without admitting producers. Discovery records stage here and
    // apply after the poll; EVENTS reduce in place. Every failure below
    // settles like a capture-loop failure (owned settlement with the
    // loop's real end, then detach): a bare `?` here would skip both and
    // SIGKILL a child `--duration` should hand back alive.
    let quiesce_outcome = match (|| -> Result<QuiesceOutcome> {
        poll_terminal_cancellation();
        let mut service_error: Option<anyhow::Error> = None;
        // Items the ticks staged left the ring first: they lead the batch.
        let (mut staged_records, mut staged_malformed) =
            split_staged_discovery(session.take_staged_discovery());
        // K0 tail starts past the pre-snapshot staged prefix: those items
        // left the ring before the snapshot and already feed the witness.
        let k0_prefix_records = staged_records.len();
        let k0_prefix_malformed = staged_malformed;
        let k0_active = k0_window.is_some();
        // Quiescence staging shares one allowance with what the Engine still
        // holds (H5); the first record past the cap stays unread and later
        // polls stop draining discovery.
        let quiesce_cap = crate::discovery::engine::DISCOVERY_HELD_CAP
            .saturating_sub(engine.discovery_held_len());
        let mut quiesce_overflow = false;
        let stop_state = session.quiesce_terminal(
            STOP_QUIESCE_BUDGET,
            if profile {
                Some(|events_drain: &mut crate::events::OwnedDrain| {
                    poll_terminal_cancellation();
                    if service_error.is_some() {
                        return;
                    }
                    let phase_start = Instant::now();
                    match drain_profile_events(
                        events_drain,
                        &mut state,
                        &mut process_tracker,
                        scope,
                        Some(crate::events::LIVE_POLL_QUANTUM),
                    ) {
                        Ok((malformed, _)) => {
                            malformed_records += malformed;
                        }
                        Err(error) => service_error = Some(error),
                    }
                    scheduling.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
                })
            } else {
                None
            },
            |discovery_drain: &mut crate::events::OwnedDiscoveryDrain| {
                poll_terminal_cancellation();
                if quiesce_overflow {
                    return;
                }
                stage_quiesced_discovery_items(
                    &mut *discovery_drain,
                    |drain| drain.dequeue(),
                    |drain| {
                        let positions = crate::events::discovery_drain_positions(drain);
                        positions.producer == positions.consumer
                    },
                    &mut staged_records,
                    &mut staged_malformed,
                    quiesce_cap,
                    &mut quiesce_overflow,
                );
            },
            Instant::now,
        )?;
        poll_terminal_cancellation();
        if let Some(error) = service_error {
            return Err(error);
        }
        let quiesced = match stop_state {
            StopState::Quiesced { .. } => Some(TerminalQuiescence {
                events_q: if profile {
                    session.event_drain_positions()?.producer
                } else {
                    0
                },
                discovery_q: session.discovery_positions()?.producer,
            }),
            StopState::QuiescenceUnproven { waited } => {
                report_quiescence_unproven(waited, session.stop_gate().in_flight());
                None
            }
            StopState::Running | StopState::StopRequested => None,
        };
        let stop_quiescence = stop_quiescence_for(stop_state);
        if quiesce_overflow {
            engine.note_quiesced_discovery_overflow();
        }
        poll_terminal_cancellation();
        if k0_active {
            k0_tail_records
                .borrow_mut()
                .extend_from_slice(&staged_records[k0_prefix_records..]);
            k0_tail_malformed.set(
                k0_tail_malformed
                    .get()
                    .saturating_add(staged_malformed.saturating_sub(k0_prefix_malformed)),
            );
        }
        let discovery_result = if k0_active {
            engine.apply_quiesced_discovery_observed(
                session,
                staged_records,
                staged_malformed,
                &mut |record: &p11scope_ebpf_common::DiscoveryRecord| {
                    k0_tail_records.borrow_mut().push(*record);
                },
                &mut |count: u64| {
                    k0_tail_malformed.set(k0_tail_malformed.get().saturating_add(count));
                },
            )
        } else {
            engine.apply_quiesced_discovery(session, staged_records, staged_malformed)
        };
        poll_terminal_cancellation();
        if discovery_result? {
            let plan = engine.plan();
            state.sync_plan(plan);
        }
        Ok((quiesced, stop_quiescence))
    })() {
        Ok(outcome) => outcome,
        Err(error) => {
            poll_terminal_cancellation();
            let mut settle_context = (&mut *engine, &mut *session, &mut owned);
            return Err(finish_quiesce_error(
                error,
                loop_result,
                &mut settle_context,
                |context| context.0.note_capture_loop_failure(),
                |context, end| match context.2.as_deref_mut() {
                    Some(owned) => {
                        let settled = owned.finish(context.0, context.1, end, interrupted);
                        // A quiesce failure never reaches the terminal
                        // print: name a handed-back survivor here.
                        emit_stored_handoff_note(owned);
                        settled
                    }
                    None => Ok(()),
                },
                |context| {
                    // No Q positions exist: seal from partial state with
                    // quiescence unproven. NotReached would claim the
                    // stop gate never ran; Unproven names the
                    // attempted-but-unestablished Q.
                    let mut terminal_context = (
                        &mut *context.0,
                        &mut *context.1,
                        &mut *context.2,
                        &mut *stdout,
                        &mut stdout_open,
                        &mut output,
                        &mut collection,
                    );
                    let mut consumers = CaptureConsumers {
                        state: &mut state,
                        tracker: &mut process_tracker,
                        tracer: None,
                        malformed_records: &mut malformed_records,
                        scheduling: &mut scheduling,
                        stop_quiescence: render::StopQuiescence {
                            state: render::QuiescenceState::Unproven,
                            post_q_events: false,
                            post_q_discovery: false,
                        },
                    };
                    // K0 on the quiesce-error path: no provable close
                    // boundary, so the shared close voids the window as
                    // broad-stopping.
                    let k0 =
                        k0_window
                            .take()
                            .map(|window| metrics::selected_detail_driver::K0Close {
                                window,
                                facts: terminal_context.1.pid_lifecycle_facts(),
                                clean: false,
                                tail_records: Vec::new(),
                                tail_malformed: 0,
                            });
                    let published = run_terminal(
                        &mut terminal_context,
                        &mut consumers,
                        scope,
                        profile,
                        policy,
                        mode,
                        ring_bytes,
                        clock,
                        wall_start,
                        drain,
                        &live_display,
                        &uretprobe_override,
                        capture_tracking_degraded,
                        &poll_terminal_cancellation,
                        // Sealing during a quiesce failure: the watches end
                        // stopped, never as a clean scope end.
                        CaptureEnd::Error,
                        watch_stop_ns,
                        k0,
                        select_endpoint.map(|_| &mut selection_ledger),
                        &target_caller,
                        last_snapshot.as_ref(),
                        &mut seal_value_bytes,
                    )
                    .map(|_| ());
                    combine_deferred_failure(published, stdout_error.take())
                },
                |context| {
                    let result = context.1.detach_producers_driven(
                        || {
                            poll_terminal_cancellation();
                            interrupted.second_sigint_seen()
                        },
                        terminal_diagnostics().as_mut(),
                    );
                    poll_terminal_cancellation();
                    result
                },
            ));
        }
    };
    let (quiesced, stop_quiescence) = quiesce_outcome;
    let k0_terminal_active = k0_window.is_some();
    let mut finish_context = (&mut *engine, &mut *session, &mut owned);
    let outcome = finish_capture_with(
        &mut finish_context,
        loop_result,
        |context| context.0.note_capture_loop_failure(),
        |context, result| {
            poll_terminal_cancellation();
            finish_capture_loop(
                result,
                context.0,
                context.1,
                context.2.as_deref_mut(),
                interrupted,
            )
        },
        |context| {
            poll_terminal_cancellation();
            let result = context.1.detach_producers_driven(
                || {
                    poll_terminal_cancellation();
                    interrupted.second_sigint_seen()
                },
                terminal_diagnostics().as_mut(),
            );
            poll_terminal_cancellation();
            result
        },
        |context, end, _detached| {
            let mut terminal_context = (
                &mut *context.0,
                &mut *context.1,
                &mut *context.2,
                &mut *stdout,
                &mut stdout_open,
                &mut output,
                &mut collection,
            );
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut process_tracker,
                tracer: None,
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence,
            };
            let sealed = drain_capture_terminal_with(
                &mut terminal_context,
                &mut consumers,
                quiesced,
                terminal_diagnostics().as_mut(),
                |context: &mut ProfileTerminalContext<'_, '_, '_, '_, '_, '_, '_, '_>,
                 consumers: &mut CaptureConsumers<'_>,
                 quiesced| {
                    poll_terminal_cancellation();
                    let phase_start = Instant::now();
                    let mut post_q_discovery = false;
                    let mut terminal_gap_due = false;
                    let outcome = match match quiesced {
                        Some(q) if k0_terminal_active => seal_terminal_discovery_or_gap(
                            || terminal_gap_due = true,
                            || {
                                context.0.drain_discovery_terminal_to_position_observed(
                                    context.1,
                                    q.discovery_q,
                                    &mut post_q_discovery,
                                    &mut |record: &p11scope_ebpf_common::DiscoveryRecord| {
                                        k0_tail_records.borrow_mut().push(*record);
                                    },
                                    &mut |count: u64| {
                                        k0_tail_malformed
                                            .set(k0_tail_malformed.get().saturating_add(count));
                                    },
                                )
                            },
                        ),
                        Some(q) => seal_terminal_discovery_or_gap(
                            || terminal_gap_due = true,
                            || {
                                context.0.drain_discovery_terminal_to_position(
                                    context.1,
                                    q.discovery_q,
                                    &mut post_q_discovery,
                                )
                            },
                        ),
                        None => seal_terminal_discovery_or_gap(
                            || terminal_gap_due = true,
                            || context.0.drain_discovery_terminal(context.1),
                        ),
                    } {
                        Ok(changed) => {
                            if terminal_gap_due {
                                context.0.note_terminal_discovery_failure();
                            }
                            (changed, None)
                        }
                        // One sequence: a typed fatal is named, the plan is
                        // conservatively marked changed (earlier quanta may
                        // already have committed), and the same accounting
                        // below runs before the outcome (fatal included)
                        // returns. A non-fatal error still stops the
                        // terminal.
                        Err(error) => {
                            let fatal = error.downcast::<ObserverFatal>()?;
                            let fatal = terminal_discovery_fatal_after_gap(
                                context.0,
                                terminal_gap_due,
                                fatal,
                            );
                            (true, Some(fatal))
                        }
                    };
                    let (plan_changed, fatal) = outcome;
                    note_post_q_record(
                        &mut consumers.stop_quiescence.post_q_discovery,
                        "DISCOVERY",
                        post_q_discovery,
                    );
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Discovery, phase_start.elapsed());
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::DiscoveryTerminal, phase_start.elapsed());
                    Ok(TerminalDiscoveryOutcome {
                        plan_changed,
                        plan: context.0.plan(),
                        fatal,
                    })
                },
                |context, consumers| {
                    poll_terminal_cancellation();
                    if profile {
                        (
                            drain_original_root_events(
                                context.1,
                                context.2.as_deref_mut(),
                                interrupted,
                                |domain, event| {
                                    reduce_profile_event(
                                        domain,
                                        consumers.tracker,
                                        consumers.state,
                                        scope,
                                        event,
                                    )
                                },
                            ),
                            None,
                        )
                    } else {
                        (Ok(OriginalRootDrain::Absent), None)
                    }
                },
                |context| context.0.note_terminal_original_root_drain_failure(),
                |context, consumers| {
                    poll_terminal_cancellation();
                    context.3.begin_tick(crate::sink::SINK_TICK_BUDGET);
                    let mut post_q_record = false;
                    // Terminal exit transfer in its own gate, ahead of the
                    // terminal EVENTS drain: exits the terminal discovery
                    // drain tapped stamp the current producer position, and
                    // the terminal drain below retires what is due (there is
                    // no next drain, so this one cannot wait a tick).
                    if profile && let Ok(positions) = context.1.event_drain_positions() {
                        transfer_exit_taps(context.0, consumers.tracker, positions.producer);
                    }
                    if profile {
                        *consumers.malformed_records += drain_events(
                            context.1,
                            consumers.state,
                            consumers.tracker,
                            consumers.scheduling,
                            match quiesced {
                                Some(q) => EventsDrainBound::Quiesced {
                                    events_q: q.events_q,
                                    post_q_record: &mut post_q_record,
                                },
                                None => EventsDrainBound::Terminal,
                            },
                        )?;
                        note_post_q_record(
                            &mut consumers.stop_quiescence.post_q_events,
                            "EVENTS",
                            post_q_record,
                        );
                        // End-of-run reap: transfer+retire until nothing
                        // is due — one budget would strand the rest with
                        // no later drain to carry them.
                        terminal_exit_reap(
                            context.0,
                            context.1,
                            consumers.state,
                            consumers.tracker,
                        );
                    }
                    collect_sink_drops(context.3, consumers.scheduling, &mut None, Instant::now());
                    Ok(())
                },
                |context| context.0.note_terminal_events_drain_failure(),
                |context, consumers| {
                    poll_terminal_cancellation();
                    // K0: the close boundary is clean only with proven
                    // quiescence and no blind post-quiescence tail. The
                    // tail records drained after the snapshot ride into
                    // the close for their PID-matched scan.
                    let k0 = k0_window.take().map(|window| {
                        let facts = k0_close_facts
                            .take()
                            .expect("K0 close facts snapshot with the window");
                        metrics::selected_detail_driver::K0Close {
                            window,
                            facts,
                            clean: quiesced.is_some()
                                && !consumers.stop_quiescence.post_q_discovery
                                && end != CaptureEnd::Error,
                            tail_records: k0_tail_records.take(),
                            tail_malformed: k0_tail_malformed.take(),
                        }
                    });
                    run_terminal(
                        context,
                        consumers,
                        scope,
                        profile,
                        policy,
                        mode,
                        ring_bytes,
                        clock,
                        wall_start,
                        drain,
                        &live_display,
                        &uretprobe_override,
                        capture_tracking_degraded,
                        &poll_terminal_cancellation,
                        end,
                        watch_stop_ns,
                        k0,
                        select_endpoint.map(|_| &mut selection_ledger),
                        &target_caller,
                        last_snapshot.as_ref(),
                        &mut seal_value_bytes,
                    )
                },
            );
            combine_deferred_failure(sealed, stdout_error.take())
        },
    );

    /// Seals the terminal profile evidence and publishes the `-o` report:
    /// the snapshot half of quiesce-then-publish, shared by the terminal
    /// callback and the quiesce-error path so a second signal during
    /// teardown keeps the "report already written" contract. Drains stay
    /// with the terminal callback; the error path seals from partial state
    /// with quiescence unproven, never reusing Q positions it never reached.
    #[allow(clippy::too_many_arguments)]
    fn run_terminal(
        context: &mut ProfileTerminalContext<'_, '_, '_, '_, '_, '_, '_, '_>,
        consumers: &mut CaptureConsumers<'_>,
        scope: &Scope,
        profile: bool,
        policy: CapturePolicy,
        mode: &str,
        ring_bytes: Option<u32>,
        clock: Instant,
        wall_start: SystemTime,
        drain: Duration,
        live_display: &LiveDisplay,
        uretprobe_override: &Option<render::UretprobeOverride>,
        capture_tracking_degraded: bool,
        poll_terminal_cancellation: &impl Fn(),
        end: CaptureEnd,
        stop_ns: Option<u64>,
        k0: Option<metrics::selected_detail_driver::K0Close>,
        mut selection_ledger: Option<&mut metrics::selected_detail_driver::SelectionLedger>,
        target_caller: &Option<render::CaptureCaller>,
        last_good: Option<&metrics::CaptureSnapshot>,
        seal_value_bytes: &mut Option<u64>,
    ) -> Result<render::Evidence> {
        poll_terminal_cancellation();
        context.3.begin_tick(crate::sink::SINK_TICK_BUDGET);
        let maps_start = Instant::now();
        let acquired = context
            .6
            .terminal(context.1, context.0.plan(), context.0.pinned(), profile);
        if acquired.is_err() {
            // K0 on the terminal-failure path (m5): the close
            // boundary is unprovable, but the opted-in debug line still
            // prints, so a quiesce-error void shows its counts instead of
            // failing the live cells with a parse error. Best-effort facts:
            // the terminal read never landed. The report still seals from
            // the last good snapshot below (when one exists).
            if let Some(close) = &k0
                && std::env::var_os("P11SCOPE_K0_DEBUG").is_some()
            {
                let failed_facts = context.0.capture_facts();
                let failed_losses =
                    metrics::selected_detail_driver::k0_comparable_losses(&failed_facts);
                emit_capture_diagnostic(&format_k0_debug_line(
                    &close.window.before_losses(),
                    &failed_facts,
                    &failed_losses,
                ));
            }
        }
        // A failed terminal read seals stale from the last good
        // snapshot, or events-only when none was ever acquired — never
        // an early return without a report (data-always).
        let (snapshot, snapshot_error) = seal_terminal_snapshot(last_good, acquired);
        let reports = snapshot.reports();
        let kernel_evidence = snapshot.kernel_evidence();
        // K0: close the detail window after the broad terminal read,
        // while the banks are still live (detach is post-publication).
        // The loss snapshot lands after the terminal drain, so growth
        // inside the window voids the detail.
        if let Some(k0) = k0 {
            let ledger = selection_ledger
                .as_mut()
                .expect("a K0 window implies a staged selection");
            let after_facts = context.0.capture_facts();
            let after_losses = metrics::selected_detail_driver::k0_comparable_losses(&after_facts);
            // Non-wire K0 debug line (T-2): the live cells set
            // `P11SCOPE_K0_DEBUG` to check comparable/exit-only counts.
            // Never in the JSON report; operators never see it unless
            // they opt in.
            if std::env::var_os("P11SCOPE_K0_DEBUG").is_some() {
                // Bounded transport, like every capture diagnostic: a
                // blocking stderr write would park the capture thread.
                emit_capture_diagnostic(&format_k0_debug_line(
                    &k0.window.before_losses(),
                    &after_facts,
                    &after_losses,
                ));
            }
            metrics::selected_detail_driver::close_k0_production(
                k0,
                context.1,
                context.0.plan(),
                context.0.pinned(),
                after_losses,
                ledger,
            );
            // A resolved selection whose detail voided at close says
            // so once, here: the JSON ledger alone left the void
            // silent. Selections refused before any window opened
            // already spoke at selection time, never here.
            if let Some((endpoint, Some(refusal))) = ledger.selection_outcome() {
                emit_capture_diagnostic(
                    &metrics::selected_detail_driver::format_selection_withheld_line(
                        endpoint, refusal,
                    ),
                );
            }
        }
        poll_terminal_cancellation();
        consumers
            .scheduling
            .add_phase(SchedulingPhase::Maps, maps_start.elapsed());
        let identity_check = context.0.pinned().check_unchanged();
        let pinned_error = terminal_identity_or_gap(
            || context.0.note_terminal_identity_check_failed(),
            identity_check,
        )
        .err();
        let (prearm_hold, prearm_owned_run, prearm_release_ns) =
            owned_prearm_hold(context.2.as_deref());
        finish_prearm_terminal(
            context.0,
            &*context.1,
            context.1.attach_failures(),
            end,
            reports,
            &kernel_evidence,
            *consumers.malformed_records,
            stop_ns,
            prearm_hold,
            prearm_owned_run,
            prearm_release_ns,
        );
        let settle_start = crate::attach::monotonic_ns();
        context.0.settle_terminal_drain();
        consumers.scheduling.span_stage(
            crate::timing::StageKind::Cleanup,
            "settle_terminal_drain",
            settle_start,
            crate::attach::monotonic_ns(),
        );
        consumers.scheduling.note_terminal(
            kernel_evidence.ring_loss,
            context.0.capture_facts().discovery_losses()[0],
        );
        // Pre-publication detach work only: the terminal
        // callback publishes before the producers detach, so
        // this reads 0 in every Detailed report and the
        // post-publication teardown stays explicitly unmeasured.
        consumers.scheduling.add_phase(
            SchedulingPhase::Detach,
            Duration::from_millis(context.1.detach_wall_ms()),
        );
        let render_start = Instant::now();
        consumers.scheduling.sync_discovery_deferrals(context.0);
        consumers.scheduling.sync_engine_stages(context.0);
        consumers
            .scheduling
            .sync_newcomer_stats(context.0, crate::attach::monotonic_ns());
        consumers.scheduling.sync_tail_stats(context.0);
        // The reap below never drains a ring, so the terminal ring
        // reading stays contemporaneous ahead of it, and the reap keeps
        // sitting immediately before the seal.
        let ring_outcome = note_terminal_ring_reading(context.0, &*context.1);
        // A staged child that already exited is reaped before the seal,
        // so the sealed disposition and the process exit agree on its
        // natural status; a live child stays staged for the outer commit.
        if let Some(owned) = context.2.as_deref_mut() {
            reap_exited_staged_handoff_before_seal(
                &mut owned.pending_handoff,
                &mut owned.handoff_note,
                &mut owned.exit_code,
                &mut owned.still_running,
            );
        }
        let mut ev = evidence_for(
            context.0,
            context.0.capture_facts(),
            context.1.attached_probes(),
            context.1.dynamic_per_offset_attached(),
            context.1.static_multi_attached() || context.1.dynamic_multi_attached(),
            context.1.attach_backend_evidence(),
            context.1.object_capture_evidence(),
            context.1.attach_failures(),
            reports,
            kernel_evidence,
            consumers.tracker.evidence(),
            *consumers.malformed_records,
            consumers.state,
            context.0.pinned().provider_changed(),
            profile,
            context
                .2
                .as_deref()
                .map_or_else(Default::default, |owned| owned.coordinator.counters()),
            context
                .2
                .as_deref()
                .map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
            context
                .2
                .as_deref()
                .and_then(|owned| owned.coordinator.refusal()),
            context.2.as_deref().and_then(|owned| {
                if owned.settlement_unknown {
                    None
                } else {
                    Some(owned.still_running)
                }
            }),
            capture_tracking_degraded,
            consumers
                .scheduling
                .snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
            uretprobe_override.clone(),
            context.2.as_deref().and_then(|owned| {
                if owned.settlement_unknown {
                    None
                } else {
                    owned.still_running.then_some(owned.pid)
                }
            }),
            None,
            context.1.unpublished_mechanisms(),
        );
        // An unsettled child (settlement failed), a failed terminal
        // snapshot (sealed stale above, or events-only when no snapshot
        // was ever acquired), and a failed pinned-object revalidation each
        // force PARTIAL via the `skipped` cause with the existing generic
        // vocabulary; the specific failure is on stderr and in the
        // returned error. `run_tree_handed_back` stays present (it was
        // measured before settlement) even though the child flag is absent.
        let settlement_unknown = context
            .2
            .as_deref()
            .is_some_and(|owned| owned.settlement_unknown);
        if settlement_unknown {
            ev.skipped.push(crate::render::SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            });
            ev.run_tree_handed_back = Some(context.0.run_tree_handed_back());
        }
        if snapshot_error.is_some() {
            ev.skipped.push(crate::render::SkippedOut {
                name: "discovery subject".into(),
                reason: "discovery unavailable".into(),
            });
        }
        apply_terminal_ring_outcome(&mut ev, ring_outcome);
        // Every seal failure is kept for the nonzero exit below; later
        // publication steps combine with it instead of dropping it. The
        // identity member already names its step ("revalidating pinned
        // provider identity") and its gap was filed by the latch.
        let snapshot_context = if last_good.is_some() {
            "terminal snapshot failed; report sealed from the last good snapshot"
        } else {
            "terminal snapshot failed with no last good snapshot; report sealed with unknown aggregate counts"
        };
        let snapshot_error = snapshot_error.map(|error| error.context(snapshot_context));
        let mut terminal_error = terminal_seal_errors(snapshot_error, &snapshot, pinned_error);
        ev.apply_stop_quiescence(consumers.stop_quiescence);
        ev.settle_terminal(profile);
        render::apply_counter_snapshot(&mut ev, &snapshot);
        render::apply_legacy_gaps(&mut ev, &snapshot);
        render::apply_snapshot_failure(&mut ev, &snapshot);
        // The end-of-capture exe re-read: a mid-capture exec keeps the
        // attach-time name (calls the first program made are never
        // relabeled) and discloses the end-of-capture program, and the
        // stderr note names both. The transition is claimed only when
        // the re-read binds the same retained pin (the owned child's,
        // else the named view's), so a recycled pid with no pin can
        // never misattach an unrelated program's exe; an unknown end
        // read keeps the attach-time identity.
        let terminal_caller: Option<render::CaptureCaller> = match (scope, target_caller) {
            (Scope::Pid(pid), Some(attach)) => {
                let owned_pin = context
                    .2
                    .as_deref()
                    .and_then(|owned| owned.child.as_ref())
                    .filter(|child| child.pid() == *pid)
                    .map(|child| child.pin());
                let engine_pin = context.0.pid_target_pin(*pid);
                let pin = owned_pin.or(engine_pin.as_deref());
                let reconciled =
                    reconcile_end_caller_exec(attach, resolve_pid_caller(*pid, pin), pin.is_some());
                if let (Some(from), Some(to)) =
                    (reconciled.exe.as_deref(), reconciled.exec_to_exe.as_deref())
                {
                    emit_capture_diagnostic(&target_exec_line(*pid, from, to));
                }
                Some(reconciled)
            }
            _ => target_caller.clone(),
        };
        let facts = context.0.capture_facts();
        let mut frame = render::live_snapshot_scoped(
            &snapshot,
            &ev,
            clock.elapsed(),
            &facts.heading(),
            mode,
            policy,
            scope.kind(),
            consumers.state.mechanisms(),
            terminal_caller.as_ref(),
            &consumers.state.sessions(),
            consumers.state.logins(),
        );
        // -v per-cgroup rows, labeled per pod/unit from the same rows
        // the JSON report carries. Final frame only: periodic frames
        // never pay for label resolution.
        if crate::cli::text_verbosity() == crate::cli::TextVerbosity::Verbose {
            frame.push_str(&render::cgroup_verbose_section(consumers.state, &ev));
        }
        // A cleanly closed --select-endpoint window names itself in the
        // report, before the hint: refused and voided selections already
        // spoke on stderr, but a success never mentioned its endpoint.
        if let Some(ledger) = selection_ledger.as_deref()
            && let Some((endpoint, calls, errors)) = ledger.closed_detail_totals()
        {
            frame = insert_before_hint(
                &frame,
                &metrics::selected_detail_driver::format_selection_closed_line(
                    endpoint, calls, errors,
                ),
            );
        }
        // The frame result is saved, not `?`-returned: a hard stdout error
        // here must not skip the `-o` write below; both combine at the end.
        let frame_error = if let Some(bytes) = live_display.frame_bytes(&frame, true) {
            write_stdout(context.3, context.4, bytes.as_bytes())
                .and_then(|()| flush_stdout(context.3, context.4))
                .err()
        } else {
            None
        };
        consumers
            .scheduling
            .add_phase(SchedulingPhase::Render, render_start.elapsed());
        collect_sink_drops(context.3, consumers.scheduling, &mut None, Instant::now());
        settle_terminal_scheduling(
            &mut ev,
            consumers
                .scheduling
                .snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
            profile,
        );
        render::apply_counter_snapshot(&mut ev, &snapshot);
        render::apply_legacy_gaps(&mut ev, &snapshot);
        render::apply_snapshot_failure(&mut ev, &snapshot);
        let summaries = timing_summary_lines(&ev.scheduling);
        poll_terminal_cancellation();
        emit_timing_summaries(&ev.scheduling, &summaries);
        emit_pidcache_stats(context.0);

        poll_terminal_cancellation();
        if let Some(out_file) = context.5.take() {
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .unwrap_or_default()
                .trim()
                .to_string();
            let started = fmt_rfc3339(wall_start);
            let ended = fmt_rfc3339(SystemTime::now());
            let capture = render::CaptureMeta {
                started: &started,
                ended: &ended,
                kernel: &kernel,
                policy,
                scope: scope.kind(),
                caller: terminal_caller,
                // The loader's own resolver; `capture_profile` never takes a
                // journal, so the disclosure is the ring that was loaded.
                ring_bytes: resolve_capture_ring_bytes(policy, false, ring_bytes),
                drain_interval_ms: drain.as_millis() as u64,
            };
            // B2: stream sections; only the evidence envelope is
            // materialized, moved (never cloned) into the single envelope
            // builder. The main site applies the two snapshot transforms
            // unconditionally and the ledger when present, each in today's
            // order. Both sinks (file pretty, rescue compact) share the
            // one section writer per lane, with the rescue mark in sorted
            // position.
            if profile {
                let envelope = render::evidence_envelope(
                    render::VersionedEvidence::wrap(&ev).into_value(),
                    Some(&snapshot),
                    selection_ledger.as_deref(),
                );
                poll_terminal_cancellation();
                let out_path = out_file.path().to_path_buf();
                let diagnostics_on = capture_diagnostics_on();
                let streamed = render::StreamedProfileReport::new(
                    reports,
                    &ev,
                    &envelope,
                    consumers.state,
                    &capture,
                    None,
                    diagnostics_on,
                );
                // The rescue streamer is built inside the closure below;
                // its largest section rides out through this cell so R5
                // can take the larger of the two passes.
                let rescue_largest = std::cell::Cell::new(0u64);
                let published = publish_streamed_report_with_drop_accounting(
                    context.3,
                    context.4,
                    consumers.scheduling,
                    Some(&out_path),
                    || {
                        let out_file = write_streamed_report_with_recovery(out_file, &streamed)?;
                        poll_terminal_cancellation();
                        commit_streamed_report(out_file)?;
                        poll_terminal_cancellation();
                        Ok(())
                    },
                    |bytes, failed_path, out_error| {
                        let delivery = delivery_value(failed_path, out_error);
                        let rescued = render::StreamedProfileReport::new(
                            reports,
                            &ev,
                            &envelope,
                            consumers.state,
                            &capture,
                            Some(delivery),
                            diagnostics_on,
                        );
                        let result = serde_json::to_writer(&mut *bytes, &rescued);
                        rescue_largest
                            .set(rescue_largest.get().max(rescued.largest_section_bytes()));
                        result
                    },
                    frame_error,
                );
                // B2 (R5): the streamed peak — envelope plus the largest
                // section as recorded by the streamer during
                // serialization — only when diagnostics are on. Assigned
                // before the publication error propagates (a rescue always
                // returns the `-o` error), from the larger of the file and
                // rescue passes; the A0 line emits after the seal.
                *seal_value_bytes = seal_value_bytes_if_diagnostics(diagnostics_on, || {
                    crate::memory_counters::json_value_bytes(&envelope)
                        .saturating_add(streamed.largest_section_bytes().max(rescue_largest.get()))
                });
                published
                    .map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
            } else {
                let envelope = render::evidence_envelope(
                    render::metrics_evidence_base_value(&ev),
                    Some(&snapshot),
                    selection_ledger.as_deref(),
                );
                poll_terminal_cancellation();
                let out_path = out_file.path().to_path_buf();
                let diagnostics_on = capture_diagnostics_on();
                let streamed = render::StreamedMetricsReport::new(
                    reports,
                    &ev,
                    &envelope,
                    &capture,
                    None,
                    diagnostics_on,
                );
                let rescue_largest = std::cell::Cell::new(0u64);
                let published = publish_streamed_report_with_drop_accounting(
                    context.3,
                    context.4,
                    consumers.scheduling,
                    Some(&out_path),
                    || {
                        let out_file = write_streamed_report_with_recovery(out_file, &streamed)?;
                        poll_terminal_cancellation();
                        commit_streamed_report(out_file)?;
                        poll_terminal_cancellation();
                        Ok(())
                    },
                    |bytes, failed_path, out_error| {
                        let delivery = delivery_value(failed_path, out_error);
                        let rescued = render::StreamedMetricsReport::new(
                            reports,
                            &ev,
                            &envelope,
                            &capture,
                            Some(delivery),
                            diagnostics_on,
                        );
                        let result = serde_json::to_writer(&mut *bytes, &rescued);
                        rescue_largest
                            .set(rescue_largest.get().max(rescued.largest_section_bytes()));
                        result
                    },
                    frame_error,
                );
                *seal_value_bytes = seal_value_bytes_if_diagnostics(diagnostics_on, || {
                    crate::memory_counters::json_value_bytes(&envelope)
                        .saturating_add(streamed.largest_section_bytes().max(rescue_largest.get()))
                });
                published
                    .map_err(|error| terminal_publication_error(terminal_error.take(), error))?;
            }
        } else if let Some(error) = frame_error {
            return Err(terminal_publication_error(terminal_error.take(), error));
        }
        // A degraded terminal snapshot publishes first, then fails: its
        // read error rides `terminal_error` (see `terminal_seal_errors`),
        // so the report names the read that never landed and the run
        // still exits nonzero naming every failed step.
        if let Some(error) = terminal_error {
            return Err(error);
        }
        Ok(ev)
    }

    // A0 end-of-capture line: `-v` stderr only, after the seal so R5
    // rides along. Error paths that never sealed keep `None` there.
    if capture_diagnostics_on() {
        crate::memory_counters::emit_line(&crate::memory_counters::MemorySnapshot::for_profile(
            clock.elapsed().as_secs(),
            capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
            resolve_capture_ring_bytes(policy, false, ring_bytes),
            seal_value_bytes,
        ));
    }
    outcome
}

/// Writes the `-o` report — the same call whether the loop above it
/// exited because `--duration` elapsed or because SIGINT set
/// `interrupted`: finalization does not know or care which. Factored out
/// so that fact is directly testable without standing up a real attach session.
/// B2: the single `-o` writer. The report serializes section by section
/// from the production streamer (`serde_json::Value` implements
/// `Serialize`, so small test documents work too), never from a
/// materialized tree. Bytes are identical either way: the same pretty
/// formatter over the same key order.
fn write_json_report(file: &mut std::fs::File, report: &impl serde::Serialize) -> Result<()> {
    #[cfg(test)]
    if let Some(n) = fault_seam::take_armed() {
        return write_json_report_seamed(file, report, n);
    }
    file.set_len(0).context("truncating profile output")?;
    file.seek(SeekFrom::Start(0))
        .context("seeking profile output")?;
    {
        let mut writer = std::io::BufWriter::new(&mut *file);
        serde_json::to_writer_pretty(&mut writer, report).context("writing profile output")?;
        writer.flush().context("writing profile output")?;
    }
    file.flush().context("flushing profile output")?;
    file.sync_all().context("syncing profile output")
}

/// Test-only seamed write: renders fully, captures the emitted bytes,
/// lands the first N in the temp, then fails with `ENOSPC`.
#[cfg(test)]
fn write_json_report_seamed(
    file: &mut std::fs::File,
    report: &impl serde::Serialize,
    n: usize,
) -> Result<()> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let rendered = serde_json::to_vec_pretty(report).context("writing profile output")?;
    fault_seam::record_emitted(&rendered);
    file.set_len(0).context("truncating profile output")?;
    file.seek(SeekFrom::Start(0))
        .context("seeking profile output")?;
    let cutoff = n.min(rendered.len());
    file.write_all(&rendered[..cutoff])
        .context("writing profile output")?;
    fault_seam::record_landed(cutoff);
    Err(
        anyhow::Error::from(std::io::Error::from_raw_os_error(libc::ENOSPC))
            .context("writing profile output"),
    )
}

/// B2: the rescue `delivery` object, shared by the production rescue
/// streamer and the test marker below, so the two can never drift.
fn delivery_value(failed_path: &Path, out_error: &anyhow::Error) -> serde_json::Value {
    serde_json::json!({
        "rescued_after_output_failure": failed_path.display().to_string(),
        "output_error": format!("{out_error:#}"),
    })
}

/// Marks a rescued report inside the document itself, so a consumer
/// holding stdout alone (stderr lost) can still tell it is a rescue and
/// which `-o` write failed. No existing top-level `errors`/`notes`/
/// `failure` field carries publication state — `functions[].errors`
/// counts PKCS#11 call errors, evidence counters name capture loss — so
/// the rescue adds a minimal top-level `delivery` object, absent on
/// healthy `-o` files. Publication metadata only: it never feeds
/// verdicts, shares, or completeness. See
/// `docs/schema/observed-profile-v3.md`.
/// Test-only rescue builder for the terminal-publication contracts: the
/// tests exercise the production publishers below with small `Value`
/// documents marked here, keeping `delivery_value` as the single owner
/// of the mark's shape.
#[cfg(test)]
fn with_rescue_delivery_mark(
    json: &serde_json::Value,
    failed_path: &Path,
    out_error: &anyhow::Error,
) -> serde_json::Value {
    let mut rescued = json.clone();
    if let Some(object) = rescued.as_object_mut() {
        object.insert("delivery".into(), delivery_value(failed_path, out_error));
    }
    rescued
}

/// The `-o` write or commit failed, so the already-rendered JSON document
/// goes to stdout instead of being lost, after a stderr line naming the
/// failed path: one compact JSON document on its own line, marked inside
/// as a rescue with `delivery_value`, so it stays machine-separable even
/// when stderr is lost. Always returns the `-o` error (plus any rescue
/// failure), so the run still exits nonzero. Skipped when stdout already
/// closed (EPIPE): there is no second sink left to try. The rescue bytes
/// stream from the production section writer via `rescue_to_bytes`,
/// which builds the lane's streamer with its delivery mark and
/// serializes compact.
/// Memory exception: the rescue holds its whole compact document in one
/// `Vec<u8>` (envelope plus full compact bytes plus one section at peak),
/// not the stated envelope-plus-largest-section bound. Keeping one buffer
/// preserves "one line or nothing" on stdout; R5 still reports the
/// healthy bound only.
fn fallback_streamed_report_to_stdout(
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    rescue_to_bytes: impl FnOnce(&mut Vec<u8>, &Path, &anyhow::Error) -> Result<(), serde_json::Error>,
    failed_path: &Path,
    out_error: anyhow::Error,
) -> anyhow::Error {
    if !*stdout_open {
        return out_error.context("stdout fallback unavailable: stdout is closed");
    }
    emit_capture_diagnostic(&format!(
        "p11scope: output {} failed: {out_error:#}; the JSON report follows on stdout",
        failed_path.display()
    ));
    let mut bytes = vec![b'\n'];
    if let Err(error) = rescue_to_bytes(&mut bytes, failed_path, &out_error) {
        return also_failed(
            out_error,
            anyhow::Error::msg(error),
            "stdout fallback serialization",
        );
    }
    bytes.push(b'\n');
    match write_stdout(stdout, stdout_open, &bytes).and_then(|()| flush_stdout(stdout, stdout_open))
    {
        Ok(()) => {
            if *stdout_open {
                out_error
            } else {
                out_error.context("stdout fallback unavailable: stdout closed while writing")
            }
        }
        Err(rescue_error) => also_failed(out_error, rescue_error, "stdout fallback write"),
    }
}

/// Commits a streamed `-o` report for terminal publication. A commit
/// the output layer already saved to the recovery dir becomes a typed
/// [`crate::output::CommitFailure`], so the publisher suppresses the
/// stdout rescue (the bytes are safe; a rescue would deliver twice).
/// Every other failure — a double failure (`capture lost`), a kept
/// temp, or a pre-commit write error — stays a plain message, and the
/// stdout rescue remains the last resort.
fn commit_streamed_report(out_file: crate::output::AtomicFile) -> Result<()> {
    match out_file.commit_with_outcome() {
        Ok(()) => Ok(()),
        Err(failure) if failure.saved_to_recovery().is_some() => Err(anyhow::Error::new(failure)),
        Err(failure) => Err(anyhow::Error::msg(failure.into_message())),
    }
}

/// Writes one streamed `-o` report, recovering through the shared
/// saver when the temp write itself fails. THE write-or-recover choke
/// point for the streamed sites (terminal profile/metrics, handoff
/// profile/metrics): a temp-write failure otherwise bypasses recovery
/// even though the complete render sits in memory. Returns the sink
/// for the commit on success.
fn write_streamed_report_with_recovery(
    mut out_file: crate::output::AtomicFile,
    streamed: &impl serde::Serialize,
) -> Result<crate::output::AtomicFile> {
    if let Err(error) = write_json_report(out_file.file(), streamed) {
        return Err(recover_failed_streamed_write(out_file, streamed, error));
    }
    Ok(out_file)
}

/// Saves a streamed report whose temp write failed: serializes the
/// complete in-memory document in the `-o` (pretty) shape directly
/// into a fresh recovery staging per chain root (bounded writer, no
/// whole-document `Vec`) and saves it with the write cause,
/// unmarked (it stands in for the `-o` file, not for a rescue).
/// Called only from `write_streamed_report_with_recovery`. Saved
/// captures travel typed (the rescue is suppressed, the caller
/// prints the line once); double failures stay plain (the rescue
/// remains the last resort).
fn recover_failed_streamed_write(
    out_file: crate::output::AtomicFile,
    streamed: &impl serde::Serialize,
    error: anyhow::Error,
) -> anyhow::Error {
    let dest = out_file.path().to_path_buf();
    let saved = crate::output::save_serialized_report(&dest, streamed);
    drop(out_file);
    let failure =
        crate::output::commit_failure_for_recovery_save(&dest, format!("{error:#}"), saved);
    if failure.saved_to_recovery().is_some() {
        anyhow::Error::new(failure)
    } else {
        anyhow::Error::msg(failure.into_message())
    }
}

/// Whether an `-o` error already names a recovery-dir save: only the
/// typed [`crate::output::CommitFailure`] a streamed commit wraps,
/// never a string match — so only that path suppresses the rescue.
fn commit_saved_to_recovery(out_error: &anyhow::Error) -> bool {
    out_error
        .downcast_ref::<crate::output::CommitFailure>()
        .is_some_and(|failure| failure.saved_to_recovery().is_some())
}

/// Terminal publication across its two sinks: the `-o` write runs even
/// when the live frame already hard-failed, and a failed `-o` write
/// rescues the rendered document to stdout — which carries display frames
/// only, never the JSON report, so the rescue is a new delivery, not a
/// duplicate — unless the output layer already saved the capture to the
/// recovery dir, which suppresses the rescue (no second stderr line, no
/// duplicate bytes). `frame_error` is the saved live-frame result (`None`
/// when no frame was due or it wrote); `write_out` performs the real `-o`
/// write plus atomic commit, and `rescue_to_bytes` streams the rescue
/// document. A rescued report still returns the `-o` error, so the run
/// exits nonzero; drops under stdout backpressure stay the caller's
/// `collect_sink_drops` accounting. B2: both sinks stream sections.
fn publish_streamed_report_with_fallback<W, R>(
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out: Option<&Path>,
    write_out: W,
    rescue_to_bytes: R,
    frame_error: Option<anyhow::Error>,
) -> Result<()>
where
    W: FnOnce() -> Result<()>,
    R: FnOnce(&mut Vec<u8>, &Path, &anyhow::Error) -> Result<(), serde_json::Error>,
{
    let Some(out_path) = out else {
        return match frame_error {
            None => Ok(()),
            Some(error) => Err(error),
        };
    };
    match write_out() {
        Ok(()) => match frame_error {
            None => Ok(()),
            Some(error) => Err(error),
        },
        Err(out_error) => Err(match frame_error {
            Some(frame) => also_failed(out_error, frame, "terminal stdout frame"),
            // The output layer already saved this capture to the
            // recovery dir and printed its line: suppress the stdout
            // rescue (no second stderr line, no duplicate bytes).
            // Every other `-o` error still rescues — stdout is the
            // last resort after `capture lost`.
            None if commit_saved_to_recovery(&out_error) => out_error,
            None => fallback_streamed_report_to_stdout(
                stdout,
                stdout_open,
                rescue_to_bytes,
                out_path,
                out_error,
            ),
        }),
    }
}

/// Terminal publication with sink-drop accounting: the `-o` write plus
/// the stdout rescue above, then the post-publish drain. The drain must
/// run even when publication fails, and a rescue shed under backpressure
/// must surface in the returned error (the JSON is already sealed).
fn publish_streamed_report_with_drop_accounting<W, F, R>(
    sink: &mut crate::sink::SinkWriter<W>,
    stdout_open: &mut bool,
    scheduling: &mut SchedulingAccumulator,
    out: Option<&Path>,
    write_out: F,
    rescue_to_bytes: R,
    frame_error: Option<anyhow::Error>,
) -> Result<()>
where
    W: Write + std::os::fd::AsRawFd,
    F: FnOnce() -> Result<()>,
    R: FnOnce(&mut Vec<u8>, &Path, &anyhow::Error) -> Result<(), serde_json::Error>,
{
    let published = publish_streamed_report_with_fallback(
        sink as &mut dyn Write,
        stdout_open,
        out,
        write_out,
        rescue_to_bytes,
        frame_error,
    );
    let drops = collect_sink_drops(sink, scheduling, &mut None, Instant::now());
    match published {
        Ok(()) => Ok(()),
        Err(error) => {
            if drops.dropped_bytes > 0 {
                Err(error.context(format!(
                    "stdout fallback shed {} bytes in {} flush timeouts under backpressure",
                    drops.dropped_bytes, drops.timeouts
                )))
            } else {
                Err(error)
            }
        }
    }
}

/// `p11scope trace`: one line per completed call, printed as it arrives,
/// instead of `profile`'s periodic aggregate frame. A separate
/// subcommand rather than a `--mode` — its transport (drain-and-print
/// every tick, no periodic full-screen redraw) and time-bounding differ
/// enough that folding it into `profile`'s loop would tangle both.
#[allow(clippy::too_many_arguments)]
fn capture_trace(
    engine: &mut Engine,
    session: &mut Session,
    scope: &Scope,
    policy: CapturePolicy,
    duration: Option<Duration>,
    max_events: Option<u64>,
    out: Option<crate::output::PrivateStream>,
    stdout_is_file: bool,
    interrupted: &SignalState,
    mut owned: Option<&mut Owned>,
    drain: Duration,
    ring_bytes: Option<u32>,
    uretprobe_override: Option<render::UretprobeOverride>,
    resource_start: crate::timing::ResourceSample,
    owned_command: Option<&str>,
) -> Result<render::Evidence> {
    let trace_limit = resolve_trace_max_events(max_events);
    let cancellation = CaptureCancellation::default();
    let mut remaining = Some(trace_limit);
    // A line stream, not a published artifact: opened by the caller before the
    // attach, then appended to as lines arrive. Only now, with the session
    // attached and the loop about to write, may a previous `-o` file be
    // truncated (M-2); every earlier failure leaves it as it was.
    let out = match out
        .map(|stream| {
            let dest = stream.final_path().to_path_buf();
            stream.begin().map(|file| (dest, file))
        })
        .transpose()
    {
        Ok(out) => out,
        Err(error) => {
            return Err(finish_capture_error(
                ObserverFatal::new(
                    "run:create-trace-output",
                    anyhow::Error::msg(error).context("creating trace output"),
                ),
                engine,
                session,
                owned.as_deref_mut(),
                interrupted,
            ));
        }
    };
    // The whole stream lifetime runs inside the scope: whatever the
    // body below returns, the sink ends with its checked finish.
    crate::output::with_trace_file_sink(
        out.map(|(dest, file)| (dest, buffered_sink(file))),
        |out_file| {
            let OpenedCaptureStdout {
                sink: mut stdout_sink,
                open: stdout_open_init,
                deferred: mut stdout_error,
            } = match open_capture_stdout(
                || engine.note_stdout_unavailable(),
                crate::sink::stdout_sink,
                interrupted.stop_token(),
            ) {
                Ok(opened) => opened,
                Err(error) => {
                    return Err(finish_capture_error(
                        ObserverFatal::new(
                            "run:open-stdout",
                            anyhow::Error::new(error).context("opening capture stdout"),
                        ),
                        engine,
                        session,
                        owned.as_deref_mut(),
                        interrupted,
                    ));
                }
            };
            let stdout: &mut crate::sink::SinkWriter<crate::sink::StdoutInner> = &mut stdout_sink;

            // Refusal disables naming only; the existing capture/count path continues.
            let mut identities = if session.enable_trace_proof().is_ok() {
                session
                    .trace_proof()
                    .cloned()
                    .map(crate::trace_identity::TraceIdentityStore::new)
            } else {
                None
            };
            let domain = session.events_domain();
            let mut state = semantics::State::for_capture(engine.plan(), policy, domain.clone());
            let mut process_tracker =
                process::Tracker::for_producer(domain, process::PRODUCER_HISTORY_LIMIT);
            if policy.uses_unsafe_decoders()
                && let Err(error) = load_mech_shapes(&mut state)
            {
                return Err(finish_capture_error(
                    ObserverFatal::new("run:load-mech-shapes", error),
                    engine,
                    session,
                    owned.as_deref_mut(),
                    interrupted,
                ));
            }
            let mut tracer = trace::Tracer::new(engine.plan());
            if let (Some(command), Some(owned)) = (owned_command, owned.as_deref()) {
                tracer.set_owned_command(owned.pid, command.to_string());
            }
            #[cfg(feature = "h6-reexec-diagnostic")]
            let reexec_diagnostic = session.reexec_diagnostic();

            let mut stdout_open = stdout_open_init;
            let mut malformed_records: u64 = 0;
            let capture_tracking_degraded = initial_tracking_evidence(
                scope,
                session.process_creation_tracking_unavailable().is_some(),
                session.lifecycle_tracking_unavailable().is_some(),
            );
            let mut last_reported_loss: u64 = 0;
            let mut scheduling = SchedulingAccumulator::default();
            scheduling.note_resource(crate::timing::ResourcePoint::Start, resource_start);
            scheduling.note_attach(session.attach_mono_ns());
            let mut last_sink_note = None;
            let mut last_frame = Instant::now() - drain;
            let mut frames = 0u64;
            let mut ticks = 0u64;
            let mut pin_gate = crate::timing::PinSweepGate::new();
            let clock = Instant::now();
            let mut mem_cadence = crate::memory_counters::MemoryCadence::new();
            // A0 floor row: the observer's own RSS once attach is done, before
            // the first tick grows anything (the discovery-baseline proxy A1
            // refines against smaps). Gated on diagnostics: the default path
            // pays no `/proc/self/status` read per capture (Minor 1).
            let mem_baseline_rss_kb =
                crate::memory_counters::baseline_rss_if_diagnostics(capture_diagnostics_on());
            // Authoritative loop-start stamp (T2, G-14): the last clock read before
            // the first tick.
            scheduling.note_loop_start(crate::attach::monotonic_ns());
            scheduling.sample_resource(crate::timing::ResourcePoint::Readiness);
            if let Some(line) = attach_fallback_line(session.backend_fallback()) {
                emit_capture_diagnostic(&line);
            }
            // The pid-scope target, resolved once probes are attached (usually
            // alive; an exit between attach and the read is named via the exit
            // reason): stderr names it beside the readiness line. Trace publishes
            // no JSON report, so unlike profile nothing reuses the value; the read
            // is still bound to the target's retained pin — the owned child's pin
            // when it names this pid, else the named view's — so a recycled pid
            // never misattaches an unrelated program's exe.
            let _target_caller = match scope {
                Scope::Pid(pid) => {
                    let owned_pin = owned
                        .as_ref()
                        .and_then(|owned| owned.child.as_ref())
                        .filter(|child| child.pid() == *pid)
                        .map(|child| child.pin());
                    let engine_pin = engine.pid_target_pin(*pid);
                    let pin = owned_pin.or(engine_pin.as_deref());
                    let caller = resolve_pid_caller(*pid, pin);
                    emit_capture_diagnostic(&target_caller_line(*pid, &caller));
                    Some(caller)
                }
                Scope::Cgroup { .. } | Scope::System => None,
            };
            // Per-scope arming order: a `--pid` capture finishes the deferred
            // initial arming before the `capturing:` line, so a workload gated
            // on that line is counted from its first call and no post-ready
            // window exists. Wide scopes keep the completion after the ready
            // line (the desktop startup win); their completion names a window
            // gap only when it added counting coverage (a new plan slot).
            // Failures degrade to named PARTIAL gaps; a stop between views —
            // Ctrl-C or the `--duration` deadline — ends arming early the same
            // way, and the loop's own stop path below still writes the report.
            // Owned runs never pend, so this is a no-op there. The cleanup pass
            // can change the plan silently, so the semantic state and the tracer
            // re-sync exactly as on a plan-changed tick; nothing has been
            // observed yet, so the purge is empty.
            let arm_before_ready = matches!(scope, Scope::Pid(_));
            if !arm_before_ready {
                emit_capture_diagnostic(&capture_ready_line(
                    session.attached_probes(),
                    owned.is_some(),
                ));
            }
            engine.complete_initial_arming(&mut *session, &|| {
                interrupted.interrupted() || duration.is_some_and(|limit| clock.elapsed() >= limit)
            })?;
            state.sync_plan(engine.plan());
            tracer.sync_plan(engine.plan());
            if arm_before_ready {
                emit_capture_diagnostic(&capture_ready_line(
                    session.attached_probes(),
                    owned.is_some(),
                ));
            }
            // One header assembly point (capture, identity, zone, and the
            // unverified note when the plan watches any): no per-line marker
            // repeats it. It assembles here, after the deferred initial arming
            // completes, so the unverified note reads the post-completion plan
            // exactly as when the start armed inline.
            let header = trace::header(policy, engine.plan());
            if let Err(error) = emit_trace_line(&header, stdout, &mut stdout_open, out_file) {
                return Err(finish_capture_error(
                    ObserverFatal::new("run:emit-trace-header", error),
                    engine,
                    session,
                    owned.as_deref_mut(),
                    interrupted,
                ));
            }
            // The loader-hook recount is gated on diagnostics and deferred past
            // the ready line (startup T2): the off path never touches the engine.
            {
                let diagnostics_on = capture_diagnostics_on();
                let recount_start = if diagnostics_on {
                    crate::attach::monotonic_ns()
                } else {
                    None
                };
                if let Some(active_loader_hooks) = loader_readiness_hooks(diagnostics_on, || {
                    engine.active_loader_hook_count(session)
                }) {
                    let hook_recount_ms = match (recount_start, crate::attach::monotonic_ns()) {
                        (Some(start), Some(end)) => Some(end.saturating_sub(start) / 1_000_000),
                        _ => None,
                    };
                    emit_capture_diagnostic(&loader_readiness_line(active_loader_hooks));
                    emit_capture_diagnostic(&startup_hook_recount_line(hook_recount_ms));
                }
            }
            #[rustfmt::skip]
    let loop_result = (|| -> Result<CaptureEnd, ObserverFatal> {
    loop {
        stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
        ticks += 1;
        let tick_start = Instant::now();
        let elapsed = clock.elapsed();
        if interrupted.interrupted() {
            session.stop_gate().request_stop();
            observe_capture_cancel(interrupted, &cancellation, ticks, CancellationPhase::Capture);
            break Ok(CaptureEnd::Signal);
        }
        // Stopped run members first: their providers stage and attach
        // before they run (no-op without stops).
        if let Some(hooks) = owned
            .as_deref_mut()
            .and_then(|owned| owned.member_stops.as_mut())
        {
            engine.service_member_stops(hooks, session, None);
        }
        // Learned files stage before the pass decision, so a staging
        // owed this tick can expedite this tick's frame.
        engine.service_learned_files();
        engine.apply_learned_staging(session);
        // Owned-tree watch likewise: unseen members are noticed and
        // their provider files proven by direct scan every few ticks
        // (E1). No-op except on the owned run-tree scope.
        engine.owned_tree_watch(crate::attach::monotonic_ns());
        // Fresh every tick: only this tick's backlog pass may
        // schedule a zero sleep below.
        scheduling.note_discovery_backlog(false);
        // Eager, not lazy: a second gate closure would fight the stop
        // closure for the engine/session borrow, and this reads no clock.
        let discovery_pending = engine.discovery_backlog_pending(session.staged_discovery_len());
        let pass = discovery_due(last_frame.elapsed(), drain, || {
            owned_stop_pending(engine, session, owned.as_deref(), interrupted)
        }, || discovery_pending);
        let tick = with_trace_identity_frame(engine, session, pass, &mut identities, |engine, session, identities| {
            let mut context = (
                &mut *engine,
                &mut *session,
                &mut owned,
                &mut remaining,
                &mut last_reported_loss,
                &mut *stdout,
                &mut stdout_open,
                &mut *out_file,
                identities,
            );
            let mut consumers = CaptureConsumers {
                state: &mut state,
                tracker: &mut process_tracker,
                tracer: Some(&mut tracer),
                malformed_records: &mut malformed_records,
                scheduling: &mut scheduling,
                stop_quiescence: Default::default(),
            };
            let frame_tick = &mut frames;
            let frame_clock = &mut last_frame;
            capture_tick_with(
                &mut context,
                &mut consumers,
                |context: &mut TraceTickContext<
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                    '_,
                >,
                    consumers: &mut CaptureConsumers<'_>,
                | {
                    let Some(pass) = pass else {
                        return Ok((false, false, context.0.plan()));
                    };
                    advance_trace_frame_clock(frame_clock, pass, Instant::now());
                    let phase_start = Instant::now();
                    let counted = count_discovery_pass(frame_tick, pass);
                    let (plan_changed, paused) = match counted.pass {
                        // Discovery passes drive the engine batch channel: a
                        // typed fatal rides through, anything else is an
                        // observer-side pass failure at this site.
                        DiscoveryPass::Frame => drain_discovery_tick(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                            counted.force_full,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                        })?,
                        DiscoveryPass::PendingStop => service_pending_stop(
                            context.0,
                            context.1,
                            context.2.as_deref_mut(),
                            interrupted,
                        )
                        .map_err(|error| {
                            ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                        })?,
                        DiscoveryPass::Backlog => {
                            // One bounded retained quantum, then yield: the
                            // outcome's dispatch flag is the same resync
                            // signal a frame carries. Only a pass that both
                            // progressed and left more work schedules a zero
                            // sleep; a stuck pass returns to the wait.
                            let outcome = context
                                .0
                                .service_backlog_quantum(context.1)
                                .map_err(|error| {
                                    ObserverFatal::lift_loop_error("loop:discovery-pass", error)
                                })?;
                            consumers
                                .scheduling
                                .note_discovery_backlog(outcome.pending && outcome.progressed);
                            (outcome.changed, false)
                        }
                    };
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Discovery, phase_start.elapsed());
                    Ok((plan_changed, paused, context.0.plan()))
                },
                |context| {
                    let end = capture_end(
                        context.0,
                        context.2.as_deref(),
                        interrupted,
                        elapsed,
                        duration,
                    )
                    .map_err(|error| ObserverFatal::new("loop:end-decision", error))?;
                    if end == Some(CaptureEnd::Signal) {
                        context.1.stop_gate().request_stop();
                        observe_capture_cancel(interrupted, &cancellation, ticks, CancellationPhase::Capture);
                    }
                    Ok(end)
                },
                |context, consumers| {
                    *consumers.malformed_records += drain_trace_events(
                        context.1,
                        context.3,
                        consumers.state,
                        consumers.tracker,
                        scope,
                        consumers.tracer.as_deref_mut().expect("trace consumer"),
                        context.8.as_ref(),
                        context.5,
                        context.6,
                        context.7,
                        consumers.scheduling,
                        &mut || {
                            interrupted.interrupted()
                                || duration.is_some_and(|d| clock.elapsed() >= d)
                        },
                        EventsDrainBound::Live,
                    )
                    .map_err(|error| ObserverFatal::new("loop:drain-events", error))?;
                    // Exit transfer after the EVENTS drain: exits the
                    // discovery pass just tapped stamp the current producer
                    // position and retire on the next drain (newly tapped
                    // exits wait one tick; the terminal transfer has no next
                    // drain, so it runs ahead instead). A positions failure
                    // skips the transfer; the drain above already ran.
                    if let Ok(positions) = context.1.event_drain_positions() {
                        transfer_exit_taps(context.0, consumers.tracker, positions.producer);
                    }
                    if !consumers.scheduling.longrun_first_loss_sampled {
                        consumers.scheduling.note_longrun_first_loss(
                            metrics::lost_events(context.1).ok(),
                            context.0.capture_facts().discovery_losses()[0],
                            true,
                        );
                    }
                    Ok((*context.3 == Some(0)).then_some(CaptureEnd::LimitReached))
                },
                |context, consumers| {
                    let phase_start = Instant::now();
                    let outcome = report_trace_loss(
                        context.1,
                        context.4,
                        context.5,
                        context.6,
                        context.7,
                    )
                    .map_err(|error| ObserverFatal::new("loop:trace-loss", error));
                    // Last-good identity sample for the long-run
                    // verdict: the trace loop takes no snapshots, so
                    // the control read stands alone beside the loss
                    // report. Best effort per tick: a failed tick keeps
                    // the last sample, while the loop-end helper records
                    // its own result.
                    if let Ok(control) = metrics::kernel_control(context.1) {
                        consumers.scheduling.sync_identity_health(&control);
                    }
                    consumers
                        .scheduling
                        .add_phase(SchedulingPhase::Maps, phase_start.elapsed());
                    outcome
                },
                |context| {
                    let pinned = context.0.pinned();
                    if pin_gate.should_sweep(pinned.revision(), false) {
                        pinned.check_unchanged().map(|_| ()).map_err(|error| {
                            ObserverFatal::new(
                                "loop:pin-check",
                                anyhow::Error::msg(error),
                            )
                        })
                    } else {
                        Ok(())
                    }
                },
                // The trace-identity wrapper stays anyhow (its engine
                // machinery is observer-side); the typed tick fatal rides
                // through it and the lift below restores it exactly.
            )
            .map_err(anyhow::Error::from)
        })
        .map_err(|error| ObserverFatal::lift_loop_error("loop:trace-tick", error))?;
        let paused = match tick {
            CaptureTick::Continue { paused, snapshot: () } => paused,
            CaptureTick::End(end) => break Ok(end),
        };
        request_profile_recovery_frame(
            &mut last_frame,
            drain,
            engine.take_immediate_exec_recovery_frame()
                | engine.take_learned_frame()
                | engine.take_handles_freed_frame(),
            Instant::now,
        );
        flush_stdout(stdout, &mut stdout_open)
            .map_err(|error| ObserverFatal::new("loop:stdout", error))?;
        if let Some(f) = out_file.as_mut() {
            f.flush()
                .context("flushing trace output file")
                .map_err(|error| ObserverFatal::new("loop:trace-output", error))?;
        }
        if !stdout_open && out_file.is_none() {
            break Ok(CaptureEnd::Error);
        }
        collect_sink_drops(
            stdout,
            &mut scheduling,
            &mut last_sink_note,
            Instant::now(),
        );
        scheduling.note_longrun_tick(ticks, tick_start.elapsed());
        scheduling.maybe_sample_resource_periodic();
        maybe_emit_memory_line(&mut mem_cadence, |elapsed| {
            crate::memory_counters::MemorySnapshot::for_trace(
                elapsed,
                capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
                resolve_capture_ring_bytes(policy, false, ring_bytes),
                None,
                &tracer_memory_lens(&tracer),
            )
        });
        // Stage the discovery ring on every tick: discovery is applied once
        // per drain interval, and a busy host overflows the ring in between
        // (RB-2). Rounds drain the ring to empty-or-allowance in pinned
        // quanta, so one tick absorbs a burst instead of one ninth of the
        // ring. Staging applies nothing. The quanta and the readiness
        // poll share one allowance with what the Engine still holds (H5).
        // The session enforces the shared allowance structurally from
        // the same Engine-held count the quanta were sized from.
        drain_discovery_rounds(session, engine.discovery_held_len())
            .map_err(|error| ObserverFatal::new("loop:drain-rounds", error))?;
        wait_until_ready(
            &session.readiness_fds_with_held(engine.discovery_held_len()),
            ready_sleep_duration(
                paused,
                scheduling.last_drain_had_backlog() || scheduling.last_discovery_backlog(),
                drain.saturating_sub(last_frame.elapsed()),
            ),
        );
    }
    })();
            // First stop observation: request the stop immediately (before child
            // waits, drains and snapshots) and emit the existing stop marker as
            // the acknowledgement, adjacent to the request.
            let stop_started = Instant::now();
            session.stop_gate().request_stop();
            observe_capture_cancel(
                interrupted,
                &cancellation,
                ticks,
                if matches!(loop_result, Ok(CaptureEnd::Signal)) {
                    CancellationPhase::Capture
                } else {
                    CancellationPhase::Finalization
                },
            );
            let poll_terminal_cancellation = || {
                observe_capture_cancel(
                    interrupted,
                    &cancellation,
                    ticks,
                    CancellationPhase::Finalization,
                );
            };
            // The loop ended: no run member is stopped past it (the identity
            // stop and quiesce below run no stop service).
            if let Some(owned) = owned.as_deref_mut() {
                owned.end_member_stops(engine);
            }
            let mut terminal = None;
            begin_trace_identity_stop(
                engine,
                session,
                &mut identities,
                &mut terminal,
                STOP_QUIESCE_BUDGET.saturating_sub(stop_started.elapsed()),
            );
            if matches!(loop_result, Ok(CaptureEnd::TargetExit)) {
                // Owned runs name the child's status instead of this marker.
                if owned.is_none() {
                    let _ = crate::sink::try_stderr_line(&target_exit_marker());
                }
                if let Some(line) =
                    target_exit_cleanup_pending_line(engine.expected_target_exit_tripped())
                {
                    let _ = crate::sink::try_stderr_line(&line);
                }
            }

            // Authoritative loop-end stamp (T2, G-14): one clock read beside the
            // loss sampling, with the loop's real ending.
            let loop_end_ns = crate::attach::monotonic_ns();
            // F3: watches close at the first effective STOP, not at this later
            // loop-end sample (which follows the identity stop).
            let watch_stop_ns = prearm_stop_ns(session.stop_gate().first_stop(), loop_end_ns);
            let loop_end_reason = match &loop_result {
                Ok(end) => end.reason_label(),
                Err(_) => render::LOOP_END_ERROR,
            };
            let loop_event_loss = metrics::lost_events(session).ok();
            note_session_ring_reading(engine, session);
            scheduling.note_loop_end(
                loop_event_loss.unwrap_or(0),
                loop_end_discovery_loss(
                    session
                        .counter_snapshot()
                        .map(|snapshot| snapshot.ring_loss),
                    engine.capture_facts().discovery_losses()[0],
                ),
                loop_end_ns,
                loop_end_reason,
            );
            scheduling.sample_resource(crate::timing::ResourcePoint::End);
            // Final identity/newcomer sync for the long-run verdict, as on
            // the profile path: the independent control read refreshes the
            // last-good per-tick sample without the evidence cells. The result
            // always lands: a failed read marks the tail unread so a prior
            // healthy sample cannot yield clean, and a run that never sampled
            // identity health reports it unknown.
            scheduling.sync_identity_health_result(metrics::kernel_control(session));
            scheduling.sync_newcomer_stats(engine, crate::attach::monotonic_ns());
            // Findings always warn; a clean or unavailable detector is diagnostics.
            // Measured ring loss always warns too: produced/consumed/dropped are
            // never silent.
            let ring_accounts = engine.capture_facts().ring_readings().accounts();
            if capture_diagnostics_on()
                || scheduling.longrun_has_findings(loop_event_loss.is_some())
                || ring_accounts.has_loss()
            {
                let _ = crate::sink::try_stderr_line(
                    &scheduling.longrun_line(loop_event_loss.is_some()),
                );
                if let Some(line) = crate::ring_accounting::loop_end_line(&ring_accounts) {
                    let _ = crate::sink::try_stderr_line(&line);
                }
            }
            // The table's end-of-capture census: diagnostics only, never on
            // the findings path above.
            if capture_diagnostics_on() {
                let _ = crate::sink::try_stderr_line(&format!(
                    "p11scope: capture end: {}",
                    engine.handle_table().diagnostic_line()
                ));
            }
            // Poll for quiescence (owner budget), servicing the drains between
            // polls without admitting producers. Discovery records stage here and
            // apply after the poll; EVENTS reduce in place. Every failure below
            // settles like a capture-loop failure (owned settlement with the
            // loop's real end, then detach): a bare `?` here would skip both and
            // SIGKILL a child `--duration` should hand back alive.
            let quiesce_outcome = match (|| -> Result<QuiesceOutcome> {
                poll_terminal_cancellation();
                let mut service_error: Option<anyhow::Error> = None;
                // Items the ticks staged left the ring first: they lead the batch.
                let (mut staged_records, mut staged_malformed) =
                    split_staged_discovery(session.take_staged_discovery());
                // Quiescence staging shares one allowance with what the Engine still
                // holds (H5); the first record past the cap stays unread and later
                // polls stop draining discovery.
                let quiesce_cap = crate::discovery::engine::DISCOVERY_HELD_CAP
                    .saturating_sub(engine.discovery_held_len());
                let mut quiesce_overflow = false;
                let stop_state = session.quiesce_terminal(
                    STOP_QUIESCE_BUDGET,
                    Some(|events_drain: &mut crate::events::OwnedDrain| {
                        poll_terminal_cancellation();
                        if service_error.is_some() {
                            return;
                        }
                        stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
                        let phase_start = Instant::now();
                        match drain_trace_events_from_with_identities(
                            events_drain,
                            (
                                &mut remaining,
                                &mut state,
                                &mut process_tracker,
                                scope,
                                &mut tracer,
                            ),
                            identities.as_ref(),
                            #[cfg(feature = "h6-reexec-diagnostic")]
                            reexec_diagnostic.as_ref(),
                            (&mut *(stdout), &mut stdout_open, &mut *(out_file)),
                            Some(crate::events::LIVE_POLL_QUANTUM),
                        ) {
                            Ok((malformed, _)) => {
                                malformed_records += malformed;
                            }
                            Err(error) => service_error = Some(error),
                        }
                        scheduling.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
                        collect_sink_drops(stdout, &mut scheduling, &mut None, Instant::now());
                    }),
                    |discovery_drain: &mut crate::events::OwnedDiscoveryDrain| {
                        poll_terminal_cancellation();
                        if quiesce_overflow {
                            return;
                        }
                        stage_quiesced_discovery_items(
                            &mut *discovery_drain,
                            |drain| drain.dequeue(),
                            |drain| {
                                let positions = crate::events::discovery_drain_positions(drain);
                                positions.producer == positions.consumer
                            },
                            &mut staged_records,
                            &mut staged_malformed,
                            quiesce_cap,
                            &mut quiesce_overflow,
                        );
                    },
                    Instant::now,
                )?;
                poll_terminal_cancellation();
                if let Some(error) = service_error {
                    return Err(error);
                }
                let quiesced = match stop_state {
                    StopState::Quiesced { .. } => Some(TerminalQuiescence {
                        events_q: session.event_drain_positions()?.producer,
                        discovery_q: session.discovery_positions()?.producer,
                    }),
                    StopState::QuiescenceUnproven { waited } => {
                        report_quiescence_unproven(waited, session.stop_gate().in_flight());
                        None
                    }
                    StopState::Running | StopState::StopRequested => None,
                };
                let stop_quiescence = stop_quiescence_for(stop_state);
                if quiesce_overflow {
                    engine.note_quiesced_discovery_overflow();
                }
                poll_terminal_cancellation();
                let discovery_result =
                    engine.apply_quiesced_discovery(session, staged_records, staged_malformed);
                poll_terminal_cancellation();
                if discovery_result? {
                    let plan = engine.plan();
                    state.sync_plan(plan);
                    tracer.sync_plan(plan);
                }
                service_trace_identity_terminal(engine, session, &mut identities, &mut terminal);
                Ok((quiesced, stop_quiescence))
            })() {
                Ok(outcome) => outcome,
                Err(error) => {
                    poll_terminal_cancellation();
                    let mut settle_context = (&mut *engine, &mut *session, &mut owned);
                    return Err(finish_quiesce_error(
                        error,
                        loop_result,
                        &mut settle_context,
                        |context| context.0.note_capture_loop_failure(),
                        |context, end| match context.2.as_deref_mut() {
                            Some(owned) => {
                                let settled = owned.finish(context.0, context.1, end, interrupted);
                                // A quiesce failure never reaches the terminal
                                // print: name a handed-back survivor here.
                                emit_stored_handoff_note(owned);
                                settled
                            }
                            None => Ok(()),
                        },
                        // Trace `-o` is a live stream, not a sealed report:
                        // quiesce-error publication stays profile-only until a
                        // trace abandon contract asks for its own terminal line.
                        // A degraded stdout still joins the union, like every
                        // other terminal, so the run names it and exits nonzero.
                        |_| combine_deferred_failure(Ok(()), stdout_error.take()),
                        |context| {
                            let result = context.1.detach_producers_driven(
                                || {
                                    poll_terminal_cancellation();
                                    interrupted.second_sigint_seen()
                                },
                                terminal_diagnostics().as_mut(),
                            );
                            poll_terminal_cancellation();
                            result
                        },
                    ));
                }
            };
            let (quiesced, stop_quiescence) = quiesce_outcome;
            let mut finish_context = (&mut *engine, &mut *session, &mut owned);
            let trace_outcome = finish_capture_with(
                &mut finish_context,
                loop_result,
                |context| context.0.note_capture_loop_failure(),
                |context, result| {
                    poll_terminal_cancellation();
                    finish_capture_loop(
                        result,
                        context.0,
                        context.1,
                        context.2.as_deref_mut(),
                        interrupted,
                    )
                },
                |context| {
                    poll_terminal_cancellation();
                    let result = context.1.detach_producers_driven(
                        || {
                            poll_terminal_cancellation();
                            interrupted.second_sigint_seen()
                        },
                        terminal_diagnostics().as_mut(),
                    );
                    poll_terminal_cancellation();
                    result
                },
                |context, end, _detached| {
                    poll_terminal_cancellation();
                    let mut terminal_context = (
                        &mut *context.0,
                        &mut *context.1,
                        &mut *context.2,
                        &mut remaining,
                        &mut last_reported_loss,
                        &mut *stdout,
                        &mut stdout_open,
                        &mut *out_file,
                        &mut identities,
                    );
                    let mut consumers = CaptureConsumers {
                        state: &mut state,
                        tracker: &mut process_tracker,
                        tracer: Some(&mut tracer),
                        malformed_records: &mut malformed_records,
                        scheduling: &mut scheduling,
                        stop_quiescence,
                    };
                    let sealed = drain_capture_terminal_with(
                        &mut terminal_context,
                        &mut consumers,
                        quiesced,
                        terminal_diagnostics().as_mut(),
                        |context: &mut TraceTickContext<'_, '_, '_, '_, '_, '_, '_, '_, '_, '_>,
                         consumers: &mut CaptureConsumers<'_>,
                         quiesced| {
                            poll_terminal_cancellation();
                            let phase_start = Instant::now();
                            let mut post_q_discovery = false;
                            let mut terminal_gap_due = false;
                            let outcome = match match quiesced {
                                Some(q) => seal_terminal_discovery_or_gap(
                                    || terminal_gap_due = true,
                                    || {
                                        context.0.drain_discovery_terminal_to_position(
                                            context.1,
                                            q.discovery_q,
                                            &mut post_q_discovery,
                                        )
                                    },
                                ),
                                None => seal_terminal_discovery_or_gap(
                                    || terminal_gap_due = true,
                                    || context.0.drain_discovery_terminal(context.1),
                                ),
                            } {
                                Ok(changed) => {
                                    if terminal_gap_due {
                                        context.0.note_terminal_discovery_failure();
                                    }
                                    (changed, None)
                                }
                                // One sequence: a typed fatal is named, the plan is
                                // conservatively marked changed (earlier quanta may
                                // already have committed), and the same accounting
                                // below runs before the outcome (fatal included)
                                // returns. A non-fatal error still stops the
                                // terminal.
                                Err(error) => {
                                    let fatal = error.downcast::<ObserverFatal>()?;
                                    let fatal = terminal_discovery_fatal_after_gap(
                                        context.0,
                                        terminal_gap_due,
                                        fatal,
                                    );
                                    (true, Some(fatal))
                                }
                            };
                            let (plan_changed, fatal) = outcome;
                            note_post_q_record(
                                &mut consumers.stop_quiescence.post_q_discovery,
                                "DISCOVERY",
                                post_q_discovery,
                            );
                            consumers
                                .scheduling
                                .add_phase(SchedulingPhase::Discovery, phase_start.elapsed());
                            consumers.scheduling.add_phase(
                                SchedulingPhase::DiscoveryTerminal,
                                phase_start.elapsed(),
                            );
                            // Trace identity servicing runs on the fatal path too:
                            // it only touches engine/session/identity state, never
                            // the discovery result, so skipping it would lose
                            // identity evidence the terminal still owes.
                            service_trace_identity_terminal(
                                context.0,
                                context.1,
                                context.8,
                                &mut terminal,
                            );
                            Ok(TerminalDiscoveryOutcome {
                                plan_changed,
                                plan: context.0.plan(),
                                fatal,
                            })
                        },
                        |context, consumers| {
                            poll_terminal_cancellation();
                            context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
                            let mut root_write_error = None;
                            let root_result = drain_original_root_events(
                                context.1,
                                context.2.as_deref_mut(),
                                interrupted,
                                |domain, event| {
                                    reduce_trace_event_with_identities(
                                        domain,
                                        (
                                            &mut *(context.3),
                                            &mut *(consumers.state),
                                            &mut *(consumers.tracker),
                                            scope,
                                            &mut *(consumers
                                                .tracer
                                                .as_deref_mut()
                                                .expect("trace consumer")),
                                        ),
                                        context.8.as_ref(),
                                        #[cfg(feature = "h6-reexec-diagnostic")]
                                        reexec_diagnostic.as_ref(),
                                        (&mut *(context.5), &mut *(context.6), &mut *(context.7)),
                                        &mut root_write_error,
                                        event,
                                    )
                                },
                            );
                            collect_sink_drops(
                                context.5,
                                consumers.scheduling,
                                &mut None,
                                Instant::now(),
                            );
                            (root_result, root_write_error)
                        },
                        |context| context.0.note_terminal_original_root_drain_failure(),
                        |context, consumers| {
                            poll_terminal_cancellation();
                            context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
                            let mut post_q_record = false;
                            // Terminal exit transfer ahead of the terminal EVENTS
                            // drain: exits the terminal discovery drain tapped stamp
                            // the current producer position, and the terminal drain
                            // below retires what is due (there is no next drain, so
                            // this one cannot wait a tick).
                            if let Ok(positions) = context.1.event_drain_positions() {
                                transfer_exit_taps(
                                    context.0,
                                    consumers.tracker,
                                    positions.producer,
                                );
                            }
                            *consumers.malformed_records += drain_trace_events(
                                context.1,
                                context.3,
                                consumers.state,
                                consumers.tracker,
                                scope,
                                consumers.tracer.as_deref_mut().expect("trace consumer"),
                                context.8.as_ref(),
                                context.5,
                                context.6,
                                context.7,
                                consumers.scheduling,
                                &mut || false,
                                match quiesced {
                                    Some(q) => EventsDrainBound::Quiesced {
                                        events_q: q.events_q,
                                        post_q_record: &mut post_q_record,
                                    },
                                    None => EventsDrainBound::Terminal,
                                },
                            )?;
                            note_post_q_record(
                                &mut consumers.stop_quiescence.post_q_events,
                                "EVENTS",
                                post_q_record,
                            );
                            // End-of-run reap: transfer+retire until nothing is
                            // due — one budget would strand the rest with no
                            // later drain to carry them.
                            terminal_exit_reap(
                                context.0,
                                context.1,
                                consumers.state,
                                consumers.tracker,
                            );
                            collect_sink_drops(
                                context.5,
                                consumers.scheduling,
                                &mut None,
                                Instant::now(),
                            );
                            Ok(())
                        },
                        |context| context.0.note_terminal_events_drain_failure(),
                        |context, consumers| {
                            poll_terminal_cancellation();
                            context.5.begin_tick(crate::sink::SINK_TICK_BUDGET);
                            let identity_check = context.0.pinned().check_unchanged();
                            let pinned_before_error = terminal_identity_or_gap(
                                || context.0.note_terminal_identity_check_failed(),
                                identity_check,
                            )
                            .err();
                            // A failed terminal loss report degrades like the
                            // reads below: unknown loss accounting with a named
                            // gap, never an early return that would suppress the
                            // terminal EVIDENCE (data-always).
                            let loss_error = match report_trace_loss(
                                context.1, context.4, context.5, context.6, context.7,
                            ) {
                                Ok(()) => None,
                                Err(error) => {
                                    emit_capture_diagnostic(&format!(
                                        "p11scope: terminal trace-loss report failed; sealing the trace report with unknown loss accounting: {}",
                                        crate::render::escape_controls(&format!("{error:#}")),
                                    ));
                                    Some(error)
                                }
                            };
                            let maps_start = Instant::now();
                            // A failed aggregate read seals with unknown counts
                            // (empty reports) and a named gap instead of suppressing
                            // the terminal EVIDENCE; the per-call lines the tracer
                            // already streamed stay exact.
                            let empty_reports: Vec<metrics::SlotReport> = Vec::new();
                            let (reports, reports_error) = seal_terminal_or_last_good(
                        Some(&empty_reports),
                        metrics::read(context.1, context.0.plan()),
                        |error| {
                            emit_capture_diagnostic(&format!(
                                "p11scope: terminal reports read failed; sealing the trace report with unknown aggregate counts: {}",
                                crate::render::escape_controls(&format!("{error:#}")),
                            ));
                        },
                    )
                    .expect("a synthetic empty fallback always seals");
                            consumers
                                .scheduling
                                .add_phase(SchedulingPhase::Maps, maps_start.elapsed());
                            let identity_recheck = context.0.pinned().check_unchanged();
                            // A revalidation failure files the gap once and fails
                            // closed (the latched flag keeps the report non-clean);
                            // the check itself re-reads the current pins rather
                            // than short-circuiting on that flag.
                            let pinned_after_error = if pinned_before_error.is_none() {
                                terminal_identity_or_gap(
                                    || context.0.note_terminal_identity_check_failed(),
                                    identity_recheck,
                                )
                                .err()
                            } else {
                                None
                            };
                            // Terminal observation health is sampled beside the
                            // reports, before the watches close on it. This feeds
                            // watch health only; the publication sample stays after
                            // `settle_terminal_drain` (trace terminal-order contract).
                            // A failed read seals from a default (unknown health) with
                            // a gap instead of discarding the sealed reports.
                            let default_watch = metrics::KernelEvidence::default();
                            let (watch_kernel, watch_error) = seal_terminal_or_last_good(
                        Some(&default_watch),
                        prearm_terminal_kernel(context.1),
                        |error| {
                            emit_capture_diagnostic(&format!(
                                "p11scope: terminal watch-kernel read failed; sealing the trace report with unknown watch health: {}",
                                crate::render::escape_controls(&format!("{error:#}")),
                            ));
                        },
                    )
                    .expect("a synthetic default fallback always seals");
                            let (prearm_hold, prearm_owned_run, prearm_release_ns) =
                                owned_prearm_hold(context.2.as_deref());
                            finish_prearm_terminal(
                                context.0,
                                &*context.1,
                                context.1.attach_failures(),
                                end,
                                &reports,
                                &watch_kernel,
                                *consumers.malformed_records,
                                watch_stop_ns,
                                prearm_hold,
                                prearm_owned_run,
                                prearm_release_ns,
                            );
                            let settle_start = crate::attach::monotonic_ns();
                            context.0.settle_terminal_drain();
                            consumers.scheduling.span_stage(
                                crate::timing::StageKind::Cleanup,
                                "settle_terminal_drain",
                                settle_start,
                                crate::attach::monotonic_ns(),
                            );
                            let trace_truncated =
                                end == CaptureEnd::LimitReached || *context.3 == Some(0);
                            let maps_start = Instant::now();
                            // A failed kernel-evidence read seals with unknown
                            // evidence (defaulted) and a named gap, like the reports
                            // above.
                            let default_kernel = metrics::KernelEvidence::default();
                            let (terminal_kernel, kernel_error) = seal_terminal_or_last_good(
                        Some(&default_kernel),
                        metrics::kernel_evidence(context.1),
                        |error| {
                            emit_capture_diagnostic(&format!(
                                "p11scope: terminal kernel-evidence read failed; sealing the trace report with unknown kernel evidence: {}",
                                crate::render::escape_controls(&format!("{error:#}")),
                            ));
                        },
                    )
                    .expect("a synthetic default fallback always seals");
                            consumers
                                .scheduling
                                .add_phase(SchedulingPhase::Maps, maps_start.elapsed());
                            consumers.scheduling.note_terminal(
                                terminal_kernel.ring_loss,
                                context.0.capture_facts().discovery_losses()[0],
                            );
                            // Pre-publication detach work only: the terminal
                            // callback publishes before the producers detach, so
                            // this reads 0 in every Detailed report and the
                            // post-publication teardown stays explicitly unmeasured.
                            consumers.scheduling.add_phase(
                                SchedulingPhase::Detach,
                                Duration::from_millis(context.1.detach_wall_ms()),
                            );
                            // Flush every pre-terminal byte BEFORE snapshotting, so
                            // the terminal records account all drops so far (F3:
                            // snapshotting first stranded the terminal flush's drops
                            // outside the emitted EVIDENCE).
                            flush_stdout(context.5, context.6)?;
                            collect_sink_drops(
                                context.5,
                                consumers.scheduling,
                                &mut None,
                                Instant::now(),
                            );
                            consumers.scheduling.sync_discovery_deferrals(context.0);
                            consumers.scheduling.sync_engine_stages(context.0);
                            consumers
                                .scheduling
                                .sync_newcomer_stats(context.0, crate::attach::monotonic_ns());
                            consumers.scheduling.sync_tail_stats(context.0);
                            // The reap below never drains a ring, so the terminal ring
                            // reading stays contemporaneous ahead of it, and the reap keeps
                            // sitting immediately before the seal.
                            let ring_outcome = note_terminal_ring_reading(context.0, &*context.1);
                            // A staged child that already exited is reaped before the seal,
                            // so the sealed disposition and the process exit agree on its
                            // natural status; a live child stays staged for the outer commit.
                            if let Some(owned) = context.2.as_deref_mut() {
                                reap_exited_staged_handoff_before_seal(
                                    &mut owned.pending_handoff,
                                    &mut owned.handoff_note,
                                    &mut owned.exit_code,
                                    &mut owned.still_running,
                                );
                            }
                            // The frozen consumer map pins the single-line coordinator
                            // projections below; keep them byte-stable for the marker.
                            #[rustfmt::skip]
                    let mut evidence =
                        evidence_for(
                            context.0,
                            context.0.capture_facts(),
                            context.1.attached_probes(),
                            context.1.dynamic_per_offset_attached(),
                            context.1.static_multi_attached()
                                || context.1.dynamic_multi_attached(),
                            context.1.attach_backend_evidence(),
                            context.1.object_capture_evidence(),
                            context.1.attach_failures(),
                            &reports,
                            terminal_kernel,
                            consumers.tracker.evidence(),
                            *consumers.malformed_records,
                            consumers.state,
                            context.0.pinned().provider_changed(),
                            true,
                            context.2.as_deref().map_or_else(Default::default, |owned| owned.coordinator.counters()),
                            context.2.as_deref().map_or(0, |owned| owned.coordinator.engine_incomplete_retirements()),
                            context.2.as_deref().and_then(|owned| owned.coordinator.refusal()),
                            context.2.as_deref().and_then(|owned| {
                                if owned.settlement_unknown {
                                    None
                                } else {
                                    Some(owned.still_running)
                                }
                            }),
                            capture_tracking_degraded,
                            consumers
                                .scheduling
                                .snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64),
                            uretprobe_override.clone(),
                            context.2.as_deref().and_then(|owned| {
                                if owned.settlement_unknown {
                                    None
                                } else {
                                    owned.still_running.then_some(owned.pid)
                                }
                            }),
                            None,
                            context.1.unpublished_mechanisms(),
                        );
                            // An unsettled child, failed terminal reads (sealed
                            // with unknown counts/evidence above), a failed loss
                            // report, and failed pinned/watch reads each force
                            // PARTIAL via the `skipped` cause, like the profile
                            // terminal.
                            let settlement_unknown = context
                                .2
                                .as_deref()
                                .is_some_and(|owned| owned.settlement_unknown);
                            if settlement_unknown {
                                evidence.skipped.push(crate::render::SkippedOut {
                                    name: "discovery subject".into(),
                                    reason: "discovery unavailable".into(),
                                });
                                evidence.run_tree_handed_back =
                                    Some(context.0.run_tree_handed_back());
                            }
                            if reports_error.is_some() || kernel_error.is_some() {
                                evidence.skipped.push(crate::render::SkippedOut {
                                    name: "discovery subject".into(),
                                    reason: "discovery unavailable".into(),
                                });
                            }
                            // A failed identity revalidation is already filed by the
                            // latch through the engine gap; the watch read and the
                            // loss report file here.
                            if watch_error.is_some() || loss_error.is_some() {
                                evidence.skipped.push(crate::render::SkippedOut {
                                    name: "discovery subject".into(),
                                    reason: "discovery unavailable".into(),
                                });
                            }
                            apply_terminal_ring_outcome(&mut evidence, ring_outcome);
                            // Trace without `-o` writes its data to stdout, so only
                            // there are slow-sink drops lost data (review F-4).
                            evidence.stdout_data_sink = context.7.is_none();
                            // DR-RETRO-C6-1: a capped trace printed no line for the
                            // events drained after the cap, so truncation is an
                            // observation cause even behind a proven drain.
                            evidence.trace_truncated = trace_truncated;
                            evidence.apply_stop_quiescence(consumers.stop_quiescence);
                            evidence.settle_terminal(true);
                            // Every seal failure is kept for the nonzero exit below;
                            // the publication combines with it instead of dropping it.
                            let snapshot_error = match (reports_error, kernel_error) {
                                (None, None) => None,
                                (Some(error), None) | (None, Some(error)) => Some(error),
                                (Some(reports), Some(kernel)) => {
                                    Some(also_failed(reports, kernel, "terminal snapshot"))
                                }
                            };
                            let pinned_error = match (pinned_before_error, pinned_after_error) {
                                (None, None) => None,
                                (Some(error), None) | (None, Some(error)) => Some(error),
                                (Some(before), Some(after)) => {
                                    Some(also_failed(before, after, "terminal pinned check"))
                                }
                            };
                            let snapshot_error = snapshot_error.map(|error| {
                                error.context(
                            "terminal snapshot failed; trace report sealed with unknown counts",
                        )
                            });
                            let watch_error = watch_error.map(|error| {
                        error.context(
                            "terminal watch-kernel read failed; trace report sealed with unknown watch health",
                        )
                    });
                            let loss_error = loss_error.map(|error| {
                        error.context(
                            "terminal trace-loss report failed; trace report sealed with unknown loss accounting",
                        )
                    });
                            let mut terminal_error = combine_terminal_errors([
                                snapshot_error,
                                pinned_error,
                                watch_error,
                                loss_error,
                            ]);
                            if *consumers.malformed_records > 0 {
                                let _ = crate::sink::try_stderr_line(&format!(
                                    "p11scope: {} malformed ring-buffer records discarded this capture",
                                    *consumers.malformed_records
                                ));
                            }
                            emit_trace_terminal_accounted(
                                &mut evidence,
                                policy,
                                trace_limit,
                                max_events.is_some(),
                                &reports,
                                consumers.tracer.as_deref().expect("trace consumer"),
                                consumers.scheduling,
                                context.5,
                                context.6,
                                context.7,
                                stdout_is_file,
                                crate::cli::text_verbosity(),
                            )
                            .map_err(|error| {
                                terminal_publication_error(terminal_error.take(), error)
                            })?;
                            crate::attach::reexec_diagnostic::terminal!(context.1, |diag| {
                                let gap = context.1.physical_gap_summary();
                                diag.finish(
                                    crate::attach::reexec_diagnostic::canary_counts(&reports),
                                    consumers
                                        .tracer
                                        .as_deref()
                                        .expect("trace consumer")
                                        .raw_calls(),
                                    [
                                        evidence.scheduling.sink_dropped_bytes,
                                        evidence.scheduling.sink_timeouts,
                                        evidence.scheduling.sink_stall_ms,
                                        u64::from(*context.6),
                                    ],
                                    [
                                        Some(gap.episodes),
                                        Some(u64::from(gap.open)),
                                        Some(u64::from(gap.unknown)),
                                        gap.max_gap_ns.map(|n| n / 1_000_000),
                                    ],
                                );
                            });
                            let summaries = timing_summary_lines(&evidence.scheduling);
                            poll_terminal_cancellation();
                            emit_timing_summaries(&evidence.scheduling, &summaries);
                            emit_pidcache_stats(context.0);
                            if let Some(error) = terminal_error {
                                return Err(error);
                            }
                            Ok(evidence)
                        },
                    );
                    combine_deferred_failure(sealed, stdout_error.take())
                },
            );
            // A0 end-of-capture line: `-v` stderr only. The trace path seals
            // no `Value` tree, so R5 stays N/A; R11 rides the live tracer.
            // Minor 3: the floor ring row honours `--ring-bytes` like profile.
            if capture_diagnostics_on() {
                crate::memory_counters::emit_line(
                    &crate::memory_counters::MemorySnapshot::for_trace(
                        clock.elapsed().as_secs(),
                        capture_memory_lens(engine, &state, &process_tracker, mem_baseline_rss_kb),
                        resolve_capture_ring_bytes(policy, false, ring_bytes),
                        None,
                        &tracer_memory_lens(&tracer),
                    ),
                );
            }
            trace_outcome
        },
    )
}

fn terminal_trace_count_line(reports: &[metrics::SlotReport], tracer: &trace::Tracer) -> String {
    trace::count_evidence_line(reports, tracer.raw_calls())
}

fn emit_trace_terminal<W: Write>(
    reports: &[metrics::SlotReport],
    tracer: &trace::Tracer,
    evidence_line: &str,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<()> {
    emit_trace_line(
        &terminal_trace_count_line(reports, tracer),
        stdout,
        stdout_open,
        out_file,
    )?;
    emit_trace_line(evidence_line, stdout, stdout_open, out_file)
}

/// Byte-exact terminal sink total: the `-o` file's EVIDENCE record must
/// report exactly the bytes the file holds that stdout lacks. That is the
/// counted sink drops, plus the file/stdout EVIDENCE-record length delta
/// (the two records can differ by the terminal flush's own drops, which
/// shifts the digit width at a decimal boundary). `file_line_len` renders
/// the file record's length for a candidate total; the iteration only ever
/// grows (record length never shrinks as the total grows) within a range
/// bounded by the digit width, so it settles in a couple of rounds.
fn resolve_terminal_sink_total(
    counted: u64,
    stdout_line_len: usize,
    mut file_line_len: impl FnMut(u64) -> usize,
) -> u64 {
    let mut total = counted;
    for _ in 0..64 {
        let file_len = file_line_len(total);
        let next = counted.saturating_add((file_len as u64).saturating_sub(stdout_line_len as u64));
        if next == total {
            break;
        }
        total = next;
    }
    total
}

/// Terminal trace records with byte-exact sink accounting (F3). The
/// evidence snapshot the caller took already counts every pre-terminal
/// drop (the terminal closure flushes before snapshotting); this emits
/// the terminal records, flushes them, and finalizes the `-o` file's
/// EVIDENCE record AFTER that flush, so it accounts the terminal drops
/// too. The stdout copy keeps the pre-flush count — stdout under loss is
/// best-effort, and a record cannot report its own delivery fate — while
/// the file copy resolves the exact file/stdout byte difference. Without
/// drops both copies report identical drop counts.
#[allow(clippy::too_many_arguments)]
fn emit_trace_terminal_accounted<W: Write + FinishReportStream>(
    evidence: &mut render::Evidence,
    policy: CapturePolicy,
    trace_limit: u64,
    trace_limit_explicit: bool,
    reports: &[metrics::SlotReport],
    tracer: &trace::Tracer,
    scheduling: &mut SchedulingAccumulator,
    stdout: &mut crate::sink::SinkWriter<crate::sink::StdoutInner>,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    stdout_is_file: bool,
    verbosity: crate::cli::TextVerbosity,
) -> Result<()> {
    if evidence.trace_truncated {
        emit_trace_line(
            &trace::truncated_line(trace_limit, trace_limit_explicit),
            stdout,
            stdout_open,
            out_file,
        )?;
    }
    // The stdout terminal records (COUNT plus, under -v or -o -, the
    // pre-flush EVIDENCE copy) go through the shared terminal emitter,
    // best-effort under loss; the file receives COUNT now and its
    // finalized EVIDENCE record after the terminal flush below. Default
    // stdout stays concise: the multi-kilobyte EVIDENCE blob rides the
    // `-o` file (and `-v` stdout), never default stdout — except `-o -`,
    // where stdout IS the file.
    let verbose = verbosity == crate::cli::TextVerbosity::Verbose;
    let emit_evidence = verbose || stdout_is_file;
    let stdout_line = emit_evidence.then(|| {
        trace::evidence_line_with_caller_overflow(evidence, policy, tracer.caller_reasons())
    });
    // Trailing newline included: a withheld line contributes zero bytes,
    // so the file record below counts the whole line as stdout-missing.
    let stdout_line_len = stdout_line.as_ref().map_or(0, |line| line.len() + 1);
    match stdout_line.as_deref() {
        Some(line) => emit_trace_terminal(
            reports,
            tracer,
            line,
            stdout,
            stdout_open,
            &mut None::<std::io::Sink>,
        )?,
        None => emit_trace_line(
            &terminal_trace_count_line(reports, tracer),
            stdout,
            stdout_open,
            &mut None::<std::io::Sink>,
        )?,
    }
    {
        let mut discard = std::io::sink();
        let mut discard_open = true;
        emit_trace_line(
            &terminal_trace_count_line(reports, tracer),
            &mut discard,
            &mut discard_open,
            out_file,
        )?;
    }
    // Fresh budget for the terminal records: the pre-terminal flush may
    // have spent the tick's. Bounded like every flush (and prompt under
    // cancellation), so the records still get a delivery chance.
    stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
    flush_stdout(stdout, stdout_open)?;
    collect_sink_drops(stdout, scheduling, &mut None, Instant::now());
    // Refresh from the accumulator — the profile terminal does the same.
    evidence.scheduling = scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    // F-4: the terminal flush's own drops landed after the verdict. Judge the
    // record and the returned evidence on the final data accounting. With `-o`
    // stdout is display only, so this never changes the file record's
    // length and the byte-exact total below stays exact. The verdict judges
    // the data bytes only: the human tail below is display, and its drops
    // must never gate PARTIAL.
    evidence.settle_terminal(true);
    // The human tail, after the machine records: totals, one coverage
    // line, and the `-v` hint in default text. Its stdout copy flushes
    // with the terminal bytes so the file record's total below stays
    // byte-exact; its file copy lands after the file EVIDENCE so COUNT
    // still immediately precedes EVIDENCE there.
    let sum = |field: fn(&metrics::SlotReport) -> u64| {
        reports
            .iter()
            .fold(0u64, |total, row| total.saturating_add(field(row)))
    };
    let tail = trace::terminal_summary(
        sum(|row| row.calls),
        sum(|row| row.errors),
        sum(|row| row.in_flight),
        evidence,
        verbosity,
        tracer.caller_reasons(),
    );
    for line in &tail {
        emit_trace_line(line, stdout, stdout_open, &mut None::<std::io::Sink>)?;
    }
    stdout.begin_tick(crate::sink::SINK_TICK_BUDGET);
    flush_stdout(stdout, stdout_open)?;
    collect_sink_drops(stdout, scheduling, &mut None, Instant::now());
    // Refresh again — now including the tail's own drops — then resolve
    // the file record's exact total: counted drops plus any file/stdout
    // record-length delta from the terminal flushes' own drops.
    evidence.scheduling = scheduling.snapshot(crate::events::TERMINAL_DRAIN_BOUND as u64);
    let counted = evidence.scheduling.sink_dropped_bytes;
    let total = resolve_terminal_sink_total(counted, stdout_line_len, |candidate| {
        evidence.scheduling.sink_dropped_bytes = candidate;
        trace::evidence_line_with_caller_overflow(evidence, policy, tracer.caller_reasons()).len()
            + 1
    });
    evidence.scheduling.sink_dropped_bytes = total;
    if let Some(file) = out_file.as_mut() {
        writeln!(
            file,
            "{}",
            trace::evidence_line_with_caller_overflow(evidence, policy, tracer.caller_reasons())
        )
        .context("writing trace output file")?;
        file.flush().context("flushing trace output file")?;
    }
    {
        let mut discard = std::io::sink();
        let mut discard_open = true;
        for line in &tail {
            emit_trace_line(line, &mut discard, &mut discard_open, out_file)?;
        }
    }
    // The stream ends here: an explicit checked finish, so a final
    // tail failure saves through the typed routine instead of dying
    // silently in the destructor. Covers both terminal callers.
    if let Some(file) = out_file.as_mut() {
        file.finish().context("finishing trace output file")?;
    }
    Ok(())
}

/// F-4: the final frame's flush and the last sink accounting land after the
/// verdict the frame showed. The published document is judged on that final
/// snapshot, never on the frame's: set it, then re-derive and seal. A
/// profile/metrics stdout carries display frames only, so its drops are
/// stated there but never gate (`Evidence::stdout_data_sink`).
fn settle_terminal_scheduling(
    ev: &mut render::Evidence,
    scheduling: render::SchedulingEvidence,
    include_selection: bool,
) {
    ev.scheduling = scheduling;
    ev.settle_terminal(include_selection);
}

/// Prints (and, if given, appends to the `-o` file) every rendered line.
fn emit_trace_line<W: Write>(
    line: &str,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<()> {
    write_stdout(stdout, stdout_open, format!("{line}\n").as_bytes())?;
    if let Some(f) = out_file {
        writeln!(f, "{line}").context("writing trace output file")?;
    }
    Ok(())
}

fn write_stdout(writer: &mut dyn Write, open: &mut bool, bytes: &[u8]) -> Result<()> {
    if !*open {
        return Ok(());
    }
    match writer.write_all(bytes) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            *open = false;
            Ok(())
        }
        Err(error) => Err(error).context("writing stdout"),
    }
}

/// How the profile live display reaches stdout (M-10). On a terminal every
/// frame clears the screen and redraws. Anywhere else (systemd, `nohup`,
/// `> file`, a pipe) a redraw is noise — one full ANSI frame per drain
/// interval, and, into a slow reader, display backpressure — so nothing is
/// written per frame and the final frame is written once, as plain text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiveDisplay {
    terminal: bool,
}

impl LiveDisplay {
    /// An owned run never clears: the child's own output shares the
    /// terminal, so per-frame redraws are suppressed and the final
    /// frame prints once, as plain text.
    fn for_capture(owned: bool) -> Self {
        use std::io::IsTerminal as _;
        Self {
            terminal: !owned && std::io::stdout().is_terminal(),
        }
    }

    /// The bytes one frame writes, or `None` for no write at all.
    fn frame_bytes(self, frame: &str, final_frame: bool) -> Option<String> {
        if self.terminal {
            Some(format!("\x1b[2J\x1b[H{frame}"))
        } else if final_frame {
            Some(frame.to_string())
        } else {
            None
        }
    }
}

fn buffered_sink<W: Write>(writer: W) -> std::io::BufWriter<W> {
    std::io::BufWriter::with_capacity(crate::sink::SINK_BUFFER_BYTES, writer)
}

/// A stall note is due when this window dropped bytes and no note fired in
/// the last five seconds.
fn sink_note_due(drops: &crate::sink::SinkDrops, last_note: Option<Instant>, now: Instant) -> bool {
    drops.timeouts > 0
        && last_note
            .is_none_or(|noted| now.saturating_duration_since(noted) >= Duration::from_secs(5))
}

/// Drains a tick's sink drops into the accumulator and notes sustained
/// stalls on stderr (throttled): stdout's own evidence line is
/// best-effort under backpressure, so the note is the fallback record.
/// Returns the drained drops so terminal publication can name a rescue
/// shed in its error (the JSON is already sealed by then).
fn collect_sink_drops<W: Write + std::os::fd::AsRawFd>(
    sink: &mut crate::sink::SinkWriter<W>,
    acc: &mut SchedulingAccumulator,
    last_note: &mut Option<Instant>,
    now: Instant,
) -> crate::sink::SinkDrops {
    let drops = sink.take_drops();
    acc.note_sink_drops(&drops);
    if sink_note_due(&drops, *last_note, now) {
        *last_note = Some(now);
        let _ = crate::sink::try_stderr_line(&format!(
            "p11scope: stdout stalled; dropped {} bytes in {} flush timeouts (policy {})",
            drops.dropped_bytes,
            drops.timeouts,
            crate::render::SINK_POLICY_BOUNDED_WAIT_DROP,
        ));
    }
    drops
}

fn flush_stdout(writer: &mut dyn Write, open: &mut bool) -> Result<()> {
    if !*open {
        return Ok(());
    }
    match writer.flush() {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
            *open = false;
            Ok(())
        }
        Err(error) => Err(error).context("flushing stdout"),
    }
}

fn emit_bounded_trace_event<W: Write, F: FnOnce() -> String>(
    remaining: &mut Option<u64>,
    render: F,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> (bool, Option<anyhow::Error>) {
    if matches!(*remaining, Some(0)) {
        return (false, None);
    }
    let line = render();
    let error = emit_trace_line(&line, stdout, stdout_open, out_file).err();
    if error.is_none()
        && let Some(remaining) = remaining.as_mut()
    {
        *remaining = (*remaining).saturating_sub(1);
    }
    (true, error)
}

/// One profile poll: `Some(quantum)` on the live ring, `None` once the
/// producers are detached and the drain is finite. Returns the per-poll
/// malformed delta from the retained drain.
fn select_and_drain_events<C, T>(
    context: &mut C,
    select: impl FnOnce(&C) -> Option<usize>,
    drain: impl FnOnce(&mut C, Option<usize>) -> Result<T>,
) -> Result<T> {
    let quantum = select(context);
    drain(context, quantum)
}

/// Per-tick readiness budgets (Task 3.1 repair): finite records plus wall
/// time, so a hot ring yields to duration/signal checks, discovery, maps,
/// and frames instead of draining unboundedly.
pub(crate) const DRAIN_TICK_MAX_RECORDS: usize = 16384;
pub(crate) const DRAIN_TICK_WALL: Duration = Duration::from_millis(50);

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
    max_records: usize,
    wall: Duration,
    start: Instant,
}

impl ReadyBudget {
    fn tick() -> Self {
        Self {
            max_records: DRAIN_TICK_MAX_RECORDS,
            wall: DRAIN_TICK_WALL,
            start: Instant::now(),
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

    fn exhausted(&self, taken: usize) -> bool {
        taken >= self.max_records || self.start.elapsed() >= self.wall
    }
}

/// Readiness loop over one-quantum steps: re-poll while backlog remains,
/// yield between quanta for interrupts/duration, stop at the per-tick
/// budget with the backlog flagged. The terminal drain takes exactly one
/// poll — its bound is explicit, and backlog past it is truncation.
/// The first poll always runs, so a tick always makes progress.
fn poll_ready(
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

pub(crate) enum SchedulingPhase {
    Discovery,
    DiscoveryTerminal,
    Drain,
    Maps,
    Render,
    Detach,
}

/// Capture-lifetime consumer-scheduling counters. The loss splits are
/// sampled at loop end (capture phase) and at the terminal snapshot
/// (quiesce + terminal-drain window; the `detach_*` names are kept for
/// schema stability but the window ends before the post-publication
/// detach); everything else accumulates per tick.
#[derive(Debug)]
pub(crate) struct SchedulingAccumulator {
    drain_repolls: u64,
    drain_budget_exhaustions: u64,
    last_backlog: bool,
    /// This tick's discovery-backlog pass both progressed and left more
    /// retained work: the tick sleeps nothing, like a drain backlog. Reset
    /// at every gate decision; only the tick's own backlog pass sets it.
    last_discovery_backlog: bool,
    last_drain_end: Option<Instant>,
    loop_ended: bool,
    max_inter_drain_gap_ms: u64,
    discovery_deferrals: u64,
    phase_discovery_ms: u64,
    phase_discovery_terminal_ms: u64,
    phase_drain_ms: u64,
    phase_maps_ms: u64,
    phase_render_ms: u64,
    phase_detach_ms: u64,
    capture_event_loss: u64,
    detach_event_loss: u64,
    capture_discovery_loss: u64,
    detach_discovery_loss: u64,
    terminal_drain_truncated: bool,
    sink_stall_ms: u64,
    sink_timeouts: u64,
    sink_dropped_bytes: u64,
    attach_mono_ns: Option<u64>,
    loop_start_mono_ns: Option<u64>,
    loop_end_mono_ns: Option<u64>,
    loop_end_reason: &'static str,
    longrun: crate::longrun::LongRunDetector,
    longrun_first_loss_sampled: bool,
    longrun_first_loss_unavailable: bool,
    /// Run-side stage spans (drain; the engine's scan..cleanup spans merge
    /// in at snapshot via [`SchedulingAccumulator::sync_engine_stages`]).
    stage: crate::timing::StageTimings,
    /// Last-synced copy of the engine's stage totals (replaced, never
    /// merged: the engine's accumulator is cumulative).
    engine_stage: crate::timing::StageTimings,
    /// Bounded inter-drain gap distribution, fed alongside the maximum.
    gaps: crate::timing::GapHistogram,
    /// Capture-process resource timeline.
    resource: crate::timing::ResourceTimeline,
    ticks_since_resource_sample: u64,
    /// Last-synced newcomer queue-age evidence (replaced per snapshot).
    newcomer: crate::timing::NewcomerStats,
    /// Last-synced batch-tail publication counters (replaced per snapshot).
    tail_publishes: u64,
    tail_skips: u64,
}

impl Default for SchedulingAccumulator {
    fn default() -> Self {
        Self {
            drain_repolls: 0,
            drain_budget_exhaustions: 0,
            last_backlog: false,
            last_discovery_backlog: false,
            last_drain_end: None,
            loop_ended: false,
            max_inter_drain_gap_ms: 0,
            discovery_deferrals: 0,
            phase_discovery_ms: 0,
            phase_discovery_terminal_ms: 0,
            phase_drain_ms: 0,
            phase_maps_ms: 0,
            phase_render_ms: 0,
            phase_detach_ms: 0,
            capture_event_loss: 0,
            detach_event_loss: 0,
            capture_discovery_loss: 0,
            detach_discovery_loss: 0,
            terminal_drain_truncated: false,
            sink_stall_ms: 0,
            sink_timeouts: 0,
            sink_dropped_bytes: 0,
            attach_mono_ns: None,
            loop_start_mono_ns: None,
            loop_end_mono_ns: None,
            loop_end_reason: crate::render::LOOP_END_UNSTARTED,
            longrun: crate::longrun::LongRunDetector::default(),
            longrun_first_loss_sampled: false,
            longrun_first_loss_unavailable: false,
            stage: crate::timing::StageTimings::new(),
            engine_stage: crate::timing::StageTimings::new(),
            gaps: crate::timing::GapHistogram::new(),
            resource: crate::timing::ResourceTimeline::new(),
            ticks_since_resource_sample: 0,
            newcomer: crate::timing::NewcomerStats::new(),
            tail_publishes: 0,
            tail_skips: 0,
        }
    }
}

impl SchedulingAccumulator {
    fn note_longrun_tick(&mut self, tick: u64, elapsed: Duration) {
        if !self.loop_ended {
            // Round up for the diagnostic bound: 1895ms + 1ns is over it.
            let ms = elapsed
                .as_nanos()
                .div_ceil(1_000_000)
                .min(u128::from(u64::MAX)) as u64;
            self.longrun.note_tick(tick, ms);
        }
    }

    fn note_longrun_first_loss(
        &mut self,
        event_loss: Option<u64>,
        discovery_loss: u64,
        expects_events: bool,
    ) {
        if self.loop_ended || self.longrun_first_loss_sampled {
            return;
        }
        self.longrun_first_loss_sampled = true;
        self.longrun_first_loss_unavailable = expects_events && event_loss.is_none();
        self.longrun
            .note_first_drain_loss(event_loss, discovery_loss);
    }

    fn longrun_report(&self, end_loss_available: bool) -> Option<crate::longrun::LongRunReport> {
        if !self.loop_ended
            || !self.longrun_first_loss_sampled
            || self.longrun_first_loss_unavailable
            || !end_loss_available
        {
            return None;
        }
        let report = self
            .longrun
            .finish(self.capture_event_loss, self.capture_discovery_loss);
        (report.ticks_observed > 0).then_some(report)
    }

    fn longrun_line(&self, end_loss_available: bool) -> String {
        self.longrun_report(end_loss_available).map_or_else(
            || "p11scope: longrun: unavailable (no completed tick or complete loss samples)".into(),
            |report| report.report_line(),
        )
    }

    /// True when the long-run detector has findings worth warning
    /// about. A clean or unavailable detector stays behind the
    /// diagnostics gate; findings always print.
    fn longrun_has_findings(&self, end_loss_available: bool) -> bool {
        self.longrun_report(end_loss_available)
            .is_some_and(|report| !report.is_clean())
    }

    pub(crate) fn note_live_drain(&mut self, outcome: &ReadyOutcome) {
        self.drain_repolls = self.drain_repolls.saturating_add(outcome.repolls);
        if outcome.budget_exhausted {
            self.drain_budget_exhaustions = self.drain_budget_exhaustions.saturating_add(1);
        }
        self.last_backlog = outcome.may_remain;
    }

    pub(crate) fn note_terminal_drain(&mut self, may_remain: bool) {
        self.terminal_drain_truncated = may_remain;
        self.last_backlog = false;
    }

    /// Records this tick's discovery-backlog outcome for the idle wait:
    /// `more` is true only when the pass both progressed and left retained
    /// work, which sleeps nothing like a drain backlog. A stuck pass
    /// reports false and returns to the normal readiness wait.
    pub(crate) fn note_discovery_backlog(&mut self, more: bool) {
        self.last_discovery_backlog = more;
    }

    /// Carries the engine's live-discovery frame-deferral count (F4) into
    /// the snapshot. Callers sync before every snapshot on an engine-owned
    /// capture path; captures with no engine keep the default 0.
    pub(crate) fn sync_discovery_deferrals(&mut self, engine: &Engine) {
        self.discovery_deferrals = engine.discovery_deferrals();
    }

    /// Carries the engine's cumulative stage totals into the snapshot
    /// (replaced, never merged). Callers sync before every snapshot on an
    /// engine-owned capture path, next to the deferral sync.
    pub(crate) fn sync_engine_stages(&mut self, engine: &Engine) {
        self.engine_stage = engine.stage_timings().clone();
    }

    /// Carries the engine's newcomer queue-age evidence into the snapshot,
    /// sampling pending ages at `now_ns` (the caller's clock poll).
    pub(crate) fn sync_newcomer_stats(&mut self, engine: &Engine, now_ns: Option<u64>) {
        self.note_newcomer_stats(engine.newcomer_stats(now_ns));
    }

    /// Records newcomer queue-age evidence from a sampled snapshot,
    /// for callers (and tests) that already hold the stats. The
    /// long-run detector keeps the latest point-in-time beside the
    /// snapshot copy, so a queue stalled at loop end warns.
    pub(crate) fn note_newcomer_stats(&mut self, stats: crate::timing::NewcomerStats) {
        self.newcomer = stats;
        self.longrun
            .note_newcomer(self.newcomer.pending, self.newcomer.oldest_pending_age_ms);
    }

    /// Carries the kernel identity health (COOKIE_CTL) into the
    /// long-run detector: a spent lifetime budget blinds the capture
    /// to new processes, so the loop-end line must name it. Per-tick
    /// callers skip the call when the read fails, so a failed tick
    /// keeps the last synced sample; loop-end callers must use
    /// [`Self::sync_identity_health_result`] instead so a failed final
    /// read marks the tail unread rather than yielding a stale clean.
    pub(crate) fn sync_identity_health(&mut self, control: &crate::metrics::KernelControl) {
        self.longrun.note_identity_budget(
            control.identity_budget_exhausted,
            control.identity_unavailable,
        );
    }

    /// Records one loop-end identity-health read result in the
    /// long-run detector: success refreshes the last-good sample,
    /// failure marks the tail unread while the counts stand, so a
    /// prior healthy sample cannot yield clean and a run that never
    /// sampled reports unknown. Both capture loops route their final
    /// independent control read through this helper.
    pub(crate) fn sync_identity_health_result<E>(
        &mut self,
        result: Result<crate::metrics::KernelControl, E>,
    ) {
        match result {
            Ok(control) => self.sync_identity_health(&control),
            Err(_) => self.longrun.note_identity_unread(),
        }
    }

    /// Carries one tick snapshot's identity health into the long-run
    /// detector, keeping the last good sample: a snapshot whose
    /// COOKIE_CTL cell read unknown contributes nothing, while
    /// unrelated unknown EVIDENCE cells never block a readable
    /// control.
    pub(crate) fn sync_identity_evidence(&mut self, kernel: &crate::metrics::KernelEvidence) {
        if kernel.unknown_cells & crate::metrics::LEGACY_UNKNOWN_COOKIE == 0 {
            self.sync_identity_health(&kernel.control);
        }
    }

    /// Carries the engine's batch-tail publication counters into the
    /// snapshot (executed vs skipped-as-redundant).
    pub(crate) fn sync_tail_stats(&mut self, engine: &Engine) {
        (self.tail_publishes, self.tail_skips) = engine.tail_stats();
    }

    /// Records one run-side stage span (drain; the terminal settle records
    /// cleanup). Injected clock, scheduler style.
    pub(crate) fn span_stage(
        &mut self,
        stage: crate::timing::StageKind,
        op: &'static str,
        start_ns: Option<u64>,
        end_ns: Option<u64>,
    ) {
        self.stage.span(stage, op, start_ns, end_ns);
    }

    /// Samples the capture-process resources at a defined point.
    pub(crate) fn sample_resource(&mut self, point: crate::timing::ResourcePoint) {
        self.note_resource(point, crate::timing::read_resource_sample());
    }

    /// Records a capture-process resource sample taken elsewhere (the start
    /// point is sampled before discovery, outside the loops).
    pub(crate) fn note_resource(
        &mut self,
        point: crate::timing::ResourcePoint,
        sample: crate::timing::ResourceSample,
    ) {
        self.resource.note(point, sample);
    }

    /// Samples the periodic resource point every
    /// [`crate::timing::RESOURCE_SAMPLE_EVERY_N_TICKS`] ticks. Callers pass
    /// each tick once, in order.
    pub(crate) fn maybe_sample_resource_periodic(&mut self) {
        self.ticks_since_resource_sample = self.ticks_since_resource_sample.saturating_add(1);
        if self.ticks_since_resource_sample >= crate::timing::RESOURCE_SAMPLE_EVERY_N_TICKS {
            self.ticks_since_resource_sample = 0;
            self.sample_resource(crate::timing::ResourcePoint::Periodic);
        }
    }

    pub(crate) fn note_sink_drops(&mut self, drops: &crate::sink::SinkDrops) {
        self.sink_stall_ms = self.sink_stall_ms.saturating_add(drops.stall_ms);
        self.sink_timeouts = self.sink_timeouts.saturating_add(drops.timeouts);
        self.sink_dropped_bytes = self.sink_dropped_bytes.saturating_add(drops.dropped_bytes);
    }

    pub(crate) fn note_drain_at(&mut self, now: Instant) {
        if self.loop_ended {
            return;
        }
        if let Some(last) = self.last_drain_end {
            let gap = now.saturating_duration_since(last);
            let gap_ms = gap.as_millis();
            self.longrun
                .note_gap(gap.as_nanos().div_ceil(1_000_000).min(u128::from(u64::MAX)) as u64);
            let gap_ms = gap_ms.min(u128::from(u64::MAX)) as u64;
            self.max_inter_drain_gap_ms = self.max_inter_drain_gap_ms.max(gap_ms);
            self.gaps.observe_ms(gap_ms);
        }
        self.last_drain_end = Some(now);
    }

    pub(crate) fn add_phase(&mut self, phase: SchedulingPhase, elapsed: Duration) {
        let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        let slot = match phase {
            SchedulingPhase::Discovery => &mut self.phase_discovery_ms,
            SchedulingPhase::DiscoveryTerminal => &mut self.phase_discovery_terminal_ms,
            SchedulingPhase::Drain => &mut self.phase_drain_ms,
            SchedulingPhase::Maps => &mut self.phase_maps_ms,
            SchedulingPhase::Render => &mut self.phase_render_ms,
            SchedulingPhase::Detach => &mut self.phase_detach_ms,
        };
        *slot = slot.saturating_add(ms);
    }

    /// Authoritative attach-completion stamp (T2, G-14): the session's
    /// attach timestamp, read once the session is fully attached.
    pub(crate) fn note_attach(&mut self, at_mono_ns: Option<u64>) {
        self.attach_mono_ns = at_mono_ns;
    }

    /// Authoritative capture-loop-start stamp (T2, G-14).
    pub(crate) fn note_loop_start(&mut self, at_mono_ns: Option<u64>) {
        self.loop_start_mono_ns = at_mono_ns;
    }

    pub(crate) fn note_loop_end(
        &mut self,
        event_loss: u64,
        discovery_loss: u64,
        at_mono_ns: Option<u64>,
        reason: &'static str,
    ) {
        self.capture_event_loss = event_loss;
        self.capture_discovery_loss = discovery_loss;
        self.loop_end_mono_ns = at_mono_ns;
        self.loop_end_reason = reason;
        self.loop_ended = true;
    }

    /// Records the terminal-snapshot loss readings as the post-loop-end
    /// share: the losses accrued after the capture loop ended through the
    /// terminal snapshot (the quiesce + terminal-drain window), excluding
    /// anything lost during or after the post-publication producer detach.
    pub(crate) fn note_terminal(&mut self, event_loss: u64, discovery_loss: u64) {
        self.detach_event_loss = event_loss.saturating_sub(self.capture_event_loss);
        self.detach_discovery_loss = discovery_loss.saturating_sub(self.capture_discovery_loss);
    }

    pub(crate) fn last_drain_had_backlog(&self) -> bool {
        self.last_backlog
    }

    pub(crate) fn last_discovery_backlog(&self) -> bool {
        self.last_discovery_backlog
    }

    pub(crate) fn snapshot(&self, terminal_bound: u64) -> render::SchedulingEvidence {
        // The run-side spans (drain) plus the last-synced engine spans
        // (scan..cleanup): one merged view per snapshot.
        let mut merged_stages = self.stage.clone();
        merged_stages.merge(&self.engine_stage);
        render::SchedulingEvidence {
            drain_repolls: self.drain_repolls,
            drain_budget_exhaustions: self.drain_budget_exhaustions,
            capture_event_loss: self.capture_event_loss,
            detach_event_loss: self.detach_event_loss,
            capture_discovery_loss: self.capture_discovery_loss,
            detach_discovery_loss: self.detach_discovery_loss,
            terminal_drain_bound: terminal_bound,
            terminal_drain_truncated: self.terminal_drain_truncated,
            sink_policy: render::SINK_POLICY_BOUNDED_WAIT_DROP,
            sink_stall_ms: self.sink_stall_ms,
            sink_timeouts: self.sink_timeouts,
            sink_dropped_bytes: self.sink_dropped_bytes,
            phase_ms: render::SchedulingPhaseMs {
                discovery: self.phase_discovery_ms,
                discovery_terminal: self.phase_discovery_terminal_ms,
                drain: self.phase_drain_ms,
                maps: self.phase_maps_ms,
                render: self.phase_render_ms,
                detach: self.phase_detach_ms,
            },
            phase_mono_ns: render::PhaseMonoNs {
                attach_mono_ns: self.attach_mono_ns,
                loop_start_mono_ns: self.loop_start_mono_ns,
                loop_end_mono_ns: self.loop_end_mono_ns,
                loop_end_reason: self.loop_end_reason,
            },
            max_inter_drain_gap_ms: self.max_inter_drain_gap_ms,
            discovery_deferrals: self.discovery_deferrals,
            stage_ms: stage_ms_of(&merged_stages),
            stage_invocations: stage_invocations_of(&merged_stages),
            stage_unknown_clock: merged_stages.unknown_clock(),
            longest_op: longest_op_of(&merged_stages),
            inter_drain_gap: render::InterDrainGapEvidence {
                samples: self.gaps.samples(),
                p50_ms: self.gaps.p50_ms(),
                p99_ms: self.gaps.p99_ms(),
                max_ms: self.gaps.max_ms(),
            },
            newcomer_queue: render::NewcomerQueueEvidence {
                admitted: self.newcomer.admitted,
                admitted_unknown: self.newcomer.admitted_unknown,
                max_admitted_age_ms: self.newcomer.max_admitted_age_ms,
                mean_admitted_age_ms: self.newcomer.mean_admitted_age_ms(),
                pending: self.newcomer.pending,
                oldest_pending_age_ms: self.newcomer.oldest_pending_age_ms,
                dropped: self.newcomer.dropped,
                dropped_unknown: self.newcomer.dropped_unknown,
                max_dropped_age_ms: self.newcomer.max_dropped_age_ms,
                marks_dropped: self.newcomer.marks_dropped,
            },
            resource: resource_evidence_of(&self.resource, crate::timing::read_peak_rss_kb()),
            tail_publishes: self.tail_publishes,
            tail_skips: self.tail_skips,
        }
    }
}

fn stage_ms_of(stages: &crate::timing::StageTimings) -> render::StageMs {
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

fn stage_invocations_of(stages: &crate::timing::StageTimings) -> render::StageInvocations {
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

fn longest_op_of(stages: &crate::timing::StageTimings) -> render::LongestOpEvidence {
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

fn resource_sample_of(sample: &crate::timing::ResourceSample) -> render::ResourceSampleEvidence {
    render::ResourceSampleEvidence {
        rss_kb: sample.rss_kb,
        utime_ms: sample.utime_ms,
        stime_ms: sample.stime_ms,
        read_bytes: sample.read_bytes,
        write_bytes: sample.write_bytes,
    }
}

fn resource_evidence_of(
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
fn emit_pidcache_stats(engine: &crate::discovery::engine::Engine) {
    if std::env::var("P11SCOPE_DEFER_STATS").as_deref() == Ok("1") {
        let _ = crate::sink::try_stderr_line(&engine.pid_cache_stats_line());
    }
}

/// Emits the Phase-2 timing summary: the newcomer-queue line always
/// (the stop-race oracle cross-checks stderr pending against the
/// report), the rest verbose-only.
fn emit_timing_summaries(scheduling: &render::SchedulingEvidence, summaries: &[String]) {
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
fn timing_summaries_to_emit(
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
            "p11scope: timing: stages attach={}ms drain={}ms cleanup={}ms (unknown-clock spans: {}); longest op: {}",
            stages.attach,
            stages.drain,
            stages.cleanup,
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

fn reduce_profile_event(
    domain: u64,
    tracker: &mut process::Tracker,
    state: &mut semantics::State,
    scope: &Scope,
    ev: p11scope_ebpf_common::Event,
) -> Result<()> {
    #[cfg(test)]
    crate::first_use_probe::call(domain, &ev);
    tracker.check_root_event(domain, ev.root_affiliation)?;
    if !observe_fork(domain, tracker, state, scope, &ev)
        && let Some(process) = identify_tracked(domain, tracker, state, &ev)
        && state.observe_process(process, &ev)
    {
        stash_pseudonym_counter(tracker, state, process);
    }
    Ok(())
}

/// Per-drain cap on exit taps examined for retirement; the rest
/// carry over to the next drain, keeping retire work inside the
/// drain tick wall.
const EXIT_RETIRE_PER_DRAIN_BUDGET: usize = 1024;

/// Moves engine-tapped exits into the tracker, stamped with the
/// EVENTS producer position read at transfer time. Only what fits
/// moves; the rest stays queued on the engine for the next tick.
fn transfer_exit_taps(engine: &mut Engine, tracker: &mut process::Tracker, events_producer: usize) {
    let taps = engine.take_exit_taps(tracker.exit_tap_space());
    tracker.note_exit_taps(taps, events_producer);
    // The exits retired since the last transfer hand their call counts
    // to the engine's exit-rescan records.
    engine.settle_exit_rescans(tracker.take_exit_call_tallies());
}

/// Retires transferred exits due at the drain's current EVENTS ring
/// positions: past-tap exits free their processes' semantic rows in
/// one batch. Runs at the end of every profile/trace EVENTS drain,
/// live and terminal alike. `final_drain` is the end-of-run mode:
/// unmatched exits drop counted on first look, since no later record
/// can admit a match; mid-run drains retry them instead.
fn retire_due_exits<S: crate::events::BoundedRecordSource>(
    drain: &crate::events::EventDrain<S>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    final_drain: bool,
) {
    let positions = crate::events::event_drain_positions(drain);
    let due = tracker.retire_exits_due(
        positions.consumer,
        positions.producer,
        EXIT_RETIRE_PER_DRAIN_BUDGET,
        final_drain,
    );
    if !due.is_empty() {
        state.retire_processes(&due);
    }
}

/// End-of-run retire: retires due exits until nothing is due. A single
/// 1024-budget pass would strand the rest with no later drain to carry
/// them, leaving dead processes "still open". Runs in final-drain mode,
/// so an unmatched block ahead of tracked exits drops (counted) instead
/// of stalling the loop. Stops early only when a pass makes no progress
/// (only not-yet-due exits remain). Terminal drains only; live drains
/// carry over to the next tick by design.
fn retire_due_exits_until_quiescent<S: crate::events::BoundedRecordSource>(
    drain: &crate::events::EventDrain<S>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
) {
    loop {
        let before = (
            tracker.pending_exit_taps(),
            tracker.pending_exit_marks(),
            tracker.exit_gap_counts(),
        );
        retire_due_exits(drain, state, tracker, true);
        let after = (
            tracker.pending_exit_taps(),
            tracker.pending_exit_marks(),
            tracker.exit_gap_counts(),
        );
        if after.0 == 0 && after.1 == 0 {
            break;
        }
        // No progress: only not-yet-due exits remain (a later drain
        // owns them — at terminal, a giant backlog's; never spin).
        if after == before {
            break;
        }
    }
}

/// Terminal exit reap: after the terminal EVENTS drain, moves every
/// remaining engine-tapped exit into the tracker and retires until
/// nothing is due. Loops transfer+retire because one transfer only
/// moves what fits the tracker's free space and one retire only
/// examines one budget — with no later drain, either leftover would
/// strand dead processes "still open". Stops early only when a round
/// makes no progress (only not-yet-due exits remain). Terminal only.
fn terminal_exit_reap(
    engine: &mut Engine,
    session: &mut Session,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
) {
    loop {
        let Ok(positions) = session.event_drain_positions() else {
            break;
        };
        let engine_before = engine.exit_tap_stats().0;
        transfer_exit_taps(engine, tracker, positions.producer);
        let Ok(drain) = session.event_drain() else {
            break;
        };
        retire_due_exits_until_quiescent(drain, state, tracker);
        if engine.exit_tap_stats().0 == 0
            && tracker.pending_exit_taps() == 0
            && tracker.pending_exit_marks() == 0
        {
            break;
        }
        // The transfer moved nothing and the retire quiesced: the
        // tracker is full of not-yet-due exits. Never spin.
        if engine.exit_tap_stats().0 == engine_before {
            break;
        }
    }
    // The final retire's tallies reach the exit-rescan records, and
    // every record still pending gets its one final exit proof.
    engine.finalize_exit_rescans(tracker.take_exit_call_tallies());
    // A CALL the EVENTS ring lost never reached any tally: with any loss
    // (or an unread loss cell) no per-process count is exact.
    if metrics::lost_events(session).map_or(true, |lost| lost > 0) {
        engine.forget_exit_rescan_counts();
    }
}

fn drain_profile_events<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    quantum: Option<usize>,
) -> Result<(u64, bool)> {
    let domain = drain.domain_id();
    let mut failure = None;
    let may_remain = drain.poll(quantum, |ev| {
        if let Err(error) = reduce_profile_event(domain, tracker, state, scope, ev) {
            failure = Some(error);
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    if let Some(error) = failure {
        return Err(error);
    }
    retire_due_exits(drain, state, tracker, false);
    Ok((drain.take_malformed_delta(), may_remain))
}

/// Proven-Q profile drain: reads to the producer `stop` position observed
/// at Q in bounded quanta. Returns the malformed delta and whether a
/// post-Q record was observed (the invariant violation).
fn drain_profile_events_to_position<S: crate::events::BoundedRecordSource>(
    drain: &mut crate::events::EventDrain<S>,
    stop: usize,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
) -> Result<(u64, bool)> {
    let domain = drain.domain_id();
    let mut failure = None;
    let mut post_q_record = false;
    loop {
        let (post_q, backlog) = crate::events::poll_events_to_position(
            drain,
            stop,
            Some(crate::events::TERMINAL_DRAIN_BOUND),
            |ev| {
                if let Err(error) = reduce_profile_event(domain, tracker, state, scope, ev) {
                    failure = Some(error);
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )?;
        post_q_record |= post_q;
        if failure.is_some() || !backlog {
            break;
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    retire_due_exits(drain, state, tracker, false);
    Ok((drain.take_malformed_delta(), post_q_record))
}

/// Proven-Q trace drain: reads to the producer `stop` position observed
/// at Q in bounded quanta. The live line limit does not stop it: past the
/// limit lines are unemitted but still observed into semantics, so the
/// report covers activity up to Q. Returns the malformed delta and whether
/// a post-Q record was observed (the invariant violation).
#[allow(clippy::too_many_arguments)]
fn drain_trace_events_to_position<S: crate::events::BoundedRecordSource, W: Write>(
    drain: &mut crate::events::EventDrain<S>,
    stop: usize,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    #[cfg(feature = "h6-reexec-diagnostic")] diagnostic: Option<
        &crate::attach::reexec_diagnostic::Diagnostic,
    >,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<(u64, bool)> {
    let mut write_error = None;
    let mut reduction_error = None;
    let mut post_q_record = false;
    let domain = drain.domain_id();
    loop {
        let (post_q, backlog) = crate::events::poll_events_to_position(
            drain,
            stop,
            Some(crate::events::TERMINAL_DRAIN_BOUND),
            |ev| {
                if let Err(error) = reduce_trace_event_with_identities(
                    domain,
                    (
                        &mut *(remaining),
                        &mut *(state),
                        &mut *(tracker),
                        scope,
                        &mut *(tracer),
                    ),
                    identities,
                    #[cfg(feature = "h6-reexec-diagnostic")]
                    diagnostic,
                    (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
                    &mut write_error,
                    ev,
                ) {
                    reduction_error = Some(error);
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            },
        )?;
        post_q_record |= post_q;
        if reduction_error.is_some() || !backlog {
            break;
        }
    }
    combine_trace_errors(reduction_error.map_or(Ok(()), Err), write_error)?;
    retire_due_exits(drain, state, tracker, false);
    Ok((drain.take_malformed_delta(), post_q_record))
}

/// Drains what the ring buffer currently holds — one quantum on the live
/// ring, whole after detach — rendering and emitting one line per completed
/// call. Returns the per-poll malformed-record delta from this drain, to
/// accumulate at the call site.
#[allow(clippy::too_many_arguments)]
fn drain_trace_events<W: Write>(
    session: &mut Session,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    acc: &mut SchedulingAccumulator,
    should_yield: &mut impl FnMut() -> bool,
    bound: EventsDrainBound<'_>,
) -> Result<u64> {
    let (terminal, quiesced) = match bound {
        EventsDrainBound::Live => (session.producers_detached(), None),
        EventsDrainBound::Terminal => (true, None),
        EventsDrainBound::Quiesced {
            events_q,
            post_q_record,
        } => (true, Some((events_q, post_q_record))),
    };
    #[cfg(feature = "h6-reexec-diagnostic")]
    let reexec_diagnostic = session.reexec_diagnostic();
    let drain = session.event_drain()?;
    if let Some((events_q, post_q_record)) = quiesced {
        let phase_start = Instant::now();
        let span_start = crate::attach::monotonic_ns();
        let drained = drain_trace_events_to_position(
            drain,
            events_q,
            remaining,
            state,
            tracker,
            scope,
            tracer,
            identities,
            #[cfg(feature = "h6-reexec-diagnostic")]
            reexec_diagnostic.as_ref(),
            stdout,
            stdout_open,
            out_file,
        );
        acc.span_stage(
            crate::timing::StageKind::Drain,
            "drain_trace_q",
            span_start,
            crate::attach::monotonic_ns(),
        );
        let (malformed, post_q) = drained?;
        *post_q_record |= post_q;
        acc.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
        acc.note_drain_at(Instant::now());
        acc.note_terminal_drain(false);
        return Ok(malformed);
    }
    let budget = ReadyBudget::tick();
    let phase_start = Instant::now();
    let span_start = crate::attach::monotonic_ns();
    let polled = poll_ready(
        terminal,
        &budget,
        crate::events::LIVE_POLL_QUANTUM,
        should_yield,
        || {
            select_and_drain_events(
                &mut *drain,
                |_: &crate::events::OwnedDrain| crate::events::poll_quantum(terminal),
                |drain, quantum| {
                    drain_trace_events_from_with_identities(
                        drain,
                        (
                            &mut *(remaining),
                            &mut *(state),
                            &mut *(tracker),
                            scope,
                            &mut *(tracer),
                        ),
                        identities,
                        #[cfg(feature = "h6-reexec-diagnostic")]
                        reexec_diagnostic.as_ref(),
                        (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
                        quantum,
                    )
                },
            )
        },
    );
    acc.span_stage(
        crate::timing::StageKind::Drain,
        if terminal {
            "drain_trace_terminal"
        } else {
            "drain_trace_live"
        },
        span_start,
        crate::attach::monotonic_ns(),
    );
    let outcome = polled?;
    acc.add_phase(SchedulingPhase::Drain, phase_start.elapsed());
    acc.note_drain_at(Instant::now());
    if terminal {
        acc.note_terminal_drain(outcome.may_remain);
    } else {
        acc.note_live_drain(&outcome);
    }
    Ok(outcome.malformed)
}

fn combine_trace_errors(reduction: Result<()>, write_error: Option<anyhow::Error>) -> Result<()> {
    match (reduction, write_error) {
        (Ok(()), None) => Ok(()),
        (Err(error), None) | (Ok(()), Some(error)) => Err(error),
        (Err(reduction), Some(output)) => {
            Err(reduction.context(format!("trace output also failed: {output:#}")))
        }
    }
}

// Existing cfg(test) history/root-fence drivers have no identity store. Keep
// their conservative entrypoints forwarding to the same actual reducer.
type TraceEventConsumers<'remaining, 'state, 'tracker, 'scope, 'tracer> = (
    &'remaining mut Option<u64>,
    &'state mut semantics::State,
    &'tracker mut process::Tracker,
    &'scope Scope,
    &'tracer mut trace::Tracer,
);
type TraceEventOutputs<'stdout, 'open, 'file, W> = (
    &'stdout mut dyn Write,
    &'open mut bool,
    &'file mut Option<W>,
);

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn reduce_trace_event<W: Write>(
    domain: u64,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    write_error: &mut Option<anyhow::Error>,
    ev: p11scope_ebpf_common::Event,
) -> Result<()> {
    reduce_trace_event_with_identities(
        domain,
        (
            &mut *(remaining),
            &mut *(state),
            &mut *(tracker),
            scope,
            &mut *(tracer),
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
        write_error,
        ev,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn drain_trace_events_from<S: crate::events::BoundedRecordSource, W: Write>(
    drain: &mut crate::events::EventDrain<S>,
    remaining: &mut Option<u64>,
    state: &mut semantics::State,
    tracker: &mut process::Tracker,
    scope: &Scope,
    tracer: &mut trace::Tracer,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
    quantum: Option<usize>,
) -> Result<(u64, bool)> {
    drain_trace_events_from_with_identities(
        drain,
        (
            &mut *(remaining),
            &mut *(state),
            &mut *(tracker),
            scope,
            &mut *(tracer),
        ),
        None,
        #[cfg(feature = "h6-reexec-diagnostic")]
        None,
        (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
        quantum,
    )
}

fn reduce_trace_event_with_identities<W: Write>(
    domain: u64,
    (remaining, state, tracker, scope, tracer): TraceEventConsumers<'_, '_, '_, '_, '_>,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    #[cfg(feature = "h6-reexec-diagnostic")] diagnostic: Option<
        &crate::attach::reexec_diagnostic::Diagnostic,
    >,
    (stdout, stdout_open, out_file): TraceEventOutputs<'_, '_, '_, W>,
    write_error: &mut Option<anyhow::Error>,
    ev: p11scope_ebpf_common::Event,
) -> Result<()> {
    tracker.check_root_event(domain, ev.root_affiliation)?;
    tracer.count_raw_call(&ev);
    if observe_fork(domain, tracker, state, scope, &ev) {
        return Ok(());
    }
    let process = identify_tracked(domain, tracker, state, &ev);
    if write_error.is_some() {
        #[cfg(feature = "h6-reexec-diagnostic")]
        if ev.event_type == p11scope_ebpf_common::event_type::CALL
            && let Some(diag) = diagnostic
        {
            diag.trace_observation(process.is_some(), false, true, false, *stdout_open);
        }
        if let Some(process) = process
            && state.observe_process(process, &ev)
        {
            stash_pseudonym_counter(tracker, state, process);
        }
    } else {
        let mut moved = false;
        let (attempted, error) = emit_bounded_trace_event(
            remaining,
            || match process {
                Some(process) => {
                    let executable = identities
                        .map(|store| store.lookup(process, ev.ts_ns))
                        .unwrap_or_else(|| {
                            crate::trace_identity::TraceExecutableView::unknown(
                                crate::trace_identity::TraceIdentityUnknown::NotSeeded,
                            )
                        });
                    let (line, counter_moved) =
                        tracer.on_event_process_with_executable(&ev, process, state, executable);
                    moved = counter_moved;
                    line
                }
                None => tracer.on_rejected_history(&ev),
            },
            stdout,
            stdout_open,
            out_file,
        );
        #[cfg(feature = "h6-reexec-diagnostic")]
        if ev.event_type == p11scope_ebpf_common::event_type::CALL
            && let Some(diag) = diagnostic
        {
            diag.trace_observation(
                process.is_some(),
                attempted,
                false,
                error.is_some(),
                *stdout_open,
            );
        }
        *write_error = error;
        if let Some(process) = process {
            // A printed line already reduced inside the render closure
            // (`moved` reports whether its counter moved); an
            // unattempted line reduces here instead.
            let counter_moved =
                (attempted && moved) || (!attempted && state.observe_process(process, &ev));
            if counter_moved {
                stash_pseudonym_counter(tracker, state, process);
            }
        }
    }
    Ok(())
}

fn drain_trace_events_from_with_identities<S: crate::events::BoundedRecordSource, W: Write>(
    drain: &mut crate::events::EventDrain<S>,
    (remaining, state, tracker, scope, tracer): TraceEventConsumers<'_, '_, '_, '_, '_>,
    identities: Option<&crate::trace_identity::TraceIdentityStore>,
    #[cfg(feature = "h6-reexec-diagnostic")] diagnostic: Option<
        &crate::attach::reexec_diagnostic::Diagnostic,
    >,
    (stdout, stdout_open, out_file): TraceEventOutputs<'_, '_, '_, W>,
    quantum: Option<usize>,
) -> Result<(u64, bool)> {
    let mut write_error = None;
    let mut reduction_error = None;
    let domain = drain.domain_id();
    let may_remain = drain.poll(quantum, |ev| {
        if let Err(error) = reduce_trace_event_with_identities(
            domain,
            (
                &mut *(remaining),
                &mut *(state),
                &mut *(tracker),
                scope,
                &mut *(tracer),
            ),
            identities,
            #[cfg(feature = "h6-reexec-diagnostic")]
            diagnostic,
            (&mut *(stdout), &mut *(stdout_open), &mut *(out_file)),
            &mut write_error,
            ev,
        ) {
            reduction_error = Some(error);
            return ControlFlow::Break(());
        }
        // Live only: the last permitted line ends the capture, and what is
        // still queued waits for the post-detach terminal drain, which reads
        // the ring whole for semantics regardless of the limit.
        if quantum.is_some() && matches!(*remaining, Some(0)) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    combine_trace_errors(reduction_error.map_or(Ok(()), Err), write_error)?;
    retire_due_exits(drain, state, tracker, false);
    // A reached live limit owns no more live work: the readiness loop must
    // not re-poll past it, and the terminal drain owns the remainder.
    let live_limited = quantum.is_some() && matches!(*remaining, Some(0));
    Ok((drain.take_malformed_delta(), may_remain && !live_limited))
}

/// Emits `LOST n events` when the ring buffer's loss counter has grown
/// since the last report — mandatory whenever it is nonzero, so a trace
/// that dropped events never ends silently.
fn report_trace_loss<W: Write>(
    session: &Session,
    last_reported_loss: &mut u64,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<()> {
    report_trace_loss_with(
        || metrics::kernel_evidence_with_gaps(session),
        last_reported_loss,
        stdout,
        stdout_open,
        out_file,
    )?;
    Ok(())
}

/// One evidence read becomes one loss report: exact ring loss emits the
/// level-triggered LOST line, and every unread cell rides the returned
/// typed unknown bitmask (`LEGACY_UNKNOWN_*`). An unread ring cell keeps
/// the last report instead of failing — the next exact tick self-heals —
/// so only a missing map or a sink error ends the capture.
fn report_trace_loss_with<W: Write>(
    read: impl FnOnce() -> Result<metrics::KernelEvidence>,
    last_reported_loss: &mut u64,
    stdout: &mut dyn Write,
    stdout_open: &mut bool,
    out_file: &mut Option<W>,
) -> Result<u64> {
    let evidence = read()?;
    let unknown = evidence.unknown_cells;
    if let Ok(lost) = metrics::ring_loss_from_evidence(&evidence)
        && lost > *last_reported_loss
    {
        if let Some(line) = trace::lost_line(lost) {
            emit_trace_line(&line, stdout, stdout_open, out_file)?;
        }
        *last_reported_loss = lost;
    }
    Ok(unknown)
}

/// Evidence built from the plan (skips, aliases, surface/vendor gaps), the
/// session (attach failures, object-capture status), the current reports
/// (in-flight count), and (profile mode only — always 0 in metrics mode)
/// the ring-buffer/semantic gap counters. Calls `.verdict()` itself before
/// returning, so callers must not call it again. `reload_ledger` hands over
/// the capture's staged disclosure ledger for the B17 projection (`None`
/// without a producer — the profile loops stage no semantic lane, so the
/// key stays absent there).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evidence_for(
    engine: &Engine,
    facts: render::CaptureFacts,
    attached_probes: usize,
    dynamic_per_offset_attached: bool,
    multi_attached: bool,
    attach_backend: render::AttachBackendEvidence,
    object_capture: render::ObjectCaptureEvidence,
    attach_failures: &[(u32, String)],
    reports: &[metrics::SlotReport],
    kernel_evidence: metrics::KernelEvidence,
    tracking_evidence: process::TrackingEvidence,
    malformed_records: u64,
    state: &semantics::State,
    provider_changed: bool,
    include_selection: bool,
    pause: crate::discovery::pause::PauseCounters,
    pause_engine_incomplete_retirements: u64,
    pause_refusal: Option<PauseRefusal>,
    child_still_running: Option<bool>,
    capture_tracking_degraded: bool,
    scheduling: render::SchedulingEvidence,
    uretprobe_override: Option<render::UretprobeOverride>,
    handoff_child_pid: Option<u32>,
    reload_ledger: Option<&InventoryCoordinator<OsProcessSource>>,
    unpublished_mechanisms: u64,
) -> render::Evidence {
    let semantic = state.semantic_evidence();
    // The frozen consumer map (plan Task 8 Step 2), in one place:
    //  * metrics and function attribution read the capture aggregate owners
    //    that `reports` already carries;
    //  * semantic attachment decisions read the active topology, which is
    //    `engine.plan()` and is deliberately NOT what evidence is built from;
    //  * final evidence, discovery, and the module heading read the sanitized
    //    capture facts below;
    //  * the coordinator's fields come only from its own finite aggregate.
    // Loader and pause identities are discarded before this point: nothing in
    // `facts` or `pause` can name a process, a path, or a proof.
    let plan = engine.plan();
    let mut scheduling = scheduling;
    scheduling.discovery_deferrals = engine.discovery_deferrals();
    // Internal-only, stderr-only, `skip-attribution` builds only: which site
    // raised each record the document is about to publish.
    attribution::report(&plan.skipped);
    let [
        discovery_ring_loss,
        discovery_state_failures,
        discovery_read_failures,
        discovery_truncated,
    ] = facts.discovery_losses();
    let pause_status = pause.status();
    let pid_descendant_gaps = engine.pid_descendant_gaps();
    let pid_descendant_gaps_admitted = engine.pid_descendant_gaps_admitted();
    let (member_stop_attached, member_stop_unattached) = engine.member_stop_coverage();
    let mut interface_selection = if include_selection {
        engine.interface_selection()
    } else {
        Default::default()
    };
    if pid_descendant_gaps > 0 {
        interface_selection.mark_descendant_gap();
    }
    let mut ev = render::Evidence {
        table_entries: facts.table_entries(),
        slots: facts.slots(),
        active_slots: facts.active_slots(),
        attached_probes,
        attach_failures: attach_failures
            .iter()
            .map(|(_, msg)| render::escape_controls(msg).into_owned())
            .collect(),
        aliased: plan
            .slots
            .iter()
            .filter(|s| s.aliased)
            .map(|s| s.names.clone())
            .collect(),
        skipped: plan
            .skipped
            .iter()
            .map(render::capture_skipped_out)
            .chain(
                engine
                    .table_gap_backstop_skips()
                    .iter()
                    .map(render::capture_skipped_out),
            )
            .collect(),
        discovery_retry_classes: engine.discovery_retry_classes(),
        pin_omission_notes: engine.settled_pin_omission_notes().to_vec(),
        semantic_unverified_slots: plan.semantic_unverified_slot_count(),
        in_flight_at_end: reports.iter().map(|r| r.in_flight).sum(),
        surfaces: plan.surfaces.clone(),
        vendor_interfaces: plan.vendor_interfaces,
        interface_list: plan.interface_list.clone(),
        event_loss: kernel_evidence.ring_loss,
        coverage_retired_slots: engine.coverage_retired_slots(),
        start_insert_failures: kernel_evidence.start_insert_failures,
        unmatched_returns: kernel_evidence.unmatched_returns,
        rv_update_failures: kernel_evidence.rv_update_failures,
        abi_refusals: kernel_evidence.abi_refusals,
        cgroup_scope_failures: kernel_evidence.cgroup_scope_failures,
        semantic_capture_failures: kernel_evidence.semantic_capture_failures
            + semantic.semantic_capture_failures,
        unregistered_mechanisms: kernel_evidence.unregistered_mechanisms,
        unpublished_mechanisms,
        template_tail_failures: kernel_evidence.template_tail_failures,
        process_tracking_fallbacks: tracking_evidence.fallbacks,
        process_tracking_failures: tracking_evidence
            .failures
            .saturating_add(u64::from(capture_tracking_degraded)),
        process_tracking_evictions: tracking_evidence.evictions,
        state_reconciliations: semantic.state_reconciliations,
        session_cancel_ambiguities: semantic.session_cancel_ambiguities,
        session_cancel_unknown_flags: semantic.session_cancel_unknown_flags,
        operation_state_imports: semantic.operation_state_imports,
        auth_state_ambiguities: semantic.auth_state_ambiguities,
        async_target_failures: semantic.async_target_failures,
        async_orphans: semantic.async_orphans,
        async_duplicates: semantic.async_duplicates,
        async_evictions: semantic.async_evictions,
        fork_state_ambiguities: semantic.fork_state_ambiguities,
        semantic_key_budget: state.key_limit(),
        semantic_state_drops: semantic.semantic_state_drops,
        mechanism_id_overflow: semantic.mechanism_id_overflow,
        unregistered_standard_layout_mechanisms: semantic.unregistered_standard_layout_mechanisms,
        standard_layout_slots: plan.standard_layout_slot_count(),
        standard_layout_evidence: plan
            .standard_layout_evidence()
            .into_iter()
            .map(str::to_string)
            .collect(),
        semantic_history_drops: semantic.semantic_history_drops,
        pending_at_end: state.pending_at_end(),
        malformed_records,
        orphan_ops: state.orphan_ops(),
        unmatched_closes: state.unmatched_closes(),
        shape_decode_failures: state.shape_decode_failures(),
        shape_decode_total_failures: state.total_shape_decode_failures(),
        templates_truncated: state.templates_truncated(),
        provider_changed,
        attach_gap_ms: facts.attach_gap_ms(),
        pause: match pause_status {
            PauseStatus::None => "none",
            PauseStatus::Sigstop => "sigstop",
            PauseStatus::Partial => "partial",
        },
        pause_attempts: pause.attempts,
        pause_confirmed: pause.confirmed,
        pause_partial: pause.partial,
        pause_unavailable: pause.unavailable,
        pause_engine_incomplete_retirements,
        pause_refused: pause_refusal.map(PauseRefusal::name),
        // Set only by `apply_snapshot_failure` from the terminal
        // snapshot: `evidence_for` never sees a degraded read.
        snapshot_failure: None,
        child_still_running,
        // Run-only like the child flag beside it: `Some` exactly when an
        // owned context exists, carrying the measured survivor count.
        run_tree_handed_back: child_still_running.map(|_| engine.run_tree_handed_back()),
        ring_accounting: render::RingAccountingEvidence::from_readings(
            &facts.ring_readings(),
            kernel_evidence.ring_loss,
        ),
        discovery_ring_loss,
        discovery_state_failures,
        discovery_read_failures,
        discovery_truncated,
        task_uprobe_link_losses: facts.task_uprobe_link_losses(),
        kernel_control: kernel_evidence.control.evidence(),
        loader_discovery: facts.loader_discovery(),
        interface_selection,
        attach_mechanisms: if include_selection {
            attach_mechanisms(attached_probes, dynamic_per_offset_attached, multi_attached)
        } else {
            Vec::new()
        },
        attach_backend,
        object_capture,
        exit_rescans: engine.exit_rescan_evidence(),
        pid_descendant_gaps,
        pid_descendant_gaps_admitted,
        member_stop_attached,
        member_stop_unattached,
        multi_rebuild_gaps: engine.multi_rebuild_gaps(),
        learned_staged_files: engine.learned_staged_files(),
        learned_event_loss: engine.learned_event_loss(),
        learned_cap_skipped: engine.learned_cap_skipped(),
        // 6.14 Option B: `None` unless extensive mode armed; the JSON
        // key is then omitted, never null.
        gap_exe_hints: engine.gap_exe_hints().copied(),
        // 7.10b: `None` unless the PID consumer armed; the JSON key
        // is then omitted, never null.
        target_exec_hints: engine.target_exec_hints(),
        // B17: the staged disclosure ledger projects post-hoc below;
        // captures without one keep the key absent, never zero.
        instance_reload_not_excluded: None,
        // Design §5.7: a live-learned attach key is protected only inside a
        // confirmed pause owner's window. An unaccounted debug-state hit is
        // what says a live window happened at all: hits whose records
        // resolved benignly loaded nothing the capture could have missed
        // calls through. The design forbids publishing a count, so this
        // only gates the verdict.
        // A manifest getter's table attaches after the getter returned it,
        // a window no pause covers (`run` pauses at loader hits only).
        unprotected_live_windows: usize::from(
            (facts.loader_discovery().hits > facts.loader_discovery().benign_hits
                && pause_status != PauseStatus::Sigstop)
                || engine.getter_manifest_active(),
        ),
        module_unresolved_slots: reports
            .iter()
            .filter(|report| report.module_unresolved)
            .count(),
        discovery: facts.discovery().clone(),
        scheduling,
        stop_quiescence: Default::default(),
        drain_proven: false,
        verdict_detail: render::VERDICT_CONCRETE_GAP,
        gap_classes: render::GapClasses::default(),
        stdout_data_sink: false,
        trace_truncated: false,
        uretprobe_override,
        handoff_child_pid,
        pid_namespace: crate::pidns::PidNamespaceEvidence::of(crate::pidns::numbering()),
        container_only_view: crate::pidns::container_only_warning_live(crate::pidns::numbering())
            .is_some(),
        p11scope_env: render::snapshot_process_env(),
        completeness: "UNKNOWN",
    };
    // B17 lane-backed producer: project the staged disclosure ledger
    // the capture handed over (`None` without a producer — the
    // profile loops stage no semantic lane, so the key stays absent
    // there). Profile-lane only: shares and verdicts never read it.
    ev.instance_reload_not_excluded =
        reload_ledger.and_then(|ledger| ledger.reload_not_excluded_evidence());
    // v0.7.2 metrics disclosure (controller ruling, option B): the
    // metrics lane never arms file learning, so providers mapped
    // only by short-lived processes that exited before any scan
    // examined them are never attached there. One typed scope row
    // names the mode gap when the capture actually lost
    // short-lived processes; profile and trace learn (with their
    // own rows) and owned runs learn from their own tree, so
    // neither owes this row. Mid-run admissions scanned their
    // mappers and attached their providers through the scan, so
    // the row files only for the never-observed remainder (gaps
    // past admitted): an all-admitted capture still reads PARTIAL
    // through the gap cause (pre-admission life is unobserved)
    // but files no scope row. Filed before the verdict so the
    // `skipped` cause carries it like every other named gap.
    // Processes whose memory re-scan failed while they exited: one
    // public record per distinct public form (the counts ride in
    // `exit_rescans`), filed before the verdict like every named gap.
    for skipped in engine.exit_rescan_skips() {
        let out = render::capture_skipped_out(&skipped);
        if !ev.skipped.contains(&out) {
            ev.skipped.push(out);
        }
    }
    if !include_selection
        && pid_descendant_gaps > pid_descendant_gaps_admitted
        && !engine.is_owned_run()
    {
        ev.skipped.push(render::capture_skipped_out(
            &crate::discovery::scan::Skipped {
                subject: render::METRICS_SHORT_LIVED_SUBJECT.into(),
                reason: render::METRICS_SHORT_LIVED_REASON.into(),
            },
        ));
    }
    ev.verdict_with_selection(include_selection);
    ev
}

/// Exercise the real capture projection from a retained Engine test route.
/// The route owns discovery, links and gap history; this adapter adds no gap fact.
#[cfg(test)]
pub(crate) fn physical_gap_public_evidence_for_test(engine: &Engine) -> [serde_json::Value; 3] {
    let state = semantics::State::new(engine.plan());
    let evidence = evidence_for(
        engine,
        engine.capture_facts(),
        0,
        false,
        false,
        Default::default(),
        render::ObjectCaptureEvidence::for_build(cfg!(feature = "stub-object-attributes")),
        &[],
        &[],
        metrics::KernelEvidence::default(),
        process::TrackingEvidence::default(),
        0,
        &state,
        false,
        true,
        Default::default(),
        0,
        None,
        None,
        false,
        render::SchedulingEvidence::default(),
        None,
        None,
        None,
        0,
    );
    let mut capture = render::CaptureMeta {
        started: "t0",
        ended: "t1",
        kernel: "test",
        policy: CapturePolicy::Allowlisted,
        scope: "pid",
        caller: None,
        ring_bytes: p11scope_ebpf_common::RING_BYTES,
        drain_interval_ms: 1000,
    };
    let profile = render::profile_json(
        &[],
        render::VersionedEvidence::wrap(&evidence),
        &state,
        &capture,
    )["evidence"]
        .clone();
    capture.policy = CapturePolicy::AggregateOnly;
    let metrics = render::json(&[], &evidence, &capture)["evidence"].clone();
    let trace = serde_json::from_str(
        trace::evidence_line(&evidence, CapturePolicy::Allowlisted)
            .strip_prefix("EVIDENCE ")
            .expect("public terminal evidence"),
    )
    .expect("valid public terminal evidence");
    [profile, metrics, trace]
}

fn attach_mechanisms(
    attached_probes: usize,
    dynamic_per_offset_attached: bool,
    multi_attached: bool,
) -> Vec<&'static str> {
    // Sorted to match the capture oracle (`mechanisms == sorted(set)`):
    // static singles and perf-attached dynamic loader/export probes
    // report "per-offset"; static multi group links and multi-attached
    // dynamic probes report "uprobe-multi".
    let mut mechanisms = Vec::new();
    if (attached_probes > 0 && !multi_attached) || dynamic_per_offset_attached {
        mechanisms.push("per-offset");
    }
    if multi_attached {
        mechanisms.push("uprobe-multi");
    }
    mechanisms
}

/// `SystemTime` → an RFC3339-ish UTC timestamp, no `chrono` dependency.
/// Civil-from-days conversion per Howard Hinnant's `civil_from_days`.
fn fmt_rfc3339(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (hour, min, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
#[path = "run/capture_loop_tests.rs"]
mod capture_loop_tests;

#[cfg(test)]
#[path = "run/cancellation_tests.rs"]
mod cancellation_tests;

// Test-only, crate-wide: ignored cells in other modules drive owned
// runs (which install the stop flag), so they hold the same guard.
#[cfg(test)]
pub(crate) use tests::ActualSignalTestGuard;

#[cfg(test)]
#[path = "history_tests.rs"]
mod history_tests;

#[cfg(test)]
mod correction1_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod trace_identity_consumer_tests;
