//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/run.rs

use super::*;

#[derive(Debug)]
pub(crate) struct PreparedExecutable {
    pub(super) path: PathBuf,
    pub(super) file: File,
    pub(super) identity: FileIdentity,
    pub(super) interpreter: PathBuf,
    pub(super) interpreter_file: File,
    pub(super) interpreter_identity: FileIdentity,
    pub(super) abi: ElfAbi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileIdentity {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) size: u64,
    pub(super) ctime: i64,
    pub(super) ctime_ns: i64,
}

impl FileIdentity {
    pub(super) fn of(metadata: &std::fs::Metadata) -> Self {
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
pub(super) const MAX_LAUNCH_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;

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

pub(super) fn resolve_program(program: &OsStr) -> io::Result<PathBuf> {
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
pub(super) fn resolve_program_in_path(
    program: &OsStr,
    path: Option<&OsStr>,
) -> io::Result<PathBuf> {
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
pub(super) enum LaunchKind {
    Elf,
    Script,
}

/// Whether `launch_file` starts with a `#!` line: a bounded two-byte
/// sniff, so only the magic is read, never the token or the body.
pub(super) fn is_script_launch(launch_file: &File) -> bool {
    use std::os::unix::fs::FileExt as _;
    let mut magic = [0u8; 2];
    launch_file.read_at(&mut magic, 0).is_ok() && magic == *b"#!"
}

/// Native-launch machine set for this build: the machines this
/// host's kernel runs natively (x86-64: EM_386 compat + EM_X86_64,
/// the base set; aarch64: EM_AARCH64 only). Structural ELF
/// classification elsewhere (manifest/scan admission) stays
/// arch-symmetric; native launch admission is the separate,
/// host-bound predicate — a foreign ELF is refused typed here
/// instead of failing later at exec or, under a binfmt handler,
/// running under the wrong BPF register/syscall model.
fn launch_machine_native(machine: u16) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        machine == 3 || machine == 62
    }
    #[cfg(target_arch = "aarch64")]
    {
        machine == 183
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = machine;
        false
    }
}

/// The ELF `e_machine` word of `launch_file`, if 20 header bytes read.
fn launch_e_machine(launch_file: &File) -> Option<u16> {
    use std::os::unix::fs::FileExt as _;
    let mut header = [0u8; 20];
    if launch_file.read_at(&mut header, 0).unwrap_or(0) != 20 {
        return None;
    }
    Some(u16::from_le_bytes([header[18], header[19]]))
}

/// Whether `launch_file` plausibly starts a conventional native ELF:
/// magic, 32/64-bit class, little-endian, native machine — the
/// structural gate without the table walk, read from the first 20
/// bytes. Used only past the launch snapshot cap, where a whole
/// read is refused: the kernel decides the rest at exec.
pub(super) fn is_elf_launch(launch_file: &File) -> bool {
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
        && launch_machine_native(machine)
}

/// The launch-file checks: a regular executable file, and either ELF
/// or a `#!` script. The single metadata read also yields the opened
/// identity a script exec re-verifies at the barrier, so the kind and
/// the identity describe the same file. Shared by the fail-fast
/// pre-fork refusal and `OwnedChild::spawn`'s own guard, so the early
/// refusal never weakens the guard at the fork.
pub(super) fn classify_launch_file(launch_file: &File) -> io::Result<(LaunchKind, FileIdentity)> {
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
        if let Some(machine) = launch_e_machine(launch_file) {
            if !launch_machine_native(machine) && !is_script_launch(launch_file) {
                use std::os::unix::fs::FileExt as _;
                let mut magic = [0u8; 4];
                if launch_file.read_at(&mut magic, 0).unwrap_or(0) == 4 && magic == *b"\x7fELF" {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "owned command is a foreign-architecture ELF executable \
                             (e_machine {machine}); this build launches native programs only"
                        ),
                    ));
                }
            }
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "owned command must be an ELF executable or a #! script",
        ));
    }
    match ElfSnapshot::read(launch_file) {
        Ok(_) => match launch_e_machine(launch_file) {
            // Structural classification admits foreign LP64 ELFs on
            // every host (scan admission); native launch does not.
            Some(machine) if !launch_machine_native(machine) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "owned command is a foreign-architecture ELF executable \
                         (e_machine {machine}); this build launches native programs only"
                ),
            )),
            Some(_) => Ok((LaunchKind::Elf, identity)),
            None => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "owned command must be an ELF executable or a #! script",
            )),
        },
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
pub(super) const SCRIPT_IDENTITY_MISMATCH: i32 = -1;

/// Checks that `path` still names the file the observer opened: device,
/// inode, size and ctime all equal the opened identity (`None`). Raw
/// syscalls only, so the pre-exec child can call it after dropping
/// privileges and before exec. Fail-closed either way: a path the
/// dropped child cannot stat returns its errno (what execve itself would
/// report, e.g. `EACCES` for a directory the target account cannot
/// search), and a different file returns `SCRIPT_IDENTITY_MISMATCH`.
pub(super) fn launch_path_check(path: &CStr, opened: FileIdentity) -> Option<i32> {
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
pub(super) const SNAP_LAUNCHER_DIR: &str = "/snap/bin";

/// The system launcher directory snapd manages on some installations:
/// the same launchers, the same confined start.
pub(super) const SNAP_SYSTEM_LAUNCHER_DIR: &str = "/var/lib/snapd/snap/bin";

/// The snap binary every launcher resolves to.
pub(super) const SNAP_BINARY: &str = "/usr/bin/snap";

/// The attach alternative named by the launcher refusals: a process that
/// is already running is observed by PID or by provider, never launched.
pub(super) const ATTACH_HINT: &str = "start the application normally and attach to it: find it with \
    `p11scope inspect --system`, then `p11scope profile --pid <pid>` or `p11scope profile \
    --system --module <provider.so>`";

/// A PATH candidate the real exec path would run: `metadata` (which follows
/// symlinks) succeeds, it is a regular file, and it has an execute bit.
/// Mirrors [`resolve_program_in_path`]'s skip rule (Sol-full F8), so the snap
/// pre-check refuses exactly when resolution would land in `/snap/bin`: a
/// dangling, non-executable or non-file shadow is skipped for the later
/// runnable candidate.
pub(super) fn snap_path_candidate_is_runnable(candidate: &Path) -> bool {
    std::fs::metadata(candidate)
        .map(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// Filesystem probes for the snap pre-check, injectable for tests:
/// `exists` is lstat existence, `is_runnable` is stat + file + exec
/// (mirroring resolution), `resolve` follows the whole chain
/// (production: `canonicalize`).
pub(super) struct SnapProbes<'a> {
    pub(super) exists: &'a dyn Fn(&Path) -> bool,
    pub(super) is_runnable: &'a dyn Fn(&Path) -> bool,
    pub(super) resolve: &'a dyn Fn(&Path) -> Option<PathBuf>,
}

/// `candidate` absolutized against `cwd` with `.` and `..` collapsed
/// lexically, without touching the filesystem: the launcher itself is a
/// symlink, so canonicalization would lose its directory.
pub(super) fn snap_spelling_absolute(candidate: &Path, cwd: &Path) -> PathBuf {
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
pub(super) fn snap_launcher_dir_contains(candidate: &Path, cwd: &Path) -> bool {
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
pub(super) fn snap_refusal_tail(name: &str) -> String {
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
pub(super) fn snap_refusal_error(name: &str, launcher: &str) -> io::Error {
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
pub(super) fn snap_run_refusal_error(app: Option<&str>, resolved: &str) -> io::Error {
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
pub(super) fn snap_launcher_refusal(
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
pub(super) fn script_interpreter(launch_file: &File) -> Option<String> {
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
pub(super) fn invoker_can_read_file(
    meta_uid: u32,
    meta_gid: u32,
    mode: u32,
    uid: u32,
    gid: u32,
) -> bool {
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
pub(super) fn visible_script_token(
    launch_file: &File,
    invoker: Option<(u32, u32)>,
) -> Option<String> {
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
pub(super) fn script_snap_refusal_error(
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
pub(super) fn invoker_for_runnable_check(user: Option<&OsStr>) -> Option<(u32, u32)> {
    ChildIdentity::for_run_selection(user)
        .ok()
        .map(|identity| (identity.uid, identity.gid))
}

/// Refuses a command that cannot run as an owned target by name, before
/// anything is forked. Name errors precede hazard errors: what cannot
/// run is refused before any kernel verdict is consulted.
pub(super) fn check_owned_target_runnable(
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
pub(super) fn check_owned_target_runnable_with(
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
pub(super) struct SelectedIdentity {
    pub(super) uid: libc::uid_t,
    pub(super) gid: libc::gid_t,
    pub(super) sudo_drop: bool,
}

/// One class per empty-plan skip: found-but-refused providers, mapped
/// files the scan could not examine, and discovery stops (ceilings,
/// stops, unavailable maps). Shared by [`empty_plan_hint`] and the
/// DR-K8S-5 `--cgroup` proof ([`empty_plan_is_clean`]) so the stderr
/// line and the refusal gate count found providers the same way.
pub(super) struct EmptyPlanClasses<'a> {
    pub(super) confirmed: Vec<&'a crate::discovery::scan::Skipped>,
    pub(super) unexamined: Vec<&'a crate::discovery::scan::Skipped>,
    pub(super) discovery_stops: Vec<&'a crate::discovery::scan::Skipped>,
}

impl EmptyPlanClasses<'_> {
    pub(super) fn is_clean(&self) -> bool {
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
pub(super) fn classify_empty_plan(plan: &crate::plan::AttachPlan) -> EmptyPlanClasses<'_> {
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
pub(super) fn empty_plan_is_clean(plan: &crate::plan::AttachPlan) -> bool {
    classify_empty_plan(plan).is_clean()
}

/// P1-3: the empty-plan line. A plan with zero modules but provider
/// skips names what was found and why it cannot be counted, instead
/// of claiming nothing was found (see [`classify_empty_plan`]).
/// Subjects and reasons are target-controlled bytes: escaped at this
/// terminal boundary.
pub(super) fn empty_plan_hint(scope: &ScopeArg, plan: &crate::plan::AttachPlan) -> String {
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
pub(super) fn empty_plan_skip_is_verified_absence(skip: &crate::discovery::scan::Skipped) -> bool {
    skip.reason
        .contains(crate::discovery::scan::NO_TABLE_FOUND_MARKER)
        || skip.reason == crate::discovery::scan::HINT_NOT_MAPPED_REASON
}

/// One `subject — reason` pair per skip, control-escaped, at most two
/// shown plus an "and K more" tail (the concise module-gaps width).
/// With `reasons_only` (discovery stops, whose segment lead already
/// names the subject), only the bare reasons are listed.
pub(super) fn empty_plan_pairs(
    skips: &[&crate::discovery::scan::Skipped],
    reasons_only: bool,
) -> String {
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
