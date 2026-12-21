//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Capture scope. The BPF side observes nothing until a filter is
//! installed — scope is always explicit, and system-wide capture requires
//! the explicit system scope, never a missing filter.

use crate::attach::{CapturePolicy, Scope};
use anyhow::{Context as _, Result, bail};
use aya::Ebpf;
use aya::maps::{Array, CgroupArray, HashMap};
use p11scope_ebpf_common::{
    CFG_FLAGS, FLAG_CGROUP_FILTER, FLAG_PAUSE_ENABLED, FLAG_PID_FILTER, FLAG_POLICY_INVENTORY,
    FLAG_SYSTEM_FILTER, FLAG_TRACK_SHORT_LIVED, valid_config, valid_inventory_config,
};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

// The bounded inventory collector is wired by the cgroup integration packages.
#[allow(dead_code)]
pub(crate) mod inventory_cgroup;

/// Opens and retains a cgroup directory for userspace walking and kernel publication.
/// Every path component must be a real directory: symlinks are refused
/// (ELOOP surfaces as a loud error) so scope can never silently wander.
pub fn cgroup(path: &Path) -> Result<Scope> {
    use std::os::unix::fs::MetadataExt as _;
    let dir =
        open_cgroup_dir(path).with_context(|| format!("reading cgroup path {}", path.display()))?;
    let id = dir
        .metadata()
        .with_context(|| format!("reading cgroup path {}", path.display()))?
        .ino();
    Ok(Scope::Cgroup {
        id,
        path: path.to_path_buf(),
        dir: Arc::new(dir),
    })
}

/// `CGROUP2_SUPER_MAGIC` from `<linux/magic.h>`.
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// A cgroup v2 subgroup owned by one `run`: the owned child is placed in
/// it before its barrier release, so every descendant is born in scope.
/// Dropping removes the directory best-effort; a nonempty directory
/// (handed-back survivors still in it) is left in place, never forced —
/// but never silently: the retention notice names it for the operator.
#[derive(Debug)]
pub struct RunCgroup {
    path: PathBuf,
    cgroup_root: PathBuf,
    verbose: bool,
}

impl RunCgroup {
    /// Creates the run subgroup directly under `base`. Tests pass a
    /// tmpfs dir; production must use [`RunCgroup::create_under_observer`]
    /// instead, under the observer's own cgroup; that is the root only
    /// when the observer itself runs in the root cgroup. No controllers
    /// are enabled, so the subgroup itself carries no resource state;
    /// the cgroup2 proof stays with scope construction (`capture_cgroup`),
    /// which must build on this path before use.
    pub fn create(base: &Path) -> Result<Self> {
        let production_root = Path::new("/sys/fs/cgroup");
        let cgroup_root = if base.starts_with(production_root) {
            production_root.to_path_buf()
        } else {
            base.to_path_buf()
        };
        Self::create_with_root(base, &cgroup_root)
    }

    fn create_with_root(base: &Path, cgroup_root: &Path) -> Result<Self> {
        let path = base.join(
            run_cgroup_name()
                .with_context(|| format!("naming a run cgroup under {}", base.display()))?,
        );
        std::fs::create_dir(&path)
            .with_context(|| format!("creating run cgroup {}", path.display()))?;
        Ok(Self {
            path,
            cgroup_root: cgroup_root.to_path_buf(),
            verbose: false,
        })
    }

    /// Creates the run subgroup under the observer's own cgroup (see
    /// [`observer_run_cgroup_base`]): the command keeps its ancestor
    /// limits and unit kill semantics, and no resource controllers are
    /// touched. Any failure (unreadable membership, no v2 line,
    /// permission, delegation) degrades the run to its exact child; the
    /// caller must never fall back to the cgroup root. The group lives
    /// under the observer's own cgroup; that is the root only when the
    /// observer itself runs in the root cgroup.
    pub fn create_under_observer(cgroup_root: &Path) -> Result<Self> {
        let base = observer_run_cgroup_base(cgroup_root)?;
        Self::create_with_root(&base, cgroup_root)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The cgroup v2 mount root `/proc/<pid>/cgroup` paths are relative to.
    pub fn cgroup_root(&self) -> &Path {
        &self.cgroup_root
    }

    /// Whether the retention notice may name the full cgroup path: only
    /// under `-v`. By default it names the leaf only, since the full
    /// path carries the observer's UID/session slices.
    pub fn set_verbose(&mut self, verbose: bool) {
        self.verbose = verbose;
    }

    /// Moves the whole process `pid` into the run cgroup and proves the
    /// landing via `/proc/<pid>/cgroup`: a misplaced child would flip
    /// every later scope assertion, so a silent miss fails here instead.
    /// The readback is relative to the v2 mount root, so it joins with
    /// the stored cgroup root — never with the run cgroup's own parent,
    /// which is the observer's nested base, not the root.
    pub fn place(&self, pid: u32) -> Result<()> {
        std::fs::write(self.path.join("cgroup.procs"), format!("{pid}\n"))
            .with_context(|| format!("moving {pid} to run cgroup {}", self.path.display()))?;
        let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .with_context(|| format!("reading the cgroup of {pid}"))?;
        let relative = parse_cgroup_v2_relative(&text)
            .with_context(|| format!("no cgroup v2 entry for process {pid}: {text:?}"))?;
        let placed = self.cgroup_root.join(relative);
        anyhow::ensure!(
            placed == self.path,
            "process {pid} did not land in {} (in {})",
            self.path.display(),
            placed.display()
        );
        Ok(())
    }

    /// Members still present in the run cgroup, excluding `pid` (the
    /// direct child, settled separately): the handed-back survivor
    /// count. Presence, not aliveness, is what's measured.
    pub fn survivors_excluding(&self, pid: u32) -> std::io::Result<u64> {
        let members = std::fs::read_to_string(self.path.join("cgroup.procs"))?;
        Ok(members
            .lines()
            .filter_map(|line| line.trim().parse::<u32>().ok())
            .filter(|member| *member != pid)
            .count() as u64)
    }

    /// Removes the directory best-effort, returning the
    /// operator-facing retention notice when it survives: an empty
    /// or already-gone directory stays silent.
    fn remove_best_effort(&self) -> Option<String> {
        match std::fs::remove_dir(&self.path) {
            Ok(()) => None,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => Some(self.retention_notice()),
        }
    }

    /// Who keeps the directory alive, by count from the membership
    /// file (never PIDs): the operator removes the named path once
    /// its members exit. An unreadable file reads as empty rather
    /// than refusing the notice. By default the notice names the leaf
    /// only; the full path (which carries UID/session slices) appears
    /// only when verbose was armed.
    fn retention_notice(&self) -> String {
        let members = std::fs::read_to_string(self.path.join("cgroup.procs"))
            .map(|text| {
                text.lines()
                    .filter_map(|line| line.trim().parse::<u32>().ok())
                    .count()
            })
            .unwrap_or(0);
        let held = if members == 1 {
            "1 member is".to_string()
        } else {
            format!("{members} members are")
        };
        let shown = if self.verbose {
            self.path.display().to_string()
        } else {
            self.path
                .file_name()
                .and_then(|leaf| leaf.to_str())
                .unwrap_or("p11scope-run-unknown")
                .to_string()
        };
        format!(
            "p11scope: the run cgroup {shown} is retained: {held} still present; remove it after they exit"
        )
    }
}

impl Drop for RunCgroup {
    fn drop(&mut self) {
        if let Some(notice) = self.remove_best_effort() {
            eprintln!("{notice}");
        }
    }
}

/// One run-subgroup leaf name: fixed prefix plus 64 bits from `getrandom`
/// as lowercase hex. Random, never the observer PID: a best-effort
/// cgroup label may publish the name, and profile output never carries
/// PIDs.
pub fn run_cgroup_name() -> Result<String> {
    let mut word = [0u8; 8];
    let mut filled = 0;
    while filled < word.len() {
        // SAFETY: the slice is live and entirely writable; getrandom
        // writes at most the remaining length, with no other effects.
        let got =
            unsafe { libc::getrandom(word[filled..].as_mut_ptr().cast(), word.len() - filled, 0) };
        if got < 0 {
            let errno = std::io::Error::last_os_error();
            if errno.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(errno).context("reading run cgroup randomness");
        }
        if got == 0 {
            return Err(std::io::Error::other("getrandom returned no randomness"))
                .context("reading run cgroup randomness");
        }
        filled += got as usize;
    }
    Ok(format!("p11scope-run-{:016x}", u64::from_ne_bytes(word)))
}

/// The cgroup v2 path of a `/proc/<pid>/cgroup` text, relative to the v2
/// mount: the `0::` line with its leading slash stripped (`0::/` is the
/// mount itself, `Some("")`). `None` when no v2 line exists.
pub fn parse_cgroup_v2_relative(text: &str) -> Option<&str> {
    text.lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(|path| path.strip_prefix('/').unwrap_or(path))
}

/// The observer's own cgroup directory under `cgroup_root`
/// (production: `/sys/fs/cgroup`), from a `/proc/self/cgroup` text:
/// the v2 relative path joined to the root. The kernel never emits
/// `..`, but a parent component is refused anyway so the base can
/// never escape the root. Without a v2 line the run must degrade,
/// never guess a base.
pub fn observer_run_cgroup_base_from_text(
    cgroup_root: &Path,
    proc_self_cgroup_text: &str,
) -> Result<PathBuf> {
    let relative = parse_cgroup_v2_relative(proc_self_cgroup_text)
        .with_context(|| "the observer has no cgroup v2 membership".to_string())?;
    if relative.split('/').any(|component| component == "..") {
        bail!("the observer cgroup path escapes its root");
    }
    Ok(cgroup_root.join(relative))
}

/// The observer's own cgroup directory: [`observer_run_cgroup_base_from_text`]
/// over the live `/proc/self/cgroup`.
pub fn observer_run_cgroup_base(cgroup_root: &Path) -> Result<PathBuf> {
    let text = std::fs::read_to_string("/proc/self/cgroup")
        .context("reading the observer cgroup membership")?;
    observer_run_cgroup_base_from_text(cgroup_root, &text)
}

/// Proves the owned path's scope names the owned child: PID scope by
/// exact equality, cgroup scope by live membership through the retained
/// descriptor (never the path). System scope never names one child.
pub fn scope_names_child(scope: &Scope, pid: u32) -> Result<()> {
    match scope {
        Scope::Pid(scope_pid) => {
            if *scope_pid == pid {
                Ok(())
            } else {
                bail!("owned scope names PID {scope_pid}, not the owned child {pid}")
            }
        }
        Scope::Cgroup { dir, .. } => {
            let members =
                std::fs::read_to_string(format!("/proc/self/fd/{}/cgroup.procs", dir.as_raw_fd()))
                    .with_context(|| {
                        format!("reading cgroup scope membership for the owned child {pid}")
                    })?;
            let member = members
                .lines()
                .filter_map(|line| line.trim().parse::<u32>().ok())
                .any(|member| member == pid);
            if member {
                Ok(())
            } else {
                bail!("the owned child {pid} is not a member of its cgroup scope")
            }
        }
        Scope::System => bail!("system scope never names one owned child"),
    }
}

/// `--cgroup` as an operator names it (M-3): [`cgroup`] plus proof, taken
/// from the retained directory with `fstatfs`, that it lives on cgroup v2.
/// A plain directory would otherwise be accepted as a scope whose inode no
/// task ever matches — a full-duration capture of nothing that exits 0 —
/// and `/` would send discovery walking the whole filesystem.
pub fn capture_cgroup(path: &Path) -> Result<Scope> {
    let scope = cgroup(path)?;
    let Scope::Cgroup { dir, .. } = &scope else {
        unreachable!("cgroup() returns a cgroup scope")
    };
    let magic =
        filesystem_magic(dir).with_context(|| format!("reading cgroup path {}", path.display()))?;
    if magic != CGROUP2_SUPER_MAGIC {
        bail!(
            "--cgroup {}: not a cgroup v2 directory (its filesystem magic is {magic:#x}, not \
             cgroup2's {CGROUP2_SUPER_MAGIC:#x}); name a directory under /sys/fs/cgroup, for \
             example /sys/fs/cgroup/system.slice/<unit>.service",
            path.display()
        );
    }
    Ok(scope)
}

fn filesystem_magic(dir: &File) -> std::io::Result<u64> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `fstatfs` fills the buffer on success; the fd is open.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the successful call above initialized `stat`.
    let stat = unsafe { stat.assume_init() };
    // `f_type` is signed on glibc and unsigned on musl; the magic fits both.
    #[allow(clippy::unnecessary_cast)]
    Ok(stat.f_type as u64)
}

/// Best-effort human label for a `cgroup_id`, for the per-cgroup profile
/// breakdown (`render::profile_json`'s `cgroups[]`): walks `root` (the
/// caller passes `/sys/fs/cgroup`) looking for the one directory whose
/// inode matches `target`, returning its path relative to `root` (e.g.
/// `"kubepods.slice/kubepods-pod1234.slice/cri-containerd-abcd.scope"`).
/// A run cgroup (`p11scope-run-*`) and any sub-cgroup the workload made
/// below it publish from the `p11scope-run-*` component on: the components
/// above it would carry the observer's UID/session slices.
/// `None` when no match is found anywhere under `root` — an absent label
/// is fine, a wrong one is not: this never guesses, and a cgroup that has
/// since been removed (the capture ended, the container exited) simply
/// yields no label rather than a stale or mismatched one.
pub fn label(root: &Path, target: u64) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if std::fs::metadata(&dir).is_ok_and(|md| md.ino() == target) {
            let relative = dir.strip_prefix(root).ok()?;
            if relative.as_os_str().is_empty() {
                return None;
            }
            if let Some(run) = relative.iter().position(|component| {
                component
                    .to_str()
                    .is_some_and(|name| name.starts_with("p11scope-run-"))
            }) {
                let published: PathBuf = relative.iter().skip(run).collect();
                return Some(published.display().to_string());
            }
            return Some(relative.display().to_string());
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    stack.push(entry.path());
                }
            }
        }
    }
    None
}

fn publish_cgroup_fd_with(dir: &File, set: impl FnOnce(File) -> Result<()>) -> Result<()> {
    set(dir.try_clone()?)
}

/// Opens a cgroup directory without following any symlink component:
/// openat2 `RESOLVE_NO_SYMLINKS` first, then a per-component `O_NOFOLLOW`
/// walk when the kernel or seccomp refuses openat2 itself. Mirrors the
/// `output.rs` directory opener minus its trust validation, which is an
/// output-path concern, not a scope concern.
fn open_cgroup_dir(path: &Path) -> std::io::Result<File> {
    match openat2_nofollow_dir(path) {
        Ok(dir) => Ok(dir),
        Err(error) if matches!(error.raw_os_error(), Some(code) if code == libc::ENOSYS || code == libc::EPERM) => {
            open_dir_nofollow_walk(path)
        }
        Err(error) => Err(symlink_loud_error(error)),
    }
}

fn symlink_loud_error(error: std::io::Error) -> std::io::Error {
    if error.raw_os_error() == Some(libc::ELOOP) {
        std::io::Error::other("cgroup path contains a symlink, which scope refuses to follow")
    } else {
        error
    }
}

fn openat2_nofollow_dir(path: &Path) -> std::io::Result<File> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
    })?;
    // SAFETY: open_how is a plain kernel input struct; zero initializes all
    // fields not used by this call, including future non-exhaustive fields.
    let mut how = unsafe { std::mem::zeroed::<libc::open_how>() };
    how.flags = (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS;
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if fd == -1 {
        Err(symlink_loud_error(std::io::Error::last_os_error()))
    } else {
        Ok(unsafe { File::from_raw_fd(fd as _) })
    }
}

fn open_dir_nofollow_walk(path: &Path) -> std::io::Result<File> {
    use std::os::unix::ffi::OsStrExt as _;
    if !path.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "cgroup fallback walk requires an absolute path",
        ));
    }
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    let root = std::ffi::CString::new("/").expect("root has no NUL");
    let fd = unsafe { libc::open(root.as_ptr(), flags) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    let mut directory = unsafe { File::from_raw_fd(fd) };
    for component in path.components() {
        let std::path::Component::Normal(name) = component else {
            match component {
                std::path::Component::RootDir | std::path::Component::CurDir => continue,
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "cgroup fallback walk rejects parent or prefix components",
                    ));
                }
            }
        };
        let name = std::ffi::CString::new(name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path contains a NUL byte")
        })?;
        let fd = unsafe { libc::openat(directory.as_raw_fd(), name.as_ptr(), flags) };
        if fd == -1 {
            return Err(symlink_loud_error(std::io::Error::last_os_error()));
        }
        directory = unsafe { File::from_raw_fd(fd) };
    }
    Ok(directory)
}

/// Publishes one exact scope and policy and verifies every supported
/// readback. The retained cgroup descriptor is cloned into the kernel map.
pub(crate) fn publish(
    ebpf: &mut Ebpf,
    scope: &Scope,
    policy: CapturePolicy,
    generation_token: Option<u64>,
    track_short_lived: bool,
    pid_start: Option<u64>,
    owned_pid: Option<u32>,
) -> Result<()> {
    publish_detailed_with(
        scope,
        policy,
        generation_token,
        track_short_lived,
        pid_start,
        owned_pid,
        &mut EbpfScopeIo(ebpf),
    )
}

/// I4: the PID scope target's thread-group start tick (clock ticks since
/// boot, the `/proc/PID/stat` field 22 the kernel compares), read while
/// the target is alive at scope publication. `None` for cgroup/system
/// scopes, which the witness never binds. When the caller holds the
/// selected or owned pin, the fresh read must equal the pin's retained
/// start time and the pin must still be the same process; anything else
/// refuses loudly instead of binding a PID reused during the object
/// load. Without a pin there is no earlier identity to contradict, so
/// the fresh read stands. A dead target refuses loudly here instead of
/// publishing a number-only scope for a marker build.
pub(crate) fn pid_start_tick_of(
    scope: &Scope,
    pin: Option<&crate::process::PidPin>,
) -> Result<Option<u64>> {
    match scope {
        Scope::Pid(pid) => {
            // I4 minor: field 22 adds the reader's time-namespace
            // boottime offset; a skewed reader would bind a tick the
            // kernel never matches, so PID births refuse loudly here
            // instead of failing closed silently.
            if reader_timens_skews_boottime()? {
                bail!(
                    "refusing PID_START_TICK for PID scope target {pid}: nonzero time-namespace boottime offset (/proc/self/timens_offsets)"
                );
            }
            let fresh = crate::process::process_start_time(*pid)
                .with_context(|| format!("reading the start time of PID scope target {pid}"))?;
            if let Some(pin) = pin {
                if pin.start_time() != Some(fresh) {
                    bail!(
                        "refusing PID_START_TICK for PID scope target {pid}: the fresh start tick {fresh} differs from the pinned {:?}",
                        pin.start_time()
                    );
                }
                if !pin.still_the_same() {
                    bail!(
                        "refusing PID_START_TICK for PID scope target {pid}: the pinned process is no longer the same"
                    );
                }
            }
            Ok(Some(fresh))
        }
        Scope::Cgroup { .. } | Scope::System => Ok(None),
    }
}

/// I4: whether publication reads the PID witness: only PID scope on an
/// object carrying the witness map; anything else skips the read.
pub(crate) fn reads_pid_witness(scope: &Scope, has_witness_map: bool) -> bool {
    has_witness_map && matches!(scope, Scope::Pid(_))
}

/// I4 minor: whether `text` (the content of `/proc/self/timens_offsets`)
/// shows a nonzero boottime offset. `/proc/PID/stat` field 22 adds the
/// reader's time-namespace boottime offset, so a skewed reader would
/// bind a tick the kernel never matches. `None` when the boottime line
/// is missing or malformed; callers fail closed.
fn timens_boottime_offset(text: &str) -> Option<bool> {
    let line = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some("boottime"))?;
    let fields: Vec<&str> = line.split_whitespace().skip(1).collect();
    if fields.is_empty() {
        return None;
    }
    let mut offset = false;
    for field in fields {
        offset |= field.parse::<i64>().ok()? != 0;
    }
    Some(offset)
}

/// I4 minor: whether this process's time namespace skews the boottime
/// clock the PID witness reads through. An absent file (no
/// time-namespace support) means no skew; anything unreadable fails
/// closed toward refusal.
pub(crate) fn reader_timens_skews_boottime() -> Result<bool> {
    let text = match std::fs::read_to_string("/proc/self/timens_offsets") {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error).context("reading /proc/self/timens_offsets"),
    };
    Ok(timens_boottime_offset(&text).unwrap_or(true))
}

pub(crate) fn publish_inventory(ebpf: &mut Ebpf, scope: &Scope, callers: bool) -> Result<()> {
    publish_inventory_with(
        scope,
        inventory_exe_identity_armed(callers, scope),
        &mut EbpfScopeIo(ebpf),
    )
}

/// Exe identity for unidentified callers: the bit arms only where the (ticket, exe)
/// join is possible — the Callers flavor outside PID scope. The
/// Global flavor stamps no EXEC ticket and PID scope never acquires
/// one, so arming there would capture unjoinable, unpublished exe
/// data; both stay on the plain config.
pub(crate) fn inventory_exe_identity_armed(callers: bool, scope: &Scope) -> bool {
    callers && !matches!(scope, Scope::Pid(_))
}

fn scope_flag(scope: &Scope) -> u64 {
    match scope {
        Scope::Pid(_) => FLAG_PID_FILTER,
        Scope::Cgroup { .. } => FLAG_CGROUP_FILTER,
        Scope::System => FLAG_SYSTEM_FILTER,
    }
}

fn publish_detailed_with(
    scope: &Scope,
    policy: CapturePolicy,
    generation_token: Option<u64>,
    track_short_lived: bool,
    pid_start: Option<u64>,
    owned_pid: Option<u32>,
    io: &mut impl ScopePublicationIo,
) -> Result<()> {
    if generation_token == Some(0) {
        bail!("pause generation token must be non-zero");
    }
    // The owned child rides beside the scope: a run-tree session
    // publishes its pause row next to the cgroup filter, a degraded
    // exact-PID run beside the matching PID. Anything else — an
    // anonymous cgroup generation, a mismatched PID, any owned child
    // on system scope — refuses before any map write.
    match (scope, generation_token, owned_pid) {
        (Scope::Pid(pid), _, Some(owned)) if *pid != owned => {
            bail!("owned child PID {owned} does not match selected PID {pid}")
        }
        (Scope::Cgroup { .. }, Some(_), None) => {
            bail!("pause generation on cgroup scope requires the owned child")
        }
        (Scope::Cgroup { .. }, Some(_), Some(owned)) => {
            scope_names_child(scope, owned)?;
        }
        (Scope::System, Some(_), _) => {
            bail!("pause generation requires PID or run-cgroup scope")
        }
        (Scope::System, None, Some(_)) => {
            bail!("system scope never names one owned child")
        }
        _ => {}
    }
    // 6.14 Option B: the extensive CONFIG bit publishes for Detailed
    // policies only; a counter policy refuses before any map writes.
    if track_short_lived && !policy.allows_track_short_lived() {
        bail!(
            "--track-short-lived arms Detailed captures only; refusing it for counter mode {}",
            policy
                .counter_mode()
                .expect("non-Detailed policy here is a counter policy")
                .name()
        );
    }
    let pause_flag = generation_token.map_or(0, |_| FLAG_PAUSE_ENABLED);
    // 6.14 Option B: extensive mode arms the kernel exe-identity read
    // on EXEC. Default off; inventory never sets this bit.
    let extensive_flag = if track_short_lived {
        FLAG_TRACK_SHORT_LIVED
    } else {
        0
    };
    let config = scope_flag(scope) | policy.config_bit() | pause_flag | extensive_flag;
    if !valid_config(config) {
        bail!("refusing invalid CONFIG {config:#x}");
    }
    publish_validated_scope_with(
        scope,
        generation_token.unwrap_or(1),
        config,
        false,
        pid_start,
        // The pause row exists only beside a generation: without one
        // the owned child rides through untouched and the cgroup
        // filter publishes bare.
        owned_pid.filter(|_| generation_token.is_some()),
        io,
    )
}

fn publish_inventory_with(
    scope: &Scope,
    exe_identity: bool,
    io: &mut impl ScopePublicationIo,
) -> Result<()> {
    // PID scope stamps no EXEC ticket, so the exe word would
    // be unjoinable there; refuse before any map operation rather
    // than capture data the join can never consume.
    if exe_identity && matches!(scope, Scope::Pid(_)) {
        bail!("refusing exe identity for PID scope inventory: no EXEC ticket to join it to");
    }
    let extensive_flag = if exe_identity {
        FLAG_TRACK_SHORT_LIVED
    } else {
        0
    };
    let config = scope_flag(scope) | FLAG_POLICY_INVENTORY | extensive_flag;
    if !valid_inventory_config(config) {
        bail!("refusing invalid Inventory CONFIG {config:#x}");
    }
    // Inventory objects never carry the witness map, so no witness is
    // published here even for PID scope.
    publish_validated_scope_with(scope, 1, config, true, None, None, io)
}

// Only the two mode-specific wrappers above construct the validated config.
// Sharing map I/O does not allow Inventory to pass a Detailed policy validator.
fn publish_validated_scope_with(
    scope: &Scope,
    token: u64,
    config: u64,
    reserved_config_zero: bool,
    pid_start: Option<u64>,
    owned_pid: Option<u32>,
    io: &mut impl ScopePublicationIo,
) -> Result<()> {
    let mut expected_pids = BTreeMap::new();
    let mut expected_starts = BTreeMap::new();
    match scope {
        Scope::Pid(pid) => {
            if *pid == 0 {
                bail!("pid must be non-zero");
            }
            io.insert_pid(*pid, token)
                .context("publishing PID_FILTER")?;
            expected_pids.insert(*pid, token);
            // I4: the witness rides next to the PID. Objects without
            // the witness map (builds that carry no marker to bind)
            // skip it; anything published reads back exactly, or the
            // publication is refused rather than falling back.
            if let Some(tick) = pid_start
                && io
                    .insert_pid_start(*pid, tick)
                    .context("publishing PID_START_TICK")?
            {
                expected_starts.insert(*pid, tick);
            }
        }
        Scope::Cgroup { dir, .. } => {
            // CgroupArray has no userspace lookup; its exact metadata and
            // successful publication of this retained FD are the content proof.
            publish_cgroup_fd_with(dir, |directory| io.insert_cgroup(directory))
                .context("publishing CGROUP_FILTER")?;
            // The run-tree pause row: the owned child's generation
            // token, proven a member above. The exact readback below
            // covers the row too.
            if let Some(owned) = owned_pid {
                io.insert_pid(owned, token)
                    .context("publishing PID_FILTER")?;
                expected_pids.insert(owned, token);
            }
        }
        Scope::System => {}
    }
    if io.read_pids().context("reading PID_FILTER")? != expected_pids {
        bail!("PID_FILTER exact readback differs from the selected scope");
    }
    if io.read_pid_starts().context("reading PID_START_TICK")? != expected_starts {
        bail!("PID_START_TICK exact readback differs from the selected scope");
    }
    io.write_config(CFG_FLAGS, config)
        .context("publishing CONFIG")?;
    let readback = io.read_config(CFG_FLAGS).context("reading CONFIG flags")?;
    if readback != config {
        bail!("CONFIG exact readback {readback:#x} differs from {config:#x}");
    }
    if reserved_config_zero && io.read_config(1).context("reading reserved CONFIG cell")? != 0 {
        bail!("Inventory CONFIG reserved cell 1 must remain zero");
    }
    Ok(())
}

trait ScopePublicationIo {
    fn insert_pid(&mut self, pid: u32, token: u64) -> Result<()>;
    /// Publishes the PID witness, returning whether the object carries
    /// the witness map. `Ok(false)` (no map, nothing published) is the
    /// honest shape for builds without a marker to bind; a present but
    /// misshapen map errors loudly instead of skipping.
    fn insert_pid_start(&mut self, pid: u32, tick: u64) -> Result<bool>;
    fn insert_cgroup(&mut self, directory: File) -> Result<()>;
    fn read_pids(&mut self) -> Result<BTreeMap<u32, u64>>;
    /// The exact witness contents: empty when the object carries no
    /// witness map, exactly what was published otherwise.
    fn read_pid_starts(&mut self) -> Result<BTreeMap<u32, u64>>;
    fn write_config(&mut self, index: u32, value: u64) -> Result<()>;
    fn read_config(&mut self, index: u32) -> Result<u64>;
}

struct EbpfScopeIo<'a>(&'a mut Ebpf);
impl ScopePublicationIo for EbpfScopeIo<'_> {
    fn insert_pid(&mut self, pid: u32, token: u64) -> Result<()> {
        let mut map: HashMap<_, u32, u64> =
            HashMap::try_from(self.0.map_mut("PID_FILTER").context("PID_FILTER map")?)?;
        map.insert(pid, token, 0)?;
        Ok(())
    }

    fn insert_pid_start(&mut self, pid: u32, tick: u64) -> Result<bool> {
        let Some(map) = self.0.map_mut("PID_START_TICK") else {
            return Ok(false);
        };
        let mut starts: HashMap<_, u32, u64> =
            HashMap::try_from(map).context("PID_START_TICK map")?;
        starts.insert(pid, tick, 0)?;
        Ok(true)
    }

    fn insert_cgroup(&mut self, directory: File) -> Result<()> {
        let mut groups: CgroupArray<_> = CgroupArray::try_from(
            self.0
                .map_mut("CGROUP_FILTER")
                .context("CGROUP_FILTER map")?,
        )?;
        groups.set(0, directory, 0)?;
        Ok(())
    }

    fn read_pids(&mut self) -> Result<BTreeMap<u32, u64>> {
        let map: HashMap<_, u32, u64> =
            HashMap::try_from(self.0.map("PID_FILTER").context("PID_FILTER map")?)?;
        Ok(map.iter().collect::<Result<_, _>>()?)
    }

    fn read_pid_starts(&mut self) -> Result<BTreeMap<u32, u64>> {
        let Some(map) = self.0.map("PID_START_TICK") else {
            return Ok(BTreeMap::new());
        };
        let starts: HashMap<_, u32, u64> = HashMap::try_from(map).context("PID_START_TICK map")?;
        Ok(starts.iter().collect::<Result<_, _>>()?)
    }

    fn write_config(&mut self, index: u32, value: u64) -> Result<()> {
        let mut map: Array<_, u64> =
            Array::try_from(self.0.map_mut("CONFIG").context("CONFIG map")?)?;
        map.set(index, value, 0)?;
        Ok(())
    }

    fn read_config(&mut self, index: u32) -> Result<u64> {
        let map: Array<_, u64> = Array::try_from(self.0.map("CONFIG").context("CONFIG map")?)?;
        Ok(map.get(&index, 0)?)
    }
}

#[cfg(test)]
#[path = "scope/inventory_tests.rs"]
mod inventory_tests;

#[cfg(test)]
mod tests;
