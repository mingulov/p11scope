//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Whether attaching a uretprobe would kill the process being observed.
//!
//! Linux 6.11 moved uretprobes to a syscall trampoline: when a probed function
//! returns, the kernel makes the **target** issue `__NR_uretprobe` from a
//! trampoline page. A seccomp filter that does not allow that number therefore
//! fires on a syscall the target never wrote. Until the upstream passthrough
//! fix (`cf6cb56ef244`, 6.14-rc2) that killed the target with SIGSYS on the
//! first return, and delivered zero events in exchange. All five of this
//! tool's uretprobes are on that path.
//!
//! Measured 2026-09-05 (`scripts/matrix/verify-uretprobe-seccomp.sh`, and
//! `docs/notes/2026-09-05-kernel-and-config-test-matrix.md` §5): Ubuntu
//! `6.11.0-17` is affected and `6.11.0-29` is clean — same upstream minor,
//! same distro, one SRU apart. **The affected set is not a version range**, so
//! nothing here may consult `uname`; that is the same mistake `c1e1192` fixed
//! in `doctor`. The verdict comes from actually running the mechanism against
//! a child of our own.

use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::caps::CAP_SYS_ADMIN_BIT;
use anyhow::{Context, Result, anyhow};
use aya::Ebpf;
use aya::programs::{ProbeKind, UProbe};

/// x86-64 `__NR_uretprobe`. The syscall exists only on kernels that use the
/// trampoline; on older ones this number is unallocated, the filter below
/// never matches, and the probe correctly reports `Clean`.
#[cfg(target_arch = "x86_64")]
const NR_URETPROBE: u32 = 335;

/// The self-probe's program: the cheapest-to-verify `uretprobe` program in
/// the capture object (1,477 instructions, the fastest verification in the
/// startup traces; `function_list_return` has fewer instructions at 1,434
/// but verifies slower, and `p11_return` is 4,960 and the session verifies
/// it again seconds later).
///
/// It must stay a `uretprobe`-section program: aya derives return-vs-entry
/// attach from the ELF section, and only a real return trampoline
/// exercises the hazard an entry probe would miss. It stays a real
/// production return probe from the same object rather than a synthetic
/// stand-in: attached to a real return under a deny-uretprobe filter, it
/// exercises the identical kernel path, and with no entry ever recorded
/// for the probe child it takes its export-state miss and returns 0, so
/// the probe emits nothing. Which bytecode runs cannot move the verdict —
/// the signal is the kernel's trampoline issuing the uretprobe syscall in
/// the child's context — while the loader configuration stays the shared
/// one a capture uses (J-DOSSIER#28), so load-success agreement is kept.
/// The one narrowed case is fail-closed both ways: a kernel that verifies
/// this program but rejects `p11_return` now yields a clean probe verdict
/// followed by the session's detailed per-program load refusal, instead of
/// a probe-`Unknown` refusal.
#[cfg(target_arch = "x86_64")]
const SELF_PROBE_PROGRAM: &str = "interface_list_return";

/// What this kernel does with the uretprobe syscall when the target is filtered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum KernelVerdict {
    /// A returning uretprobe is filtered by seccomp: the target dies.
    Affected(&'static str),
    /// The kernel exempts the trampoline. Uretprobes are safe here.
    Clean,
    /// The probe could not reach a verdict. Never treated as `Clean`: the
    /// failure it guards against is fatal and lands on someone else's process.
    Unknown(String),
    /// The kernel refused to let this process load or attach the probe's BPF
    /// at all (EPERM, or EACCES from the uprobe attach) — a missing-privilege
    /// fact about the observer, not a verdict about the kernel (HIGH-1). The
    /// capture would be refused the same way at attach, so it is reported as
    /// what it is, and the uretprobe override cannot help.
    NotPermitted(String),
    /// The embedded BPF object does not match this build (a stale or
    /// mismatched object): the probe refused its own load, so the kernel
    /// was never assessed — and no capture lane can work until the
    /// observer is rebuilt. Never an unknown kernel, and never something
    /// the override can accept.
    FlavorMismatch(String),
}

/// The target's seccomp mode, as `/proc/<pid>/status` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SeccompMode {
    Disabled,
    /// `SECCOMP_MODE_STRICT`. Measured behaviour covers filter mode only, so
    /// this is treated as risky rather than claimed safe: a strict-mode task is
    /// killed by any syscall outside a four-call allowlist, which the
    /// trampoline's syscall is not in.
    Strict,
    Filter,
}

impl SeccompMode {
    /// Whether a uretprobe's syscall could be refused in this mode.
    fn confines_syscalls(self) -> bool {
        matches!(self, Self::Strict | Self::Filter)
    }
}

/// What to do about one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    Proceed,
    /// Attaching would kill the target. Carries the operator-facing reason.
    Refuse(String),
    /// The operator accepted the risk explicitly. Carries the warning.
    ProceedUnderOverride(String),
    /// The self-probe was not permitted to load BPF: whatever the override
    /// says, nothing can attach. Carries the kernel's refusal.
    NotPermitted(String),
    /// The embedded object does not match this build: nothing can attach
    /// until the observer is rebuilt, whatever the override says. Carries
    /// the gate's plain mismatch message.
    FlavorMismatch(String),
}

/// Observer credentials are per-thread. A missing proc fact never makes two
/// assessments reusable merely because both reads failed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AssessmentContext {
    process: u32,
    euid: u32,
    egid: u32,
    capabilities: Option<u64>,
    user_namespace: Option<u64>,
    seccomp: Option<SeccompMode>,
    filters: Option<u64>,
}

impl AssessmentContext {
    fn current() -> Self {
        let status = std::fs::read_to_string("/proc/thread-self/status").ok();
        Self {
            process: std::process::id(),
            // SAFETY: credential queries have no preconditions.
            euid: unsafe { libc::geteuid() },
            // SAFETY: getegid has no preconditions and cannot fail.
            egid: unsafe { libc::getegid() },
            capabilities: scopekit_procfs::status::status_cap_eff(
                status.as_deref().unwrap_or_default(),
            ),
            user_namespace: std::fs::read_link("/proc/thread-self/ns/user")
                .ok()
                .and_then(|path| crate::userns::parse_user_ns_link(&path.to_string_lossy())),
            seccomp: status.as_deref().and_then(parse_seccomp_mode),
            filters: status.as_deref().and_then(|status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("Seccomp_filters:")?.trim().parse().ok())
            }),
        }
    }

    fn reusable(&self) -> bool {
        self.capabilities.is_some()
            && self.user_namespace.is_some()
            && self.seccomp.is_some()
            && (self.seccomp != Some(SeccompMode::Filter) || self.filters.is_some())
    }

    /// The credential fields a post-shed re-key must hold identical, as
    /// one comparable value with capabilities masked out. The pattern is
    /// exhaustive (no `..`), so adding a field breaks the build instead
    /// of silently escaping the re-key comparison.
    fn non_capability_fields(
        &self,
    ) -> (u32, u32, u32, Option<u64>, Option<SeccompMode>, Option<u64>) {
        let AssessmentContext {
            process,
            euid,
            egid,
            capabilities: _,
            user_namespace,
            seccomp,
            filters,
        } = self;
        (*process, *euid, *egid, *user_namespace, *seccomp, *filters)
    }
}

#[derive(Default)]
struct AssessmentCache(std::sync::Mutex<Option<AssessmentContext>>);

impl AssessmentCache {
    fn assess(
        &self,
        context: &AssessmentContext,
        probe: impl FnOnce() -> KernelVerdict,
    ) -> KernelVerdict {
        let mut clean = self.0.lock().unwrap_or_else(|poison| poison.into_inner());
        if context.reusable() && clean.as_ref() == Some(context) {
            return KernelVerdict::Clean;
        }
        *clean = None;
        let verdict = probe();
        if verdict == KernelVerdict::Clean && context.reusable() {
            *clean = Some(context.clone());
        }
        verdict
    }
}

/// Authority for this capture's return links. An explicit risk acceptance is
/// retained as such; it can never populate the positive kernel cache.
#[derive(Debug, Clone)]
pub(crate) struct ReturnProbeAdmission {
    context: AssessmentContext,
    override_reason: Option<String>,
}

impl ReturnProbeAdmission {
    pub(crate) fn override_reason(&self) -> Option<&str> {
        self.override_reason.as_deref()
    }

    /// A test-only admission for the current context: twins inject
    /// verdicts through [`ensure_admission_assessed`] without forking
    /// a self-probe. Production always assesses through [`admit`].
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            context: AssessmentContext::current(),
            override_reason: None,
        }
    }
}

pub(crate) fn admit(
    target: Option<u32>,
    overridden: bool,
) -> std::result::Result<ReturnProbeAdmission, Action> {
    let context = AssessmentContext::current();
    let action = evaluate(target, overridden);
    if context != AssessmentContext::current() {
        return Err(Action::Refuse(
            "observer credentials changed during return-probe safety assessment".into(),
        ));
    }
    match action {
        Action::Proceed => Ok(ReturnProbeAdmission {
            context,
            override_reason: None,
        }),
        Action::ProceedUnderOverride(reason) => Ok(ReturnProbeAdmission {
            context,
            override_reason: Some(reason),
        }),
        refusal => Err(refusal),
    }
}

/// A shared Session backstop, checked once per link mutation, not per endpoint.
/// A credential change needs a fresh assessment under the same explicit risk
/// acceptance, if any; default Sessions never inherit another capture's override.
/// Exception: the post-setup capability shed re-keys the retained approval to
/// the live context (`rekey_approval_to_current`) instead of re-probing.
pub(crate) fn ensure_admission(
    retained: &mut Option<ReturnProbeAdmission>,
) -> std::result::Result<(), Action> {
    ensure_admission_assessed(retained, |overridden| admit(None, overridden))
}

/// The shared backstop with the assessment injected: the flavor
/// check, the live context and the retained-approval reuse are the
/// same as [`ensure_admission`]; only the verdict source differs.
/// The inventory capture assesses through this with its own target
/// and an injectable gate so twins script verdicts without a kernel.
pub(crate) fn ensure_admission_assessed(
    retained: &mut Option<ReturnProbeAdmission>,
    assess: impl FnOnce(bool) -> std::result::Result<ReturnProbeAdmission, Action>,
) -> std::result::Result<(), Action> {
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        return Err(Action::FlavorMismatch(format!("{error:#}")));
    }
    let context = AssessmentContext::current();
    ensure_admission_with(retained, context, assess)
}

fn ensure_admission_with(
    retained: &mut Option<ReturnProbeAdmission>,
    context: AssessmentContext,
    assess: impl FnOnce(bool) -> std::result::Result<ReturnProbeAdmission, Action>,
) -> std::result::Result<(), Action> {
    if retained
        .as_ref()
        .is_some_and(|admission| context.reusable() && admission.context == context)
    {
        return Ok(());
    }
    let overridden = retained
        .as_ref()
        .is_some_and(|admission| admission.override_reason.is_some());
    *retained = Some(assess(overridden)?);
    Ok(())
}

/// Pre-shed credential snapshot for the conditional approval re-key.
/// Opaque so the shed site can take one but never fabricate or alter it.
#[derive(Debug, Clone)]
pub(crate) struct PreShedSnapshot(AssessmentContext);

/// Snapshot the live credential context immediately before the
/// post-setup shed drops capabilities. The shed site passes the snapshot
/// to [`rekey_approval_to_current`], which re-keys only when the shed
/// provably changed nothing but capabilities.
pub(crate) fn pre_shed_snapshot() -> PreShedSnapshot {
    PreShedSnapshot(AssessmentContext::current())
}

/// Re-key a stored return-probe approval to the live credential context
/// after the post-setup capability shed. The kernel verdict the approval
/// carries (the uretprobe trampoline's syscall is exempt) is a property
/// of the kernel, proven by the pre-shed self-probe on this same
/// process; shedding our own capabilities cannot change it, so the
/// approval stays valid under the new context and the next attach's
/// `ensure_admission` reuses it instead of re-running the self-probe
/// (whose forked child would exit unlisted and count a descendant gap).
/// The move is conditional: when the shed provably changed anything but
/// capabilities the approval stays on the old context and the next check
/// re-probes. A missing approval stays missing: the next ensure admits
/// fresh, as before. The override reason, when present, is preserved.
pub(crate) fn rekey_approval_to_current(
    retained: &mut Option<ReturnProbeAdmission>,
    pre_shed: &PreShedSnapshot,
) {
    rekey_approval_to_post(retained, &pre_shed.0, &AssessmentContext::current())
}

/// Move a stored return-probe approval to the post-shed context, but
/// only when the shed provably changed nothing but capabilities: the
/// stored approval must match the pre-shed snapshot, the snapshot must
/// be reusable, every non-capability field must be identical, and the
/// post-shed capabilities must be a subset of the snapshot's. Any
/// refusal leaves `retained` untouched so the next check re-probes
/// instead of reusing stale authority.
fn rekey_approval_to_post(
    retained: &mut Option<ReturnProbeAdmission>,
    pre_shed: &AssessmentContext,
    post: &AssessmentContext,
) {
    let Some(admission) = retained else {
        return;
    };
    if admission.context != *pre_shed {
        return;
    }
    if !pre_shed.reusable() {
        return;
    }
    if pre_shed.non_capability_fields() != post.non_capability_fields() {
        return;
    }
    let (Some(before), Some(after)) = (pre_shed.capabilities, post.capabilities) else {
        return;
    };
    if after & !before != 0 {
        return;
    }
    admission.context = post.clone();
}

pub(crate) fn refusal_error(action: Action) -> anyhow::Error {
    match action {
        Action::Refuse(reason) => anyhow!(
            "refusing to attach: {reason}. Capture on a kernel that exempts the trampoline \
             (`p11scope doctor` shows this kernel's `uretprobe vs seccomp` verdict). \
             The --allow-uretprobe-on-confined-target risk override is supported only by \
             profile, trace and run"
        ),
        Action::NotPermitted(why) => {
            anyhow!(not_permitted_message(
                &why,
                PrivilegeFacts::current(),
                &crate::caps::current_binary()
            ))
        }
        Action::FlavorMismatch(why) => anyhow!("{why}"),
        _ => anyhow!("return-probe admission did not provide a refusal"),
    }
}

/// The whole policy, in one pure function so it is testable without a kernel.
///
/// Admission depends on positive kernel evidence, not a seccomp snapshot.
/// A sibling may already be filtered, or the target may install a filter
/// after this check. The snapshot only explains an existing confinement.
pub(crate) fn decide(
    kernel: &KernelVerdict,
    target: Option<SeccompMode>,
    overridden: bool,
) -> Action {
    let reason = match (kernel, target) {
        // Not a verdict about the kernel at all: the embedded object does
        // not match this build, so no capture lane can work whatever the
        // target confines — and the override (which only accepts a hazard)
        // must not be offered or taken.
        (KernelVerdict::FlavorMismatch(why), _) => return Action::FlavorMismatch(why.clone()),
        // Nothing to fear: the kernel exempts the trampoline.
        (KernelVerdict::Clean, _) => return Action::Proceed,
        // Not a hazard verdict at all: this process may not load BPF, so the
        // override (which only accepts a hazard) must not be offered or taken.
        (KernelVerdict::NotPermitted(why), _) => return Action::NotPermitted(why.clone()),
        (KernelVerdict::Affected(how), Some(mode)) if mode.confines_syscalls() => format!(
            "this kernel filters the uretprobe trampoline's syscall through seccomp (self-probe: \
             {how}) and the target confines syscalls, so attaching a uretprobe would kill it on \
             the first return and capture nothing"
        ),
        (KernelVerdict::Affected(how), _) => format!(
            "this kernel filters the uretprobe trampoline's syscall through seccomp (self-probe: \
             {how}) and a sibling thread may be confined or the target may install a filter \
             after attach, so attaching a uretprobe might kill it"
        ),
        (KernelVerdict::Unknown(why), Some(mode)) if mode.confines_syscalls() => format!(
            "the target confines syscalls and this kernel could not be shown to exempt the \
             uretprobe trampoline's syscall ({why}), so attaching a uretprobe might kill it"
        ),
        // F-01: fail closed. An unproven kernel with a target that cannot be
        // shown unconfined is the widest blast radius under the weakest
        // protection; it used to proceed.
        (KernelVerdict::Unknown(why), _) => format!(
            "this kernel could not be shown to exempt the uretprobe trampoline's syscall \
             ({why}); a sibling thread may be confined or the target may install a \
             filter after attach, so attaching a uretprobe might kill it"
        ),
    };
    if overridden {
        Action::ProceedUnderOverride(reason)
    } else {
        Action::Refuse(reason)
    }
}

/// Reads the target's seccomp mode. `None` when the field is absent or the
/// process is gone — never an invented `Disabled`, because "unknown" and
/// "unconfined" lead to different decisions above.
pub(crate) fn target_seccomp_mode(pid: u32) -> Option<SeccompMode> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    parse_seccomp_mode(&status)
}

/// `Seccomp:` has been in `/proc/<pid>/status` since 3.5, but only when
/// `CONFIG_SECCOMP` is set, so its absence is `None` rather than `Disabled`.
fn parse_seccomp_mode(status: &str) -> Option<SeccompMode> {
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))?
        .trim();
    match value {
        "0" => Some(SeccompMode::Disabled),
        "1" => Some(SeccompMode::Strict),
        "2" => Some(SeccompMode::Filter),
        // A mode this build does not know is confining until proven otherwise.
        _ => Some(SeccompMode::Filter),
    }
}

/// Turns a reaped child's raw wait status into a verdict.
fn classify_probe_child(status: i32) -> KernelVerdict {
    if libc::WIFSIGNALED(status) {
        return match libc::WTERMSIG(status) {
            libc::SIGSYS => KernelVerdict::Affected("the probe child was killed by SIGSYS"),
            // The `SECCOMP_RET_ERRNO` shape: the syscall is stubbed out, so the
            // trampoline never restores the return address and the child jumps
            // into nothing. Measured on 6.11.0-17.
            libc::SIGSEGV => KernelVerdict::Affected(
                "the probe child was killed by SIGSEGV, the trampoline never returning",
            ),
            other => KernelVerdict::Unknown(format!("the probe child died of signal {other}")),
        };
    }
    if libc::WIFEXITED(status) {
        return match libc::WEXITSTATUS(status) {
            0 => KernelVerdict::Clean,
            code => KernelVerdict::Unknown(format!("the probe child exited {code}")),
        };
    }
    KernelVerdict::Unknown(format!("the probe child ended with raw status {status}"))
}

/// The attach point for the self-probe, and nothing else.
///
/// It must be a real call that really returns, in this executable's own text,
/// so `#[inline(never)]` and the `black_box` are both load-bearing: without a
/// return there is no trampoline and the probe would report every kernel clean.
#[inline(never)]
pub(crate) extern "C" fn probe_point(seed: u64) -> u64 {
    std::hint::black_box(seed).wrapping_add(1)
}

/// The hazard for one capture, cheapest check first.
///
/// `target` is the single pid a `--pid` capture probes. `None` means the scope
/// installs probes process-wide (`--cgroup` attaches `AllProcesses` and filters
/// in BPF), so the set of processes that would run the trampoline cannot be
/// enumerated and must be treated as possibly confined — or an owned `run`
/// child, which may confine itself after attach.
pub(crate) fn evaluate(target: Option<u32>, overridden: bool) -> Action {
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        return Action::FlavorMismatch(format!("{error:#}"));
    }
    let mode = target.and_then(target_seccomp_mode);
    static CLEAN: AssessmentCache = AssessmentCache(std::sync::Mutex::new(None));
    let context = AssessmentContext::current();
    evaluate_mode(mode, overridden, || CLEAN.assess(&context, probe_kernel))
}

/// The policy half of [`evaluate`], with the kernel verdict injected so the
/// verdict/target matrix is testable without forking a self-probe — `run`
/// reaches it as `evaluate_mode(None, …)`, the shape an owned child that
/// may confine itself after attach requires.
fn evaluate_mode(
    mode: Option<SeccompMode>,
    overridden: bool,
    probe: impl FnOnce() -> KernelVerdict,
) -> Action {
    decide(&probe(), mode, overridden)
}

/// Runs the self-probe: fork a child, have it refuse the uretprobe syscall,
/// attach a real uretprobe to it, and see whether it survives its own return.
///
/// The victim is a child of ours, so no target process is ever at risk of
/// answering this question. The probe program is `SELF_PROBE_PROGRAM`,
/// the cheapest-to-verify `uretprobe` program in the capture object: which bytecode
/// runs cannot move the verdict — the signal is the kernel's return
/// trampoline issuing the uretprobe syscall in the child's context, and any
/// attached return probe exercises that path — while `p11_return` would
/// cost a second full verification the session repeats seconds later. With
/// no entry ever recorded for the child it takes its export-state miss and
/// returns 0, so the probe emits nothing into the ring.
///
/// Every failure is `Unknown`, never `Clean`: this exists to prevent an
/// irreversible harm to someone else's process, so silence is not consent.
/// Loads its own copy of the BPF object rather than borrowing the capture's.
/// The probe then needs nothing from the attach path, runs before a session
/// exists, and cannot leave a link or a stray event behind in one.
pub(crate) fn probe_kernel() -> KernelVerdict {
    // The flavor gate first, as its own verdict: a stale or mismatched
    // embedded object is a broken observer build, not an unknown kernel.
    // The load is still refused; only the report changes.
    if let Err(error) = crate::attach::checked_embedded_flavor() {
        return KernelVerdict::FlavorMismatch(format!("{error:#}"));
    }
    match probe_kernel_inner() {
        Ok(verdict) => verdict,
        Err(error) => classify_probe_error(&error),
    }
}

/// Context the self-probe puts on its uprobe-multi link; an EACCES or
/// EPERM there is the BPF link-creation check (missing CAP_BPF), never the
/// paranoid sysctl, which does not gate links.
const SELF_PROBE_ATTACH_CONTEXT: &str = "attaching the uretprobe self-probe";

/// A self-probe failure is `NotPermitted` when the kernel refused this
/// process permission: EPERM anywhere in the chain (the `bpf(2)` capability
/// checks), or EACCES from the uprobe attach. An EACCES from a program load
/// is a verifier rejection, which says something about the kernel, not about
/// privilege, so it stays `Unknown` like every other failure.
fn classify_probe_error(error: &anyhow::Error) -> KernelVerdict {
    let errno = |wanted: libc::c_int| {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error)
                == Some(wanted)
        })
    };
    let attaching = error.to_string() == SELF_PROBE_ATTACH_CONTEXT;
    // A refused program load carries the kernel's whole verifier log, and
    // the verdict reaches stderr and doctor as a plain string no later seam
    // can bound — so a load refusal routes through the shared bounded
    // formatter. Any other failure is small and keeps its text.
    let why = match crate::attach::summarize_load_refusal_for_stderr(error) {
        Some(summary) => summary,
        None => format!("{error:#}"),
    };
    if errno(libc::EPERM) || (attaching && errno(libc::EACCES)) {
        KernelVerdict::NotPermitted(why)
    } else {
        KernelVerdict::Unknown(why)
    }
}

/// The privilege facts a not-permitted refusal is explained from.
/// User-namespace identity itself lives in [`crate::userns`]: one inode
/// constant and one link parser for every consumer, so the two cannot
/// drift (F-09).
///
/// `CapEff` lists capabilities in the task's **own** user namespace, while
/// BPF and perf check them in the initial one, so a uid 0 with a full
/// `CapEff` inside a child user namespace (a rootless or userns-remapped
/// container) holds none of them for this purpose (DR-RETRO-PIDNS-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PrivilegeFacts {
    pub(crate) euid_root: bool,
    /// Effective capabilities; `None` when `CapEff` was unreadable.
    /// Load refusals name the missing ones of these.
    pub(crate) cap_eff: Option<u64>,
    /// `CAP_SYS_ADMIN` in `CapEff`; `None` when `CapEff` was unreadable.
    pub(crate) sys_admin: Option<bool>,
    /// Whether this task runs in the initial user namespace; `None` when
    /// `/proc/self/ns/user` was unreadable or not a user namespace link.
    pub(crate) init_user_ns: Option<bool>,
    /// `kernel.perf_event_paranoid`, when readable and numeric.
    pub(crate) perf_event_paranoid: Option<i64>,
}

impl PrivilegeFacts {
    pub(crate) fn current() -> Self {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let status = std::fs::read_to_string("/proc/self/status").ok();
        let cap_eff =
            scopekit_procfs::status::status_cap_eff(status.as_deref().unwrap_or_default());
        Self::from_parts(
            euid,
            cap_eff,
            std::fs::read_link("/proc/self/ns/user")
                .map(|link| link.to_string_lossy().into_owned()),
            std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid"),
        )
    }

    fn from_parts(
        euid: u32,
        cap_eff: Option<u64>,
        user_ns: std::io::Result<String>,
        paranoid: std::io::Result<String>,
    ) -> Self {
        Self {
            euid_root: euid == 0,
            cap_eff,
            sys_admin: cap_eff.map(|mask| mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0),
            init_user_ns: crate::userns::classify(user_ns).as_bool(),
            perf_event_paranoid: paranoid
                .ok()
                .and_then(|value| value.trim().parse::<i64>().ok()),
        }
    }

    /// Whether `CAP_SYS_ADMIN` is known held, and not merely inside a child
    /// user namespace where the kernel's BPF and perf checks ignore it.
    fn sys_admin_counts(&self) -> bool {
        self.sys_admin == Some(true) && self.init_user_ns != Some(false)
    }
}

/// The `kernel.perf_event_paranoid` level from which Debian- and
/// Ubuntu-patched kernels refuse every `perf_event_open` to a process
/// without CAP_SYS_ADMIN (`perf_paranoid_any()`; upstream defines levels only
/// up to 2). CAP_PERFMON does not lift it: measured 2026-10-03 on
/// 7.0.0-34-generic at paranoid 4, CAP_BPF+CAP_PERFMON+CAP_SYS_PTRACE+
/// CAP_DAC_READ_SEARCH as root failed the self-probe with EACCES (DR-K8S-3).
pub(crate) const PERF_OPEN_RESTRICT_PARANOID: i64 = 3;

/// Whether this process's `perf_event_open` is refused outright: the
/// self-probe, live-discovery loader/export probes, and every per-probe
/// (singles) uprobe attach through it. Static uprobe-multi links do not.
pub(crate) fn perf_open_restricted(facts: PrivilegeFacts) -> bool {
    !facts.sys_admin_counts()
        && facts
            .perf_event_paranoid
            .is_some_and(|level| level >= PERF_OPEN_RESTRICT_PARANOID)
}

/// The operator-facing refusal for [`Action::NotPermitted`]: what was
/// refused, what privilege it takes, and how to get it — never the uretprobe
/// override, which cannot grant privilege.
///
/// The cause is named from facts, not from the uid: a root observer whose
/// capabilities were dropped (a Kubernetes DaemonSet) is missing a
/// capability, and a self-probe attach refused under a restrictive
/// `perf_event_paranoid` is that sysctl — neither is a lockdown, an LSM or
/// seccomp (DR-K8S-3).
pub(crate) fn not_permitted_message(why: &str, facts: PrivilegeFacts, binary: &str) -> String {
    // Checked first: in a child user namespace no capability this process
    // holds counts, so neither the sysctl nor a lockdown is the story.
    if facts.init_user_ns == Some(false) {
        return format!(
            "the kernel refused to load p11scope's BPF programs ({why}). This process runs in \
             a child user namespace (a rootless or userns-remapped container), and \
             capabilities held there, even as uid 0, do not count for BPF or perf_event_open: \
             capturing needs CAP_BPF, CAP_CHECKPOINT_RESTORE, CAP_DAC_READ_SEARCH, CAP_PERFMON \
             and CAP_SYS_PTRACE in the host's initial user namespace (for example a container \
             without user-namespace remapping). `p11scope doctor` shows what this host allows"
        );
    }
    // Only genuine perf_event_open failures reach this arm: the self-probe
    // attaches through an uprobe-multi link now, so its failures name the
    // link creation instead. What remains is the singles fallback, which
    // is exactly what this arm names.
    if why.contains("perf_event_open")
        && perf_open_restricted(facts)
        && let Some(level) = facts.perf_event_paranoid
    {
        return format!(
            "cannot attach a per-probe uprobe ({why}): kernel.perf_event_paranoid \
             is {level}, and at {PERF_OPEN_RESTRICT_PARANOID} or above this kernel refuses \
             perf_event_open to any process without CAP_SYS_ADMIN - CAP_BPF and CAP_PERFMON do \
             not lift it. Per-probe (singles) uprobes attach through \
             perf_event_open, so this attach needs CAP_SYS_ADMIN (root normally has it), or \
             kernel.perf_event_paranoid at 2 or below. `p11scope doctor` shows this host's row"
        );
    }
    // Load refusals blame the missing load capabilities by name, for a
    // user and for root alike (DR-K8S-3). CAP_SYS_ADMIN suffices for
    // load, so its holder is never told to grant the set.
    match facts.cap_eff {
        Some(mask) => {
            let missing_load = crate::caps::missing_in(mask, &crate::caps::LOAD_BITS);
            if !missing_load.is_empty() && !facts.sys_admin_counts() {
                return format!(
                    "the kernel refused to load p11scope's BPF programs ({why}). Live capture \
                     {}. `p11scope doctor` shows what this host allows",
                    crate::caps::lacking_line(&missing_load, binary)
                );
            }
            if facts.euid_root {
                format!(
                    "the kernel refused to load p11scope's BPF programs even as root ({why}): a kernel \
                     lockdown, an LSM policy, or a container's seccomp profile is refusing BPF here. \
                     Run `p11scope doctor` to see which"
                )
            } else if missing_load.is_empty() {
                format!(
                    "the kernel refused to load p11scope's BPF programs ({why}) with CAP_BPF and \
                     CAP_PERFMON held: a kernel lockdown, an LSM policy, or a container's seccomp \
                     profile is refusing BPF here. Run `p11scope doctor` to see which"
                )
            } else {
                format!(
                    "the kernel refused to load p11scope's BPF programs ({why}) with CAP_SYS_ADMIN \
                     held: a kernel lockdown, an LSM policy, or a container's seccomp \
                     profile is refusing BPF here. Run `p11scope doctor` to see which"
                )
            }
        }
        // An unreadable CapEff is not evidence of a dropped capability.
        None => {
            let who = if facts.euid_root {
                "This process runs as root, but its"
            } else {
                "Its"
            };
            format!(
                "the kernel refused to load p11scope's BPF programs ({why}). {who} effective \
                 capabilities could not be read (/proc/self/status CapEff): capturing needs \
                 CAP_BPF and CAP_PERFMON. `p11scope doctor` shows what this host allows"
            )
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn probe_kernel_inner() -> Result<KernelVerdict> {
    Ok(KernelVerdict::Unknown(
        "the self-probe knows the uretprobe syscall number for x86-64 only".to_string(),
    ))
}

#[cfg(target_arch = "x86_64")]
fn probe_kernel_inner() -> Result<KernelVerdict> {
    // The self-probe attaches, so it holds the embedded-flavor gate itself
    // (one cached read) instead of trusting every caller to check first; a
    // stale or mismatched object refuses here, before any load.
    crate::attach::checked_embedded_flavor()?;
    // Loaded exactly as a capture loads it (J-DOSSIER#28), at the default
    // ring sizes of a `--pid` capture.
    let btf = aya::Btf::from_sys_fs().context("loading required vmlinux BTF")?;
    let mut ebpf = crate::attach::load_capture_object(
        &btf,
        crate::run::resolve_ring_bytes(None),
        p11scope_ebpf_common::DISCOVERY_BYTES,
    )
    .context("loading the BPF object")?;
    {
        let program: &mut UProbe = ebpf
            .program_mut(SELF_PROBE_PROGRAM)
            .with_context(|| format!("program {SELF_PROBE_PROGRAM} missing from the BPF object"))?
            .try_into()
            .map_err(|error: aya::programs::ProgramError| anyhow!("{error}"))?;
        // Multi-capable load: the probe attaches through an uprobe-multi
        // link, which the paranoid sysctl does not gate.
        program
            .load_multi()
            .with_context(|| format!("loading {SELF_PROBE_PROGRAM} for multi attach"))?;
    }
    let ebpf = &mut ebpf;
    let offset = own_text_file_offset(probe_point as *const () as usize as u64)
        .context("locating the self-probe attach point in this executable")?;
    let (ready_read, ready_write) = pipe_pair().context("self-probe readiness pipe")?;
    let (release_read, release_write) = pipe_pair().context("self-probe release pipe")?;

    // SAFETY: nothing below the fork allocates, locks, or touches libc state
    // that a forked child may not: prctl, seccomp, read, write and `_exit` are
    // async-signal-safe, and `probe_point` is arithmetic.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(anyhow!(
            "fork for the uretprobe self-probe: {}",
            std::io::Error::last_os_error()
        ));
    }
    if child == 0 {
        unsafe {
            libc::close(ready_read.as_raw_fd());
            libc::close(release_write.as_raw_fd());
            if arm_deny_uretprobe().is_err() {
                libc::_exit(90);
            }
            let byte = 1u8;
            if libc::write(ready_write.as_raw_fd(), (&raw const byte).cast(), 1) != 1 {
                libc::_exit(91);
            }
            let mut go = 0u8;
            loop {
                let read = libc::read(release_read.as_raw_fd(), (&raw mut go).cast(), 1);
                // The parent releases by closing its end, so EOF (0) is the
                // signal, not a failure; a byte would do just as well.
                if read >= 0 {
                    break;
                }
                if last_errno() != libc::EINTR {
                    libc::_exit(92);
                }
            }
            // The measured moment: this call returns, the kernel runs the
            // trampoline, and the child's own filter sees a syscall it never
            // made. On an affected kernel the process dies here.
            std::hint::black_box(probe_point(1));
            libc::_exit(0);
        }
    }

    drop(ready_write);
    drop(release_read);
    let child = child as u32;
    let verdict = probe_parent(ebpf, child, offset, &ready_read, release_write);
    // The child is unreaped and its pid cannot have been reused, so this is a
    // safe cleanup rather than a general signal fallback.
    if verdict.is_err() {
        unsafe { libc::kill(child as libc::pid_t, libc::SIGKILL) };
        let _ = reap(child, Duration::from_secs(2));
    }
    verdict
}

#[cfg(target_arch = "x86_64")]
fn probe_parent(
    ebpf: &mut Ebpf,
    child: u32,
    offset: u64,
    ready_read: &OwnedFd,
    release_write: OwnedFd,
) -> Result<KernelVerdict> {
    let mut byte = 0u8;
    // SAFETY: `ready_read` is an open fd this process owns, and one byte fits.
    let read = unsafe { libc::read(ready_read.as_raw_fd(), (&raw mut byte).cast(), 1) };
    if read != 1 {
        return Err(anyhow!("the self-probe child never armed its filter"));
    }

    let program: &mut UProbe = ebpf
        .program_mut(SELF_PROBE_PROGRAM)
        .with_context(|| format!("program {SELF_PROBE_PROGRAM} missing from the BPF object"))?
        .try_into()
        .map_err(|error: aya::programs::ProgramError| anyhow!("{error}"))?;
    // A BPF link, not a perf_event_open uprobe: the paranoid sysctl gates
    // per-probe uprobes (CAP_SYS_ADMIN at 3+) but not uprobe-multi links,
    // so the probe needs only CAP_BPF. The child is single-threaded, so
    // the pid filter is exact even on kernels with the 6.9.x thread bug.
    let is_return = matches!(program.kind(), ProbeKind::Return);
    let prog_fd = program
        .fd()
        .map_err(|error: aya::programs::ProgramError| anyhow!("{error}"))?
        .as_fd()
        .as_raw_fd();
    if child == 0 {
        return Err(anyhow!("the self-probe child pid must be non-zero"));
    }
    let link = scopekit_uprobe_multi::attach_group(
        prog_fd,
        child,
        std::path::Path::new("/proc/self/exe"),
        std::slice::from_ref(&offset),
        &[0],
        is_return,
    )
    .context(SELF_PROBE_ATTACH_CONTEXT)?;

    drop(release_write); // the child's blocking read returns 0 -> it proceeds
    let status = reap(child, Duration::from_secs(10));
    // Detached before the verdict is returned: this link must never outlive the
    // probe and reach the real capture's accounting. Link detach is drop.
    drop(link);
    let status = status.context("waiting for the self-probe child")?;
    Ok(classify_probe_child(status))
}

/// The child releases on EOF, so the write end is closed rather than written.
#[cfg(target_arch = "x86_64")]
fn pipe_pair() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` is a two-element array, which is what `pipe2` writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `pipe2` returned two fresh owned descriptors.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn last_errno() -> libc::c_int {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// Bounded reap. A child that will not die within the deadline is killed and
/// its status reported as unknown rather than blocking a capture forever.
fn reap(pid: u32, deadline: Duration) -> Result<i32> {
    let started = Instant::now();
    loop {
        let mut status = 0;
        // SAFETY: this process is the parent of that exact unreaped child.
        let waited = unsafe { libc::waitpid(pid as libc::pid_t, &raw mut status, libc::WNOHANG) };
        if waited == pid as libc::pid_t {
            return Ok(status);
        }
        if waited < 0 && last_errno() != libc::EINTR {
            return Err(anyhow!(
                "waitpid on the self-probe child: {}",
                std::io::Error::last_os_error()
            ));
        }
        if started.elapsed() >= deadline {
            // SAFETY: still unreaped, so the pid cannot have been reused.
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            let mut status = 0;
            // SAFETY: same child, now certain to be reapable.
            unsafe { libc::waitpid(pid as libc::pid_t, &raw mut status, 0) };
            return Err(anyhow!("the self-probe child did not finish in time"));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Converts a runtime code address into the file offset a uprobe wants, using
/// the same `/proc/self/maps` parser the rest of the tool reads targets with.
/// Deriving it from the mapping rather than an ELF symbol keeps the probe
/// working in a stripped release build.
fn own_text_file_offset(address: u64) -> Result<u64> {
    let bytes = std::fs::read("/proc/self/maps").context("/proc/self/maps")?;
    let entries = p11scope_manifest::maps::parse_maps(&bytes).map_err(|error| anyhow!(error))?;
    entries
        .into_iter()
        .find(|entry| entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&address))
        .map(|entry| entry.file_offset + (address - entry.start))
        .context("no executable mapping contains the self-probe attach point")
}

/// Denies exactly one syscall and allows everything else.
///
/// A denylist of one is the whole filter: the child must keep working normally
/// right up to the return being probed, and an allowlist would risk killing it
/// for an unrelated syscall and reporting that as this defect.
#[cfg(target_arch = "x86_64")]
unsafe fn arm_deny_uretprobe() -> std::result::Result<(), ()> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    // `struct seccomp_data` field offsets.
    const NR: u32 = 0;
    const ARCH: u32 = 4;
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;

    let stmt = |code: u16, k: u32| libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, k: u32, jt: u8, jf: u8| libc::sock_filter { code, jt, jf, k };
    // Jump targets are relative to the *next* instruction.
    let mut filter = [
        stmt(BPF_LD | BPF_W | BPF_ABS, ARCH),
        // A foreign personality cannot be running our x86-64 trampoline.
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 2),
        stmt(BPF_LD | BPF_W | BPF_ABS, NR),
        jump(BPF_JMP | BPF_JEQ | BPF_K, NR_URETPROBE, 1, 0),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: caller is the forked child; both calls take only the arguments
    // constructed above, and `program` outlives the seccomp call.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(());
        }
        if libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0,
            (&raw const program).cast::<libc::c_void>(),
        ) != 0
        {
            return Err(());
        }
    }
    Ok(())
}

/// The shell convention `run` reports the child with: 128 + N when a signal
/// ended it. `None` for an ordinary exit.
fn signal_from_shell_status(exit_code: i32) -> Option<i32> {
    (exit_code > 128 && exit_code <= 128 + 64).then_some(exit_code - 128)
}

fn signal_name(signal: i32) -> &'static str {
    match signal {
        libc::SIGSYS => "SIGSYS",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGKILL => "SIGKILL",
        libc::SIGTERM => "SIGTERM",
        libc::SIGINT => "SIGINT",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGILL => "SIGILL",
        _ => "an unnamed signal",
    }
}

/// The two deaths this defect produces, measured: `SECCOMP_RET_KILL_*` gives
/// SIGSYS, and `SECCOMP_RET_ERRNO` gives SIGSEGV because the trampoline never
/// restores the return address.
fn is_trampoline_death_shape(signal: i32) -> bool {
    signal == libc::SIGSYS || signal == libc::SIGSEGV
}

/// Names how the owned child died, so a capture never reports a signalled
/// death as an ordinary exit code.
///
/// `probe` supplies the kernel verdict, and is only consulted for the two
/// signals this defect produces — a normal capture never pays for it. Split
/// out from [`describe_owned_child_death`] so the wording is testable without
/// forking anything.
fn describe_owned_child_death_with(
    exit_code: i32,
    attached_probes: usize,
    probe: impl FnOnce() -> KernelVerdict,
) -> Option<String> {
    let signal = signal_from_shell_status(exit_code)?;
    let named = signal_name(signal);
    let mut message =
        format!("the target was killed by {named} ({signal}) during capture, not exited");
    if is_trampoline_death_shape(signal) {
        // Blaming ourselves for a death we could not have caused would be the
        // same dishonesty as hiding one we did: with no probe installed there
        // is no trampoline in that process, whatever the kernel does.
        if attached_probes == 0 {
            message.push_str(
                ". p11scope had no probe attached to it, so its uretprobes are not the cause",
            );
            return Some(message);
        }
        match probe() {
            KernelVerdict::Affected(how) => message.push_str(&format!(
                ". This kernel filters the uretprobe trampoline's syscall through seccomp \
                 (self-probe: {how}), so if the target confined syscalls, p11scope's own \
                 uretprobes are the likely cause and the capture will be missing its returns"
            )),
            KernelVerdict::Clean => message.push_str(
                ". This kernel exempts the uretprobe trampoline from seccomp, so p11scope's \
                 uretprobes are not the cause",
            ),
            // A broken build never assessed the kernel either (unreachable: a
            // mismatch attaches nothing, so this arm only keeps the match total).
            KernelVerdict::Unknown(why)
            | KernelVerdict::NotPermitted(why)
            | KernelVerdict::FlavorMismatch(why) => message.push_str(&format!(
                ". Whether this kernel filters the uretprobe trampoline could not be \
                     established ({why}), so p11scope's uretprobes cannot be ruled out"
            )),
        }
    }
    Some(message)
}

/// Production wiring for [`describe_owned_child_death_with`].
pub(crate) fn describe_owned_child_death(exit_code: i32, attached_probes: usize) -> Option<String> {
    describe_owned_child_death_with(exit_code, attached_probes, probe_kernel)
}

#[cfg(test)]
mod tests;
