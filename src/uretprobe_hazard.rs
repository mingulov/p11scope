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

/// `__NR_uretprobe` is 335 on x86-64 only. There is no uretprobe
/// syscall on aarch64: asm-generic reserves 295-402 unassigned and
/// the arm64 return trampoline is breakpoint-based, not a syscall,
/// so the hazard this probe guards (a seccomp filter intercepting
/// the trampoline syscall) does not exist there. The filter below
/// still names 335 on aarch64: the number is unallocated, so it can
/// never match or kill, and the probe's `Clean` verdict rests on
/// the absent mechanism, not on intercepting a real syscall. (If a
/// future arm64 kernel grows a trampoline syscall at another
/// number, this probe must be revisited.) On x86-64 kernels without
/// the trampoline the number is likewise unallocated and `Clean`
/// is correct.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const NR_URETPROBE: u32 = 335;

/// Full audit-arch tokens the kernel reports in `seccomp_data.arch`:
/// EM_X86_64 (62) / EM_AARCH64 (183) with the 64-bit and
/// little-endian bits set, mirroring the discover isolation filter.
/// Both tokens are pinned by tests on every supported host; each is
/// the native token on its own architecture only.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(dead_code)]
const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[allow(dead_code)]
const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
/// The token this build's own syscalls arrive with.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH_NATIVE: u32 = AUDIT_ARCH_X86_64;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH_NATIVE: u32 = AUDIT_ARCH_AARCH64;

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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
            capabilities: status.as_deref().and_then(parse_cap_eff),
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
        let cap_eff = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|status| parse_cap_eff(&status));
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

fn parse_cap_eff(status: &str) -> Option<u64> {
    let hex = status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))?;
    u64::from_str_radix(hex.trim(), 16).ok()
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

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn probe_kernel_inner() -> Result<KernelVerdict> {
    Ok(KernelVerdict::Unknown(
        "the self-probe knows the uretprobe mechanism for x86-64 and aarch64 only".to_string(),
    ))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
    let link = p11scope_bpf_multi::attach_group(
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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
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
        // A foreign personality cannot be running this architecture's trampoline.
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_NATIVE, 0, 2),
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
mod tests {
    use super::*;

    fn assessment_context() -> AssessmentContext {
        AssessmentContext {
            process: 7,
            euid: 1000,
            egid: 1000,
            capabilities: Some(0),
            user_namespace: Some(42),
            seccomp: Some(SeccompMode::Disabled),
            filters: Some(0),
        }
    }

    #[test]
    fn only_clean_assessments_are_reused_in_the_same_credential_context() {
        let cache = AssessmentCache::default();
        let context = assessment_context();
        let calls = std::cell::Cell::new(0);
        let probe = || {
            calls.set(calls.get() + 1);
            KernelVerdict::Clean
        };
        assert_eq!(cache.assess(&context, probe), KernelVerdict::Clean);
        assert_eq!(
            cache.assess(&context, || panic!("one positive probe")),
            KernelVerdict::Clean
        );
        assert_eq!(calls.get(), 1);
        for field in 0..7 {
            let mut changed = context.clone();
            match field {
                0 => changed.process += 1,
                1 => changed.euid += 1,
                2 => changed.egid += 1,
                3 => changed.capabilities = Some(1),
                4 => changed.user_namespace = Some(43),
                5 => changed.seccomp = Some(SeccompMode::Filter),
                _ => changed.filters = Some(1),
            }
            assert!(matches!(
                cache.assess(&changed, || KernelVerdict::Unknown("changed".into())),
                KernelVerdict::Unknown(_)
            ));
            assert_eq!(cache.assess(&context, probe), KernelVerdict::Clean);
        }
        assert_eq!(calls.get(), 8);
    }

    #[test]
    fn failed_or_unreadable_assessments_never_become_a_cached_positive() {
        for verdict in [
            KernelVerdict::Affected("filtered"),
            KernelVerdict::Unknown("unreadable".into()),
            KernelVerdict::NotPermitted("denied".into()),
            KernelVerdict::FlavorMismatch("stale".into()),
        ] {
            let cache = AssessmentCache::default();
            let context = assessment_context();
            for _ in 0..2 {
                assert_eq!(cache.assess(&context, || verdict.clone()), verdict);
            }
            assert!(cache.0.lock().unwrap().is_none());
        }
        for field in 0..3 {
            let cache = AssessmentCache::default();
            let mut context = assessment_context();
            match field {
                0 => context.capabilities = None,
                1 => context.user_namespace = None,
                _ => {
                    context.seccomp = Some(SeccompMode::Filter);
                    context.filters = None;
                }
            }
            for _ in 0..2 {
                assert_eq!(
                    cache.assess(&context, || KernelVerdict::Clean),
                    KernelVerdict::Clean
                );
                assert!(cache.0.lock().unwrap().is_none());
            }
        }
    }

    #[test]
    fn retained_admission_rechecks_context_and_never_inherits_an_override() {
        let context = assessment_context();
        for reason in [None, Some("explicitly accepted risk".to_string())] {
            let mut admission = Some(ReturnProbeAdmission {
                context: context.clone(),
                override_reason: reason.clone(),
            });
            ensure_admission_with(&mut admission, context.clone(), |_| panic!("retained fact"))
                .unwrap();
            let mut changed = context.clone();
            changed.capabilities = Some(1);
            let calls = std::cell::Cell::new(0);
            let result = ensure_admission_with(&mut admission, changed, |overridden| {
                calls.set(calls.get() + 1);
                assert_eq!(overridden, reason.is_some());
                Err(Action::NotPermitted("changed privilege".into()))
            });
            assert!(matches!(result, Err(Action::NotPermitted(_))));
            assert_eq!(calls.get(), 1);
            assert_eq!(admission.unwrap().override_reason, reason);
        }
        let mut absent = None;
        assert!(
            ensure_admission_with(&mut absent, context, |overridden| {
                assert!(
                    !overridden,
                    "another capture's override is not kernel evidence"
                );
                Err(Action::Refuse("unsafe".into()))
            })
            .is_err()
        );
        assert!(absent.is_none());
    }

    #[test]
    fn override_guidance_names_only_commands_that_accept_the_existing_flag() {
        let message = refusal_error(Action::Refuse("unproven kernel".into())).to_string();
        assert!(message.contains("supported only by profile, trace and run"));
        assert!(message.contains("p11scope doctor"));
        assert!(message.contains("--allow-uretprobe-on-confined-target"));
    }

    #[test]
    fn a_disabled_snapshot_still_requires_the_kernel_assessment() {
        for kernel in [
            KernelVerdict::Affected("filtered return"),
            KernelVerdict::Unknown("probe unavailable".into()),
        ] {
            let calls = std::cell::Cell::new(0);
            let action = evaluate_mode(Some(SeccompMode::Disabled), false, || {
                calls.set(calls.get() + 1);
                kernel.clone()
            });
            assert_eq!(calls.get(), 1, "leader status cannot bypass the probe");
            assert!(matches!(action, Action::Refuse(_)), "{action:?}");
            assert!(matches!(
                decide(&kernel, Some(SeccompMode::Disabled), false),
                Action::Refuse(_)
            ));
            assert!(matches!(
                decide(&kernel, Some(SeccompMode::Disabled), true),
                Action::ProceedUnderOverride(_)
            ));
        }
    }

    #[test]
    fn every_snapshot_keeps_assessment_failures_non_overridable() {
        for mode in [
            Some(SeccompMode::Disabled),
            Some(SeccompMode::Strict),
            Some(SeccompMode::Filter),
            None,
        ] {
            for overridden in [false, true] {
                for kernel in [
                    KernelVerdict::NotPermitted("denied".into()),
                    KernelVerdict::FlavorMismatch("stale object".into()),
                ] {
                    let action = evaluate_mode(mode, overridden, || kernel.clone());
                    assert!(
                        matches!(
                            (kernel, action),
                            (KernelVerdict::NotPermitted(_), Action::NotPermitted(_))
                                | (KernelVerdict::FlavorMismatch(_), Action::FlavorMismatch(_))
                        ),
                        "{mode:?}, override={overridden}"
                    );
                }
            }
        }
    }

    fn io_chain(errno: libc::c_int, context: &str) -> anyhow::Error {
        anyhow::Error::new(std::io::Error::from_raw_os_error(errno))
            .context("map error: failed to create map `STATS`")
            .context(context.to_string())
    }

    /// J-DOSSIER#28: the self-probe loads the capture object exactly as a
    /// capture does — one shared loader (vmlinux BTF, EVENTS and DISCOVERY
    /// ring sizes) — so its verdict is about the same load, not a bare one.
    #[test]
    fn the_self_probe_and_the_capture_share_one_object_loader() {
        fn body<'a>(
            source: &'a str,
            signature: &str,
            end: &str,
        ) -> std::result::Result<&'a str, String> {
            source
                .split_once(signature)
                .ok_or_else(|| format!("{signature} not found"))?
                .1
                .split_once(end)
                .map(|(body, _)| body)
                .ok_or_else(|| format!("{signature} body end not found"))
        }

        fn require(body: &str, markers: &[&str], role: &str) -> std::result::Result<(), String> {
            for marker in markers {
                if !body.contains(marker) {
                    return Err(format!("{role} lacks {marker}"));
                }
            }
            if body.contains("EbpfLoader") {
                return Err(format!("{role} configures a second loader"));
            }
            Ok(())
        }

        fn contract(probe_source: &str, attach: &str) -> std::result::Result<(), String> {
            require(
                body(
                    probe_source,
                    "#[cfg(any(target_arch = \"x86_64\", target_arch = \"aarch64\"))]\nfn probe_kernel_inner()",
                    "\n}\n",
                )?,
                &[
                    "crate::attach::load_capture_object(",
                    "Btf::from_sys_fs()",
                    "resolve_ring_bytes(None)",
                ],
                "self-probe",
            )?;
            require(
                body(attach, "fn start_inner(", "\n    }\n")?,
                &["Self::prepare_inner_unlinked("],
                "capture preparation",
            )?;
            require(
                body(attach, "fn prepare_inner_unlinked(", "\n    }\n")?,
                &[
                    "Self::prepare_inner_unlinked_with_object(",
                    "            None,",
                ],
                "ordinary preparation",
            )?;
            require(
                body(
                    attach,
                    "fn prepare_inner_unlinked_with_object(",
                    "\n    }\n",
                )?,
                &[
                    "host_btf::shared()",
                    "let mut ebpf = load_capture_object_bytes_with_images(",
                    "host.btf()",
                    "crate::run::resolve_capture_ring_bytes(policy, journal.is_some(), ring_bytes)",
                    "discovery_ring_bytes(scope)",
                    "policy.wants_instance_hooks()",
                    ".map_or(crate::EBPF_OBJECT, |prepared| prepared.object)",
                ],
                "shared preparation",
            )?;
            require(
                body(attach, "pub(crate) fn load_capture_object(", "\n}\n")?,
                &[
                    "load_capture_object_with_images(btf, events_bytes, discovery_bytes, false, stats_slots)",
                ],
                "self-probe wrapper",
            )?;
            require(
                body(attach, "fn load_capture_object_with_images(", "\n}\n")?,
                &[
                    "load_capture_object_bytes_with_images(",
                    "        btf,\n        events_bytes,\n        discovery_bytes,\n        full_images,\n        crate::EBPF_OBJECT,",
                ],
                "embedded-object wrapper",
            )?;
            let shared = body(attach, "fn load_capture_object_bytes_with_images(", "\n}\n")?;
            for setting in [
                "let full_image_maps = IMAGE_IDENTITY_TICKET_LIMIT as u32;",
                "let image_maps = if full_images { full_image_maps } else { 1 };",
                "EbpfLoader::new()",
                ".btf(Some(btf))",
                ".allow_unsupported_maps()",
                ".map_max_entries(\"EVENTS\", events_bytes)",
                ".map_max_entries(\"DISCOVERY\", discovery_bytes)",
                ".map_max_entries(\"IMAGE_CONTINUITY\", image_maps)",
                ".map_max_entries(\"IMAGE_TGID_INDEX\", image_maps)",
                ".map_max_entries(\"IMAGE_QUERY_REQUESTS\", if full_images { 1_024 } else { 1 })",
                ".load(object)",
            ] {
                if !shared.contains(setting) {
                    return Err(format!("common loader lacks {setting}"));
                }
            }
            Ok(())
        }

        let probe = include_str!("uretprobe_hazard.rs");
        let attach = crate::test_support::split_sources::read("src/attach.rs");
        contract(probe, attach).unwrap();
        let bare_probe = probe.replacen(
            "crate::attach::load_capture_object(",
            "bare_probe_object(",
            1,
        );
        assert_ne!(bare_probe, probe);
        assert!(
            contract(&bare_probe, attach)
                .unwrap_err()
                .contains("self-probe")
        );
        for (original, replacement, role) in [
            (
                "let mut ebpf = load_capture_object_bytes_with_images(",
                "let mut ebpf = bare_capture_object(",
                "shared preparation",
            ),
            (
                "load_capture_object_with_images(btf, events_bytes, discovery_bytes, false, stats_slots)",
                "bare_probe_object(btf)",
                "self-probe wrapper",
            ),
            (
                ".map_or(crate::EBPF_OBJECT, |prepared| prepared.object)",
                ".map_or(other_object, |prepared| prepared.object)",
                "shared preparation",
            ),
            (
                ".map_max_entries(\"EVENTS\", events_bytes)",
                ".map_max_entries(\"EVENTS\", 1)",
                "common loader",
            ),
        ] {
            let mutant = attach.replacen(original, replacement, 1);
            assert_ne!(mutant, attach, "{role} mutation changes production source");
            let error = contract(probe, &mutant).expect_err("the changed path must be rejected");
            assert!(error.contains(role), "{role}: {error}");
        }
    }

    /// The self-probe must not re-verify the capture's most expensive
    /// program: `p11_return` (4,960 instructions) is verified again by the
    /// session seconds later, so the probe loads a cheap production return
    /// probe through the same shared loader instead. Both the load site
    /// and the attach site name that one program through
    /// `SELF_PROBE_PROGRAM`: a mismatch would attach a program the probe
    /// never loaded. Fails while either site names `p11_return`.
    #[test]
    fn the_self_probe_verifies_a_cheap_return_probe_not_p11_return() {
        let source = include_str!("uretprobe_hazard.rs");
        for (signature, role) in [
            (
                "#[cfg(any(target_arch = \"x86_64\", target_arch = \"aarch64\"))]\nfn probe_kernel_inner()",
                "load site",
            ),
            ("fn probe_parent(", "attach site"),
        ] {
            let body = source
                .split_once(signature)
                .unwrap_or_else(|| panic!("{signature} not found"))
                .1
                .split_once("\n}\n")
                .unwrap_or_else(|| panic!("{signature} body end not found"))
                .0;
            assert!(
                !body.contains("\"p11_return\""),
                "the self-probe {role} must not name p11_return"
            );
            assert!(
                body.contains("SELF_PROBE_PROGRAM"),
                "the self-probe {role} must name SELF_PROBE_PROGRAM"
            );
        }
    }

    /// The self-probe attaches through an uprobe-multi link, never through
    /// `perf_event_open`: the paranoid sysctl gates per-probe uprobes
    /// (CAP_SYS_ADMIN at 3+), while BPF links need only CAP_BPF. The load
    /// site flags the program multi-capable and the attach site creates
    /// one child-filtered return link; either site regressing to the perf
    /// path reintroduces the CAP_SYS_ADMIN need. Fails while the load
    /// still uses `load()` or the attach still uses `UProbe::attach`.
    #[test]
    fn the_self_probe_attaches_through_uprobe_multi() {
        fn contract(source: &str) -> std::result::Result<(), String> {
            fn body<'a>(source: &'a str, signature: &str) -> std::result::Result<&'a str, String> {
                source
                    .split_once(signature)
                    .ok_or_else(|| format!("{signature} not found"))?
                    .1
                    .split_once("\n}\n")
                    .map(|(body, _)| body)
                    .ok_or_else(|| format!("{signature} body end not found"))
            }
            let load = body(
                source,
                "#[cfg(any(target_arch = \"x86_64\", target_arch = \"aarch64\"))]\nfn probe_kernel_inner()",
            )?;
            if !load.contains("load_multi()") {
                return Err("self-probe load lacks load_multi()".to_string());
            }
            if load.contains("program.load()") {
                return Err("self-probe load still uses the perf-compatible load".to_string());
            }
            let attach = body(source, "fn probe_parent(")?;
            for marker in [
                "attach_group(",
                "SELF_PROBE_PROGRAM",
                "ProbeKind::Return",
                "child",
            ] {
                if !attach.contains(marker) {
                    return Err(format!("self-probe attach lacks {marker}"));
                }
            }
            for forbidden in [".attach(", "UProbeScope", "UProbeAttachPoint"] {
                if attach.contains(forbidden) {
                    return Err(format!("self-probe attach still uses {forbidden}"));
                }
            }
            Ok(())
        }

        let source = include_str!("uretprobe_hazard.rs");
        contract(source).unwrap();
        for (original, replacement, role) in [
            (
                ".load_multi()",
                ".load()",
                "self-probe load lacks load_multi()",
            ),
            (
                "attach_group(",
                "program.attach(",
                "self-probe attach lacks attach_group(",
            ),
        ] {
            let mutant = source.replacen(original, replacement, 1);
            assert_ne!(mutant, source, "{role} mutation changes production source");
            let error = contract(&mutant).expect_err("the changed path must be rejected");
            assert!(error.contains(role), "{role}: {error}");
        }
    }

    /// The deny filter number and audit-arch tokens are pinned: 335
    /// is the x86-64 `__NR_uretprobe`; on aarch64 the same value is
    /// an intentionally unallocated sentinel (asm-generic reserves
    /// 295-402) because no uretprobe syscall exists there. Changing
    /// either claim must update this pin and the `NR_URETPROBE` doc
    /// together. The tokens are the full audit values (machine |
    /// 64-bit | little-endian), never the bare ELF machine numbers.
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn the_uretprobe_deny_number_is_pinned_per_arch() {
        assert_eq!(NR_URETPROBE, 335);
        assert_eq!(AUDIT_ARCH_X86_64, 62 | 0x8000_0000 | 0x4000_0000);
        assert_eq!(AUDIT_ARCH_AARCH64, 183 | 0x8000_0000 | 0x4000_0000);
        assert_eq!(
            AUDIT_ARCH_NATIVE,
            if cfg!(target_arch = "aarch64") {
                AUDIT_ARCH_AARCH64
            } else {
                AUDIT_ARCH_X86_64
            }
        );
    }

    /// `SELF_PROBE_PROGRAM` must name a real `uretprobe`-section program
    /// in the embedded object: aya derives return-vs-entry attach from the
    /// ELF section, and only a real return trampoline exercises the hazard
    /// an entry probe would miss. Parses the embedded bytes without
    /// privilege. The negative controls keep the check honest: a present
    /// entry program must not match, and a bogus name must be absent.
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn the_self_probe_program_is_a_return_probe_in_the_object() {
        let object = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("embedded object parses");
        let program = object
            .programs
            .get(SELF_PROBE_PROGRAM)
            .unwrap_or_else(|| panic!("{SELF_PROBE_PROGRAM} is present in the object"));
        assert!(
            matches!(program.section, aya_obj::ProgramSection::URetProbe { .. }),
            "{SELF_PROBE_PROGRAM} must be a uretprobe-section program: {:?}",
            program.section
        );
        let entry = object
            .programs
            .get("p11_entry")
            .expect("the entry control is present in the object");
        assert!(
            !matches!(entry.section, aya_obj::ProgramSection::URetProbe { .. }),
            "the control must stay entry-kind: {:?}",
            entry.section
        );
        assert!(
            !object.programs.contains_key("no_such_probe_program"),
            "a bogus name must be absent from the object"
        );
    }

    /// S4: the self-probe attaches, so it holds the embedded-flavor gate
    /// itself instead of trusting every caller to check first. A planted
    /// mismatch refuses with the same message capture setup refuses with,
    /// before any load — which is also what makes this twin pass
    /// unprivileged. Fails while the gate lives only at call sites.
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn the_self_probe_refuses_a_flavor_mismatch_before_loading() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        let expected = format!(
            "{:#}",
            crate::attach::checked_embedded_flavor().unwrap_err()
        );
        assert!(expected.contains("stale or mismatched"), "{expected}");
        let error = probe_kernel_inner().unwrap_err();
        let message = format!("{error:#}");
        assert_eq!(
            message, expected,
            "the self-probe must refuse with the gate's message"
        );
    }

    /// Positive control for the self-probe gate: agreeing flavors proceed
    /// past it, so whatever the probe reports (a verdict, or a downstream
    /// load failure without privilege) never names a flavor mismatch.
    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn the_self_probe_passes_the_gate_when_flavors_agree() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        match probe_kernel_inner() {
            Ok(_) => {}
            Err(error) => {
                let message = format!("{error:#}");
                assert!(
                    !message.contains("stale or mismatched"),
                    "agreeing flavors must pass the gate: {message}"
                );
            }
        }
    }

    /// A flavor mismatch refuses whatever the target confines and whatever
    /// the override says: the build is broken, so there is no hazard to
    /// accept. (The preflight twin failed first on the same behavior; this
    /// pins the policy matrix directly.)
    #[test]
    fn a_flavor_mismatch_refuses_whatever_the_target_or_override() {
        let mismatch =
            KernelVerdict::FlavorMismatch("embedded BPF object flavor mismatch: test".to_string());
        for target in [
            Some(SeccompMode::Disabled),
            Some(SeccompMode::Strict),
            Some(SeccompMode::Filter),
            None,
        ] {
            for overridden in [false, true] {
                assert!(
                    matches!(
                        decide(&mismatch, target, overridden),
                        Action::FlavorMismatch(_)
                    ),
                    "{target:?} overridden={overridden}"
                );
            }
        }
    }

    /// `probe_kernel` reports a flavor mismatch as itself, not as an
    /// unknown kernel: the load is still refused, but the verdict names
    /// the broken build. Fails while every gate error classifies as
    /// `Unknown`.
    #[test]
    fn probe_kernel_reports_a_flavor_mismatch_plainly() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        let verdict = probe_kernel();
        let text = format!("{verdict:?}");
        assert!(text.contains("FlavorMismatch"), "{text}");
        assert!(text.contains("stale or mismatched"), "{text}");
        assert!(!text.contains("Unknown"), "{text}");
    }

    /// HIGH-1: EPERM from loading the probe's BPF, or EACCES from its uprobe
    /// attach, is missing privilege; a verifier EACCES or anything else stays
    /// an unknown kernel verdict.
    #[test]
    fn a_refused_self_probe_is_classified_as_not_permitted() {
        for (errno, context, not_permitted) in [
            (libc::EPERM, "loading the BPF object", true),
            (libc::EPERM, "loading p11_return", true),
            (libc::EPERM, SELF_PROBE_ATTACH_CONTEXT, true),
            (libc::EACCES, SELF_PROBE_ATTACH_CONTEXT, true),
            (libc::EACCES, "loading p11_return", false),
            (libc::EINVAL, "loading the BPF object", false),
            (libc::ENOENT, "loading the BPF object", false),
        ] {
            let verdict = classify_probe_error(&io_chain(errno, context));
            assert_eq!(
                matches!(verdict, KernelVerdict::NotPermitted(_)),
                not_permitted,
                "{errno} in {context}: {verdict:?}"
            );
            if !not_permitted {
                assert!(matches!(verdict, KernelVerdict::Unknown(_)), "{verdict:?}");
            }
        }
    }

    /// A refused self-probe program load must not dump the verifier log
    /// into the verdict: the self-probe loads a real Detailed return
    /// probe, and the verdict reaches stderr and doctor as a plain string
    /// no later seam can bound. The verdict routes through the same
    /// bounded formatter the attach seam uses. Fails while the verdict
    /// formats the whole chain (~300 KB).
    #[test]
    fn a_refused_self_probe_load_binds_the_verdict_to_the_shared_bound() {
        let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
        assert_eq!(log.len(), 300 * 1024);
        let error = anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new(log),
        })
        .context("loading p11_return");
        let verdict = classify_probe_error(&error);
        let KernelVerdict::Unknown(why) = verdict else {
            panic!("a verifier E2BIG is an unknown kernel, not a privilege fact: {verdict:?}");
        };
        assert!(
            why.len() <= 1024,
            "verdict must stay bounded: {} bytes",
            why.len()
        );
        assert!(why.contains(r#"program "p11_return" refused"#), "{why}");
        assert!(why.contains("E2BIG (os error 7)"), "{why}");
        assert!(why.contains("TAIL-MARKER"), "{why}");
        assert!(why.contains("307200 verifier-log bytes"), "{why}");
        assert!(
            !why.contains(&"f".repeat(1024)),
            "the raw log must not survive classification"
        );
    }

    /// The same bound on the not-permitted arm: a permission load refusal
    /// with a long log stays a privilege fact, but a bounded one. Fails
    /// while that arm formats the whole chain.
    #[test]
    fn a_forbidden_self_probe_load_binds_the_verdict_to_the_shared_bound() {
        let log = format!("{}TAIL-MARKER", "f".repeat(300 * 1024 - 11));
        assert_eq!(log.len(), 300 * 1024);
        let error = anyhow::Error::new(aya::programs::ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new(log),
        })
        .context("loading p11_return");
        let verdict = classify_probe_error(&error);
        let KernelVerdict::NotPermitted(why) = verdict else {
            panic!("an EPERM load refusal stays not-permitted: {verdict:?}");
        };
        assert!(
            why.len() <= 1024,
            "verdict must stay bounded: {} bytes",
            why.len()
        );
        assert!(why.contains(r#"program "p11_return" refused"#), "{why}");
        assert!(why.contains("EPERM (os error 1)"), "{why}");
        assert!(why.contains("307200 verifier-log bytes"), "{why}");
        assert!(
            !why.contains(&"f".repeat(1024)),
            "the raw log must not survive classification"
        );
    }

    /// A small non-load self-probe failure keeps its text verbatim: only a
    /// genuine program-load refusal is summarized.
    #[test]
    fn a_small_self_probe_failure_keeps_its_text_verbatim() {
        let error = io_chain(libc::EINVAL, "loading the BPF object");
        let expected = format!("{error:#}");
        let verdict = classify_probe_error(&error);
        let KernelVerdict::Unknown(why) = verdict else {
            panic!("an EINVAL load failure stays an unknown kernel: {verdict:?}");
        };
        assert_eq!(why, expected);
    }

    /// A not-permitted self-probe is never a hazard verdict and never
    /// something the override can accept, for any target that needed it.
    #[test]
    fn a_not_permitted_probe_refuses_by_privilege_whatever_the_override() {
        let refused = KernelVerdict::NotPermitted("Operation not permitted".to_string());
        for target in [Some(SeccompMode::Strict), Some(SeccompMode::Filter), None] {
            for overridden in [false, true] {
                assert_eq!(
                    decide(&refused, target, overridden),
                    Action::NotPermitted("Operation not permitted".to_string()),
                    "{target:?} overridden={overridden}"
                );
            }
        }
        assert_eq!(
            decide(&refused, Some(SeccompMode::Disabled), false),
            Action::NotPermitted("Operation not permitted".to_string())
        );
    }

    fn facts(euid_root: bool, cap_eff: Option<u64>, paranoid: Option<i64>) -> PrivilegeFacts {
        PrivilegeFacts {
            euid_root,
            cap_eff,
            sys_admin: cap_eff.map(|mask| mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0),
            init_user_ns: Some(true),
            perf_event_paranoid: paranoid,
        }
    }

    /// DR-RETRO-PIDNS-2 (review 3): capabilities are user-namespace
    /// relative. A uid 0 with full `CapEff` in a child user namespace is
    /// told so, never blamed on a lockdown, LSM, seccomp or the sysctl; an
    /// unreadable `CapEff` is never stated as a dropped capability.
    #[test]
    fn capability_facts_are_judged_in_the_initial_user_namespace() {
        let why = "loading the BPF object: Operation not permitted (os error 1)";
        let remapped = PrivilegeFacts {
            init_user_ns: Some(false),
            ..facts(true, Some(u64::MAX), Some(4))
        };
        for why in [
            why,
            "attaching the uretprobe self-probe: `perf_event_open` failed: Permission denied",
        ] {
            let message = not_permitted_message(why, remapped, "/usr/bin/p11scope");
            assert!(message.contains("child user namespace"), "{message}");
            assert!(message.contains("initial"), "{message}");
            for blamed in [
                "lockdown",
                "seccomp",
                "perf_event_paranoid is",
                "without CAP_SYS_ADMIN",
            ] {
                assert!(!message.contains(blamed), "{blamed}: {message}");
            }
        }
        assert!(perf_open_restricted(remapped));
        // An unreadable user-namespace link does not invent a remap.
        let unknown_ns = PrivilegeFacts {
            init_user_ns: None,
            ..facts(true, Some(u64::MAX), Some(4))
        };
        assert!(
            not_permitted_message(why, unknown_ns, "/usr/bin/p11scope").contains("even as root")
        );
        assert!(!perf_open_restricted(unknown_ns));
        // An unreadable CapEff.
        let unread = PrivilegeFacts {
            cap_eff: None,
            sys_admin: None,
            ..facts(true, Some(0), Some(2))
        };
        let message = not_permitted_message(why, unread, "/usr/bin/p11scope");
        assert!(message.contains("could not be read"), "{message}");
        assert!(!message.contains("without CAP_SYS_ADMIN"), "{message}");
        assert!(!message.contains("lockdown"), "{message}");
        assert_eq!(
            crate::userns::parse_user_ns_link("user:[4026531837]"),
            Some(crate::userns::INIT_USER_NS_INODE)
        );
        assert_eq!(
            crate::userns::parse_user_ns_link("user:[4026532001]"),
            Some(4_026_532_001)
        );
        assert_eq!(crate::userns::parse_user_ns_link("pid:[4026531837]"), None);
        assert_eq!(crate::userns::parse_user_ns_link(""), None);
    }

    #[test]
    fn the_not_permitted_message_names_the_privilege_and_never_the_override() {
        let why = "loading the BPF object: Operation not permitted (os error 1)";
        let user = not_permitted_message(why, facts(false, Some(0), Some(2)), "/usr/bin/p11scope");
        let root = not_permitted_message(
            why,
            facts(true, Some(u64::MAX), Some(2)),
            "/usr/bin/p11scope",
        );
        let capless_root =
            not_permitted_message(why, facts(true, Some(0), Some(2)), "/usr/bin/p11scope");
        for message in [&user, &root, &capless_root] {
            assert!(message.contains(why), "{message}");
            assert!(message.contains("p11scope doctor"), "{message}");
            assert!(
                !message.contains("--allow-uretprobe-on-confined-target"),
                "{message}"
            );
            assert!(!message.contains("seccomp filter"), "{message}");
        }
        assert!(
            user.contains("needs CAP_BPF (load BPF programs and attach probes)"),
            "{user}"
        );
        assert!(user.contains("sudo setcap 'cap_bpf,"), "{user}");
        assert!(root.contains("even as root"), "{root}");
        // Root without capabilities (a container that dropped them) is
        // missing capabilities, not a lockdown or an LSM.
        assert!(
            capless_root.contains("needs CAP_BPF (load BPF programs and attach probes)"),
            "{capless_root}"
        );
        assert!(!capless_root.contains("lockdown"), "{capless_root}");
    }

    /// The privilege refusal shares the host-gate wording (`needs CAP_`,
    /// `refused to load`, the one-line `setcap`), not a parallel
    /// vocabulary.
    #[test]
    fn not_permitted_wording_matches_host_gate() {
        assert_not_permitted_wording_matches_host_gate();
    }

    fn assert_not_permitted_wording_matches_host_gate() {
        let why = "loading the BPF object: Operation not permitted (os error 1)";
        let user = not_permitted_message(why, facts(false, Some(0), Some(2)), "/usr/bin/p11scope");
        assert!(
            user.contains("the kernel refused to load p11scope's BPF programs"),
            "{user}"
        );
        assert!(user.contains("needs CAP_BPF"), "{user}");
        assert!(user.contains("sudo setcap 'cap_bpf,"), "{user}");
        assert!(!user.contains("requires root"), "{user}");
        assert!(!user.contains("run it with sudo"), "{user}");
        assert!(!user.contains("run with sudo"), "{user}");
        assert!(!user.contains("needs root"), "{user}");
        assert!(!user.contains("cannot load"), "{user}");
        for message in [
            not_permitted_message(
                why,
                facts(true, Some(u64::MAX), Some(2)),
                "/usr/bin/p11scope",
            ),
            not_permitted_message(why, facts(true, Some(0), Some(2)), "/usr/bin/p11scope"),
            not_permitted_message(
                why,
                PrivilegeFacts {
                    cap_eff: None,
                    sys_admin: None,
                    ..facts(true, Some(0), Some(2))
                },
                "/usr/bin/p11scope",
            ),
            not_permitted_message(
                why,
                PrivilegeFacts {
                    init_user_ns: Some(false),
                    ..facts(true, Some(u64::MAX), Some(4))
                },
                "/usr/bin/p11scope",
            ),
        ] {
            assert!(!message.contains("requires "), "{message}");
            assert!(!message.contains("cannot load"), "{message}");
        }
    }

    /// Per-capability twins for the load refusal: each missing load
    /// capability gives its exact `needs` clause plus the one-line
    /// recipe, for a user and for root alike (DR-K8S-3: a dropped
    /// capability is missing privilege, never the uid). A complete load
    /// set — or CAP_SYS_ADMIN, which suffices for load — reads as other
    /// enforcement, never more privilege.
    #[test]
    fn load_refusal_names_the_missing_load_caps_and_the_recipe() {
        use crate::caps;
        let why = "loading the BPF object: Operation not permitted (os error 1)";
        let binary = "/usr/bin/p11scope";
        let recipe = caps::setcap_command(binary);
        let full = caps::minimal_live_mask();
        for (bit, needs) in [
            (
                caps::CAP_BPF_BIT,
                "needs CAP_BPF (load BPF programs and attach probes)",
            ),
            (
                caps::CAP_PERFMON_BIT,
                "needs CAP_PERFMON (load BPF programs alongside CAP_BPF)",
            ),
        ] {
            for euid_root in [false, true] {
                let message = not_permitted_message(
                    why,
                    facts(euid_root, Some(full & !(1u64 << bit)), Some(2)),
                    binary,
                );
                assert!(message.contains(why), "{message}");
                assert!(message.contains(needs), "{message}");
                assert!(message.contains(&recipe), "{message}");
                assert!(message.contains("p11scope doctor"), "{message}");
                assert!(!message.contains("needs root"), "{message}");
                assert!(!message.contains("run with sudo"), "{message}");
                assert!(!message.contains("Run with sudo"), "{message}");
                assert!(!message.contains("lockdown"), "{message}");
            }
        }
        // The load set complete: other enforcement, even for a user.
        let held = not_permitted_message(why, facts(false, Some(u64::MAX), Some(2)), binary);
        assert!(held.contains("lockdown"), "{held}");
        assert!(!held.contains("needs CAP_"), "{held}");
        // CAP_SYS_ADMIN suffices for load: its holder is not told to
        // grant the set.
        let sys_admin_only = not_permitted_message(
            why,
            facts(false, Some(1u64 << CAP_SYS_ADMIN_BIT), Some(2)),
            binary,
        );
        assert!(sys_admin_only.contains("lockdown"), "{sys_admin_only}");
        assert!(!sys_admin_only.contains(&recipe), "{sys_admin_only}");
    }

    /// DR-K8S-3: per-probe (singles) uprobes attach through
    /// `perf_event_open`, which `perf_event_paranoid >= 3` refuses to anything
    /// without CAP_SYS_ADMIN (CAP_PERFMON does not lift it). That refusal must
    /// name the sysctl and the capability — for root too — never a lockdown,
    /// LSM or seccomp. (The self-probe itself attaches through a BPF link now;
    /// this arm only fires when the error chain proves perf was used.)
    #[test]
    fn a_paranoid_refused_self_probe_names_the_sysctl_and_cap_sys_admin() {
        let why = "attaching the uretprobe self-probe: `perf_event_open` failed: Permission \
                   denied (os error 13)";
        for euid_root in [false, true] {
            for paranoid in [3, 4] {
                let message = not_permitted_message(
                    why,
                    facts(euid_root, Some(0), Some(paranoid)),
                    "/usr/bin/p11scope",
                );
                assert!(message.contains(why), "{message}");
                assert!(
                    message.contains(&format!("kernel.perf_event_paranoid is {paranoid}")),
                    "{message}"
                );
                assert!(message.contains("CAP_SYS_ADMIN"), "{message}");
                assert!(message.contains("CAP_PERFMON do not lift it"), "{message}");
                assert!(message.contains("p11scope doctor"), "{message}");
                assert!(!message.contains("lockdown"), "{message}");
                assert!(!message.contains("seccomp"), "{message}");
            }
        }
        // Not the sysctl: CAP_SYS_ADMIN held, paranoid permissive or
        // unreadable, or a refusal that was not the self-probe's attach.
        for (facts, why) in [
            (facts(true, Some(u64::MAX), Some(4)), why),
            (facts(false, Some(0), Some(2)), why),
            (facts(false, Some(0), None), why),
            (
                facts(false, Some(0), Some(4)),
                "loading the BPF object: Operation not permitted (os error 1)",
            ),
        ] {
            let message = not_permitted_message(why, facts, "/usr/bin/p11scope");
            assert!(
                !message.contains("perf_event_paranoid is"),
                "{facts:?}: {message}"
            );
        }
    }

    #[test]
    fn only_paranoid_three_or_more_without_cap_sys_admin_restricts_perf_open() {
        assert!(!perf_open_restricted(facts(false, Some(0), Some(2))));
        assert!(perf_open_restricted(facts(false, Some(0), Some(3))));
        assert!(perf_open_restricted(facts(true, Some(0), Some(4))));
        assert!(!perf_open_restricted(facts(true, Some(u64::MAX), Some(4))));
        assert!(!perf_open_restricted(facts(false, Some(0), None)));
    }

    #[test]
    fn privilege_facts_parse_cap_sys_admin_and_paranoid() {
        let status = "Name:\tx\nCapEff:\t0000000000200000\n";
        assert_eq!(parse_cap_eff(status), Some(1 << 21));
        assert_eq!(parse_cap_eff("CapEff:\tzz\n"), None);
        assert_eq!(parse_cap_eff("Name:\tx\n"), None);
        let facts = PrivilegeFacts::from_parts(
            0,
            Some(1 << 21),
            Ok("user:[4026531837]".into()),
            Ok("4\n".into()),
        );
        assert_eq!(
            facts,
            PrivilegeFacts {
                euid_root: true,
                cap_eff: Some(1 << 21),
                sys_admin: Some(true),
                init_user_ns: Some(true),
                perf_event_paranoid: Some(4),
            }
        );
        let facts = PrivilegeFacts::from_parts(
            1000,
            Some(!(1u64 << 21)),
            Ok("user:[4026532001]".into()),
            Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
        );
        assert_eq!(
            facts,
            PrivilegeFacts {
                euid_root: false,
                cap_eff: Some(!(1u64 << 21)),
                sys_admin: Some(false),
                init_user_ns: Some(false),
                perf_event_paranoid: None,
            }
        );
        assert_eq!(
            PrivilegeFacts::from_parts(
                0,
                None,
                Err(std::io::Error::from_raw_os_error(libc::ENOENT)),
                Ok("x".into())
            ),
            PrivilegeFacts {
                euid_root: true,
                cap_eff: None,
                sys_admin: None,
                init_user_ns: None,
                perf_event_paranoid: None,
            }
        );
    }

    #[test]
    fn a_clean_kernel_never_refuses_however_confined_the_target_is() {
        for mode in [
            SeccompMode::Disabled,
            SeccompMode::Strict,
            SeccompMode::Filter,
        ] {
            assert_eq!(
                decide(&KernelVerdict::Clean, Some(mode), false),
                Action::Proceed,
                "{mode:?}"
            );
        }
        assert_eq!(
            decide(&KernelVerdict::Clean, None, false),
            Action::Proceed,
            "an unreadable target on a clean kernel is still safe"
        );
    }

    #[test]
    fn an_unconfined_snapshot_does_not_make_a_bad_kernel_safe() {
        for kernel in [
            KernelVerdict::Affected("test"),
            KernelVerdict::Unknown("test".to_string()),
        ] {
            assert!(
                matches!(
                    decide(&kernel, Some(SeccompMode::Disabled), false),
                    Action::Refuse(_)
                ),
                "{kernel:?}"
            );
        }
    }

    #[test]
    fn an_affected_kernel_refuses_a_confined_target() {
        for mode in [SeccompMode::Strict, SeccompMode::Filter] {
            let action = decide(
                &KernelVerdict::Affected("killed by SIGSYS"),
                Some(mode),
                false,
            );
            let Action::Refuse(reason) = action else {
                panic!("{mode:?} must be refused, got {action:?}");
            };
            assert!(
                reason.contains("would kill it") && reason.contains("killed by SIGSYS"),
                "the refusal must name the harm and the evidence: {reason}"
            );
        }
    }

    /// The harm lands on someone else's process and is irreversible, so an
    /// unreadable target on a known-bad kernel is refused, not assumed safe.
    #[test]
    fn an_affected_kernel_refuses_a_target_it_cannot_read() {
        assert!(matches!(
            decide(&KernelVerdict::Affected("killed by SIGSYS"), None, false),
            Action::Refuse(_)
        ));
    }

    /// No current target snapshot can establish future thread/filter state.
    /// An unknown kernel therefore refuses every snapshot by default.
    #[test]
    fn an_unprovable_kernel_refuses_every_target_snapshot() {
        let unknown = KernelVerdict::Unknown("fork failed".to_string());
        for target in [Some(SeccompMode::Strict), Some(SeccompMode::Filter), None] {
            assert!(
                matches!(decide(&unknown, target, false), Action::Refuse(_)),
                "{target:?} must be refused"
            );
        }
        assert!(matches!(
            decide(&unknown, Some(SeccompMode::Disabled), false),
            Action::Refuse(_)
        ));
    }

    /// F-01: an Unknown kernel with an unspecified target (`--cgroup` /
    /// `--system`, whose targets cannot be enumerated) or an unreadable
    /// one must fail closed — that is the widest blast radius under the
    /// weakest protection, and it used to proceed.
    #[test]
    fn an_unprovable_kernel_with_an_unreadable_target_refuses() {
        let Action::Refuse(reason) = decide(
            &KernelVerdict::Unknown("BPF load failed".to_string()),
            None,
            false,
        ) else {
            panic!("Unknown kernel + unreadable target must refuse");
        };
        assert!(
            reason.contains("might kill it") && reason.contains("BPF load failed"),
            "the refusal must name the harm and the evidence: {reason}"
        );
    }

    /// The complete policy matrix: every kernel verdict against every
    /// target kind. Clean never refuses; Disabled never refuses; every
    /// other combination refuses by default.
    #[test]
    fn the_full_verdict_target_matrix_fails_closed() {
        let affected = KernelVerdict::Affected("killed by SIGSYS");
        let unknown = KernelVerdict::Unknown("fork failed".to_string());
        for (kernel, target, refuses) in [
            (&KernelVerdict::Clean, Some(SeccompMode::Disabled), false),
            (&KernelVerdict::Clean, Some(SeccompMode::Strict), false),
            (&KernelVerdict::Clean, Some(SeccompMode::Filter), false),
            (&KernelVerdict::Clean, None, false),
            (&affected, Some(SeccompMode::Disabled), true),
            (&affected, Some(SeccompMode::Strict), true),
            (&affected, Some(SeccompMode::Filter), true),
            (&affected, None, true),
            (&unknown, Some(SeccompMode::Disabled), true),
            (&unknown, Some(SeccompMode::Strict), true),
            (&unknown, Some(SeccompMode::Filter), true),
            (&unknown, None, true),
        ] {
            let action = decide(kernel, target, false);
            assert_eq!(
                matches!(action, Action::Refuse(_)),
                refuses,
                "{kernel:?} + {target:?} -> {action:?}"
            );
        }
    }

    #[test]
    fn the_override_converts_every_refusal_into_a_warning_with_the_same_reason() {
        for (kernel, target) in [
            (
                KernelVerdict::Affected("killed by SIGSYS"),
                Some(SeccompMode::Filter),
            ),
            (KernelVerdict::Affected("killed by SIGSYS"), None),
            (
                KernelVerdict::Unknown("x".to_string()),
                Some(SeccompMode::Filter),
            ),
            (KernelVerdict::Unknown("x".to_string()), None),
        ] {
            let Action::Refuse(refused) = decide(&kernel, target, false) else {
                panic!("{kernel:?}/{target:?} must refuse by default");
            };
            let Action::ProceedUnderOverride(warned) = decide(&kernel, target, true) else {
                panic!("{kernel:?}/{target:?} must proceed under the override");
            };
            assert_eq!(refused, warned, "the override must not soften the reason");
        }
    }

    /// The override is a safety valve, not a mode: it must not manufacture a
    /// warning where there was no hazard.
    #[test]
    fn the_override_is_silent_when_there_was_nothing_to_refuse() {
        assert_eq!(
            decide(&KernelVerdict::Clean, Some(SeccompMode::Filter), true),
            Action::Proceed
        );
    }

    /// A pid with no readable status is not unconfined: it feeds the
    /// fail-closed `None` arm, never a guessed mode.
    #[test]
    fn a_pid_without_readable_status_has_no_mode() {
        assert_eq!(target_seccomp_mode(u32::MAX), None);
    }

    /// `run`'s exact call shape: an unprovable kernel refuses an owned
    /// child it cannot show unconfined, and the override converts that
    /// refusal into a warning with the same reason.
    #[test]
    fn an_owned_child_needs_positive_kernel_evidence() {
        assert!(matches!(
            evaluate_mode(None, false, || KernelVerdict::Unknown(
                "BPF load failed".to_string()
            )),
            Action::Refuse(_)
        ));
        assert!(matches!(
            evaluate_mode(None, false, || KernelVerdict::Affected(
                "the probe child was killed by SIGSYS"
            )),
            Action::Refuse(_)
        ));
        assert_eq!(
            evaluate_mode(None, false, || KernelVerdict::Clean),
            Action::Proceed
        );
        let Action::Refuse(refused) =
            evaluate_mode(None, false, || KernelVerdict::Unknown("x".to_string()))
        else {
            panic!("an unprovable kernel must refuse an owned child");
        };
        let Action::ProceedUnderOverride(warned) =
            evaluate_mode(None, true, || KernelVerdict::Unknown("x".to_string()))
        else {
            panic!("the override must convert the refusal");
        };
        assert_eq!(refused, warned, "the override must not soften the reason");
    }

    #[test]
    fn an_ordinary_exit_is_never_described_as_a_death() {
        for code in [0, 1, 42, 127, 128] {
            assert_eq!(
                describe_owned_child_death_with(code, 136, || panic!("must not probe")),
                None,
                "exit {code}"
            );
        }
    }

    /// The whole point of layer one: a signalled death must never read as an
    /// ordinary exit code.
    #[test]
    fn a_signalled_death_is_named_as_one() {
        let message = describe_owned_child_death_with(128 + libc::SIGTERM, 136, || {
            panic!("SIGTERM is not this defect's shape")
        })
        .expect("a signalled death must be described");
        assert!(
            message.contains("SIGTERM") && message.contains("not exited"),
            "{message}"
        );
    }

    #[test]
    fn the_two_measured_shapes_consult_the_kernel_and_say_what_it_found() {
        for signal in [libc::SIGSYS, libc::SIGSEGV] {
            let affected = describe_owned_child_death_with(128 + signal, 136, || {
                KernelVerdict::Affected("the probe child was killed by SIGSYS")
            })
            .expect("described");
            assert!(
                affected.contains("likely cause") && affected.contains(signal_name(signal)),
                "{affected}"
            );

            let clean = describe_owned_child_death_with(128 + signal, 136, || KernelVerdict::Clean)
                .expect("described");
            assert!(clean.contains("not the cause"), "{clean}");

            let unknown = describe_owned_child_death_with(128 + signal, 136, || {
                KernelVerdict::Unknown("no bpf".into())
            })
            .expect("described");
            assert!(unknown.contains("cannot be ruled out"), "{unknown}");
        }
    }

    /// The tool must not claim a kill it could not have performed — and must
    /// not pay for the kernel probe to find that out.
    #[test]
    fn a_death_with_no_probe_attached_is_never_blamed_on_our_uretprobes() {
        for signal in [libc::SIGSYS, libc::SIGSEGV] {
            let message = describe_owned_child_death_with(128 + signal, 0, || {
                panic!("no probe was attached, so the kernel cannot be at issue")
            })
            .expect("described");
            assert!(
                message.contains("not the cause") && message.contains(signal_name(signal)),
                "{message}"
            );
        }
    }

    /// An unrelated signal must not drag the kernel probe in, or every SIGTERM
    /// would fork a child and load a BPF object.
    #[test]
    fn only_the_defects_own_shapes_pay_for_the_kernel_probe() {
        for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGKILL, libc::SIGABRT] {
            assert!(!is_trampoline_death_shape(signal), "signal {signal}");
        }
        assert!(is_trampoline_death_shape(libc::SIGSYS));
        assert!(is_trampoline_death_shape(libc::SIGSEGV));
    }

    #[test]
    fn the_shell_status_convention_is_read_the_way_run_writes_it() {
        assert_eq!(
            signal_from_shell_status(128 + libc::SIGSYS),
            Some(libc::SIGSYS)
        );
        assert_eq!(signal_from_shell_status(0), None);
        assert_eq!(signal_from_shell_status(128), None, "128 is an exit code");
        assert_eq!(
            signal_from_shell_status(255),
            None,
            "beyond the signal range"
        );
    }

    #[test]
    fn seccomp_mode_is_read_from_the_status_field() {
        let status =
            "Name:\tsofthsm\nThreads:\t1\nSeccomp:\t2\nSpeculation_Store_Bypass:\tthread\n";
        assert_eq!(parse_seccomp_mode(status), Some(SeccompMode::Filter));
        assert_eq!(
            parse_seccomp_mode("Seccomp:\t0\n"),
            Some(SeccompMode::Disabled)
        );
        assert_eq!(
            parse_seccomp_mode("Seccomp:\t1\n"),
            Some(SeccompMode::Strict)
        );
    }

    /// Absent is not zero: a kernel built without `CONFIG_SECCOMP` omits the
    /// field, and so does a process that exited between the two reads.
    #[test]
    fn an_absent_seccomp_field_is_unknown_not_unconfined() {
        assert_eq!(parse_seccomp_mode("Name:\tx\nThreads:\t1\n"), None);
    }

    /// A mode number this build predates must not read as unconfined.
    #[test]
    fn an_unrecognised_seccomp_mode_is_treated_as_confining() {
        assert_eq!(
            parse_seccomp_mode("Seccomp:\t9\n"),
            Some(SeccompMode::Filter)
        );
        assert!(
            parse_seccomp_mode("Seccomp:\t9\n")
                .expect("parsed")
                .confines_syscalls()
        );
    }

    #[test]
    fn both_measured_death_shapes_are_affected_and_a_clean_exit_is_clean() {
        // 128+n is the shell convention; a raw wait status encodes the signal
        // in the low byte, which is what `WTERMSIG` reads.
        assert!(matches!(
            classify_probe_child(libc::SIGSYS),
            KernelVerdict::Affected(_)
        ));
        assert!(matches!(
            classify_probe_child(libc::SIGSEGV),
            KernelVerdict::Affected(_)
        ));
        assert_eq!(classify_probe_child(0), KernelVerdict::Clean);
    }

    /// A child that died some other way proves nothing either way.
    #[test]
    fn an_unexpected_child_end_is_unknown() {
        assert!(matches!(
            classify_probe_child(libc::SIGKILL),
            KernelVerdict::Unknown(_)
        ));
        // exit code 90: the child could not arm its own filter.
        assert!(matches!(
            classify_probe_child(90 << 8),
            KernelVerdict::Unknown(_)
        ));
    }

    /// Without a real return there is no trampoline, and the probe would call
    /// every kernel clean. Cheap guard that the call is not folded away.
    #[test]
    fn the_probe_point_is_a_real_call_that_returns() {
        assert_eq!(probe_point(41), 42);
    }

    /// After the post-setup shed changes this thread's capability sets, the
    /// stored return-probe approval must be re-keyed to the post-shed
    /// context: otherwise the next attach's `ensure_admission` sees a stale
    /// context, re-runs the uretprobe self-probe, and forks a short-lived
    /// child whose exit the live ring records but no scope walk ever lists
    /// (one `pid_descendant_gaps` per capture on sm1). The shed itself is
    /// driven for real (no fork, no BPF: the approval is seeded and the
    /// re-probe is observed through the injected assess closure), so the
    /// twin is non-vacuous as root and vacuous-but-green unprivileged (no
    /// shed, no mismatch), like the `post_setup_shed` twins in attach.rs.
    /// The shed leg additionally pins that the capability sets moved (and
    /// that the pre- and post-shed contexts differ whenever CapEff did),
    /// so the twin cannot mistake a silently skipped shed for a working
    /// re-key. The privileged campaign twin below is the same scenario
    /// as root, where the shed is always real.
    #[test]
    fn post_setup_shed_rekeys_the_retained_approval_so_the_next_attach_skips_the_self_probe() {
        let sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
        let keep = crate::caps::post_setup_keep(true, true, false, sets.effective);
        let needed = crate::caps::post_setup_shed_needed(keep, sets);
        let pre_shed_context = AssessmentContext::current();
        // Seed a pre-shed approval for the live context without forking.
        let mut retained: Option<ReturnProbeAdmission> = None;
        ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
            Ok(ReturnProbeAdmission {
                context: AssessmentContext::current(),
                override_reason: None,
            })
        })
        .expect("seeding the retained approval succeeds");
        crate::attach::drop_post_setup_capabilities_for(
            crate::attach::AttachBackend::Multi,
            true,
            false,
            None,
            &mut retained,
        )
        .expect("the shed succeeds");
        let post_shed_context = AssessmentContext::current();
        let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
        // The next attach's ensure must reuse the retained approval.
        let mut probed = false;
        ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
            probed = true;
            Ok(ReturnProbeAdmission {
                context: AssessmentContext::current(),
                override_reason: None,
            })
        })
        .expect("the post-shed ensure succeeds");
        if needed {
            // `needed` plus a landed drop always moves at least one set
            // (the keep is a subset of effective, and every `needed`
            // clause names a bit the drop clears), while a silently
            // skipped shed leaves all three sets untouched: the set
            // comparison is the airtight "the shed ran" proof. The
            // capget effective comparison is the independent trigger
            // for the context check: capget reads this thread on its
            // own, not through the tracked context, so the gate cannot
            // be vacuous the way a context-self comparison is. The
            // assert pins that the tracked context's CapEff followed
            // the shed; a permitted/inheritable-only shed leaves both
            // unchanged, so the gate simply does not fire there.
            assert!(
                sets != post_sets,
                "the shed must change the live capability sets when the keep differs; \
                 otherwise this twin cannot tell the re-key from a silently skipped shed"
            );
            if sets.effective != post_sets.effective {
                assert_ne!(
                    pre_shed_context.capabilities, post_shed_context.capabilities,
                    "a shed that changed CapEff must change the tracked assessment context; \
                     otherwise this twin cannot tell the re-key from a silently skipped shed"
                );
            }
            assert!(
                !probed,
                "a shed capture must not re-run the self-probe on the next attach"
            );
        } else {
            assert!(
                !probed,
                "an unshed capture reuses its approval (vacuous unprivileged leg)"
            );
        }
    }

    /// Privileged twin of
    /// `post_setup_shed_rekeys_the_retained_approval_so_the_next_attach_skips_the_self_probe`,
    /// curated in the privileged campaign where the shed is always real:
    /// the plain twin above runs unprivileged in CI and only exercises its
    /// vacuous leg there. Requires a needed shed (fails loud without
    /// privilege instead of self-skipping: a self-skip is not a pass),
    /// pins that the shed moved the live capability sets (and the live
    /// assessment context whenever CapEff changed), and asserts the next
    /// attach reuses the re-keyed approval without re-running the
    /// self-probe.
    #[test]
    #[ignore = "privileged: post-setup shed re-keys the retained approval as root"]
    fn privileged_post_setup_shed_rekeys_the_retained_approval_as_root() {
        let sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
        let keep = crate::caps::post_setup_keep(true, true, false, sets.effective);
        let needed = crate::caps::post_setup_shed_needed(keep, sets);
        assert!(
            needed,
            "the privileged shed cell needs a real shed (run as root with capabilities to drop)"
        );
        let pre_shed_context = AssessmentContext::current();
        let mut retained: Option<ReturnProbeAdmission> = None;
        ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
            Ok(ReturnProbeAdmission {
                context: AssessmentContext::current(),
                override_reason: None,
            })
        })
        .expect("seeding the retained approval succeeds");
        crate::attach::drop_post_setup_capabilities_for(
            crate::attach::AttachBackend::Multi,
            true,
            false,
            None,
            &mut retained,
        )
        .expect("the shed succeeds");
        let post_shed_context = AssessmentContext::current();
        let post_sets = crate::caps::read_sets_via_capget().expect("capget succeeds");
        // Same movement proof as the plain twin: the set comparison is
        // airtight for "the shed ran", the capget effective comparison
        // is the independent trigger, and the assert pins that the
        // tracked context's CapEff followed the shed.
        assert!(
            sets != post_sets,
            "the shed must change the live capability sets; otherwise this twin cannot \
             tell the re-key from a silently skipped shed"
        );
        if sets.effective != post_sets.effective {
            assert_ne!(
                pre_shed_context.capabilities, post_shed_context.capabilities,
                "a shed that changed CapEff must change the tracked assessment context; \
                 otherwise this twin cannot tell the re-key from a silently skipped shed"
            );
        }
        let mut probed = false;
        ensure_admission_with(&mut retained, AssessmentContext::current(), |_| {
            probed = true;
            Ok(ReturnProbeAdmission {
                context: AssessmentContext::current(),
                override_reason: None,
            })
        })
        .expect("the post-shed ensure succeeds");
        assert!(
            !probed,
            "a shed capture must not re-run the self-probe on the next attach"
        );
    }

    /// Synthetic pre-shed context for the re-key policy twins: reusable,
    /// holding two capability bits so the post-shed side can drop one.
    fn rekey_pre_shed() -> AssessmentContext {
        let mut pre = assessment_context();
        pre.capabilities = Some(0b11);
        pre
    }

    /// The re-key moves a matching approval to the post-shed context when
    /// only capabilities shrank, preserving the override reason verbatim
    /// (already granted, same session); an unchanged post-shed context
    /// relabels to itself.
    #[test]
    fn rekey_moves_a_matching_approval_when_only_capabilities_shrank() {
        for reason in [None, Some("explicitly accepted risk".to_string())] {
            for post_caps in [Some(0b01), Some(0b11)] {
                let pre = rekey_pre_shed();
                let mut post = pre.clone();
                post.capabilities = post_caps;
                let mut retained = Some(ReturnProbeAdmission {
                    context: pre.clone(),
                    override_reason: reason.clone(),
                });
                rekey_approval_to_post(&mut retained, &pre, &post);
                let kept = retained.expect("a matching approval stays stored");
                assert_eq!(kept.context, post, "override={reason:?}");
                assert_eq!(kept.override_reason, reason, "override={reason:?}");
            }
        }
    }

    /// A missing approval stays missing across the shed: the next ensure
    /// admits fresh, as before.
    #[test]
    fn rekey_keeps_a_missing_approval_missing() {
        let pre = rekey_pre_shed();
        let mut post = pre.clone();
        post.capabilities = Some(0b01);
        let mut retained: Option<ReturnProbeAdmission> = None;
        rekey_approval_to_post(&mut retained, &pre, &post);
        assert!(retained.is_none(), "None stays None across the shed");
    }

    /// The re-key must refuse when the stored approval does not match the
    /// pre-shed snapshot: something changed the credentials between the
    /// self-probe and the shed, so the approval is stale. Fails while the
    /// re-key relabels blindly.
    #[test]
    fn rekey_refuses_a_stored_approval_that_does_not_match_the_pre_shed_snapshot() {
        let pre = rekey_pre_shed();
        let mut stored = pre.clone();
        stored.capabilities = Some(0b100);
        let mut post = pre.clone();
        post.capabilities = Some(0b01);
        let mut retained = Some(ReturnProbeAdmission {
            context: stored.clone(),
            override_reason: None,
        });
        rekey_approval_to_post(&mut retained, &pre, &post);
        assert_eq!(
            retained
                .expect("a refused re-key keeps the approval stored")
                .context,
            stored,
            "a stale stored approval must stay untouched so the next check re-probes"
        );
    }

    /// The re-key must refuse when the pre-shed snapshot is not reusable:
    /// an approval earned under unreadable credentials must never be
    /// carried forward. Fails while the re-key relabels blindly.
    #[test]
    fn rekey_refuses_when_the_pre_shed_snapshot_is_not_reusable() {
        for broken in 0..3 {
            let mut pre = rekey_pre_shed();
            match broken {
                0 => pre.capabilities = None,
                1 => pre.user_namespace = None,
                _ => {
                    pre.seccomp = Some(SeccompMode::Filter);
                    pre.filters = None;
                }
            }
            // The post-shed side drops a capability bit, so a blind
            // relabel is observable; only reusability can refuse the
            // userns/seccomp variants (the capabilities-None variant
            // additionally fails the subset check, which is the same
            // fail-closed direction).
            let mut post = pre.clone();
            post.capabilities = Some(0b01);
            let mut retained = Some(ReturnProbeAdmission {
                context: pre.clone(),
                override_reason: None,
            });
            rekey_approval_to_post(&mut retained, &pre, &post);
            assert_eq!(
                retained
                    .expect("a refused re-key keeps the approval stored")
                    .context,
                pre,
                "variant {broken}: an unreusable pre-shed snapshot must refuse the re-key"
            );
        }
    }

    /// The re-key must refuse when the post-shed context differs from the
    /// snapshot in anything but capabilities: only a pure capability shed
    /// preserves the verdict. Each field flips both ways (scalars up and
    /// down, options to a second `Some` and to `None`), so neither
    /// direction can launder through the comparison. Fails while the
    /// re-key relabels blindly.
    #[test]
    fn rekey_refuses_when_the_post_shed_context_differs_beyond_capabilities() {
        for field in 0..12 {
            let pre = rekey_pre_shed();
            let mut post = pre.clone();
            post.capabilities = Some(0b01);
            match field {
                0 => post.process += 1,
                1 => post.euid += 1,
                2 => post.egid += 1,
                3 => post.user_namespace = Some(43),
                4 => post.seccomp = Some(SeccompMode::Filter),
                5 => post.filters = Some(1),
                6 => post.process -= 1,
                7 => post.euid -= 1,
                8 => post.egid -= 1,
                9 => post.user_namespace = None,
                10 => post.seccomp = None,
                _ => post.filters = None,
            }
            let mut retained = Some(ReturnProbeAdmission {
                context: pre.clone(),
                override_reason: None,
            });
            rekey_approval_to_post(&mut retained, &pre, &post);
            assert_eq!(
                retained
                    .expect("a refused re-key keeps the approval stored")
                    .context,
                pre,
                "field {field}: a non-capability change must refuse the re-key"
            );
        }
    }

    /// The re-key must refuse when post-shed capabilities are not a subset
    /// of the snapshot: the shed only removes, so an added bit (or an
    /// unreadable post-shed set) means something else changed the thread.
    /// Fails while the re-key relabels blindly.
    #[test]
    fn rekey_refuses_when_post_shed_capabilities_are_not_a_subset() {
        for post_caps in [Some(0b111), None] {
            let pre = rekey_pre_shed();
            let mut post = pre.clone();
            post.capabilities = post_caps;
            let mut retained = Some(ReturnProbeAdmission {
                context: pre.clone(),
                override_reason: None,
            });
            rekey_approval_to_post(&mut retained, &pre, &post);
            assert_eq!(
                retained
                    .expect("a refused re-key keeps the approval stored")
                    .context,
                pre,
                "post caps {post_caps:?}: a non-subset must refuse the re-key"
            );
        }
    }

    /// A refused re-key leaves the stored approval untouched, so the next
    /// check sees the mismatch and re-probes instead of reusing stale
    /// authority. Fails while the re-key relabels blindly (the next
    /// ensure would reuse the laundered approval without probing).
    #[test]
    fn a_refused_rekey_leaves_the_next_check_to_reprobe() {
        let pre = rekey_pre_shed();
        let mut post = pre.clone();
        post.euid += 1;
        let mut retained = Some(ReturnProbeAdmission {
            context: pre.clone(),
            override_reason: None,
        });
        rekey_approval_to_post(&mut retained, &pre, &post);
        let mut probed = false;
        ensure_admission_with(&mut retained, post.clone(), |_| {
            probed = true;
            Ok(ReturnProbeAdmission {
                context: post.clone(),
                override_reason: None,
            })
        })
        .expect("the re-probe succeeds");
        assert!(
            probed,
            "after a refused re-key the next check must re-probe, not reuse"
        );
    }
}
