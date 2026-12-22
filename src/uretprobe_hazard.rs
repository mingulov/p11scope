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

pub(crate) use self::child_death::*;
pub(crate) use self::kernel_probe::*;
pub(crate) use self::privileges::*;

mod child_death;
mod kernel_probe;
mod privileges;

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
                .and_then(|path| scopekit_procfs::ns::parse_user_ns_link(&path.to_string_lossy())),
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

#[cfg(test)]
mod tests;
