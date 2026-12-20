//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! `p11scope doctor`: host and target capability probes with a verdict (spec §4.6).
//! Tells an operator *before* a capture attempt which lanes this host and this
//! target support, and what to change when one does not. `probe` runs the real
//! checks (I/O, temporary BPF loads and attaches); `render` and `verdict` are pure
//! functions over the resulting rows, so the table layout and exit-code logic
//! are both testable without any of the probes running.
//!
//! No BPF program stays loaded after `doctor` returns: `bpf_checks` owns the
//! probe handles are locally owned and drop before `probe` returns.

use anyhow::{Context as _, Result};
use aya::programs::ProgramError;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Ok(String),
    Warn(String),
    Fail(String),
    NotApplicable(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    pub status: Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapabilityTier {
    T0,
    T1,
    T2,
    T3,
    T4,
}

impl CapabilityTier {
    fn label(self) -> &'static str {
        match self {
            Self::T0 => "T0 offline",
            Self::T1 => "T1 host attach",
            Self::T2 => "T2 target readable",
            Self::T3 => "T3 lifecycle",
            Self::T4 => "T4 current full",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CapabilityTierInput {
    host_attach: bool,
    target_readable: Option<bool>,
    lifecycle: bool,
    scope: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CapabilityTierResult {
    tier: CapabilityTier,
    target_assessed: bool,
}

fn classify_capability_tier(input: CapabilityTierInput) -> CapabilityTierResult {
    let tier = if !input.host_attach {
        CapabilityTier::T0
    } else if input.target_readable != Some(true) {
        CapabilityTier::T1
    } else if !input.lifecycle {
        CapabilityTier::T2
    } else if !input.scope {
        CapabilityTier::T3
    } else {
        CapabilityTier::T4
    };
    CapabilityTierResult {
        tier,
        target_assessed: input.target_readable.is_some(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpermOrigin {
    Unknown,
    Seccomp,
    Capability,
}

#[derive(Debug, Clone, Copy)]
pub struct EpermEvidence {
    pub errno: Option<i32>,
    pub seccomp_mode: Option<u32>,
    pub controlled_seccomp_denial: bool,
    pub missing_required_capability: bool,
}

pub fn classify_eperm_origin(evidence: EpermEvidence) -> EpermOrigin {
    let _diagnostic_context_only = evidence.seccomp_mode;
    if evidence.errno != Some(libc::EPERM) {
        return EpermOrigin::Unknown;
    }
    match (
        evidence.controlled_seccomp_denial,
        evidence.missing_required_capability,
    ) {
        (true, false) => EpermOrigin::Seccomp,
        (false, true) => EpermOrigin::Capability,
        _ => EpermOrigin::Unknown,
    }
}

#[cfg(test)]
fn bounded_verifier_diagnostic(verifier_text: &str) -> String {
    const MAX_BYTES: usize = 4096;
    bounded_verifier_diagnostic_with_budget(verifier_text, MAX_BYTES)
}

/// The verifier excerpt within a caller-supplied byte budget: the errno
/// or refusal prefix keeps its own text while the excerpt shrinks, so the
/// whole diagnostic stays within 4096 bytes however the refusal is named.
fn bounded_verifier_diagnostic_with_budget(verifier_text: &str, max_bytes: usize) -> String {
    const PREFIX: &str = "verifier: ";
    const MIDDLE_OMITTED: &str = " [middle omitted] ";

    let escaped = crate::render::escape_controls(verifier_text);
    if escaped.is_empty() {
        return "verifier rejected the embedded program".to_string();
    }
    if PREFIX.len() + escaped.len() <= max_bytes {
        return format!("{PREFIX}{escaped}");
    }
    let excerpt_bytes = max_bytes.saturating_sub(PREFIX.len() + MIDDLE_OMITTED.len());
    let mut head_end = excerpt_bytes / 4;
    while !escaped.is_char_boundary(head_end) {
        head_end -= 1;
    }
    let tail_bytes = excerpt_bytes - head_end;
    let mut tail_start = escaped.len() - tail_bytes;
    while !escaped.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    format!(
        "{PREFIX}{}{MIDDLE_OMITTED}{}",
        &escaped[..head_end],
        &escaped[tail_start..]
    )
}

const CAP_SYS_PTRACE_BIT: u32 = 19;
const CAP_SYS_ADMIN_BIT: u32 = 21;

/// Named diagnostic bits decoded from `CapEff` in `/proc/self/status`.
const CAP_BITS: [(u32, &str); 6] = [
    (2, "CAP_DAC_READ_SEARCH"),
    (CAP_SYS_PTRACE_BIT, "CAP_SYS_PTRACE"),
    (CAP_SYS_ADMIN_BIT, "CAP_SYS_ADMIN"),
    (38, "CAP_PERFMON"),
    (39, "CAP_BPF"),
    (40, "CAP_CHECKPOINT_RESTORE"),
];

/// Every probe this slice's lanes need. Pure formatting is separate (`render`,
/// `verdict`) so the table layout and exit code are testable without any of
/// these probes running.
pub fn probe(pid: Option<u32>, cgroup: Option<&Path>) -> Vec<Check> {
    probe_with_host(
        pid,
        cgroup,
        crate::attach::require_multi_capable_host(),
        DoctorProgress::for_state(false, false),
    )
}

fn probe_with_host(
    pid: Option<u32>,
    cgroup: Option<&Path>,
    host: crate::attach::MultiHostVerdict,
    progress: DoctorProgress,
) -> Vec<Check> {
    let held = |bit: u32| read_cap_eff().is_ok_and(|mask| mask & (1u64 << bit) != 0);
    let mut checks = vec![
        kernel_release_check(),
        btf_check(),
        lockdown_check(),
        paranoid_check(held(CAP_SYS_ADMIN_BIT), host.is_ok()),
        sysctl_check(
            "kernel.yama.ptrace_scope",
            "/proc/sys/kernel/yama/ptrace_scope",
            1,
            "same-uid non-descendants need CAP_SYS_PTRACE",
            // Yama 1 and 2 yield to CAP_SYS_PTRACE; 3 forbids attach to all.
            Some(SysctlLift {
                capability: "CAP_SYS_PTRACE",
                up_to: 2,
                held: held(CAP_SYS_PTRACE_BIT),
            }),
        ),
        capabilities_check(),
        setcap_check(),
        file_learning_check(),
        pid_namespace_check(crate::pidns::numbering(), pid.is_some()),
        user_namespace_check(crate::userns::observer()),
        object_capture_check(),
        process_access_check(),
    ];
    let loads_capture = capture_loads_assessed(host);
    progress.announce(DoctorPhase::BpfSelfProbe);
    checks.extend(if loads_capture {
        bpf_checks(host, progress)
    } else {
        premulti_bpf_checks(host)
    });
    progress.announce(DoctorPhase::AttachPreflight);
    let attach_preflight = if loads_capture {
        attach_preflight_checks(pid, cgroup, progress)
    } else {
        premulti_preflight_checks(
            pid.is_some() || cgroup.is_some(),
            journal_pair_check(crate::attach::journal_pair_preflight()),
        )
    };
    let capture_lane = !checks
        .iter()
        .chain(attach_preflight.iter())
        .any(|c| is_capture_row(&c.name) && matches!(c.status, Status::Fail(_)));
    progress.announce(DoctorPhase::Target);
    checks.extend(live_discovery_checks(pid, capture_lane));
    checks.push(match pid {
        Some(pid) => target_readability_check(pid),
        None => not_applicable("target readability", "no --pid"),
    });
    checks.push(match pid {
        Some(pid) => proc_maps_check(pid),
        None => not_applicable("/proc/<pid>/maps", "no --pid"),
    });
    checks.push(match pid {
        Some(pid) => proc_mem_check(pid),
        None => not_applicable("/proc/<pid>/mem", "no --pid"),
    });
    checks.push(cgroup_version_check_at(
        Path::new("/sys/fs/cgroup/cgroup.controllers"),
        Path::new("/proc/self/cgroup"),
    ));
    checks.push(match cgroup {
        Some(cgroup) => cgroup_check(cgroup),
        None => not_applicable("cgroup path", "no --cgroup"),
    });
    checks.extend(attach_preflight);
    checks
}

/// The required uprobe-multi self-link row.
const UPROBE_MULTI_ROW: &str = "uprobe-multi attach (own libc)";

/// Detail of every capture-object check that doctor skips on a host
/// without uprobe-multi. Live capture refuses there before loading any
/// capture program, so test-loading them would only cost verifier time
/// (minutes on 6.1) and could not change the verdict.
const SKIPPED_WITHOUT_MULTI: &str =
    "skipped: this check loads capture programs, which need uprobe-multi";

/// Whether doctor test-loads the capture objects. A proven Multi host
/// loads them, and so does any refused probe except a known pre-Multi
/// kernel shape (V61-5): permission, resource and ENOSYS states fail
/// fast and keep their guidance, while only a kernel that itself lacks
/// Multi skips them; its uprobe-multi row still fails, so the verdict
/// stays "capture unavailable".
fn capture_loads_assessed(host: crate::attach::MultiHostVerdict) -> bool {
    match host {
        Ok(_) => true,
        Err(refusal) => !refusal.is_premulti_kernel(),
    }
}

fn skipped_without_multi(name: &str) -> Check {
    Check {
        name: name.into(),
        status: Status::NotApplicable(SKIPPED_WITHOUT_MULTI.into()),
    }
}

/// The `bpf_checks` rows on a host without uprobe-multi: the same rows,
/// with the capture-object loads skipped and the failing Multi row kept.
fn premulti_bpf_checks(host: crate::attach::MultiHostVerdict) -> Vec<Check> {
    vec![
        skipped_without_multi("BPF map create"),
        skipped_without_multi(UPROBE_ATTACH_SELF_ROW),
        skipped_without_multi("uretprobe vs seccomp"),
        uprobe_multi_check(host),
    ]
}

/// The `attach_preflight_checks` rows on a host without uprobe-multi. The
/// journal row only parses the embedded object, so it is still reported.
fn premulti_preflight_checks(scope_requested: bool, journal: Check) -> Vec<Check> {
    vec![
        skipped_without_multi("host program preflight"),
        skipped_without_multi(INVENTORY_PREFLIGHT_ROW),
        journal,
        skipped_without_multi("lifecycle preflight"),
        if scope_requested {
            skipped_without_multi("scope preflight")
        } else {
            not_applicable("scope preflight", "no requested scope")
        },
    ]
}

/// Name of the inventory-object load row: load-and-release through the
/// real preparation path, never attached.
const INVENTORY_PREFLIGHT_ROW: &str = "inventory program preflight";

/// Name of the journal-pair availability row: preflight only. It
/// reports whether this build's production journal object carries a
/// clean pair; it loads nothing, seals nothing, and its result never
/// enables linked mode (the seal derives linkage from the actually
/// loaded pair, not from doctor).
const JOURNAL_PAIR_ROW: &str = "journal pair preflight";

/// The one build-limit detail for the journal row: a build that omits
/// the production journal object reports exactly this token on every
/// host, so extra-strict qualification lists it without counting it.
const JOURNAL_UNAVAILABLE_IN_BUILD: &str = "unavailable-in-build";

/// Render the attach-derived pair fact as one doctor row. Only a
/// present, flavor-clean pair reads "available"; every other shape
/// reads "unavailable" with its finite reason and warns, because the
/// journal lane is opt-in and its absence must never fail a verdict.
fn journal_pair_check(preflight: crate::attach::JournalPairPreflight) -> Check {
    use crate::attach::JournalPairPreflight;
    let status = match preflight {
        JournalPairPreflight::Available => Status::Ok("available".into()),
        JournalPairPreflight::UnavailableInBuild => {
            Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into())
        }
        JournalPairPreflight::PairMissing(reason) => {
            Status::Warn(format!("unavailable: pair missing ({reason})"))
        }
        JournalPairPreflight::LoadError(reason) => {
            Status::Warn(format!("unavailable: load error ({reason})"))
        }
        JournalPairPreflight::WrongDomain(reason) => {
            Status::Warn(format!("unavailable: wrong domain ({reason})"))
        }
    };
    Check {
        name: JOURNAL_PAIR_ROW.into(),
        status,
    }
}

/// Load-and-release preflight of the embedded Inventory object:
/// `inventory --system` needs it, and doctor once reported OK on kernels
/// where it failed to load. The prepared object drops before return, so
/// no program, link, or map survives the probe.
fn inventory_preflight_check() -> Check {
    let name = INVENTORY_PREFLIGHT_ROW.to_string();
    let budget = match crate::capacity::inventory_endpoint_budget(None) {
        Ok(budget) => budget,
        Err(reason) => {
            return Check {
                name,
                status: Status::Fail(reason),
            };
        }
    };
    // The preflight proves the default inventory path: no
    // `--provider-info`, so the opt-in INFO programs are not part
    // of what this row certifies.
    match crate::attach::PreparedInventory::prepare(
        crate::attach::Scope::Pid(std::process::id()),
        budget,
        crate::attach::AttachBackend::Singles,
        false,
    ) {
        Ok(prepared) => {
            drop(prepared);
            Check {
                name,
                status: Status::Ok("available".into()),
            }
        }
        Err(error) => Check {
            name,
            status: Status::Fail(format_preflight_error(error.as_ref())),
        },
    }
}

fn attach_preflight_checks(
    pid: Option<u32>,
    cgroup: Option<&Path>,
    progress: DoctorProgress,
) -> Vec<Check> {
    let self_pid = std::process::id();
    let host = crate::attach::Session::preflight(&crate::attach::Scope::Pid(self_pid));
    let lifecycle = host.as_ref().is_ok_and(|fact| fact.lifecycle);
    let host_scope = host.as_ref().is_ok_and(|fact| fact.scope);
    let host_check = match host {
        Ok(_) => Check {
            name: "host program preflight".into(),
            status: Status::Ok("available".into()),
        },
        Err(error) => Check {
            name: "host program preflight".into(),
            status: Status::Fail(format_preflight_error(error.as_ref())),
        },
    };
    let status = |available| {
        if available {
            Status::Ok("available".into())
        } else {
            Status::Warn("unavailable".into())
        }
    };
    let scope = match (pid, cgroup) {
        (None, None) => not_applicable("scope preflight", "no requested scope"),
        (pid, cgroup) => {
            let pid_scope = pid.is_none_or(|pid| {
                if pid == self_pid {
                    host_scope
                } else {
                    crate::attach::Session::preflight(&crate::attach::Scope::Pid(pid))
                        .is_ok_and(|fact| fact.scope)
                }
            });
            let cgroup_scope = cgroup.is_none_or(|path| {
                crate::scope::capture_cgroup(path)
                    .and_then(|scope| crate::attach::Session::preflight(&scope))
                    .is_ok_and(|fact| fact.scope)
            });
            Check {
                name: "scope preflight".into(),
                status: status(pid_scope && cgroup_scope),
            }
        }
    };
    progress.announce(DoctorPhase::InventoryPreflight);
    vec![
        host_check,
        inventory_preflight_check(),
        journal_pair_check(crate::attach::journal_pair_preflight()),
        Check {
            name: "lifecycle preflight".into(),
            status: status(lifecycle),
        },
        scope,
    ]
}

/// Name of the observer's PID namespace row (DR-K8S-1/2).
const PID_NAMESPACE_ROW: &str = "PID namespace";

/// Whether `/proc` PIDs are the kernel's PIDs (DR-K8S-1/2). Outside the
/// initial PID namespace every PID-scoped capture is refused
/// (`pid-namespace-mismatch`) and cgroup/system captures stay `PARTIAL`
/// (`pid_namespace`), so this row warns, and FAILs when `--pid` was asked.
fn pid_namespace_check(numbering: &crate::pidns::PidNumbering, pid_requested: bool) -> Check {
    use crate::pidns::{ObserverPidNs, ProcView};
    let status = if numbering.agrees() {
        Status::Ok("initial - /proc PIDs are the kernel's PIDs".to_string())
    } else {
        let mut why = Vec::new();
        if let ObserverPidNs::Unknown(reason) = &numbering.observer {
            why.push(reason.clone());
        }
        match &numbering.proc_view {
            ProcView::Foreign(reason) => why.push(format!("/proc numbering foreign: {reason}")),
            ProcView::Unserved(reason) => why.push(format!(
                "/proc numbering foreign, no entry for this process: {reason}"
            )),
            ProcView::Own => {}
        }
        let why = if why.is_empty() {
            String::new()
        } else {
            format!(" ({})", why.join("; "))
        };
        let detail = if matches!(numbering.proc_view, ProcView::Unserved(_)) {
            format!(
                "{}{why} - this observer cannot read its own /proc/self, so every capture \
                 except inventory --system is refused ({}; inventory --system warns \
                 and carries the pid namespace gap)",
                numbering.observer.label(),
                crate::pidns::MISMATCH_CODE,
            )
        } else {
            format!(
                "{}{why} - the kernel numbers tasks in the initial PID namespace: --pid, run and \
                 inventory --pid are refused ({}); --cgroup/--system captures stay PARTIAL \
                 (pid_namespace / proc_namespace_mismatch)",
                numbering.observer.label(),
                crate::pidns::MISMATCH_CODE,
            )
        };
        // An unserved /proc refuses every capture except inventory
        // --system, so the row fails for every scope, not only a --pid
        // one: doctor cannot know which capture the operator will run.
        if pid_requested || matches!(numbering.proc_view, ProcView::Unserved(_)) {
            Status::Fail(detail)
        } else {
            Status::Warn(detail)
        }
    };
    Check {
        name: PID_NAMESPACE_ROW.into(),
        status,
    }
}

fn is_pid_namespace_row(name: &str) -> bool {
    name == PID_NAMESPACE_ROW
}

/// Name of the observer's user namespace row.
const USER_NAMESPACE_ROW: &str = "user namespace";

/// Whether BPF judges this process's capabilities here (the initial user
/// namespace) or ignores them (a child namespace: a rootless container or
/// any userns without host capabilities). A proven child namespace fails:
/// every capture lane is unavailable there, and the row carries the one
/// plain cause line the concise render groups the other failures under.
/// Unknown warns without naming the cause: an unreadable link proves
/// nothing, so the capture rows below stand on their own.
fn user_namespace_check(numbering: &crate::userns::ObserverUserNs) -> Check {
    use crate::userns::ObserverUserNs;
    let status = match numbering {
        ObserverUserNs::Initial => {
            Status::Ok("initial - capabilities held here count for BPF and uprobes".to_string())
        }
        ObserverUserNs::Nested => Status::Fail(crate::userns::CAUSE_LINE.to_string()),
        ObserverUserNs::Unknown(reason) => Status::Warn(format!(
            "unknown ({reason}) - cannot prove which user namespace this is; \
             capture rows below stand on their own"
        )),
    };
    Check {
        name: USER_NAMESPACE_ROW.into(),
        status,
    }
}

fn is_userns_row(name: &str) -> bool {
    name == USER_NAMESPACE_ROW
}

/// Whether the checks prove the userns cause: a failed user-namespace
/// row. Pure over the rows, so render and Next stay testable without
/// reading the live namespace.
fn userns_cause_proven(checks: &[Check]) -> bool {
    checks
        .iter()
        .any(|check| is_userns_row(&check.name) && matches!(check.status, Status::Fail(_)))
}

fn not_applicable(name: &str, reason: &str) -> Check {
    Check {
        name: name.to_string(),
        status: Status::NotApplicable(reason.to_string()),
    }
}

#[cfg(test)]
pub(crate) fn parse_major_minor(release: &str) -> Option<(u32, u32)> {
    let mut parts = release.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

fn kernel_release_check() -> Check {
    let name = "kernel release".to_string();
    let status = match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(raw) => {
            let release = raw.trim().to_string();
            Status::Ok(format!(
                "{release} (informational; live support is capability-tested)"
            ))
        }
        Err(e) => Status::Warn(format!("/proc/sys/kernel/osrelease: {e}")),
    };
    Check { name, status }
}

fn btf_check() -> Check {
    let path = "/sys/kernel/btf/vmlinux";
    let status = match std::fs::File::open(path) {
        Ok(_) => Status::Ok(String::new()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    };
    Check {
        name: format!("BTF {path}"),
        status,
    }
}

fn parse_lockdown(content: &str) -> String {
    content
        .split_whitespace()
        .find(|word| word.starts_with('[') && word.ends_with(']'))
        .map(|word| word.trim_matches(|c| c == '[' || c == ']').to_string())
        .unwrap_or_else(|| content.trim().to_string())
}

fn lockdown_check() -> Check {
    let path = "/sys/kernel/security/lockdown";
    let status = match std::fs::read_to_string(path) {
        Ok(content) => Status::Ok(parse_lockdown(&content)),
        // Absent means no lockdown LSM loaded — genuinely "none", not unknown.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::Ok("none".to_string()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    };
    Check {
        name: "lockdown".to_string(),
        status,
    }
}

/// Shared shape for the two `/proc/sys` integer sysctls this slice reads:
/// `Ok` below `warn_at`, `Warn` at or above it (with the actionable reason),
/// and `Ok` when the file is absent — an absent restriction is permissive,
/// not a problem.
fn sysctl_check(
    name: &str,
    path: &str,
    warn_at: i64,
    warn_msg: &str,
    lift: Option<SysctlLift>,
) -> Check {
    Check {
        name: name.to_string(),
        status: sysctl_status(std::fs::read_to_string(path), path, warn_at, warn_msg, lift),
    }
}

/// The capability that lifts a restrictive sysctl value (for values up to
/// `up_to`), and whether this process holds it. A restriction this process
/// is exempt from does not limit its captures, so it is not a warning — and
/// must not fail `--extra-strict` for `sudo p11scope doctor` on a stock
/// Ubuntu host (`perf_event_paranoid=4`, `ptrace_scope=1`) (HIGH-5).
struct SysctlLift {
    capability: &'static str,
    up_to: i64,
    held: bool,
}

fn sysctl_status(
    read: std::io::Result<String>,
    path: &str,
    warn_at: i64,
    warn_msg: &str,
    lift: Option<SysctlLift>,
) -> Status {
    match read {
        Ok(content) => {
            let trimmed = content.trim();
            match trimmed.parse::<i64>() {
                Ok(v) if v >= warn_at => match lift {
                    Some(lift) if lift.held && v <= lift.up_to => Status::Ok(format!(
                        "{v} - {warn_msg}; this process has {}",
                        lift.capability
                    )),
                    _ => Status::Warn(format!("{v} - {warn_msg}")),
                },
                Ok(v) => Status::Ok(v.to_string()),
                Err(_) => Status::Warn(format!("{trimmed}: unparsable value")),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::Ok("not present".to_string()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    }
}

/// The `kernel.perf_event_paranoid` row, backend-aware. Uprobe-multi
/// links on an eligible host never call
/// `perf_event_open`, so a restrictive paranoid does not limit them
/// (measured 136/136 at paranoid=4 with the minimal set, no
/// `CAP_SYS_ADMIN`). Every probe attaches through links now; only the
/// per-probe singles fallback still opens perf events, and at paranoid
/// ≥ 3 those need `CAP_SYS_ADMIN` (DR-K8S-3), so the row warns there
/// unless it is held. The Multi fact comes from the functional
/// load/self-link, never a release number. A failed fact does not promise
/// the per-offset fallback is eligible.
fn paranoid_check(held_sysadmin: bool, multi_capable: bool) -> Check {
    Check {
        name: "kernel.perf_event_paranoid".to_string(),
        status: paranoid_status(
            std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid"),
            "/proc/sys/kernel/perf_event_paranoid",
            held_sysadmin,
            multi_capable,
        ),
    }
}

/// Pure over the sysctl read and the backend decision, mirroring
/// `sysctl_status` outcomes: on a multi-capable kernel a value below 3 is
/// `Ok` and 3 or above warns unless CAP_SYS_ADMIN is held (the singles
/// fallback is the only remaining perf_event_open user); without a
/// proven Multi fact the restrictive perf-event rule stays visible as a
/// separate diagnostic.
fn paranoid_status(
    read: std::io::Result<String>,
    path: &str,
    held_sysadmin: bool,
    multi_capable: bool,
) -> Status {
    if !multi_capable {
        return sysctl_status(
            read,
            path,
            3,
            "uprobes need CAP_SYS_ADMIN on this host",
            // Every paranoid level leaves perf events to CAP_SYS_ADMIN.
            Some(SysctlLift {
                capability: "CAP_SYS_ADMIN",
                up_to: i64::MAX,
                held: held_sysadmin,
            }),
        );
    }
    match read {
        Ok(content) => {
            let trimmed = content.trim();
            match trimmed.parse::<i64>() {
                Ok(v) if v >= crate::uretprobe_hazard::PERF_OPEN_RESTRICT_PARANOID => {
                    if held_sysadmin {
                        Status::Ok(format!(
                            "{v} - uprobe-multi links are not gated; this process holds \
                             CAP_SYS_ADMIN for the singles fallback"
                        ))
                    } else {
                        Status::Warn(format!(
                            "{v} - refuses perf_event_open without CAP_SYS_ADMIN (CAP_PERFMON does \
                             not lift it); the default uprobe-multi lane is unaffected, only \
                             --attach-backend singles needs it"
                        ))
                    }
                }
                Ok(v) => Status::Ok(format!(
                    "{v} - does not limit uprobe attach for CAP_PERFMON; CAP_BPF+CAP_PERFMON \
                     suffice"
                )),
                Err(_) => Status::Warn(format!("{trimmed}: unparsable value")),
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Status::Ok("not present".to_string()),
        Err(e) => Status::Warn(format!("{path}: {e}")),
    }
}

/// Decodes the bits this slice cares about from a raw `CapEff` mask,
/// alphabetically — a pure function so capability decoding is testable
/// without reading the real `/proc/self/status`.
fn decode_caps(mask: u64) -> Vec<&'static str> {
    let mut names: Vec<&'static str> = CAP_BITS
        .iter()
        .filter(|(bit, _)| mask & (1u64 << bit) != 0)
        .map(|(_, name)| *name)
        .collect();
    names.sort_unstable();
    names
}

fn read_cap_eff() -> Result<u64, String> {
    if let Some(mask) = crate::caps::invoking_effective() {
        return Ok(mask);
    }
    let content = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("/proc/self/status: {e}"))?;
    use scopekit_procfs::status::CapEffError;
    scopekit_procfs::status::status_cap_eff_detailed(&content).map_err(|error| match error {
        CapEffError::Missing => "/proc/self/status: no CapEff line".to_string(),
        CapEffError::Invalid { field, error } => format!("CapEff {field:?}: {error}"),
    })
}

fn raw_errno(mut error: &(dyn std::error::Error + 'static)) -> Option<i32> {
    loop {
        if let Some(error) = error.downcast_ref::<std::io::Error>()
            && error.raw_os_error().is_some()
        {
            return error.raw_os_error();
        }
        error = error.source()?;
    }
}

fn bounded_error_detail(error: &(dyn std::error::Error + 'static)) -> String {
    bounded_error_text(&error.to_string())
}

fn bounded_error_text(message: &str) -> String {
    const MAX_BYTES: usize = 512;
    let escaped = crate::render::escape_controls(message);
    if escaped.len() <= MAX_BYTES {
        return escaped.into_owned();
    }
    let mut end = MAX_BYTES;
    while !escaped.is_char_boundary(end) {
        end -= 1;
    }
    escaped[..end].to_string()
}

/// Pushes a chain fragment unless its text is already present: wrappers
/// such as aya's `map error: {0}` repeat their source's Display, and
/// joining the whole chain would print it twice. Only verbatim-present
/// text is skipped, so no information is lost.
fn push_chain_fragment(context: &mut Vec<String>, fragment: String) {
    if fragment.is_empty() || context.join(": ").ends_with(&fragment) {
        return;
    }
    context.push(fragment);
}

fn format_preflight_error(mut error: &(dyn std::error::Error + 'static)) -> String {
    let mut context = Vec::new();
    let detail = loop {
        if let Some(
            program @ ProgramError::LoadError {
                verifier_log,
                io_error,
                ..
            },
        ) = error.downcast_ref::<ProgramError>()
        {
            // Never format LoadError itself: its Display includes the complete
            // verifier log. Keep the independently bounded excerpt instead,
            // naming a budget refusal for what it is — and, for any other
            // refusal, the errno the log alone does not name.
            let prefix = match crate::attach::verifier_budget_refusal_errno_name(program) {
                // ENOSPC proves only that the verifier log filled during a
                // very long check, not what the verifier concluded.
                Some("ENOSPC") => "verifier log filled during a very long check (ENOSPC); \
                 usually the complexity limit; "
                    .to_string(),
                Some(errno_name) => {
                    format!("verifier budget refused the program ({errno_name}); ")
                }
                None => {
                    let errno_text = match io_error.raw_os_error() {
                        Some(errno) => match crate::attach::load_refusal_errno_name(errno) {
                            Some(name) => format!("{name} (os error {errno})"),
                            None => format!("os error {errno}"),
                        },
                        None => "unknown errno".to_string(),
                    };
                    format!("BPF_PROG_LOAD failed with {errno_text}; ")
                }
            };
            let budget = 4096usize.saturating_sub(prefix.len());
            let excerpt =
                bounded_verifier_diagnostic_with_budget(&verifier_log.to_string(), budget);
            break format!("{prefix}{excerpt}");
        }
        let Some(source) = error.source() else {
            break format_operation_error(error);
        };
        push_chain_fragment(&mut context, bounded_error_detail(error));
        error = source;
    };
    if context.is_empty() {
        detail
    } else {
        // Bound the whole stage prefix as well as each individual fragment.
        // The errno or verifier excerpt retains its own budget and cannot be
        // crowded out by a long outer context.
        let stages = context.join(": ");
        if stages.ends_with(&detail) {
            bounded_error_text(&stages)
        } else {
            format!("{}: {detail}", bounded_error_text(&stages))
        }
    }
}

fn format_operation_error_with(
    error: &(dyn std::error::Error + 'static),
    seccomp_mode: Option<u32>,
    controlled_seccomp_denial: bool,
    missing_required_capability: bool,
) -> String {
    let origin = classify_eperm_origin(EpermEvidence {
        errno: raw_errno(error),
        seccomp_mode,
        controlled_seccomp_denial,
        missing_required_capability,
    });
    let label = match origin {
        EpermOrigin::Unknown => "",
        EpermOrigin::Seccomp => " (origin: controlled seccomp denial)",
        EpermOrigin::Capability => " (origin: missing required capability)",
    };
    format!("{}{label}", bounded_error_detail(error))
}

fn format_operation_error(error: &(dyn std::error::Error + 'static)) -> String {
    format_operation_error_with(error, None, false, false)
}

/// The object-capture row's by-design detail in P0 (stub) builds.
const OBJECT_CAPTURE_P0: &str = "not enabled in this P0 build";

/// The detail every by-design build-limit row carries: the row reads
/// `n/a` because this build cannot assess it on any host.
const BUILD_LIMIT_NOT_IN_BUILD: &str = "not in this build";

/// Byte scope, identical on every host, read from the embedded object:
/// FULL bytes wire capture, P0 (stub) bytes warn by design (a
/// [`BUILD_LIMIT_ROWS`] member). A stale or mismatched object fails the
/// row with the same reason capture setup refuses with.
/// OD33/R-50: v0.5.0 reads attributes but reports key operations only
/// from 0.6.0, and the OK detail says so.
fn object_capture_check() -> Check {
    match crate::attach::checked_embedded_flavor() {
        Err(error) => Check {
            name: "object-attribute capture".into(),
            status: Status::Fail(format!("{error:#}")),
        },
        Ok(flavor) if !flavor.stubbed => Check {
            name: "object-attribute capture".into(),
            status: Status::Ok(
                "enabled (read only; key operations are reported from 0.6.0)".into(),
            ),
        },
        Ok(_) => Check {
            name: "object-attribute capture".into(),
            status: Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into()),
        },
    }
}

fn capabilities_check() -> Check {
    Check {
        name: EFFECTIVE_CAPS_ROW.to_string(),
        status: capabilities_status(read_cap_eff(), crate::userns::in_init_user_ns()),
    }
}

/// The capabilities row's name, shared by the probe and the verdict
/// line's file-learning fragment below.
const EFFECTIVE_CAPS_ROW: &str = "effective capabilities";

/// The live mask with the kernel's `CAP_SYS_ADMIN` equivalences
/// applied: the kernel accepts `CAP_SYS_ADMIN` for BPF load and attach
/// (`bpf_capable`), perf (`perfmon_capable`) and
/// `/proc/<pid>/map_files` reads (`checkpoint_restore_ns_capable`),
/// so an effective `CAP_SYS_ADMIN` covers `CAP_BPF`, `CAP_PERFMON`
/// and `CAP_CHECKPOINT_RESTORE`, and doctor must not list them as
/// missing. (`src/caps.rs` is lane-owned; the cover lives here,
/// beside its only consumers.)
///
/// The cover applies only where held capabilities count for BPF: in
/// a proven child user namespace (`Some(false)`) the kernel ignores
/// them (`security/commoncap.c`), so the mask passes through
/// uncovered and no row may read "sufficient" next to the failed
/// user-namespace row. Pure over the proven cause, like
/// [`crate::caps::lacking_note`], so twins stay off the live namespace.
fn live_mask_with_admin_cover(mask: u64, init_user_ns: Option<bool>) -> u64 {
    use crate::caps::{CAP_BPF_BIT, CAP_CHECKPOINT_RESTORE_BIT, CAP_PERFMON_BIT};
    if init_user_ns == Some(false) || mask & (1u64 << CAP_SYS_ADMIN_BIT) == 0 {
        return mask;
    }
    mask | (1u64 << CAP_BPF_BIT) | (1u64 << CAP_PERFMON_BIT) | (1u64 << CAP_CHECKPOINT_RESTORE_BIT)
}

/// Whether `CAP_SYS_ADMIN` covers anything in `mask`: held, with at
/// least one of the three covered capabilities absent. A set holding
/// all three explicitly needs no sufficiency note. Never in a proven
/// child user namespace: nothing held there covers a live capability
/// (see [`live_mask_with_admin_cover`]).
fn admin_covers_live_caps(mask: u64, init_user_ns: Option<bool>) -> bool {
    use crate::caps::{CAP_BPF_BIT, CAP_CHECKPOINT_RESTORE_BIT, CAP_PERFMON_BIT};
    init_user_ns != Some(false)
        && mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0
        && [CAP_BPF_BIT, CAP_PERFMON_BIT, CAP_CHECKPOINT_RESTORE_BIT]
            .iter()
            .any(|bit| mask & (1u64 << bit) == 0)
}

/// The confinement row: a Fail names the AppArmor label blocking process
/// reads and the fix, and gates the verdict like any requested lane.
fn process_access_check() -> Check {
    crate::process_access::probe_check()
}

/// The one-line `setcap` recipe row; `next_line` reads its severity
/// back to point a deprived operator at the grant instead of root.
const MINIMAL_SETCAP_ROW: &str = "minimal setcap";

/// The recipe row for one mask read: the exact one-line `setcap`
/// command, warning with the missing names while the minimal live set
/// is incomplete. A read failure reports the failure, like the
/// capabilities row. The `CAP_SYS_ADMIN` cover follows
/// [`live_mask_with_admin_cover`]: it applies only in the initial
/// user namespace.
fn setcap_status(read: Result<u64, String>, binary: &str, init_user_ns: Option<bool>) -> Status {
    match read {
        Ok(mask) => {
            let recipe = crate::caps::setcap_command(binary);
            let missing =
                crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns));
            if missing.is_empty() {
                Status::Ok(recipe)
            } else {
                let names: Vec<&str> = missing.iter().map(|cap| cap.name).collect();
                Status::Warn(format!("missing {}: {recipe}", names.join(", ")))
            }
        }
        Err(e) => Status::Warn(e),
    }
}

fn setcap_check() -> Check {
    let read = read_cap_eff();
    let init_user_ns = crate::userns::in_init_user_ns();
    let status = if running_in_container() {
        container_flags_status(read, init_user_ns)
    } else {
        setcap_status(read, &crate::caps::current_binary(), init_user_ns)
    };
    Check {
        name: MINIMAL_SETCAP_ROW.to_string(),
        status,
    }
}

/// Whether the observer runs inside a container: `P11SCOPE_IMAGE=1`
/// in the image environment (set by both observer Dockerfiles), with
/// `/.dockerenv` (Docker) and `/run/.containerenv` (Podman) as the
/// fallbacks for hand-rolled containers. Pure over the three signals
/// for tests; the probe reads the live values.
fn in_container(
    image_env: Option<&str>,
    dockerenv_present: bool,
    containerenv_present: bool,
) -> bool {
    image_env == Some("1") || dockerenv_present || containerenv_present
}

fn running_in_container() -> bool {
    in_container(
        std::env::var("P11SCOPE_IMAGE").ok().as_deref(),
        std::path::Path::new("/.dockerenv").exists(),
        std::path::Path::new("/run/.containerenv").exists(),
    )
}

/// The container grant recipe: the exact `docker run` flags granting
/// the minimal live set (see `deploy/README.md`). A container has no
/// setcap-able host binary, so doctor never suggests `setcap` here —
/// it names these flags instead.
const CONTAINER_FLAGS: &str = "--cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add CHECKPOINT_RESTORE --cap-add SYS_PTRACE --cap-add DAC_READ_SEARCH";

/// The file grants `-o` into a host-owned mount needs on top of the
/// live set: the live flags alone cannot create or hand over files
/// there. Named by the container recipe row in both shapes.
const CONTAINER_FILE_GRANTS_NOTE: &str = "; report files into a host-owned mount also need --cap-add DAC_OVERRIDE --cap-add CHOWN --cap-add FOWNER";

/// The recipe row inside a container: the same missing-set shape as
/// [`setcap_status`], with the docker flags as the remedy. The
/// `CAP_SYS_ADMIN` cover applies here too, in the initial user
/// namespace only. In a proven child user namespace no container
/// grant can fix capture (re-running the image keeps the child
/// namespace), so the row stays out of the way with the true remedy
/// instead of naming flags — the grant-advice suppression of
/// [`crate::caps::lacking_note`], as a row rather than silence.
fn container_flags_status(read: Result<u64, String>, init_user_ns: Option<bool>) -> Status {
    match read {
        Ok(mask) => {
            if init_user_ns == Some(false) {
                return Status::NotApplicable(format!(
                    "no container grant helps in a child user namespace; {}",
                    crate::userns::NEXT_STEP
                ));
            }
            let missing =
                crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns));
            if missing.is_empty() {
                Status::Ok(format!(
                    "the container flags grant the minimal set ({CONTAINER_FLAGS}){CONTAINER_FILE_GRANTS_NOTE}"
                ))
            } else {
                let names: Vec<&str> = missing.iter().map(|cap| cap.name).collect();
                Status::Warn(format!(
                    "missing {}: run the image with {CONTAINER_FLAGS}{CONTAINER_FILE_GRANTS_NOTE}",
                    names.join(", ")
                ))
            }
        }
        Err(e) => Status::Warn(e),
    }
}

/// The file-learning row: fanotify marks need `CAP_SYS_ADMIN`, which
/// the narrower five-capability set deliberately omits — so a
/// sufficient five-cap grant still leaves file learning unavailable.
/// Info, never a warning: with a sufficient set the verdict line
/// names it once (see [`verdict_line_with`]).
const FILE_LEARNING_ROW: &str = "file learning";

/// The file-learning row's detail without `CAP_SYS_ADMIN`, shared by
/// the probe and the verdict line's fragment below.
const FILE_LEARNING_NEEDS_ADMIN: &str = "needs CAP_SYS_ADMIN";

fn file_learning_check() -> Check {
    Check {
        name: FILE_LEARNING_ROW.to_string(),
        status: file_learning_status(read_cap_eff(), crate::userns::in_init_user_ns()),
    }
}

/// The file-learning row for one mask read: held `CAP_SYS_ADMIN`
/// reads available, otherwise not applicable with the reason — info,
/// never a warning. "Available" applies only in the initial user
/// namespace: an admin bit held in a proven child namespace enables
/// no fanotify mark, so it must not read available next to the failed
/// user-namespace row. A read failure stays distinct like the
/// capabilities row's.
fn file_learning_status(read: Result<u64, String>, init_user_ns: Option<bool>) -> Status {
    match read {
        Ok(mask) if mask & (1u64 << CAP_SYS_ADMIN_BIT) != 0 => {
            if init_user_ns == Some(false) {
                Status::NotApplicable("unavailable in a child user namespace".into())
            } else {
                Status::Ok("available".into())
            }
        }
        Ok(_) => Status::NotApplicable(FILE_LEARNING_NEEDS_ADMIN.into()),
        // The capabilities row already warns with the failure; this
        // row stays out of the way instead of warning twice.
        Err(e) => Status::NotApplicable(e),
    }
}

/// The capabilities row for one mask read: a read/parse failure is
/// reported, never coerced into "none" — an unmeasured mask must not read
/// the same as a genuinely empty one. Any mask missing minimal-live
/// capabilities warns with each one and what it enables; only the
/// complete set reads Ok. An effective `CAP_SYS_ADMIN` covers the BPF,
/// perf and checkpoint/restore members (see
/// [`live_mask_with_admin_cover`]), so a covered set reads sufficient
/// with the narrower-set note instead of warning. In a proven child
/// user namespace the cover is off: the row lists what is held
/// without claiming sufficiency.
fn capabilities_status(read: Result<u64, String>, init_user_ns: Option<bool>) -> Status {
    match read {
        Ok(mask) => {
            let names = decode_caps(mask);
            let missing =
                crate::caps::missing_for_live(live_mask_with_admin_cover(mask, init_user_ns));
            if missing.is_empty() {
                let mut detail = names.join(" ");
                if admin_covers_live_caps(mask, init_user_ns) {
                    detail.push_str(
                        " (sufficient: CAP_SYS_ADMIN covers BPF, perf and checkpoint/restore; \
                         the narrower five-capability set also works)",
                    );
                }
                Status::Ok(detail)
            } else {
                let have = if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(" ")
                };
                let needs: Vec<String> = missing
                    .iter()
                    .map(|cap| crate::caps::needs_line(cap))
                    .collect();
                Status::Warn(format!("{have} - missing: {}", needs.join("; ")))
            }
        }
        Err(e) => Status::Warn(e),
    }
}

/// Uses capture's complete preparation and mandatory lifecycle ownership. The
/// diagnostic link shares Session teardown ordering.
fn bpf_checks(host: crate::attach::MultiHostVerdict, progress: DoctorProgress) -> Vec<Check> {
    bpf_checks_with_seccomp(
        crate::attach::Session::diagnostic(),
        attach_self_probe,
        || {
            progress.announce(DoctorPhase::UretprobeConfinement);
            uretprobe_seccomp_check()
        },
        || uprobe_multi_check(host),
    )
}

fn bpf_checks_with_seccomp<T>(
    setup: anyhow::Result<T>,
    diagnostic: impl FnOnce(&mut T) -> Result<(), String>,
    seccomp: impl FnOnce() -> Check,
    multi: impl FnOnce() -> Check,
) -> Vec<Check> {
    let setup_succeeded = setup.is_ok();
    let mut checks = bpf_checks_with(setup, diagnostic);
    checks.push(if setup_succeeded {
        seccomp()
    } else {
        not_applicable(
            "uretprobe vs seccomp",
            "unavailable: shared capture setup refused; active probe skipped",
        )
    });
    // The independent scratch proof is needed even if full capture setup fails.
    checks.push(multi());
    checks
}

/// The self-probe row: `(self)` because the anchor is the observer's
/// own libc mapping, falling back to an offset in its own text (the
/// self-exe link) for static linkage — never libc alone. The diagnostic
/// session links it on multi hosts and keeps the perf single elsewhere.
/// One constant for
/// the producer and the tier classifier, so the two cannot drift
/// again (F-09).
const UPROBE_ATTACH_SELF_ROW: &str = "uprobe attach (self)";

fn bpf_checks_with<T>(
    setup: anyhow::Result<T>,
    diagnostic: impl FnOnce(&mut T) -> Result<(), String>,
) -> Vec<Check> {
    match setup {
        Ok(mut session) => {
            let status = match diagnostic(&mut session) {
                Ok(()) => Status::Ok("attached and detached".into()),
                Err(error) => Status::Fail(error),
            };
            vec![
                Check {
                    name: "BPF map create".into(),
                    status: Status::Ok(String::new()),
                },
                Check {
                    name: UPROBE_ATTACH_SELF_ROW.into(),
                    status,
                },
            ]
        }
        Err(error) => vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Fail(format_preflight_error(error.as_ref())),
            },
            Check {
                name: UPROBE_ATTACH_SELF_ROW.into(),
                status: Status::Fail("skipped: shared capture setup failed".into()),
            },
        ],
    }
}

/// Whether a uretprobe on this kernel would kill a seccomp-confined target.
///
/// Informational, and deliberately absent from `capability_tier`: an affected
/// kernel captures perfectly well from every unconfined target, so this is a
/// property of the *pairing* of kernel and target, not a capability this host
/// lacks. Folding an environmental fact into the tier is exactly the mistake
/// `c1e1192` removed when it dropped the `uname` row from it.
///
/// `Warn`, not `Fail`, for the same reason: nothing here is broken, but an
/// operator pointing this host at a hardened process needs to know first.
fn uretprobe_seccomp_check() -> Check {
    let status = match crate::uretprobe_hazard::probe_kernel() {
        crate::uretprobe_hazard::KernelVerdict::Clean => Status::Ok(
            "the trampoline's syscall is exempt from seccomp; confined targets are safe"
                .to_string(),
        ),
        crate::uretprobe_hazard::KernelVerdict::Affected(how) => Status::Warn(format!(
            "attaching a uretprobe kills a seccomp-confined target on this kernel ({how}); \
             captures against confined targets are refused unless \
             --allow-uretprobe-on-confined-target is given"
        )),
        crate::uretprobe_hazard::KernelVerdict::Unknown(why) => {
            Status::Warn(format!("could not be determined: {why}"))
        }
        // DR-K8S-3: the same fact-based cause the capture's refusal names
        // (a restrictive perf_event_paranoid, a dropped CAP_SYS_ADMIN), never
        // a blanket "rerun with sudo".
        crate::uretprobe_hazard::KernelVerdict::NotPermitted(why) => Status::Warn(format!(
            "not assessed: {}",
            crate::uretprobe_hazard::not_permitted_message(
                &why,
                crate::uretprobe_hazard::PrivilegeFacts::current(),
                &crate::caps::current_binary(),
            )
        )),
        // A broken observer build was never assessed: fail with the plain
        // gate message, not an unknown-kernel warning.
        crate::uretprobe_hazard::KernelVerdict::FlavorMismatch(why) => Status::Fail(why),
    };
    Check {
        name: "uretprobe vs seccomp".to_string(),
        status,
    }
}

/// Resolve the anchor (own libc, else an offset in own text), then give the
/// concrete link to Session.
fn attach_self_probe(session: &mut crate::attach::Session) -> Result<(), String> {
    let (anchor_path, offset) = self_probe_anchor().map_err(|error| format!("{error:#}"))?;
    session
        .attach_diagnostic_probe(&anchor_path, offset)
        .map_err(|e| format!("{e:#}"))?;
    session.detach_producers().map_err(|e| format!("{e:#}"))
}

/// The required host fact is the same bounded load/self-link used by capture.
/// It does not measure entry or return delivery.
fn uprobe_multi_check(host: crate::attach::MultiHostVerdict) -> Check {
    Check {
        name: UPROBE_MULTI_ROW.to_string(),
        status: match host {
            Ok(_) => Status::Ok(
                "scratch program loaded; self-link attached and detached (delivery unmeasured)"
                    .into(),
            ),
            Err(refusal) => Status::Fail(refusal.to_string()),
        },
    }
}

/// What the live-discovery lanes need from the target's dynamic loader, read
/// with nothing but ordinary opens: whether the PT_INTERP loader could be
/// bound at all, whether it defines an executable `_dl_debug_state`, and
/// whether it defines `_r_debug` for the bounded live state read.
///
/// Every failure collapses to the negative classification. Nothing about
/// *which* loader this is may reach the row (design §9.3, §10.1), so this
/// deliberately returns three booleans and never an error string.
fn loader_facts(pid: u32) -> (bool, bool, bool) {
    loader_facts_from(&loader_sample_exes(pid))
}

/// The executable a `--pid` target offers for the loader rows. The rows
/// are per-target checks: without `--pid` there is no target to assess
/// and they read not applicable (see [`live_discovery_checks`]), never
/// a warning about the observer's own (possibly static) binary.
fn loader_sample_exes(pid: u32) -> Vec<String> {
    vec![format!("/proc/{pid}/exe")]
}

/// The loader facts behind a sample list: the first sample that offers
/// one. No sample is an unbound loader, as before.
fn loader_facts_from(samples: &[String]) -> (bool, bool, bool) {
    samples
        .iter()
        .find_map(|sample| loader_sample_at(sample))
        .unwrap_or((false, false, false))
}

/// One loader sample: the `(bound, hook, state)` triple for the
/// executable at `exe`, or `None` when it offers no loader to assess
/// (unreadable, unparseable, statically linked with no `PT_INTERP`,
/// or a prefix proof that cannot show one). A dynamic executable
/// whose loader cannot be bound is `Some` of the negative
/// classification, never `None` — and a loader miss under a partial
/// proof is doubt (unbound), never absence.
fn loader_sample_at(exe: &str) -> Option<(bool, bool, bool)> {
    let unbound = (false, false, false);
    let Ok(file) = std::fs::File::open(exe) else {
        return None;
    };
    // The flag is irrelevant here: a miss and a doubt both offer no
    // sample, so both collapse to `None` exactly as before.
    // Prefix-only is safe for this sampler: only the interpreter
    // (program headers, always inside the prefix) is read from the
    // target snapshot, while the loader itself (ld.so) is small and
    // takes the whole arm. A huge target whose prefix will not parse
    // yields no sample — honest, never a negative.
    // No pass budget here: each open's own meter bounds its proof.
    let read = |file: &std::fs::File| {
        p11scope_manifest::elf::ProofMeter::tallied(|m| {
            p11scope_manifest::elf::ElfSnapshot::read_bounded(file, m)
        })
        .0
    };
    let Ok((snapshot, _)) = read(&file) else {
        return None;
    };
    let interpreter = snapshot.interpreter()?;
    let interpreter = PathBuf::from(std::ffi::OsString::from(
        String::from_utf8_lossy(interpreter).into_owned(),
    ));
    let Ok(loader) = std::fs::File::open(&interpreter) else {
        return Some(unbound);
    };
    let Ok((loader, loader_authoritative)) = read(&loader) else {
        return Some(unbound);
    };
    // A found symbol is a sound positive from real bytes; a miss or
    // a parse failure under whole bytes keeps the legacy negative
    // classification, while the same under a partial proof is doubt.
    let hook = match loader.defined_symbol("_dl_debug_state") {
        Ok(Some(hook)) => loader.is_executable_offset(hook.file_offset),
        Ok(None) if loader_authoritative => false,
        Err(_) if loader_authoritative => false,
        _ => return Some(unbound),
    };
    let state_bytes = match loader.abi() {
        p11scope_manifest::elf::ElfAbi::Lp64 => 28,
        p11scope_manifest::elf::ElfAbi::Ilp32 => 16,
    };
    let state = match loader.defined_symbol_virtual_address("_r_debug", state_bytes) {
        Ok(Some(_)) => true,
        Ok(None) if loader_authoritative => false,
        Err(_) if loader_authoritative => false,
        _ => return Some(unbound),
    };
    Some((true, hook, state))
}

/// The eight finite live-discovery classifications of design §10.1. Each
/// detail is exactly one word from its frozen vocabulary, never the identity
/// or the proof behind it. The three loader rows are per-target checks:
/// without `--pid` they read not applicable (like the other target rows),
/// never a warning.
fn live_discovery_checks(pid: Option<u32>, capture_lane: bool) -> Vec<Check> {
    let target = pid.map(loader_facts);
    let finite = |ok: bool, yes: &str, no: &str| {
        if ok {
            Status::Ok(yes.to_string())
        } else {
            // A degraded live lane is a warning: it makes complete timing
            // unavailable without making every capture lane fatal (§10.1).
            Status::Warn(no.to_string())
        }
    };
    let per_target = |yes: &str, no: &str, ok: bool| match target {
        Some(_) if ok => Status::Ok(yes.to_string()),
        Some(_) => Status::Warn(no.to_string()),
        None => Status::NotApplicable("no --pid".to_string()),
    };
    let (bound, hook, state) = target.unwrap_or((false, false, false));
    // The compiled-in timing catalog is exactly empty (D3 amendment §3),
    // so no context can reach `qualified_pre_constructor`/
    // `known_pre_relocation`: both timing rows read as build limits.
    let timing = || Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into());
    vec![
        Check {
            name: "target loader build".into(),
            status: per_target("bound", "unbound", bound),
        },
        Check {
            name: "debug-state hook".into(),
            status: per_target("available", "unavailable", hook),
        },
        Check {
            name: "loader timing (initial_set)".into(),
            status: timing(),
        },
        Check {
            name: "loader timing (dlopen)".into(),
            status: timing(),
        },
        Check {
            name: "loader-state live read".into(),
            status: per_target("available", "unavailable", state),
        },
        Check {
            // Bounded `bpf_probe_read_user` in the current task: it needs the
            // same program load the capture lane needs, and nothing more.
            name: "live export reads".into(),
            status: finite(capture_lane, "available", "unavailable"),
        },
        Check {
            // Never eligible while the catalog is empty: attach-first closure
            // cannot prove the observed event was the first relevant one.
            name: "run initial-set capture".into(),
            status: Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into()),
        },
        Check {
            name: "pause".into(),
            status: Status::Ok(format!(
                "auto default; never|always explicit; {} arm here",
                if capture_lane { "can" } else { "cannot" }
            )),
        },
    ]
}

fn own_libc_path() -> Result<PathBuf, String> {
    let bytes = std::fs::read("/proc/self/maps").map_err(|e| format!("/proc/self/maps: {e}"))?;
    libc_path_in_maps(&bytes)
        .ok_or_else(|| "no executable libc.so mapping in /proc/self/maps".to_string())
}

/// The executable `libc.so` mapping in one maps snapshot, if the observer
/// maps libc at all. A statically linked observer maps none — that is a
/// build fact, not a failure, and the self-probe falls back to the entry
/// point below instead of reporting it as one.
fn libc_path_in_maps(bytes: &[u8]) -> Option<PathBuf> {
    let entries = p11scope_manifest::maps::parse_maps(bytes).ok()?;
    entries.into_iter().find_map(|entry| {
        if entry.permissions[2] != b'x' {
            return None;
        }
        let raw = entry.raw_path?;
        let text = String::from_utf8_lossy(&raw).into_owned();
        text.contains("libc.so").then(|| PathBuf::from(text))
    })
}

/// Where the self-probe attaches: the observer's own libc (dynamic builds)
/// at `getpid`, else an offset in its own text through the self-exe link
/// (static builds, which map no libc). Either site only proves attach
/// works — the probe is dropped immediately without ever firing.
pub(crate) fn self_probe_anchor() -> Result<(PathBuf, u64)> {
    if let Ok(libc) = own_libc_path() {
        let file =
            std::fs::File::open(&libc).with_context(|| format!("open {}", libc.display()))?;
        // A found offset is a sound translation from validated
        // headers; a miss under a partial proof is unproven, never
        // "not exported". Prefix-only is safe here: the target is the
        // observer's own small libc (whole arm), and the unproven arm
        // below stays as loud doubt for any larger future shape.
        // One own-libc open, no pass budget: the meter's spend is tallied.
        let (offset, authoritative) = p11scope_manifest::elf::ProofMeter::tallied(|m| {
            p11scope_manifest::elf::symbol_file_offset_bounded(&file, "getpid", m)
        })
        .0
        .map_err(anyhow::Error::msg)?;
        match (offset, authoritative) {
            (Some(offset), _) => return Ok((libc, offset)),
            (None, true) => {
                return Err(anyhow::anyhow!("getpid not exported by {}", libc.display()));
            }
            (None, false) => {
                return Err(anyhow::anyhow!(
                    "getpid unproven in {} (prefix proof only)",
                    libc.display()
                ));
            }
        }
    }
    let maps = std::fs::read("/proc/self/maps").context("/proc/self/maps")?;
    static_probe_anchor(&maps, self_probe_anchor as *const () as usize as u64)
}

/// The static-build fallback behind [`self_probe_anchor`]: an executable
/// offset in the observer's own text, since no libc is mapped. `maps` is
/// this process's `/proc/self/maps` snapshot and `address` an address in
/// its own executable text. No path check is done: callers must not pass
/// foreign addresses. The offset comes from the mappings, opening
/// no file: the installed binary may be execute-only (751/711), when even
/// `/proc/self/exe` opens EACCES without CAP_DAC_READ_SEARCH. The kernel
/// resolves the magic link at attach time, as the pid-filter probe
/// already relies on.
fn static_probe_anchor(maps: &[u8], address: u64) -> Result<(PathBuf, u64)> {
    let entries =
        p11scope_manifest::maps::parse_maps(maps).map_err(|error| anyhow::anyhow!(error))?;
    let offset = entries
        .into_iter()
        .find_map(|entry| {
            (entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&address))
                .then(|| entry.file_offset + (address - entry.start))
        })
        .ok_or_else(|| anyhow::anyhow!("no executable mapping contains the self-probe anchor"))?;
    Ok((PathBuf::from("/proc/self/exe"), offset))
}

/// Pure seam for the five independent facts behind `R`. Capability bits and
/// path spellings are intentionally absent: every fact is an observed target
/// operation against one retained process generation.
pub fn target_readability_proven<E>(
    operations: impl IntoIterator<Item = std::result::Result<(), E>>,
) -> bool {
    operations.into_iter().all(|result| result.is_ok())
}

fn assess_target_readability(pid: u32) -> Result<usize, &'static str> {
    use p11scope_manifest::maps::{MapIndex, MappedPath, ObjectKey, Resolved};

    let view = crate::process::ProcessView::open(crate::process::ProcessViewId(0), pid)
        .map_err(|_| "generation unavailable")?;
    let root = format!("/proc/{pid}/root");
    let maps_opened = view
        .run_while_same(|| std::fs::read(format!("/proc/{pid}/maps")))
        .map_err(|_| "generation changed")
        .and_then(|result| result.map_err(|_| "maps unavailable"));
    let maps = maps_opened.as_ref().map_err(|reason| *reason)?;
    let entries = p11scope_manifest::maps::parse_maps(maps).map_err(|_| "maps invalid")?;
    let index = MapIndex::new(&entries).map_err(|_| "maps invalid")?;
    let mem_opened = view
        .run_while_same(|| std::fs::File::open(format!("/proc/{pid}/mem")))
        .map_err(|_| "generation changed")
        .and_then(|result| result.map_err(|_| "mem unavailable"));
    let _mem = mem_opened.as_ref().map_err(|reason| *reason)?;
    let root_opened = view
        .run_while_same(|| std::fs::File::open(&root))
        .map_err(|_| "generation changed")
        .and_then(|result| result.map_err(|_| "root unavailable"));
    let _root = root_opened.as_ref().map_err(|reason| *reason)?;

    let mut executable_objects = BTreeMap::<ObjectKey, PathBuf>::new();
    for entry in index
        .entries()
        .iter()
        .filter(|entry| entry.permissions[2] == b'x' && entry.inode != 0)
    {
        match index.resolve(entry.start) {
            Resolved::File {
                path: MappedPath::Usable(path),
                device,
                inode,
                ..
            } => {
                executable_objects
                    .entry(ObjectKey { device, inode })
                    .or_insert(path);
            }
            Resolved::File { .. } | Resolved::Anonymous | Resolved::Unmapped => {
                return Err("executable identity unavailable");
            }
        }
    }

    let hooks = crate::discovery::hooks::HookRegistry::builtin();
    let wanted = hooks.names();
    let mut budget = crate::discovery::scan::CaptureWorkBudget::default();
    let provider_identities_opened = (|| {
        let mut providers = 0usize;
        for (expected, path) in executable_objects {
            let target_path = Path::new(&root).join(
                path.strip_prefix("/")
                    .map_err(|_| "executable identity unavailable")?,
            );
            let (file, actual) =
                crate::discovery::identity::open_view_object(&view, &target_path, &mut budget)
                    .map_err(|_| "executable identity unavailable")?;
            // On pre-6.8 kernels an overlayfs fd and its mappings legitimately
            // carry different keys (overlay vs backing device); the
            // self-mapping probe asks the kernel how it renders this exact fd
            // before refusing.
            if !crate::discovery::identity::opened_file_matches_maps(
                &file,
                actual,
                expected,
                &mut budget,
                &crate::discovery::identity::KernelSelfMappingProbe,
            ) {
                return Err("executable identity mismatch");
            }
            // Found exports are hash-resolved positives, and a miss
            // cleared only over agreeing views. `read_export_facts`
            // proves small files whole and large files from ranged
            // tables in bounded passes, so `Ok` is always a complete
            // proof: empty skips a non-provider, non-empty counts one.
            // Only `Err` is unreadable (doubt) — a large provider is
            // never refused for its size.
            // The open's one meter is charged to the pass on every arm.
            // The charge's refusal is left to the budget's latch: this
            // proof is already complete, and the latched stop refuses the
            // next object's open, which ends the check as unavailable.
            let (result, _) = p11scope_manifest::elf::ProofMeter::run(&mut budget, |m| {
                p11scope_manifest::elf::read_export_facts(&file, &wanted, m)
            });
            let (_, exports, charged) = result.map_err(|_| "executable identity unreadable")?;
            budget.record_io(usize::try_from(charged).unwrap_or(usize::MAX));
            if !exports.is_empty() {
                providers += 1;
            }
        }
        Ok(providers)
    })();
    let providers = *provider_identities_opened
        .as_ref()
        .map_err(|reason| *reason)?;
    let generation_stable = view
        .still_the_same()
        .then_some(())
        .ok_or("generation changed");
    if !target_readability_proven([
        generation_stable.as_ref().map(|_| ()).map_err(|_| ()),
        maps_opened.as_ref().map(|_| ()).map_err(|_| ()),
        mem_opened.as_ref().map(|_| ()).map_err(|_| ()),
        root_opened.as_ref().map(|_| ()).map_err(|_| ()),
        provider_identities_opened
            .as_ref()
            .map(|_| ())
            .map_err(|_| ()),
    ]) {
        return Err("generation changed");
    }
    Ok(providers)
}

fn target_readability_check(pid: u32) -> Check {
    let status = match assess_target_readability(pid) {
        Ok(providers) => Status::Ok(format!(
            "stable generation; maps/mem/root and {providers} provider identities opened"
        )),
        Err(reason) => Status::Fail(reason.to_string()),
    };
    Check {
        name: "target readability".to_string(),
        status,
    }
}

fn short_errno(error: &std::io::Error) -> String {
    match error.raw_os_error() {
        Some(libc::EACCES) => "EACCES".to_string(),
        Some(libc::EPERM) => "EPERM".to_string(),
        Some(libc::ESRCH) => "ESRCH".to_string(),
        Some(libc::ENOENT) => "ENOENT".to_string(),
        _ => error.to_string(),
    }
}

fn proc_maps_check(pid: u32) -> Check {
    let name = format!("/proc/{pid}/maps");
    let status = match std::fs::File::open(&name) {
        Ok(_) => Status::Ok(String::new()),
        Err(e) => Status::Fail(format!(
            "{} - module discovery unavailable for this target",
            short_errno(&e)
        )),
    };
    Check { name, status }
}

fn proc_mem_check(pid: u32) -> Check {
    let name = format!("/proc/{pid}/mem");
    let status = match std::fs::File::open(&name) {
        Ok(_) => Status::Ok(String::new()),
        Err(e) => Status::Fail(format!(
            "{} - memory scan unavailable for this target",
            short_errno(&e)
        )),
    };
    Check { name, status }
}

/// Unified hierarchy ⟺ the root `cgroup.controllers` file exists (a v2
/// mount) and our own `/proc/self/cgroup` carries the unified `0::/` entry.
/// BPF cgroup attach is v2-only at the kernel level, so anything else fails
/// loudly here instead of surfacing a raw attach error later.
fn unified_hierarchy(controllers: &Path, self_cgroup: &Path) -> bool {
    let controllers_present = std::fs::metadata(controllers).is_ok_and(|meta| meta.is_file());
    let self_unified = std::fs::read_to_string(self_cgroup)
        .is_ok_and(|content| content.lines().any(|line| line.starts_with("0::/")));
    controllers_present && self_unified
}

fn cgroup_version_check_at(controllers: &Path, self_cgroup: &Path) -> Check {
    let status = if unified_hierarchy(controllers, self_cgroup) {
        Status::Ok("unified (cgroup v2)".to_string())
    } else {
        Status::Fail(
            "cgroup v2 required: no unified hierarchy (need \
             /sys/fs/cgroup/cgroup.controllers and a 0::/ self entry)"
                .to_string(),
        )
    };
    Check {
        name: "cgroup version".to_string(),
        status,
    }
}

fn cgroup_check(cgroup: &Path) -> Check {
    if !unified_hierarchy(
        Path::new("/sys/fs/cgroup/cgroup.controllers"),
        Path::new("/proc/self/cgroup"),
    ) {
        return Check {
            name: "cgroup path".to_string(),
            status: Status::Fail(
                "cgroup v2 required: no unified hierarchy for --cgroup attach".to_string(),
            ),
        };
    }
    // The same acceptance rule a capture applies (M-3), so doctor and
    // capture never disagree about a `--cgroup` path.
    if let Err(error) = crate::scope::capture_cgroup(cgroup) {
        return Check {
            name: "cgroup path".to_string(),
            status: Status::Fail(format!("{error:#}")),
        };
    }
    let status = match std::fs::metadata(cgroup) {
        Ok(meta) if meta.is_dir() => {
            let procs = cgroup.join("cgroup.procs");
            match std::fs::metadata(&procs) {
                Ok(_) => Status::Ok(String::new()),
                Err(e) => Status::Fail(format!("{}: {e}", procs.display())),
            }
        }
        Ok(_) => Status::Fail(format!("{}: not a directory", cgroup.display())),
        Err(e) => Status::Fail(format!("{}: {e}", cgroup.display())),
    };
    Check {
        name: "cgroup path".to_string(),
        status,
    }
}

const NAME_WIDTH: usize = 34;
const STATUS_WIDTH: usize = 6;

fn status_word(status: &Status) -> &'static str {
    match status {
        Status::Ok(_) => "ok",
        Status::Warn(_) => "warn",
        Status::Fail(_) => "FAIL",
        Status::NotApplicable(_) => "n/a",
    }
}

fn status_detail(status: &Status) -> &str {
    match status {
        Status::Ok(s) | Status::Warn(s) | Status::Fail(s) | Status::NotApplicable(s) => s,
    }
}

fn is_capture_row(name: &str) -> bool {
    name == "BPF map create"
        || name == "host program preflight"
        // `inventory --system` needs the Inventory object: its load row
        // gates the exit code with the other capture rows.
        || name == INVENTORY_PREFLIGHT_ROW
        // A flavor mismatch fails the object row, and no capture lane can
        // work then, so it gates the exit code with the other capture rows.
        || name == "object-attribute capture"
        || name == UPROBE_MULTI_ROW
        || name.starts_with("uprobe attach")
}

fn is_scan_row(name: &str) -> bool {
    name.starts_with("/proc/") && name.ends_with("/mem")
}

fn is_target_row(name: &str) -> bool {
    name == "target readability"
}

fn is_cgroup_row(name: &str) -> bool {
    name == "cgroup path"
}

/// The one live-discovery lane that gates the exit code: a `run` that asked
/// for initial-set capture and cannot have it is a requested lane that is
/// unavailable (§10.1). The timing rows warn instead — a degraded timing value
/// must not make every capture lane fatal.
fn is_run_capture_row(name: &str) -> bool {
    name == "run initial-set capture"
}

/// The confinement row gates the verdict: a confined observer that cannot
/// read other processes must not report "requested-lane checks passed".
fn is_process_access_row(name: &str) -> bool {
    name == crate::process_access::CHECK_NAME
}

fn scan_pid_suffix(name: &str) -> String {
    name.strip_prefix("/proc/")
        .and_then(|rest| rest.strip_suffix("/mem"))
        .map(|pid| format!(" for pid {pid}"))
        .unwrap_or_default()
}

fn capability_tier(checks: &[Check]) -> CapabilityTierResult {
    let row_ok = |name: &str| {
        checks
            .iter()
            .find(|check| check.name == name)
            .is_some_and(|check| matches!(check.status, Status::Ok(_)))
    };
    let target_readable = checks
        .iter()
        .find(|check| check.name == "target readability")
        .and_then(|check| match &check.status {
            Status::Ok(_) => Some(true),
            Status::Fail(_) | Status::Warn(_) => Some(false),
            Status::NotApplicable(_) => None,
        });
    classify_capability_tier(CapabilityTierInput {
        // Deliberately not `row_ok("kernel release")`. That row compares
        // `uname` against a floor, and a version number is a proxy for the
        // capability; the required functional rows below test the operations:
        // they create a map, load every program, and attach a real uprobe.
        // RHEL 9 reports 5.14 with the cookie and perf-link support
        // backported, and was measured attaching 136/136 probes while this
        // function called it T0 offline on the strength of the version string
        // alone. A kernel that genuinely lacks the support fails these three
        // rows, so nothing is lost by trusting them instead.
        host_attach: row_ok("BPF map create")
            && row_ok(UPROBE_ATTACH_SELF_ROW)
            && row_ok("host program preflight")
            && row_ok(UPROBE_MULTI_ROW),
        target_readable,
        lifecycle: row_ok("lifecycle preflight"),
        // A requested --pid lane refused for its PID namespace is not a
        // preflighted scope, whatever the filter publication proved.
        scope: row_ok("scope preflight")
            && !checks.iter().any(|check| {
                is_pid_namespace_row(&check.name) && matches!(check.status, Status::Fail(_))
            }),
    })
}

fn capability_tier_line(capability: CapabilityTierResult) -> String {
    format!(
        "capability tier: {} (target {})",
        capability.tier.label(),
        if capability.target_assessed {
            "assessed"
        } else {
            "unassessed"
        }
    )
}

/// The inventory part of the verdict line names the failure's reason, not
/// the BPF map the loader happened to attempt first: aya drains its map
/// table (a per-process `HashMap`) in an unspecified order, so two runs
/// on one host fail on different maps for the same refusal. Backticked
/// spans carry those unstable map names; the per-row diagnostic keeps
/// them, while the verdict drops them and stays categorical. The output
/// is always shorter than the input, so the row's bound still holds.
fn verdict_inventory_reason(detail: &str) -> String {
    let mut out = String::with_capacity(detail.len());
    let mut rest = detail;
    while let Some(open) = rest.find('`') {
        let (head, tail) = rest.split_at(open);
        let Some(close) = tail[1..].find('`') else {
            // Unbalanced backtick: keep the remainder verbatim.
            out.push_str(rest);
            rest = "";
            break;
        };
        let after = &tail[1 + close + 1..];
        // Drop a space left dangling before ':' or the end, so
        // "create map `X`:" reads "create map:".
        let head = head
            .strip_suffix(' ')
            .filter(|_| after.starts_with(':') || after.is_empty())
            .unwrap_or(head);
        out.push_str(head);
        rest = after;
    }
    out.push_str(rest);
    out
}

fn verdict_line(checks: &[Check]) -> String {
    verdict_line_with(checks, false)
}

/// The concise verdict: [`verdict_line`] without the run-startup-capture
/// build-limit note — a user of the image is not alarmed by `not in
/// this build` on the default line; `-v` keeps it. Real run failures
/// and warnings still show.
fn verdict_line_concise(checks: &[Check]) -> String {
    verdict_line_with(checks, true)
}

fn verdict_line_with(checks: &[Check], concise: bool) -> String {
    // The inventory lane gets its own part below: an inventory-only
    // failure must not read as "capture unavailable" when the Detailed
    // lanes work. Exit gating is unchanged (`verdict` still counts the
    // inventory row as a requested lane).
    let capture_ok = !checks.iter().any(|c| {
        is_capture_row(&c.name)
            && c.name != INVENTORY_PREFLIGHT_ROW
            && matches!(c.status, Status::Fail(_))
    });
    let mut parts = vec![format!(
        "capture {}",
        if capture_ok {
            "available"
        } else {
            "unavailable"
        }
    )];
    if let Some(check) = checks.iter().find(|c| c.name == INVENTORY_PREFLIGHT_ROW)
        && let Status::Fail(detail) = &check.status
    {
        parts.push(format!(
            "inventory capture unavailable ({})",
            verdict_inventory_reason(detail)
        ));
    }

    if let Some(check) = checks.iter().find(|c| is_scan_row(&c.name)) {
        match &check.status {
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!(
                "memory scan unavailable{} ({detail})",
                scan_pid_suffix(&check.name)
            )),
            _ => parts.push("memory scan available".to_string()),
        }
    }
    if let Some(check) = checks.iter().find(|c| is_target_row(&c.name)) {
        match &check.status {
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!("target unavailable ({detail})")),
            _ => parts.push("target available".to_string()),
        }
    }
    if let Some(check) = checks.iter().find(|c| is_cgroup_row(&c.name)) {
        match &check.status {
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!("cgroup scope unavailable ({detail})")),
            _ => parts.push("cgroup scope available".to_string()),
        }
    }
    if let Some(check) = checks.iter().find(|c| is_pid_namespace_row(&c.name))
        && let Status::Warn(detail) | Status::Fail(detail) = &check.status
    {
        parts.push(format!("PID scope unavailable ({detail})"));
    }
    if let Some(check) = checks.iter().find(|c| is_run_capture_row(&c.name)) {
        match &check.status {
            // The probe reads n/a while the timing catalog is empty
            // ("never eligible"): that is not availability — but `run`
            // itself still works. What the limit removes is the proof that
            // the child's initial provider set was captured from its first
            // constructor, which keeps every `run` report partial (HIGH-5).
            // Plain words, lowercase partial like the coverage lines; the
            // -v row keeps the technical check name.
            Status::NotApplicable(detail) if detail == BUILD_LIMIT_NOT_IN_BUILD => {
                if !concise {
                    parts.push(format!(
                        "run startup capture {detail} (run reports stay partial; run itself works)"
                    ));
                }
            }
            Status::NotApplicable(_) => {}
            Status::Fail(detail) => parts.push(format!("run capture unavailable ({detail})")),
            Status::Warn(detail) => parts.push(format!(
                "run startup capture {detail} (run reports stay partial; run itself works)"
            )),
            Status::Ok(_) => parts.push("run capture available".to_string()),
        }
    }
    if file_learning_unavailable_on_sufficient_set(checks) {
        parts.push(format!(
            "file learning unavailable ({FILE_LEARNING_NEEDS_ADMIN})"
        ));
    }
    format!("verdict: {}", parts.join("; "))
}

/// Whether the verdict names file learning once: the capabilities row
/// reads sufficient while the file-learning row needs `CAP_SYS_ADMIN`
/// (the five-capability set). Admin-held and caps-lacking shapes stay
/// silent — the former can mark, the latter already warns. While the
/// userns cause is proven the verdict belongs to it: a secondary
/// unavailability fragment would read as grant advice where no grant
/// helps.
fn file_learning_unavailable_on_sufficient_set(checks: &[Check]) -> bool {
    let caps_sufficient = checks
        .iter()
        .any(|check| check.name == EFFECTIVE_CAPS_ROW && matches!(check.status, Status::Ok(_)));
    let learning_needs_admin = checks.iter().any(|check| {
        check.name == FILE_LEARNING_ROW
            && matches!(&check.status, Status::NotApplicable(detail) if detail == FILE_LEARNING_NEEDS_ADMIN)
    });
    caps_sufficient && learning_needs_admin && !userns_cause_proven(checks)
}

fn is_requested_lane(name: &str) -> bool {
    is_capture_row(name)
        || is_target_row(name)
        || is_scan_row(name)
        || is_cgroup_row(name)
        || is_run_capture_row(name)
        || is_pid_namespace_row(name)
        || is_userns_row(name)
        || is_process_access_row(name)
}

/// Explain the existing requested-lane verdict and capability tier before the
/// diagnostic rows. This is pure over probe results; missing rows cannot prove
/// a target or scope ready, and copy does not change qualification or exits.
pub fn summary(checks: &[Check], extra_strict: bool) -> String {
    summary_with_host(checks, extra_strict, None)
}

/// The running binary's own path and version. Doctor is the installed
/// troubleshooting surface, so it names which `p11scope` actually answered
/// (an old `/usr/local/bin` shadow is otherwise invisible next to a package
/// in `/usr/bin`). The path is render-escaped like every other path.
fn binary_line() -> String {
    format!(
        "Binary: {} (p11scope {}).",
        crate::render::escape_controls(&crate::caps::current_binary()),
        env!("CARGO_PKG_VERSION")
    )
}

/// The summary with the typed host verdict: the Next step for the
/// uprobe-multi row comes from the typed probe refusal, never from
/// re-parsing the rendered row text. Without a typed verdict (callers
/// with synthetic checks) no kernel-age claim is made.
fn summary_with_host(
    checks: &[Check],
    extra_strict: bool,
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = format!("Doctor: {}.\n", doctor_conclusion(checks, extra_strict));
    let _ = writeln!(out, "{}", binary_line());
    let _ = writeln!(out, "{}", capability_tier_line(capability_tier(checks)));
    let target = lane_assessment(checks, "target readability");
    let scope = scope_assessment(checks);
    let _ = writeln!(out, "Target: {target}.\nScope: {scope}.");
    out.push_str(&next_line(checks, extra_strict, host));
    out
}

/// The summary's headline conclusion, shared by every render so all
/// verbosity levels agree on the verdict.
fn doctor_conclusion(checks: &[Check], extra_strict: bool) -> &'static str {
    let assessed = checks.iter().any(|check| {
        is_requested_lane(&check.name) && !matches!(check.status, Status::NotApplicable(_))
    });
    if extra_strict && verdict_extra_strict(checks) != 0 {
        "extra-strict qualification refused"
    } else if !assessed {
        "no requested lanes assessed"
    } else if extra_strict {
        "extra-strict qualification passed"
    } else if verdict(checks) == 0 {
        "requested-lane checks passed"
    } else {
        "requested lane unavailable"
    }
}

/// One lane's assessed state for the summary: available, unavailable, or
/// unassessed when nobody requested it.
fn lane_assessment(checks: &[Check], name: &str) -> &'static str {
    match checks
        .iter()
        .find(|check| check.name == name)
        .map(|check| &check.status)
    {
        Some(Status::Ok(_)) => "available",
        Some(Status::Warn(_) | Status::Fail(_)) => "unavailable",
        Some(Status::NotApplicable(_)) | None => "unassessed",
    }
}

/// The assessed scope state for the summary: a PID-namespace refusal or
/// an unreadable cgroup path reads unavailable, otherwise the scope
/// preflight's own state.
fn scope_assessment(checks: &[Check]) -> &'static str {
    if checks
        .iter()
        .any(|check| is_pid_namespace_row(&check.name) && matches!(check.status, Status::Fail(_)))
    {
        "unavailable"
    } else {
        match lane_assessment(checks, "cgroup path") {
            "unavailable" => "unavailable",
            _ => lane_assessment(checks, "scope preflight"),
        }
    }
}

/// The summary's `Next:` line, shared by the full and concise renders so
/// both point at the same step.
fn next_line(
    checks: &[Check],
    extra_strict: bool,
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let problem = if extra_strict {
        extra_strict_violations(checks).first().copied()
    } else {
        checks
            .iter()
            .find(|check| is_requested_lane(&check.name) && matches!(check.status, Status::Fail(_)))
            .or_else(|| {
                checks
                    .iter()
                    .find(|check| matches!(check.status, Status::Warn(_)) && !is_build_limit(check))
            })
    };
    let scope = scope_assessment(checks);
    let privileged = process_is_privileged();
    // Render stays pure: the lacking set is read back from the recipe
    // row the probe already rendered, never from a fresh CapEff read.
    let caps_lacking = checks
        .iter()
        .any(|check| check.name == MINIMAL_SETCAP_ROW && matches!(check.status, Status::Warn(_)));
    let pid_scope_unavailable = checks.iter().any(|check| {
        is_pid_namespace_row(&check.name)
            && matches!(check.status, Status::Warn(_) | Status::Fail(_))
    });
    // A proven userns cause wins over every per-row step, in both modes:
    // no grant, sudo, or kernel upgrade inside that namespace can fix
    // the failures below, so naming any of them would mislead.
    let next = if userns_cause_proven(checks) {
        crate::userns::NEXT_STEP.to_string()
    } else {
        match problem {
        Some(check) if matches!(check.status, Status::Fail(_)) || extra_strict => {
            next_step_with_host(check, host, privileged, caps_lacking)
        }
        // No requested lane failed: point at the capture to run next,
        // not at the warning rows below. A nested observer cannot use
        // PID scope, so it gets the cgroup capture instead of --pid.
        Some(_) if pid_scope_unavailable => NESTED_ACTIONABLE_NEXT.into(),
        Some(_) => ACTIONABLE_NEXT.into(),
        None if scope == "unassessed" =>
            "choose --pid <PID> or --cgroup <PATH> to assess a target scope".into(),
        None => "choose a capture mode with p11scope profile --help; these checks do not prove provider activity".into(),
        }
    };
    format!("Next: {}.\n", crate::render::escape_controls(&next))
}

/// The Next step when every requested lane passed: the capture to
/// run. No `sudo`: the lanes passed, so this process's grant already
/// captures; a deprived operator never sees this line.
const ACTIONABLE_NEXT: &str =
    "p11scope profile --pid <PID> (or doctor --pid <PID> to check a target)";

/// The Next step when every requested lane passed but PID scope is
/// unavailable (a nested observer): the same capture via --cgroup,
/// which does not depend on PID numbering. The verdict line above
/// already names the unavailable scope.
const NESTED_ACTIONABLE_NEXT: &str =
    "p11scope profile --cgroup <PATH> (or doctor --cgroup <PATH> to check a target)";

/// Whether this process runs as uid 0. Only used to pick operator
/// guidance, never to prove capability.
fn process_is_privileged() -> bool {
    // SAFETY: geteuid takes no arguments and always succeeds.
    (unsafe { libc::geteuid() }) == 0
}

/// The Next step with the typed host verdict. Only a probe refusal that
/// proves the kernel itself lacks Multi names a Multi host; every other
/// Multi refusal falls through to the generic guidance below, and the
/// loads that ran ahead of it keep their own rows.
fn next_step_with_host(
    check: &Check,
    host: Option<crate::attach::MultiHostVerdict>,
    privileged: bool,
    caps_lacking: bool,
) -> String {
    if check.name == UPROBE_MULTI_ROW
        && matches!(host, Some(Err(refusal)) if refusal.is_premulti_kernel())
    {
        return "use a host with uprobe-multi (normally Linux 6.6+) for live capture; \
                p11scope inspect --pid <PID> works here without live capture"
            .into();
    }
    next_step_for(check, privileged, caps_lacking)
}

fn next_step_for(check: &Check, privileged: bool, caps_lacking: bool) -> String {
    let detail = status_detail(&check.status);
    // These suffixes come from the existing independent EPERM classifier.
    // Seccomp mode or CapEff alone must never select a causal recommendation.
    if detail.ends_with("(origin: controlled seccomp denial)") {
        return "review the specific denied operation in the launcher seccomp policy".into();
    }
    if detail.ends_with("(origin: missing required capability)") {
        return "review the required capabilities for the failed operation".into();
    }
    // A permission-shaped denial while the recipe row warns names the
    // grant, never root: the row carries the exact command.
    if caps_lacking
        && ["EPERM", "EACCES", "permitted", "denied"]
            .iter()
            .any(|cause| detail.contains(cause))
    {
        return "grant the minimal capability set (see 'minimal setcap') and retry".into();
    }
    if is_process_access_row(&check.name) && matches!(check.status, Status::Fail(_)) {
        return crate::process_access::FIX.into();
    }
    if is_pid_namespace_row(&check.name) {
        return "use an observer in the initial PID namespace with a matching /proc view".into();
    }
    if is_cgroup_row(&check.name) || check.name == "cgroup version" {
        return "choose a cgroup v2 directory with cgroup.procs and check access to it".into();
    }
    if is_target_row(&check.name) || is_scan_row(&check.name) {
        if detail == "generation unavailable" {
            return "verify the target is live and readable, then rerun p11scope doctor --pid <PID>".into();
        }
        if ["generation changed", "ESRCH", "ENOENT"]
            .iter()
            .any(|cause| detail.contains(cause))
        {
            return "select a live target and rerun p11scope doctor --pid <PID>".into();
        }
        return "check access to the target's maps, memory, root and provider files; rerun p11scope doctor --pid <PID>".into();
    }
    if detail.contains("EPERM") || detail.contains("Operation not permitted") {
        if privileged {
            return "denial cause is unclassified; inspect the failed operation and launcher policy before changing privileges".into();
        }
        return "run as root: sudo p11scope doctor".into();
    }
    if is_capture_row(&check.name)
        && ["unsupported", "not supported", "ENOSYS", "EOPNOTSUPP"]
            .iter()
            .any(|cause| detail.contains(cause))
    {
        return "use a host with the required BPF/uprobe support; check the failed feature below"
            .into();
    }
    if detail.contains("verifier:") {
        return "review the verifier diagnostic and use a build supported by this kernel".into();
    }
    format!(
        "review {} in the checks below before retrying qualification or capture",
        check.name
    )
}

/// Summary first, then every diagnostic row and the unchanged lane verdict.
/// Pure: no probe or lookup runs while formatting.
pub fn render(checks: &[Check]) -> String {
    render_with_mode(checks, false)
}

fn render_with_host(checks: &[Check], host: crate::attach::MultiHostVerdict) -> String {
    render_with_mode_and_host(checks, false, Some(host))
}

fn render_with_mode(checks: &[Check], extra_strict: bool) -> String {
    render_with_mode_and_host(checks, extra_strict, None)
}

fn render_with_mode_and_host(
    checks: &[Check],
    extra_strict: bool,
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = summary_with_host(checks, extra_strict, host);
    for check in checks {
        render_row(&mut out, check);
    }
    let _ = writeln!(out, "{}", verdict_line(checks));
    out
}

/// One dotted diagnostic row. Details carry target-controlled bytes
/// (paths, errors): a newline must never let one check forge a second
/// output line (SYSPLAN residual F-59). The same escape the capture
/// renderers use.
fn render_row(out: &mut String, check: &Check) {
    let dots = NAME_WIDTH.saturating_sub(check.name.chars().count());
    let word = status_word(&check.status);
    let detail = status_detail(&check.status);
    let flattened = detail.replace('\n', "\\n");
    let detail = crate::render::escape_controls(&flattened);
    let _ = write!(out, "{} {} {word}", check.name, ".".repeat(dots));
    if !detail.is_empty() {
        let pad = STATUS_WIDTH.saturating_sub(word.len());
        let _ = write!(out, "{}{detail}", " ".repeat(pad));
    }
    out.push('\n');
}

/// The concise default: the verdict, the failing and warning rows, the
/// next step, and the `-v` hint. Passing and not-applicable rows stay in
/// the verbose render. While the userns cause is proven, the one plain
/// cause line heads the output and the other FAIL rows group beneath it.
/// Pure like [`render`].
pub fn render_concise(checks: &[Check]) -> String {
    render_concise_with_host(checks, None)
}

fn render_concise_with_host(
    checks: &[Check],
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = format!("Doctor: {}.\n", doctor_conclusion(checks, false));
    let _ = writeln!(out, "{}", binary_line());
    let _ = writeln!(out, "{}", verdict_line_concise(checks));
    if userns_cause_proven(checks) {
        // The proven userns cause, stated once: the user-namespace row
        // itself is promoted to this header (it carries the same line),
        // and every other FAIL row stays beneath it. Warnings follow
        // flat, as without the cause. Full detail lives under -v.
        let _ = writeln!(out, "cause: {}", crate::userns::CAUSE_LINE);
        let others: Vec<&Check> = checks
            .iter()
            .filter(|check| !is_userns_row(&check.name) && matches!(check.status, Status::Fail(_)))
            .collect();
        // No dangling header: a nested namespace with working BPF shows
        // the cause with no empty group beneath it.
        if !others.is_empty() {
            out.push_str("failing checks:\n");
            for check in others {
                render_row(&mut out, check);
            }
        }
        for check in checks
            .iter()
            .filter(|check| matches!(check.status, Status::Warn(_)))
        {
            render_row(&mut out, check);
        }
    } else {
        for check in checks
            .iter()
            .filter(|check| matches!(check.status, Status::Fail(_) | Status::Warn(_)))
        {
            render_row(&mut out, check);
        }
    }
    out.push_str(&next_line(checks, false, host));
    out.push_str(crate::cli::VERBOSE_HINT);
    out.push('\n');
    out
}

/// The `--quiet` render for scripts: the headline conclusion only. The
/// exit code carries the verdict.
pub fn render_quiet(checks: &[Check]) -> String {
    format!("Doctor: {}.\n", doctor_conclusion(checks, false))
}

/// Exit code: 0 when no requested lane reports `Fail` (capture, target,
/// scan, cgroup, and run initial-set capture rows), 1 otherwise. Takes no
/// pid/cgroup parameter: a lane that was not requested is always recorded
/// `Status::NotApplicable`, never `Fail`, so "any `Fail` in a requested
/// lane" reduces to "any `Fail` among these fixed row names".
pub fn verdict(checks: &[Check]) -> i32 {
    let gated = checks.iter().any(|c| {
        (is_capture_row(&c.name)
            || is_target_row(&c.name)
            || is_scan_row(&c.name)
            || is_cgroup_row(&c.name)
            || is_run_capture_row(&c.name)
            || is_pid_namespace_row(&c.name)
            || is_userns_row(&c.name)
            || is_process_access_row(&c.name))
            && matches!(c.status, Status::Fail(_))
    });
    if gated { 1 } else { 0 }
}

/// Rows that are a limit of this build, identical on every host: the
/// compiled-in loader timing catalog is exactly empty (D3 amendment §3),
/// so the two timing rows and `run initial-set capture` read `n/a`, and
/// an owned `run` can never prove it captured its child's initial
/// provider set (which keeps `run` reports `PARTIAL`). No host can clear
/// them, so `--extra-strict` — a host qualification — lists them without
/// counting them (HIGH-5). Only these exact by-design values are exempt:
/// any other value (a future catalog) counts as usual.
const BUILD_LIMIT_ROWS: [(&str, &[&str]); 5] = [
    ("loader timing (initial_set)", &["unproven", "none"]),
    ("loader timing (dlopen)", &["unproven", "none"]),
    ("run initial-set capture", &["none"]),
    ("object-attribute capture", &[OBJECT_CAPTURE_P0]),
    // A build that omits the production journal object (`P11SCOPE_JOURNAL=0`,
    // or a SMALL or unsafe build) reports this one token on every
    // host; only this exact value is exempt.
    (JOURNAL_PAIR_ROW, &[JOURNAL_UNAVAILABLE_IN_BUILD]),
];

/// Whether a row is a by-design build limit: today's `n/a` shape, or the
/// legacy warning shapes the same rows used to carry (kept exempt so
/// synthetic checks and older harnesses keep their meaning).
fn is_build_limit(check: &Check) -> bool {
    match &check.status {
        Status::NotApplicable(detail) if detail == BUILD_LIMIT_NOT_IN_BUILD => {
            BUILD_LIMIT_ROWS.iter().any(|(name, _)| check.name == *name)
        }
        Status::Warn(detail) => BUILD_LIMIT_ROWS
            .iter()
            .any(|(name, values)| check.name == *name && values.contains(&detail.as_str())),
        _ => false,
    }
}

/// Extra-strict qualification (T2): every `Warn` or `Fail` row is a
/// qualification violation, in any lane — not just the gated rows — except
/// the by-design [`BUILD_LIMIT_ROWS`] values, which no host can clear.
/// `NotApplicable` rows (lanes nobody requested) never violate.
pub fn extra_strict_violations(checks: &[Check]) -> Vec<&Check> {
    checks
        .iter()
        .filter(|c| matches!(c.status, Status::Warn(_) | Status::Fail(_)) && !is_build_limit(c))
        .collect()
}

/// Extra-strict exit code: 0 only when no row violates, 1 otherwise.
pub fn verdict_extra_strict(checks: &[Check]) -> i32 {
    if extra_strict_violations(checks).is_empty() {
        0
    } else {
        1
    }
}

/// Extra-strict render: the standard table plus one trailing line that
/// either names every violating row (refusal) or states explicitly that
/// no qualification violation was found. Row names are static probe
/// labels, never target-controlled bytes, so the refusal line cannot be
/// forged the way a detail could (F-59).
pub fn render_extra_strict(checks: &[Check]) -> String {
    render_extra_strict_with_host(checks, None)
}

fn render_extra_strict_with_host(
    checks: &[Check],
    host: Option<crate::attach::MultiHostVerdict>,
) -> String {
    let mut out = render_with_mode_and_host(checks, true, host);
    let violations = extra_strict_violations(checks);
    let exempt: Vec<&str> = checks
        .iter()
        .filter(|c| is_build_limit(c))
        .map(|c| c.name.as_str())
        .collect();
    if !exempt.is_empty() {
        let _ = writeln!(
            out,
            "extra-strict: not counted (limits of this build, the same on every host): {}",
            exempt.join("; ")
        );
    }
    if violations.is_empty() {
        out.push_str("extra-strict: no qualification violations\n");
    } else {
        let names: Vec<&str> = violations.iter().map(|c| c.name.as_str()).collect();
        let noun = if violations.len() == 1 {
            "violation"
        } else {
            "violations"
        };
        let _ = writeln!(
            out,
            "extra-strict refusal: {} qualification {noun}: {}",
            violations.len(),
            names.join("; ")
        );
    }
    out
}

/// Counter-mode capability footer for `p11scope doctor`: one line naming
/// bpf_loop (helper 181) support. A footer, not a table row: the probed-row
/// contract (pinned count, tier inputs, verdict gates) stays unchanged
/// because this capability gates only counter preparation, never ordinary
/// capture. The old-kernel refusal names the same token the footer carries.
pub(crate) fn counter_modes_footer(verdict: &crate::attach::BpfLoopVerdict) -> String {
    match verdict {
        crate::attach::BpfLoopVerdict::Available => {
            if cfg!(p11scope_counter_objects) {
                "counter modes: available (counts, timestamps, latency; subject to the kernel verifier accepting the counter programs; the kernel provides bpf_loop (helper 181))\n"
                    .to_string()
            } else {
                "counter modes: not enabled in this build (the kernel provides bpf_loop (helper 181))\n"
                    .to_string()
            }
        }
        crate::attach::BpfLoopVerdict::Unavailable(reason) => {
            format!("counter modes: counter-mode-unavailable-on-kernel ({reason})\n")
        }
        crate::attach::BpfLoopVerdict::Unknown(reason) => {
            format!("counter modes: {reason}\n")
        }
    }
}

/// Counter-mode line with load-preflight verdicts (one per mode,
/// `Ok(())` when the object loads and releases). A proven named
/// refusal (the old-kernel token or the memory-limit preflight)
/// replaces the availability sentence, as does any other load failure
/// with its mode and text: only a clean all-modes load keeps an
/// availability sentence.
pub(crate) fn counter_modes_footer_with_preflight(
    verdict: &crate::attach::BpfLoopVerdict,
    preflight: Option<&[(p11scope_ebpf_common::CounterMode, Result<(), String>)]>,
) -> String {
    if let (crate::attach::BpfLoopVerdict::Available, Some(loads)) = (verdict, preflight)
        && cfg!(p11scope_counter_objects)
    {
        if let Some((_, Err(refusal))) = loads.iter().find(|(_, result)| {
            result.as_ref().is_err_and(|s| {
                s.starts_with("counter-mode-") || s.starts_with("counter-memory-limit")
            })
        }) {
            return format!("counter modes: {refusal}\n");
        }
        // A failed load that is not a proven refusal still names its
        // mode and failure: falling back to the "available" sentence here
        // hid a real gate-1 load error behind "subject to the kernel
        // verifier".
        if let Some((mode, Err(failure))) = loads.iter().find(|(_, result)| result.is_err()) {
            return format!("counter modes: {}: {failure}\n", mode.name());
        }
        if loads.iter().all(|(_, result)| result.is_ok()) {
            return "counter modes: available (counts, timestamps, latency; the kernel provides bpf_loop (helper 181); counter objects load on this kernel)\n"
                .to_string();
        }
    }
    counter_modes_footer(verdict)
}

fn counter_modes_for_host(
    host: crate::attach::MultiHostVerdict,
    loop_probe: impl FnOnce() -> crate::attach::BpfLoopVerdict,
    mut object_preflight: impl FnMut(p11scope_ebpf_common::CounterMode) -> Result<(), String>,
) -> String {
    if let Err(refusal) = host {
        return format!("counter modes: {refusal}\n");
    }
    let loop_probe = loop_probe();
    let loads;
    let preflight = if matches!(loop_probe, crate::attach::BpfLoopVerdict::Available)
        && cfg!(p11scope_counter_objects)
    {
        loads = [
            p11scope_ebpf_common::CounterMode::Counts,
            p11scope_ebpf_common::CounterMode::Timestamps,
            p11scope_ebpf_common::CounterMode::Latency,
        ]
        .map(|mode| (mode, object_preflight(mode)));
        Some(loads.as_slice())
    } else {
        None
    };
    counter_modes_footer_with_preflight(&loop_probe, preflight)
}

/// One slow stretch of `p11scope doctor`, announced on an interactive
/// stderr so a 10 s BPF preflight does not read as a hang. Labels are
/// short fixed strings; only the phase varies, never any target detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DoctorPhase {
    Host,
    BpfSelfProbe,
    UretprobeConfinement,
    AttachPreflight,
    InventoryPreflight,
    Target,
    CounterModes,
}

impl DoctorPhase {
    fn label(self) -> &'static str {
        match self {
            Self::Host => "host checks",
            Self::BpfSelfProbe => "BPF self-probe",
            Self::UretprobeConfinement => "uretprobe confinement probe",
            Self::AttachPreflight => "attach preflight",
            Self::InventoryPreflight => "inventory preflight",
            Self::Target => "target checks",
            Self::CounterModes => "counter modes",
        }
    }
}

/// Progress announcements for the multi-second BPF preflights: one short
/// stderr line per check phase on an interactive stderr, silence anywhere
/// else (pipes, files, `--quiet`). Best-effort like every stderr note; a
/// lost line never changes the verdict, the table, or the exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DoctorProgress {
    enabled: bool,
}

impl DoctorProgress {
    /// The live decision: interactive stderr, unless `--quiet` silenced it.
    pub(crate) fn for_stderr() -> Self {
        use std::io::IsTerminal as _;
        Self::for_state(
            std::io::stderr().is_terminal(),
            crate::cli::text_verbosity() == crate::cli::TextVerbosity::Quiet,
        )
    }

    /// The pure seam: enabled only on a terminal outside `--quiet`.
    pub(crate) fn for_state(stderr_is_terminal: bool, quiet: bool) -> Self {
        Self {
            enabled: stderr_is_terminal && !quiet,
        }
    }

    /// The bytes one phase announcement writes, or `None` for silence.
    pub(crate) fn phase_line(self, phase: DoctorPhase) -> Option<String> {
        self.enabled
            .then(|| format!("p11scope: doctor: {}...", phase.label()))
    }

    /// Best-effort announce through the bounded stderr sink: a full or
    /// closed descriptor drops the line, never the verdict.
    pub(crate) fn announce(self, phase: DoctorPhase) {
        if let Some(line) = self.phase_line(phase) {
            let _ = crate::sink::try_stderr_line(&line);
        }
    }
}

/// `p11scope doctor`: probes, prints the table, returns the exit code.
/// With `extra_strict`, any `Warn`/`Fail` row refuses (exit 1) and the
/// render names every violating row; otherwise the default gated verdict
/// applies. Both modes put the matching conclusion before the checks.
///
/// The table is written without `print!`: a reader that went away
/// (`p11scope doctor | head`, EPIPE) must not turn the verdict into a panic
/// (HIGH-4), so a broken pipe still exits with the verdict code.
pub fn run(pid: Option<u32>, cgroup: Option<&Path>, extra_strict: bool) -> Result<i32> {
    let progress = DoctorProgress::for_stderr();
    progress.announce(DoctorPhase::Host);
    let host = crate::attach::require_multi_capable_host();
    let checks = probe_with_host(pid, cgroup, host, progress);
    let verbosity = crate::cli::text_verbosity();
    let (mut text, code) = if extra_strict {
        (
            render_extra_strict_with_host(&checks, Some(host)),
            verdict_extra_strict(&checks),
        )
    } else {
        match verbosity {
            crate::cli::TextVerbosity::Quiet => (render_quiet(&checks), verdict(&checks)),
            crate::cli::TextVerbosity::Concise => (
                render_concise_with_host(&checks, Some(host)),
                verdict(&checks),
            ),
            crate::cli::TextVerbosity::Verbose => {
                (render_with_host(&checks, host), verdict(&checks))
            }
        }
    };
    // The preflight loads each counter object and releases it without
    // attaching; only a proven bpf_loop host can answer, and omitted
    // builds refuse at the probe sentence. Full detail only: the concise
    // and quiet renders stay short.
    if extra_strict || matches!(verbosity, crate::cli::TextVerbosity::Verbose) {
        progress.announce(DoctorPhase::CounterModes);
        text.push_str(&counter_modes_for_host(
            host,
            crate::attach::kernel_bpf_loop_probe,
            crate::attach::counter_banks::counter_object_preflight,
        ));
    }
    write_report(&mut std::io::stdout().lock(), &text)?;
    Ok(code)
}

fn write_report(out: &mut dyn std::io::Write, text: &str) -> Result<()> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(error).context("writing the doctor report to stdout"),
    }
}

#[cfg(test)]
mod tests;
