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
    let hex = content
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .ok_or_else(|| "/proc/self/status: no CapEff line".to_string())?;
    u64::from_str_radix(hex.trim(), 16).map_err(|e| format!("CapEff {hex:?}: {e}"))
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
    let Ok((snapshot, _)) = p11scope_manifest::elf::ElfSnapshot::read_bounded(&file) else {
        return None;
    };
    let interpreter = snapshot.interpreter()?;
    let interpreter = PathBuf::from(std::ffi::OsString::from(
        String::from_utf8_lossy(interpreter).into_owned(),
    ));
    let Ok(loader) = std::fs::File::open(&interpreter) else {
        return Some(unbound);
    };
    let Ok((loader, loader_authoritative)) =
        p11scope_manifest::elf::ElfSnapshot::read_bounded(&loader)
    else {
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
        let (offset, authoritative) =
            p11scope_manifest::elf::symbol_file_offset_bounded(&file, "getpid")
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
            // Found exports are sound positives from real bytes.
            // `read_export_facts` proves small files whole and large
            // files from ranged tables in bounded passes, so `Ok` is
            // always a complete proof: empty skips a non-provider,
            // non-empty counts one. Only `Err` is unreadable (doubt) —
            // a large provider is never refused for its size.
            let (_, exports, _) = p11scope_manifest::elf::read_export_facts(&file, &wanted)
                .map_err(|_| "executable identity unreadable")?;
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
mod tests {
    /// Exit-1 derivation: a report-write failure (anything but a gone
    /// reader) fails the command even though every lane passed — the
    /// help line must name report writing beside lane verdicts.
    #[test]
    fn doctor_report_write_failure_fails_the_command() {
        struct FailingWriter;
        impl std::io::Write for FailingWriter {
            fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("injected report-write failure"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let error = write_report(&mut FailingWriter, "Doctor: ok\n").unwrap_err();
        assert!(
            format!("{error:#}").contains("writing the doctor report to stdout"),
            "{error:#}"
        );
        assert!(
            format!("{error:#}").contains("injected report-write failure"),
            "{error:#}"
        );
    }

    /// The gone-reader twin: EPIPE keeps the verdict (HIGH-4), only a
    /// real write failure fails.
    #[test]
    fn doctor_report_broken_pipe_keeps_the_verdict() {
        struct ClosedReader;
        impl std::io::Write for ClosedReader {
            fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "reader went away",
                ))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        write_report(&mut ClosedReader, "Doctor: ok\n").expect("a closed reader keeps the verdict");
    }

    #[test]
    fn correction1_failed_setup_never_invokes_active_seccomp_probe() {
        let mut active_calls = 0;
        let mut multi_calls = 0;
        let checks = bpf_checks_with_seccomp::<()>(
            Err(std::io::Error::from_raw_os_error(libc::EPERM).into()),
            |_| panic!("diagnostic after failed setup"),
            || {
                active_calls += 1;
                Check {
                    name: "uretprobe vs seccomp".into(),
                    status: Status::Ok("unexpected active probe".into()),
                }
            },
            || {
                multi_calls += 1;
                Check {
                    name: "uprobe-multi attach (own libc)".into(),
                    status: Status::Ok("unexpected active probe".into()),
                }
            },
        );
        assert_eq!(active_calls, 0);
        assert_eq!(multi_calls, 1);
        assert_eq!(verdict(&checks), 1);
        let seccomp = checks
            .iter()
            .find(|check| check.name == "uretprobe vs seccomp")
            .unwrap();
        assert!(matches!(seccomp.status, Status::NotApplicable(_)));
        assert!(status_detail(&seccomp.status).contains("shared capture setup refused"));
        let multi = checks.last().unwrap();
        assert_eq!(multi.name, "uprobe-multi attach (own libc)");
        assert!(matches!(multi.status, Status::Ok(_)));
    }

    #[test]
    fn correction1_successful_setup_preserves_active_seccomp_result() {
        for diagnostic_ok in [true, false] {
            let mut active_calls = 0;
            let mut multi_calls = 0;
            let checks = bpf_checks_with_seccomp(
                Ok(()),
                |_| {
                    if diagnostic_ok {
                        Ok(())
                    } else {
                        Err("diagnostic failed".into())
                    }
                },
                || {
                    active_calls += 1;
                    Check {
                        name: "uretprobe vs seccomp".into(),
                        status: Status::Warn("controlled hazard result".into()),
                    }
                },
                || {
                    multi_calls += 1;
                    Check {
                        name: "uprobe-multi attach (own libc)".into(),
                        status: Status::Ok("controlled multi result".into()),
                    }
                },
            );
            assert_eq!(active_calls, 1);
            assert_eq!(multi_calls, 1);
            let seccomp = checks
                .iter()
                .find(|check| check.name == "uretprobe vs seccomp")
                .unwrap();
            assert_eq!(
                seccomp.status,
                Status::Warn("controlled hazard result".into())
            );
            assert_eq!(
                checks.last().unwrap().status,
                Status::Ok("controlled multi result".into())
            );
            assert_eq!(verdict(&checks), i32::from(!diagnostic_ok));
        }
    }

    #[test]
    fn required_multi_row_preserves_typed_refusals_and_limited_positive() {
        use crate::attach::{MultiCapableHost, MultiHostRefusal, MultiHostStage};
        let check = uprobe_multi_check(Ok(MultiCapableHost::for_test()));
        let Status::Ok(detail) = check.status else {
            panic!("positive fact must be reported")
        };
        assert!(detail.contains("self-link attached and detached"));
        assert!(detail.contains("delivery unmeasured"));
        for (stage, errno) in [
            (MultiHostStage::ProgramLoad, libc::EACCES),
            (MultiHostStage::SelfLink, libc::EPERM),
            (MultiHostStage::SelfLink, libc::EOPNOTSUPP),
            (MultiHostStage::SelfLink, libc::EINVAL),
        ] {
            let refusal = MultiHostRefusal::for_test(stage, Some(errno));
            let check = uprobe_multi_check(Err(refusal));
            assert_eq!(check.status, Status::Fail(refusal.to_string()));
            assert_eq!(verdict(&[check]), 1);
        }
    }

    #[test]
    fn counter_footer_requires_host_before_helper_or_mode_preflights() {
        use crate::attach::{BpfLoopVerdict, MultiCapableHost, MultiHostRefusal, MultiHostStage};
        for errno in [libc::EOPNOTSUPP, libc::EPERM, libc::EINVAL] {
            let refusal = MultiHostRefusal::for_test(MultiHostStage::SelfLink, Some(errno));
            let line = counter_modes_for_host(
                Err(refusal),
                || panic!("helper probe after refused host"),
                |_| panic!("counter object load after refused host"),
            );
            assert_eq!(line, format!("counter modes: {refusal}\n"));
        }
        let line = counter_modes_for_host(
            Ok(MultiCapableHost::for_test()),
            || BpfLoopVerdict::Unavailable("helper control refused".into()),
            |_| panic!("mode preflight without its helper"),
        );
        assert!(line.contains("counter-mode-unavailable-on-kernel"));
        assert!(!line.contains("uprobe-multi-required"));
    }

    /// Twin of `doctor_runs_capture_loads_unless_the_kernel_itself_lacks_multi`:
    /// a probe shape that proves the kernel itself lacks Multi (the
    /// observed 6.1 scratch-link refusal, an explicit unsupported answer,
    /// or a load refusal for the unknown attach type) skips every
    /// capture-object load with the named token, keeps the same rows,
    /// and never reads as ready.
    #[test]
    fn doctor_skips_capture_loads_on_known_premulti_shapes_and_stays_not_ready() {
        use crate::attach::{MultiHostRefusal, MultiHostStage};
        for (stage, errno, errno_name, cause) in [
            (
                MultiHostStage::SelfLink,
                Some(libc::EINVAL),
                Some("Invalid argument"),
                "unproven",
            ),
            (
                MultiHostStage::ProgramLoad,
                Some(libc::EINVAL),
                Some("Invalid argument"),
                "unproven",
            ),
            (
                MultiHostStage::ProgramLoad,
                Some(libc::EOPNOTSUPP),
                Some("Operation not supported"),
                "unavailable",
            ),
            (
                MultiHostStage::SelfLink,
                Some(libc::EOPNOTSUPP),
                Some("Operation not supported"),
                "unavailable",
            ),
        ] {
            let refusal = MultiHostRefusal::for_test(stage, errno);
            assert!(refusal.is_premulti_kernel(), "{refusal}");
            assert!(!capture_loads_assessed(Err(refusal)), "{refusal}");
            let multi_detail = expected_multi_detail(stage, errno_name, cause);
            let bpf = premulti_bpf_checks(Err(refusal));
            let healthy = bpf_checks_with_seccomp(
                Ok(()),
                |_| Ok(()),
                || not_applicable("uretprobe vs seccomp", "controlled"),
                || uprobe_multi_check(Err(refusal)),
            );
            let names = |rows: &[Check]| rows.iter().map(|c| c.name.clone()).collect::<Vec<_>>();
            assert_eq!(
                names(&bpf),
                names(&healthy),
                "same rows as the loading path"
            );
            let preflight = premulti_preflight_checks(
                true,
                journal_pair_check(crate::attach::JournalPairPreflight::Available),
            );
            assert_eq!(
                names(&preflight),
                [
                    "host program preflight",
                    INVENTORY_PREFLIGHT_ROW,
                    JOURNAL_PAIR_ROW,
                    "lifecycle preflight",
                    "scope preflight",
                ]
            );
            for check in bpf.iter().chain(&preflight) {
                match check.name.as_str() {
                    UPROBE_MULTI_ROW => {
                        assert_eq!(check.status, Status::Fail(multi_detail.clone()));
                    }
                    JOURNAL_PAIR_ROW => {
                        assert_eq!(check.status, Status::Ok("available".into()));
                    }
                    _ => {
                        let Status::NotApplicable(detail) = &check.status else {
                            panic!("{} must be skipped: {:?}", check.name, check.status)
                        };
                        assert!(
                            detail.contains("loads capture programs, which need uprobe-multi"),
                            "{detail}"
                        );
                        assert!(!detail.contains("uprobe-multi-required"), "{detail}");
                    }
                }
            }
            let unscoped = premulti_preflight_checks(
                false,
                journal_pair_check(crate::attach::JournalPairPreflight::Available),
            );
            assert_eq!(
                unscoped.last().unwrap().status,
                Status::NotApplicable("no requested scope".into())
            );
            let mut checks = vec![Check {
                name: "kernel release".into(),
                status: Status::Ok("6.1.188".into()),
            }];
            checks.extend(bpf);
            checks.extend(preflight);
            assert_eq!(verdict(&checks), 1, "{refusal}");
            assert_eq!(capability_tier(&checks).tier, CapabilityTier::T0);
            // The typed render names a Multi host, in both modes; the
            // untyped render of the same rows must not invent that claim
            // from the row text alone.
            let text = render_with_host(&checks, Err(refusal));
            assert_eq!(
                text.lines().next(),
                Some("Doctor: requested lane unavailable."),
                "{text}"
            );
            assert!(
                verdict_line(&checks).contains("capture unavailable"),
                "{text}"
            );
            let next = text
                .lines()
                .find(|line| line.starts_with("Next: "))
                .unwrap();
            assert_eq!(next, format!("Next: {PREMULTI_KERNEL_NEXT}."), "{text}");
            let strict = render_extra_strict_with_host(&checks, Some(Err(refusal)));
            let next = strict
                .lines()
                .find(|line| line.starts_with("Next: "))
                .unwrap();
            assert_eq!(next, format!("Next: {PREMULTI_KERNEL_NEXT}."), "{strict}");
            let untyped = render(&checks);
            assert!(
                !untyped.contains("Linux 6.6"),
                "untyped render must not claim a kernel age: {untyped}"
            );
        }
    }

    /// The exact Multi-row detail for one probe shape: the plain
    /// one-line refusal for its cause, with the errno name spelled out
    /// (independent of the libc rendering the producer uses).
    fn expected_multi_detail(
        stage: crate::attach::MultiHostStage,
        errno_name: Option<&str>,
        cause: &str,
    ) -> String {
        use crate::attach::MultiHostStage;
        let operation = match stage {
            MultiHostStage::Anchor => "prepare p11scope's self-probe",
            MultiHostStage::ProgramLoad => "load p11scope's BPF programs",
            MultiHostStage::SelfLink => "attach p11scope's probes",
        };
        let doing = match stage {
            MultiHostStage::Anchor => "preparing p11scope's self-probe",
            MultiHostStage::ProgramLoad => "loading p11scope's BPF programs",
            MultiHostStage::SelfLink => "attaching p11scope's probes",
        };
        let reason = errno_name
            .map(|name| format!(" ({name})"))
            .unwrap_or_default();
        let scan = "use 'p11scope inventory --capture scan' or 'p11scope inspect --pid N' \
            for a scan without capture.";
        match cause {
            // The denied wording reads the runner's own mask and user
            // namespace, exactly like the producer's `Display` it mirrors.
            "denied" => crate::attach::denied_line(
                operation,
                &reason,
                crate::caps::read_effective().unwrap_or(0),
                &crate::caps::current_binary(),
                crate::userns::in_init_user_ns(),
            ),
            "unavailable" => format!(
                "live capture unavailable: {doing} is not supported on this host{reason}; \
                 run 'p11scope doctor' for host readiness, or {scan}"
            ),
            _ => format!(
                "live capture did not start: {doing} failed{reason}; run 'p11scope doctor' \
                 for host readiness, or {scan}"
            ),
        }
    }

    /// The Next step for a Multi row that carries no kernel-age claim.
    const GENERIC_MULTI_NEXT: &str = "review uprobe-multi attach (own libc) in the checks below before retrying qualification or capture";
    /// The Next step for a Multi row whose errno names a permission failure.
    const UNCLASSIFIED_DENIAL_NEXT: &str = "denial cause is unclassified; inspect the failed operation and launcher policy before changing privileges";
    /// The Next step for the same failure without privilege: escalate first.
    const RUN_AS_ROOT_NEXT: &str = "run as root: sudo p11scope doctor";
    /// The Next step for a probe refusal that proves a pre-Multi kernel.
    const PREMULTI_KERNEL_NEXT: &str = "use a host with uprobe-multi (normally Linux 6.6+) for live capture; p11scope inspect --pid <PID> works here without live capture";

    /// Twin of the skip test: permission, resource and ENOSYS probe states
    /// (at any stage) run the capture-object loads as before, and the Next
    /// step for the Multi row never claims a newer kernel.
    #[test]
    fn doctor_runs_capture_loads_unless_the_kernel_itself_lacks_multi() {
        use crate::attach::{MultiCapableHost, MultiHostRefusal, MultiHostStage};
        assert!(capture_loads_assessed(Ok(MultiCapableHost::for_test())));
        for (stage, errno, errno_name, cause, next) in [
            (
                MultiHostStage::ProgramLoad,
                Some(libc::EACCES),
                Some("Permission denied"),
                "unproven",
                GENERIC_MULTI_NEXT,
            ),
            (
                MultiHostStage::Anchor,
                Some(libc::EPERM),
                Some("Operation not permitted"),
                "unproven",
                RUN_AS_ROOT_NEXT,
            ),
            (
                MultiHostStage::Anchor,
                Some(libc::EACCES),
                Some("Permission denied"),
                "unproven",
                GENERIC_MULTI_NEXT,
            ),
            (
                MultiHostStage::ProgramLoad,
                Some(libc::EPERM),
                Some("Operation not permitted"),
                "denied",
                RUN_AS_ROOT_NEXT,
            ),
            (
                MultiHostStage::SelfLink,
                Some(libc::EPERM),
                Some("Operation not permitted"),
                "denied",
                RUN_AS_ROOT_NEXT,
            ),
            (
                MultiHostStage::SelfLink,
                Some(libc::EACCES),
                Some("Permission denied"),
                "denied",
                GENERIC_MULTI_NEXT,
            ),
            (
                MultiHostStage::SelfLink,
                Some(libc::EMFILE),
                Some("Too many open files"),
                "unproven",
                GENERIC_MULTI_NEXT,
            ),
            (
                MultiHostStage::ProgramLoad,
                Some(libc::ENOMEM),
                Some("Cannot allocate memory"),
                "unproven",
                GENERIC_MULTI_NEXT,
            ),
            (
                MultiHostStage::ProgramLoad,
                Some(libc::ENOSYS),
                Some("Function not implemented"),
                "unavailable",
                "use a host with the required BPF/uprobe support; check the failed feature below",
            ),
            (
                MultiHostStage::SelfLink,
                Some(libc::ENOSYS),
                Some("Function not implemented"),
                "unavailable",
                "use a host with the required BPF/uprobe support; check the failed feature below",
            ),
            (
                MultiHostStage::Anchor,
                None,
                None,
                "unproven",
                GENERIC_MULTI_NEXT,
            ),
        ] {
            let refusal = MultiHostRefusal::for_test(stage, errno);
            assert!(!refusal.is_premulti_kernel(), "{refusal}");
            assert!(capture_loads_assessed(Err(refusal)), "{refusal}");
            let multi = uprobe_multi_check(Err(refusal));
            assert_eq!(multi.name, UPROBE_MULTI_ROW);
            assert_eq!(
                multi.status,
                Status::Fail(expected_multi_detail(stage, errno_name, cause)),
                "{refusal}"
            );
            // Privilege is explicit, never read from the test runner's
            // own uid: the same assertions hold as root and as a user.
            assert_eq!(
                next_step_with_host(&multi, Some(Err(refusal)), false, false),
                next,
                "{refusal}"
            );
            let privileged_next = if next == RUN_AS_ROOT_NEXT {
                UNCLASSIFIED_DENIAL_NEXT
            } else {
                next
            };
            assert_eq!(
                next_step_with_host(&multi, Some(Err(refusal)), true, false),
                privileged_next,
                "{refusal}"
            );
            assert!(
                !next_step_for(&multi, process_is_privileged(), false).contains("Linux 6.6"),
                "untyped Next must not claim a kernel age: {refusal}"
            );
        }
    }

    #[test]
    fn multi_host_refusal_gates_live_tier_and_exit_without_a_version_gate() {
        let mut checks = vec![
            Check {
                name: "kernel release".into(),
                status: Status::Warn("5.14 with a working backport".into()),
            },
            Check {
                name: "BPF map create".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: UPROBE_ATTACH_SELF_ROW.into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "host program preflight".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "target readability".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "lifecycle preflight".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "scope preflight".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "uprobe-multi attach (own libc)".into(),
                status: Status::Ok("self-link only".into()),
            },
        ];
        assert_eq!(capability_tier(&checks).tier, CapabilityTier::T4);
        assert_eq!(verdict(&checks), 0);
        for reason in [
            "unavailable",
            "permission or policy denied",
            "unproven probe",
        ] {
            checks.last_mut().unwrap().status =
                Status::Fail(format!("uprobe-multi-required: {reason}"));
            assert_eq!(verdict(&checks), 1, "{reason}");
            assert_eq!(
                capability_tier(&checks).tier,
                CapabilityTier::T0,
                "{reason}"
            );
            assert!(verdict_line(&checks).contains("capture unavailable"));
        }
    }

    #[test]
    fn correction1_wrapped_ordinary_errors_preserve_named_stage_and_errno() {
        for (stage, outer, errno, expected) in [
            (
                "freezing THREAD_OWNER",
                "preparing required image identity and thread ownership",
                libc::EPERM,
                "Operation not permitted",
            ),
            (
                "loading required vmlinux BTF for typed task_newtask",
                "capture setup",
                libc::ENOENT,
                "No such file or directory",
            ),
        ] {
            let error = anyhow::Error::from(std::io::Error::from_raw_os_error(errno))
                .context(stage)
                .context(outer);
            let checks = bpf_checks_with::<()>(Err(error), |_| panic!("diagnostic after failure"));
            let detail = status_detail(&checks[0].status);
            assert!(detail.contains(stage), "{detail}");
            assert!(detail.contains(outer), "{detail}");
            assert!(detail.contains(expected), "{detail}");
            assert_eq!(verdict(&checks), 1);
        }
    }

    #[test]
    fn correction1_wrapped_verifier_errors_preserve_program_and_bound_output() {
        let error = anyhow::Error::new(ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new(format!("denied\u{1b}[2J{}", "é".repeat(4096))),
        })
        .context("loading required typed task_newtask")
        .context("capture\npreflight");
        let checks =
            bpf_checks_with::<()>(Err(error), |_| panic!("diagnostic after verifier failure"));
        let detail = status_detail(&checks[0].status);
        assert!(
            detail.contains("loading required typed task_newtask"),
            "{detail}"
        );
        assert!(detail.contains(r"capture\npreflight"), "{detail}");
        assert!(detail.contains(r"verifier: denied\u{1b}[2J"));
        assert!(!detail.contains('\u{1b}') && !detail.contains('\n'));
        assert!(detail.len() <= 512 + 2 + 4096);
        assert!(detail.contains(" [middle omitted] "));
        assert!(detail.ends_with('é'));
        assert!(!detail.contains('\u{fffd}'));
        assert_eq!(verdict(&checks), 1);
    }

    #[test]
    fn correction1_long_context_is_utf8_safe_escaped_and_bounded() {
        let error = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EPERM))
            .context(format!("loading\n{}", "é".repeat(4096)));
        let detail = format_preflight_error(error.as_ref());
        assert!(detail.starts_with(r"loading\n"));
        assert!(detail.len() <= 512 + 2 + 512);
        assert!(detail.contains("Operation not permitted"));
        assert!(!detail.contains('\u{fffd}') && !detail.contains('\n'));
    }
    #[test]
    fn loader_missing_capability_stays_distinct_and_skips_diagnostic_attachment() {
        let checks = bpf_checks_with::<()>(
            Err(std::io::Error::from_raw_os_error(libc::EPERM).into()),
            |_| panic!("diagnostic link attempted after failed setup"),
        );
        assert!(matches!(checks[0].status, Status::Fail(_)));
        assert_eq!(verdict(&checks), 1);
        assert!(status_detail(&checks[0].status).contains("Operation not permitted"));
        assert!(!status_detail(&checks[0].status).contains("development build"));
    }

    #[test]
    fn loader_success_and_diagnostic_failure_are_reported_from_shared_setup() {
        let mut called = false;
        let checks = bpf_checks_with(Ok(7), |state| {
            assert_eq!(*state, 7);
            called = true;
            Err("diagnostic detach failure".into())
        });
        assert!(called);
        assert!(matches!(checks[0].status, Status::Ok(_)));
        assert_eq!(
            checks[1].status,
            Status::Fail("diagnostic detach failure".into())
        );
        assert_eq!(verdict(&checks), 1);
        let checks = bpf_checks_with(Ok(()), |_| Ok(()));
        assert!(
            checks
                .iter()
                .all(|check| matches!(check.status, Status::Ok(_)))
        );
        assert_eq!(verdict(&checks), 0);
    }

    /// F-09: the tier classifier must read the row `bpf_checks_with`
    /// actually emits. The producer said `(own libc)` while the
    /// classifier looked up `(self)`, so every real run with a working
    /// attach classified T0 offline while unit tests with hand-built
    /// `(self)` rows passed. This feeds the real rows into the real
    /// classifier — and pins the user-facing row name literally, so a
    /// shared constant cannot drift both ends together.
    #[test]
    fn tier_classification_reads_the_row_bpf_checks_actually_emits() {
        let mut checks = bpf_checks_with(Ok(()), |_| Ok(()));
        assert_eq!(checks[1].name, "uprobe attach (self)");
        checks.push(Check {
            name: "host program preflight".into(),
            status: Status::Ok("available".into()),
        });
        checks.push(Check {
            name: "uprobe-multi attach (own libc)".into(),
            status: Status::Ok("self-link proven".into()),
        });
        // Host attach works, target unassessed: T1, not T0 offline.
        assert_eq!(capability_tier(&checks).tier, CapabilityTier::T1);

        // The other direction: a failed diagnostic still classifies T0.
        let mut failed = bpf_checks_with(Ok(()), |_| Err("EACCES".into()));
        failed.push(Check {
            name: "host program preflight".into(),
            status: Status::Ok("available".into()),
        });
        assert_eq!(capability_tier(&failed).tier, CapabilityTier::T0);
    }
    use super::*;

    #[test]
    fn render_pads_names_and_shows_every_status_kind() {
        let checks = vec![
            Check {
                name: "kernel release".into(),
                status: Status::Ok("7.0.0 (floor 5.15)".into()),
            },
            Check {
                name: "kernel.perf_event_paranoid".into(),
                status: Status::Warn("4 - uprobes need CAP_SYS_ADMIN".into()),
            },
            Check {
                name: "uprobe attach".into(),
                status: Status::Fail("EACCES".into()),
            },
            Check {
                name: "/proc/<pid>/mem".into(),
                status: Status::NotApplicable("no --pid".into()),
            },
        ];
        let out = render(&checks);
        assert!(out.contains("kernel release"), "{out}");
        assert!(out.contains("ok"), "{out}");
        assert!(out.contains("warn"), "{out}");
        assert!(out.contains("FAIL"), "{out}");
        assert!(out.contains("n/a"), "{out}");
        // Verdict line is always last and always present.
        assert!(out.lines().last().unwrap().starts_with("verdict:"), "{out}");
    }

    #[test]
    fn static_maps_without_libc_yield_no_anchor_while_dynamic_maps_do() {
        let dynamic = "7f0000000000-7f0000001000 r-xp 00000000 00:20 11 /lib64/libc.so.6\n\
                       7f0000001000-7f0000002000 r--p 00001000 00:20 11 /lib64/libc.so.6\n";
        assert_eq!(
            libc_path_in_maps(dynamic.as_bytes()),
            Some(PathBuf::from("/lib64/libc.so.6"))
        );
        // A statically linked observer maps no libc at all — that selects the
        // own-text fallback, never a failure.
        let static_maps = "555555554000-555555555000 r-xp 00000000 00:20 12 /usr/bin/tool\n\
                           7ffffffff000-7ffffffff010 r--p 00000000 00:00 0 [vdso]\n";
        assert_eq!(libc_path_in_maps(static_maps.as_bytes()), None);
        // A non-executable libc mapping alone is not an anchor either.
        let no_x = "7f0000001000-7f0000002000 r--p 00001000 00:20 11 /lib64/libc.so.6\n";
        assert_eq!(libc_path_in_maps(no_x.as_bytes()), None);
    }

    #[test]
    fn static_anchor_uses_the_self_exe_link_not_the_install_path() {
        // The shipped static binary may be installed execute-only (751/711):
        // opening its resolved install path then fails EACCES without
        // CAP_DAC_READ_SEARCH — and /proc/self/exe opens no better, since
        // the kernel checks the underlying file. The static anchor must
        // derive its offset from its own mappings and attach through the
        // magic link, opening no install path at all. Live miss-DAC cells
        // cover the real EACCES; the body pin below keeps the open out of
        // CI-green code.
        let maps = std::fs::read("/proc/self/maps").expect("own maps");
        let address = self_probe_anchor as *const () as usize as u64;
        let anchor = static_probe_anchor(&maps, address);
        assert!(
            anchor.is_ok(),
            "static anchor must resolve through the self-exe link: {anchor:?}"
        );
        let anchor = anchor.unwrap();
        assert_eq!(anchor.0, PathBuf::from("/proc/self/exe"));
        let entries = p11scope_manifest::maps::parse_maps(&maps).expect("parse own maps");
        let expected = entries
            .into_iter()
            .find_map(|entry| {
                (entry.permissions[2] == b'x' && (entry.start..entry.end).contains(&address))
                    .then(|| entry.file_offset + (address - entry.start))
            })
            .expect("own text mapping");
        assert_ne!(expected, 0, "offset pin would be vacuous");
        assert_eq!(anchor.1, expected);
    }

    #[test]
    fn static_anchor_body_opens_no_install_path() {
        fn body<'a>(source: &'a str, signature: &str) -> &'a str {
            source
                .split_once(signature)
                .unwrap()
                .1
                .split_once("\n}")
                .unwrap()
                .0
        }
        // The EACCES guard the unit suite can still give: the helper takes
        // its offset from the passed mappings, so any install-path open in
        // its body is the execute-only regression back again.
        fn contract(text: &str) -> bool {
            !text.contains("File::open")
                && !text.contains("read_link")
                && !text.contains("std::fs::open")
        }
        let source = include_str!("doctor.rs");
        let text = body(source, "fn static_probe_anchor(maps: &[u8], address: u64)");
        assert!(contract(text), "static anchor must open no path: {text}");
        // The pin is non-vacuous: the pre-fix open fails it.
        let mutant = format!(
            "{text}\n    let exe = std::fs::read_link(\"/proc/self/exe\")?;\n    let _ = std::fs::File::open(&exe)?;\n"
        );
        assert!(
            !contract(&mutant),
            "pin must catch an open-reintroducing mutant"
        );
    }

    #[test]
    fn static_anchor_offset_comes_from_the_containing_executable_mapping() {
        // One executable mapping at a known range/offset, a non-executable
        // decoy, and a second executable mapping not containing the address.
        let fixture = "00400000-00401000 r--p 00000000 00:20 12 /usr/bin/tool\n\
                       00401000-00402000 r-xp 00001000 00:20 12 /usr/bin/tool\n\
                       7f0000000000-7f0000001000 r-xp 00000000 00:20 11 /lib64/libc.so.6\n";
        let address = 0x0040_1234;
        let anchor = static_probe_anchor(fixture.as_bytes(), address).expect("containing mapping");
        assert_eq!(anchor.0, PathBuf::from("/proc/self/exe"));
        assert_eq!(anchor.1, 0x1000 + 0x234);
        // No containing executable mapping: the failure twin.
        let error = static_probe_anchor(fixture.as_bytes(), 0x0060_0000).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no executable mapping contains the self-probe anchor"),
            "{error:?}"
        );
        // The non-executable decoy alone cannot anchor either.
        let no_x = "00400000-00401000 r--p 00000000 00:20 12 /usr/bin/tool\n";
        assert!(static_probe_anchor(no_x.as_bytes(), 0x0040_0500).is_err());
    }

    #[test]
    fn a_failed_capture_probe_is_a_nonzero_exit_but_warnings_are_not() {
        let ok = vec![Check {
            name: "uprobe attach".into(),
            status: Status::Ok("attached and detached".into()),
        }];
        assert_eq!(verdict(&ok), 0);
        let warn = vec![Check {
            name: "kernel.yama.ptrace_scope".into(),
            status: Status::Warn("1".into()),
        }];
        assert_eq!(verdict(&warn), 0, "a warning is not an unavailable lane");
        let fail = vec![Check {
            name: "BPF map create".into(),
            status: Status::Fail("EPERM".into()),
        }];
        assert_eq!(verdict(&fail), 1);

        let target = vec![Check {
            name: "target readability".into(),
            status: Status::Fail("provider identity unavailable".into()),
        }];
        assert_eq!(verdict(&target), 1);
        assert_eq!(
            verdict_line(&target),
            "verdict: capture available; target unavailable (provider identity unavailable)"
        );
    }

    #[test]
    fn a_backported_kernel_below_the_floor_is_not_forced_offline() {
        // A synthetic working Multi backport qualifies independently of its
        // low release label; this is not a claim about a stock old kernel.
        let row = |name: &str, status: Status| Check {
            name: name.to_string(),
            status,
        };
        let checks = vec![
            row(
                "kernel release",
                Status::Ok("5.14.0 with a working Multi backport; informational".into()),
            ),
            row("BPF map create", Status::Ok("created".into())),
            row(
                "uprobe attach (self)",
                Status::Ok("attached and detached".into()),
            ),
            row("host program preflight", Status::Ok("available".into())),
            row(
                "uprobe-multi attach (own libc)",
                Status::Ok("self-link proven".into()),
            ),
            row("lifecycle preflight", Status::Ok("available".into())),
            row("scope preflight", Status::NotApplicable("no scope".into())),
        ];
        assert_ne!(
            capability_tier(&checks).tier,
            CapabilityTier::T0,
            "a warning about the version string must not override three probes that succeeded"
        );

        // The other direction: a kernel that actually cannot attach is still
        // T0, so this is not "stop checking".
        let mut broken = checks;
        broken[2].status = Status::Fail("unknown func bpf_get_attach_cookie#174".into());
        assert_eq!(capability_tier(&broken).tier, CapabilityTier::T0);
    }

    #[test]
    fn capability_tier_is_monotonic_without_lease_authority() {
        let expected =
            |host_attach: bool, target_readable: Option<bool>, lifecycle: bool, scope: bool| {
                if !host_attach {
                    CapabilityTier::T0
                } else if target_readable != Some(true) {
                    CapabilityTier::T1
                } else if !lifecycle {
                    CapabilityTier::T2
                } else if !scope {
                    CapabilityTier::T3
                } else {
                    CapabilityTier::T4
                }
            };
        for host_attach in [false, true] {
            for target_readable in [None, Some(false), Some(true)] {
                for lifecycle in [false, true] {
                    for scope in [false, true] {
                        // Deliberately exhaustive: classifier authority is only
                        // H/R/L/S, with no lease, trust, uid, or root predicate.
                        let input = CapabilityTierInput {
                            host_attach,
                            target_readable,
                            lifecycle,
                            scope,
                        };
                        let result = classify_capability_tier(input);
                        assert_eq!(
                            result.tier,
                            expected(host_attach, target_readable, lifecycle, scope),
                            "{input:?}"
                        );
                        assert_eq!(result.target_assessed, target_readable.is_some());
                    }
                }
            }
        }

        let mask = (1u64 << 2) | (1u64 << 19) | (1u64 << 39);
        assert_eq!(
            decode_caps(mask),
            vec!["CAP_BPF", "CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE"]
        );
        assert!(CAP_BITS.contains(&(2, "CAP_DAC_READ_SEARCH")));
        assert!(!CAP_BITS.iter().any(|(_, name)| *name == "CAP_SYS_RESOURCE"));
        assert!(decode_caps(0).is_empty());
        // A bit outside the named set must not appear.
        assert!(decode_caps(1u64 << 12).is_empty());

        for (tier, label) in [
            (CapabilityTier::T0, "T0 offline"),
            (CapabilityTier::T1, "T1 host attach"),
            (CapabilityTier::T2, "T2 target readable"),
            (CapabilityTier::T3, "T3 lifecycle"),
            (CapabilityTier::T4, "T4 current full"),
        ] {
            for (target_assessed, assessment) in [(false, "unassessed"), (true, "assessed")] {
                assert_eq!(
                    capability_tier_line(CapabilityTierResult {
                        tier,
                        target_assessed,
                    }),
                    format!("capability tier: {label} (target {assessment})")
                );
            }
        }

        let mut operational = vec![
            Check {
                name: "uprobe-multi attach (own libc)".into(),
                status: Status::Ok("self-link proven".into()),
            },
            Check {
                name: "kernel release".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "BPF map create".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "uprobe attach (self)".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "host program preflight".into(),
                status: Status::Ok("available".into()),
            },
            Check {
                name: "target readability".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "lifecycle preflight".into(),
                status: Status::Ok("available".into()),
            },
            Check {
                name: "scope preflight".into(),
                status: Status::Warn("unavailable".into()),
            },
        ];
        assert_eq!(capability_tier(&operational).tier, CapabilityTier::T3);
        assert_eq!(
            render(&operational)
                .lines()
                .find(|line| line.starts_with("capability tier:")),
            Some("capability tier: T3 lifecycle (target assessed)")
        );
        operational.last_mut().unwrap().status = Status::Ok("available".into());
        assert_eq!(capability_tier(&operational).tier, CapabilityTier::T4);
        assert_eq!(
            render(&operational)
                .lines()
                .find(|line| line.starts_with("capability tier:")),
            Some("capability tier: T4 current full (target assessed)")
        );
    }

    #[test]
    fn host_lifecycle_survives_requested_scope_failure() {
        let checks = vec![
            Check {
                name: "uprobe-multi attach (own libc)".into(),
                status: Status::Ok("self-link proven".into()),
            },
            Check {
                name: "kernel release".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "BPF map create".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "uprobe attach (self)".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "host program preflight".into(),
                status: Status::Ok("available".into()),
            },
            Check {
                name: "target readability".into(),
                status: Status::Ok(String::new()),
            },
            Check {
                name: "lifecycle preflight".into(),
                status: Status::Ok("available".into()),
            },
            Check {
                name: "scope preflight".into(),
                status: Status::Warn("unavailable".into()),
            },
        ];
        assert_eq!(capability_tier(&checks).tier, CapabilityTier::T3);
    }

    #[test]
    fn eperm_origin_requires_independent_evidence() {
        let evidence =
            |seccomp_mode, controlled_seccomp_denial, missing_required_capability| EpermEvidence {
                errno: Some(libc::EPERM),
                seccomp_mode,
                controlled_seccomp_denial,
                missing_required_capability,
            };
        assert_eq!(
            classify_eperm_origin(evidence(None, false, false)),
            EpermOrigin::Unknown
        );
        assert_eq!(
            classify_eperm_origin(evidence(Some(2), false, false)),
            EpermOrigin::Unknown,
            "seccomp mode alone is diagnostic context, not causal proof"
        );
        assert_eq!(
            classify_eperm_origin(evidence(Some(2), true, false)),
            EpermOrigin::Seccomp
        );
        assert_eq!(
            classify_eperm_origin(evidence(None, false, true)),
            EpermOrigin::Capability
        );
        assert_eq!(
            classify_eperm_origin(evidence(Some(2), true, true)),
            EpermOrigin::Unknown,
            "conflicting independent facts must not guess a cause"
        );

        let denied = std::io::Error::from_raw_os_error(libc::EPERM);
        let rendered = |mode, controlled, capability| {
            format_operation_error_with(&denied, mode, controlled, capability)
        };
        assert!(!rendered(None, false, false).contains("origin:"));
        assert!(
            !rendered(Some(2), false, false).contains("origin:"),
            "seccomp mode alone must not reach the production label"
        );
        assert!(rendered(None, false, true).contains("missing required capability"));
        assert!(
            !format_operation_error(&denied).contains("origin:"),
            "production callers must not infer an EPERM origin from CapEff"
        );
        assert!(rendered(Some(2), true, false).contains("controlled seccomp denial"));
        let non_eperm = format_operation_error_with(
            &std::io::Error::from_raw_os_error(libc::EIO),
            Some(2),
            true,
            false,
        );
        assert!(non_eperm.contains("Input/output error"), "{non_eperm}");
        assert!(
            !non_eperm.contains("origin:"),
            "non-EPERM errors remain useful without a causal label"
        );
    }

    #[test]
    fn verifier_diagnostics_are_bounded() {
        let only_verifier_text: fn(&str) -> String = bounded_verifier_diagnostic;
        assert_eq!(
            only_verifier_text(""),
            "verifier rejected the embedded program"
        );
        let escaped = only_verifier_text("verifier\u{1b}[2J\rdenied");
        assert_eq!(escaped, r"verifier: verifier\u{1b}[2J\rdenied");

        let diagnostic = bounded_verifier_diagnostic(&"é".repeat(4096));
        assert!(diagnostic.len() <= 4096);
        assert!(diagnostic.contains(" [middle omitted] "), "{diagnostic:?}");
        assert!(diagnostic.ends_with('é'), "{diagnostic:?}");
        assert!(std::str::from_utf8(diagnostic.as_bytes()).is_ok());
        assert!(!diagnostic.contains('\u{fffd}'), "a UTF-8 scalar was split");
    }

    #[test]
    fn verifier_diagnostics_retain_escaped_terminal_reason_after_long_middle() {
        let verifier_log = format!(
            "program start\u{1b}[2J{}terminal\rreason: invalid é",
            "é".repeat(4096)
        );

        let diagnostic = bounded_verifier_diagnostic(&verifier_log);

        assert!(diagnostic.len() <= 4096, "{diagnostic:?}");
        assert!(
            diagnostic.starts_with(r"verifier: program start\u{1b}[2J"),
            "escaped verifier-log beginning was not retained"
        );
        assert!(
            diagnostic.contains(" [middle omitted] "),
            "middle-omission marker missing"
        );
        assert!(
            diagnostic.ends_with(r"terminal\rreason: invalid é"),
            "terminal verifier reason was not retained"
        );
        assert!(!diagnostic.contains('\u{1b}') && !diagnostic.contains('\r'));
        assert!(!diagnostic.contains('\u{fffd}'));
    }

    /// The doctor names the build's object-capture scope: enabled in
    /// FULL builds, a by-design `n/a` build limit in P0 (stub) builds
    /// that extra-strict qualification excuses (no host can clear it).
    /// OD33/R-50: v0.5.0 reads attributes but reports key operations
    /// only from 0.6.0, so the OK detail says so.
    #[test]
    fn object_capture_check_matches_build() {
        let check = object_capture_check();
        assert_eq!(check.name, "object-attribute capture");
        // The session reports the bytes it was set up with; the row must
        // agree with those same bytes.
        let available = !crate::attach::embedded_object_is_stubbed();
        match available {
            true => assert_eq!(
                check.status,
                Status::Ok("enabled (read only; key operations are reported from 0.6.0)".into()),
                "{check:?}"
            ),
            false => {
                assert_eq!(
                    check.status,
                    Status::NotApplicable(BUILD_LIMIT_NOT_IN_BUILD.into()),
                    "{check:?}"
                );
                assert!(is_build_limit(&check), "{check:?}");
                let checks = vec![check];
                assert!(extra_strict_violations(&checks).is_empty());
            }
        }
    }

    /// A planted flavor mismatch fails the object-capture row with the
    /// same reason capture setup refuses with, and extra-strict counts
    /// it. Fails while the row derives the flavor from the feature.
    #[test]
    fn object_capture_check_fails_on_flavor_mismatch() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        let check = object_capture_check();
        assert_eq!(check.name, "object-attribute capture");
        let Status::Fail(detail) = &check.status else {
            panic!(
                "mismatched flavor must Fail the row, got {:?}",
                check.status
            );
        };
        assert!(detail.contains("stale or mismatched"), "{detail}");
        assert!(detail.contains("FULL"), "{detail}");
        assert!(detail.contains("P0"), "{detail}");
        assert!(!extra_strict_violations(&[check]).is_empty());
    }

    /// Twin of the stub-direction row test: a planted unsafe-decoder
    /// disagreement fails the object-capture row with the same reason
    /// capture setup refuses with, naming the unsafe feature. Fails while
    /// the row derives the flavor from the feature, or maps only the
    /// stub direction to `Fail`.
    #[test]
    fn object_capture_check_fails_on_unsafe_flavor_mismatch() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: cfg!(feature = "stub-object-attributes"),
            unsafe_present: !cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        let check = object_capture_check();
        assert_eq!(check.name, "object-attribute capture");
        let Status::Fail(detail) = &check.status else {
            panic!(
                "mismatched unsafe decoders must Fail the row, got {:?}",
                check.status
            );
        };
        assert!(detail.contains("stale or mismatched"), "{detail}");
        assert!(detail.contains("unsafe-unvalidated-metadata"), "{detail}");
        assert!(!extra_strict_violations(&[check]).is_empty());
    }

    /// A flavor mismatch exits nonzero through the object-attribute capture
    /// row itself: the row's `Fail` gates the verdict without needing a
    /// preflight row beside it. Fails while the row is not a capture row.
    #[test]
    fn object_capture_mismatch_alone_exits_nonzero() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        {
            let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
            let check = object_capture_check();
            assert!(matches!(check.status, Status::Fail(_)), "{check:?}");
            assert_eq!(verdict(&[check]), 1);
        }
        let check = object_capture_check();
        assert!(
            matches!(
                check.status,
                Status::Ok(_) | Status::Warn(_) | Status::NotApplicable(_)
            ),
            "{check:?}"
        );
        assert_eq!(verdict(&[check]), 0);
    }

    /// The uretprobe row fails (not warns) on a flavor mismatch with the
    /// plain gate message: the build is broken, so the kernel was never
    /// assessed. Fails while the mismatch classifies as an unknown kernel.
    #[test]
    fn uretprobe_row_fails_on_flavor_mismatch() {
        let planted = crate::attach::EmbeddedFlavor {
            stubbed: !cfg!(feature = "stub-object-attributes"),
            unsafe_present: cfg!(feature = "unsafe-unvalidated-metadata"),
        };
        let _guard = crate::attach::hold_embedded_flavor_for_test(Ok(planted));
        let check = uretprobe_seccomp_check();
        assert_eq!(check.name, "uretprobe vs seccomp");
        let Status::Fail(detail) = &check.status else {
            panic!(
                "a flavor mismatch must Fail the row, got {:?}",
                check.status
            );
        };
        assert!(detail.contains("stale or mismatched"), "{detail}");
    }

    /// A budget refusal names its cause: E2BIG through preflight formats
    /// as a verifier-budget refusal with the bounded log excerpt.
    #[test]
    fn preflight_budget_refusal_names_cause() {
        let error = ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::E2BIG),
            verifier_log: aya_obj::VerifierLog::new("BPF program is too large".to_string()),
        };
        let wrapped = anyhow::Error::new(error).context("loading p11_entry");
        let rendered = format_preflight_error(wrapped.as_ref());
        assert!(rendered.contains("verifier budget refused"), "{rendered}");
        assert!(rendered.contains("E2BIG"), "{rendered}");
        assert!(rendered.contains("BPF program is too large"), "{rendered}");
    }

    /// Log-exhaustion twin at the doctor seam: an ENOSPC budget refusal
    /// routes to the budget row and names ENOSPC, never E2BIG.
    #[test]
    fn preflight_budget_refusal_names_log_exhaustion() {
        let error = ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::ENOSPC),
            verifier_log: aya_obj::VerifierLog::new("truncated verifier dump".to_string()),
        };
        let wrapped = anyhow::Error::new(error).context("loading p11_entry");
        let rendered = format_preflight_error(wrapped.as_ref());
        assert!(
            rendered.contains(
                "verifier log filled during a very long check (ENOSPC); usually the complexity limit"
            ),
            "{rendered}"
        );
        assert!(!rendered.contains("verifier budget refused"), "{rendered}");
        assert!(rendered.contains("ENOSPC"), "{rendered}");
        assert!(!rendered.contains("(E2BIG)"), "{rendered}");
        assert!(rendered.contains("truncated verifier dump"), "{rendered}");
    }

    #[test]
    fn wrapped_program_load_error_keeps_named_context_and_bounded_verifier_log() {
        let error = ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new("denied\u{1b}[2J".to_string()),
        };
        let wrapped = anyhow::Error::new(error).context("loading required typed task_newtask");
        let rendered = format_preflight_error(wrapped.as_ref());
        assert_eq!(
            rendered,
            r"loading required typed task_newtask: BPF_PROG_LOAD failed with EPERM (os error 1); verifier: denied\u{1b}[2J"
        );
        assert!(!rendered.contains("Operation not permitted"));

        let long = ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EPERM),
            verifier_log: aya_obj::VerifierLog::new("é".repeat(4096)),
        };
        let rendered = format_preflight_error(anyhow::Error::new(long).as_ref());
        assert!(rendered.len() <= 4096);
        assert!(rendered.contains(" [middle omitted] "));
        assert!(rendered.ends_with('é'));
        assert!(std::str::from_utf8(rendered.as_bytes()).is_ok());
    }

    #[test]
    fn preflight_names_errno_for_non_budget_load_refusals() {
        // The budget arm names its errno; any other load refusal must name
        // its errno too, not just the verifier excerpt.
        let error = ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EACCES),
            verifier_log: aya_obj::VerifierLog::new("R1 invalid mem access".to_string()),
        };
        let wrapped = anyhow::Error::new(error).context("loading p11_entry");
        let rendered = format_preflight_error(wrapped.as_ref());
        assert!(
            rendered.contains("BPF_PROG_LOAD failed with EACCES (os error 13); "),
            "{rendered}"
        );
        assert!(rendered.contains("R1 invalid mem access"), "{rendered}");
    }

    /// A nested map-creation refusal renders once: aya's outer
    /// `EbpfError::MapError` Display (`map error: {0}`) already contains
    /// the inner `MapError` Display, so joining the whole chain must not
    /// print the `failed to create map` phrase twice. The row keeps
    /// the map name; only the repeat goes.
    #[test]
    fn preflight_skips_chain_fragments_already_present() {
        let error = anyhow::Error::from(std::io::Error::from_raw_os_error(libc::EPERM))
            .context("failed to create map `DISCOVERY`")
            .context("map error: failed to create map `DISCOVERY`")
            .context("loading fresh Inventory object with exact capacity")
            .context("preparing Inventory: LoadObject");
        let rendered = format_preflight_error(error.as_ref());
        assert_eq!(
            rendered,
            "preparing Inventory: LoadObject: loading fresh Inventory object with exact capacity: \
             map error: failed to create map `DISCOVERY`: Operation not permitted (os error 1)"
        );
    }

    #[test]
    fn preflight_names_numeric_errno_when_name_unknown() {
        // Errnos outside the short-name table stay numeric rather than
        // losing the failure's identity.
        let error = ProgramError::LoadError {
            io_error: std::io::Error::from_raw_os_error(libc::EIO),
            verifier_log: aya_obj::VerifierLog::new("i/o hiccup".to_string()),
        };
        let rendered = format_preflight_error(anyhow::Error::new(error).as_ref());
        assert!(
            rendered.contains("BPF_PROG_LOAD failed with os error 5; "),
            "{rendered}"
        );
    }

    #[test]
    fn parse_major_minor_reads_a_real_uname_style_release() {
        assert_eq!(parse_major_minor("7.0.0-28-generic"), Some((7, 0)));
        assert_eq!(parse_major_minor("6.6.157-1-generic"), Some((6, 6)));
        assert_eq!(parse_major_minor("5.15.0"), Some((5, 15)));
        assert_eq!(parse_major_minor("not-a-version"), None);
    }

    /// A row that does not exist yet (`--pid`/`--cgroup` not given) is always
    /// `NotApplicable`, never absent and never `Fail` — `verdict` relies on
    /// this to infer requested lanes without a parameter of its own.
    #[test]
    fn probe_marks_unrequested_lanes_not_applicable_and_never_fails_them() {
        fn by_name_status<'a>(checks: &'a [Check], name: &str) -> &'a Status {
            &checks.iter().find(|c| c.name == name).unwrap().status
        }
        let checks = probe(None, None);
        // 13 host/target rows, eight §10.1 rows, five finite preflight rows
        // (host, inventory, journal pair, lifecycle, scope), the cgroup
        // version row, the uprobe-multi self-link row, the PID namespace
        // row, the user namespace row, the minimal-setcap recipe row,
        // the file-learning info row, the object-attribute capture build
        // row, and the process-access
        // confinement row.
        assert_eq!(checks.len(), 34, "{checks:?}");
        // Never FAIL without --pid: a nested observer only warns here.
        assert!(!matches!(
            by_name_status(&checks, PID_NAMESPACE_ROW),
            Status::Fail(_)
        ));
        let by_name = |name: &str| checks.iter().find(|c| c.name == name).unwrap();
        assert_eq!(
            by_name("/proc/<pid>/maps").status,
            Status::NotApplicable("no --pid".into())
        );
        assert_eq!(
            by_name("/proc/<pid>/mem").status,
            Status::NotApplicable("no --pid".into())
        );
        assert_eq!(
            by_name("cgroup path").status,
            Status::NotApplicable("no --cgroup".into())
        );
        assert_eq!(
            by_name("target readability").status,
            Status::NotApplicable("no --pid".into())
        );
        // Unprivileged CI legitimately fails the BPF rows (no CAP_BPF): that
        // is real host state, not asserted here. What's invariant is that no
        // *unrequested* lane ever reports Fail.
        for name in ["/proc/<pid>/maps", "/proc/<pid>/mem", "cgroup path"] {
            assert!(
                !matches!(by_name(name).status, Status::Fail(_)),
                "{name} was not requested and must not Fail"
            );
        }
    }

    #[test]
    fn probe_reports_the_inventory_object_load_row() {
        let checks = probe(None, None);
        let row = checks
            .iter()
            .find(|c| c.name == "inventory program preflight")
            .unwrap_or_else(|| panic!("inventory preflight row is missing: {checks:?}"));
        // Host state decides Ok vs Fail (unprivileged CI legitimately
        // fails the BPF rows); what's invariant is the host row is
        // assessed, never NotApplicable.
        assert!(
            matches!(row.status, Status::Ok(_) | Status::Fail(_)),
            "unexpected status: {row:?}"
        );
    }

    /// Journal-pair honesty: every non-loaded shape of the pair fact
    /// reports "unavailable" with a finite reason, never "available".
    /// Only an actually present, flavor-clean pair reports available.
    #[test]
    fn journal_pair_unavailable_shapes_never_report_available() {
        use crate::attach::JournalPairPreflight;
        for (shape, needle) in [
            (
                JournalPairPreflight::PairMissing("p11_entry_journal, p11_return_journal".into()),
                "pair missing",
            ),
            (
                JournalPairPreflight::LoadError("journal object unparseable".into()),
                "load error",
            ),
            (
                JournalPairPreflight::WrongDomain("ordinary roots present".into()),
                "wrong domain",
            ),
        ] {
            let check = journal_pair_check(shape);
            assert_eq!(check.name, JOURNAL_PAIR_ROW);
            let detail = status_detail(&check.status);
            assert!(
                detail.starts_with("unavailable"),
                "must report unavailable, got {detail:?}"
            );
            assert_ne!(detail, "available");
            assert!(
                detail.contains(needle),
                "finite reason names its shape: {detail:?}"
            );
            assert!(
                matches!(check.status, Status::Warn(_)),
                "an opt-in lane warns, never fails the verdict: {check:?}"
            );
        }
        let check = journal_pair_check(JournalPairPreflight::Available);
        assert_eq!(check.status, Status::Ok("available".into()));
        // A build that omits the production journal object reads n/a:
        // identical on every host, so it never becomes an extra-strict
        // qualification violation.
        let check = journal_pair_check(JournalPairPreflight::UnavailableInBuild);
        assert_eq!(
            check.status,
            Status::NotApplicable("not in this build".into())
        );
        assert!(
            extra_strict_violations(std::slice::from_ref(&check)).is_empty(),
            "the omitted-build row is a build limit, not a host defect"
        );
    }

    /// The journal row is preflight only: present in every probe, but
    /// never a requested/capture lane, so neither its Ok nor its Warn
    /// can move the verdict or the exit code.
    #[test]
    fn journal_pair_row_is_preflight_only_and_never_gates() {
        let checks = probe(None, None);
        let row = checks
            .iter()
            .find(|c| c.name == JOURNAL_PAIR_ROW)
            .unwrap_or_else(|| panic!("journal pair row is missing: {checks:?}"));
        assert!(
            matches!(row.status, Status::Ok(_) | Status::Warn(_)),
            "assessed on every host, never Fail or NotApplicable: {row:?}"
        );
        assert!(!is_capture_row(JOURNAL_PAIR_ROW));
        assert!(!is_requested_lane(JOURNAL_PAIR_ROW));
        // Doctor success alone changes no verdict: an available journal
        // row beside a failed capture row still exits 1, and an
        // unavailable journal row beside healthy rows still exits 0.
        let healthy = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("available".into()),
            },
            Check {
                name: JOURNAL_PAIR_ROW.into(),
                status: Status::Warn("unavailable-in-build".into()),
            },
        ];
        assert_eq!(verdict(&healthy), 0);
        let refused = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Fail("denied".into()),
            },
            Check {
                name: JOURNAL_PAIR_ROW.into(),
                status: Status::Ok("available".into()),
            },
        ];
        assert_eq!(verdict(&refused), 1);
    }

    /// The reported fact comes from the actual load inputs, not a
    /// build flag: ordinary embedded bytes miss the pair by name,
    /// garbage bytes refuse as a load error, and this build's live
    /// preflight agrees with its embedded journal selection.
    #[test]
    fn journal_pair_preflight_derives_from_actual_object_bytes() {
        use crate::attach::JournalPairPreflight;
        for bytes in [b"not an ELF object".as_slice(), b""] {
            assert!(
                matches!(
                    crate::attach::journal_pair_preflight_from_bytes(bytes),
                    JournalPairPreflight::LoadError(_)
                ),
                "unparseable bytes are a load error"
            );
        }
        let ordinary = aya_obj::Object::parse(crate::EBPF_OBJECT).expect("ordinary bytes parse");
        match crate::attach::journal_pair_preflight_from_parsed(&ordinary) {
            JournalPairPreflight::PairMissing(names) => {
                assert!(names.contains("p11_entry_journal"), "{names}");
                assert!(names.contains("p11_return_journal"), "{names}");
            }
            other => panic!("ordinary bytes must miss the pair, got {other:?}"),
        }
        if env!("P11SCOPE_JOURNAL_ENABLED") == "1" {
            assert!(matches!(
                crate::attach::journal_pair_preflight(),
                JournalPairPreflight::Available
            ));
            // A planted ordinary root is the wrong program domain even
            // though both journal roots are present.
            let mut mixed = aya_obj::Object::parse(crate::attach::journal::journal_object())
                .expect("journal bytes parse");
            let program = mixed
                .programs
                .values()
                .next()
                .expect("journal bytes carry programs")
                .clone();
            mixed.programs.insert("p11_entry".to_string(), program);
            assert!(matches!(
                crate::attach::journal_pair_preflight_from_parsed(&mixed),
                JournalPairPreflight::WrongDomain(_)
            ));
        } else {
            assert!(matches!(
                crate::attach::journal_pair_preflight(),
                JournalPairPreflight::UnavailableInBuild
            ));
        }
    }

    #[test]
    fn inventory_preflight_failure_fails_the_requested_lane_verdict() {
        let row = |name: &str, status: Status| Check {
            name: name.into(),
            status,
        };
        let mut checks = vec![
            row("BPF map create", Status::Ok("available".into())),
            row("host program preflight", Status::Ok("available".into())),
            row(
                "inventory program preflight",
                Status::Fail(
                    "verifier budget refused the program (E2BIG); verifier: denied".into(),
                ),
            ),
        ];
        assert_eq!(verdict(&checks), 1);
        assert_eq!(
            verdict_line(&checks),
            "verdict: capture available; inventory capture unavailable \
             (verifier budget refused the program (E2BIG); verifier: denied)"
        );
        assert_eq!(
            render(&checks).lines().next(),
            Some("Doctor: requested lane unavailable.")
        );
        checks[2].status = Status::Ok("available".into());
        assert_eq!(verdict(&checks), 0);
        assert!(
            !verdict_line(&checks).contains("inventory capture"),
            "{}",
            verdict_line(&checks)
        );
    }

    #[test]
    fn verdict_names_inventory_failure_beside_host_failure() {
        // Twin: when the host lanes fail too, the verdict names both the
        // capture failure and the inventory lane's own reason. The exit
        // gating is unchanged: any failed requested lane exits 1.
        let row = |name: &str, status: Status| Check {
            name: name.into(),
            status,
        };
        let checks = vec![
            row("BPF map create", Status::Ok("available".into())),
            row(
                "host program preflight",
                Status::Fail(
                    "BPF_PROG_LOAD failed with EPERM (os error 1); verifier: denied".into(),
                ),
            ),
            row(
                "inventory program preflight",
                Status::Fail(
                    "verifier budget refused the program (E2BIG); verifier: denied".into(),
                ),
            ),
        ];
        assert_eq!(verdict(&checks), 1);
        assert_eq!(
            verdict_line(&checks),
            "verdict: capture unavailable; inventory capture unavailable \
             (verifier budget refused the program (E2BIG); verifier: denied)"
        );
    }

    /// The verdict's inventory part stays categorical across loader runs:
    /// aya drains its map table (a per-process `HashMap`) in an
    /// unspecified order, so the same EPERM names `DISCOVERY` in one run
    /// and `STACK_GUARD` in the next. The verdict drops the backticked
    /// map name; the per-row diagnostic keeps it.
    #[test]
    fn verdict_inventory_part_drops_unstable_map_names() {
        let row = |name: &str, status: Status| Check {
            name: name.into(),
            status,
        };
        let detail = |map: &str| {
            format!(
                "preparing Inventory: LoadObject: loading fresh Inventory object with exact capacity: \
                 map error: failed to create map `{map}`: Operation not permitted (os error 1)"
            )
        };
        let line = |map: &str| {
            verdict_line(&[
                row("BPF map create", Status::Ok("available".into())),
                row("host program preflight", Status::Ok("available".into())),
                row("inventory program preflight", Status::Fail(detail(map))),
            ])
        };
        assert_eq!(line("DISCOVERY"), line("STACK_GUARD"));
        assert!(
            line("DISCOVERY").contains(
                "inventory capture unavailable (preparing Inventory: LoadObject: \
                 loading fresh Inventory object with exact capacity: map error: \
                 failed to create map: Operation not permitted (os error 1))"
            ),
            "{}",
            line("DISCOVERY")
        );
        // Details without a map name pass through untouched.
        assert_eq!(
            verdict_inventory_reason(
                "verifier budget refused the program (E2BIG); verifier: denied"
            ),
            "verifier budget refused the program (E2BIG); verifier: denied"
        );
        // An unbalanced backtick keeps the remainder verbatim.
        assert_eq!(verdict_inventory_reason("broken `map"), "broken `map");
    }

    // ---- Slice 1b-2 doctor contract (design §10.1) ------------------------

    /// Every live-discovery row doctor may print, and the finite vocabulary its
    /// detail is drawn from. A row that classified itself any other way is
    /// publishing something the operator cannot act on.
    const FROZEN_ROWS: [(&str, &[&str]); 7] = [
        ("target loader build", &["bound", "unbound"]),
        ("debug-state hook", &["available", "unavailable"]),
        (
            "loader timing (initial_set)",
            &[
                "qualified_pre_constructor",
                "known_pre_relocation",
                "not in this build",
            ],
        ),
        (
            "loader timing (dlopen)",
            &[
                "qualified_pre_constructor",
                "known_pre_relocation",
                "not in this build",
            ],
        ),
        ("loader-state live read", &["available", "unavailable"]),
        ("live export reads", &["available", "unavailable"]),
        (
            "run initial-set capture",
            &["eligible", "not in this build"],
        ),
    ];

    #[test]
    fn doctor_classifies_every_live_discovery_row_finitely() {
        use crate::fixture_guard::DieWithParent as _;

        // The finite vocabulary pins the assessed (--pid) path: probe a
        // small owned child, like the extra-strict host test below.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("a dynamic control process");
        let checks = probe(Some(child.id()), None);
        child.kill().expect("the control process dies");
        child.wait().expect("the control process is reaped");
        for (name, allowed) in FROZEN_ROWS {
            let check = checks
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
            let detail = status_detail(&check.status);
            assert!(
                allowed.contains(&detail),
                "{name} classified itself as {detail:?}, outside {allowed:?}"
            );
        }
        // Without `--pid` the per-target loader rows read not
        // applicable — never a warning, never a classification.
        let plain = probe(None, None);
        for name in [
            "target loader build",
            "debug-state hook",
            "loader-state live read",
        ] {
            let check = plain
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{name} row is missing: {plain:?}"));
            assert_eq!(
                check.status,
                Status::NotApplicable("no --pid".into()),
                "{name}"
            );
        }
        // Build limits read n/a in this build, never warn: no host can
        // clear them, so they must not look like host problems.
        for name in [
            "loader timing (initial_set)",
            "loader timing (dlopen)",
            "run initial-set capture",
        ] {
            let check = checks
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
            assert_eq!(
                check.status,
                Status::NotApplicable("not in this build".into()),
                "{name}"
            );
        }
        // Pause: the default is stated, and an explicit policy's armability is
        // what an operator actually needs before asking for one. The
        // stated default is typed: it equals the CLI pause default,
        // so a default change fails here instead of lying in -v.
        let pause = checks
            .iter()
            .find(|c| c.name == "pause")
            .expect("pause row is missing");
        let detail = status_detail(&pause.status);
        let default = format!("{:?}", crate::cli::PausePolicy::default()).to_lowercase();
        assert!(
            detail.starts_with(&format!("{default} default")),
            "the pause row must state the CLI pause default: {detail:?}"
        );
        assert!(
            detail.contains("never|always explicit"),
            "the pause row must name the explicit policies: {detail:?}"
        );
        assert!(
            detail.contains("can arm here") || detail.contains("cannot arm here"),
            "the pause row must say whether an explicit policy can arm: {detail:?}"
        );
        // The memory scan lane keeps its existing row and its existing rules.
        assert!(plain.iter().any(|c| c.name == "/proc/<pid>/mem"));
    }

    #[test]
    fn ordinary_doctor_output_never_prints_the_identity_behind_a_row() {
        let out = render(&probe(None, None));
        for forbidden in [
            "ld-linux", "ld-musl", "libc.so", "build_id", "sha256", "proof", "_r_debug", "0x",
        ] {
            assert!(
                !out.contains(forbidden),
                "doctor printed {forbidden:?} behind a row:\n{out}"
            );
        }
    }

    #[test]
    fn verdict_line_names_a_failed_run_capture_lane() {
        // LOW: verdict() gates the exit code on "run initial-set capture",
        // so the verdict text must name it too — never "capture available"
        // beside exit 1.
        let failed = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            Check {
                name: "run initial-set capture".into(),
                status: Status::Fail("refused".into()),
            },
        ];
        assert_eq!(verdict(&failed), 1);
        let line = verdict_line(&failed);
        assert!(
            line.contains("run capture unavailable (refused)"),
            "verdict text hides the failing lane: {line}"
        );

        let available = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::Ok("eligible".into()),
        }];
        assert_eq!(verdict(&available), 0);
        let line = verdict_line(&available);
        assert!(
            line.contains("run capture available"),
            "verdict text hides the lane: {line}"
        );

        // Fable: the legacy Warn("none") shape ("never eligible while
        // the catalog is empty") must not render as "available".
        // HIGH-5: nor as "run capture not eligible" — `run` itself works on
        // a capable host; what `none` limits is its startup proof, which
        // keeps its reports partial.
        let ineligible = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::Warn("none".into()),
        }];
        assert_eq!(verdict(&ineligible), 0);
        let line = verdict_line(&ineligible);
        assert!(
            line.contains("run startup capture none (run reports stay partial; run itself works)"),
            "verdict text misstates an ineligible lane: {line}"
        );
        assert!(!line.contains("not eligible"), "{line}");
        assert!(!line.contains("run capture available"), "{line}");

        // The same lane as a build-limit n/a keeps the partial note:
        // `run` itself works, only its startup proof is missing.
        let limited = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::NotApplicable("not in this build".into()),
        }];
        assert_eq!(verdict(&limited), 0);
        let line = verdict_line(&limited);
        assert!(
            line.contains(
                "run startup capture not in this build (run reports stay partial; run itself works)"
            ),
            "{line}"
        );
        assert!(!line.contains("run capture available"), "{line}");
    }

    /// Concise verdict uses plain words and one partial spelling:
    /// "startup capture", lowercase "partial" like the coverage lines.
    #[test]
    fn verdict_line_uses_plain_words_for_run_startup_capture() {
        let limited = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::NotApplicable("not in this build".into()),
        }];
        let line = verdict_line(&limited);
        assert!(
            line.contains(
                "run startup capture not in this build (run reports stay partial; run itself works)"
            ),
            "{line}"
        );
        assert!(!line.contains("initial-set"), "{line}");
        assert!(!line.contains("PARTIAL"), "{line}");
    }

    /// The concise verdict leaves the run-startup-capture build note to
    /// `-v`: a user of the image is not alarmed by `not in this build`
    /// on the default line. The verbose verdict keeps it, and real run
    /// failures and warnings still show on the concise line.
    #[test]
    fn concise_verdict_moves_the_run_startup_build_note_to_verbose() {
        let limited = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::NotApplicable("not in this build".into()),
        }];
        let concise = verdict_line_concise(&limited);
        assert!(!concise.contains("run startup capture"), "{concise}");
        assert!(concise.contains("capture available"), "{concise}");
        assert!(
            verdict_line(&limited).contains("run startup capture not in this build"),
            "the verbose verdict keeps the build note"
        );
        let failed = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::Fail("refused".into()),
        }];
        assert!(
            verdict_line_concise(&failed).contains("run capture unavailable (refused)"),
            "a real run failure still shows on the concise line"
        );
        let ineligible = vec![Check {
            name: "run initial-set capture".into(),
            status: Status::Warn("none".into()),
        }];
        assert!(
            verdict_line_concise(&ineligible).contains("run startup capture none"),
            "a real run warning still shows on the concise line"
        );
    }

    /// With the five-capability set (sufficient, no `CAP_SYS_ADMIN`),
    /// the verdict names file learning as unavailable in one info
    /// line — never a warning row. Both renders carry it: the default
    /// line is where a five-cap operator looks.
    #[test]
    fn verdict_names_file_learning_unavailable_on_a_sufficient_set_without_admin() {
        let without_admin = vec![
            Check {
                name: "effective capabilities".into(),
                status: Status::Ok("CAP_BPF held".into()),
            },
            Check {
                name: "file learning".into(),
                status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()),
            },
        ];
        for line in [
            verdict_line(&without_admin),
            verdict_line_concise(&without_admin),
        ] {
            assert!(
                line.contains("file learning unavailable (needs CAP_SYS_ADMIN)"),
                "{line}"
            );
        }
        // Admin held: learning can mark, so the verdict stays silent.
        let held = vec![
            Check {
                name: "effective capabilities".into(),
                status: Status::Ok("CAP_SYS_ADMIN held".into()),
            },
            Check {
                name: "file learning".into(),
                status: Status::Ok("available".into()),
            },
        ];
        assert!(!verdict_line(&held).contains("file learning"), "{held:?}");
        // Capabilities lacking: the capabilities warning covers it, so
        // the file-learning fragment stays out of the way.
        let lacking = vec![
            Check {
                name: "effective capabilities".into(),
                status: Status::Warn("missing CAP_BPF".into()),
            },
            Check {
                name: "file learning".into(),
                status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()),
            },
        ];
        assert!(
            !verdict_line(&lacking).contains("file learning"),
            "{lacking:?}"
        );
    }

    /// A degraded timing value is a warning: it makes complete timing
    /// unavailable without making every capture lane fatal. A requested lane
    /// that is genuinely unavailable stays nonzero.
    #[test]
    fn a_degraded_timing_row_warns_while_a_requested_lane_still_refuses() {
        let degraded = vec![
            Check {
                name: "uprobe attach (self)".into(),
                status: Status::Ok("attached and detached".into()),
            },
            Check {
                name: "loader timing (dlopen)".into(),
                status: Status::Warn("unproven".into()),
            },
        ];
        assert_eq!(verdict(&degraded), 0);

        let mut refused = degraded.clone();
        refused.push(Check {
            name: "run initial-set capture".into(),
            status: Status::Fail("none".into()),
        });
        assert_eq!(
            verdict(&refused),
            1,
            "a requested lane that cannot run is nonzero"
        );
    }

    #[test]
    fn cgroup_version_reports_unified_when_controllers_and_self_entry_agree() {
        let dir = tempfile::tempdir().unwrap();
        let controllers = dir.path().join("cgroup.controllers");
        std::fs::write(&controllers, "cpuset cpu io memory\n").unwrap();
        let self_cgroup = dir.path().join("cgroup");
        std::fs::write(&self_cgroup, "0::/user.slice\n").unwrap();
        let check = cgroup_version_check_at(&controllers, &self_cgroup);
        assert_eq!(check.name, "cgroup version");
        assert!(
            matches!(check.status, Status::Ok(_)),
            "unified hierarchy must pass: {:?}",
            check.status
        );
    }

    #[test]
    fn cgroup_version_fails_loudly_without_unified_hierarchy() {
        let dir = tempfile::tempdir().unwrap();
        // v1-style self entries and no controllers file at all.
        let self_cgroup = dir.path().join("cgroup");
        std::fs::write(
            &self_cgroup,
            "2:cpu,cpuacct:/user.slice\n1:name=systemd:/user.slice\n",
        )
        .unwrap();
        let check = cgroup_version_check_at(&dir.path().join("cgroup.controllers"), &self_cgroup);
        let detail = match check.status {
            Status::Fail(detail) => detail,
            status => panic!("a v1 host must fail loudly: {status:?}"),
        };
        assert!(
            detail.contains("cgroup v2"),
            "the failure must name the requirement: {detail}"
        );
    }

    /// `probe` loads and attaches BPF; nothing of it may outlive the call.
    #[test]
    fn no_bpf_program_link_or_map_survives_a_doctor_probe() {
        let bpf_descriptors = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
                .filter(|target| target.to_string_lossy().contains("bpf"))
                .count()
        };
        let before = bpf_descriptors();
        let _ = probe(None, None);
        assert_eq!(
            bpf_descriptors(),
            before,
            "doctor left a BPF program, link, or map loaded"
        );
    }

    fn capable_host_environment_rows() -> Vec<Check> {
        [
            "kernel release",
            "BTF /sys/kernel/btf/vmlinux",
            "lockdown",
            "kernel.perf_event_paranoid",
            "kernel.yama.ptrace_scope",
            "effective capabilities",
            "BPF map create",
            UPROBE_ATTACH_SELF_ROW,
            "uretprobe vs seccomp",
            "cgroup version",
            "host program preflight",
            "lifecycle preflight",
        ]
        .into_iter()
        .map(|name| Check {
            name: name.into(),
            status: Status::Ok("ok".into()),
        })
        .collect()
    }

    /// HIGH-5: the loader timing rows and `run initial-set capture` read
    /// n/a on every host because this build's timing catalog is empty. They
    /// are limits of the build, not of the host, so a host whose every
    /// other row is clean must pass `--extra-strict` — and the refusal/pass
    /// line still names them, so nothing is hidden.
    #[test]
    fn extra_strict_passes_a_capable_host_whatever_this_build_cannot_prove() {
        use crate::fixture_guard::DieWithParent as _;

        // Probe a small owned child, not this test binary: the live checks
        // snapshot the target executable, and instrumented builds exceed
        // the object limit. The host loader is the same either way.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .unwrap();
        let mut checks = capable_host_environment_rows();
        checks.extend(live_discovery_checks(Some(child.id()), true));
        child.kill().unwrap();
        child.wait().unwrap();
        let names = |checks: &[Check]| {
            extra_strict_violations(checks)
                .iter()
                .map(|check| check.name.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&checks), Vec::<String>::new());
        assert_eq!(verdict_extra_strict(&checks), 0);
        let rendered = render_extra_strict(&checks);
        assert!(
            rendered.contains("extra-strict: no qualification violations"),
            "{rendered}"
        );
        for row in [
            "loader timing (initial_set)",
            "loader timing (dlopen)",
            "run initial-set capture",
        ] {
            let line = rendered
                .lines()
                .find(|line| line.starts_with("extra-strict: not counted"))
                .unwrap_or_else(|| panic!("no not-counted line:\n{rendered}"));
            assert!(line.contains(row), "{line}");
        }

        // A real host problem still refuses, beside the exempt rows.
        checks[0].status = Status::Warn("below floor".into());
        assert_eq!(names(&checks), vec!["kernel release".to_string()]);
        // And a build-limit row with a value this build could reach (a
        // future catalog) is no longer exempt.
        let mut failed = capable_host_environment_rows();
        failed.push(Check {
            name: "run initial-set capture".into(),
            status: Status::Fail("refused".into()),
        });
        assert_eq!(verdict_extra_strict(&failed), 1);
    }

    /// A minimal statically linked ELF64 executable: one `PT_LOAD`, no
    /// `PT_INTERP`. File-only; parsed, never loaded or executed. Shaped
    /// like the static musl release build, which has no interpreter.
    fn static_exe_fixture(dir: &std::path::Path) -> PathBuf {
        fn put16(bytes: &mut [u8], at: usize, value: u16) {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put32(bytes: &mut [u8], at: usize, value: u32) {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put64(bytes: &mut [u8], at: usize, value: u64) {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut bytes = vec![0u8; 0x110];
        bytes[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        put16(&mut bytes, 16, 2);
        put16(&mut bytes, 18, 62);
        put32(&mut bytes, 20, 1);
        put64(&mut bytes, 32, 64);
        put16(&mut bytes, 52, 64);
        put16(&mut bytes, 54, 56);
        put16(&mut bytes, 56, 1);
        put32(&mut bytes, 64, 1);
        put32(&mut bytes, 68, 5);
        for (at, value) in [
            (72, 0u64),
            (80, 0x400_000),
            (88, 0x400_000),
            (96, 0x110),
            (104, 0x110),
            (112, 0x1000),
        ] {
            put64(&mut bytes, at, value);
        }
        let path = dir.join("static-exe");
        std::fs::write(&path, &bytes).expect("a static fixture");
        path
    }

    /// A static executable offers no loader to assess: no `PT_INTERP`
    /// means no sample, not an unbound loader. An unreadable path is no
    /// sample either.
    #[test]
    fn a_static_executable_offers_no_loader_sample() {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let fixture = static_exe_fixture(dir.path());
        let file = std::fs::File::open(&fixture).expect("the fixture opens");
        let snapshot =
            p11scope_manifest::elf::ElfSnapshot::read(&file).expect("the fixture parses");
        assert_eq!(snapshot.interpreter(), None);
        assert_eq!(
            loader_sample_at(&fixture.to_string_lossy()),
            None,
            "a static executable is no loader sample"
        );
        assert_eq!(loader_sample_at("/nonexistent-doctor-sample"), None);
    }

    /// The loader rows are per-target checks: without `--pid` there
    /// is no target to assess, so they read not applicable — never a
    /// warning about the observer's own (possibly static) binary.
    #[test]
    fn live_discovery_checks_without_pid_names_loader_rows_not_applicable() {
        let checks = live_discovery_checks(None, true);
        for name in [
            "target loader build",
            "debug-state hook",
            "loader-state live read",
        ] {
            let check = checks
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
            assert_eq!(
                check.status,
                Status::NotApplicable("no --pid".into()),
                "{name}"
            );
        }
    }

    /// The healthy twin: with `--pid` the same rows assess exactly
    /// that target's loader — a dynamic target reads bound/available.
    #[test]
    fn live_discovery_checks_with_pid_assesses_the_target_loader() {
        use crate::fixture_guard::DieWithParent as _;

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("a dynamic control process");
        let checks = live_discovery_checks(Some(child.id()), true);
        child.kill().expect("the control process dies");
        child.wait().expect("the control process is reaped");
        for (name, detail) in [
            ("target loader build", "bound"),
            ("debug-state hook", "available"),
            ("loader-state live read", "available"),
        ] {
            let check = checks
                .iter()
                .find(|c| c.name == name)
                .unwrap_or_else(|| panic!("{name} row is missing: {checks:?}"));
            assert_eq!(check.status, Status::Ok(detail.into()), "{name}");
        }
    }

    /// An explicit `--pid` assesses exactly that target's loader.
    #[test]
    fn pid_loader_sample_stays_exact() {
        assert_eq!(loader_sample_exes(42), vec!["/proc/42/exe".to_string()]);
    }

    /// The sample list resolves to the first sample that offers loader
    /// facts: a static first sample falls through to a dynamic one, and
    /// an all-static list stays unbound, as before.
    #[test]
    fn loader_facts_fall_through_a_static_sample_to_a_dynamic_one() {
        use crate::fixture_guard::DieWithParent as _;

        let dir = tempfile::tempdir().expect("a fixture directory");
        let blocked = static_exe_fixture(dir.path())
            .to_string_lossy()
            .into_owned();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .die_with_parent()
            .spawn()
            .expect("a dynamic control process");
        let dynamic = format!("/proc/{}/exe", child.id());
        let expected = loader_sample_at(&dynamic).expect("a dynamic executable offers a sample");
        assert_eq!(loader_facts_from(&[blocked.clone(), dynamic]), expected);
        assert_eq!(
            loader_facts_from(&[blocked.clone(), blocked]),
            (false, false, false)
        );
        assert_eq!(loader_facts_from(&[]), (false, false, false));
        child.kill().expect("the control process dies");
        child.wait().expect("the control process is reaped");
    }

    /// Read the `PT_INTERP` path out of an ELF64 executable's
    /// bytes: the path, its file range, and the program-header entry
    /// (for shrinking the length after a redirect).
    fn interp_path_of(bytes: &[u8]) -> (String, usize, usize, usize) {
        let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let phentsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
        for index in 0..phnum {
            let at = phoff + index * phentsize;
            if u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) != 3 {
                continue;
            }
            let off = u64::from_le_bytes(bytes[at + 8..at + 16].try_into().unwrap()) as usize;
            let len = u64::from_le_bytes(bytes[at + 32..at + 40].try_into().unwrap()) as usize;
            let bytes = &bytes[off..off + len];
            let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
            return (
                String::from_utf8_lossy(&bytes[..end]).into_owned(),
                off,
                len,
                at,
            );
        }
        panic!("no PT_INTERP in the fixture");
    }

    /// Point `bytes`' `PT_INTERP` at `target`: the path must fit, and
    /// the length shrinks to it (a shorter path over a longer field
    /// would read as an embedded NUL, which the parser refuses).
    /// A short home for the redirected loader: the test's own temp
    /// dir when a short name there fits the interpreter field, else
    /// `/tmp` — the field's fixed length sets the budget, not the
    /// test, so the fallback stays documented and narrow. Callers
    /// remove the file when done.
    fn redirected_loader_path(
        dir: &std::path::Path,
        tag: &str,
        interp_len: usize,
    ) -> std::path::PathBuf {
        let name = format!("l{tag}{}.so", std::process::id());
        let preferred = dir.join(&name);
        if preferred.to_string_lossy().len() < interp_len {
            preferred
        } else {
            std::path::PathBuf::from("/tmp").join(name)
        }
    }

    #[test]
    fn redirected_loader_path_prefers_the_provided_dir() {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let roomy = redirected_loader_path(dir.path(), "t", 4096);
        assert_eq!(
            roomy.parent(),
            Some(dir.path()),
            "a fitting field keeps the provided dir: {roomy:?}"
        );
        let tight = redirected_loader_path(dir.path(), "t", 10);
        assert_eq!(
            tight.parent(),
            Some(std::path::Path::new("/tmp")),
            "an over-long field falls back to /tmp: {tight:?}"
        );
    }

    fn redirect_interp(bytes: &mut [u8], target: &str) {
        let (_, off, len, entry) = interp_path_of(bytes);
        assert!(
            target.len() < len,
            "the {}-byte redirect fits the {}-byte interpreter field: {target}",
            target.len() + 1,
            len,
        );
        bytes[off..off + target.len()].copy_from_slice(target.as_bytes());
        bytes[off + target.len()] = 0;
        let shrunk = (target.len() + 1) as u64;
        bytes[entry + 32..entry + 40].copy_from_slice(&shrunk.to_le_bytes());
        bytes[entry + 40..entry + 48].copy_from_slice(&shrunk.to_le_bytes());
    }

    /// A dynamic executable whose loader lost its section table is
    /// doubt, never a bound negative: the section-driven walk cannot
    /// see the loader's hook or state, so the sample is unbound.
    #[test]
    fn loader_sample_at_marks_a_sectionless_loader_unbound() {
        let dir = tempfile::tempdir().expect("a fixture directory");
        let c = dir.path().join("hello.c");
        let exe = dir.path().join("hello");
        std::fs::write(&c, "int main(void){return 0;}\n").unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-o"])
                .arg(&exe)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        let bytes = std::fs::read(&exe).unwrap();
        let (interp, _, interp_len, _) = interp_path_of(&bytes);
        // The redirected loader lives at a short path (read, never
        // executed) so it fits any host interpreter field.
        let redirected = redirected_loader_path(dir.path(), "", interp_len);
        let mut loader = std::fs::read(&interp).expect("the system loader reads");
        loader[40..48].copy_from_slice(&0u64.to_le_bytes());
        loader[60..62].copy_from_slice(&0u16.to_le_bytes());
        loader[62..64].copy_from_slice(&0u16.to_le_bytes());
        std::fs::write(&redirected, &loader).unwrap();
        let mut patched = bytes.clone();
        redirect_interp(&mut patched, &redirected.to_string_lossy());
        let patched_exe = dir.path().join("hello-patched");
        std::fs::write(&patched_exe, &patched).unwrap();

        assert_eq!(
            loader_sample_at(&patched_exe.to_string_lossy()),
            Some((false, false, false)),
            "a section-less loader is unbound doubt, not a bound negative"
        );
        let _ = std::fs::remove_file(&redirected);
    }

    /// Fifty gibibytes of prefix prove exactly what the whole bytes
    /// would: a grown executable samples like its small twin, and a
    /// grown loader binds like its small twin — on bounded memory.
    #[test]
    fn loader_sample_at_proves_a_fifty_gigabyte_prefix() {
        const FIFTY_GIB: u64 = 50 * 1024 * 1024 * 1024;
        let dir = tempfile::tempdir().expect("a fixture directory");
        let c = dir.path().join("hello.c");
        let exe = dir.path().join("hello");
        std::fs::write(&c, "int main(void){return 0;}\n").unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-o"])
                .arg(&exe)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        let bytes = std::fs::read(&exe).unwrap();
        // Differential only: whatever the host loader offers, the
        // grown twins must offer the same (never pinned absolute, so
        // a libc without the hook still passes).
        let expected =
            loader_sample_at(&exe.to_string_lossy()).expect("the small executable samples");

        // The executable grown sparse: same sample, bounded reads.
        let grown_exe = dir.path().join("hello-grown");
        std::fs::write(&grown_exe, &bytes).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&grown_exe)
            .unwrap();
        file.set_len(FIFTY_GIB).unwrap();
        drop(file);
        assert_eq!(
            loader_sample_at(&grown_exe.to_string_lossy()),
            Some(expected),
            "a fifty-gigabyte executable samples like its small twin"
        );

        // The loader grown sparse behind a redirected interpreter.
        let (interp, _, interp_len, _) = interp_path_of(&bytes);
        let redirected = redirected_loader_path(dir.path(), "g", interp_len);
        let loader = std::fs::read(&interp).expect("the system loader reads");
        std::fs::write(&redirected, &loader).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&redirected)
            .unwrap();
        file.set_len(FIFTY_GIB).unwrap();
        drop(file);
        let mut patched = bytes.clone();
        redirect_interp(&mut patched, &redirected.to_string_lossy());
        let patched_exe = dir.path().join("hello-loader-grown");
        std::fs::write(&patched_exe, &patched).unwrap();
        assert_eq!(
            loader_sample_at(&patched_exe.to_string_lossy()),
            Some(expected),
            "a fifty-gigabyte loader binds like its small twin"
        );
        let _ = std::fs::remove_file(&redirected);
    }

    /// The readability proof survives a fifty-gigabyte executable
    /// mapping: the target maps a grown provider `PROT_EXEC`, the
    /// proof reads it bounded, and the provider counts.
    #[test]
    fn target_readability_survives_a_fifty_gigabyte_mapping() {
        use crate::fixture_guard::DieWithParent as _;
        use std::io::Read as _;

        const FIFTY_GIB: u64 = 50 * 1024 * 1024 * 1024;
        let dir = tempfile::tempdir().expect("a fixture directory");
        let c = dir.path().join("vendor.c");
        let so = dir.path().join("libvendor.so");
        std::fs::write(
            &c,
            "unsigned long C_GetFunctionList(void **out){ (void)out; return 5; }\n",
        )
        .unwrap();
        assert!(
            std::process::Command::new("gcc")
                .args(["-shared", "-fPIC", "-o"])
                .arg(&so)
                .arg(&c)
                .status()
                .unwrap()
                .success()
        );
        let bytes = std::fs::read(&so).unwrap();
        let grown = dir.path().join("libgrown.so");
        std::fs::write(&grown, &bytes).unwrap();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&grown)
            .unwrap();
        file.set_len(FIFTY_GIB).unwrap();
        drop(file);

        // A child that maps the grown file executable, then signals
        // readiness on stdout (a blocking byte, never a sleep).
        let mapper_c = dir.path().join("mapper.c");
        std::fs::write(
            &mapper_c,
            r#"
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return 1;
    off_t len = lseek(fd, 0, SEEK_END);
    void *p = mmap(NULL, (size_t)len, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) return 2;
    if (write(STDOUT_FILENO, "R", 1) != 1) return 3;
    pause();
    return 0;
}
"#,
        )
        .unwrap();
        let mapper = dir.path().join("mapper");
        assert!(
            std::process::Command::new("gcc")
                .args(["-O2", "-o"])
                .arg(&mapper)
                .arg(&mapper_c)
                .status()
                .unwrap()
                .success()
        );
        let mut child = std::process::Command::new(&mapper)
            .arg(&grown)
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .expect("the mapping child spawns");
        let mut ready = [0u8; 1];
        child
            .stdout
            .as_mut()
            .expect("the child pipes readiness")
            .read_exact(&mut ready)
            .expect("the child maps before the proof runs");
        assert_eq!(ready, [b'R']);

        let providers =
            assess_target_readability(child.id()).expect("the proof completes on bounded memory");
        assert!(providers >= 1, "the grown provider counts: {providers}");
        child.kill().expect("the mapping child dies");
        child.wait().expect("the mapping child is reaped");
    }

    /// A sparse provider in the libLLVM shape: headers up front, the
    /// dynamic segment, section table and symbol/string/hash tables
    /// past the prefix retention. The loader resolves
    /// `C_GetFunctionList` from the far tables.
    fn write_scattered_provider(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        use p11scope_manifest::elf::MAX_BOUNDED_PROOF_BYTES;
        use std::os::unix::fs::FileExt as _;
        const VBASE: u64 = 0x400_000;
        const CODE_OFF: u64 = 0x1000;
        const DYN_LEN: u64 = 128;
        let va = |off: u64| VBASE + off;
        let dyn_off = MAX_BOUNDED_PROOF_BYTES + 0x1000;
        let sh_off = MAX_BOUNDED_PROOF_BYTES + 0x2000;
        let sym_off = MAX_BOUNDED_PROOF_BYTES + 0x3000;
        let str_off = MAX_BOUNDED_PROOF_BYTES + 0x3100;
        let hash_off = MAX_BOUNDED_PROOF_BYTES + 0x3200;
        let file_len = MAX_BOUNDED_PROOF_BYTES + 0x4000;
        fn put16(bytes: &mut [u8], at: usize, value: u16) {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put32(bytes: &mut [u8], at: usize, value: u32) {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn put64(bytes: &mut [u8], at: usize, value: u64) {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        let mut head = vec![0u8; 64 + 4 * 56];
        head[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x00");
        put16(&mut head, 16, 3);
        put16(&mut head, 18, 62);
        put32(&mut head, 20, 1);
        put64(&mut head, 32, 64);
        put64(&mut head, 40, sh_off);
        put16(&mut head, 52, 64);
        put16(&mut head, 54, 56);
        put16(&mut head, 56, 4);
        put16(&mut head, 58, 64);
        put16(&mut head, 60, 5);
        put32(&mut head, 64, 1);
        put32(&mut head, 68, 5);
        put64(&mut head, 72, 0);
        put64(&mut head, 80, VBASE);
        put64(&mut head, 88, VBASE);
        put64(&mut head, 96, 0x2000);
        put64(&mut head, 104, 0x2000);
        put64(&mut head, 112, 0x1000);
        put32(&mut head, 120, 1);
        put32(&mut head, 124, 6);
        put64(&mut head, 128, MAX_BOUNDED_PROOF_BYTES);
        put64(&mut head, 136, va(MAX_BOUNDED_PROOF_BYTES));
        put64(&mut head, 144, va(MAX_BOUNDED_PROOF_BYTES));
        put64(&mut head, 152, file_len - MAX_BOUNDED_PROOF_BYTES);
        put64(&mut head, 160, file_len - MAX_BOUNDED_PROOF_BYTES);
        put64(&mut head, 168, 0x1000);
        put32(&mut head, 176, 2);
        put32(&mut head, 180, 6);
        put64(&mut head, 184, dyn_off);
        put64(&mut head, 192, va(dyn_off));
        put64(&mut head, 200, va(dyn_off));
        put64(&mut head, 208, DYN_LEN);
        put64(&mut head, 216, DYN_LEN);
        put64(&mut head, 224, 8);
        put32(&mut head, 232, 0x6474_e551);
        put32(&mut head, 236, 6);
        put64(&mut head, 280, 0x10);
        let strtab = b"\0C_GetFunctionList\0printf\0".to_vec();
        let mut sections = vec![0u8; 5 * 64];
        let section =
            |sections: &mut [u8], index: usize, stype: u32, off: u64, size: u64, link: u32| {
                let at = index * 64;
                put32(sections, at + 4, stype);
                put64(sections, at + 16, va(off));
                put64(sections, at + 24, off);
                put64(sections, at + 32, size);
                put32(sections, at + 40, link);
            };
        section(&mut sections, 1, 11, sym_off, 72, 2);
        put32(&mut sections, 64 + 44, 1);
        put64(&mut sections, 64 + 56, 24);
        section(&mut sections, 2, 3, str_off, strtab.len() as u64, 0);
        section(&mut sections, 3, 5, hash_off, 24, 1);
        section(&mut sections, 4, 6, dyn_off, DYN_LEN, 2);
        put64(&mut sections, 4 * 64 + 56, 16);
        let mut dynamic_bytes = vec![0u8; DYN_LEN as usize];
        let mut entry = |at: usize, tag: i64, value: u64| {
            dynamic_bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
            dynamic_bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
        };
        entry(0, 6, va(sym_off));
        entry(16, 5, va(str_off));
        entry(32, 10, strtab.len() as u64);
        entry(48, 4, va(hash_off));
        entry(64, 11, 24);
        entry(80, 0, 0);
        let mut dynsym = vec![0u8; 72];
        dynsym[24..28].copy_from_slice(&1u32.to_le_bytes());
        dynsym[28] = 0x12;
        dynsym[30..32].copy_from_slice(&1u16.to_le_bytes());
        dynsym[32..40].copy_from_slice(&va(CODE_OFF).to_le_bytes());
        dynsym[40..48].copy_from_slice(&1u64.to_le_bytes());
        dynsym[48..52].copy_from_slice(&19u32.to_le_bytes());
        dynsym[52] = 0x10;
        let mut hash = vec![0u8; 24];
        put32(&mut hash, 0, 1);
        put32(&mut hash, 4, 3);
        put32(&mut hash, 8, 1);
        put32(&mut hash, 16, 2);
        let path = dir.join(name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        file.set_len(file_len).unwrap();
        file.write_at(&head, 0).unwrap();
        file.write_at(&[0xC3], CODE_OFF).unwrap();
        file.write_at(&dynamic_bytes, dyn_off).unwrap();
        file.write_at(&sections, sh_off).unwrap();
        file.write_at(&dynsym, sym_off).unwrap();
        file.write_at(&strtab, str_off).unwrap();
        file.write_at(&hash, hash_off).unwrap();
        path
    }

    /// A past-retention provider counts: its export tables sit past
    /// the prefix retention, so prefix-only code refuses it for size
    /// while the ranged proof resolves the export. Kills the old
    /// `exports_matching_bounded` call in target readability.
    #[test]
    fn target_readability_counts_a_past_retention_provider() {
        use crate::fixture_guard::DieWithParent as _;
        use std::io::Read as _;

        let dir = tempfile::tempdir().expect("a fixture directory");
        let grown = write_scattered_provider(dir.path(), "libscattered.so");
        let mapper_c = dir.path().join("mapper.c");
        std::fs::write(
            &mapper_c,
            r#"
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) return 1;
    off_t len = lseek(fd, 0, SEEK_END);
    void *p = mmap(NULL, (size_t)len, PROT_READ | PROT_EXEC, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) return 2;
    if (write(STDOUT_FILENO, "R", 1) != 1) return 3;
    pause();
    return 0;
}
"#,
        )
        .unwrap();
        let mapper = dir.path().join("mapper");
        assert!(
            std::process::Command::new("gcc")
                .args(["-O2", "-o"])
                .arg(&mapper)
                .arg(&mapper_c)
                .status()
                .unwrap()
                .success()
        );
        let mut child = std::process::Command::new(&mapper)
            .arg(&grown)
            .stdout(std::process::Stdio::piped())
            .die_with_parent()
            .spawn()
            .expect("the mapping child spawns");
        let mut ready = [0u8; 1];
        child
            .stdout
            .as_mut()
            .expect("the child pipes readiness")
            .read_exact(&mut ready)
            .expect("the child maps before the proof runs");
        assert_eq!(ready, [b'R']);

        let providers = assess_target_readability(child.id())
            .expect("a provable past-retention provider is never refused for size");
        assert!(providers >= 1, "the scattered provider counts: {providers}");
        child.kill().expect("the mapping child dies");
        child.wait().expect("the mapping child is reaped");
    }

    /// The self-probe anchor still binds: the observer's own libc (or
    /// its own text on static builds) offers an attach offset.
    #[test]
    fn self_probe_anchor_binds() {
        let (path, offset) = self_probe_anchor().expect("the anchor binds");
        if path.to_string_lossy().contains("libc") {
            assert!(offset > 0, "getpid sits past the headers: {offset:#x}");
        }
    }

    /// HIGH-5: a restrictive sysctl is only a limit for a process that
    /// lacks the capability which lifts it. As root on stock Ubuntu
    /// (`perf_event_paranoid=4`, `ptrace_scope=1`) neither row limits the
    /// capture, so neither may fail `--extra-strict`; unprivileged, both
    /// still warn, and `ptrace_scope=3` binds even root. The paranoid half
    /// runs through the row's own constructor on the singles (below-6.9)
    /// branch, where the lift still applies.
    #[test]
    fn a_sysctl_lifted_by_a_held_capability_is_not_a_warning() {
        let paranoid = |held| {
            paranoid_status(
                Ok("4\n".into()),
                "/proc/sys/kernel/perf_event_paranoid",
                held,
                false,
            )
        };
        let Status::Ok(detail) = paranoid(true) else {
            panic!(
                "CAP_SYS_ADMIN lifts perf_event_paranoid: {:?}",
                paranoid(true)
            );
        };
        assert!(detail.starts_with("4 - "), "{detail}");
        assert!(
            detail.contains("this process has CAP_SYS_ADMIN"),
            "{detail}"
        );
        assert!(matches!(paranoid(false), Status::Warn(_)));

        let ptrace = |value: &str, held| {
            sysctl_status(
                Ok(value.into()),
                "/proc/sys/kernel/yama/ptrace_scope",
                1,
                "same-uid non-descendants need CAP_SYS_PTRACE",
                Some(SysctlLift {
                    capability: "CAP_SYS_PTRACE",
                    up_to: 2,
                    held,
                }),
            )
        };
        assert!(matches!(ptrace("1", true), Status::Ok(_)));
        assert!(matches!(ptrace("1", false), Status::Warn(_)));
        assert!(matches!(ptrace("3", true), Status::Warn(_)));
    }

    /// F3 + DR-K8S-3: on a multi-capable kernel paranoid does not
    /// gate uprobe-multi links — every probe attaches through them now —
    /// but at 3 or above it still refuses `perf_event_open` without
    /// CAP_SYS_ADMIN, which only the singles fallback uses. So the row
    /// warns there unless CAP_SYS_ADMIN is held, scopes the need to
    /// `--attach-backend singles`, and never claims the lane's probes
    /// need it.
    #[test]
    fn paranoid_row_on_multi_kernels_names_what_still_needs_cap_sys_admin() {
        let row = |value: &str, held| {
            paranoid_status(
                Ok(value.into()),
                "/proc/sys/kernel/perf_event_paranoid",
                held,
                true,
            )
        };
        for value in ["3\n", "4\n"] {
            let Status::Warn(detail) = row(value, false) else {
                panic!(
                    "paranoid {value:?} without CAP_SYS_ADMIN must warn: {:?}",
                    row(value, false)
                );
            };
            assert!(
                detail.starts_with(&format!("{} - ", value.trim())),
                "{detail}"
            );
            assert!(detail.contains("uprobe-multi"), "{detail}");
            assert!(detail.contains("--attach-backend singles"), "{detail}");
            assert!(!detail.contains("uretprobe self-probe"), "{detail}");
            assert!(!detail.contains("live-discovery"), "{detail}");
            assert!(!detail.contains("suffice"), "{detail}");
            let Status::Ok(detail) = row(value, true) else {
                panic!(
                    "CAP_SYS_ADMIN lifts paranoid {value:?}: {:?}",
                    row(value, true)
                );
            };
            assert!(detail.contains("CAP_SYS_ADMIN"), "{detail}");
            assert!(detail.contains("singles fallback"), "{detail}");
        }
        for value in ["-1\n", "0\n", "1\n", "2\n"] {
            let Status::Ok(detail) = row(value, false) else {
                panic!(
                    "paranoid {value:?} gates nothing for CAP_PERFMON: {:?}",
                    row(value, false)
                );
            };
            assert!(detail.contains("CAP_BPF+CAP_PERFMON suffice"), "{detail}");
        }
        assert!(matches!(row("x\n", false), Status::Warn(_)));
    }

    /// DR-K8S-1: the `PID namespace` row. Initial is `ok`; a nested or
    /// unreadable namespace warns (cgroup/system captures stay PARTIAL)
    /// and FAILs when `--pid` was requested, because that capture is
    /// refused. The FAIL gates the exit code, names the refusal on the
    /// verdict line, and keeps the tier below T4.
    #[test]
    fn the_pid_namespace_row_refuses_a_requested_pid_scope_outside_the_initial_namespace() {
        use crate::pidns::{ObserverPidNs, PidNumbering, ProcView};
        let with = |observer| PidNumbering {
            observer,
            proc_view: ProcView::Own,
        };
        let initial = pid_namespace_check(&PidNumbering::agreeing(), true);
        assert_eq!(initial.name, PID_NAMESPACE_ROW);
        assert!(
            matches!(&initial.status, Status::Ok(d) if d.starts_with("initial")),
            "{initial:?}"
        );
        let foreign = PidNumbering {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Foreign("/proc/self: gone".into()),
        };
        for numbering in [
            with(ObserverPidNs::Nested),
            with(ObserverPidNs::Unknown("gone".into())),
            foreign.clone(),
        ] {
            let observer = &numbering.observer;
            let Status::Warn(detail) = pid_namespace_check(&numbering, false).status else {
                panic!("{observer:?} without --pid must warn");
            };
            assert!(detail.starts_with(observer.label()), "{detail}");
            assert!(detail.contains("pid_namespace"), "{detail}");
            let Status::Fail(detail) = pid_namespace_check(&numbering, true).status else {
                panic!("{observer:?} with --pid must fail");
            };
            assert!(detail.contains("pid-namespace-mismatch"), "{detail}");
        }
        // DR-RETRO-PIDNS-2: a /proc with no entry for this observer fails
        // the row for every scope, saying every capture except inventory
        // --system is refused (inventory --system warns and carries the
        // pid namespace gap instead: inventory/mod.rs lets that scope
        // through, run.rs refuses every classic scope by name).
        let unserved = PidNumbering {
            observer: ObserverPidNs::Unknown("gone".into()),
            proc_view: ProcView::Unserved("/proc/self: ENOENT".into()),
        };
        for pid_requested in [false, true] {
            let Status::Fail(detail) = pid_namespace_check(&unserved, pid_requested).status else {
                panic!("an unserved /proc must fail the row");
            };
            assert!(
                detail.contains("every capture except inventory --system is refused"),
                "{detail}"
            );
            assert!(
                detail.contains("inventory --system warns and carries the pid namespace gap"),
                "{detail}"
            );
            assert!(
                detail.contains(
                    "/proc numbering foreign, no entry for this process: /proc/self: ENOENT"
                ),
                "{detail}"
            );
        }
        let unknown = pid_namespace_check(&with(ObserverPidNs::Unknown("gone".into())), false);
        let foreign_row = pid_namespace_check(&foreign, false);
        assert!(
            matches!(&foreign_row.status, Status::Warn(d) if d.contains("/proc numbering foreign: /proc/self: gone")),
            "{foreign_row:?}"
        );
        assert!(
            matches!(&unknown.status, Status::Warn(d) if d.contains("(gone)")),
            "{unknown:?}"
        );

        let ok_row = |name: &str| Check {
            name: name.into(),
            status: Status::Ok("ok".into()),
        };
        let mut checks = vec![
            ok_row("BPF map create"),
            ok_row(UPROBE_ATTACH_SELF_ROW),
            ok_row("host program preflight"),
            ok_row("target readability"),
            ok_row("lifecycle preflight"),
            ok_row("scope preflight"),
            pid_namespace_check(&PidNumbering::agreeing(), true),
            ok_row("uprobe-multi attach (own libc)"),
        ];
        assert_eq!(verdict(&checks), 0);
        assert_eq!(capability_tier(&checks).tier, CapabilityTier::T4);
        assert!(!verdict_line(&checks).contains("PID scope"));
        checks[6] = pid_namespace_check(&with(ObserverPidNs::Nested), false);
        assert_eq!(verdict(&checks), 0, "a warning does not gate");
        assert!(
            verdict_line(&checks).starts_with("verdict: capture available; "),
            "{}",
            verdict_line(&checks)
        );
        assert!(verdict_line(&checks).contains("PID scope unavailable"));
        checks[6] = pid_namespace_check(&with(ObserverPidNs::Nested), true);
        assert_eq!(verdict(&checks), 1, "a refused --pid lane gates");
        assert_eq!(capability_tier(&checks).tier, CapabilityTier::T3);
        assert!(verdict_line(&checks).contains("PID scope unavailable"));
    }

    /// F3: below the multi floor the per-probe path still needs the old
    /// rule — restrictive paranoid warns verbatim, `CAP_SYS_ADMIN` lifts.
    #[test]
    fn paranoid_row_keeps_the_sysadmin_rule_below_the_multi_floor() {
        let warn = paranoid_status(
            Ok("4\n".into()),
            "/proc/sys/kernel/perf_event_paranoid",
            false,
            false,
        );
        let Status::Warn(detail) = warn else {
            panic!("the per-probe path must still warn: {warn:?}");
        };
        assert!(
            detail.contains("uprobes need CAP_SYS_ADMIN on this host"),
            "{detail}"
        );
        assert!(
            matches!(
                paranoid_status(
                    Ok("4\n".into()),
                    "/proc/sys/kernel/perf_event_paranoid",
                    true,
                    false,
                ),
                Status::Ok(_)
            ),
            "CAP_SYS_ADMIN still lifts paranoid below 6.9"
        );
    }

    // T2 extra-strict (RED): any Warn refuses, even where the default
    // verdict stays green.
    #[test]
    fn extra_strict_refuses_on_any_warn() {
        let checks = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            Check {
                name: "kernel.perf_event_paranoid".into(),
                status: Status::Warn("4 - needs privilege".into()),
            },
        ];
        assert_eq!(verdict(&checks), 0, "default verdict tolerates warns");
        assert_eq!(verdict_extra_strict(&checks), 1);
        let names: Vec<&str> = extra_strict_violations(&checks)
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        assert_eq!(names, vec!["kernel.perf_event_paranoid"]);
    }

    // T2 extra-strict (RED): a Fail outside the gated rows refuses too.
    #[test]
    fn extra_strict_refuses_on_fail_outside_gated_rows() {
        let checks = vec![Check {
            name: "kernel release".into(),
            status: Status::Fail("below floor".into()),
        }];
        assert_eq!(verdict(&checks), 0, "kernel release is not a gated row");
        assert_eq!(verdict_extra_strict(&checks), 1);
        assert_eq!(extra_strict_violations(&checks).len(), 1);
    }

    // T2 extra-strict (RED): Ok and NotApplicable rows never violate.
    #[test]
    fn extra_strict_passes_all_ok_and_not_applicable() {
        let checks = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            Check {
                name: "target readability".into(),
                status: Status::NotApplicable("no --pid".into()),
            },
        ];
        assert_eq!(verdict_extra_strict(&checks), 0);
        assert!(extra_strict_violations(&checks).is_empty());
    }

    // T2 extra-strict (RED): the render names every violating row.
    // HIGH-5: `loader timing (dlopen): unproven` used to be the sample warn
    // here; it is a by-design limit of this build now listed as not counted,
    // so a genuine host warning stands in for it.
    #[test]
    fn extra_strict_render_names_violating_rows() {
        let checks = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Fail("EPERM".into()),
            },
            Check {
                name: "live export reads".into(),
                status: Status::Warn("unavailable".into()),
            },
            Check {
                name: "loader timing (dlopen)".into(),
                status: Status::Warn("unproven".into()),
            },
        ];
        let out = render_extra_strict(&checks);
        let refusal = out
            .lines()
            .find(|line| line.starts_with("extra-strict refusal:"))
            .unwrap_or_else(|| panic!("refusal line missing: {out:?}"));
        assert!(refusal.contains("BPF map create"), "{out:?}");
        assert!(refusal.contains("live export reads"), "{out:?}");
        assert!(refusal.contains("2 qualification violation"), "{out:?}");
        assert!(!refusal.contains("loader timing (dlopen)"), "{out:?}");
        assert!(
            out.contains(
                "extra-strict: not counted (limits of this build, the same on every host): \
                 loader timing (dlopen)"
            ),
            "{out:?}"
        );
    }

    // T2 extra-strict (RED): a clean render says so explicitly.
    #[test]
    fn extra_strict_render_clean_states_no_violations() {
        let checks = vec![Check {
            name: "BPF map create".into(),
            status: Status::Ok("created".into()),
        }];
        let out = render_extra_strict(&checks);
        assert!(
            out.contains("extra-strict: no qualification violations"),
            "{out:?}"
        );
        assert!(!out.contains("refusal"), "{out:?}");
    }

    // SYSPLAN residual F-59 (RED): render() sanitizes newlines in details so
    // one check can never forge a second output line.
    #[test]
    fn render_sanitizes_newlines_in_check_details() {
        let out = render(&[Check {
            name: "probe row".into(),
            status: Status::Fail("first line\nverdict: forged".into()),
        }]);
        assert!(
            !out.lines().any(|l| l == "verdict: forged"),
            "raw injected line survived render: {out:?}"
        );
        assert!(
            out.contains("first line\\nverdict: forged"),
            "detail must survive escaped on its own row: {out:?}"
        );
        assert!(
            out.lines().count() == 8,
            "one check must render six summary lines + one row + verdict: {out:?}"
        );
    }

    #[test]
    fn counter_modes_footer_names_availability_per_verdict() {
        use crate::attach::BpfLoopVerdict;
        // Builds without embedded counter objects (WIDE, SMALL) keep the
        // not-enabled line; the ordinary build names the modes available.
        let available_marker = if cfg!(p11scope_counter_objects) {
            "counter modes: available"
        } else {
            "not enabled in this build"
        };
        for (verdict, marker) in [
            (BpfLoopVerdict::Available, available_marker),
            (
                BpfLoopVerdict::Unavailable("test old kernel".into()),
                "counter-mode-unavailable-on-kernel",
            ),
            (
                BpfLoopVerdict::Unknown("test no privilege".into()),
                "test no privilege",
            ),
        ] {
            let line = counter_modes_footer(&verdict);
            assert!(line.starts_with("counter modes: "), "{line:?}");
            assert!(line.ends_with('\n'), "{line:?}");
            assert_eq!(line.lines().count(), 1, "{line:?}");
            assert!(line.contains(marker), "{line:?}");
        }
        // The Available line states the kernel fact behind the verdict.
        assert!(
            counter_modes_footer(&BpfLoopVerdict::Available)
                .contains("the kernel provides bpf_loop (helper 181)")
        );

        // The refusal token appears only on proven absence.
        assert!(
            !counter_modes_footer(&BpfLoopVerdict::Available)
                .contains("counter-mode-unavailable-on-kernel")
        );
        assert!(
            !counter_modes_footer(&BpfLoopVerdict::Unknown("x".into()))
                .contains("counter-mode-unavailable-on-kernel")
        );
        // The ordinary build names every available mode.
        if cfg!(p11scope_counter_objects) {
            let line = counter_modes_footer(&BpfLoopVerdict::Available);
            for mode in ["counts", "timestamps", "latency"] {
                assert!(line.contains(mode), "{line:?}");
            }
            // The Available line scopes the claim: the kernel verifier
            // still has to accept the counter programs (6.1 rejects them).
            assert!(
                line.contains("subject to the kernel verifier accepting the counter programs"),
                "{line:?}"
            );
        }
    }

    #[test]
    fn counter_modes_footer_with_preflight_reports_load_verdicts() {
        use crate::attach::BpfLoopVerdict;
        use p11scope_ebpf_common::CounterMode;
        let loads = |results: [Result<(), String>; 3]| {
            [
                CounterMode::Counts,
                CounterMode::Timestamps,
                CounterMode::Latency,
            ]
            .into_iter()
            .zip(results)
            .collect::<Vec<_>>()
        };
        let oks = loads([Ok(()), Ok(()), Ok(())]);
        let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&oks));
        if cfg!(p11scope_counter_objects) {
            assert!(
                line.contains("counter objects load on this kernel"),
                "{line:?}"
            );
        } else {
            assert!(line.contains("not enabled in this build"), "{line:?}");
        }
        assert_eq!(line.lines().count(), 1, "{line:?}");
        // A proven old-kernel token replaces the availability sentence.
        let refused = loads([
            Err("counter-mode-unavailable-on-kernel: the kernel verifier rejected a counter program as too complex (E2BIG)".to_string()),
            Ok(()),
            Ok(()),
        ]);
        let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&refused));
        if cfg!(p11scope_counter_objects) {
            assert!(
                line.starts_with("counter modes: counter-mode-unavailable-on-kernel:"),
                "{line:?}"
            );
            assert_eq!(line.lines().count(), 1, "{line:?}");
        } else {
            assert!(line.contains("not enabled in this build"), "{line:?}");
        }
        // A proven memory-limit refusal replaces the sentence too.
        let capped = loads([
            Err("counter-memory-limit: mode latency P 256 fixed 1 bytes per-bank 2 bytes affordable ceiling 3 endpoints (requested 4)".to_string()),
            Ok(()),
            Ok(()),
        ]);
        let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&capped));
        if cfg!(p11scope_counter_objects) {
            assert!(
                line.starts_with("counter modes: counter-memory-limit:"),
                "{line:?}"
            );
            assert_eq!(line.lines().count(), 1, "{line:?}");
        } else {
            assert!(line.contains("not enabled in this build"), "{line:?}");
        }
        // An unproven load failure names its mode and itself instead of
        // falling back to the "available" sentence (C1: the fallback hid
        // a real gate-1 load error behind the probe sentence).
        let unproven = loads([
            Err("counter object load failed (Operation not permitted (os error 1))".to_string()),
            Ok(()),
            Ok(()),
        ]);
        let line = counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&unproven));
        if cfg!(p11scope_counter_objects) {
            assert!(
                line.starts_with("counter modes: counts: counter object load failed ("),
                "{line:?}"
            );
            assert!(!line.contains("available"), "{line:?}");
            assert_eq!(line.lines().count(), 1, "{line:?}");
        } else {
            assert!(line.contains("not enabled in this build"), "{line:?}");
        }
        // The named mode is the failed one, not always the first.
        let unproven_late = loads([
            Ok(()),
            Err("counter object load failed (broken)".to_string()),
            Ok(()),
        ]);
        let line =
            counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, Some(&unproven_late));
        if cfg!(p11scope_counter_objects) {
            assert!(
                line.starts_with("counter modes: timestamps: counter object load failed ("),
                "{line:?}"
            );
            assert_eq!(line.lines().count(), 1, "{line:?}");
        } else {
            assert!(line.contains("not enabled in this build"), "{line:?}");
        }
        // Other verdicts ignore the preflight.
        assert_eq!(
            counter_modes_footer_with_preflight(
                &BpfLoopVerdict::Unavailable("test old kernel".into()),
                Some(&oks)
            ),
            counter_modes_footer(&BpfLoopVerdict::Unavailable("test old kernel".into()))
        );
        assert_eq!(
            counter_modes_footer_with_preflight(&BpfLoopVerdict::Available, None),
            counter_modes_footer(&BpfLoopVerdict::Available)
        );
    }

    fn concise_checks() -> Vec<Check> {
        // The failure detail deliberately names no errno: the EPERM Next
        // step depends on privilege (see next_step_for), which the test
        // runner's own uid must not decide.
        vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Fail("out of memory".into()),
            },
            Check {
                name: "kernel release".into(),
                status: Status::Ok("7.0.0 (informational)".into()),
            },
            Check {
                name: "kernel.yama.ptrace_scope".into(),
                status: Status::Warn("1 - needs CAP_SYS_PTRACE".into()),
            },
            Check {
                name: "run initial-set capture".into(),
                status: Status::NotApplicable("not in this build".into()),
            },
            Check {
                name: "target readability".into(),
                status: Status::NotApplicable("no --pid".into()),
            },
        ]
    }

    #[test]
    fn concise_default_shows_verdict_failures_warnings_next_and_hint() {
        let text = render_concise(&concise_checks());
        let first = text.lines().next().unwrap();
        assert_eq!(first, "Doctor: requested lane unavailable.", "{text}");
        assert!(text.contains("verdict: capture unavailable"), "{text}");
        assert!(text.contains("BPF map create"), "{text}");
        assert!(text.contains("FAIL"), "{text}");
        assert!(text.contains("kernel.yama.ptrace_scope"), "{text}");
        assert!(!text.contains("kernel release"), "{text}");
        assert!(!text.contains("capability tier:"), "{text}");
        assert!(!text.contains("Target:"), "{text}");
        assert!(!text.contains("n/a"), "{text}");
        assert!(!text.contains("target readability"), "{text}");
        assert!(
            text.contains("Next: review BPF map create in the checks below"),
            "{text}"
        );
        assert!(
            text.ends_with(&format!("{}\n", crate::cli::VERBOSE_HINT)),
            "{text}"
        );
        assert!(!text.as_bytes().contains(&0x1b), "{text}");
    }

    #[test]
    fn concise_healthy_points_at_the_capture() {
        let checks = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            Check {
                name: "target loader build".into(),
                status: Status::Warn("unbound".into()),
            },
            Check {
                name: "run initial-set capture".into(),
                status: Status::NotApplicable("not in this build".into()),
            },
        ];
        let text = render_concise(&checks);
        assert!(
            text.starts_with("Doctor: requested-lane checks passed.\n"),
            "{text}"
        );
        assert!(text.contains("target loader build"), "{text}");
        assert!(
            text.contains(&format!("Next: {ACTIONABLE_NEXT}.")),
            "{text}"
        );
        assert!(
            text.ends_with(&format!("{}\n", crate::cli::VERBOSE_HINT)),
            "{text}"
        );
    }

    #[test]
    fn concise_healthy_without_warnings_points_at_scope_assessment() {
        // README's doctor block: a healthy host with no warning rows
        // names scope assessment, not a capture command.
        let checks = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            Check {
                name: "run initial-set capture".into(),
                status: Status::NotApplicable("not in this build".into()),
            },
            Check {
                name: "target readability".into(),
                status: Status::NotApplicable("no --pid".into()),
            },
        ];
        let text = render_concise(&checks);
        assert!(
            text.starts_with("Doctor: requested-lane checks passed.\n"),
            "{text}"
        );
        assert!(
            text.contains("Next: choose --pid <PID> or --cgroup <PATH> to assess a target scope."),
            "{text}"
        );
    }

    #[test]
    fn nested_pid_scope_warn_suggests_cgroup_not_pid() {
        let healthy = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            Check {
                name: "target loader build".into(),
                status: Status::Warn("unbound".into()),
            },
        ];
        let normal = next_line(&healthy, false, None);
        assert!(normal.contains("--pid"), "{normal}");
        assert!(normal.contains(ACTIONABLE_NEXT), "{normal}");
        let nested_numbering = crate::pidns::PidNumbering {
            observer: crate::pidns::ObserverPidNs::Nested,
            proc_view: crate::pidns::ProcView::Own,
        };
        let nested_row = pid_namespace_check(&nested_numbering, false);
        assert!(
            matches!(&nested_row.status, Status::Warn(_)),
            "{nested_row:?}"
        );
        let nested = vec![
            Check {
                name: "BPF map create".into(),
                status: Status::Ok("created".into()),
            },
            nested_row,
        ];
        let text = next_line(&nested, false, None);
        assert!(text.contains("--cgroup"), "{text}");
        assert!(!text.contains("--pid"), "{text}");
        let concise = render_concise(&nested);
        assert!(concise.contains("PID scope unavailable"), "{concise}");
        let next = concise
            .lines()
            .find(|line| line.starts_with("Next: "))
            .unwrap();
        assert!(next.contains("--cgroup"), "{concise}");
        assert!(!next.contains("--pid"), "{concise}");
    }

    #[test]
    fn verbose_render_keeps_every_row_and_quiet_keeps_only_doctor() {
        let checks = concise_checks();
        let verbose = render(&checks);
        assert!(verbose.contains("capability tier:"), "{verbose}");
        assert!(verbose.contains("kernel release"), "{verbose}");
        assert!(verbose.contains("run initial-set capture"), "{verbose}");
        assert!(verbose.contains("target readability"), "{verbose}");
        assert!(!verbose.contains(crate::cli::VERBOSE_HINT), "{verbose}");
        // The concise and verbose Next lines agree.
        let next = |text: &str| {
            text.lines()
                .find(|line| line.starts_with("Next: "))
                .unwrap()
                .to_string()
        };
        assert_eq!(
            next(&render_concise(&checks)),
            next(&verbose),
            "concise and verbose disagree"
        );
        assert_eq!(
            render_quiet(&checks),
            "Doctor: requested lane unavailable.\n"
        );
    }

    /// Twins for the userns cause in the concise default. Detected: the
    /// one plain cause line heads the output, every other FAIL row stays
    /// grouped beneath it, the user-namespace row itself is promoted to
    /// the header (never repeated), and Next names the host remedy, never
    /// a grant or sudo. Not detected: the render is exactly the old
    /// shape — no cause line, no group header, the failing row's own
    /// Next — and the verbose render carries the row with its detail.
    #[test]
    fn concise_groups_failures_under_the_proven_userns_cause() {
        use crate::userns::ObserverUserNs;
        let mut detected = concise_checks();
        detected.push(user_namespace_check(&ObserverUserNs::Nested));
        let text = render_concise(&detected);
        let cause = format!("cause: {}", crate::userns::CAUSE_LINE);
        assert!(text.contains(&cause), "{text}");
        assert!(text.contains("failing checks:\n"), "{text}");
        assert!(text.contains("BPF map create"), "{text}");
        assert!(text.contains("FAIL"), "{text}");
        assert!(
            !text.contains("user namespace ."),
            "the cause row is the header, never repeated as a dotted row: {text}"
        );
        assert!(
            text.contains("kernel.yama.ptrace_scope"),
            "warnings stay: {text}"
        );
        let next = text
            .lines()
            .find(|line| line.starts_with("Next: "))
            .unwrap();
        assert!(
            next.contains(crate::userns::NEXT_STEP),
            "Next names the host remedy: {text}"
        );
        assert!(!next.contains("sudo"), "{text}");
        assert!(!next.contains("setcap"), "{text}");
        assert!(
            text.ends_with(&format!("{}\n", crate::cli::VERBOSE_HINT)),
            "{text}"
        );
        assert_eq!(verdict(&detected), 1);
        // The verbose render keeps the row with its full detail.
        let verbose = render(&detected);
        assert!(verbose.contains(USER_NAMESPACE_ROW), "{verbose}");
        assert!(verbose.contains(crate::userns::CAUSE_LINE), "{verbose}");
        // The not-detected twin: initial and unknown namespaces render
        // the old shape, with the failing row's own Next. The Unknown
        // warning renders (the Initial Ok stays verbose-only): a
        // regression downgrading Unknown to Ok must fail here.
        for (numbering, shows_row) in [
            (ObserverUserNs::Initial, false),
            (ObserverUserNs::Unknown("probe withheld".to_string()), true),
        ] {
            let mut checks = concise_checks();
            checks.push(user_namespace_check(&numbering));
            let text = render_concise(&checks);
            assert!(!text.contains("cause: "), "{numbering:?}: {text}");
            assert!(!text.contains("failing checks:"), "{numbering:?}: {text}");
            assert_eq!(
                text.contains("user namespace"),
                shows_row,
                "{numbering:?}: {text}"
            );
            assert!(
                text.contains("Next: review BPF map create in the checks below"),
                "{numbering:?}: {text}"
            );
        }
    }

    /// No dangling group header: a proven userns cause with zero other
    /// FAIL rows prints `cause:` without an empty `failing checks:`
    /// group — a nested namespace with working BPF must not show a
    /// header with no rows beneath it.
    #[test]
    fn userns_cause_with_no_other_failures_omits_empty_group_header() {
        use crate::userns::ObserverUserNs;
        let checks = vec![user_namespace_check(&ObserverUserNs::Nested)];
        let text = render_concise(&checks);
        assert!(
            text.contains(&format!("cause: {}", crate::userns::CAUSE_LINE)),
            "{text}"
        );
        assert!(!text.contains("failing checks:"), "{text}");
        let next = text
            .lines()
            .find(|line| line.starts_with("Next: "))
            .unwrap();
        assert!(next.contains(crate::userns::NEXT_STEP), "{text}");
        assert_eq!(verdict(&checks), 1);
    }

    #[test]
    fn empty_capabilities_warn_while_a_read_failure_stays_distinct() {
        // Empty: every minimal capability named with what it enables,
        // never "needs root".
        let Status::Warn(detail) = capabilities_status(Ok(0), Some(true)) else {
            panic!("empty capabilities must warn");
        };
        for cap in &crate::caps::MINIMAL_LIVE {
            assert!(detail.contains(&crate::caps::needs_line(cap)), "{detail}");
        }
        assert!(!detail.contains("needs root"), "{detail}");
        assert_eq!(
            capabilities_status(Err("cannot read".into()), Some(true)),
            Status::Warn("cannot read".into())
        );
        // Partial: the missing capabilities warn, even with some held.
        assert!(matches!(
            capabilities_status(Ok((1u64 << 2) | (1u64 << 19) | (1u64 << 39)), Some(true)),
            Status::Warn(_)
        ));
    }

    /// The kernel accepts `CAP_SYS_ADMIN` for BPF, perf and
    /// checkpoint/restore, so a set it covers reads sufficient: the
    /// three covered names are never listed as missing, and the row
    /// says the set is sufficient plus the narrower five-capability
    /// note, in one line.
    #[test]
    fn admin_effective_covers_bpf_perf_and_checkpoint_restore() {
        use crate::caps;
        let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT)
            | (1u64 << caps::CAP_DAC_READ_SEARCH_BIT)
            | (1u64 << caps::CAP_SYS_PTRACE_BIT);
        let Status::Ok(detail) = capabilities_status(Ok(mask), Some(true)) else {
            panic!("an admin-covered set must read sufficient");
        };
        assert!(detail.contains("sufficient"), "{detail}");
        assert!(detail.contains("five-capability"), "{detail}");
        assert!(!detail.contains("missing"), "{detail}");
        assert_eq!(detail.lines().count(), 1, "{detail}");
    }

    /// The cover is exact: `CAP_SYS_ADMIN` alone still warns, naming
    /// only the two capabilities it does not cover.
    #[test]
    fn admin_alone_still_warns_for_dac_and_ptrace_only() {
        use crate::caps;
        let needs = |bit: u32| {
            let cap = caps::MINIMAL_LIVE
                .iter()
                .find(|cap| cap.bit == bit)
                .unwrap();
            caps::needs_line(cap)
        };
        let Status::Warn(detail) =
            capabilities_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true))
        else {
            panic!("admin alone must warn");
        };
        assert!(
            detail.contains(&needs(caps::CAP_DAC_READ_SEARCH_BIT)),
            "{detail}"
        );
        assert!(
            detail.contains(&needs(caps::CAP_SYS_PTRACE_BIT)),
            "{detail}"
        );
        for covered in ["CAP_BPF", "CAP_PERFMON", "CAP_CHECKPOINT_RESTORE"] {
            assert!(!detail.contains(&format!("needs {covered}")), "{detail}");
        }
    }

    /// Per-capability twins: each missing capability warns with its
    /// exact `needs` clause; only the complete set reads Ok.
    #[test]
    fn partial_capabilities_warn_with_each_missing_capability() {
        use crate::caps;
        let full = caps::minimal_live_mask();
        assert!(matches!(
            capabilities_status(Ok(full), Some(true)),
            Status::Ok(_)
        ));
        assert!(matches!(
            capabilities_status(Ok(u64::MAX), Some(true)),
            Status::Ok(_)
        ));
        for cap in &caps::MINIMAL_LIVE {
            let Status::Warn(detail) =
                capabilities_status(Ok(full & !(1u64 << cap.bit)), Some(true))
            else {
                panic!("{} missing must warn", cap.name);
            };
            assert!(detail.contains(&caps::needs_line(cap)), "{detail}");
            for other in &caps::MINIMAL_LIVE {
                if other.bit != cap.bit {
                    assert!(!detail.contains(&caps::needs_line(other)), "{detail}");
                }
            }
        }
    }

    /// The recipe row: the exact one-line setcap command, warning
    /// while any minimal-live capability is missing.
    #[test]
    fn setcap_row_renders_the_one_line_recipe() {
        use crate::caps;
        let binary = "/usr/bin/p11scope";
        let recipe = caps::setcap_command(binary);
        assert_eq!(
            setcap_status(Ok(caps::minimal_live_mask()), binary, Some(true)),
            Status::Ok(recipe.clone())
        );
        assert_eq!(
            setcap_status(Ok(u64::MAX), binary, Some(true)),
            Status::Ok(recipe.clone())
        );
        let Status::Warn(detail) = setcap_status(Ok(0), binary, Some(true)) else {
            panic!("empty capabilities must warn the recipe");
        };
        for cap in &caps::MINIMAL_LIVE {
            assert!(detail.contains(cap.name), "{detail}");
        }
        assert!(detail.contains(&recipe), "{detail}");
        assert_eq!(
            setcap_status(Err("cannot read".into()), binary, Some(true)),
            Status::Warn("cannot read".into())
        );
    }

    /// The recipe row agrees with the capabilities row: an
    /// admin-covered set reads Ok, never Warn — while an admin-only
    /// mask warns with exactly the uncovered names.
    #[test]
    fn setcap_row_ok_when_admin_covers_the_live_set() {
        use crate::caps;
        let binary = "/usr/bin/p11scope";
        let mask = (1u64 << caps::CAP_SYS_ADMIN_BIT)
            | (1u64 << caps::CAP_DAC_READ_SEARCH_BIT)
            | (1u64 << caps::CAP_SYS_PTRACE_BIT);
        assert_eq!(
            setcap_status(Ok(mask), binary, Some(true)),
            Status::Ok(caps::setcap_command(binary))
        );
        let Status::Warn(detail) =
            setcap_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), binary, Some(true))
        else {
            panic!("admin alone must warn the recipe");
        };
        assert!(
            detail.contains("CAP_DAC_READ_SEARCH, CAP_SYS_PTRACE"),
            "{detail}"
        );
        assert!(!detail.contains("CAP_BPF"), "{detail}");
        assert!(!detail.contains("CAP_PERFMON"), "{detail}");
        assert!(!detail.contains("CAP_CHECKPOINT_RESTORE"), "{detail}");
    }

    /// Inside a container the recipe row names the `docker run`
    /// flags, never `sudo setcap`: a container has no setcap-able host
    /// binary. The missing names still list exactly the uncovered
    /// capabilities, and a complete set reads Ok.
    #[test]
    fn container_recipe_names_docker_flags_never_setcap() {
        let Status::Warn(detail) = container_flags_status(Ok(0), Some(true)) else {
            panic!("empty capabilities must warn the flags");
        };
        assert!(detail.contains("missing CAP_BPF"), "{detail}");
        assert!(detail.contains("--cap-drop ALL --cap-add BPF"), "{detail}");
        assert!(detail.contains("--cap-add DAC_READ_SEARCH"), "{detail}");
        assert!(!detail.contains("setcap"), "{detail}");
        assert!(!detail.contains("sudo"), "{detail}");
        let Status::Ok(detail) =
            container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true))
        else {
            panic!("a complete set must read Ok");
        };
        assert!(detail.contains("--cap-drop ALL"), "{detail}");
        assert!(!detail.contains("setcap"), "{detail}");
        // An admin-covered set reads Ok here too, like the setcap row.
        let admin = (1u64 << crate::caps::CAP_SYS_ADMIN_BIT)
            | (1u64 << crate::caps::CAP_DAC_READ_SEARCH_BIT)
            | (1u64 << crate::caps::CAP_SYS_PTRACE_BIT);
        assert!(matches!(
            container_flags_status(Ok(admin), Some(true)),
            Status::Ok(_)
        ));
    }

    /// The container recipe names the file grants a host-owned mount
    /// needs for `-o`: the live set alone cannot create or hand over
    /// files there.
    #[test]
    fn container_recipe_names_the_file_grants_for_host_mounts() {
        let Status::Ok(detail) =
            container_flags_status(Ok(crate::caps::minimal_live_mask()), Some(true))
        else {
            panic!("a complete set must read Ok");
        };
        for grant in ["DAC_OVERRIDE", "CHOWN", "FOWNER"] {
            assert!(detail.contains(grant), "{detail}");
        }
        let Status::Warn(detail) = container_flags_status(Ok(0), Some(true)) else {
            panic!("empty capabilities must warn the flags");
        };
        for grant in ["DAC_OVERRIDE", "CHOWN", "FOWNER"] {
            assert!(detail.contains(grant), "{detail}");
        }
    }

    /// Container detection: the image environment wins, `/.dockerenv`
    /// is the fallback for hand-rolled containers, anything else runs
    /// the host path.
    #[test]
    fn container_detection_prefers_the_image_env_with_dockerenv_fallback() {
        assert!(in_container(Some("1"), false, false));
        assert!(in_container(Some("1"), true, false));
        assert!(in_container(None, true, false));
        assert!(!in_container(None, false, false));
        assert!(!in_container(Some("0"), false, false));
        assert!(!in_container(Some("yes"), false, false));
        assert!(!in_container(Some(""), false, false));
    }

    /// Podman containers carry `/run/.containerenv` instead of
    /// `/.dockerenv`: either marker runs the container path.
    #[test]
    fn container_detection_honors_podmans_containerenv() {
        assert!(in_container(None, false, true));
        assert!(in_container(Some("0"), false, true));
        assert!(in_container(Some("1"), false, true));
        assert!(in_container(None, true, true));
        assert!(!in_container(None, false, false));
        assert!(!in_container(Some("0"), false, false));
    }

    /// The file-learning row follows the `CAP_SYS_ADMIN` bit: held it
    /// reads Ok, otherwise not applicable with the reason — info,
    /// never a warning. A read failure stays distinct like the
    /// capabilities row's.
    #[test]
    fn file_learning_row_follows_the_admin_bit() {
        use crate::caps;
        assert!(matches!(
            file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(true)),
            Status::Ok(_)
        ));
        assert_eq!(
            file_learning_status(Ok(caps::minimal_live_mask()), Some(true)),
            Status::NotApplicable("needs CAP_SYS_ADMIN".into())
        );
        assert_eq!(
            file_learning_status(Err("cannot read".into()), Some(true)),
            Status::NotApplicable("cannot read".into())
        );
    }

    /// The admin cover applies only in the initial user namespace: in
    /// a proven child namespace an admin-covered set warns with the
    /// uncovered live names (never "sufficient"), while a complete
    /// set reads Ok without the sufficiency note. Unknown keeps the
    /// initial-namespace behavior.
    #[test]
    fn admin_cover_applies_only_in_the_initial_user_namespace() {
        use crate::caps;
        let covered = (1u64 << caps::CAP_SYS_ADMIN_BIT)
            | (1u64 << caps::CAP_DAC_READ_SEARCH_BIT)
            | (1u64 << caps::CAP_SYS_PTRACE_BIT);
        let Status::Warn(detail) = capabilities_status(Ok(covered), Some(false)) else {
            panic!("a covered set in a child userns must warn, not read sufficient");
        };
        assert!(detail.contains("CAP_BPF"), "{detail}");
        assert!(!detail.contains("sufficient"), "{detail}");
        let Status::Ok(detail) = capabilities_status(Ok(u64::MAX), Some(false)) else {
            panic!("a complete set in a child userns must read Ok");
        };
        assert!(!detail.contains("sufficient"), "{detail}");
        // The recipe row agrees: no Ok via the cover in a child userns.
        let binary = "/usr/bin/p11scope";
        assert!(matches!(
            setcap_status(Ok(covered), binary, Some(false)),
            Status::Warn(_)
        ));
        // Unknown keeps the initial-namespace behavior.
        assert!(matches!(
            capabilities_status(Ok(covered), None),
            Status::Ok(_)
        ));
        assert!(matches!(
            setcap_status(Ok(covered), binary, None),
            Status::Ok(_)
        ));
    }

    /// In a proven child user namespace the container recipe row
    /// names no flags: no container grant fixes capture there, so the
    /// row stays out of the way with the true remedy — complete and
    /// incomplete sets alike.
    #[test]
    fn container_recipe_defers_to_the_userns_cause_in_a_child_namespace() {
        for mask in [0, crate::caps::minimal_live_mask(), u64::MAX] {
            let Status::NotApplicable(detail) = container_flags_status(Ok(mask), Some(false))
            else {
                panic!("mask {mask:#x} in a child userns must stay out of the way");
            };
            assert!(detail.contains("no container grant helps"), "{detail}");
            assert!(detail.contains(crate::userns::NEXT_STEP), "{detail}");
            assert!(!detail.contains("--cap-add"), "{detail}");
            assert!(!detail.contains("setcap"), "{detail}");
        }
        // A read failure still reports the failure, like the setcap row.
        assert_eq!(
            container_flags_status(Err("cannot read".into()), Some(false)),
            Status::Warn("cannot read".into())
        );
    }

    /// "Available" applies only in the initial user namespace: an
    /// admin bit held in a proven child namespace reads not
    /// applicable, never available. Unknown keeps the old behavior.
    #[test]
    fn file_learning_row_never_reads_available_in_a_child_user_namespace() {
        use crate::caps;
        assert_eq!(
            file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), Some(false)),
            Status::NotApplicable("unavailable in a child user namespace".into())
        );
        assert_eq!(
            file_learning_status(Ok(caps::minimal_live_mask()), Some(false)),
            Status::NotApplicable("needs CAP_SYS_ADMIN".into())
        );
        assert!(matches!(
            file_learning_status(Ok(1u64 << caps::CAP_SYS_ADMIN_BIT), None),
            Status::Ok(_)
        ));
    }

    /// While the userns cause is proven the verdict belongs to it: a
    /// sufficient set without admin stays silent about file learning
    /// instead of appending grant-flavored advice.
    #[test]
    fn verdict_fragment_silent_while_the_userns_cause_is_proven() {
        let sufficient = vec![
            Check {
                name: "effective capabilities".into(),
                status: Status::Ok("CAP_BPF held".into()),
            },
            Check {
                name: "file learning".into(),
                status: Status::NotApplicable("needs CAP_SYS_ADMIN".into()),
            },
        ];
        assert!(
            verdict_line(&sufficient).contains("file learning unavailable"),
            "the fragment fires without the userns cause"
        );
        let mut nested = sufficient;
        nested.push(Check {
            name: "user namespace".into(),
            status: Status::Fail(crate::userns::CAUSE_LINE.to_string()),
        });
        for line in [verdict_line(&nested), verdict_line_concise(&nested)] {
            assert!(!line.contains("file learning"), "{line}");
        }
    }

    /// While any minimal-live capability is missing, Next points at
    /// the setcap recipe row instead of root; without that row,
    /// today's guidance stands (whatever the runner's uid selects).
    #[test]
    fn next_step_points_at_the_setcap_row_when_caps_are_lacking() {
        let denied = Check {
            name: "BPF map create".into(),
            status: Status::Fail(
                "map error: failed to create map `DISCOVERY_STATE`: Operation not permitted (os error 1)"
                    .into(),
            ),
        };
        let lacking = vec![
            denied.clone(),
            Check {
                name: MINIMAL_SETCAP_ROW.into(),
                status: Status::Warn(
                    "missing CAP_BPF: sudo setcap 'cap_bpf=ep' /usr/bin/p11scope".into(),
                ),
            },
        ];
        let next = next_line(&lacking, false, None);
        assert!(next.contains("minimal setcap"), "{next}");
        let bare = next_line(&lacking[..1], false, None);
        assert!(!bare.contains("minimal setcap"), "{bare}");
    }

    #[test]
    fn build_limit_rows_read_na_and_stay_exempt_in_extra_strict() {
        for (name, status) in [
            (
                "loader timing (initial_set)",
                Status::NotApplicable("not in this build".into()),
            ),
            (
                "loader timing (dlopen)",
                Status::NotApplicable("not in this build".into()),
            ),
            (
                "run initial-set capture",
                Status::NotApplicable("not in this build".into()),
            ),
            (
                "object-attribute capture",
                Status::NotApplicable("not in this build".into()),
            ),
            (
                JOURNAL_PAIR_ROW,
                Status::NotApplicable("not in this build".into()),
            ),
            // The legacy warning shapes stay exempt too.
            ("loader timing (dlopen)", Status::Warn("unproven".into())),
            ("run initial-set capture", Status::Warn("none".into())),
            (
                "object-attribute capture",
                Status::Warn(OBJECT_CAPTURE_P0.into()),
            ),
            (
                JOURNAL_PAIR_ROW,
                Status::Warn(JOURNAL_UNAVAILABLE_IN_BUILD.into()),
            ),
        ] {
            let check = Check {
                name: name.into(),
                status,
            };
            assert!(is_build_limit(&check), "{check:?}");
            assert!(
                extra_strict_violations(std::slice::from_ref(&check)).is_empty(),
                "{check:?}"
            );
        }
        // Any other value on those rows counts as usual.
        let future = Check {
            name: "run initial-set capture".into(),
            status: Status::Warn("degraded".into()),
        };
        assert!(!is_build_limit(&future));
        assert_eq!(
            extra_strict_violations(std::slice::from_ref(&future)).len(),
            1
        );
    }

    #[test]
    fn denial_next_names_sudo_only_when_no_caps_are_lacking() {
        let denied = Check {
            name: "BPF map create".into(),
            status: Status::Fail("Operation not permitted".into()),
        };
        assert_eq!(
            next_step_for(&denied, false, false),
            "run as root: sudo p11scope doctor"
        );
        assert_eq!(
            next_step_for(&denied, true, false),
            "denial cause is unclassified; inspect the failed operation and launcher policy before changing privileges"
        );
        assert_eq!(
            next_step_for(&denied, false, true),
            "grant the minimal capability set (see 'minimal setcap') and retry"
        );
    }

    /// `doctor` reports the invoking snapshot `main` recorded before the
    /// startup drop, not the dropped live set: with a snapshot set the
    /// capability read returns it, and clearing restores live reads.
    #[test]
    fn doctor_cap_read_prefers_invoking_snapshot() {
        let _guard = crate::caps::snapshot_test_guard();
        crate::caps::clear_invoking_effective_for_test();
        crate::caps::set_invoking_effective(0xdeadbeef);
        assert_eq!(read_cap_eff(), Ok(0xdeadbeef));
        crate::caps::clear_invoking_effective_for_test();
        assert_ne!(read_cap_eff().ok(), Some(0xdeadbeef));
    }

    /// On an interactive stderr every phase announces exactly one short
    /// `p11scope: doctor:` line, so the 10 s preflight shows movement.
    #[test]
    fn doctor_progress_announces_one_line_per_phase_on_a_terminal() {
        let progress = DoctorProgress::for_state(true, false);
        for (phase, label) in [
            (DoctorPhase::Host, "host checks"),
            (DoctorPhase::BpfSelfProbe, "BPF self-probe"),
            (
                DoctorPhase::UretprobeConfinement,
                "uretprobe confinement probe",
            ),
            (DoctorPhase::AttachPreflight, "attach preflight"),
            (DoctorPhase::InventoryPreflight, "inventory preflight"),
            (DoctorPhase::Target, "target checks"),
            (DoctorPhase::CounterModes, "counter modes"),
        ] {
            assert_eq!(
                progress.phase_line(phase),
                Some(format!("p11scope: doctor: {label}...")),
                "phase {phase:?} must announce",
            );
        }
    }

    /// Off a terminal (pipes, files, scripts) and under `--quiet` the
    /// progress seam stays silent: no new stderr bytes for machines.
    #[test]
    fn doctor_progress_stays_silent_off_terminal_or_quiet() {
        for (is_terminal, quiet) in [(false, false), (true, true), (false, true)] {
            let progress = DoctorProgress::for_state(is_terminal, quiet);
            for phase in [
                DoctorPhase::Host,
                DoctorPhase::BpfSelfProbe,
                DoctorPhase::UretprobeConfinement,
                DoctorPhase::AttachPreflight,
                DoctorPhase::InventoryPreflight,
                DoctorPhase::Target,
                DoctorPhase::CounterModes,
            ] {
                assert_eq!(
                    progress.phase_line(phase),
                    None,
                    "terminal={is_terminal} quiet={quiet} phase={phase:?} must stay silent",
                );
            }
        }
    }
}
