//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/uretprobe_hazard.rs

use super::*;

/// Context the self-probe puts on its uprobe-multi link; an EACCES or
/// EPERM there is the BPF link-creation check (missing CAP_BPF), never the
/// paranoid sysctl, which does not gate links.
pub(super) const SELF_PROBE_ATTACH_CONTEXT: &str = "attaching the uretprobe self-probe";

/// A self-probe failure is `NotPermitted` when the kernel refused this
/// process permission: EPERM anywhere in the chain (the `bpf(2)` capability
/// checks), or EACCES from the uprobe attach. An EACCES from a program load
/// is a verifier rejection, which says something about the kernel, not about
/// privilege, so it stays `Unknown` like every other failure.
pub(super) fn classify_probe_error(error: &anyhow::Error) -> KernelVerdict {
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
    /// Whether we run in a container, which decides the advice.
    pub(crate) container: bool,
}

impl PrivilegeFacts {
    pub(crate) fn current() -> Self {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let status = std::fs::read_to_string("/proc/self/status").ok();
        let cap_eff =
            scopekit_procfs::status::status_cap_eff(status.as_deref().unwrap_or_default());
        let mut facts = Self::from_parts(
            euid,
            cap_eff,
            std::fs::read_link("/proc/self/ns/user")
                .map(|link| link.to_string_lossy().into_owned()),
            std::fs::read_to_string("/proc/sys/kernel/perf_event_paranoid"),
        );
        facts.container = crate::caps::running_in_container();
        facts
    }

    fn rights(&self) -> crate::caps::Rights {
        crate::caps::Rights {
            effective: self.cap_eff,
            init_user_ns: self.init_user_ns,
            euid_root: self.euid_root,
            container: self.container,
        }
    }

    pub(super) fn from_parts(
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
            container: false,
        }
    }

    /// Whether `CAP_SYS_ADMIN` is known held, and not merely inside a child
    /// user namespace where the kernel's BPF and perf checks ignore it.
    pub(super) fn sys_admin_counts(&self) -> bool {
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
            "the kernel refused to load p11scope's BPF programs ({why}): {}",
            crate::userns::CAUSE_LINE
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
                    facts.rights().lacking(&missing_load, binary)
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
