//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! What an operator is told when process numbers do not agree (DR-30, DR-K8S-1/2).

use anyhow::Result;
#[cfg(test)]
pub(crate) use scopekit_process::test_seam;
pub use scopekit_process::{ObserverPidNs, PidNumbering, ProcView, numbering, observer};
use serde::Serialize;

/// The named refusal every PID-scoped capture uses in a namespace mismatch.
pub const MISMATCH_CODE: &str = "pid-namespace-mismatch";

/// Cgroup userspace discovery and native identity share initial task numbering.
/// This refusal cannot recommend cgroup scope as a namespace workaround.
pub(crate) fn require_inventory_cgroup_numbering(numbering: &PidNumbering) -> Result<()> {
    if numbering.agrees() {
        return Ok(());
    }
    Err(anyhow::Error::new(NumberingMismatch(format!(
        "{MISMATCH_CODE}: refusing cgroup inventory: userspace discovery and native image \
         identity require the initial PID namespace and matching procfs; observer is {}, \
         procfs numbering is {}. Run with the initial task numbering and its matching /proc",
        numbering.observer.label(),
        numbering.proc_view.label(),
    ))))
}

/// Refuses a PID-scoped capture unless `/proc` PIDs are proven to be the
/// kernel's PIDs. `what` names the operator's request (`--pid 42`, `run`,
/// `inventory --pid 42`). The kernel-side scope filter keys on initial-
/// namespace tgids; any other numbering would capture nothing.
pub fn require_numbering_agrees(numbering: &PidNumbering, what: &str) -> Result<()> {
    let situation = match (&numbering.observer, &numbering.proc_view) {
        (ObserverPidNs::Initial, ProcView::Own) => return Ok(()),
        // A foreign /proc also hides `/proc/self/ns/pid` (an initial
        // observer is invisible in any other namespace's procfs), so it is
        // the root cause whenever the observer is not known to be nested.
        (
            ObserverPidNs::Initial | ObserverPidNs::Unknown(_),
            ProcView::Foreign(why) | ProcView::Unserved(why),
        ) => format!(
            "the mounted /proc does not number processes in this observer's PID namespace \
             ({why}; for example `nsenter -m` without `-p`)"
        ),
        (ObserverPidNs::Nested, _) => "this observer runs in a nested PID namespace (a kind/k3d \
                                       node, or a container without the host PID namespace)"
            .to_string(),
        (ObserverPidNs::Unknown(why), ProcView::Own) => {
            format!("this observer could not prove it runs in the initial PID namespace ({why})")
        }
    };
    Err(anyhow::Error::new(NumberingMismatch(format!(
        "{MISMATCH_CODE}: refusing {what}: {situation}, but the kernel-side PID filter matches \
         initial-namespace PIDs, so this PID-scoped capture would count nothing. Run p11scope \
         in the host's initial PID namespace with its own /proc (Kubernetes: hostPID on a real \
         node; docker: --pid=host; nsenter: -p with -m), or use --cgroup, whose filter does \
         not depend on PID numbering"
    ))))
}

/// DR-K8S-5: refuses a non-PID capture that found zero modules when the
/// observer runs in a nested PID namespace with its own `/proc`. Host
/// processes are not visible there, so an empty result cannot mean
/// "nothing uses PKCS#11". Call only when the plan is empty; any
/// modules found are in-namespace data and proceed with the warning
/// [`nested_warning`] already emitted. Every other numbering proceeds:
/// a foreign `/proc` may still show host processes, and an unreadable
/// namespace cannot prove host invisibility.
///
/// `gap` names the engine state that left the empty plan unproven (the
/// scan-unavailable reason, else one classified plan gap); `None` keeps
/// the unnamed refusal for scopes the emptiness proof never covers.
/// The naming stays on the refusal's single line: gap bytes are
/// target-controlled, so controls are escaped at this boundary.
pub fn refuse_nested_empty_capture(
    numbering: &PidNumbering,
    what: &str,
    modules_empty: bool,
    gap: Option<NestedEmptyGap<'_>>,
) -> Result<()> {
    if !modules_empty {
        return Ok(());
    }
    if !matches!(numbering.observer, ObserverPidNs::Nested)
        || !matches!(numbering.proc_view, ProcView::Own)
    {
        return Ok(());
    }
    let suffix = match gap {
        None => String::new(),
        Some(NestedEmptyGap::ScanUnavailable(reason)) => format!(
            "; gap: memory scan unavailable: {}",
            crate::render::escape_controls(reason)
        ),
        Some(NestedEmptyGap::PlanGap { subject, reason }) => format!(
            "; gap: {}: {}",
            crate::render::escape_controls(subject),
            crate::render::escape_controls(reason)
        ),
    };
    Err(anyhow::Error::new(NumberingMismatch(format!(
        "{MISMATCH_CODE}: refusing {what}: it found no countable modules, but this observer runs \
         in a container PID namespace with its own /proc, so host processes are not visible and \
         providers only they map are never discovered - an empty result here cannot mean \
         nothing uses PKCS#11. Run p11scope in the host's initial PID namespace with its own \
         /proc (Kubernetes: hostPID: true on a real node; docker: --pid host); on a nested \
         kind/k3d node hostPID is already set - use a real node or capture a workload pod \
         with --cgroup{suffix}"
    ))))
}

/// What a DR-K8S-5 refusal names: the engine state that left the empty
/// plan unproven. Borrowed; the caller holds the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedEmptyGap<'a> {
    /// The memory scan could not run at all (`scan_unavailable`).
    ScanUnavailable(&'a str),
    /// One classified plan gap: what was skipped and why.
    PlanGap { subject: &'a str, reason: &'a str },
}

/// Refuses every capture when the mounted `/proc` has no entry for this
/// process ([`ProcView::Unserved`]). `what` names the request. The observer
/// reads its own `/proc/self` (the uretprobe self-probe, a trace `-o` link)
/// and resolves every discovered process through `/proc`, so no scope can
/// run honestly there, and a later failure would blame something else.
pub fn require_self_served(numbering: &PidNumbering, what: &str) -> Result<()> {
    let ProcView::Unserved(why) = &numbering.proc_view else {
        return Ok(());
    };
    Err(anyhow::Error::new(NumberingMismatch(format!(
        "{MISMATCH_CODE}: refusing {what}: the mounted /proc has no entry for this observer \
         ({why}; for example `nsenter -m` without `-p`), so p11scope cannot read its own \
         /proc/self (the uretprobe self-probe, trace -o) or resolve the processes it \
         discovers. Mount a procfs of this observer's PID namespace (nsenter: -p with -m), or \
         run p11scope in the host's initial PID namespace with its own /proc"
    ))))
}

/// A `pid-namespace-mismatch` refusal. Typed so a caller that adds its own
/// context to other failures can leave this already-complete line alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberingMismatch(String);

impl std::fmt::Display for NumberingMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for NumberingMismatch {}

/// `pid_namespace` in capture evidence and the inventory and inspect
/// documents: which namespace numbers which PIDs, so a reader never has to
/// guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PidNamespaceEvidence {
    /// `initial`, `nested`, or `unknown`: the observer's PID namespace.
    pub observer: &'static str,
    /// PIDs the kernel reports (trace `pid`/`tid`): always the initial
    /// namespace's numbering.
    pub kernel_pids: &'static str,
    /// PIDs read from `/proc` (`--pid`, `run`'s child, inventory callers,
    /// discovery subjects): `observer` when the mounted `/proc` numbers in
    /// the observer's own namespace, `foreign` when it does not. Equal to
    /// `kernel_pids` only when `observer` is `initial` and this is `observer`.
    pub proc_pids: &'static str,
}

impl PidNamespaceEvidence {
    pub fn of(numbering: &PidNumbering) -> Self {
        Self {
            observer: numbering.observer.label(),
            kernel_pids: "initial",
            proc_pids: numbering.proc_view.label(),
        }
    }

    /// Whether the observer runs in the initial PID namespace (cause
    /// `pid_namespace` otherwise).
    pub fn observer_is_initial(&self) -> bool {
        self.observer == "initial"
    }

    /// Whether the mounted `/proc` is the observer's own (cause
    /// `proc_namespace_mismatch` otherwise).
    pub fn proc_is_own(&self) -> bool {
        self.proc_pids == "observer"
    }

    /// Whether `/proc` and kernel PIDs are proven to be the same numbering.
    /// When they are not, BPF-reported PIDs cannot be resolved through
    /// `/proc`, so live discovery keyed on them is unproven.
    pub fn numbering_agrees(&self) -> bool {
        self.observer_is_initial() && self.proc_is_own()
    }
}

/// One stderr line for a capture whose `/proc` PIDs are not the kernel's.
pub fn nested_warning(numbering: &PidNumbering) -> Option<String> {
    (!numbering.agrees()).then(|| {
        format!(
            "p11scope: WARNING: this observer's PID namespace is {} and its /proc numbers \
             processes as {}: the kernel reports initial-namespace PIDs (trace pid/tid), not \
             the PIDs this /proc shows, and live discovery cannot resolve them; processes \
             outside the PID namespace this /proc shows (the host's, for a nested observer) are \
             invisible to its scan, so a provider only they map is never discovered. The output \
             names both numberings (pid_namespace): a capture is never exact here, and an \
             inventory carries a pid namespace gap",
            numbering.observer.label(),
            numbering.proc_view.label()
        )
    })
}

/// Numeric PIDs the procfs mounted at `proc_root` shows: every
/// all-digit directory name that parses as a `u32`. `None` when the
/// directory cannot be listed exactly (unreadable, or an entry fails):
/// a partial count must never back a claim about what is visible.
/// Names only — no status, cmdline or environ is read.
pub fn visible_pids_at(proc_root: &std::path::Path) -> Option<Vec<u32>> {
    let mut pids = Vec::new();
    for entry in std::fs::read_dir(proc_root).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        let text = name.to_string_lossy();
        if !text.bytes().all(|byte| byte.is_ascii_digit()) || text.is_empty() {
            continue;
        }
        let Ok(pid) = text.parse::<u32>() else {
            continue;
        };
        pids.push(pid);
    }
    Some(pids)
}

/// `docker run` without `--pid=host`: a nested observer whose own
/// `/proc` shows nothing beyond init and itself sees only its own
/// container — the host's processes are invisible, so a `--system`
/// capture silently covers the container alone. Anything else is
/// silent: an initial observer sees the host; a kind node shows other
/// processes (its guidance is hostPID-on-a-real-node, not this line);
/// a foreign `/proc` shows another namespace, not this container; an
/// unreadable namespace cannot prove host invisibility (DR-K8S-5).
/// `visible` is [`visible_pids_at`] output, `own_pid` this process.
pub fn container_only_warning(
    numbering: &PidNumbering,
    visible: &[u32],
    own_pid: u32,
) -> Option<String> {
    if !matches!(numbering.observer, ObserverPidNs::Nested)
        || numbering.proc_view != ProcView::Own
        || !visible.contains(&own_pid)
        || visible.iter().any(|pid| *pid != 1 && *pid != own_pid)
    {
        return None;
    }
    Some(
        "p11scope: WARNING: only this container is visible; run with --pid=host to see the host"
            .to_string(),
    )
}

/// The live [`container_only_warning`]: this observer's numbering and
/// the PIDs its mounted `/proc` shows right now. Silent whenever the
/// view cannot be listed exactly.
pub fn container_only_warning_live(numbering: &PidNumbering) -> Option<String> {
    let visible = visible_pids_at(std::path::Path::new("/proc"))?;
    container_only_warning(numbering, &visible, std::process::id())
}

/// The scope-level gap a document without an `exact` flag (inventory)
/// carries when `/proc` PIDs are not the kernel's: subject and reason.
pub fn numbering_gap(numbering: &PidNumbering) -> Option<(&'static str, String)> {
    (!numbering.agrees()).then(|| {
        (
            "pid namespace",
            format!(
                "observer PID namespace {}, /proc numbering {}: processes outside the PID \
                 namespace this /proc shows (the host's, for a nested observer) are invisible to \
                 the /proc scan, so a module only they map is never discovered, and \
                 kernel-reported PIDs cannot be resolved through /proc, so callers that load a \
                 module after a scan pass can be missed (pid_namespace)",
                numbering.observer.label(),
                numbering.proc_view.label()
            ),
        )
    })
}

#[cfg(test)]
mod tests;
