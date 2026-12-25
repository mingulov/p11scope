//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Which PID namespace this observer numbers processes in (DR-30, DR-K8S-1/2).
//!
//! BPF names every task by `bpf_get_current_pid_tgid()`: the task's tgid in
//! the **initial** PID namespace. Everything userspace reads from `/proc` —
//! the `--pid` argument, `run`'s child, every discovery and inventory view —
//! is numbered in the observer's **own** PID namespace. The two numberings
//! agree exactly when the observer runs in the initial namespace. An observer
//! in a nested namespace (a kind/k3d node, a container without the host PID
//! namespace) would publish its own-view PID into the kernel `PID_FILTER`,
//! which the kernel never matches: a capture of nothing that claimed exact
//! observation.
//!
//! The initial PID namespace has a fixed nsfs inode, `PROC_PID_INIT_INO`
//! (`include/linux/proc_ns.h`, kernel ABI since 3.8), and `/proc/self/ns/pid`
//! (`pid:[<inode>]`) names the reading task's own namespace whichever procfs
//! instance serves it. So the comparison is exact and needs no BPF: the
//! initial inode → initial; any other inode → nested; unreadable or not a
//! PID namespace link → unknown, which every caller treats like nested
//! (never assumed initial).

use std::sync::OnceLock;

use scopekit_procfs::ns::parse_pid_ns_link;
use scopekit_procfs::status::nspid_words;

/// `PROC_PID_INIT_INO`: the nsfs inode of the initial PID namespace.
pub const INIT_PID_NS_INODE: u64 = 0xEFFF_FFFC;

/// Where this observer runs, relative to the namespace BPF numbers tasks in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObserverPidNs {
    /// The initial PID namespace: `/proc` PIDs are the kernel's PIDs.
    Initial,
    /// A descendant PID namespace: `/proc` PIDs are not the kernel's PIDs.
    Nested,
    /// The namespace could not be read. Never treated as initial.
    Unknown(String),
}

impl ObserverPidNs {
    /// The published label (`pid_namespace.observer`).
    pub fn label(&self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Nested => "nested",
            Self::Unknown(_) => "unknown",
        }
    }

    /// Whether `/proc` PIDs and kernel (BPF) PIDs are proven to agree.
    pub fn numbering_agrees(&self) -> bool {
        matches!(self, Self::Initial)
    }
}

/// Classifies the target of `/proc/self/ns/pid` (or why it was unreadable).
///
/// The link text is `pid:[<inode>]`. Anything else is not a PID namespace
/// link and reads as unknown: a `stat` that silently resolved elsewhere (a
/// denied magic link can stat as a procfs inode) must never pass for a
/// namespace inode, so the link text is the evidence, not a bare inode.
pub fn classify(link: std::io::Result<String>) -> ObserverPidNs {
    let link = match link {
        Ok(link) => link,
        Err(error) => return ObserverPidNs::Unknown(format!("/proc/self/ns/pid: {error}")),
    };
    match parse_pid_ns_link(&link) {
        Some(INIT_PID_NS_INODE) => ObserverPidNs::Initial,
        Some(_) => ObserverPidNs::Nested,
        None => ObserverPidNs::Unknown(format!("/proc/self/ns/pid: unexpected link {:?}", link)),
    }
}

/// Reads this process's PID namespace link. `/proc/self` always names the
/// reading task, whichever procfs instance serves it.
fn read_own_pidns_link() -> std::io::Result<String> {
    std::fs::read_link("/proc/self/ns/pid").map(|link| link.to_string_lossy().into_owned())
}

/// This observer's PID namespace. A task's own PID namespace never changes
/// (`setns`/`unshare` of `CLONE_NEWPID` move only its future children), so
/// one read serves the whole process.
pub fn observer() -> &'static ObserverPidNs {
    static OBSERVER: OnceLock<ObserverPidNs> = OnceLock::new();
    OBSERVER.get_or_init(|| classify(read_own_pidns_link()))
}

/// Whether the mounted `/proc` numbers processes the way this observer
/// does. The observer's own namespace is not enough: `nsenter -m` without
/// `-p` keeps an initial-namespace observer but serves a container's
/// `/proc`, and `unshare --pid` without `--mount-proc` serves the host's
/// `/proc` to a nested observer. Every `--pid`, `run` child and discovery
/// view is read through `/proc`, so its instance must be this namespace's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcView {
    /// `/proc/self` is `getpid()` and `/proc/<getpid()>` is this process,
    /// numbered by this namespace alone (`NSpid` is exactly `getpid()`).
    Own,
    /// `/proc` serves this process under other numbers, with the evidence.
    /// Never treated as `Own`.
    Foreign(String),
    /// `/proc` has no entry for this process at all (`/proc/self` does not
    /// resolve: `nsenter -m` without `-p`), with the evidence. Published as
    /// `foreign` too; unlike `Foreign`, no capture can run here, because the
    /// observer cannot read its own `/proc/self` (DR-RETRO-PIDNS-2).
    Unserved(String),
}

impl ProcView {
    /// The published label (`pid_namespace.proc_pids`).
    pub fn label(&self) -> &'static str {
        match self {
            Self::Own => "observer",
            Self::Foreign(_) | Self::Unserved(_) => "foreign",
        }
    }
}

/// Classifies the mounted `/proc` from `getpid()`, `readlink /proc/self`,
/// and `/proc/<getpid()>/status`. `/proc/self` resolves in the procfs
/// instance's own namespace (ENOENT where this process is invisible), and
/// `NSpid` lists this process's PIDs from that namespace down to its own:
/// one entry equal to `getpid()` is the only shape of a `/proc` mounted for
/// this observer's namespace.
pub fn classify_proc_view(
    own_pid: u32,
    self_link: std::io::Result<String>,
    status: std::io::Result<String>,
) -> ProcView {
    let own = own_pid.to_string();
    match self_link {
        Err(error) => return ProcView::Unserved(format!("/proc/self: {error}")),
        Ok(link) if link != own => {
            return ProcView::Foreign(format!(
                "/proc/self names pid {:?}, this process is {own}",
                link
            ));
        }
        Ok(_) => {}
    }
    let status = match status {
        Ok(status) => status,
        Err(error) => return ProcView::Foreign(format!("/proc/{own}/status: {error}")),
    };
    let Some(fields) = nspid_words(&status) else {
        return ProcView::Foreign(format!("/proc/{own}/status has no NSpid line"));
    };
    if fields != [own.as_str()] {
        return ProcView::Foreign(format!(
            "/proc/{own}/status NSpid is {:?}, not this namespace's {own} alone",
            fields.join(" ")
        ));
    }
    ProcView::Own
}

/// The view of the procfs mounted at `proc_root` (normally `/proc`).
fn read_proc_view_at(proc_root: &std::path::Path) -> ProcView {
    let own_pid = std::process::id();
    classify_proc_view(
        own_pid,
        std::fs::read_link(proc_root.join("self")).map(|link| link.to_string_lossy().into_owned()),
        std::fs::read_to_string(proc_root.join(own_pid.to_string()).join("status")),
    )
}

/// Both halves of "are `/proc` PIDs the kernel's PIDs": the observer's own
/// PID namespace, and the namespace the mounted `/proc` numbers in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidNumbering {
    pub observer: ObserverPidNs,
    pub proc_view: ProcView,
}

impl PidNumbering {
    /// The one agreeing shape: initial observer, its own `/proc`.
    pub fn agreeing() -> Self {
        Self {
            observer: ObserverPidNs::Initial,
            proc_view: ProcView::Own,
        }
    }

    /// Whether `/proc` PIDs are proven to be the kernel's PIDs.
    pub fn agrees(&self) -> bool {
        self.observer.numbering_agrees() && self.proc_view == ProcView::Own
    }
}

/// This process's numbering, read once: neither half changes under a
/// running process (a remount of `/proc` mid-run is out of scope).
pub fn numbering() -> &'static PidNumbering {
    #[cfg(any(test, feature = "test-hook"))]
    if let Some(injected) = test_seam::injected() {
        return injected;
    }
    static NUMBERING: OnceLock<PidNumbering> = OnceLock::new();
    NUMBERING.get_or_init(|| numbering_from(observer().clone(), std::path::Path::new("/proc")))
}

/// Both halves composed: `observer`, and the view of the procfs mounted at
/// `proc_root`. Neither half alone decides agreement.
fn numbering_from(observer: ObserverPidNs, proc_root: &std::path::Path) -> PidNumbering {
    PidNumbering {
        observer,
        proc_view: read_proc_view_at(proc_root),
    }
}

/// DR-RETRO-PIDNS-1: unprivileged tests drive every [`numbering`] call
/// site with a mismatched numbering. The injection is per thread, so a
/// test sees it on its own thread only and no other test is affected.
#[cfg(any(test, feature = "test-hook"))]
pub mod test_seam {
    use super::PidNumbering;
    use std::cell::Cell;

    thread_local! {
        static INJECTED: Cell<Option<&'static PidNumbering>> = const { Cell::new(None) };
    }

    pub(crate) fn injected() -> Option<&'static PidNumbering> {
        INJECTED.with(Cell::get)
    }

    /// Runs `body` with [`super::numbering`] answering `numbering` on this
    /// thread, restoring the real answer afterwards (also on a panic).
    pub fn with_numbering<R>(numbering: PidNumbering, body: impl FnOnce() -> R) -> R {
        struct Restore(Option<&'static PidNumbering>);
        impl Drop for Restore {
            fn drop(&mut self) {
                INJECTED.with(|cell| cell.set(self.0));
            }
        }
        let leaked: &'static PidNumbering = Box::leak(Box::new(numbering));
        let _restore = Restore(INJECTED.with(|cell| cell.replace(Some(leaked))));
        body()
    }

    /// An observer in the initial PID namespace with its own `/proc`:
    /// the agreeing numbering, independent of the test host.
    pub fn initial() -> PidNumbering {
        PidNumbering {
            observer: super::ObserverPidNs::Initial,
            proc_view: super::ProcView::Own,
        }
    }

    /// An observer in a nested PID namespace with its own `/proc`.
    pub fn nested() -> PidNumbering {
        PidNumbering {
            observer: super::ObserverPidNs::Nested,
            proc_view: super::ProcView::Own,
        }
    }
}

#[cfg(test)]
#[path = "numbering_tests.rs"]
mod tests;
