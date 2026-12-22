//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/witness.rs
//!
//! Naming memory open failures and exits.

use super::*;

/// Whether a wrapped (no-errno) mem-open failure is an exit finding.
/// Only the target's own `/proc` custody wraps into the mem open
/// (`ProcessView::with_filesystem`: the warm or cold filesystem, its
/// task census, members, stat, namespaces and roots), so a wrapped
/// `ENOENT` or `ESRCH` there means a task or its `/proc` entry went
/// away under the scan — the same evidence a bare `ENOENT`/`ESRCH` mem
/// open gives — as does known cold exit churn. Neither proves the whole
/// group ended; the engine's whole-group proof decides. Every other
/// wrapped failure — capture budget or deadline stops, other I/O
/// errors, an access-denied read, ambiguity — is not an exit finding
/// and stays `unreadable`.
pub(in crate::discovery::scan) fn wrapped_mem_failure_names_exit(text: &str) -> bool {
    if names_capture_budget_stop(text) {
        return false;
    }
    cold_exit_churn_message(text)
        || [libc::ENOENT, libc::ESRCH]
            .into_iter()
            .any(|errno| text.ends_with(&format!(": {}", std::io::Error::from_raw_os_error(errno))))
}

/// The fallback exit primitive behind `mem_open_exited_for_view`.
/// `ESRCH` proves the open named no live user task (no mm: a zombie
/// leader or a kernel thread); `ENOENT` is taken as gone here and
/// re-proven hidepid-safe by the caller; anything else (a wrapped
/// validation failure, which carries no errno) is re-proven fresh
/// from the pid via `generation_dead`. Reuse-safe: a live pid — the
/// original generation or a reused one — keeps its loud refusal.
/// Reaching this site proves `/proc` access worked moments ago (maps
/// were just read, or cold was just proven), so a fresh `NotFound`
/// is a genuine exit rather than a `hidepid` artifact.
pub(in crate::discovery::scan) fn mem_open_exited(pid: u32, error: &std::io::Error) -> bool {
    if matches!(error.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) {
        return true;
    }
    crate::process::generation_dead(pid)
}

/// Cold-proof failures that name transitional exit churn: the census
/// or its validation observed the group mid-exit. Only these may
/// take the silent exited path at the mem-open site (with a fresh
/// leader-dead read); every other wrapped failure — budget,
/// deadline, metadata I/O, namespace, ambiguity — stays loud and
/// counted with its own reason.
pub(in crate::discovery::scan) const COLD_EXIT_CHURN_MESSAGES: [&str; 10] = [
    "cold process filesystem requires the original leader at Z",
    "cold process task census contains an unproven or exiting member",
    "cold process leader generation or Z boundary changed",
    "cold process task census changed; filesystem remains unproven",
    "cold process member generation or liveness changed",
    "cold process member changed while its filesystem was checked",
    "cold process member changed during directory acquisition",
    "cold process filesystem has no proven live nonleader",
    "original process exited while its filesystem was identified",
    "original process exited during filesystem access",
];

/// Whether a wrapped mem-open failure names known exit churn.
pub(in crate::discovery::scan) fn cold_exit_churn_message(text: &str) -> bool {
    COLD_EXIT_CHURN_MESSAGES.contains(&text)
}

/// Whether a failed `/proc/<pid>/mem` open proves the whole original
/// process exited, so the scan takes the exited error path instead of
/// latching a global `scan_unavailable`.
///
/// * `ESRCH` proves the open named no live user task with an mm (a
///   zombie leader or a kernel thread), never a reused live process —
///   but a leader that completed `exit_mm` answers `ESRCH` while
///   members still hold the mm and run user code, so it silences only
///   on the shared whole-group proof
///   ([`crate::process::whole_group_proven_exited`]).
/// * `ENOENT` proves nothing by itself: a live target whose `/proc`
///   visibility changes between the maps read and the mem open (a
///   committed setuid under hidepid) surfaces the same errno as a
///   reaped child. It silences only on the shared whole-group proof
///   ([`crate::process::whole_group_proven_exited`]).
/// * Any other errno'd refusal (`EACCES`, `EPERM`, `EIO`, ...) proves
///   the task existed at open time, so it silences only on that same
///   shared proof: a dead leader with live members reads unproven,
///   keeping the live group's refusal loud, as does a reused pid.
/// * A wrapped failure with no errno (a cold-proof error) silences
///   only when it names known exit churn (see
///   `COLD_EXIT_CHURN_MESSAGES`) and the leader freshly reads dead;
///   budget, deadline, metadata I/O, namespace and ambiguity
///   refusals stay loud and counted with their own reason. This arm
///   keeps its own zombie-aware leader read (`mem_open_exited`):
///   known churn with a dead leader is the ordinary end of a dying
///   child, not a whole-group proof.
///
/// Fail-closed: any unproven shape keeps its loud refusal. Callers
/// run inside `run_while_same`, so a generation change across the
/// open takes the generation-change refusal before this check.
pub(in crate::discovery::scan) fn mem_open_exited_for_view(
    view: &ProcessView,
    pid: u32,
    error: &std::io::Error,
    until_ns: Option<u64>,
) -> bool {
    if error.raw_os_error() == Some(libc::ESRCH) {
        return crate::process::whole_group_proven_exited(view, until_ns);
    }
    if error.raw_os_error() == Some(libc::ENOENT) {
        return crate::process::whole_group_proven_exited(view, until_ns);
    }
    if error.raw_os_error().is_none() {
        return cold_exit_churn_message(&error.to_string()) && mem_open_exited(pid, error);
    }
    crate::process::whole_group_proven_exited(view, until_ns)
}

/// The scan-level exited outcome: the engine proves the end through the
/// view's pin (`original_exited`) and stays silent when proven, so this is
/// never a public refusal skip and never an admitted scanned-absent view.
/// Shared by the entry check and the empty-maps classifier so the zombie /
/// exiting shape follows exactly the existing exited path.
pub(in crate::discovery::scan) fn exited_before_discovery(pid: u32) -> String {
    format!("pid {pid} exited before discovery")
}

/// Post-read pin check: the export facts read after `before` are trusted only
/// when a fresh pin still matches it. A mismatch refuses with the changed-file
/// retry message; a failed re-pin refuses with the pin's own I/O message so a
/// non-change error is never misdescribed as a change. Fail-safe either way.
pub(in crate::discovery::scan) fn check_pin_after_read(
    after: Result<Pin, String>,
    before: &Pin,
) -> Result<(), String> {
    match after {
        Ok(pin) if pin == *before => Ok(()),
        Ok(_) => Err("file changed while it was being scanned - retry".into()),
        Err(error) => Err(error),
    }
}
