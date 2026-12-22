//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

/// [`kernel_thread_exclusions`] over an injected stat reader: one
/// `read_stat` call per candidate (an empty, available maps snapshot).
pub(crate) fn kernel_thread_exclusions_with(
    sweep: &SweepSnapshots,
    unavailable: &BTreeSet<u32>,
    read_stat: &mut dyn FnMut(u32) -> std::io::Result<String>,
) -> BTreeSet<u32> {
    let mut excluded = BTreeSet::new();
    for (pid, entries) in sweep {
        if !entries.is_empty() || unavailable.contains(pid) {
            continue;
        }
        let stat = read_stat(*pid);
        let is_kthread = stat.is_ok_and(|text| {
            scopekit_procfs::stat::stat_flags_from_stat_text(&text)
                .is_some_and(|flags| flags & scopekit_procfs::stat::PF_KTHREAD != 0)
        });
        if is_kthread {
            excluded.insert(*pid);
        }
    }
    excluded
}

/// The user processes among `pids`: everything without the `PF_KTHREAD`
/// flag in `{proc_root}/<pid>/stat`. Kernel threads have no user address
/// space and can never call a provider, so the capture-discovery
/// deep-scan cap counts user processes only (`inspect --system` still
/// triggers over-cap on the unfiltered pid count; see its own path).
/// Fail-closed: an unreadable or unparsable stat keeps the pid.
/// `proc_root` is `/proc` live, a fixture tree in tests.
pub(crate) fn user_process_pids(pids: &[u32], proc_root: &Path) -> Vec<u32> {
    pids.iter()
        .copied()
        .filter(|pid| pid_is_user_process(proc_root, *pid))
        .collect()
}

/// True when `pid` is a user process under the same predicate as
/// `user_process_pids`: everything without the `PF_KTHREAD` flag in
/// `{proc_root}/<pid>/stat`. Fail-closed (true) on any unreadable or
/// unparsable stat. Single-pid form so the owned-tree watch can classify
/// lazily and stop once its rotation room fills, instead of reading every
/// unseen pid's stat to admit zero when full.
pub(crate) fn pid_is_user_process(proc_root: &Path, pid: u32) -> bool {
    !std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).is_ok_and(|text| {
        scopekit_procfs::stat::stat_flags_from_stat_text(&text)
            .is_some_and(|flags| flags & scopekit_procfs::stat::PF_KTHREAD != 0)
    })
}

/// True when `pid` may arrive as a newcomer this tick: its task is provably
/// running — any non-dead state, or a zombie/dying state whose own stat
/// line still counts live threads (field 20 >= 2, a leader that called
/// `pthread_exit` while workers run) — or its stat line cannot prove death
/// (unreadable without a tracked generation, malformed, or field 20
/// missing — fail-closed, as before). Dead only when the same line reads
/// `Z`/`X` with field 20 (`num_threads`) at 1 or less: a whole-group
/// zombie, reaped or lingering, never a live leader. Re-marking an ended
/// generation as a newcomer files a spurious prune gap at reap for a
/// fully-tracked generation. An unreadable pid with a tracked
/// generation — open admission, pending removal, or closed admission whose
/// view already settled — is treated as the same dying generation: a
/// *running* new generation is always stat-readable, so running reuse always
/// stays markable. A reuse that already died and was reaped between ticks is
/// unreadable and skips here; its exit gaps through the unmatched-exit path
/// when the record drains, and may be absorbed silently when the record
/// never drains (double-death plus reuse inside one tick is the
/// documented residual edge). A readdir race may still list a just-reaped
/// pid after its view settled; the retained admission tells it apart from a
/// true arrival.
/// `admitted_pid_counts` carries every admitted pid with its admission
/// count, open or closed; the tick reads the incrementally kept map
/// instead of rebuilding the set from every admission on record.
/// `proc_root` is `/proc` live, a fixture tree in tests.
pub(crate) fn newcomer_arrival_possible(
    proc_root: &Path,
    pid: u32,
    admitted_pid_counts: &BTreeMap<u32, usize>,
) -> bool {
    let Ok(stat) = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")) else {
        return !admitted_pid_counts.contains_key(&pid);
    };
    let Some(end) = stat.rfind(')') else {
        return !admitted_pid_counts.contains_key(&pid);
    };
    let mut fields = stat[end + 1..].split_whitespace();
    if !fields
        .next()
        .is_some_and(scopekit_procfs::stat::stat_state_is_dead)
    {
        return true;
    }
    // A zombie/dying state word alone does not prove the generation ended:
    // a leader that called `pthread_exit` while workers run reads `Z` for
    // its whole life. Dead only when the same line's field 20
    // (`num_threads`) reads 1 or less; a missing or malformed field
    // arrives (fail-closed: the exit record still judges the gap).
    let threads = fields.nth(16).and_then(|field| field.parse::<u64>().ok());
    !matches!(threads, Some(count) if count <= 1)
}
