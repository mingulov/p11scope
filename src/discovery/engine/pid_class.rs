//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/engine.rs

use super::*;

owned_state! {
    pub(in crate::discovery::engine) struct PidClassCache {
        /// Cached per-pid kernel-thread classifications (§8.2): refreshes
        /// re-stat one directory mtime per pid instead of re-reading and
        /// re-parsing every stat file. Guarded by the directory mtime,
        /// re-classifying from the fresh stat on any guard change, and
        /// pruned to the live scope each pass.
        pid_class_cache: BTreeMap<u32, PidClassCacheEntry>,
        /// Cache guard hits (reused without a stat read) and misses (one
        /// stat read each). Read by the env-gated diagnostics line only.
        pid_cache_hits: u64,
        pid_cache_misses: u64,
    }
}

impl PidClassCache {
    /// Processes with a cached class.
    #[cfg(test)]
    pub(in crate::discovery::engine) fn cached(&self) -> usize {
        self.pid_class_cache.len()
    }

    /// The state of a capture that has not started.
    pub(in crate::discovery::engine) fn empty() -> Self {
        Self {
            pid_class_cache: BTreeMap::new(),
            pid_cache_hits: 0,
            pid_cache_misses: 0,
        }
    }
}

/// One cached pid classification (§8.2): the `/proc/<pid>` directory
/// identity the class was read under, and whether the pid is a user
/// process. The identity is the (inode, mtime) pair from a single
/// `metadata()` call: procfs destroys and recreates the directory on
/// reuse, so a reused pid always gets a fresh inode, while the mtime
/// alone cannot confirm the generation — it is coarse (tick
/// granularity) and set when the inode is created on lookup, not at
/// fork, so two generations can share one. No start time either:
/// stat field 22 has 10 ms (jiffy) resolution, so a same-jiffy reuse
/// carries the same start time — the pair plus always-fresh
/// classification on a miss is the whole guard.
#[derive(Debug, Clone)]
pub(in crate::discovery::engine) struct PidClassCacheEntry {
    dir_ino: u64,
    dir_mtime: std::time::SystemTime,
    is_user: bool,
}

impl Engine {
    /// The user processes among `pids`, with classifications cached
    /// across refreshes (§8.2): a pid whose `/proc/<pid>` directory
    /// (inode, mtime) pair is unchanged since its classification
    /// reuses it without re-reading its stat file; a changed or
    /// unreadable pair re-reads and re-classifies from the fresh
    /// stat exactly like [`user_process_pids`], never keeping the
    /// cached class. Both halves come from the same `metadata()`
    /// call, so the pair is one atomic identity. The fresh read is
    /// correct either way: `PF_KTHREAD` is immutable per task
    /// generation, and neither the coarse directory mtime nor the
    /// stat start time (10 ms jiffies) can tell same-tick or
    /// same-jiffy reuse from the same generation, so on any doubt
    /// the fresh class wins. Same fail-closed semantics as the
    /// uncached predicate: unreadable or unparsable stats stay
    /// eligible and are never cached. Prunes departed pids so the
    /// cache never outgrows the live scope.
    pub(crate) fn cached_user_process_pids(&mut self, pids: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(pids.len());
        let mut dir = self.inputs.proc_root().to_path_buf();
        for pid in pids {
            dir.push(pid.to_string());
            let guard = std::fs::metadata(&dir).ok().and_then(|metadata| {
                metadata
                    .modified()
                    .ok()
                    .map(|mtime| (metadata.ino(), mtime))
            });
            let cached_class = match (&guard, self.pid_class.pid_class_cache.get(pid)) {
                (Some((ino, mtime)), Some(entry))
                    if entry.dir_ino == *ino && entry.dir_mtime == *mtime =>
                {
                    Some(entry.is_user)
                }
                _ => None,
            };
            if let Some(is_user) = cached_class {
                self.pid_class.pid_cache_hits = self.pid_class.pid_cache_hits.saturating_add(1);
                if is_user {
                    out.push(*pid);
                }
                dir.pop();
                continue;
            }
            self.pid_class.pid_cache_misses = self.pid_class.pid_cache_misses.saturating_add(1);
            // Miss or unreadable guard: one stat read classifies and
            // refreshes the cache, exactly like `user_process_pids`.
            // Always the fresh class: a changed guard pair is reuse
            // until proven otherwise, and neither the mtime nor the
            // start time can prove otherwise (same-tick reuse shares
            // the mtime, same-jiffy reuse the start time), so keeping
            // the cached class would pin a stale verdict for the new
            // generation's lifetime.
            dir.push("stat");
            match scopekit_procfs::stat::read_stat_path(&dir) {
                Ok(text) => {
                    let flags = scopekit_procfs::stat::stat_flags_from_stat_text(&text);
                    let is_user =
                        !flags.is_some_and(|flags| flags & scopekit_procfs::stat::PF_KTHREAD != 0);
                    // Cache only parsed classes: an unparsable stat
                    // stays eligible but uncached, like an unreadable
                    // one, and is re-read on the next refresh.
                    if let Some((ino, mtime)) = guard
                        && flags.is_some()
                    {
                        self.pid_class.pid_class_cache.insert(
                            *pid,
                            PidClassCacheEntry {
                                dir_ino: ino,
                                dir_mtime: mtime,
                                is_user,
                            },
                        );
                    }
                    if is_user {
                        out.push(*pid);
                    }
                }
                Err(_) => {
                    // Fail-closed and uncached: an unreadable stat stays
                    // eligible and is re-read on the next refresh.
                    out.push(*pid);
                }
            }
            dir.pop();
            dir.pop();
        }
        let live: BTreeSet<u32> = pids.iter().copied().collect();
        self.pid_class
            .pid_class_cache
            .retain(|pid, _| live.contains(pid));
        out
    }

    /// Guard hits and misses, for tests.
    #[cfg(test)]
    pub(crate) fn pid_cache_stats_for_test(&self) -> (u64, u64) {
        (
            self.pid_class.pid_cache_hits,
            self.pid_class.pid_cache_misses,
        )
    }

    /// `p11scope: timing: pidcache: ...` stderr line. Emitted only when
    /// `P11SCOPE_DEFER_STATS=1`; default output is unchanged.
    pub(crate) fn pid_cache_stats_line(&self) -> String {
        format!(
            "p11scope: timing: pidcache: {} hits, {} misses, {} cached",
            self.pid_class.pid_cache_hits,
            self.pid_class.pid_cache_misses,
            self.pid_class.pid_class_cache.len(),
        )
    }
}
