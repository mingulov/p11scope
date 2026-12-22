//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/elf_needed.rs
//!
//! Gap classification and the dependency walk.

use super::*;

impl ExtensiveState {
    /// Row C: consume the stash for one novel unmatched exit and count
    /// exactly one hint. Consume-once: the entry is removed whether or
    /// not the analysis completes. A missing entry, a reordered entry
    /// (stash timestamp at or past the exit timestamp), or an absent
    /// exe pair counts `unknown` without analysis. Disabled captures
    /// neither consume nor count.
    pub(crate) fn classify_gap(&mut self, record: &DiscoveryRecord) -> StaticHint {
        if !self.gap_active() {
            return StaticHint::Unknown;
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let stashed = self.stash.remove(&pid);
        let hint = match stashed {
            Some(stashed)
                if stashed.exec_ts_ns < record.hook_ts_ns
                    && !ExeIdentity {
                        dev: stashed.dev,
                        ino: stashed.ino,
                    }
                    .absent() =>
            {
                self.analyze_executable(stashed.dev, stashed.ino)
            }
            _ => StaticHint::Unknown,
        };
        self.hints.count(hint);
        hint
    }

    /// 7.10b: classify one validated target exec under exact-PID
    /// scope: run the shared Row B/D analysis on the recorded pair
    /// and count exactly one target hint. An absent pair counts
    /// `unknown` without analysis. The PID consumer alone feeds this
    /// split; gap and disabled captures neither analyze nor count.
    pub(crate) fn classify_target_exec(&mut self, dev: u64, ino: u64) -> StaticHint {
        if !self.pid_active() {
            return StaticHint::Unknown;
        }
        let hint = if (ExeIdentity { dev, ino }).absent() {
            StaticHint::Unknown
        } else {
            self.analyze_executable(dev, ino)
        };
        self.target_hints.count(hint);
        hint
    }

    /// Row B/D: run the bounded D-transitive analysis for one recorded
    /// `(dev, ino)` pair. A spent capture budget refuses before any work
    /// (no analysis counted); a verdict-cache hit with current same-file
    /// proof skips the reparse; anything else opens and verifies the
    /// executable (one analysis counted) and walks it.
    pub(crate) fn analyze_executable(&mut self, dev: u64, ino: u64) -> StaticHint {
        if !self.enabled || self.capture_bytes_charged >= HINT_MAX_BYTES_PER_CAPTURE {
            return StaticHint::Unknown;
        }
        if let Some(entry) = self.verdicts.get(&(dev, ino)).cloned()
            && entry.hint != StaticHint::Unknown
            && self.verify_entry(dev, ino, &entry)
        {
            return entry.hint;
        }
        // A stale or non-cacheable entry never serves; drop it so a
        // voided re-analysis cannot resurrect it.
        self.verdicts.remove(&(dev, ino));
        self.analyses_run = self.analyses_run.saturating_add(1);
        let path = self.path_cache.get(&kdev_key(dev, ino)).cloned();
        let Some(path) = path else {
            return StaticHint::Unknown;
        };
        // FIFO-safe open: O_PATH-pin, refuse non-regular, then read the
        // same inode. A plain open would block on a writerless FIFO
        // before the identity check below could refuse it.
        let Ok(exe) = open_regular(&path) else {
            return StaticHint::Unknown;
        };
        let Ok(identity) = identity_of(&exe) else {
            return StaticHint::Unknown;
        };
        if identity != (dev, ino) {
            return StaticHint::Unknown;
        }
        // Row A: the opened FD's stability bracket gates the
        // publication, not just caching. Changed or unavailable
        // identity voids to Unknown and inserts nothing.
        #[cfg(test)]
        let pre = if self.test_fail_exe_pre_snapshot {
            None
        } else {
            snapshot_of(&exe).ok()
        };
        #[cfg(not(test))]
        let pre = snapshot_of(&exe).ok();
        let Some(pre) = pre else {
            return StaticHint::Unknown;
        };
        let (hint, proof) = self.walk_dependencies(&exe, dev, ino);
        #[cfg(test)]
        if let Some(mutate) = self.test_exe_mutator {
            mutate(&path);
        }
        #[cfg(test)]
        let post = if self.test_fail_exe_post_snapshot {
            Err(std::io::Error::other("injected post-snapshot failure"))
        } else {
            snapshot_of(&exe)
        };
        #[cfg(not(test))]
        let post = snapshot_of(&exe);
        let Ok(post) = post else {
            return StaticHint::Unknown;
        };
        if pre != post {
            return StaticHint::Unknown;
        }
        // Cache only completed non-unknown verdicts from a clean walk
        // (its dependency proof revalidates on a hit), and only while
        // the cache has room (a full cache serves hits but retains
        // nothing new).
        if hint != StaticHint::Unknown
            && proof.clean
            && self.verdicts.len() < HINT_MAX_VERDICT_CACHE_ENTRIES
        {
            self.verdicts.insert(
                (dev, ino),
                VerdictEntry {
                    hint,
                    size: pre.0,
                    mtime_sec: pre.1,
                    mtime_nsec: pre.2,
                    ctime_sec: pre.3,
                    ctime_nsec: pre.4,
                    deps: proof.deps,
                    resolutions: proof.resolutions,
                    watched_names: self.effective_watched_names(),
                },
            );
        }
        hint
    }

    /// The learned or pinned path for one recorded `(dev, ino)` pair,
    /// when this capture still knows one.
    pub(super) fn learned_path(&self, dev: u64, ino: u64) -> Option<PathBuf> {
        if let Some(path) = self.path_cache.get(&kdev_key(dev, ino)) {
            return Some(path.clone());
        }
        self.watched
            .iter()
            .find(|provider| (provider.dev, provider.ino) == (dev, ino))
            .map(|provider| provider.path.clone())
    }

    /// Reopen the known path and demand the recorded identity plus
    /// the recorded size/mtime/ctime snapshot. This is the same-file
    /// proof a cache hit demands of the executable and of every
    /// dependency behind a transitive verdict; anything else refuses.
    /// The reopen is not a custody grant: it supplies no birth,
    /// admission, or absence authority.
    pub(super) fn verify_unchanged(
        &self,
        dev: u64,
        ino: u64,
        snapshot: (u64, i64, i64, i64, i64),
    ) -> bool {
        let Some(path) = self.learned_path(dev, ino) else {
            return false;
        };
        // FIFO-safe open (see analyze_executable): a plain open would
        // block on a writerless FIFO before identity could refuse it.
        let Ok(file) = open_regular(&path) else {
            return false;
        };
        let Ok(identity) = identity_of(&file) else {
            return false;
        };
        if identity != (dev, ino) {
            return false;
        }
        snapshot_of(&file).is_ok_and(|snap| snap == snapshot)
    }

    /// A cache hit must reproduce the whole recorded basis: the
    /// effective watched-name list the name test used, the candidate
    /// count every resolution chose from (a newly learned candidate
    /// could shadow the recorded choice), the executable snapshot,
    /// and every intermediate dependency snapshot. Any mismatch,
    /// change or removal refuses the hit and the caller re-analyzes.
    pub(super) fn verify_entry(&self, dev: u64, ino: u64, entry: &VerdictEntry) -> bool {
        if self.effective_watched_names() != entry.watched_names {
            return false;
        }
        if entry
            .resolutions
            .iter()
            .any(|(name, count)| self.candidates_for(name).len() != *count)
        {
            return false;
        }
        let exe = (
            entry.size,
            entry.mtime_sec,
            entry.mtime_nsec,
            entry.ctime_sec,
            entry.ctime_nsec,
        );
        self.verify_unchanged(dev, ino, exe)
            && entry.deps.iter().all(|dep| {
                self.verify_unchanged(
                    dep.dev,
                    dep.ino,
                    (
                        dep.size,
                        dep.mtime_sec,
                        dep.mtime_nsec,
                        dep.ctime_sec,
                        dep.ctime_nsec,
                    ),
                )
            })
    }

    /// The name each watched provider contributes to the Row B name
    /// test, in watched order: its SONAME when known, else its
    /// pinned-path basename.
    pub(super) fn effective_watched_names(&self) -> Vec<Vec<u8>> {
        self.watched
            .iter()
            .map(|provider| {
                if provider.soname.is_empty() {
                    path_basename(&provider.path).unwrap_or(&[]).to_vec()
                } else {
                    provider.soname.clone()
                }
            })
            .collect()
    }

    /// Row B resolution candidates for one needed name, in the
    /// deterministic order resolution tries them: basename matches
    /// over the scan-learned path cache, then the pinned watched
    /// paths. No RUNPATH, no loader search, no directory walks.
    pub(super) fn candidates_for(&self, name: &[u8]) -> Vec<(PathBuf, (u64, u64))> {
        let mut candidates: Vec<(PathBuf, (u64, u64))> = Vec::new();
        for (key, path) in &self.path_cache {
            if path_basename(path).is_some_and(|base| base == name) {
                let dev = scopekit_identity::dev::MapsDev::from(key.device)
                    .to_kernel()
                    .word();
                candidates.push((path.clone(), (dev, key.inode)));
            }
        }
        for provider in &self.watched {
            if path_basename(&provider.path).is_some_and(|base| base == name) {
                candidates.push((provider.path.clone(), (provider.dev, provider.ino)));
            }
        }
        candidates
    }

    /// Row B: the provider name test. A needed name matches a watched
    /// provider by SONAME when one is known, else by pinned-path
    /// basename. The test is pure names: no file is opened.
    pub(super) fn matches_watched_provider(&self, name: &[u8]) -> bool {
        self.watched.iter().any(|provider| {
            if provider.soname.is_empty() {
                path_basename(&provider.path).is_some_and(|base| base == name)
            } else {
                provider.soname == name
            }
        })
    }

    /// Row B: resolve one needed name to an opened, identity-verified,
    /// parsed dependency. Returns `None` when no candidate survives,
    /// `Some(None)` when the name resolves to an already-parsed object
    /// (the edge is charged but no new object is), and `Some(Some)`
    /// with the fresh parse otherwise. Row D object accounting
    /// reserves against the remaining allowance *before* each new
    /// candidate is opened, failed attempts included (open failures,
    /// identity mismatches, failed parses, unstable brackets and
    /// SONAME mismatches all consume), so the 32-object ceiling is a
    /// bound on opened objects, never a post-parse discovery. When the
    /// allowance is spent, only an already-parsed candidate later in
    /// the order can still resolve the name. Each attempted candidate
    /// is opened, `fstat`-verified against its learned/pinned identity,
    /// stability-bracketed around its bounded parse, and SONAME-checked
    /// (a present SONAME must equal the needed name); the first candidate
    /// to survive all five wins, the rest are tried in deterministic order.
    /// A changed or unavailable intermediate voids that candidate, so its
    /// required chain resolves nowhere and the walk voids per Row C.
    /// A successful resolution records its dependency snapshot and the
    /// candidate count it chose from for later cache revalidation;
    /// any failed attempt marks the walk unclean (uncacheable), since a
    /// rejected candidate is not part of that recorded proof.
    pub(super) fn resolve_needed(
        &self,
        name: &[u8],
        charge: &mut u64,
        visited: &mut BTreeSet<(u64, u64)>,
        capture_base: u64,
        proof: &mut WalkProof,
    ) -> Option<Option<ElfNeeded>> {
        let candidates = self.candidates_for(name);
        let candidate_count = candidates.len();
        for (path, identity) in candidates {
            if visited.contains(&identity) {
                // Already parsed this analysis: the name is resolved
                // and re-parsing would double-charge bytes.
                proof.resolutions.push((name.to_vec(), candidate_count));
                return Some(None);
            }
            if proof.objects >= HINT_MAX_OBJECTS_PER_ANALYSIS {
                // No allowance to open a new object; keep scanning
                // only in case an already-parsed candidate follows.
                continue;
            }
            proof.objects += 1;
            // FIFO-safe open (see analyze_executable): a plain open would
            // block on a writerless FIFO before identity could refuse it.
            let Ok(file) = open_regular(&path) else {
                proof.clean = false;
                continue;
            };
            let Ok(found) = identity_of(&file) else {
                proof.clean = false;
                continue;
            };
            if found != identity {
                // Path replaced since learning: not the file we knew.
                proof.clean = false;
                continue;
            }
            // Row A: bracket the bounded parse. A change or an
            // unavailable snapshot voids this candidate like any other
            // failed read; span charges already taken are never refunded.
            let pre = snapshot_of(&file).ok();
            #[cfg(test)]
            if let Some(mutate) = self.test_intermediate_mutator {
                mutate(&path);
            }
            let parsed = match read_elf_needed(&file, charge, capture_base) {
                Ok(parsed) => parsed,
                Err(_) => {
                    proof.clean = false;
                    continue;
                }
            };
            let (Some(pre), Ok(post)) = (pre, snapshot_of(&file)) else {
                proof.clean = false;
                continue;
            };
            if pre != post {
                proof.clean = false;
                continue;
            }
            if let Some(soname) = parsed.soname.as_deref()
                && soname != name
            {
                proof.clean = false;
                continue;
            }
            // Marked only after a successful parse: a failed candidate
            // must not shadow an intact alias with the same identity.
            visited.insert(identity);
            proof.deps.push(DepProof {
                dev: identity.0,
                ino: identity.1,
                size: pre.0,
                mtime_sec: pre.1,
                mtime_nsec: pre.2,
                ctime_sec: pre.3,
                ctime_nsec: pre.4,
            });
            proof.resolutions.push((name.to_vec(), candidate_count));
            return Some(Some(parsed));
        }
        None
    }

    /// Row D: the D-transitive walk. Each level first name-tests every
    /// edge (charging the edge budget): a provider match returns at
    /// once, a loader match latches. Untested levels never resolve, so a
    /// later sibling's provider witness survives an earlier sibling's
    /// unresolvable name. Then each name resolves: an unresolvable name,
    /// a blown object budget, or a blown capture budget voids to the
    /// latched loader hint if the loader chain completed within budget,
    /// else to `unknown`. A clean walk with no witness is honestly
    /// negative. Charges (objects reserved before each open, edges,
    /// bytes) include duplicates and failed parses and are never
    /// refunded. The returned proof records the dependency evidence
    /// behind the hint; only a clean proof may be cached, and a hit
    /// must revalidate it. Verdicts reached through the latched-loader
    /// fallback are never clean: their basis includes an unresolved or
    /// over-budget branch the proof does not record.
    pub(super) fn walk_dependencies(
        &mut self,
        exe: &File,
        dev: u64,
        ino: u64,
    ) -> (StaticHint, WalkProof) {
        // Row D: every span read checks the remaining per-capture
        // allowance before touching the file, so the direct-provider
        // early return and the empty closure cannot over-read either.
        let capture_base = self.capture_bytes_charged;
        let mut charge = 0u64;
        let mut proof = WalkProof {
            objects: 1,
            deps: Vec::new(),
            resolutions: Vec::new(),
            clean: true,
        };
        let mut edges = 0usize;
        let mut visited = BTreeSet::from([(dev, ino)]);
        let exe_parsed = match read_elf_needed(exe, &mut charge, capture_base) {
            Ok(parsed) => parsed,
            Err(_) => {
                self.capture_bytes_charged = self.capture_bytes_charged.saturating_add(charge);
                proof.clean = false;
                return (StaticHint::Unknown, proof);
            }
        };
        let mut loader_latched = false;
        let mut level = vec![exe_parsed];
        for _depth in 0..HINT_MAX_DEPTH {
            let mut next = Vec::new();
            for parsed in &level {
                for name in &parsed.needed {
                    edges += 1;
                    if edges > HINT_MAX_EDGES_PER_ANALYSIS {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        proof.clean = false;
                        return (Self::latched_or_unknown(loader_latched), proof);
                    }
                    if self.matches_watched_provider(name) {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        return (StaticHint::LinksProvider, proof);
                    }
                    if name.as_slice() == HINT_LOADER_SONAME {
                        loader_latched = true;
                    }
                }
            }
            // Level name-tested with no provider witness: resolve every
            // edge. Resolution order is deterministic (level order, then
            // needed order); the first failure voids.
            for parsed in &level {
                for name in &parsed.needed {
                    let Some(resolved) = self.resolve_needed(
                        name,
                        &mut charge,
                        &mut visited,
                        capture_base,
                        &mut proof,
                    ) else {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        proof.clean = false;
                        return (Self::latched_or_unknown(loader_latched), proof);
                    };
                    let Some(resolved) = resolved else {
                        // Already parsed: the edge was charged, no new
                        // object followed.
                        continue;
                    };
                    if self.capture_bytes_charged.saturating_add(charge)
                        > HINT_MAX_BYTES_PER_CAPTURE
                    {
                        self.capture_bytes_charged =
                            self.capture_bytes_charged.saturating_add(charge);
                        proof.clean = false;
                        return (Self::latched_or_unknown(loader_latched), proof);
                    }
                    next.push(resolved);
                }
            }
            level = next;
        }
        self.capture_bytes_charged = self.capture_bytes_charged.saturating_add(charge);
        let hint = if loader_latched {
            StaticHint::LinksPkcs11Loader
        } else {
            StaticHint::NoStaticLinkWithinScope
        };
        (hint, proof)
    }

    pub(super) fn latched_or_unknown(loader_latched: bool) -> StaticHint {
        if loader_latched {
            StaticHint::LinksPkcs11Loader
        } else {
            StaticHint::Unknown
        }
    }

    #[cfg(test)]
    pub(crate) fn set_watched_for_test(&mut self, watched: Vec<WatchedProvider>) {
        self.watched = watched;
    }

    #[cfg(test)]
    pub(crate) fn analyses_run_for_test(&self) -> u64 {
        self.analyses_run
    }

    #[cfg(test)]
    pub(crate) fn stash_len_for_test(&self) -> usize {
        self.stash.len()
    }

    #[cfg(test)]
    pub(crate) fn capture_bytes_charged_for_test(&self) -> u64 {
        self.capture_bytes_charged
    }

    #[cfg(test)]
    pub(crate) fn verdicts_len_for_test(&self) -> usize {
        self.verdicts.len()
    }

    #[cfg(test)]
    pub(crate) fn path_cache_len_for_test(&self) -> usize {
        self.path_cache.len()
    }
}
