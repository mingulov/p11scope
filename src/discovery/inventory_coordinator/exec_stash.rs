//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Test-only system-index root override for executable
    /// resolution (production always indexes the fixed system list).
    #[cfg(test)]
    pub(crate) fn set_exe_index_dirs(&mut self, dirs: Vec<std::path::PathBuf>) {
        self.exe_resolver.set_index_dirs(dirs);
    }

    /// Test-only EXEC-stash entry cap.
    #[cfg(test)]
    pub(crate) fn set_exec_stash_cap(&mut self, cap: usize) {
        self.exec_exe_cap = cap;
    }

    /// EXEC records shed past the stash cap (sticky).
    #[cfg(test)]
    pub(crate) fn exec_exe_shed(&self) -> u64 {
        self.exec_exe_shed
    }

    /// Scan-learned exe identities visible to resolution:
    /// maps-domain `(dev, ino)` to path over tracked callers, each
    /// distinct path probed once per capture through the sticky
    /// cache. The primary map keeps the first path per identity;
    /// resolution also sees every teacher spelling (see
    /// [`Self::scan_exe_candidates_cached`]).
    #[cfg(test)]
    pub(crate) fn scan_learned_exe_map(&mut self) -> std::collections::HashMap<(u64, u64), String> {
        Self::scan_exe_identities_cached(
            &self.adapter,
            &mut self.exe_probe_cache,
            crate::discovery::unbound_exe::real_maps_identity,
        )
    }

    /// Stash every ticketed EXEC's exe identity, keyed by the exact
    /// typed domain/ticket pair (never a bare PID). A re-exec keeps
    /// its ticket, so the latest EXEC wins; new keys past the cap
    /// shed (counting, latching domain loss). Images already staged
    /// for the cookie backfill immediately.
    pub(super) fn stash_exec_exes(&mut self, batch: &DiscoveryBatch) {
        for record in &batch.records {
            if record.kind != DISCOVERY_KIND_EXEC {
                continue;
            }
            let Some(ticket) = record.exec_task_ticket() else {
                continue;
            };
            let cookie = DomainCookie::new(batch.domain, ticket);
            let exec = StashedExec {
                dev: record.pointers[0],
                ino: record.pointers[1],
                hook_ts_ns: record.hook_ts_ns,
                pid_host: (record.pid_tgid >> 32) as u32,
                gone_since: None,
            };
            if !self.exec_exe.contains_key(&cookie) && self.exec_exe.len() >= self.exec_exe_cap {
                self.exec_exe_shed = self.exec_exe_shed.saturating_add(1);
                self.exec_loss_domains.insert(batch.domain);
                self.registry.flip_unbound_exec_loss(batch.domain);
                continue;
            }
            self.exec_exe.insert(cookie, exec);
            self.backfill_unbound_exe(cookie, exec);
        }
    }

    /// The EXEC arrived after its row staged: resolve and attach the
    /// executable to every image set holding the cookie. Images
    /// staged later join at stage time instead.
    pub(super) fn backfill_unbound_exe(&mut self, cookie: DomainCookie, exec: StashedExec) {
        if !self.registry.unbound_backfill_admits(cookie) {
            return;
        }
        let (learned, all_learned) = Self::scan_exe_candidates_cached(
            &self.adapter,
            &mut self.exe_probe_cache,
            crate::discovery::unbound_exe::real_maps_identity,
        );
        let exe = self.resolve_unbound_exe(exec, &learned, &all_learned);
        self.registry.attach_unbound_exe(cookie, exe);
    }

    /// Resolve one stashed EXEC to its [`UnboundExe`] verdict. The
    /// live-process source reads exactly the start time and the
    /// maps-domain exe identity through the process source — no
    /// other reads. Both identity probes compare in the mapped
    /// device domain, like for like with the EXEC pair.
    pub(super) fn resolve_unbound_exe(
        &mut self,
        exec: StashedExec,
        learned: &HashMap<(u64, u64), String>,
        all_learned: &HashMap<(u64, u64), Vec<String>>,
    ) -> UnboundExe {
        let trusted = self.proc_reads_trusted();
        let mono_now = crate::attach::monotonic_ns();
        let boot_now = crate::discovery::pause::boot_ns();
        let tick_ns = crate::discovery::pause::clock_tick_ns();
        let source = self.adapter.source();
        let proc = ProcReads {
            start_time: Box::new(|pid| source.start_time(pid)),
            exe_identity: Box::new(|pid| source.exe_maps_identity(pid)),
            trusted,
            mono_now,
            boot_now,
            tick_ns,
        };
        let scan = ScanLearned {
            by_identity: learned,
            verify: Box::new(crate::discovery::unbound_exe::real_maps_identity),
            all_by_identity: Some(all_learned),
        };
        self.exe_resolver.resolve(
            exec.pid_host,
            exec.dev,
            exec.ino,
            exec.hook_ts_ns,
            &proc,
            &scan,
        )
    }

    /// Live-process reads are trusted only under agreeing pidns
    /// numbering (else the pid names the wrong process), comparable
    /// clocks (else the EXEC cannot be ordered), and an unskewed
    /// observer boottime (else the start-time bridge is wrong).
    pub(super) fn proc_reads_trusted(&mut self) -> bool {
        if self.timens_boottime_ok.is_none() {
            self.timens_boottime_ok =
                Some(!crate::scope::reader_timens_skews_boottime().unwrap_or(true));
        }
        crate::pidns::numbering().agrees()
            && self.exit_clocks_comparable
            && self.timens_boottime_ok.is_some_and(|ok| ok)
    }

    /// EXEC evidence is lost for `domain` when the binder noted
    /// lifecycle loss or the stash shed there.
    pub(super) fn exec_evidence_lost(&self, domain: NativeDomainId) -> bool {
        self.exec_loss_domains.contains(&domain) || self.binder.lifecycle_loss_noted(domain)
    }

    /// Scan-learned exe identities with the probe cache (the
    /// primary map of [`Self::scan_exe_candidates_cached`]): each
    /// distinct caller path probes once and the answer is retained
    /// for the capture. Test-only: production builds both maps.
    #[cfg(test)]
    pub(super) fn scan_exe_identities_cached(
        adapter: &CallerAdapter<Source>,
        cache: &mut HashMap<String, Option<(u64, u64)>>,
        probe: impl Fn(&str) -> Option<(u64, u64)>,
    ) -> HashMap<(u64, u64), String> {
        Self::scan_exe_candidates_cached(adapter, cache, probe).0
    }

    /// The primary learned map plus every teacher spelling per
    /// pair (sorted, deduped), built in one walk: when two or more
    /// distinct paths probe to one pair (snapshot clones across
    /// subvolumes), resolution keeps a shown path and discloses
    /// the collision instead of first-wins silence.
    pub(super) fn scan_exe_candidates_cached(
        adapter: &CallerAdapter<Source>,
        cache: &mut HashMap<String, Option<(u64, u64)>>,
        probe: impl Fn(&str) -> Option<(u64, u64)>,
    ) -> LearnedExeMaps {
        let mut learned = HashMap::new();
        let mut all: HashMap<(u64, u64), Vec<String>> = HashMap::new();
        for record in adapter.records() {
            let Some(exe) = record.exe.as_ref() else {
                continue;
            };
            let Some(path) = exe.path.as_ref() else {
                continue;
            };
            let cached = match cache.get(path) {
                Some(cached) => *cached,
                None => {
                    let probed = probe(path);
                    // A full cache stops retaining: the overflow tail
                    // probes per build, still correct.
                    if cache.len() < DEFAULT_MAX_EXE_PROBE_CACHE_ENTRIES {
                        cache.insert(path.clone(), probed);
                    }
                    probed
                }
            };
            let Some(pair) = cached else {
                continue;
            };
            learned.entry(pair).or_insert_with(|| path.clone());
            all.entry(pair).or_default().push(path.clone());
        }
        for bucket in all.values_mut() {
            bucket.sort();
            bucket.dedup();
        }
        (learned, all)
    }

    /// Drop the carried decode cursors and resume-history pairs of
    /// member generations this accepted pass proves gone, so dead pairs
    /// never fill the bounded history — and name each generation whose
    /// unfinished scan the prune drops, so a member that exited
    /// mid-decode never reads as converged. A complete membership walk
    /// proves every generation it did not see gone (start times are in
    /// the keys, so a gone generation never returns). A walk that did
    /// not complete proves nothing by absence: only unfinished cursors'
    /// generations it did not see are probed, each through the metered
    /// generation proof, and only a proven change drops. Charged from
    /// the collection's own work without latching any stop: one unit
    /// per 64 entries the prune visits plus one, before any of them is
    /// visited, and one per probe unit; a refused charge leaves
    /// everything for the next pass and the collection's outcome
    /// untouched. The prune makes one pass over the cursors (finding
    /// what to drop, probing in that same pass, and counting each
    /// generation's objects) and one over the history it forgets; the
    /// walk's member record is read by point lookups, never re-walked.
    /// A pid whose start time the walk could not read keeps all its
    /// generations. Sibling: a death proven inside the member's own
    /// scan drops its cursors before the view names its gaps, so the
    /// raw stops stay verbatim (the pid-wide retirement in `scan.rs`).
    pub(super) fn drop_departed_decode_generations(
        &mut self,
        collection: &CgroupCollection,
        work: &crate::inspect_system::inventory_cgroup::SharedCollectionWork,
    ) {
        use crate::discovery::scan_pass::HistoryPrune;
        let extent = self.cgroup_file_facts.decode_prune_extent();
        if extent == 0 {
            return;
        }
        let departed_from_walk = |pid: u32, start_time: u64| {
            walk_generation_departed(collection.member_start_time(pid), start_time)
        };
        let outcome = match collection.outcome() {
            ScopedCollectionOutcome::Complete => {
                if !work.try_charge(extent.div_ceil(64).saturating_add(1)) {
                    return;
                }
                self.cgroup_file_facts.drop_departed_decode_generations(
                    &mut |pid, start_time| departed_from_walk(pid, start_time),
                    HistoryPrune::Departed,
                )
            }
            ScopedCollectionOutcome::Cancelled(_) => return,
            ScopedCollectionOutcome::Incomplete(_) => {
                // Absence proves nothing here: without an unfinished
                // cursor there is nothing to probe or drop (`O(1)`).
                if self.cgroup_file_facts.scan_progress_totals().is_none()
                    || !work.try_charge(extent.div_ceil(64).saturating_add(1))
                {
                    return;
                }
                // Each unseen generation is probed once, inside the
                // prune's own cursor pass; a refused probe unit ends
                // probing for this pass (the rest wait for the next).
                let mut proofs: BTreeMap<(u32, u64), bool> = BTreeMap::new();
                let mut probing = true;
                self.cgroup_file_facts.drop_departed_decode_generations(
                    &mut |pid, start_time| {
                        if !departed_from_walk(pid, start_time) {
                            return false;
                        }
                        if let Some(gone) = proofs.get(&(pid, start_time)) {
                            return *gone;
                        }
                        if !probing {
                            return false;
                        }
                        let gone = match crate::process::metered_pid_generation(
                            pid,
                            start_time,
                            &mut || work.try_charge(1),
                        ) {
                            Some(crate::process::GenerationProof::Changed) => true,
                            Some(_) => false,
                            None => {
                                probing = false;
                                return false;
                            }
                        };
                        proofs.insert((pid, start_time), gone);
                        gone
                    },
                    HistoryPrune::Dropped,
                )
            }
        };
        debug_assert_eq!(
            outcome.walked, extent,
            "the prune visits exactly the entries it charged for"
        );
        self.name_pruned_unfinished_scans(outcome.unfinished_generations);
    }

    /// Whether a tombstone-owning pid is gone: pid 0 (the record was
    /// already gone when the pair dropped) reads like gone without a
    /// source read. A live pid names the owner only while its start
    /// time still matches the owner's admission start: a mismatch is
    /// pid reuse, so the owner is gone even though the pid lives.
    /// Unknown starts keep the pid verdict (fail-closed: a live owner
    /// is never evicted). The liveness half memoizes through the pass
    /// memo and the current start through the pass start memo; the
    /// reuse verdict stays out of both (a successor's own tombstone
    /// for the same pid must still read live), so callers read the
    /// return value, never a memo. Rows without an expected start read
    /// nothing. The single rule for the age drain, the gone-first
    /// eviction sweep, and folded-memory eviction alike.
    pub(super) fn tombstone_owner_gone(
        memo: &mut HashMap<u32, bool>,
        start_memo: &mut HashMap<u32, Option<u64>>,
        source: &Source,
        pid: u32,
        owner_start: Option<u64>,
    ) -> bool {
        if pid == 0 {
            memo.insert(0, true);
            return true;
        }
        if *memo.entry(pid).or_insert_with(|| source.gone(pid)) {
            return true;
        }
        let Some(expected) = owner_start else {
            return false;
        };
        let current = *start_memo
            .entry(pid)
            .or_insert_with(|| source.start_time(pid));
        current.is_some_and(|current| current != expected)
    }

    /// Pruned EXEC stashes discarded past the tombstone bound (each
    /// counted once; the domain latches EXEC loss).
    pub(crate) fn exec_prune_overflow(&self) -> u64 {
        self.exec_pruned_overflow
    }

    /// Test-only: the retained EXEC exe stash size.
    #[cfg(test)]
    pub(crate) fn exec_exe_len_for_test(&self) -> usize {
        self.exec_exe.len()
    }

    /// Test-only: pruned EXEC-stash tombstones remembered.
    #[cfg(test)]
    pub(crate) fn exec_pruned_for_test(&self) -> usize {
        self.exec_pruned.len()
    }

    /// Test-only: tombstone-overflow prunes counted (sticky).
    #[cfg(test)]
    pub(crate) fn exec_pruned_overflow_for_test(&self) -> u64 {
        self.exec_pruned_overflow
    }

    /// Test-only: domains that latched EXEC loss.
    #[cfg(test)]
    pub(crate) fn exec_loss_domains_for_test(&self) -> usize {
        self.exec_loss_domains.len()
    }

    /// Test-only: shrink the pruned EXEC tombstone bound.
    #[cfg(test)]
    pub(crate) fn set_exec_pruned_cap_for_test(&mut self, cap: usize) {
        self.exec_pruned_cap = cap;
    }

    /// No row older than a completed sweep began can still arrive: EXEC
    /// stashes pruned before it need no tombstone, unless a row for
    /// that cookie is still pending and will resolve its unbound image
    /// later. Tombstones pruned after the sweep began wait for a later
    /// sweep that proves them.
    pub(super) fn expire_exec_tombstones(
        &mut self,
        domain: NativeDomainId,
        began_ns: u64,
        gap_free: bool,
    ) {
        // A sweep with gaps proves nothing about the rows it skipped
        // (see `WitnessBatch.sweep_gaps`); only a gap-free sweep
        // expires, and only tombstones pruned before it began.
        if !gap_free || self.exec_pruned.is_empty() {
            return;
        }
        let pending = self.binder.pending_cookies(domain);
        self.exec_pruned.retain(|cookie, pruned_ns| {
            cookie.domain() != domain || pending.contains(cookie) || *pruned_ns >= began_ns
        });
    }

    /// One `EXEC` record for a caller whose image the binder never held
    /// (the lost race): the hook fired before any row of the old image
    /// bound, so the row-proven transition path can never emit (Rules 4+5
    /// refuse both generations under the pre-exec admission, and the live
    /// cookie has moved on). The hook plus liveness through the held pin
    /// (a cookie answer with or without a ticket) still prove the
    /// turnover: retire the unheld predecessor and mint the successor,
    /// disclosed, without exact old/new images. A caller the binder holds
    /// is the row-proven path's: the hook stays out, so the two paths are
    /// mutually exclusive by construction and never double-mint. Stale
    /// hooks and missing callers skip silently (mirroring
    /// `note_leader_exits`); every refusal to mint is a named gap, and the
    /// mint itself is disclosed: nothing here is silent. Under a mismatched
    /// PID numbering the hook does nothing at all (no lookup, no mint, no
    /// gap): the kernel tgid cannot select an observer-/proc pid.
    /// A hook inside collection but before admission additionally needs its
    /// original producer task ticket to match the retained pin in this same
    /// native domain. Timestamp/PID or a current cookie alone cannot select
    /// that incarnation. No `ExecProof` is synthesized (only the binder proves
    /// exact transitions); the old owner's image invalidates through the normal
    /// guard revalidation instead.
    pub(super) fn apply_exec_hook(
        &mut self,
        domain: NativeDomainId,
        record: &p11scope_ebpf_common::DiscoveryRecord,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Vec<CallerEvent> {
        if !crate::pidns::numbering().agrees() {
            return Vec::new();
        }
        let pid = (record.pid_tgid >> 32) as u32;
        let hook_ts_ns = record.hook_ts_ns;
        let original_ticket = record.exec_task_ticket();
        let Some(caller) = self.adapter.live_id(pid) else {
            // A hook for a process no pass ever admitted: it waits for
            // the next scan enumerations, which cover it when they see
            // it or count it short-lived when they twice miss it; hooks
            // still pending at the stop are post-pass newcomers the
            // terminal disclosure names. Cgroup scope stays out
            // (transaction coverage, not scan passes).
            if !matches!(self.engine.scope, Scope::Cgroup { .. }) {
                self.post_pass_exec_newcomers.insert((pid, original_ticket));
                self.track_exec_newcomer(pid);
            }
            return Vec::new();
        };
        if self.binder.holds_image(domain, caller) {
            return Vec::new();
        }
        if matches!(self.engine.scope, Scope::Cgroup { .. }) {
            self.cgroup_fence.invalidate();
        }
        if let Some((collection, _)) = &mut self.pending_cgroup {
            collection.invalidate(pid);
        }
        // The stale-hook guard is the exit guard's: without comparable
        // clocks a hook cannot be ordered against the admission, and
        // minting could retire a live caller for a stale hook. Unlike
        // exits (safe unfiltered), a mint is fail-closed here.
        if !self.exit_clocks_comparable {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(pid),
                subject: "successor admission refused without comparable clocks".into(),
                reason: "the observer's time-namespace offset is unknown, so the exec hook \
                     cannot be ordered against the admission; minting could retire a live \
                     caller for a stale hook, so no successor is minted"
                    .into(),
                budget: None,
                units: None,
            });
            return Vec::new();
        }
        let Some(incarnation) = self.adapter.record(caller) else {
            return Vec::new();
        };
        if hook_ts_ns < incarnation.first_seen_ns {
            return Vec::new();
        }
        let collection_query = if hook_ts_ns < incarnation.admitted_ns {
            // A zero original word never triggers a lookup that could adopt
            // a reused PID's current task. Nonzero evidence is compared only
            // as the exact typed domain/cookie pair, through the held pin's
            // existing before/after liveness-checked lookup.
            let expected = original_ticket.map(|ticket| DomainCookie::new(domain, ticket));
            let query = original_ticket.and_then(|_| {
                self.adapter
                    .live_pin(pid)
                    .map(|(_, pin)| identity.query_cookie(domain, pin))
            });
            if !matches!(&query, Some(CookieQuery::Cookie(actual)) if Some(*actual) == expected) {
                self.registry.record_gap(RegistryGap {
                    caller: Some(caller),
                    module: None,
                    pid: Some(pid),
                    subject: "collection-window exec task unproven".into(),
                    reason: "the original exec task ticket is unavailable or does not agree \
                         with a live retained-pin ticket in this native domain; the current \
                         incarnation is neither retired nor replaced"
                        .into(),
                    budget: None,
                    units: None,
                });
                return Vec::new();
            }
            query
        } else {
            None
        };
        // The successor's binding safety needs the staging clock (its
        // first_seen) to be later than the hook's timestamp: at or before
        // it, the binder would refuse every row the successor ever reads,
        // since a proved exec of its thread group sits at or after its
        // admission, so a mint here could never bind. Refuse fail-closed:
        // the proved old incarnation retires without a successor, disclosed.
        if now_ns <= hook_ts_ns {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(pid),
                subject: "successor admission refused with a stale staging clock".into(),
                reason: "the staging clock is not later than the exec hook's timestamp, so the \
                     successor's first_seen would be at or before the proved exec and the binder \
                     would refuse every row it ever reads, since a proved exec sits at or after \
                     its admission; the proved old incarnation retires without a successor"
                    .into(),
                budget: None,
                units: None,
            });
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        // The live guard is liveness through the held pin: the cookie
        // query checks the pidfd before and after its lookup, so a ticket
        // (`Cookie`) and no ticket yet (`NoCookie`) both prove the pinned
        // process lives on. `NoCookie` is the expected answer when the hook
        // drains before the new image's first instrumented call and its
        // leader never entered one here (or a nonleader exec replaced the
        // ticketed leader): the ticket is a task lifetime token, never an
        // image proof, so requiring one refused the common lost race. An
        // exited or unanswerable pin leaves the successor unproven; the
        // hook still proved the old image ended, so the predecessor
        // retires honestly without a successor rather than being claimed
        // current, and the refusal names which answer it got.
        let query = collection_query.or_else(|| {
            self.adapter
                .live_pin(pid)
                .map(|(_, pin)| identity.query_cookie(domain, pin))
        });
        let refusal = match query {
            Some(CookieQuery::Cookie(_) | CookieQuery::NoCookie) => None,
            Some(CookieQuery::Exited) => Some(
                "the held pin reports the process exited, so no current image \
                 exists; the proved old incarnation retires without a successor",
            ),
            Some(CookieQuery::Unavailable(_)) => Some(
                "the cookie query through the held pin was unavailable, so the \
                 current image is unproven; the proved old incarnation retires \
                 without a successor",
            ),
            None => Some(
                "no pin is held for the live caller, so the current image is \
                 unproven; the proved old incarnation retires without a successor",
            ),
        };
        if let Some(reason) = refusal {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(pid),
                subject: "successor admission refused without a live image".into(),
                reason: reason.into(),
                budget: None,
                units: None,
            });
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        self.registry.record_gap(RegistryGap {
            caller: Some(caller),
            module: None,
            pid: Some(pid),
            subject: "exec successor minted without a held predecessor".into(),
            reason: "an exec hook fired for a caller whose image the binder never held \
                 (its rows were refused under the pre-exec admission, or none were \
                 read); the hook proves the old image ended and the held pin proves the \
                 process lives on, so the successor is minted without exact old/new \
                 images"
                .into(),
            budget: None,
            units: None,
        });
        if self.stopped {
            // Stop wins before successor admission: the old incarnation
            // still retires on the proven image end, but no handoff is
            // minted and no retry is scheduled.
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(pid),
                subject: "successor admission refused while stopped".into(),
                reason: "the coordinator stopped; the proved old incarnation retires \
                     without a successor and no retry is scheduled"
                    .into(),
                budget: None,
                units: None,
            });
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        if self
            .mint_pending_successor(ExecTransition::unheld_predecessor(caller, pid), now_ns)
            .is_none()
        {
            // Defensive only: live callers never hold a handoff and never
            // lack their pin. Refuse rather than double-mint.
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        if matches!(self.engine.scope, Scope::Cgroup { .. }) {
            // An out-of-scope exec ends the old image but cannot admit its
            // successor: re-entry needs a new current-scope transaction,
            // which commits the held handoff.
            return vec![self.adapter.retired_event(caller)];
        }
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            pending: &mut self.pending_owners,
            guard: &mut super::inventory::UnavailableImageGuard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let authority = resolver.resolve(pid);
        let (native_failures, scan_pinned) = resolver.finish();
        self.record_authority_gaps(native_failures, scan_pinned);
        self.commit_pending_successor(caller, authority, now_ns, detected)
    }

    /// The exec-coverage revalidation (C1 ruling): for every domain whose
    /// coverage began no later than this pass started (`pass_start_ns`),
    /// the incarnations admitted before that coverage that this pass —
    /// after its reconcile — still finds unchanged. Rows of the others
    /// become `exec_coverage_gap`. Only the first qualifying pass counts.
    /// Returns the incarnation events of rows the pass released.
    pub(super) fn revalidate_for_exec_coverage(
        &mut self,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        pass_start_ns: u64,
    ) -> Vec<CallerEvent> {
        let due = self.binder.revalidation_due(pass_start_ns);
        if due.is_empty() {
            return Vec::new();
        }
        self.holder_pool.reset();
        for (domain, coverage_start) in due {
            let revalidated = self.adapter.revalidate_admitted_before(coverage_start);
            let gate = RetainedGate {
                adapter: &self.adapter,
                allowed: false,
                exit_witness: &self.leader_exit_witness,
                exit_allowed: false,
                pool: &self.holder_pool,
                hooks: &self.deferred_hooks,
            };
            self.binder.note_revalidation_with_validator(
                domain,
                pass_start_ns,
                revalidated,
                Some(&gate),
            );
        }
        self.record_holder_pool_exhaustion();
        self.stage_binder_output(identity, pass_start_ns).events
    }

    /// A proven exec transition: the incarnation's image ended. The
    /// coordinator's ended-incarnation path mints one held handoff
    /// (`mint_pending_successor`) and commits it: immediately outside scope
    /// transactions, at the next fresh collection inside them. One the scan
    /// lane already retired needs nothing. A native owner gets the
    /// `ExecProof` the transition carries; a stale owner refuses the whole
    /// handoff while the old incarnation still retires.
    pub(super) fn apply_exec_transition(
        &mut self,
        transition: ExecTransition,
        identity: &mut dyn NativeIdentity<Source::Pin>,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Vec<CallerEvent> {
        let caller = transition.caller();
        let transition_pid = transition.pid();
        if matches!(self.engine.scope, Scope::Cgroup { .. }) {
            self.cgroup_fence.invalidate();
        }
        if let Some((collection, _)) = &mut self.pending_cgroup {
            collection.invalidate(transition_pid);
        }
        // The binder emits a transition only for the live incarnation that
        // held the row's tgid, so the pid matches by construction; whether
        // that incarnation is still live is what may have changed since.
        let live = self
            .adapter
            .record(caller)
            .is_some_and(|record| !record.retired);
        if !live {
            return Vec::new();
        }
        if let Some(owner) = self.owners.get(&caller).copied()
            && let Err(error) = self.engine.request_inventory_refresh(
                owner,
                RefreshCause::ValidatedExec(ExecProof::from_transition(owner, transition)),
            )
        {
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(transition_pid),
                subject: "native exec proof not applied".into(),
                reason: format!("{error:#}; the caller incarnation still retires"),
                budget: None,
                units: None,
            });
            // A stale owner refuses the handoff: the image end is fact (the
            // old incarnation retires) but no successor is minted for it.
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        if self.stopped {
            // Stop wins before successor admission: the old incarnation
            // still retires on the proven image end, but no handoff is
            // minted and no retry is scheduled.
            self.registry.record_gap(RegistryGap {
                caller: Some(caller),
                module: None,
                pid: Some(transition_pid),
                subject: "successor admission refused while stopped".into(),
                reason: "the coordinator stopped; the proved old incarnation retires \
                     without a successor and no retry is scheduled"
                    .into(),
                budget: None,
                units: None,
            });
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        if self.mint_pending_successor(transition, now_ns).is_none() {
            // Defensive only: live callers never hold a handoff and never
            // lack their pin. Refuse rather than double-mint.
            return self.adapter.exec_transition_scoped(caller, now_ns);
        }
        if matches!(self.engine.scope, Scope::Cgroup { .. }) {
            // An out-of-scope exec ends the old image but cannot admit its
            // successor: re-entry needs a new current-scope transaction,
            // which commits the held handoff.
            return vec![self.adapter.retired_event(caller)];
        }
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            pending: &mut self.pending_owners,
            guard: &mut super::inventory::UnavailableImageGuard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let authority = resolver.resolve(transition_pid);
        let (native_failures, scan_pinned) = resolver.finish();
        self.record_authority_gaps(native_failures, scan_pinned);
        self.commit_pending_successor(caller, authority, now_ns, detected)
    }

    /// Release held exec handoffs whose original custody died (H6 slice
    /// 2): a dead pin can never commit, so the handoff drops now instead
    /// of holding its FD for a re-entry that cannot come. Live-but-absent
    /// handoffs stay held: the member may re-enter.
    pub(super) fn release_dead_handoffs(&mut self) {
        self.semantic_bindings.release_dead_successors();
        let dead: Vec<CallerId> = self
            .pending_successors
            .iter()
            .filter(|(_, pending)| !self.adapter.source().still_the_same(&pending.custody))
            .map(|(old, _)| *old)
            .collect();
        for old in dead {
            if let Some(pending) = self.pending_successors.remove(&old) {
                self.registry.record_gap(RegistryGap {
                    caller: Some(old),
                    module: None,
                    pid: Some(pending.pid),
                    subject: "held exec handoff released".into(),
                    reason: "original process custody died while the handoff was held; \
                         no successor commits and the pin is released"
                        .into(),
                    budget: None,
                    units: None,
                });
            }
        }
    }

    /// Track one EXEC hook for a never-admitted pid: pending until a
    /// scan examination covers it or two consecutive examinations miss
    /// it. Bounded: repeat hooks for a tracked pid change nothing, and
    /// arrivals past [`MAX_PENDING_EXEC_NEWCOMERS`] distinct pids count
    /// as untracked instead of growing the map.
    pub(super) fn track_exec_newcomer(&mut self, pid: u32) {
        if self.pending_exec_newcomers.contains_key(&pid) {
            return;
        }
        if self.pending_exec_newcomers.len() >= MAX_PENDING_EXEC_NEWCOMERS {
            self.short_lived_untracked = self.short_lived_untracked.saturating_add(1);
            return;
        }
        self.pending_exec_newcomers.insert(pid, 0);
    }

    /// Reconcile pending never-admitted EXEC hooks against one completed
    /// pass: admitted pids are covered, and so are pids the pass examined
    /// far enough to disclose elsewhere (deep-scanned, maps-matched,
    /// unreadable with its skip gap, or past the cap with the unexamined
    /// record). A pid missing from the examination — absent from the
    /// listing, or listed only as exited before its scan — earns a miss;
    /// two consecutive misses count one short-lived never-scanned
    /// program. An empty pending map costs nothing.
    pub(super) fn reconcile_exec_newcomers(&mut self, catalog: &crate::inspect_system::Catalog) {
        if self.pending_exec_newcomers.is_empty() {
            return;
        }
        let examined: BTreeSet<u32> = catalog
            .processes
            .iter()
            .filter(|process| {
                !matches!(process.status, crate::inspect_system::MemberStatus::Exited)
            })
            .map(|process| process.pid)
            .collect();
        let adapter = &self.adapter;
        let mut counted = 0u64;
        self.pending_exec_newcomers.retain(|pid, misses| {
            if adapter.live_id(*pid).is_some() || examined.contains(pid) {
                return false;
            }
            *misses = misses.saturating_add(1);
            if *misses >= 2 {
                counted += 1;
                return false;
            }
            true
        });
        self.short_lived_never_scanned = self.short_lived_never_scanned.saturating_add(counted);
    }
}

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Whether an on-time row's first sight is the caller's setup seed
    /// (fetch the function table): the row's witness endpoint — the
    /// endpoint the pair's first recorded entry passed through — is a
    /// plan-proven setup hook, the caller provably spawned after the
    /// initial attach, and that endpoint was already live then, so the
    /// seed was observed (a seed missed before its endpoint attached
    /// keeps base 0). Ticks alone never exclude: an ordinary first
    /// entry at the same timing keeps base 0. All three stamps share
    /// the boot-time tick basis (suspend-proof). Same-tick births,
    /// unknown start times, a missing cutover, unattached endpoints
    /// and unproven endpoints all keep base 0: the seed base applies
    /// only when every proof holds.
    pub(super) fn seeded_first_sight(&self, row: &WitnessRow, caller: CallerId) -> bool {
        if !self.setup_endpoints.contains(&row.endpoint) {
            return false;
        }
        self.seed_timing_proofs_hold(caller, &row.endpoint)
    }

    /// The spawn/attach/liveness proofs behind [`Self::seeded_first_sight`],
    /// without the witness-order requirement: the caller provably spawned
    /// after the initial attach, and `endpoint` (whose counter the pair
    /// stages) was already live then, so a setup call the caller made is
    /// inside the pair's absolute. Same-tick births, unknown start times,
    /// a missing cutover and unproven endpoints all fail closed.
    fn seed_timing_proofs_hold(&self, caller: CallerId, endpoint: &EndpointId) -> bool {
        let Some(attach) = self.attach_ticks else {
            return false;
        };
        let Some(started) = self
            .adapter
            .record(caller)
            .and_then(|record| record.start_time)
        else {
            return false;
        };
        if started <= attach {
            return false;
        }
        self.capture
            .as_ref()
            .and_then(|capture| capture.attached_ticks.get(endpoint))
            .is_some_and(|live| *live < started)
    }

    /// Whether a fresh pair for a post-exec incarnation opens with the
    /// setup seed even though its first bound row is ordinary: the R071C
    /// sm1 overcount (+1). A minted successor's setup witness can drop
    /// pre-mint (refused: no binding for the new exec yet, while the
    /// counter updates flow). The seed is then inferred, on one stated
    /// assumption: a fresh image fetches its function table first, so
    /// it made exactly one setup call before any ordinary call. A
    /// successor that reaches the provider without the hooked getter
    /// (direct symbol or `dlsym`) made no such call and its pair
    /// undercounts by one; see the operator limitations. The inference
    /// is scoped to the pair's own object: counts are per object, so
    /// only a setup endpoint on `row.object` live before the spawn
    /// could have put the seed inside this pair's absolute — another
    /// object's setup call never is. The timing proofs are the
    /// same as [`Self::seeded_first_sight`]; only the witness-order
    /// requirement is lifted, and only for post-exec incarnations on
    /// plans that name setup endpoints. First-image pairs keep the
    /// row proof (an ordinary first entry there is genuinely
    /// seedless), and setup-less plans never base a seed.
    pub(super) fn unwitnessed_successor_seed(&self, row: &WitnessRow, caller: CallerId) -> bool {
        if self.setup_endpoints.is_empty() {
            return false;
        }
        let Some(record) = self.adapter.record(caller) else {
            return false;
        };
        if record.incarnation == 0 {
            return false;
        }
        let Some(started) = record.start_time else {
            return false;
        };
        let setup_live = self.setup_endpoints.iter().any(|endpoint| {
            self.attach_set
                .endpoint(*endpoint)
                .is_some_and(|candidate| candidate.object == row.object)
                && self
                    .capture
                    .as_ref()
                    .and_then(|capture| capture.attached_ticks.get(endpoint))
                    .is_some_and(|live| *live < started)
        });
        if !setup_live {
            return false;
        }
        self.seed_timing_proofs_hold(caller, &row.endpoint)
    }

    /// Whether a fresh pair bases past the setup seed: the witnessed
    /// setup row, or the unwitnessed successor seed.
    pub(super) fn pair_seed(&self, row: &WitnessRow, caller: CallerId) -> bool {
        self.seeded_first_sight(row, caller) || self.unwitnessed_successor_seed(row, caller)
    }

    /// The seed increment for a successor rebinding past `dropped_base`:
    /// one when the drop covered nothing and the successor seed holds (a
    /// nonzero drop already opens with the fresh image's first call).
    fn successor_rebind_seed(&self, row: &WitnessRow, caller: CallerId, dropped_base: u64) -> u64 {
        u64::from(dropped_base == 0 && self.unwitnessed_successor_seed(row, caller))
    }

    /// The rebind base after a drop or tombstone: the dropped base plus
    /// the successor seed, as a settled base tuple.
    pub(super) fn rebased_pair_base(
        &self,
        row: &WitnessRow,
        caller: CallerId,
        dropped_base: u64,
        base_since: u64,
    ) -> (u64, u64, u64, u64) {
        let base =
            dropped_base.saturating_add(self.successor_rebind_seed(row, caller, dropped_base));
        (base, base, base_since, base_since)
    }
}
