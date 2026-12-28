//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/inventory_coordinator.rs

use super::*;
use scopekit_identity::KernelExeId;

owned_state! {
    /// Executable identities taken from EXEC records, and the paths learned for them.
    pub(crate) struct ExecStash {
        /// Latest EXEC exe identity per domain-tagged ticket: the join
        /// table for unidentified caller images. Never keyed by bare
        /// PID; bounded, latest wins on re-exec.
        exec_exe: HashMap<DomainCookie, StashedExec>,
        exec_exe_cap: usize,
        /// EXEC records shed past the stash cap (sticky): the shed
        /// record may be an image's EXEC, so the domain latches loss.
        exec_exe_shed: u64,
        /// EXEC stashes pruned after their process departed, bounded, each
        /// with its prune instant: a later row for the image reads
        /// `exec_record_lost` (the record existed and the observer
        /// discarded it), never `no_exec_record`. Past the bound the
        /// domain latches loss and `exec_pruned_overflow` counts it. A
        /// completed gap-free sweep expires only the tombstones pruned
        /// before the sweep began (no older row can still arrive; a sweep
        /// with gaps proves nothing).
        exec_pruned: HashMap<DomainCookie, u64>,
        exec_pruned_cap: usize,
        exec_pruned_overflow: u64,
        /// Domains with EXEC evidence loss (binder loss or stash shed):
        /// their still-unjoined images read `exec_record_lost`.
        exec_loss_domains: HashSet<NativeDomainId>,
        /// Userspace executable resolution (system-index cache).
        exe_resolver: ExeResolver,
        /// Scan-learned exe-probe answers by caller path, pair or
        /// refusal: each distinct path probes once per capture, so
        /// backfills and staging batches rebuild the learned map without
        /// re-probing. Bounded; a full cache stops retaining.
        exe_probe_cache: HashMap<String, Option<KernelExeId>>,
        /// Cached observer-timems boottime gate for live-process reads
        /// (the observer's time namespace never changes mid-process).
        timens_boottime_ok: Option<bool>,
    }
}

impl ExecStash {
    pub(crate) fn new() -> Self {
        Self {
            exec_exe: HashMap::new(),
            exec_exe_cap: DEFAULT_MAX_EXEC_EXE_STASH,
            exec_exe_shed: 0,
            exec_pruned: HashMap::new(),
            exec_pruned_cap: MAX_PRUNED_EXEC_TOMBSTONES,
            exec_pruned_overflow: 0,
            exec_loss_domains: HashSet::new(),
            exe_resolver: ExeResolver::new(),
            exe_probe_cache: HashMap::new(),
            timens_boottime_ok: None,
        }
    }

    /// The domain sends no more records: its pruned stashes and its loss
    /// latch have nothing left to explain.
    pub(crate) fn domain_finished(&mut self, domain: NativeDomainId) {
        self.exec_pruned
            .retain(|cookie, _| cookie.domain() != domain);
        self.exec_loss_domains.remove(&domain);
    }

    /// What this state keeps in memory, for the memory line.
    pub(crate) fn retention(&self) -> [crate::memory_counters::CounterRow; 4] {
        use crate::memory_counters::*;
        use std::mem::size_of;
        [
            counter_row(
                self.exec_exe.len(),
                size_of::<(DomainCookie, StashedExec)>(),
                0,
            ),
            counter_row(
                self.exec_pruned.len(),
                size_of::<(DomainCookie, u64)>(),
                HEAP_MAP_ENTRY,
            ),
            counter_row(
                self.exec_loss_domains.len(),
                size_of::<NativeDomainId>(),
                HEAP_MAP_ENTRY,
            ),
            counter_row(
                self.exe_probe_cache.len(),
                size_of::<(String, Option<KernelExeId>)>(),
                crate::memory_counters::HEAP_MODULE_KEY,
            ),
        ]
    }

    /// The latest EXEC identity seen for the image, if one is held.
    pub(crate) fn exec_of(&self, cookie: &DomainCookie) -> Option<&StashedExec> {
        self.exec_exe.get(cookie)
    }

    /// Whether the image's EXEC record was held and then let go.
    pub(crate) fn exec_was_pruned(&self, cookie: &DomainCookie) -> bool {
        self.exec_pruned.contains_key(cookie)
    }

    /// Let go of the records whose process is gone past the grace, and
    /// name them.
    pub(crate) fn take_departed(
        &mut self,
        retained: impl Fn(u32) -> bool,
        mut gone: impl FnMut(u32) -> bool,
        now_ns: u64,
    ) -> Vec<DomainCookie> {
        let mut departed = Vec::new();
        self.exec_exe.retain(|cookie, exec| {
            if retained(exec.pid_host) {
                return true;
            }
            if !gone(exec.pid_host) {
                exec.gone_since = None;
                return true;
            }
            let since = *exec.gone_since.get_or_insert(now_ns);
            let keep = now_ns.saturating_sub(since) < EXEC_STATE_GRACE_NS;
            if !keep {
                departed.push(*cookie);
            }
            keep
        });
        departed
    }
}

/// LIM-1: the EXEC exe-identity stash never holds more entries
/// than this. It mirrors the per-domain ticket budget (1..=16384):
/// distinct joinable EXECs per domain cannot exceed minted tickets,
/// and the stash sheds (counting, latching loss) past it. Measured
/// (release, std map): 16,384 inserts and 16,384 lookups each
/// complete in milliseconds at ~64 B per entry (~1 MiB at the cap).
/// Never lowered.
pub(super) const DEFAULT_MAX_EXEC_EXE_STASH: usize = 16_384;

/// How long a gone process's EXEC evidence stays retained: a row read
/// shortly after its exit still resolves. Older rows cannot bind a live
/// caller, but a retained incarnation's late row can still be decided
/// through the post-exit fallback, so its exec instants and image
/// sequences are kept as vetoes for as long as the caller record is
/// retained; only evidence no retained caller can consult prunes here.
pub(super) const EXEC_STATE_GRACE_NS: u64 = 180 * 1_000_000_000;

/// Pruned EXEC stashes remembered per cookie. Past it the domain latches
/// EXEC loss and `exec_pruned_overflow` counts the discarded tombstones;
/// a missing record then reads `exec_record_lost`, never
/// `no_exec_record`.
pub(super) const MAX_PRUNED_EXEC_TOMBSTONES: usize = 65_536;

/// Scan-learned exe-probe cache: one entry per distinct caller path
/// at most, so the retained set cannot outnumber admitted callers
/// under the default caller bound (4,096). A full cache stops
/// retaining (the overflow tail probes per build, still correct);
/// the cap is never lowered.
pub(super) const DEFAULT_MAX_EXE_PROBE_CACHE_ENTRIES: usize = 4_096;

/// One stashed EXEC exe identity: the `(dev, ino)` pair with the
/// hook instant and pid that resolution (a) verifies against.
#[derive(Debug, Clone, Copy)]
pub(super) struct StashedExec {
    pub(super) id: KernelExeId,
    pub(super) hook_ts_ns: u64,
    pub(super) pid_host: u32,
    /// When the pid was first observed gone: the departed-stash grace
    /// starts at the exit observation, not at this (possibly old) EXEC.
    pub(super) gone_since: Option<u64>,
}

/// Scan-learned exe identities per build: the primary
/// maps-domain `(dev, ino)` to path map plus every teacher
/// spelling per pair (sorted, deduped).
pub(super) type LearnedExeMaps = (
    HashMap<KernelExeId, String>,
    HashMap<KernelExeId, Vec<String>>,
);

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    /// Index the system binaries before calls are recorded. The first walk
    /// can take seconds on a slow file system, and a caller that starts and
    /// ends while it holds the main loop cannot be admitted.
    pub(crate) fn prepare_exe_index(&mut self) {
        self.exec_stash.exe_resolver.prepare();
    }

    /// Test-only system-index root override for executable
    /// resolution (production always indexes the fixed system list).
    #[cfg(test)]
    pub(crate) fn set_exe_index_dirs(&mut self, dirs: Vec<std::path::PathBuf>) {
        self.exec_stash.exe_resolver.set_index_dirs(dirs);
    }

    /// Test-only: walks of the system binary index so far.
    #[cfg(test)]
    pub(crate) fn exe_index_builds(&self) -> u64 {
        self.exec_stash.exe_resolver.index_builds()
    }

    /// Test-only EXEC-stash entry cap.
    #[cfg(test)]
    pub(crate) fn set_exec_stash_cap(&mut self, cap: usize) {
        self.exec_stash.exec_exe_cap = cap;
    }

    /// EXEC records shed past the stash cap (sticky).
    #[cfg(test)]
    pub(crate) fn exec_exe_shed(&self) -> u64 {
        self.exec_stash.exec_exe_shed
    }

    /// Scan-learned exe identities visible to resolution:
    /// maps-domain `(dev, ino)` to path over tracked callers, each
    /// distinct path probed once per capture through the sticky
    /// cache. The primary map keeps the first path per identity;
    /// resolution also sees every teacher spelling (see
    /// [`Self::scan_exe_candidates_cached`]).
    #[cfg(test)]
    pub(crate) fn scan_learned_exe_map(
        &mut self,
    ) -> std::collections::HashMap<KernelExeId, String> {
        Self::scan_exe_identities_cached(
            &self.adapter,
            &mut self.exec_stash.exe_probe_cache,
            crate::discovery::unbound_exe::real_maps_identity,
        )
    }

    /// The executable identities of every tracked caller, probing each
    /// path once per capture through the stash's cache.
    pub(super) fn learned_exe_candidates(&mut self) -> LearnedExeMaps {
        Self::scan_exe_candidates_cached(
            &self.adapter,
            &mut self.exec_stash.exe_probe_cache,
            |_| true,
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
                id: KernelExeId::from_record(record.pointers[0], record.pointers[1]),
                hook_ts_ns: record.hook_ts_ns,
                pid_host: (record.pid_tgid >> 32) as u32,
                gone_since: None,
            };
            if !self.exec_stash.exec_exe.contains_key(&cookie)
                && self.exec_stash.exec_exe.len() >= self.exec_stash.exec_exe_cap
            {
                self.exec_stash.exec_exe_shed = self.exec_stash.exec_exe_shed.saturating_add(1);
                self.exec_stash.exec_loss_domains.insert(batch.domain);
                self.registry.flip_unbound_exec_loss(batch.domain);
                continue;
            }
            self.exec_stash.exec_exe.insert(cookie, exec);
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
        let (learned, all_learned) = self.learned_exe_candidates();
        let exe = self.resolve_unbound_exe(exec, &learned, &all_learned);
        self.registry
            .attach_unbound_exe(cookie, exec.hook_ts_ns, exe);
    }

    /// Resolve one stashed EXEC to its [`UnboundExe`] verdict. The
    /// live-process source reads exactly the start time and the
    /// maps-domain exe identity through the process source — no
    /// other reads. Both identity probes compare in the mapped
    /// device domain, like for like with the EXEC pair.
    pub(super) fn resolve_unbound_exe(
        &mut self,
        exec: StashedExec,
        learned: &HashMap<KernelExeId, String>,
        all_learned: &HashMap<KernelExeId, Vec<String>>,
    ) -> UnboundExe {
        let trusted = self.proc_reads_trusted();
        let clocks = crate::process::RecordClocks::read();
        let source = self.adapter.source();
        let proc = ProcReads {
            start_time: Box::new(|pid| source.start_time(pid)),
            exe_identity: Box::new(|pid| source.exe_maps_identity(pid)),
            trusted,
            clocks,
        };
        let scan = ScanLearned {
            by_identity: learned,
            verify: Box::new(crate::discovery::unbound_exe::real_maps_identity),
            all_by_identity: Some(all_learned),
        };
        self.exec_stash
            .exe_resolver
            .resolve(exec.pid_host, exec.id, exec.hook_ts_ns, &proc, &scan)
    }

    /// Live-process reads are trusted only under agreeing pidns
    /// numbering (else the pid names the wrong process), comparable
    /// clocks (else the EXEC cannot be ordered), and an unskewed
    /// observer boottime (else the start-time bridge is wrong).
    pub(super) fn proc_reads_trusted(&mut self) -> bool {
        if self.exec_stash.timens_boottime_ok.is_none() {
            self.exec_stash.timens_boottime_ok =
                Some(!crate::scope::reader_timens_skews_boottime().unwrap_or(true));
        }
        crate::pidns::numbering().agrees()
            && self.leader_exit.clocks_comparable()
            && self.exec_stash.timens_boottime_ok.is_some_and(|ok| ok)
    }

    /// EXEC evidence is lost for `domain` when the binder noted
    /// lifecycle loss or the stash shed there.
    pub(super) fn exec_evidence_lost(&self, domain: NativeDomainId) -> bool {
        self.exec_stash.exec_loss_domains.contains(&domain)
            || self.binder.lifecycle_loss_noted(domain)
    }

    /// Scan-learned exe identities with the probe cache (the
    /// primary map of [`Self::scan_exe_candidates_cached`]): each
    /// distinct caller path probes once and the answer is retained
    /// for the capture. Test-only: production builds both maps.
    #[cfg(test)]
    pub(super) fn scan_exe_identities_cached(
        adapter: &CallerAdapter<Source>,
        cache: &mut HashMap<String, Option<KernelExeId>>,
        probe: impl Fn(&str) -> Option<KernelExeId>,
    ) -> HashMap<KernelExeId, String> {
        Self::scan_exe_candidates_cached(adapter, cache, |_| true, probe).0
    }

    /// The primary learned map plus every teacher spelling per
    /// pair (sorted, deduped), built in one walk: when two or more
    /// distinct paths probe to one pair (snapshot clones across
    /// subvolumes), resolution keeps a shown path and discloses
    /// the collision instead of first-wins silence. Only the
    /// executables `wanted` asks for are probed.
    pub(super) fn scan_exe_candidates_cached(
        adapter: &CallerAdapter<Source>,
        cache: &mut HashMap<String, Option<KernelExeId>>,
        wanted: impl Fn(&crate::discovery::caller_registry::ExeIdentity) -> bool,
        probe: impl Fn(&str) -> Option<KernelExeId>,
    ) -> LearnedExeMaps {
        let mut learned = HashMap::new();
        let mut all: HashMap<KernelExeId, Vec<String>> = HashMap::new();
        for record in adapter.records() {
            let Some(exe) = record.exe.as_ref().and_then(|exe| exe.shown()) else {
                continue;
            };
            let Some(path) = exe.path.as_ref() else {
                continue;
            };
            if !wanted(exe) {
                continue;
            }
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

    /// Pruned EXEC stashes discarded past the tombstone bound (each
    /// counted once; the domain latches EXEC loss).
    pub(crate) fn exec_prune_overflow(&self) -> u64 {
        self.exec_stash.exec_pruned_overflow
    }

    /// Test-only: the retained EXEC exe stash size.
    #[cfg(test)]
    pub(crate) fn exec_exe_len_for_test(&self) -> usize {
        self.exec_stash.exec_exe.len()
    }

    /// Test-only: pruned EXEC-stash tombstones remembered.
    #[cfg(test)]
    pub(crate) fn exec_pruned_for_test(&self) -> usize {
        self.exec_stash.exec_pruned.len()
    }

    /// Test-only: tombstone-overflow prunes counted (sticky).
    #[cfg(test)]
    pub(crate) fn exec_pruned_overflow_for_test(&self) -> u64 {
        self.exec_stash.exec_pruned_overflow
    }

    /// Test-only: domains that latched EXEC loss.
    #[cfg(test)]
    pub(crate) fn exec_loss_domains_for_test(&self) -> usize {
        self.exec_stash.exec_loss_domains.len()
    }

    /// Test-only: shrink the pruned EXEC tombstone bound.
    #[cfg(test)]
    pub(crate) fn set_exec_pruned_cap_for_test(&mut self, cap: usize) {
        self.exec_stash.exec_pruned_cap = cap;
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
        if !gap_free || self.exec_stash.exec_pruned.is_empty() {
            return;
        }
        let pending = self.binder.pending_cookies(domain);
        self.exec_stash.exec_pruned.retain(|cookie, pruned_ns| {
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
        // Also of a program that has no caller, or whose caller the binder
        // holds: a pass may have read its memory before.
        if matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            self.cgroup_pass.note_exec(
                pid,
                (self.leader_exit.clocks_comparable()).then_some(hook_ts_ns),
            );
        }
        let Some(caller) = self.adapter.live_id(pid) else {
            // A hook for a process no pass ever admitted: it waits for
            // the next scan enumerations, which cover it when they see
            // it or count it short-lived when they twice miss it; hooks
            // still pending at the stop are post-pass newcomers the
            // terminal disclosure names. Cgroup scope stays out
            // (transaction coverage, not scan passes).
            if !matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
                self.newcomers.started_after_pass(pid, original_ticket);
                self.track_exec_newcomer(pid);
            }
            return Vec::new();
        };
        if self.binder.holds_image(domain, caller) {
            return Vec::new();
        }
        // The stale-hook guard is the exit guard's: without comparable
        // clocks a hook cannot be ordered against the admission, and
        // minting could retire a live caller for a stale hook. Unlike
        // exits (safe unfiltered), a mint is fail-closed here.
        if !self.leader_exit.clocks_comparable() {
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
        if self.stop.is_stopped() {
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
        if matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            // An out-of-scope exec ends the old image but cannot admit its
            // successor: re-entry needs a new current-scope transaction,
            // which commits the held handoff.
            return vec![self.adapter.retired_event(caller)];
        }
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            owners: &mut self.native_owners,
            guard: &mut super::inventory::UnavailableImageGuard,
            identity,
            native_failures: Vec::new(),
            scan_pinned: 0,
        };
        let authority = resolver.resolve(pid);
        let (native_failures, scan_pinned) = resolver.finish();
        self.record_authority_gaps(native_failures, scan_pinned);
        let events = self.commit_pending_successor(caller, authority, now_ns, detected);
        for event in &events {
            if let CallerEvent::ExecRetired { new, .. } = event {
                self.adapter.note_image_began(*new, hook_ts_ns);
            }
        }
        events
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
        self.leader_exit.refill_holder_pool();
        for (domain, coverage_start) in due {
            let revalidated = self.adapter.revalidate_admitted_before(coverage_start);
            let gate = self.leader_exit.gate(&self.adapter, false, false);
            self.binder.note_revalidation_with_validator(
                domain,
                pass_start_ns,
                revalidated,
                Some(&gate),
            );
            self.programs
                .note_revalidated(domain, crate::attach::monotonic_ns());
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
        self.cgroup_pass.note_proven_exec(transition_pid);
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
        if let Some(owner) = self.native_owners.owner_of(caller)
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
        if self.stop.is_stopped() {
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
        if matches!(self.engine.inputs.scope(), Scope::Cgroup { .. }) {
            // An out-of-scope exec ends the old image but cannot admit its
            // successor: re-entry needs a new current-scope transaction,
            // which commits the held handoff.
            return vec![self.adapter.retired_event(caller)];
        }
        let mut resolver = AuthorityResolver {
            engine: &mut self.engine,
            owners: &mut self.native_owners,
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

    /// Latch EXEC evidence loss for `domain` from the binder (exec
    /// shed, incomplete drains, ring loss, malformed records) and
    /// flip the domain's still-unjoined images. Idempotent per
    /// domain: the flip only touches `no_exec_record` verdicts, so
    /// repeat calls change nothing.
    pub(super) fn note_exec_loss_from_binder(&mut self, domain: NativeDomainId) {
        if self.exec_stash.exec_loss_domains.contains(&domain) {
            return;
        }
        if self.binder.lifecycle_loss_noted(domain) {
            self.exec_stash.exec_loss_domains.insert(domain);
            self.registry.flip_unbound_exec_loss(domain);
        }
    }

    /// Remember that one departed image's EXEC stash was pruned: a late
    /// row for it must read `exec_record_lost`, never `no_exec_record`.
    /// The bounded tombstone set keeps the distinction exact; past the
    /// bound the domain latches EXEC loss (conservative for every
    /// unjoined image there) and the overflow is counted.
    pub(super) fn note_exec_pruned(&mut self, cookie: DomainCookie, now_ns: u64) {
        if self.exec_stash.exec_pruned.len() < self.exec_stash.exec_pruned_cap {
            self.exec_stash.exec_pruned.insert(cookie, now_ns);
            return;
        }
        self.exec_stash.exec_pruned_overflow =
            self.exec_stash.exec_pruned_overflow.saturating_add(1);
        let domain = cookie.domain();
        if self.exec_stash.exec_loss_domains.insert(domain) {
            self.registry.flip_unbound_exec_loss(domain);
        }
    }
}
