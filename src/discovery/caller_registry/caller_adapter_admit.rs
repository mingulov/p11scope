//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/caller_registry.rs

use super::*;

impl<Source: ProcessSource> CallerAdapter<Source> {
    /// Never reopen the PID: this is the source pin enclosed by the original
    /// scoped preparation, before the collection's final sample.
    pub(crate) fn scoped_shared_semantic_custody(
        &self,
        prepared: &PreparedScopedCaller<Source::Pin>,
    ) -> Option<Arc<PidPin>> {
        self.source.shared_semantic_custody(&prepared.pin.pin)
    }

    pub(crate) fn scoped_semantic_custody_ref<'pin>(
        &self,
        prepared: &'pin PreparedScopedCaller<Source::Pin>,
    ) -> Option<&'pin PidPin> {
        self.source.semantic_custody_ref(&prepared.pin)
    }

    pub(crate) fn shared_semantic_custody(&self, caller: CallerId) -> Option<Arc<PidPin>> {
        let tracked = self.callers.get(&caller)?;
        if tracked.record.retired || self.live_id(tracked.record.pid) != Some(caller) {
            return None;
        }
        self.source
            .shared_semantic_custody(&tracked.pin.as_ref()?.pin)
    }

    pub(crate) fn semantic_custody_ref(&self, caller: CallerId) -> Option<&PidPin> {
        let tracked = self.callers.get(&caller)?;
        if tracked.record.retired || self.live_id(tracked.record.pid) != Some(caller) {
            return None;
        }
        self.source.semantic_custody_ref(tracked.pin.as_ref()?)
    }
    pub(crate) fn new(source: Source, custody_reserver: SemanticResourceReserver) -> Self {
        Self {
            source,
            custody_reserver,
            next_id: 0,
            incarnations: BTreeMap::new(),
            callers: BTreeMap::new(),
            live_by_pid: BTreeMap::new(),
            max_callers: DEFAULT_MAX_CALLERS,
            admit_refused: 0,
            scoped_retire_cursor: None,
            detection_clock_failed: false,
            pid_reuses: Vec::new(),
            proven_by_pid: BTreeMap::new(),
        }
    }

    /// A0 lens (R1): the caller and incarnation tables. Read-only;
    /// O(structures).
    pub(crate) fn memory_lens(&self) -> crate::memory_counters::AdapterLens {
        use crate::memory_counters::{HEAP_CALLER_RECORD, counter_row};
        use std::mem::size_of;
        crate::memory_counters::AdapterLens {
            callers: counter_row(
                self.callers.len(),
                size_of::<(CallerId, TrackedCaller<Source::Pin>)>(),
                HEAP_CALLER_RECORD,
            ),
            incarnations: counter_row(self.incarnations.len(), size_of::<(u32, u32)>(), 0),
            live_by_pid: counter_row(self.live_by_pid.len(), size_of::<(u32, CallerId)>(), 0),
        }
    }

    /// Take and clear the detection-clock failure flag (F7a): true
    /// when a per-incarnation stamp saw a clock-read failure since the
    /// last take. The coordinator disables the stale-exit guard on
    /// true, never a silent pass-start stamp.
    pub(crate) fn take_detection_clock_failed(&mut self) -> bool {
        std::mem::take(&mut self.detection_clock_failed)
    }

    /// Take and clear the PID reuses reconcile retired since the last
    /// take, as (pid, at_ns). The coordinator forwards them to the
    /// binder whether or not a successor admitted.
    pub(crate) fn take_pid_reuses(&mut self) -> Vec<(u32, u64)> {
        std::mem::take(&mut self.pid_reuses)
    }

    /// The caller budget this adapter enforces at admission. The
    /// coordinator sets it from the registry limits so the two agree.
    pub(crate) fn set_max_callers(&mut self, max_callers: usize) {
        self.max_callers = max_callers.max(1);
    }

    /// Retained incarnations (live plus retired-with-evidence).
    pub(crate) fn len(&self) -> usize {
        self.callers.len()
    }

    /// Half of the places for callers are taken, ended ones included.
    pub(crate) fn half_full(&self) -> bool {
        self.callers.len() * 2 >= self.max_callers
    }

    /// Admissions refused on the caller budget. Exact even when gap
    /// retention overflows — the loss counter is not a gap.
    pub(crate) fn admit_refused(&self) -> u64 {
        self.admit_refused
    }

    pub(crate) fn record(&self, id: CallerId) -> Option<&CallerRecord> {
        self.callers.get(&id).map(|tracked| &tracked.record)
    }

    /// The process source (liveness and start-time reads).
    pub(crate) fn source(&self) -> &Source {
        &self.source
    }

    pub(crate) fn records(&self) -> impl Iterator<Item = &CallerRecord> {
        self.callers.values().map(|tracked| &tracked.record)
    }

    pub(crate) fn live_id(&self, pid: u32) -> Option<CallerId> {
        self.live_by_pid.get(&pid).copied()
    }

    /// The exec-coverage revalidation (Task 6 C4, C1 ruling): live
    /// incarnations admitted before `cutoff_ns` that still prove the same
    /// process image now — the pin holds the same generation, the start
    /// time and the exe identity are readable now and at admission and
    /// unchanged. Anything unreadable fails: the incarnation is then never
    /// eligible for native binding. A re-exec of the same binary keeps all
    /// three and passes (the named boundary in the schema doc).
    pub(crate) fn revalidate_admitted_before(&self, cutoff_ns: u64) -> HashSet<CallerId> {
        self.live_by_pid
            .iter()
            .filter_map(|(&pid, id)| {
                let tracked = self.callers.get(id)?;
                let record = &tracked.record;
                // `live_by_pid` holds live incarnations only.
                let same = record.first_seen_ns < cutoff_ns
                    && tracked
                        .pin
                        .as_ref()
                        .is_some_and(|pin| self.source.proven_running(pin))
                    && record
                        .start_time
                        .is_some_and(|was| self.source.start_time(pid) == Some(was))
                    && record
                        .exe
                        .as_ref()
                        .is_some_and(|was| self.source.exe_identity(pid).as_ref() == Some(was));
                same.then_some(*id)
            })
            .collect()
    }

    /// The live incarnation for `pid` and its retained pin: what the native
    /// binder queries a task cookie through (Task 6 C4).
    pub(crate) fn live_pin(&self, pid: u32) -> Option<(&CallerRecord, &Source::Pin)> {
        let tracked = self.callers.get(self.live_by_pid.get(&pid)?)?;
        Some((&tracked.record, &**tracked.pin.as_ref()?))
    }

    pub(crate) fn share_caller_pin(
        &self,
        caller: CallerId,
    ) -> Option<SharedCallerPin<Source::Pin>> {
        Some(self.callers.get(&caller)?.pin.as_ref()?.share())
    }

    /// A leader exit hooked at `pending` waits for its settlement, or none.
    pub(crate) fn mark_leader_exit_pending(&mut self, caller: CallerId, pending: Option<u64>) {
        if let Some(tracked) = self.callers.get_mut(&caller) {
            tracked.leader_exit_pending = pending
                .map(|ns| std::num::NonZeroU64::new(ns).unwrap_or(std::num::NonZeroU64::MIN));
        }
    }

    pub(crate) fn leader_exit_pending(&self, caller: CallerId) -> bool {
        self.pending_leader_exit_ns(caller).is_some()
    }

    /// When the leader exit that is not settled yet was hooked.
    pub(crate) fn pending_leader_exit_ns(&self, caller: CallerId) -> Option<u64> {
        self.callers
            .get(&caller)?
            .leader_exit_pending
            .map(std::num::NonZeroU64::get)
    }

    pub(super) fn mint(&mut self) -> Result<CallerId> {
        let id = CallerId(self.next_id);
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| anyhow!("caller ID space exhausted"))?;
        Ok(id)
    }

    /// Admit a pid as a new incarnation. Fails honestly when the process
    /// cannot be pinned, and refuses on the caller budget when the table
    /// is full — the refusal never erases a retained incarnation; the
    /// caller decides whether either is fatal.
    pub(crate) fn admit(
        &mut self,
        pid: u32,
        authority: ImageAuthority,
        now_ns: u64,
    ) -> Result<CallerId> {
        if let Some(live) = self.live_by_pid.get(&pid) {
            bail!("pid {pid} already has live caller {}", live.label());
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            bail!(
                "caller budget exhausted: the registry retains at most {} callers (requested caller {}); the admission was refused",
                self.max_callers,
                self.callers.len() + 1,
            );
        }
        // The scan discovered this pid, so the operator typed nothing:
        // when the process is gone, say so plainly instead of relaying
        // the named-pid diagnosis (whose "typo" advice and "cannot pin"
        // prefix would double here). Any other pin failure keeps the
        // source error under a non-doubling admission wrap.
        let mut pin = self.source.open(pid).map_err(|error| {
            if self.source.gone(pid) {
                anyhow!("cannot pin caller pid {pid}: no live process with that pid (it exited)")
            } else {
                anyhow!("cannot admit caller pid {pid}: {error}")
            }
        })?;
        // A zombie pins successfully (its pidfd and `/proc` entries
        // survive until the parent reaps it), but admitting one mints a
        // caller for a dead generation that retires on the next pass —
        // one spurious incarnation per pass. Refuse up front instead,
        // unless it is an already-zombie leader with exactly one live
        // survivor, which cold-admits below with the survivor-served
        // image (the opened pin stays authoritative throughout).
        let mut cold_exe = None;
        if self.source.gone(pid) {
            let original = Arc::new(pin);
            match self.source.cold_zombie_exe(&original) {
                Ok(Some(exe)) => {
                    cold_exe = Some(exe);
                    pin = Arc::try_unwrap(original).map_err(|_| {
                        anyhow!("cannot pin caller pid {pid}: cold admission retained its original")
                    })?;
                }
                Ok(None) => {
                    bail!("cannot pin caller pid {pid}: no live process with that pid (it exited)")
                }
                Err(named) => bail!("cannot admit caller pid {pid}: {named}"),
            }
        }
        let (start_time, caller_ppid) = self.source.stat_pair(pid);
        let exe = cold_exe.or_else(|| self.source.exe_identity(pid));
        let app_hint = self.source.app_hint(pid, exe.as_ref(), start_time, &pin);
        let captured = capture_launcher_chain(&self.source, pid, start_time, caller_ppid);
        let pin = SharedCallerPin::new(pin, &self.source, &self.custody_reserver)
            .map_err(|_| anyhow!("original process custody storage refused before allocation"))?;
        let id = self.mint()?;
        let incarnation = self.incarnations.get(&pid).copied().unwrap_or(0);
        self.incarnations.insert(pid, incarnation.saturating_add(1));
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: None,
                named_after_ns: None,
                rechecked_ns: None,
                image_began_ns: None,
                record: CallerRecord {
                    id,
                    pid,
                    start_time,
                    incarnation,
                    exec_observed: exe.is_some(),
                    exe,
                    app_hint,
                    launched_by: captured.ancestors,
                    launcher_gap: captured.gap,
                    launched_by_origin: captured.origin,
                    launched_by_unit: captured.unit,
                    authority,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns: now_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(pin),
            },
        );
        self.live_by_pid.insert(pid, id);
        Ok(id)
    }

    pub(crate) fn prepare_scoped_caller(
        &mut self,
        preparation: &crate::inspect_system::inventory_cgroup::CgroupPreparation<'_>,
    ) -> Result<PreparedScopedCaller<Source::Pin>, AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        if !preparation.check() {
            return Err(failed(
                "original cgroup transaction custody could not be revalidated",
            ));
        }
        let pid = preparation.pid();
        let existing = self.live_id(pid);
        let pin = if let Some(id) = existing {
            self.callers
                .get(&id)
                .and_then(|tracked| tracked.pin.as_ref())
                .ok_or_else(|| failed("retained cgroup caller custody unavailable"))?
                .share()
        } else {
            let pin = self
                .source
                .open(pid)
                .map_err(|_| failed("cgroup caller source pin unavailable"))?;
            SharedCallerPin::new(pin, &self.source, &self.custody_reserver)
                .map_err(AdmitFailure::custody_storage)?
        };
        let generation = crate::inspect_system::MemberGeneration {
            start_time: self.source.start_time(pid),
            exe: self.source.exe_identity(pid),
        };
        // Its main thread may have ended before the others.
        if !self.source.proven_running(&pin) || generation != *preparation.generation() {
            return Err(failed(
                "cgroup caller source generation or image changed before final sampling",
            ));
        }
        if let Some(id) = existing {
            let record = self.record(id).expect("live caller retains its record");
            if record.start_time != generation.start_time || record.exe != generation.exe {
                return Err(failed(
                    "retained caller is a different image from the scoped transaction",
                ));
            }
        }
        Ok(PreparedScopedCaller {
            pid,
            pin,
            generation,
            existing,
        })
    }

    /// Commit one prepared scoped caller under its exact member permit.
    /// `now_ns` is the pass clock for scan-window stamps; `detected`
    /// samples the actual admission detection time per incarnation,
    /// after the permit/custody validation below — the boundary stale
    /// native records order against. On clock-read failure the stamp
    /// is zero (the guard never filters) and the failure flag is set
    /// for the coordinator's explicit gap fallback, never a silent
    /// pass-start stamp.
    pub(crate) fn commit_scoped_caller(
        &mut self,
        prepared: PreparedScopedCaller<Source::Pin>,
        permit: crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(CallerId, bool), AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        if prepared.pid != permit.pid()
            || prepared.generation != *permit.generation()
            || !permit.check()
            || !self.source.proven_running(&prepared.pin)
            || !permit.finish_check()
            || self.live_id(prepared.pid) != prepared.existing
        {
            return Err(failed(
                "cgroup transaction was interrupted or changed at admission commit",
            ));
        }
        if let Some(id) = prepared.existing {
            let record = self
                .record(id)
                .ok_or_else(|| failed("retained cgroup caller disappeared"))?;
            if record.retired
                || record.start_time != prepared.generation.start_time
                || record.exe != prepared.generation.exe
            {
                return Err(failed(
                    "retained cgroup caller changed before admission commit",
                ));
            }
            self.callers.get_mut(&id).unwrap().record.last_seen_ns = now_ns;
            return Ok((id, false));
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let budget = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len().saturating_add(1),
            };
            return Err(AdmitFailure {
                reason: "cgroup caller admission refused on the retained caller budget".into(),
                budget: Some(budget),
            });
        }
        // Per-incarnation detection (F7a): after the validation above.
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        let id = self
            .mint()
            .map_err(|_| failed("caller ID space exhausted"))?;
        let incarnation = self.incarnations.get(&prepared.pid).copied().unwrap_or(0);
        self.incarnations
            .insert(prepared.pid, incarnation.saturating_add(1));
        // Derived, not literal: the mint reads `exec_observed` from
        // the carried exe identity via `scoped_mint_exec_observed`,
        // pinned by `scoped_mint_leaves_unreadable_exe_unobserved`.
        // Reverting this call orphans the seam, which the `-D warnings`
        // gate refuses as dead code on the non-test target.
        let exec_observed = scoped_mint_exec_observed(&prepared.generation);
        debug_assert!(
            prepared.generation.exe.is_some(),
            "scoped admission gates carry an exe identity to the mint"
        );
        let app_hint = self.source.app_hint(
            prepared.pid,
            prepared.generation.exe.as_ref(),
            prepared.generation.start_time,
            &prepared.pin,
        );
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: None,
                named_after_ns: None,
                rechecked_ns: None,
                image_began_ns: None,
                record: CallerRecord {
                    id,
                    pid: prepared.pid,
                    start_time: prepared.generation.start_time,
                    exe: prepared.generation.exe,
                    app_hint,
                    // No post-sample parentage read: the commit uses its
                    // verified generation only, and says so.
                    launched_by: Vec::new(),
                    launcher_gap: Some(LauncherGap {
                        subject: LAUNCHER_GAP_SUBJECT,
                        reason: LAUNCHER_GAP_CGROUP_DEFERRED.into(),
                    }),
                    launched_by_origin: LauncherOrigin::Gap,
                    launched_by_unit: None,
                    incarnation,
                    exec_observed,
                    authority: ImageAuthority::ScanPinned,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(prepared.pin),
            },
        );
        self.live_by_pid.insert(prepared.pid, id);
        Ok((id, true))
    }

    /// Commit one held exec handoff under its exact member permit (H6
    /// slice 2): the moved original pin proves the same process, and the
    /// borrowed permit proves current scope membership. The verified
    /// pre-sample generation arrives with the call, so commit performs
    /// no post-sample generation recapture; permit.check() custody
    /// liveness reread excepted (refuses on mismatch, supplies no
    /// replacement identity). Checks mirror
    /// `commit_scoped_caller` — pid/generation match, permit check,
    /// custody, finish — with no fallible tail after them. A live
    /// candidate for this pid joins only when it already holds the
    /// current incarnation; pid equality alone never adopts it.
    /// Returns the successor and whether it was freshly minted.
    /// `now_ns` is the pass clock for scan-window stamps; `detected`
    /// samples the actual admission detection time per incarnation,
    /// after the validation below. On clock-read failure the stamp is
    /// zero with the failure flag set, never a silent pass-start stamp.
    pub(crate) fn commit_handoff_caller(
        &mut self,
        pid: u32,
        pin: SharedCallerPin<Source::Pin>,
        permit: crate::inspect_system::inventory_cgroup::CgroupAdmissionPermit<'_>,
        generation: crate::inspect_system::MemberGeneration,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<(CallerId, bool), AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        if pid != permit.pid()
            || generation != *permit.generation()
            || !permit.check()
            || !self.source.proven_running(&pin)
            || !permit.finish_check()
        {
            return Err(failed(
                "cgroup transaction was interrupted or changed at handoff commit",
            ));
        }
        if let Some(id) = self.live_by_pid.get(&pid).copied() {
            let record = self
                .record(id)
                .ok_or_else(|| failed("retained cgroup caller disappeared"))?;
            if record.retired
                || record.start_time != generation.start_time
                || record.exe != generation.exe
            {
                return Err(failed(
                    "the pid's live caller is not this handoff's current incarnation; \
                     pid equality alone never adopts it",
                ));
            }
            self.callers.get_mut(&id).unwrap().record.last_seen_ns = now_ns;
            return Ok((id, false));
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let budget = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len().saturating_add(1),
            };
            return Err(AdmitFailure {
                reason: "cgroup successor admission refused on the retained caller budget".into(),
                budget: Some(budget),
            });
        }
        // Per-incarnation detection (F7a): after the validation above.
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        let id = self
            .mint()
            .map_err(|_| failed("caller ID space exhausted"))?;
        let incarnation = self.incarnations.get(&pid).copied().unwrap_or(0);
        self.incarnations.insert(pid, incarnation.saturating_add(1));
        let app_hint =
            self.source
                .app_hint(pid, generation.exe.as_ref(), generation.start_time, &pin);
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: None,
                named_after_ns: None,
                rechecked_ns: None,
                image_began_ns: None,
                record: CallerRecord {
                    id,
                    pid,
                    start_time: generation.start_time,
                    incarnation,
                    exec_observed: generation.exe.is_some(),
                    exe: generation.exe,
                    app_hint,
                    // No post-sample parentage read: the handoff commits
                    // its verified generation only, and says so.
                    launched_by: Vec::new(),
                    launcher_gap: Some(LauncherGap {
                        subject: LAUNCHER_GAP_SUBJECT,
                        reason: LAUNCHER_GAP_CGROUP_DEFERRED.into(),
                    }),
                    launched_by_origin: LauncherOrigin::Gap,
                    launched_by_unit: None,
                    authority: ImageAuthority::ScanPinned,
                    lifecycle: CallerLifecycle::Mapped,
                    lifecycle_reason: None,
                    first_seen_ns: now_ns,
                    admitted_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(pin),
            },
        );
        self.live_by_pid.insert(pid, id);
        Ok((id, true))
    }

    /// Install native-exact authority on an admitted caller after its
    /// staged owner proved under the permit-backed proof. The caller
    /// must be live, unretired, still scan-pinned, and name the
    /// proof's pid and generation, with its held pin still the same;
    /// anything else refuses without touching the record.
    pub(crate) fn install_scoped_native_authority(
        &mut self,
        caller: CallerId,
        image: BoundImage,
        proof: &ScopedOwnerProof<'_>,
    ) -> Result<(), AdmitFailure> {
        let failed = |reason: &str| AdmitFailure {
            reason: reason.into(),
            budget: None,
        };
        let record = self
            .record(caller)
            .ok_or_else(|| failed("scoped native activation names no retained caller"))?;
        if record.retired
            || record.authority != ImageAuthority::ScanPinned
            || record.pid != proof.pid()
            || self.live_id(record.pid) != Some(caller)
        {
            return Err(failed(
                "retained cgroup caller changed before native authority installation",
            ));
        }
        if record.start_time != proof.generation().start_time
            || record.exe != proof.generation().exe
        {
            return Err(failed(
                "retained caller is a different generation from the scoped proof",
            ));
        }
        let live = self
            .callers
            .get(&caller)
            .and_then(|tracked| tracked.pin.as_ref())
            .is_some_and(|pin| self.source.proven_running(pin));
        if !live {
            return Err(failed(
                "retained caller custody lapsed before native authority installation",
            ));
        }
        self.callers
            .get_mut(&caller)
            .expect("validated retained caller")
            .record
            .authority = ImageAuthority::NativeExact { image };
        Ok(())
    }

    /// Restore scan-pinned authority after a failed activation commit
    /// that had already installed `image`. Only the exact installed
    /// image flips back; anything else is left untouched and reported.
    /// Caller IDs are never reused, so the flip cannot land on a
    /// newer incarnation.
    pub(crate) fn cancel_scoped_native_authority(
        &mut self,
        caller: CallerId,
        image: BoundImage,
    ) -> Result<(), String> {
        let tracked = self.callers.get_mut(&caller).ok_or_else(|| {
            format!(
                "scoped native activation rollback names no retained caller {}",
                caller.label()
            )
        })?;
        if tracked.record.authority == (ImageAuthority::NativeExact { image }) {
            tracked.record.authority = ImageAuthority::ScanPinned;
            Ok(())
        } else {
            Err(format!(
                "scoped native activation rollback missed its installed image for {}",
                caller.label()
            ))
        }
    }

    /// Retire a live caller whose installed native-exact authority
    /// survived a failed activation rollback with no activated owner:
    /// the record keeps its evidence and authority, leaves the live
    /// map, and drops its pin, so no live `NativeExact` caller lacks
    /// its owner. Returns false — changing nothing — when the caller
    /// is unknown, already retired, not live, or no longer
    /// native-exact (an already rolled-back caller is healthy and
    /// stays). Caller IDs are never reused, so the retirement cannot
    /// land on a newer incarnation.
    pub(crate) fn retire_native_caller_without_owner(
        &mut self,
        caller: CallerId,
        reason: String,
        now_ns: u64,
    ) -> bool {
        let stranded = self.callers.get(&caller).is_some_and(|tracked| {
            !tracked.record.retired
                && matches!(tracked.record.authority, ImageAuthority::NativeExact { .. })
                && self.live_by_pid.get(&tracked.record.pid) == Some(&caller)
        });
        if !stranded {
            return false;
        }
        self.retire(caller, CallerLifecycle::Unknown, reason, now_ns);
        true
    }

    /// Reconcile's admission: the budget refusal carries its
    /// resource/limit/requested structurally; pin failures stay bare.
    /// `detected` samples the admission detection time per incarnation,
    /// after the pin/liveness/generation validation inside `admit` —
    /// never a sweep-start sample shared across admissions. On
    /// clock-read failure the stamp is zero with the failure flag set,
    /// never a silent pass-start stamp.
    pub(super) fn try_admit(
        &mut self,
        pid: u32,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<CallerId, AdmitFailure> {
        if self.live_by_pid.contains_key(&pid) {
            return Err(AdmitFailure {
                reason: format!(
                    "pid {pid} already has live caller {}",
                    self.live_by_pid[&pid].label()
                ),
                budget: None,
            });
        }
        if self.callers.len() >= self.max_callers {
            self.admit_refused = self.admit_refused.saturating_add(1);
            let refusal = BudgetRefusal {
                resource: "callers",
                limit: self.max_callers,
                requested: self.callers.len() + 1,
            };
            return Err(AdmitFailure {
                reason: format!(
                    "caller budget exhausted: the registry retains at most {} callers (requested caller {}); the admission was refused",
                    refusal.limit, refusal.requested,
                ),
                budget: Some(refusal),
            });
        }
        let id = self
            .admit(pid, authority, now_ns)
            .map_err(|error| AdmitFailure {
                reason: format!("{error:#}"),
                budget: None,
            })?;
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        // Leader-alive proof: the stamp was sampled after the pin
        // opened; the pinned generation is then affirmatively led-live
        // (a held pidfd plus a fresh live leader-state read, which also
        // refuses cold zombie-leader admissions). So the leader lived at
        // a later instant than the stamp and the pin existed before it:
        // it lived at the stamp, and its tgid could name no other
        // process then. An exit during admission, an inconclusive state
        // read, or a tick-only pin fails the proof instead of
        // discarding the genuine exit or minting a false interval.
        let mut proven = admitted_ns != 0
            && self
                .callers
                .get(&id)
                .and_then(|tracked| tracked.pin.as_ref())
                .is_some_and(|pin| self.source.leader_proven_live(pid, pin));
        // The proven interval's image label must postdate the proof:
        // the admission sampled it before the stamp, so an exec in
        // between would leave the interval labeled with the pre-exec
        // image. Re-sample now: a later observation supersedes, and an
        // unreadable image withholds the proof instead of minting a
        // possibly mislabeled interval. Any exec at or after the stamp
        // still vetoes through the recorded hook; an exec before it is
        // already reflected in this sample. (The display-only launcher
        // hint keeps its admission sample.)
        let mut fresh_exe = None;
        if proven {
            match self.source.exe_identity(pid) {
                Some(exe) => fresh_exe = Some(exe),
                None => proven = false,
            }
        }
        let named_after_ns = proven.then(|| {
            detected()
                .and_then(|stamp| stamp.saturating_sub(admitted_ns).try_into().ok())
                .unwrap_or(u32::MAX)
        });
        let tracked = self
            .callers
            .get_mut(&id)
            .expect("the admitted caller retains its record");
        tracked.record.admitted_ns = admitted_ns;
        if let Some(exe) = fresh_exe {
            tracked.record.exe = Some(exe);
            tracked.record.exec_observed = true;
        }
        tracked.named_after_ns = named_after_ns;
        if proven {
            self.proven_by_pid.entry(pid).or_default().push(id);
        }
        Ok(id)
    }
}
