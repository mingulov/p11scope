//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/caller_registry.rs

use super::*;

impl<Source: ProcessSource> CallerAdapter<Source> {
    /// Retained incarnations of `pid` with a leader-alive proof, as
    /// `(caller, proven-alive instant)`, oldest first.
    pub(crate) fn leader_proven(&self, pid: u32) -> impl Iterator<Item = (CallerId, u64)> + '_ {
        self.proven_by_pid
            .get(&pid)
            .into_iter()
            .flatten()
            .filter_map(|id| Some((*id, self.callers.get(id)?.leader_alive_ns?.get())))
    }

    /// How many proven holders `pid` retains: the O(1) pre-count a
    /// holder scan charges before inspecting them (the scan itself
    /// may yield fewer when records left, so the charge is
    /// conservative, never short).
    pub(crate) fn proven_count(&self, pid: u32) -> usize {
        self.proven_by_pid.get(&pid).map_or(0, Vec::len)
    }

    /// The detection stamp of `id` when its leader thread was proven
    /// alive at that instant (bracketed by the held pin and a later
    /// live leader read), `None` otherwise: a raced, cold or unstamped
    /// admission proves nothing.
    #[cfg(test)]
    pub(crate) fn leader_alive_ns(&self, id: CallerId) -> Option<u64> {
        Some(self.callers.get(&id)?.leader_alive_ns?.get())
    }

    /// An instant after every read of the admission of `id`; `None` until a
    /// later pass found it unchanged.
    pub(crate) fn rechecked_ns(&self, id: CallerId) -> Option<u64> {
        Some(self.callers.get(&id)?.rechecked_ns?.get())
    }

    /// When the image of `id` replaced another one in its process, if a record
    /// shows it: before that the process was another program.
    pub(crate) fn image_began_ns(&self, id: CallerId) -> Option<u64> {
        Some(self.callers.get(&id)?.image_began_ns?.get())
    }

    pub(crate) fn note_image_began(&mut self, id: CallerId, hook_ns: u64) {
        if let Some(tracked) = self.callers.get_mut(&id) {
            tracked.image_began_ns = std::num::NonZeroU64::new(hook_ns);
        }
    }

    pub(super) fn retire(
        &mut self,
        id: CallerId,
        lifecycle: CallerLifecycle,
        reason: String,
        now_ns: u64,
    ) {
        let Some(tracked) = self.callers.get_mut(&id) else {
            return;
        };
        tracked.record.lifecycle = lifecycle;
        tracked.record.lifecycle_reason = Some(reason);
        tracked.record.last_seen_ns = now_ns;
        tracked.record.retired = true;
        // The pin (and its fd) is released; the record and its usage
        // evidence are retained.
        tracked.pin = None;
        self.live_by_pid.remove(&tracked.record.pid);
    }

    /// Forget one already-retired caller record whose row was rendered
    /// and whose facts are folded into the coordinator's counted
    /// aggregate. Only a retired record with no held pin can leave; a
    /// live or still-pinned incarnation refuses. Caller IDs are never
    /// reused, so this cannot land on a newer incarnation.
    pub(crate) fn forget_caller(&mut self, id: CallerId) -> bool {
        let Some(tracked) = self.callers.get(&id) else {
            return false;
        };
        if !tracked.record.retired || tracked.pin.is_some() {
            return false;
        }
        let pid = tracked.record.pid;
        self.callers.remove(&id);
        if self.live_by_pid.get(&pid) == Some(&id) {
            self.live_by_pid.remove(&pid);
        }
        if let Some(proven) = self.proven_by_pid.get_mut(&pid) {
            proven.retain(|held| *held != id);
            if proven.is_empty() {
                self.proven_by_pid.remove(&pid);
            }
        }
        true
    }

    /// Release per-pid incarnation counters that no retained caller row
    /// (live or retired-with-evidence) holds any more. The counter only
    /// orders incarnations of one numeric pid; once no row for the pid
    /// remains, a later reuse cannot collide with one and starts a fresh
    /// admission order. Bounded by the retained caller budget, so the
    /// once-per-ever pid map cannot grow on a busy host. The held-pid
    /// collection counts through `unit` and the prune is all-or-nothing:
    /// when `unit` asks to abort, nothing is pruned and the next call
    /// retries (a partial held set could drop a live pid's counter).
    pub(crate) fn prune_incarnations(&mut self, mut unit: impl FnMut() -> bool) {
        let mut held = BTreeSet::new();
        for tracked in self.callers.values() {
            held.insert(tracked.record.pid);
            if unit() {
                return;
            }
        }
        let mut stale = Vec::new();
        for pid in self.incarnations.keys() {
            if !held.contains(pid) {
                stale.push(*pid);
            }
            if unit() {
                return;
            }
        }
        // Memory-only bulk removal of plain counters, bounded by the
        // retained caller budget.
        for pid in stale {
            self.incarnations.remove(&pid);
        }
    }

    /// A natively proven exec transition (Task 6 C4): the live incarnation
    /// `id`'s image ended while its pin held. It retires exec-retired with
    /// its evidence and the pid is admitted again as its successor. A
    /// retired or unknown `id` changes nothing.
    #[cfg_attr(not(test), allow(dead_code))] // Reached only by tests today.
    pub(crate) fn exec_transition(
        &mut self,
        id: CallerId,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
    ) -> Vec<CallerEvent> {
        self.exec_transition_inner(id, authority_for, now_ns, SuccessorAdmission::Unrestricted)
    }

    /// A scope-independent EXEC proof retires the old image. Membership of
    /// its successor is a separate transaction, never inherited from its PID.
    pub(crate) fn exec_transition_scoped(&mut self, id: CallerId, now_ns: u64) -> Vec<CallerEvent> {
        self.exec_transition_inner(
            id,
            &mut |_| ImageAuthority::ScanPinned,
            now_ns,
            SuccessorAdmission::ScopedDenied,
        )
    }

    pub(super) fn exec_transition_inner(
        &mut self,
        id: CallerId,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        admission: SuccessorAdmission,
    ) -> Vec<CallerEvent> {
        let Some(pid) = self
            .callers
            .get(&id)
            .filter(|tracked| !tracked.record.retired)
            .map(|tracked| tracked.record.pid)
        else {
            return Vec::new();
        };
        if matches!(admission, SuccessorAdmission::ScopedDenied) {
            self.retire(
                id,
                CallerLifecycle::ExecRetired,
                NATIVE_EXEC_REASON.into(),
                now_ns,
            );
            return vec![self.retired_event(id)];
        }
        // H6 slice 2: the original held pin moves to the successor first,
        // then the old incarnation retires. The successor is never reopened
        // by scalar PID. This rides the same two primitives as the
        // coordinator's pending handoff.
        let authority = authority_for(pid);
        let handoff = self.retire_for_exec_handoff(id, now_ns);
        let commit = match handoff {
            Some((pid, pin)) => self.admit_retained_successor(
                pid,
                pin,
                authority,
                now_ns,
                &mut crate::attach::monotonic_ns,
            ),
            None => self.commit_retained_successor(
                pid,
                None,
                authority,
                now_ns,
                &mut crate::attach::monotonic_ns,
            ),
        };
        vec![match commit {
            Ok(new) => CallerEvent::ExecRetired { old: id, new },
            Err(failure) => CallerEvent::AdmitFailed {
                pid,
                reason: format!("post-exec re-admission failed: {}", failure.reason),
                budget: failure.budget,
            },
        }]
    }

    /// Retire `id` for a coordinator exec handoff (H6 slice 2): the
    /// original held pin moves to the caller first, then the old
    /// incarnation retires exec-retired. `None` unless `id` is live with
    /// its pin. The coordinator mints the pending successor from this
    /// custody; the pin is never dropped here and never reopened by PID.
    pub(crate) fn retire_for_exec_handoff(
        &mut self,
        id: CallerId,
        now_ns: u64,
    ) -> Option<(u32, SharedCallerPin<Source::Pin>)> {
        let pid = self
            .callers
            .get(&id)
            .filter(|tracked| !tracked.record.retired)
            .map(|tracked| tracked.record.pid)?;
        let pin = self.callers.get_mut(&id)?.pin.take()?;
        self.retire(
            id,
            CallerLifecycle::ExecRetired,
            NATIVE_EXEC_REASON.into(),
            now_ns,
        );
        Some((pid, pin))
    }

    /// Admit one exec successor on retained custody (H6 slice 2): the moved
    /// original pin proves the same process. A dead pin, a live pid
    /// collision, a full caller budget, or a zombie refuses; nothing here
    /// reopens the successor by scalar PID. `detected` samples the
    /// admission detection time per incarnation, after validation
    /// (F7a): the supplied `now_ns` may be a stale pass-start stamp and
    /// must never stand in for detection.
    pub(crate) fn admit_retained_successor(
        &mut self,
        pid: u32,
        pin: SharedCallerPin<Source::Pin>,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<CallerId, AdmitFailure> {
        self.commit_retained_successor(pid, Some(pin), authority, now_ns, detected)
    }

    /// The one retained-custody commit behind every exec handoff: the native
    /// transition path, the scan-proven path, and the coordinator's pending
    /// successor commit share these checks, in this order. `detected`
    /// samples the admission detection time per incarnation, after the
    /// custody/liveness validation above; on clock-read failure the
    /// stamp is zero with the failure flag set.
    pub(super) fn commit_retained_successor(
        &mut self,
        pid: u32,
        pin: Option<SharedCallerPin<Source::Pin>>,
        authority: ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Result<CallerId, AdmitFailure> {
        let Some(pin) = pin else {
            return Err(AdmitFailure {
                reason: "no retained process custody for the exec successor \
                     (the successor is never reopened by scalar PID)"
                    .into(),
                budget: None,
            });
        };
        let refused = match self.source.life(&pin) {
            Life::Runs => None,
            Life::Ended(_) => Some(
                "original process custody lost: the process exited or the pid was reused".into(),
            ),
            Life::Unknown(why) => Some(format!("the original process cannot be checked: {why}")),
        };
        if let Some(reason) = refused {
            return Err(AdmitFailure {
                reason,
                budget: None,
            });
        }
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
        // A zombie pins successfully but admits nothing: same refusal as a
        // fresh open, so a dead-but-unreaped target never mints a spurious
        // successor incarnation.
        if self.source.gone(pid) {
            return Err(AdmitFailure {
                reason: format!(
                    "cannot pin caller pid {pid}: no live process with that pid (it exited)"
                ),
                budget: None,
            });
        }
        let (start_time, caller_ppid) = self.source.stat_pair(pid);
        let exe = self.source.exe_identity(pid);
        let app_hint = self.source.app_hint(pid, exe.as_ref(), start_time, &pin);
        let captured = capture_launcher_chain(&self.source, pid, start_time, caller_ppid);
        // Per-incarnation detection (F7a): after the validation above.
        let admitted_ns = match detected() {
            Some(stamp) => stamp.max(now_ns),
            None => {
                self.detection_clock_failed = true;
                0
            }
        };
        let id = self.mint().map_err(|error| AdmitFailure {
            reason: format!("{error:#}"),
            budget: None,
        })?;
        let incarnation = self.incarnations.get(&pid).copied().unwrap_or(0);
        self.incarnations.insert(pid, incarnation.saturating_add(1));
        self.callers.insert(
            id,
            TrackedCaller {
                leader_exit_pending: None,
                leader_alive_ns: None,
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
                    admitted_ns,
                    last_seen_ns: now_ns,
                    retired: false,
                },
                pin: Some(pin),
            },
        );
        self.live_by_pid.insert(pid, id);
        Ok(id)
    }

    /// Reconcile tracked callers against one scan pass's observed pids:
    /// detect exit, exec (leader and nonleader — both change the exe
    /// identity while the pin holds), and PID reuse; admit newly observed
    /// pids. Every transition is an event; failures to admit are events,
    /// never silent. `authority_for` resolves the image authority per pid,
    /// so one pass can mix native-exact and scan-pinned incarnations.
    #[cfg_attr(not(test), allow(dead_code))] // Reached only by tests today.
    pub(crate) fn reconcile(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
    ) -> Vec<CallerEvent> {
        self.reconcile_detected(observed, authority_for, now_ns, &mut || Some(now_ns))
    }

    /// Reconcile with a per-incarnation admission detection clock:
    /// `now_ns` is the pass clock for scan-window stamps
    /// (`first_seen_ns` and retirement/last-seen), while `detected` is
    /// sampled once per admitted incarnation, after its
    /// generation/liveness/executable/reuse validation — the boundary
    /// stale native records order against (`admitted_ns`). The
    /// production scan path passes the monotonic clock; callers that
    /// admit at the pass clock use [`Self::reconcile`]. On clock-read
    /// failure the incarnation stamps zero with the failure flag set,
    /// never a silent pass-start stamp.
    pub(crate) fn reconcile_detected(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
    ) -> Vec<CallerEvent> {
        self.reconcile_inner(
            observed,
            authority_for,
            now_ns,
            detected,
            SuccessorAdmission::Unrestricted,
            &mut || true,
        )
    }

    /// Retire independently proven old generations without authorizing any
    /// successor. The explicit work callback bounds these lifecycle checks.
    pub(crate) fn reconcile_scoped(
        &mut self,
        now_ns: u64,
        work: &mut dyn FnMut() -> bool,
    ) -> Vec<CallerEvent> {
        self.reconcile_inner(
            &BTreeSet::new(),
            &mut |_| ImageAuthority::ScanPinned,
            now_ns,
            &mut || Some(now_ns),
            SuccessorAdmission::ScopedDenied,
            work,
        )
    }

    /// Retire every tracked caller whose own process has ended, and only
    /// those: nothing is admitted and a live caller is left as it is.
    pub(crate) fn retire_ended(&mut self, now_ns: u64) -> Vec<CallerEvent> {
        let ended: Vec<(u32, CallerId)> = self
            .live_by_pid
            .iter()
            .filter(|(_, id)| {
                self.callers
                    .get(id)
                    .and_then(|tracked| tracked.pin.as_ref())
                    .is_some_and(|pin| matches!(self.source.life(pin), Life::Ended(_)))
            })
            .map(|(pid, id)| (*pid, *id))
            .collect();
        let mut events = Vec::new();
        for (pid, id) in ended {
            events.extend(self.reconcile_one(
                pid,
                Some(id),
                &mut |_| ImageAuthority::ScanPinned,
                now_ns,
                &mut || Some(now_ns),
                SuccessorAdmission::ScopedDenied,
            ));
        }
        events
    }

    /// The retirement event for an already-retired caller (H6 slice 2): the
    /// coordinator mints its pending handoff from the retired record and
    /// reports the retirement now while the successor commits later.
    pub(crate) fn retired_event(&self, id: CallerId) -> CallerEvent {
        CallerEvent::Retired {
            id,
            reason: self
                .record(id)
                .and_then(|record| record.lifecycle_reason.clone())
                .unwrap_or_else(|| "caller retired".into()),
        }
    }

    /// One process's reconcile step: [`Self::reconcile_inner`]'s loop body for
    /// a single tracked `(pid, id)` pair, or the newcomer admission when `id` is `None`.
    /// The pass keeps calling this per process; demand admission calls it for one caller.
    /// Pure move: the same admit / exec-successor / pid-reuse code and the same events.
    pub(crate) fn reconcile_one(
        &mut self,
        pid: u32,
        id: Option<CallerId>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
        admission: SuccessorAdmission,
    ) -> Vec<CallerEvent> {
        let mut events = Vec::new();
        let Some(id) = id else {
            match self.try_admit(pid, authority_for(pid), now_ns, detected) {
                Ok(id) => events.push(CallerEvent::Admitted { id }),
                Err(failure) => events.push(CallerEvent::AdmitFailed {
                    pid,
                    reason: failure.reason,
                    budget: failure.budget,
                }),
            }
            return events;
        };
        let runs = match self
            .callers
            .get(&id)
            .and_then(|tracked| tracked.pin.as_ref())
        {
            // Nothing is proven either way: the caller stays as it is and
            // the next pass asks again.
            Some(pin) => match self.source.life(pin) {
                Life::Runs => true,
                Life::Ended(_) => false,
                Life::Unknown(_) => return events,
            },
            None => false,
        };
        if runs {
            let changed = self
                .callers
                .get(&id)
                .and_then(|tracked| {
                    let current = self.source.exe_identity(pid)?;
                    let previous = tracked.record.exe.as_ref()?;
                    Some(current != *previous)
                })
                .unwrap_or(false);
            if changed {
                // Same generation, new image: an exec (leader or
                // nonleader). Retire the old incarnation with its
                // evidence, admit the new one.
                if matches!(admission, SuccessorAdmission::ScopedDenied) {
                    self.retire(
                        id,
                        CallerLifecycle::ExecRetired,
                        "executable image changed while the generation pin held (exec)".into(),
                        now_ns,
                    );
                    events.push(self.retired_event(id));
                    return events;
                }
                // H6 slice 2: the original held pin moves to the
                // successor first, then the old incarnation retires.
                // The successor is never reopened by scalar PID.
                let authority = authority_for(pid);
                let pin = self
                    .callers
                    .get_mut(&id)
                    .and_then(|tracked| tracked.pin.take());
                self.retire(
                    id,
                    CallerLifecycle::ExecRetired,
                    "executable image changed while the generation pin held (exec)".into(),
                    now_ns,
                );
                let commit = self.commit_retained_successor(pid, pin, authority, now_ns, detected);
                match commit {
                    Ok(new) => events.push(CallerEvent::ExecRetired { old: id, new }),
                    Err(failure) => events.push(CallerEvent::AdmitFailed {
                        pid,
                        reason: format!("post-exec re-admission failed: {}", failure.reason),
                        budget: failure.budget,
                    }),
                }
            } else if let Some(tracked) = self.callers.get_mut(&id) {
                tracked.record.last_seen_ns = now_ns;
                if tracked.rechecked_ns.is_none() && now_ns > tracked.record.admitted_ns {
                    tracked.rechecked_ns = std::num::NonZeroU64::new(now_ns);
                }
            }
            return events;
        }
        // The pin no longer holds this generation.
        if self.source.gone(pid) {
            self.retire(
                id,
                CallerLifecycle::Exited,
                "process exited (pid names no live process)".into(),
                now_ns,
            );
            events.push(CallerEvent::Exited {
                id,
                reason: "process exited (pid names no live process)".into(),
            });
        } else {
            // A live process answers, but it is not the tracked
            // generation: PID reuse. The old incarnation ended —
            // its generation is gone — and a new one begins. The
            // two never share an ID or evidence.
            let current = self.source.start_time(pid);
            let previous = self
                .callers
                .get(&id)
                .and_then(|tracked| tracked.record.start_time);
            let (lifecycle, reason) = match (previous, current) {
                (Some(was), Some(is)) if was != is => (
                    CallerLifecycle::Exited,
                    format!("pid reused: start-time changed from {was} to {is} clock ticks"),
                ),
                (_, Some(_)) => (
                    CallerLifecycle::Exited,
                    "pid reused: the tracked generation ended and the pid names a live process"
                        .into(),
                ),
                // The pin died but the pid's current state is
                // unreadable (a race or a permission wall): the old
                // incarnation ended, but the turnover is unproven,
                // so it retires unknown rather than exited.
                _ => (
                    CallerLifecycle::Unknown,
                    "the tracked generation ended but the pid's current state is unreadable".into(),
                ),
            };
            self.retire(id, lifecycle, reason, now_ns);
            // A recorded turnover whatever the successor does (even
            // unproven, even denied): the binder voids retained
            // holders admitted at or before it.
            self.pid_reuses.push((pid, now_ns));
            if matches!(admission, SuccessorAdmission::ScopedDenied) {
                events.push(self.retired_event(id));
                return events;
            }
            match self.try_admit(pid, authority_for(pid), now_ns, detected) {
                Ok(new) => events.push(CallerEvent::Reused { old: id, new }),
                Err(failure) => events.push(CallerEvent::AdmitFailed {
                    pid,
                    reason: format!("post-reuse re-admission failed: {}", failure.reason),
                    budget: failure.budget,
                }),
            }
        }
        events
    }

    pub(super) fn reconcile_inner(
        &mut self,
        observed: &BTreeSet<u32>,
        authority_for: &mut dyn FnMut(u32) -> ImageAuthority,
        now_ns: u64,
        detected: &mut dyn FnMut() -> Option<u64>,
        admission: SuccessorAdmission,
        work: &mut dyn FnMut() -> bool,
    ) -> Vec<CallerEvent> {
        let mut events = Vec::new();
        let live: Vec<(u32, CallerId)> = match admission {
            SuccessorAdmission::Unrestricted => self
                .live_by_pid
                .iter()
                .map(|(pid, id)| (*pid, *id))
                .collect(),
            SuccessorAdmission::ScopedDenied => {
                // Bounded lifecycle work leaves room for fresh final sampling.
                // Its cursor has no membership authority; it only schedules
                // later retained callers fairly across partial collections.
                use std::ops::Bound::{Excluded, Included, Unbounded};
                let start = self.scoped_retire_cursor.map_or(Unbounded, Excluded);
                let end = self.scoped_retire_cursor.map_or(Unbounded, Included);
                self.live_by_pid
                    .range((start, Unbounded))
                    .chain(
                        self.live_by_pid
                            .range((Unbounded, end))
                            .filter(|_| self.scoped_retire_cursor.is_some()),
                    )
                    .take(128)
                    .map(|(pid, id)| (*pid, *id))
                    .take_while(|_| work())
                    .collect()
            }
        };
        for (pid, id) in live {
            if !work() {
                break;
            }
            if matches!(admission, SuccessorAdmission::ScopedDenied) {
                self.scoped_retire_cursor = Some(pid);
            }
            events.extend(self.reconcile_one(
                pid,
                Some(id),
                &mut *authority_for,
                now_ns,
                &mut *detected,
                admission,
            ));
        }
        let mut observed: Vec<u32> = observed.iter().copied().collect();
        observed.sort_unstable();
        for pid in observed {
            if self.live_by_pid.contains_key(&pid) {
                continue;
            }
            events.extend(self.reconcile_one(
                pid,
                None,
                &mut *authority_for,
                now_ns,
                &mut *detected,
                admission,
            ));
        }
        events
    }
}
