//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/attach/inventory/capture.rs

use super::*;

/// Facade bookkeeping that travels through every state.
pub(super) struct CaptureBook {
    pub(super) promotion_baseline_generation: u64,
    pub(super) domain: NativeDomainId,
    pub(super) budget: InventoryBudget,
    /// The backend this capture attaches entries with (fixed at prepare).
    pub(super) backend: AttachBackend,
    /// Every attach group created so far (Multi), in creation order. Each
    /// endpoint is a member of at most one; bounded by N members.
    pub(super) groups: Vec<AttachGroup>,
    /// Multi: the per-site attach cost (ns) the last link of each local
    /// object measured, which sizes that object's next link. Bounded by
    /// the retained objects.
    pub(super) link_ns_per_site: BTreeMap<u32, u64>,
    pub(super) pair_limit: usize,
    pub(super) scope: HeldCaptureScope,
    /// Endpoint → object for every ENDPOINT_OBJECT binding this capture
    /// published and read back. Bounded by N. An entry here that is in
    /// neither `attached` nor `failed` is published-but-unattached (its
    /// attach hit EMFILE): a later extend retries the attach only.
    pub(super) published: BTreeMap<u32, AttachObjectId>,
    pub(super) attached: BTreeSet<u32>,
    /// Endpoints that failed: never retried. Bounded by N.
    pub(super) failed: BTreeMap<u32, String>,
    /// Keymeta Task 7 (spec §17.4, N4): the private info-return
    /// pending list. An attached endpoint counts as already handled
    /// (`knows`) and is never resubmitted through the `deferred`
    /// backlog, so deferred info returns wait here instead. Every
    /// extend retries this list first, within the same window; the
    /// endpoints stay `known`.
    pub(super) info_return_pending: VecDeque<InfoReturnPending>,
    /// Keymeta Task 7 (spec §17.4): the INFO produced-vs-consumed
    /// cross-check, noted per quantum.
    pub(super) info_accounting: InfoRingAccounting,
    /// Keymeta Task 7 (spec §17.4): INFO records consumed over the
    /// capture so far (the userspace half of the cross-check).
    pub(super) info_consumed: u64,
    /// Keymeta Task 7 (spec §17.4): malformed INFO frames over the
    /// capture so far (each ends its quantum with exact evidence).
    pub(super) malformed_info: u64,
    /// Keymeta Task 7 (spec §17.4): last observed INFO_EVIDENCE
    /// cells, for per-quantum deltas.
    pub(super) last_info_evidence: [u64; 6],
    /// Keymeta Task 7 (spec §17.4): revoked endpoints whose INFO_KIND
    /// cell writes still pend, oldest first. The queue persists
    /// across extends: each extend pops from the front up to its
    /// allowance, paced-out cells keep their place (never rebuilt),
    /// and failed or yielded cells cycle to the back, so unattempted
    /// cells always get a turn.
    pub(super) pending_info_revoke: VecDeque<EndpointId>,
    /// Keymeta Task 7 (spec §17.4, INV-2): the pending queue's
    /// indexed membership plus each cell's resume substep, so
    /// enqueue dedups directly and a mid-cell yield resumes without
    /// redoing finished map operations.
    pub(super) pending_info_revoke_step: BTreeMap<EndpointId, super::super::RevokeSubstep>,
    /// Keymeta Task 7 (spec §17.4): every endpoint ever revoked this
    /// capture, persistent and irreversible. Fresh copies downgrade
    /// and pending info returns drop against this set from their
    /// staging extend on, without rescanning the write queue.
    pub(super) info_revoked: BTreeSet<u32>,
    /// Keymeta Task 7 (spec §17.4): the revoked set's epoch,
    /// bumped whenever the set grows, so a resumed Multi return
    /// filter revalidates survivors staged under an older set
    /// before publication.
    pub(super) info_revoked_epoch: u64,
    pub(super) custody_lost: Option<(u64, String)>,
    pub(super) original_exit: Option<OriginalPidExit>,
    /// First reason PID-scope coverage became unproven (sticky).
    pub(super) unproven: Option<(u64, String)>,
    /// System scope: the earliest-dated lifecycle loss (sticky).
    pub(super) lifecycle_lost: Option<(u64, String)>,
    /// The last instant a custody poll proved the pidfd and leader live.
    pub(super) held_ns: u64,
    /// The last readable health read; a ring-loss rise (a producer
    /// counter) found after it is dated here.
    pub(super) health_ns: u64,
    /// The start of the last discovery quantum that drained the ring
    /// (`DiscoveryBatch::drained`; the book's creation before any
    /// producer exists): every record produced before it was dequeued.
    pub(super) drained_ns: u64,
    /// `drained_ns` as of the previous lifecycle observation. A record
    /// that fails to decode or decodes malformed carries no instant and
    /// may have sat in the ring past any health read, so such a loss is
    /// dated at the last drain proven before it was dequeued (C5.2
    /// review fix 1), never at a health read.
    pub(super) undatable_floor_ns: u64,
    pub(super) ring_loss: u64,
    pub(super) malformed: u64,
    pub(super) cursor: CallerUseCursor,
    pub(super) integrity_total: u64,
    pub(super) baseline: Option<WatchCounters>,
    /// Held objects whose pin changed or could not be rechecked (sticky),
    /// and the round-robin recheck cursor.
    pub(super) changed_objects: BTreeSet<AttachObjectId>,
    /// Files whose hooks left before anybody wrote into them. What they counted
    /// is of the file, whenever it is read.
    pub(super) all_calls_count: BTreeSet<PinnedObjectId>,
    /// Files whose hooks were taken out.
    pub(super) without_hooks: BTreeSet<PinnedObjectId>,
    /// Some hooks could not be taken out, and nobody was told yet.
    pub(super) stuck_hooks: bool,
    /// Those of `changed_objects` that nobody saw changed.
    pub(super) unread_objects: BTreeMap<AttachObjectId, Unread>,
    /// When the end of the capture stops waiting for files that are being
    /// read again. It begins with the first file that makes it wait.
    pub(super) last_reading_until: Option<Instant>,
    pub(super) recheck_after: Option<PinnedObjectId>,
    pub(super) stopping: bool,
    /// Keymeta Task 7 (spec §17.4): the retained info-return
    /// uretprobe-vs-seccomp approval, mirroring the Detailed
    /// session's `return_probe_admission`. The self-probe runs at
    /// most once per capture through this; a refusal sticks in
    /// `info_return_refused` instead so no extend re-probes.
    pub(super) return_probe_admission: Option<crate::uretprobe_hazard::ReturnProbeAdmission>,
    /// Keymeta Task 7 (spec §17.4): the hazard gate refused once,
    /// so info returns stay off for this capture (sticky,
    /// fail-closed: a kernel verdict cannot turn safe mid-capture).
    pub(super) info_return_refused: bool,
    /// Keymeta Task 7 (spec §17.4): the hazard verdict source.
    /// Production assesses through `uretprobe_hazard::admit`;
    /// tests inject scripted verdicts (see `set_info_return_gate`).
    pub(super) info_return_gate: Box<InfoReturnGate>,
    /// The INFO lane's start failure when it was requested but
    /// degraded (a program refused to load at preparation, or the
    /// ring refused to open at activation): every info endpoint
    /// downgrades to its usage entry under this named cause.
    pub(super) info_lane_gap: Option<String>,
    /// The lane cause already rode one receipt to the coordinator.
    pub(super) info_lane_gap_reported: bool,
}

/// Keymeta Task 7 (spec §17.4): one hazard assessment — the target
/// the trampoline would run in (`None`: any process may run it)
/// and the operator override — over the shared
/// `uretprobe_hazard::admit` shape, so production plugs `admit` in
/// directly.
pub(super) type InfoReturnGate = dyn Fn(
        Option<u32>,
        bool,
    ) -> std::result::Result<
        crate::uretprobe_hazard::ReturnProbeAdmission,
        crate::uretprobe_hazard::Action,
    > + Send;

/// How much a cumulative kernel loss counter rose above `seen`, the highest
/// value read so far, which follows. One counter only grows, so a lower
/// reading is a bad read, not a new start: it changes nothing.
pub(crate) fn loss_rise(seen: &mut u64, total: u64) -> Option<u64> {
    let rise = total.checked_sub(*seen).filter(|rise| *rise > 0)?;
    *seen = total;
    Some(rise)
}

/// The one lifecycle-ring loss rule every consumer applies (the capture
/// book, the native binder, the lane's tally): a health read's DISCOVERY
/// ring-loss counter above what the consumer already saw is new loss.
/// Returns the new count, or `None` when nothing new was lost (or the
/// counters were not read).
pub(crate) fn ring_loss_rose(seen: u64, counters: Option<[u64; 5]>) -> Option<u64> {
    let mut highest = seen;
    loss_rise(&mut highest, counters?[0])?;
    Some(highest)
}

/// The capture book's demotion for [`ring_loss_rose`]: the new count and
/// the lifecycle-loss reason (custody or watch coverage demoted).
pub(super) fn ring_loss_demotion(
    seen: u64,
    counters: Option<[u64; 5]>,
    hidden: &str,
) -> Option<(u64, String)> {
    ring_loss_rose(seen, counters).map(|ring_loss| {
        (
            ring_loss,
            format!(
                "the lifecycle ring lost records (DISCOVERY ring loss {seen} -> {ring_loss}): {hidden} may be among them"
            ),
        )
    })
}

/// Test seam for the I3a privileged cells' loaded-host mode: one real
/// health read (`health`, with the usage read's own malformed and pin
/// counts) through the production consumer of a fresh system-scope
/// capture book (`CaptureHealth::from_parts`, then `observe_lifecycle`).
/// Returns the lifecycle-loss mark the book now carries, if any.
#[cfg(test)]
pub(in crate::attach::inventory) fn system_book_lifecycle_loss(
    health: InventoryHealthSnapshot,
    malformed_discovery: u64,
    pin_check_failures: u64,
) -> Option<String> {
    let budget = InventoryBudget::new(1, 8).expect("a valid one-endpoint budget");
    let mut book = CaptureBook::new_scoped(budget, 1, HeldCaptureScope::System, monotonic_ns());
    book.observe_lifecycle(&CaptureHealth::from_parts(
        health,
        malformed_discovery,
        pin_check_failures,
    ));
    book.lifecycle_loss().map(|loss| loss.reason)
}

impl CaptureBook {
    #[cfg(test)]
    pub(super) fn new(
        budget: InventoryBudget,
        pair_limit: usize,
        scope: Option<ScopeIncarnation>,
        now_ns: u64,
    ) -> Self {
        Self::new_scoped(
            budget,
            pair_limit,
            scope.map_or(HeldCaptureScope::System, HeldCaptureScope::Pid),
            now_ns,
        )
    }

    #[cfg(test)]
    pub(super) fn new_scoped(
        budget: InventoryBudget,
        pair_limit: usize,
        scope: HeldCaptureScope,
        now_ns: u64,
    ) -> Self {
        // Unit harnesses admit info returns without forking the
        // self-probe; twins that script a refusal install their own
        // gate through `set_info_return_gate`.
        let mut book =
            Self::new_scoped_with_domain(NativeDomainId::mint(), budget, pair_limit, scope, now_ns);
        book.info_return_gate =
            Box::new(|_, _| Ok(crate::uretprobe_hazard::ReturnProbeAdmission::for_test()));
        book
    }

    pub(super) fn new_scoped_with_domain(
        domain: NativeDomainId,
        budget: InventoryBudget,
        pair_limit: usize,
        scope: HeldCaptureScope,
        now_ns: u64,
    ) -> Self {
        Self {
            promotion_baseline_generation: 0,
            domain,
            budget,
            backend: AttachBackend::Singles,
            groups: Vec::new(),
            link_ns_per_site: BTreeMap::new(),
            pair_limit,
            scope,
            published: BTreeMap::new(),
            attached: BTreeSet::new(),
            failed: BTreeMap::new(),
            info_return_pending: VecDeque::new(),
            info_accounting: InfoRingAccounting::default(),
            info_consumed: 0,
            malformed_info: 0,
            last_info_evidence: [0; 6],
            pending_info_revoke: VecDeque::new(),
            pending_info_revoke_step: BTreeMap::new(),
            info_revoked: BTreeSet::new(),
            info_revoked_epoch: 0,
            custody_lost: None,
            original_exit: None,
            unproven: None,
            lifecycle_lost: None,
            held_ns: now_ns,
            health_ns: now_ns,
            // No producer exists yet; an unstamped creation (clock failure)
            // proves no drain at all, so it floors at 0 (fail safe).
            drained_ns: drain_stamp(now_ns).unwrap_or(0),
            undatable_floor_ns: drain_stamp(now_ns).unwrap_or(0),
            ring_loss: 0,
            malformed: 0,
            cursor: CallerUseCursor::new(pair_limit),
            integrity_total: 0,
            // Preparation proved every counter fresh (zero).
            baseline: Some(WatchCounters::default()),
            changed_objects: BTreeSet::new(),
            all_calls_count: BTreeSet::new(),
            without_hooks: BTreeSet::new(),
            stuck_hooks: false,
            unread_objects: BTreeMap::new(),
            last_reading_until: None,
            recheck_after: None,
            stopping: false,
            return_probe_admission: None,
            info_return_refused: false,
            info_return_gate: Box::new(crate::uretprobe_hazard::admit),
            info_lane_gap: None,
            info_lane_gap_reported: false,
        }
    }

    pub(super) fn with_backend(mut self, backend: AttachBackend) -> Self {
        self.backend = backend;
        self
    }

    /// Record the prepared object's load-stage INFO failure, when
    /// the requested lane degraded before activation.
    pub(super) fn with_info_lane_gap(mut self, gap: Option<String>) -> Self {
        self.info_lane_gap = gap;
        self
    }

    /// Tests script one hazard verdict source: twins inject
    /// affected, unknown or clean verdicts without a kernel. The
    /// production gate stays `uretprobe_hazard::admit`. Installing a
    /// new authority drops the retained approval — approvals don't
    /// transfer across authorities — while a recorded refusal sticks
    /// (fail closed).
    #[cfg(test)]
    pub(super) fn set_info_return_gate(&mut self, gate: Box<InfoReturnGate>) {
        self.return_probe_admission = None;
        self.info_return_gate = gate;
    }

    /// Keymeta Task 7 (spec §17.4): whether this capture may attach
    /// info returns — the uretprobe-vs-seccomp admission every other
    /// return-probe path takes, once per capture through the
    /// retained approval. Any refusal (hazard, unknown kernel,
    /// missing privilege or stale object) sticks for the capture:
    /// info endpoints attach usage-only with the named counted gap,
    /// never a return link or an `INFO_KIND` publish. The target is
    /// always `None`, like every Detailed call site: on a PID scope
    /// the trampoline still runs in a sibling that may confine
    /// itself after attach, so no pid narrows the verdict.
    pub(super) fn info_returns_admitted(&mut self) -> bool {
        if self.info_return_refused {
            return false;
        }
        let gate = &self.info_return_gate;
        let verdict = crate::uretprobe_hazard::ensure_admission_assessed(
            &mut self.return_probe_admission,
            |overridden| gate(None, overridden),
        );
        match verdict {
            Ok(()) => true,
            Err(_) => {
                self.info_return_refused = true;
                false
            }
        }
    }

    pub(super) fn scope_pid(&self) -> Option<u32> {
        self.incarnation().map(|scope| scope.pid)
    }

    pub(super) fn incarnation(&self) -> Option<ScopeIncarnation> {
        match &self.scope {
            HeldCaptureScope::Pid(scope) => Some(*scope),
            HeldCaptureScope::System | HeldCaptureScope::Cgroup { .. } => None,
        }
    }

    pub(super) fn scope_coverage(&self) -> CaptureScopeCoverage {
        match &self.scope {
            HeldCaptureScope::System => CaptureScopeCoverage::System,
            HeldCaptureScope::Pid(scope) => CaptureScopeCoverage::Pid(*scope),
            HeldCaptureScope::Cgroup { .. } => CaptureScopeCoverage::Cgroup,
        }
    }

    /// Attached or failed: nothing more to do for this ID.
    pub(super) fn knows(&self, id: u32) -> bool {
        self.attached.contains(&id) || self.failed.contains_key(&id)
    }

    pub(super) fn custody(&self) -> ScopeCustody {
        match &self.scope {
            HeldCaptureScope::System => return ScopeCustody::System,
            HeldCaptureScope::Cgroup { .. } => return ScopeCustody::CgroupHeld,
            HeldCaptureScope::Pid(_) => {}
        }
        if let Some((lost_ns, lost)) = &self.custody_lost {
            if self.unproven.is_none()
                && self.lifecycle_lost.is_none()
                && self.changed_objects.is_empty()
                && let Some(proof) = self.original_exit
            {
                return ScopeCustody::PidExited {
                    at_ns: *lost_ns,
                    proof,
                };
            }
            // Lost custody never hides an earlier-dated unproven one: the
            // earliest instant coverage stopped being proven stands.
            return match &self.unproven {
                Some((at_ns, reason)) if at_ns < lost_ns => ScopeCustody::PidLost {
                    at_ns: *at_ns,
                    reason: format!("{lost}; unproven since {at_ns}: {reason}"),
                },
                _ => ScopeCustody::PidLost {
                    at_ns: *lost_ns,
                    reason: lost.clone(),
                },
            };
        }
        match &self.unproven {
            Some((at_ns, reason)) => ScopeCustody::PidUnproven {
                at_ns: *at_ns,
                reason: reason.clone(),
            },
            None => ScopeCustody::PidHeld,
        }
    }

    /// PID scope only; the earliest instant (and its reason) stands, so a
    /// later-found loss dated earlier is never masked (C5.2 closure I-1b).
    pub(super) fn mark_unproven(&mut self, at_ns: u64, reason: String) {
        self.original_exit = None;
        if self.incarnation().is_some() {
            keep_earliest(&mut self.unproven, at_ns, reason);
        }
    }

    /// Lifecycle evidence was lost: PID scope's custody is unproven from
    /// `at_ns`; the machine records the earliest loss for every batch.
    pub(super) fn mark_lifecycle_loss(&mut self, at_ns: u64, reason: String) {
        if self.incarnation().is_some() {
            self.mark_unproven(at_ns, reason);
        } else {
            keep_earliest(&mut self.lifecycle_lost, at_ns, reason);
        }
    }

    pub(super) fn lifecycle_loss(&self) -> Option<LifecycleLoss> {
        self.lifecycle_lost
            .as_ref()
            .map(|(at_ns, reason)| LifecycleLoss {
                at_ns: *at_ns,
                reason: reason.clone(),
            })
    }

    pub(super) fn mark_lost(&mut self, reason: String) {
        self.original_exit = None;
        if self.incarnation().is_some() && self.custody_lost.is_none() {
            self.custody_lost = Some((self.held_ns, reason));
        }
    }

    /// One custody poll's verdict.
    pub(super) fn absorb_poll(&mut self, poll: CustodyPoll, now_ns: u64) {
        match poll {
            CustodyPoll::Held => {
                if self.custody_lost.is_none() && self.unproven.is_none() {
                    self.held_ns = now_ns;
                }
            }
            CustodyPoll::Unproven(reason) => self.mark_unproven(self.held_ns, reason),
            CustodyPoll::Exited => self.mark_lost("PID custody lost: the PID target exited".into()),
            CustodyPoll::Lost(reason) => self.mark_lost(format!("PID custody lost: {reason}")),
        }
    }

    pub(super) fn observe_record(&mut self, record: &DiscoveryRecord) {
        if let Some(pid) = self.scope_pid()
            && record.kind == DISCOVERY_KIND_EXEC
            && (record.pid_tgid >> 32) as u32 == pid
        {
            self.mark_unproven(
                record.hook_ts_ns,
                "an exec of the PID target was observed (a nonleader exec replaces the task the entries were bound to)"
                    .into(),
            );
        }
    }

    /// Lifecycle loss: under PID scope an exec record may be among what
    /// was lost, so custody since the last clean health read is unproven;
    /// under system scope the loss may hide any caller's exec or exit.
    pub(super) fn observe_lifecycle(&mut self, health: &CaptureHealth) {
        let hidden = if self.incarnation().is_some() {
            "an exec of the PID target"
        } else {
            "an exec or exit of a watched caller"
        };
        if let Some((ring_loss, reason)) =
            ring_loss_demotion(self.ring_loss, health.discovery_counters, hidden)
        {
            self.mark_lifecycle_loss(self.health_ns, reason);
            self.ring_loss = ring_loss;
        }
        if health.malformed_discovery > self.malformed {
            let reason = format!(
                "{} malformed lifecycle record(s): {hidden} may be among them",
                health.malformed_discovery - self.malformed
            );
            self.mark_lifecycle_loss(self.undatable_floor_ns, reason);
            self.malformed = health.malformed_discovery;
        }
        // Any malformed record counted after this observation was dequeued
        // after it, so after every drain proven so far.
        self.undatable_floor_ns = self.drained_ns;
    }

    pub(super) fn fail(
        &mut self,
        receipt: &mut ExtendReceipt,
        endpoint: &AttachEndpoint,
        reason: String,
        link_retained: bool,
    ) {
        self.failed.insert(endpoint.id.0, reason.clone());
        receipt.failed.push(EndpointFailure {
            id: endpoint.id,
            object: endpoint.object,
            reason,
            link_retained,
        });
    }

    /// Keymeta Task 7 (spec §17.4): close one INFO quantum — count
    /// the consumed records and malformed frames, note the
    /// produced-vs-consumed cross-check, difference the evidence
    /// cells, and assemble the batch. A missing produced reading
    /// (P0) or a failed one retains the prior triple instead of
    /// regressing it; the failure rides the batch so the terminal
    /// cut never publishes a stale difference as loss. A missing
    /// evidence reading (P0) reports zero deltas; a failed one
    /// reports the cause and keeps the last cells, so a later
    /// success reports the full delta. The batch leaves as
    /// non-terminal and unretired; the session's terminal drain
    /// marks its own batch, whichever capture state serves it.
    pub(super) fn finish_info_quantum(
        &mut self,
        records: Vec<[u8; 176]>,
        malformed: u64,
        failure: Option<String>,
        complete: bool,
        produced: Option<Result<u64, String>>,
        evidence: Option<Result<[u64; 6], String>>,
    ) -> InfoBatch {
        self.info_consumed = self.info_consumed.saturating_add(records.len() as u64);
        self.malformed_info = self.malformed_info.saturating_add(malformed);
        let (produced_fresh, produced_error) = match produced {
            Some(Ok(now)) => {
                self.info_accounting
                    .note_info_quantum(now, self.info_consumed);
                (true, None)
            }
            Some(Err(error)) => (false, Some(error)),
            None => (false, None),
        };
        let (evidence_delta, evidence_error) = match evidence {
            None => ([0; 6], None),
            Some(Ok(cells)) => {
                let mut delta = [0u64; 6];
                for (slot, (now, was)) in delta
                    .iter_mut()
                    .zip(cells.iter().zip(self.last_info_evidence.iter()))
                {
                    *slot = now.saturating_sub(*was);
                }
                self.last_info_evidence = cells;
                (delta, None)
            }
            Some(Err(error)) => ([0; 6], Some(error)),
        };
        InfoBatch {
            domain: self.domain,
            records,
            malformed,
            produced: self.info_accounting.produced,
            consumed: self.info_consumed,
            loss: self.info_accounting.loss,
            terminal: false,
            failure,
            evidence_delta,
            evidence_error,
            complete,
            produced_fresh,
            produced_error,
            retired: false,
        }
    }
}
