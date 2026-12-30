//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/native_binding.rs
//!
//! Pending sightings and per domain witness state.

use super::*;

/// What the cookie query said when the row was read, through the live
/// incarnation's pin.
#[derive(Debug, Clone)]
pub(super) struct Sighting {
    pub(super) caller: CallerId,
    pub(super) first_seen_ns: u64,
    /// When a later look found the program of the incarnation unchanged.
    pub(super) unchanged_ns: Option<u64>,
    pub(super) query: CookieQuery,
    /// Whether a re-sight pass installed this sighting after the row's
    /// read (`false`: taken at read time, decided against the read). A
    /// late sighting is a separate representation from a read-time one:
    /// it may only be accepted once both horizons started strictly
    /// after the query completed, since old horizons covering the row
    /// read cannot prove that no exec slipped between the read and the
    /// query. A late answer whose completion stamp is unavailable
    /// carries no authority and is never installed (the attempt stays
    /// owed for a retry); only tests that leave the completion clock
    /// unmodeled install an unstamped late sighting, decided against
    /// the row's read like a read-time one.
    pub(super) late: bool,
    /// When a re-sight pass's queries completed (`None`: a read-time
    /// sighting, or — tests only — a pass whose completion clock is
    /// unmodeled). Production always models the clock, so a `None`
    /// there means the clock read failed and the late answer is
    /// discarded for a retry instead of being installed unstamped.
    pub(super) sighted_ns: Option<u64>,
}

#[derive(Debug)]
pub(super) struct Pending {
    pub(super) row: WitnessRow,
    /// When the row's read finished (`None`: unstamped, never covered).
    pub(super) read_ns: Option<u64>,
    pub(super) sighting: Option<Sighting>,
    /// The unambiguous retained fallback for a row with no live answer
    /// (no live incarnation, or the pin died during the query): `Some`
    /// only when exactly one retained incarnation holds the row's tgid
    /// with proven scan-time identity (start time plus exe) and the
    /// row's instant falls inside its lifetime. The exec, loss,
    /// coverage and competing-image checks still run at decision time,
    /// once both horizons cover the read.
    pub(super) retained: Option<RetainedCaller>,
    /// True when `retained` came from the kernel-witnessed exit path
    /// (system scope) rather than the PID fallback. Only exit
    /// snapshots revalidate against the current witness at decision
    /// time and carry the read's health; the PID path is untouched.
    pub(super) retained_is_exit: bool,
    /// Health of the witness read that produced this row (no
    /// failures, health proven, no regression). An exit snapshot
    /// from an unhealthy read never binds, even when a later
    /// healthy batch re-sights it.
    pub(super) read_healthy: bool,
    /// A re-sight attempt is still owed before this row may be decided
    /// without a sighting: exactly when the row sits in the domain's
    /// owed queue. A fresh row without a read-time sighting or a
    /// retained fallback arrives owed, so it never decides
    /// sightingless before its promised attempt; an attempt clears
    /// it (a hit past an allowance re-queues instead). A row that
    /// reaches the front still unsighted but attempted in an earlier
    /// batch re-queues there, so a caller admitted later is still
    /// sighted without ever scanning the queue.
    pub(super) resight_due: bool,
    /// A read-time exit scan deferred past the holder pool for this
    /// row: a metadata-only exit retry is still owed. The re-sight
    /// pass runs the exit scan before any late live query (a sighted
    /// row keeps its sighting; only the retained fallback is added),
    /// and the front holds while the retry is owed, so a deferred
    /// scan is never lost and never costs a native query. Implies
    /// `resight_due`; set only on healthy reads.
    pub(super) exit_retry_owed: bool,
    /// The domain batch that last attempted this row (`None`: never).
    /// A row decides sightingless only on a miss from its own batch;
    /// an earlier miss is stale once later evidence may have arrived.
    pub(super) last_attempt: Option<u64>,
    /// What was told of the row already, when it is decided once more.
    pub(super) told: Option<UnboundReason>,
}

/// Whether `candidate` may carry the row at `event_ns`: proven
/// scan-time identity (a start time, a readable exe, an observed exec
/// detector) for a mapped or exited image, with the event inside its
/// monotonic lifetime (admission at or before the event, and strictly
/// before the observed exit when retired). Anything else is ambiguous
/// and the row keeps its live-miss gap.
pub(super) fn retained_candidate(
    candidate: &RetainedCaller,
    event_ns: u64,
    clocks_comparable: bool,
) -> bool {
    clocks_comparable
        && candidate.start_time.is_some()
        && candidate.exe_present
        && candidate.exec_observed
        && matches!(
            candidate.lifecycle,
            CallerLifecycle::Mapped | CallerLifecycle::Exited
        )
        && candidate.first_seen_ns <= event_ns
        && (!candidate.retired || event_ns < candidate.last_seen_ns)
}

/// A facade stamp, or `None` when the clock read failed (`u64::MAX`): an
/// unstamped batch never proves an ordering.
pub(super) fn stamp(ns: u64) -> Option<u64> {
    (ns != u64::MAX).then_some(ns)
}

/// Until when no start of another program may be recorded, for a call at
/// `at_ns` to be of the program of an incarnation that a later look found
/// unchanged at `unchanged_ns`. A start after the call is harmless only after
/// such a look: the name of the next program is seen before its start is
/// recorded, so what was read last may be the next one already.
pub(crate) fn no_start_until(at_ns: u64, unchanged_ns: Option<u64>) -> u64 {
    unchanged_ns.map_or(u64::MAX, |looked_ns| looked_ns.max(at_ns))
}

/// One native domain's binding state.
pub(super) struct DomainState {
    pub(super) domain: NativeDomainId,
    pub(super) finished: bool,
    /// Start of the latest complete lifecycle drain.
    pub(super) lifecycle_ns: Option<u64>,
    /// Start of the latest readable health read.
    pub(super) health_ns: Option<u64>,
    /// Latest ordered health qualification for display-only image bindings.
    pub(super) metadata_health_ns: Option<u64>,
    pub(super) metadata_health_proven: bool,
    /// Where exec coverage began (`None`: not reported, nothing predating
    /// a revalidation is eligible).
    pub(super) coverage_ns: Option<u64>,
    /// The incarnations the first scan pass started at or after
    /// `coverage_ns` revalidated (`None`: no such pass yet).
    pub(super) revalidated: Option<HashSet<CallerId>>,
    pub(super) ring_loss: u64,
    pub(super) malformed: u64,
    /// Latest instant at which lifecycle evidence may have been lost.
    pub(super) loss_ns: Option<u64>,
    /// The last two exec record instants per tgid.
    pub(super) exec_ns: HashMap<u32, ExecTimes>,
    pub(super) pending: VecDeque<Pending>,
    /// Rows that were decided without a program.
    pub(super) unanswered: UnansweredRows,
    /// Re-sight attempts still owed, as absolute row positions (see
    /// `popped`/`next_pos`): the pass cursor. Each pass pops from the
    /// front within its visit and query allowances and pushes
    /// unattempted work back, so a backlog past the allowances is
    /// attempted in queue order without ever scanning the pending
    /// rows. A row sits here exactly when its `resight_due` holds.
    pub(super) owed: VecDeque<u64>,
    /// A covered exit decision held past the holder pool this staging:
    /// the front row waits for its budgeted retry. Reset on every
    /// absorption and set on `Hold`; the receipt reports it beside
    /// the owed queue so the stop machine reads on for the retry.
    pub(super) decision_owed: bool,
    /// Absolute positions consumed from the front by decisions: row
    /// `pending[i]` sits at `popped + i`. Front-only pops keep every
    /// queued position stable without re-indexing.
    pub(super) popped: u64,
    /// The absolute position the next pushed row takes.
    pub(super) next_pos: u64,
    /// Batches absorbed for this domain (witness and lifecycle
    /// alike): attempts stamp it, and a row attempted in an earlier
    /// batch is stale once it reaches the front.
    pub(super) batch_seq: u64,
    /// Exec sequences seen per ticket.
    pub(super) cookies: HashMap<DomainCookie, BTreeMap<u64, ExecSeen>>,
    /// The image each incarnation is bound to in this domain.
    pub(super) callers: HashMap<CallerId, (DomainCookie, u64)>,
    /// Incarnations whose image already ended (a transition was emitted).
    pub(super) ended: HashSet<CallerId>,
}

/// One exec sequence of one ticket: who holds it, and its latest row.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct ExecSeen {
    pub(super) bound: Option<CallerId>,
    pub(super) last_t0_ns: u64,
    /// The tgid of the latest row for this exec sequence: liveness for
    /// pruning a gone process's cookie.
    pub(super) last_tgid: u32,
}

impl DomainState {
    pub(super) fn new(domain: NativeDomainId) -> Self {
        Self {
            domain,
            finished: false,
            lifecycle_ns: None,
            health_ns: None,
            metadata_health_ns: None,
            metadata_health_proven: false,
            coverage_ns: None,
            revalidated: None,
            ring_loss: 0,
            malformed: 0,
            loss_ns: None,
            exec_ns: HashMap::new(),
            pending: VecDeque::new(),
            unanswered: UnansweredRows::default(),
            owed: VecDeque::new(),
            decision_owed: false,
            popped: 0,
            next_pos: 0,
            batch_seq: 0,
            cookies: HashMap::new(),
            callers: HashMap::new(),
            ended: HashSet::new(),
        }
    }

    pub(super) fn note_loss(&mut self, at_ns: u64) {
        self.loss_ns = Some(self.loss_ns.map_or(at_ns, |was| was.max(at_ns)));
    }

    /// Both horizons started strictly after the row's read finished —
    /// and, for a re-sighted row, strictly after its query completed.
    /// The read-time threshold cannot prove that no exec slipped
    /// between the read and a later query, so the late sighting waits
    /// for its own horizons. An unstamped late sighting (tests only,
    /// unmodeled clock — a modeled clock failure retries instead of
    /// installing) falls back to the row's read.
    pub(super) fn horizons_cover(&self, pending: &Pending) -> bool {
        pending.read_ns.is_some_and(|read_ns| {
            // Only a late sighting carries its own completion
            // threshold; a read-time sighting is decided against
            // the row's read.
            let threshold = match pending.sighting.as_ref() {
                Some(sighting) if sighting.late => sighting
                    .sighted_ns
                    .map_or(read_ns, |sighted_ns| sighted_ns.max(read_ns)),
                _ => read_ns,
            };
            self.lifecycle_ns.is_some_and(|ns| ns > threshold)
                && self.health_ns.is_some_and(|ns| ns > threshold)
        })
    }

    /// The sighted incarnation predates exec coverage: it is eligible only
    /// through a revalidation (unknown coverage: never).
    pub(super) fn predates_coverage(&self, first_seen_ns: u64) -> bool {
        self.coverage_ns.is_none_or(|start| first_seen_ns < start)
    }

    /// Whether the process may have started another program between the two
    /// instants, or at one of them.
    fn exec_within(&self, tgid: u32, from_ns: u64, to_ns: u64) -> bool {
        self.exec_ns.get(&tgid).is_some_and(|execs| {
            // Of the starts before these two nothing is known but that they
            // were not later.
            let last = if execs.latest > to_ns {
                execs.before
            } else {
                Some(execs.latest)
            };
            last.is_some_and(|exec_ns| exec_ns >= from_ns)
        })
    }

    /// Whether the process may have started another program between its first
    /// sight and the call, or before a later look found its program unchanged.
    pub(super) fn exec_after_admission(&self, row: &WitnessRow, sighting: &Sighting) -> bool {
        let until = no_start_until(row.recorded_at_ns, sighting.unchanged_ns);
        self.exec_within(row.host_tgid, sighting.first_seen_ns, until)
    }

    /// How many starts of another program are recorded after the first call and
    /// after a look found the program unchanged, of the last two.
    pub(super) fn execs_after(&self, row: &WitnessRow, sighting: &Sighting) -> u64 {
        let until = no_start_until(row.recorded_at_ns, sighting.unchanged_ns);
        let Some(execs) = self.exec_ns.get(&row.host_tgid) else {
            return 0;
        };
        let known = [Some(execs.latest), execs.before];
        known.iter().flatten().filter(|at| **at > until).count() as u64
    }

    /// Whether a row recorded before its incarnation's admission may
    /// still bind (late binding): exec coverage already covered the
    /// row's instant, no exec of the tgid is recorded at or after it until a
    /// look found the program unchanged, and no lost lifecycle evidence is
    /// recorded at or after it, so no exec hides between the row and the
    /// admission. Unknown coverage fails closed.
    pub(super) fn late_window_clean(&self, row: &WitnessRow, unchanged_ns: Option<u64>) -> bool {
        let called_ns = row.recorded_at_ns;
        let until = no_start_until(called_ns, unchanged_ns);
        !self.predates_coverage(called_ns)
            && !self.exec_within(row.host_tgid, called_ns, until)
            && !self.loss_ns.is_some_and(|loss_ns| loss_ns >= called_ns)
    }

    /// The row waits for the revalidation pass: its incarnation predates a
    /// known coverage start and no qualifying pass has run.
    pub(super) fn awaits_revalidation(&self, pending: &Pending) -> bool {
        self.coverage_ns.is_some()
            && self.revalidated.is_none()
            && pending
                .sighting
                .as_ref()
                .is_some_and(|sighting| self.predates_coverage(sighting.first_seen_ns))
    }
}

/// When a process last started another program, and the time before that.
#[derive(Debug, Clone, Copy)]
pub(super) struct ExecTimes {
    pub(super) latest: u64,
    before: Option<u64>,
}

impl ExecTimes {
    pub(super) fn first(at_ns: u64) -> Self {
        Self {
            latest: at_ns,
            before: None,
        }
    }

    pub(super) fn note(&mut self, at_ns: u64) {
        let (latest, other) = (self.latest.max(at_ns), self.latest.min(at_ns));
        if other < latest {
            self.before = self.before.max(Some(other));
        }
        self.latest = latest;
    }
}

/// One publication's retired-caller release plan: callers vetoed
/// by a pending row plus cookie ownership by caller, scanned once
/// per publication by [`NativeBinder::plan_retired_release`].
pub(crate) struct BinderReleasePlan {
    pub(super) vetoed: HashSet<CallerId>,
    pub(super) owned: HashMap<CallerId, Vec<(usize, DomainCookie, u64)>>,
}

impl BinderReleasePlan {
    /// Whether the plan vetoes this caller's release: a pending row
    /// still needs its incarnation snapshot. Pure, so the fold loop
    /// consults it before building its per-fold indexes and only
    /// builds for a caller that will actually fold.
    pub(crate) fn vetoes(&self, id: CallerId) -> bool {
        self.vetoed.contains(&id)
    }

    /// Cookie sequences the plan would clear for this caller: the
    /// fold's per-caller member pacing counts them before folding.
    pub(crate) fn owned_len(&self, id: CallerId) -> usize {
        self.owned.get(&id).map_or(0, Vec::len)
    }
}
