//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/inventory/capture.rs

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachedEndpoint {
    pub id: EndpointId,
    pub object: AttachObjectId,
    /// CLOCK_MONOTONIC instant after the entry's post-attach checks.
    pub at_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndpointFailure {
    pub id: EndpointId,
    pub object: AttachObjectId,
    pub reason: String,
    /// A link was acquired and stays in custody until retirement.
    pub link_retained: bool,
}

/// The instant a BPF domain's lifecycle coverage began: stamped by the
/// facade on CLOCK_MONOTONIC only after `activate_roots` returned success,
/// so the exec tracepoint and the DISCOVERY reader were attached before it.
/// An exec at or after `start_ns` that the scope admits produces a
/// lifecycle record (or a ring-loss count); an exec before it left none.
/// Only the facade constructs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecCoverage {
    pub(super) domain: NativeDomainId,
    pub(super) start_ns: u64,
}

impl ExecCoverage {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(crate) fn start_ns(&self) -> u64 {
        self.start_ns
    }

    /// A scripted coverage start for binder tests (never a host read).
    #[cfg(test)]
    pub(crate) fn scripted(domain: NativeDomainId, start_ns: u64) -> Self {
        Self { domain, start_ns }
    }
}

/// One attach group the capture created (Multi): its kernel links and its
/// members never change; it is closed whole, at stop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachGroup {
    /// The group's serial in this capture (its links' identity).
    pub serial: u32,
    pub object: AttachObjectId,
    pub program: &'static str,
    /// Members whose sites the kernel holds, in delta order.
    pub members: Vec<EndpointId>,
    /// Kernel links the group holds (one, unless the kernel refused a site
    /// and the group was split around it).
    pub links: usize,
}

/// Keymeta Task 7 (spec §17.4, N4): one deferred info return — an
/// endpoint (Singles) or a return group (Multi) whose link met
/// EMFILE. The endpoint stays attached and `known`; the retry
/// re-attaches the return and publishes `INFO_KIND` once.
#[derive(Debug, Clone)]
pub(crate) enum InfoReturnPending {
    Singles(AttachEndpoint),
    Multi {
        object: AttachObjectId,
        sites: Vec<PendingReturnSite>,
        /// The entry group's serial: the retried return group
        /// carries it (the `ReturnGroup` variant distinguishes
        /// custody), so retried groups never share a serial.
        entry_serial: u32,
        /// Next site index to filter in `sites`: the filter resumes
        /// here, so an interrupted group never rescans its visited
        /// prefix nor copies its unvisited suffix. The storage stays
        /// across yields; only this cursor and `excluded` advance.
        validated: usize,
        /// The revocation epoch the prefix before `validated` was
        /// checked against: a newer epoch revalidates from the first
        /// site before publication, under the same visit allowance.
        validated_epoch: u64,
        /// Revoked site indexes (bit `i` = `sites[i]` revoked):
        /// irreversible, so a resumed filter never rechecks them.
        /// Covers the [`MULTI_LINK_MAX_SITES`] maximum (96 sites in
        /// two words); bits past `sites.len()` stay clear.
        excluded: [u64; 2],
        /// Survivors accumulated during credited filter visits, in
        /// site order: one push per visited surviving site, already
        /// charged. Cleared on an epoch change and rebuilt under
        /// the same allowance. Lets every yield and EMFILE requeue
        /// the original `sites` vector, cursor and mask with no
        /// post-filter scan or copy.
        staged: Vec<PendingReturnSite>,
        /// Attach points for `staged`, built alongside each push as
        /// (`file_offset`, `cookie`). Passed directly to the return
        /// group attach; never derived by a second scan.
        staged_points: Vec<(u64, u64)>,
    },
}

/// Whether Multi site `index` is excluded as revoked.
pub(super) fn multi_site_excluded(excluded: &[u64; 2], index: usize) -> bool {
    let (word, bit) = (index / 64, index % 64);
    word < excluded.len() && (excluded[word] & (1u64 << bit)) != 0
}

/// Mark Multi site `index` excluded as revoked.
pub(super) fn multi_site_exclude(excluded: &mut [u64; 2], index: usize) {
    let (word, bit) = (index / 64, index % 64);
    if let Some(slot) = excluded.get_mut(word) {
        *slot |= 1u64 << bit;
    }
}

/// One Multi return-group member awaiting its return link.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingReturnSite {
    pub endpoint: u32,
    pub file_offset: u64,
    pub cookie: u64,
    pub kind: u8,
}

/// Keymeta Task 7 ring cross-check (spec §17.4): the INFO drain
/// compares produced vs consumed per quantum, never a silent drop.
/// The difference is derived backlog (produced minus consumed):
/// provisional mid-run — submitted-but-undrained records read as
/// backlog until the next quantum drains them — and reported, never
/// certified, at the terminal cut (exact loss needs producer
/// quiescence, unproven under D3). A regressing read retains the
/// whole prior triple. Reserve failures (a full ring) never reach
/// this counter — no submit, no produced bump — and land in the
/// session's shared ring-loss counter instead, beside DISCOVERY losses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct InfoRingAccounting {
    pub produced: u64,
    pub consumed: u64,
    pub loss: u64,
}

impl InfoRingAccounting {
    pub(crate) fn note_info_quantum(&mut self, produced_now: u64, consumed_now: u64) {
        if produced_now < self.produced || consumed_now < self.consumed {
            return;
        }
        self.produced = produced_now;
        self.consumed = consumed_now;
        self.loss = produced_now.saturating_sub(consumed_now);
    }
}

/// What one `extend` did. Every endpoint of the delta lands in exactly one
/// of `attached`, `failed`, `known`, or `deferred`.
#[derive(Debug, Default)]
pub(crate) struct ExtendReceipt {
    /// This extend activated the object (DISCOVERY reader and roots).
    pub activated_roots: bool,
    /// Set exactly when `activated_roots`: where exec coverage began.
    pub exec_coverage: Option<ExecCoverage>,
    pub attached: Vec<AttachedEndpoint>,
    pub failed: Vec<EndpointFailure>,
    /// Already handled by this capture: nothing was done.
    pub known: Vec<EndpointId>,
    /// Not attempted (window spent, descriptors exhausted, custody lost,
    /// or the extend refused). Resubmit it in any order relative to newer
    /// deltas; a published-but-unattached entry retries its attach only.
    pub deferred: TargetDelta,
    /// An attach hit EMFILE: the window stopped there and the rest was
    /// deferred, nothing failed.
    pub fd_exhausted: bool,
    /// Keymeta Task 7 (spec §17.4, N4): info returns (Singles) or
    /// info return groups (Multi) that met EMFILE this extend. The
    /// endpoints stay attached (their usage entries still record);
    /// the returns retry from the private pending list.
    pub info_return_deferred: u64,
    /// Keymeta Task 7 (spec §17.4): info endpoints this extend
    /// downgraded to usage-only because the uretprobe-vs-seccomp
    /// admission refused (per endpoint; a dropped Multi group
    /// counts its sites). The entries still link and record; no
    /// return links and no `INFO_KIND` publish happens for them.
    pub info_return_refused_hazard: u64,
    /// Keymeta Task 7 (spec §17.4): endpoints whose INFO kind this
    /// extend revoked (a later pass proved their names aliased).
    /// Fresh copies downgraded to usage-only, pendings purged and
    /// (FULL only) the INFO_KIND cell cleared.
    pub info_revoked: u64,
    /// Keymeta Task 7 (spec §17.4): revoked endpoints whose INFO_KIND
    /// write failed this extend. Each retries on the next extend;
    /// usage attaches proceed regardless.
    pub info_revoke_failed: u64,
    /// Info endpoints this extend downgraded to usage-only because
    /// the INFO lane itself never started (its programs refused to
    /// load, or its ring refused to open). The entries still link
    /// and record; no return links and no `INFO_KIND` publish
    /// happens for them.
    pub info_lane_unavailable: u64,
    /// The INFO lane's start failure, carried by the first receipt
    /// after it became known (later receipts keep counting
    /// downgrades without repeating the cause).
    pub info_lane_reason: Option<String>,
    /// Multi: leaf links a halted group attach (EMFILE, or a kernel
    /// refusing uprobe-multi) had already created and then closed before
    /// they reached custody. Their members are deferred or failed with
    /// the rest of the group; while live, those leaves could only fire
    /// for published, in-scope entries.
    pub halt_closed_links: usize,
    /// Why nothing was attempted, when the whole extend refused.
    pub refused: Option<String>,
    pub custody: Option<ScopeCustody>,
    /// Attach cost: total and worst single-attach wall time (one entry
    /// under Singles, one group under Multi).
    pub attach_ns_total: u64,
    pub attach_ns_max: u64,
    /// The attach groups this extend created (Multi; empty under Singles).
    pub groups: Vec<AttachGroup>,
}

/// A positive physical-use witness that passed validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WitnessRow {
    pub domain: NativeDomainId,
    /// Raw ticket and exec sequence: read through `cookie()` (domain
    /// tagged) and `exec_id()`, never as a bare number.
    pub(super) image: ImageIdentity,
    pub object: AttachObjectId,
    pub endpoint: EndpointId,
    pub host_tgid: u32,
    /// First association instant (CLOCK_MONOTONIC), not first-ever call.
    pub recorded_at_ns: u64,
    /// The row's entry count at first sight (saturated): the baseline its
    /// refresh advances from. A lower bound while producers run.
    pub entry_count: u64,
}

impl WitnessRow {
    /// The row's caller ticket, tagged with its domain.
    pub(crate) fn cookie(&self) -> DomainCookie {
        DomainCookie::new(self.domain, self.image.task_cookie)
    }

    /// The image's exec sequence under `cookie()`: comparable only
    /// between rows whose cookies are equal.
    pub(crate) fn exec_id(&self) -> u64 {
        self.image.exec_id
    }

    /// A scripted row for binder tests (never a host read): first seen
    /// with a count of one, like a fresh BPF insert.
    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        cookie: u64,
        exec_id: u64,
        object: AttachObjectId,
        endpoint: EndpointId,
        host_tgid: u32,
        recorded_at_ns: u64,
    ) -> Self {
        Self {
            domain,
            image: ImageIdentity {
                task_cookie: cookie,
                exec_id,
            },
            object,
            endpoint,
            host_tgid,
            recorded_at_ns,
            entry_count: 1,
        }
    }
}

/// A row that failed validation: integrity evidence, never dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WitnessIntegrity {
    pub key: CallerObjectKey,
    pub value: Option<CallerObjectUse>,
    pub reason: String,
}

/// One refreshed entry count: a witnessed row's image and object with the
/// saturated count the refresh re-read for it, above every earlier read.
/// A lower bound while producers run; the terminal read after stop is the
/// final word. Joins its witness row on (`image`, `object`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallerCountUpdate {
    pub image: ImageIdentity,
    pub object: AttachObjectId,
    pub count: u64,
}

/// The health counters a witness batch carries (sums over CPUs).
#[derive(Debug, Clone, Default)]
pub(crate) struct CaptureHealth {
    pub caller_evidence: Option<[u64; 4]>,
    pub caller_control: Option<ImageIdentityControl>,
    pub usage_evidence: Option<[u64; 3]>,
    pub evidence: Option<[u64; 9]>,
    pub discovery_counters: Option<[u64; 5]>,
    pub owner: Option<ThreadOwnerControl>,
    pub failures: Vec<String>,
    pub malformed_discovery: u64,
    pub pin_check_failures: u64,
}

impl CaptureHealth {
    pub(super) fn from_snapshot(snapshot: InventoryHealthSnapshot, state: &InventoryState) -> Self {
        Self::from_parts(
            snapshot,
            state.malformed_discovery(),
            state.pin_check_failures(),
        )
    }

    pub(super) fn from_parts(
        snapshot: InventoryHealthSnapshot,
        malformed_discovery: u64,
        pin_check_failures: u64,
    ) -> Self {
        Self {
            caller_evidence: snapshot.caller_evidence,
            caller_control: snapshot.caller_control,
            usage_evidence: snapshot.usage_evidence,
            evidence: snapshot.evidence,
            discovery_counters: snapshot.discovery_counters,
            owner: snapshot.owner,
            failures: snapshot.failures,
            malformed_discovery,
            pin_check_failures,
        }
    }

    /// The counters whose increase makes "no use" unprovable (plan §3.4),
    /// including every silent-drop path: a poisoned OWNER_CTL makes
    /// `scope_auth` refuse every entry, owner admission/reclamation
    /// failures drop entries, and an ABI layout refusal counts only in
    /// EVIDENCE.
    pub(super) fn watch_counters(&self) -> Option<WatchCounters> {
        let control = self.caller_control?;
        let owner = self.owner?;
        Some(WatchCounters {
            caller_evidence: self.caller_evidence?,
            usage_evidence: self.usage_evidence?,
            identity: [
                control.unavailable,
                control.create_failures,
                control.retry_exhausted,
            ],
            evidence: self.evidence?,
            owner_poisoned: owner.poison != 0,
            owner_failures: [owner.admission_failures, owner.reclamation_failures],
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct WatchCounters {
    pub(super) caller_evidence: [u64; 4],
    pub(super) usage_evidence: [u64; 3],
    pub(super) identity: [u64; 3],
    pub(super) evidence: [u64; 9],
    pub(super) owner_poisoned: bool,
    pub(super) owner_failures: [u64; 2],
}

/// One health assessment: a rise (reported once) and whether this pass's
/// health is proven at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct HealthAssessment {
    pub(super) regression: Option<String>,
    pub(super) unproven: Option<String>,
}

/// Which producers a batch was read under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CapturePhase {
    /// Loaded, no producer attached yet.
    Prepared,
    Active,
    /// Stopping: producers are being or have been detached.
    Retiring,
    Retired,
}

/// System-scope lifecycle evidence that was lost: `at_ns` is the earliest
/// instant the loss can date from — the last readable health read before
/// a ring-loss rise, or the last proven drain before an undecodable or
/// malformed record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LifecycleLoss {
    pub at_ns: u64,
    pub reason: String,
}

/// One bounded witness read plus a health snapshot.
#[derive(Debug)]
pub(crate) struct WitnessBatch {
    pub domain: NativeDomainId,
    pub phase: CapturePhase,
    pub rows: Vec<WitnessRow>,
    pub integrity: Vec<WitnessIntegrity>,
    /// Integrity rows reported over the capture so far.
    pub integrity_total: u64,
    pub visited: usize,
    /// This read reached the end of a CALLER_USE sweep: every row present
    /// when that sweep began has been reported.
    pub sweep_completed: bool,
    pub sweeps_completed: u64,
    pub row_bound_reached: bool,
    pub deadline_reached: bool,
    pub read_failures: Vec<String>,
    /// Distinct rows past the seen-set bound (counted, never reported).
    pub unrecorded_rows: u64,
    /// `sweep_completed`, but that sweep skipped rows (a lookup failure or
    /// the seen-set bound): it completed with gaps.
    pub sweep_gaps: bool,
    /// Witnessed rows whose entry count advanced since the last read, with
    /// the re-read saturated count. Lower bounds while producers run; the
    /// terminal read after stop carries the final ones. A row whose count
    /// never advanced past its first sight appears only on its witness
    /// row's `entry_count`, never here.
    pub counts: Vec<CallerCountUpdate>,
    /// This read completed a count-refresh sweep: every witnessed row was
    /// re-read (or skipped with `refresh_sweep_gaps`) since the sweep
    /// began.
    pub refresh_sweep_completed: bool,
    /// `refresh_sweep_completed`, but that sweep skipped a tracked row (a
    /// lookup failure): that row's count is stale, and the next sweep
    /// retries it.
    pub refresh_sweep_gaps: bool,
    /// The refresh quantum hit the window deadline before completing
    /// its sweep (F1): tracked rows went unvisited this pass, so
    /// their counts may be stale. The witness and refresh share the
    /// window's deadline and the witness runs first, so a witness
    /// scan that consumes the window starves the refresh with no
    /// failures or gaps. Discovery treats a starved refresh as
    /// count-refresh loss (lossy, never quiet).
    pub refresh_deadline_reached: bool,
    pub refresh_sweeps_completed: u64,
    /// The userspace seen-set size: distinct CALLER_USE rows this capture
    /// has reported (bounded by `pair_limit`). Not the kernel map's
    /// occupancy, which a hash map does not expose without a full walk.
    pub seen_rows: usize,
    pub pair_limit: usize,
    pub health: CaptureHealth,
    /// A watch-relevant counter rose since the previous readable health
    /// read (at `health_baseline_ns`): every watched no-use edge demotes.
    /// Reported once per rise.
    pub health_regression: Option<String>,
    /// Health could not be proven this read (unreadable cells, or a
    /// poisoned OWNER_CTL): no edge may start or continue a watch from
    /// this batch. Not sticky and not a regression.
    pub health_unproven: Option<String>,
    /// The previous readable health read (CLOCK_MONOTONIC): the earliest
    /// instant a reported rise can have happened.
    pub health_baseline_ns: u64,
    /// This read's health instant (taken before the read): where a rise
    /// was detected, and — when health is proven, nothing rose, and
    /// custody holds — the latest proven-clean instant.
    pub health_read_ns: u64,
    /// CLOCK_MONOTONIC before this read's witness-row quantum. Every
    /// initial count was looked up at or after this batch PRE bound;
    /// it is not an exact per-pair lookup timestamp. `u64::MAX` means the
    /// clock failed; `0` means no row read was attempted.
    pub rows_anchor_ns: u64,
    /// CLOCK_MONOTONIC after this read's rows were read: every row here was
    /// inserted before it (`u64::MAX` when the clock read failed, `0`
    /// when nothing was read). Stamped after the count refresh too, so it
    /// also bounds every count here.
    pub rows_read_ns: u64,
    /// CLOCK_MONOTONIC before this read's count-refresh quantum. Every
    /// refreshed count was looked up at or after this batch PRE bound;
    /// it anchors base reads, never observations. `rows_read_ns` is the
    /// common POST bound for observations. `u64::MAX` means the clock
    /// failed; `0` means no refresh was attempted.
    pub counts_read_ns: u64,
    /// Held objects whose retained pin no longer matches (modified in
    /// place) or could not be rechecked, first reported in this batch:
    /// their modules' coverage is unknown from now on.
    pub changed_objects: Vec<AttachObjectId>,
    /// What this read could not give to a proven file.
    pub files: UnprovenFiles,
    /// Scope custody after this read.
    pub custody: ScopeCustody,
    /// PID scope: the last custody poll that proved the pidfd and leader
    /// live (`None` for the machine). A read is clean no later than this,
    /// whatever its `health_read_ns`.
    pub custody_proven_ns: Option<u64>,
    /// The start of the last discovery quantum proven to drain the
    /// lifecycle ring before this read (the book's creation before any
    /// drain): every lifecycle record reserved before it was dequeued, so
    /// any lifecycle loss found later dates at or after it. A read is
    /// clean no later than this (C5.2 closure I-1).
    pub lifecycle_proven_ns: u64,
    /// System scope: the earliest-dated lifecycle loss (DISCOVERY ring loss, a
    /// malformed record, a failed discovery quantum), sticky on every
    /// later batch. A lost exec or exit record may belong to any watched
    /// caller. PID scope reports the same loss as unproven custody.
    pub lifecycle_loss: Option<LifecycleLoss>,
    /// Read after stop began, after a failure, or with unproven health:
    /// never a settled terminal read (FD closure is not a
    /// callback-quiescence protocol, and unproven health proves nothing).
    pub unsettled: bool,
}

/// Whether one `WitnessBatch.read_failures` entry is a count-refresh
/// failure (not a witness failure): the refresh stamps every transport
/// error it hits with [`super::callers::REFRESH_FAILURE_PREFIX`].
pub(crate) fn is_refresh_failure(failure: &str) -> bool {
    failure.starts_with(super::super::callers::REFRESH_FAILURE_PREFIX)
}

/// What one `query_cookie` learned about a pinned process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CookieQuery {
    /// The process's leader holds this ticket; the pidfd was live before
    /// and after the lookup.
    Cookie(DomainCookie),
    /// No ticket in this domain: it never entered an instrumented endpoint
    /// here, or a nonleader exec replaced the leader that held one.
    NoCookie,
    /// The pinned process exited before or during the query.
    Exited,
    Unavailable(String),
}

/// Keymeta Task 7 (spec §17.4): one bounded INFO quantum, in
/// dequeue order — raw 176-byte records (decoded at staging) plus
/// the produced-vs-consumed cross-check snapshot.
#[derive(Debug, Clone)]
pub(crate) struct InfoBatch {
    /// The BPF domain these records came from, tagged by the facade
    /// that drained them (never by a caller).
    pub domain: NativeDomainId,
    pub records: Vec<[u8; 176]>,
    /// Malformed frames that ended this quantum (exact evidence).
    pub malformed: u64,
    /// Submitted INFO records over the capture so far (kernel half).
    pub produced: u64,
    /// Consumed INFO records over the capture so far (userspace half).
    pub consumed: u64,
    /// Derived backlog (produced minus consumed): provisional
    /// mid-run, reported at the terminal cut — never certified loss
    /// (exact loss needs producer quiescence, unproven under D3).
    pub loss: u64,
    /// True only for the session's terminal cut: the last quantum
    /// before the domain finishes, carrying the retirement outcome.
    /// Only a terminal batch reports its backlog cut; provisional
    /// mid-run readings stay in the batch (submitted-but-undrained
    /// backlog reads as loss until the next quantum drains it).
    pub terminal: bool,
    /// A dequeue failure stopped the quantum (a ring-read error, a
    /// refused bound): the cause, distinct from the malformed count.
    pub failure: Option<String>,
    /// Keymeta Task 7 evidence deltas (spec §17.4): INFO_EVIDENCE
    /// cells observed since the last quantum — insert failures,
    /// unmatched returns, nested overwrites, stash mismatches,
    /// INFO ring losses and abandoned in-flight calls — indexed by
    /// the INFO_EVIDENCE_* consts. Zeros for P0.
    pub evidence_delta: [u64; 6],
    /// The INFO_EVIDENCE read failed this quantum (FULL only): the
    /// cause. Counts are not updated on a failed read, so a later
    /// success reports the full delta since the last success.
    pub evidence_error: Option<String>,
    /// True when this quantum drained the ring to empty: no record
    /// bound, no deadline and no dequeue failure stopped it. Only a
    /// complete terminal quantum reports its backlog cut; anything
    /// else reports incomplete.
    pub complete: bool,
    /// The produced counter read succeeded this quantum. False for
    /// P0 (no reader) and for failed map reads.
    pub produced_fresh: bool,
    /// The produced counter read failed this quantum (FULL only):
    /// the cause. The triple retains its prior values.
    pub produced_error: Option<String>,
    /// Retirement had settled when the session cut this terminal
    /// batch. Only the session sets this, only on terminal batches.
    pub retired: bool,
}

impl InfoBatch {
    pub(crate) fn empty(domain: NativeDomainId) -> Self {
        Self {
            domain,
            records: Vec::new(),
            malformed: 0,
            produced: 0,
            consumed: 0,
            loss: 0,
            terminal: false,
            failure: None,
            evidence_delta: [0; 6],
            evidence_error: None,
            complete: true,
            produced_fresh: false,
            produced_error: None,
            retired: false,
        }
    }
}

/// One bounded quantum of lifecycle records, in dequeue order.
pub(crate) struct DiscoveryBatch {
    /// The BPF domain these records came from, tagged by the facade that
    /// drained them (never by a caller).
    pub domain: NativeDomainId,
    /// CLOCK_MONOTONIC before the first dequeue (`u64::MAX` when the clock
    /// read failed): a complete drain covers reads finished before it.
    pub started_ns: u64,
    /// CLOCK_MONOTONIC after the last dequeue: where a failure is dated.
    pub finished_ns: u64,
    pub records: Vec<DiscoveryRecord>,
    pub record_bound_reached: bool,
    pub deadline_reached: bool,
    /// A malformed or unreadable record stopped the quantum. Under PID
    /// scope it makes custody unproven (a lifecycle record was lost).
    pub failure: Option<String>,
    /// The drain stopped at an empty read while the ring still held
    /// unconsumed bytes (`consumer != producer`): a reserved-but-uncommitted
    /// head can hide records committed behind it, so this quantum is not a
    /// complete drain even though no bound, deadline, or failure stopped it.
    pub head_pending: bool,
    /// The drain's high-water: the maximum producer-minus-consumer fill
    /// sampled before each dequeue. `None` when no reader existed (an
    /// empty or scripted batch). Timings telemetry only, never schema.
    pub drain_high_water_bytes: Option<u64>,
}

impl DiscoveryBatch {
    pub(super) fn empty(domain: NativeDomainId) -> Self {
        let now = monotonic_ns();
        Self {
            domain,
            started_ns: now,
            finished_ns: now,
            records: Vec::new(),
            record_bound_reached: false,
            deadline_reached: false,
            failure: None,
            head_pending: false,
            drain_high_water_bytes: None,
        }
    }

    /// A scripted complete drain of `domain` at `at_ns` (binder tests).
    #[cfg(test)]
    pub(crate) fn scripted(
        domain: NativeDomainId,
        records: Vec<DiscoveryRecord>,
        at_ns: u64,
    ) -> Self {
        Self {
            started_ns: at_ns,
            finished_ns: at_ns,
            records,
            ..Self::empty(domain)
        }
    }

    /// Every record the ring held when the drain stopped was dequeued: no
    /// bound, deadline, failure, or busy head ended the quantum.
    pub(crate) fn drained(&self) -> bool {
        !self.record_bound_reached
            && !self.deadline_reached
            && self.failure.is_none()
            && !self.head_pending
    }
}

impl fmt::Debug for DiscoveryBatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryBatch")
            .field("records", &self.records.len())
            .field("record_bound_reached", &self.record_bound_reached)
            .field("deadline_reached", &self.deadline_reached)
            .field("failure", &self.failure)
            .field("head_pending", &self.head_pending)
            .finish()
    }
}

/// What retirement closed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CleanupSummary {
    pub attempted: usize,
    pub closed: usize,
    pub failures: Vec<String>,
    /// Links that stay owned (quarantined or failed to close).
    pub retained_links: usize,
    /// Keymeta Task 7 (spec §17.4): the INFO scrub did not prove
    /// an empty stash and live sets (retained links refused it).
    /// Explicitly unproven, never silently dirty.
    pub info_teardown_unproven: bool,
    /// Keymeta Task 7 (spec §17.4): the scrub phase's last concrete
    /// failure, if it transferred unproven.
    pub info_scrub_error: Option<String>,
}
