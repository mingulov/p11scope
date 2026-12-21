//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

mod access;
mod test_poses;
mod test_readings;

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

/// Injectable journal bounds. [`JournalLimits::policy`] is the H8 proposal:
/// 4,096 open plus completed-unsettled calls, 16,448 capture-lifetime
/// thread floors, 1,024 refused begins awaiting a bound, 8,192 domain keys,
/// 16,448 image birth sightings. Marker admissions (16,384) arrive with the
/// native marker experiment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalLimits {
    pub(crate) open_calls: usize,
    pub(crate) thread_floors: usize,
    pub(crate) refused_begins: usize,
    pub(crate) domain_keys: usize,
    pub(crate) image_sightings: usize,
}

impl JournalLimits {
    pub(crate) const fn policy() -> Self {
        Self {
            // One claim per staged slot: open H8 calls share the
            // MAX_UNSETTLED_STAGED ticket space (H9 §89), so the
            // journal holds what the staging ledger admits (raised
            // 1,024 to 4,096 with it; refused_begins is a separate
            // population and stays).
            open_calls: 4_096,
            thread_floors: 16_448,
            refused_begins: 1_024,
            // One domain key per occupant plus headroom: the room's
            // 4,096 begins plus held associations exceed 4,096
            // (raised to 8,192 with MAX_UNSETTLED_STAGED).
            domain_keys: 8_192,
            image_sightings: 16_448,
        }
    }
}

/// Unsettled payloads across the whole capture (H9 §89): at most
/// 4,096 open H8 calls, staged H9 payloads and prospective key
/// associations share one logical ticket space. The H9 staging
/// bound mirrors this ceiling; the [`StagingLedger`] enforces it
/// across all feeds. Raised 1,024 to 4,096 (measured: sustained
/// 10k/s holds ~3,080 unsettled at ~300 ms seal delay; the 1,024
/// table closed quanta early and fragmented flow; raises never
/// lower a limit, OD29).
pub(crate) const MAX_UNSETTLED_STAGED: usize = 4_096;

// ---------------------------------------------------------------------------
// Sealed primitives: only the adapter mints these
// ---------------------------------------------------------------------------

/// One checked immutable consumption ordinal in reservation-consumption
/// order over the retained drain. Minted only by collection; the only path
/// to a production [`RefCut`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ConsumptionOrdinal(pub(super) u64);

impl ConsumptionOrdinal {
    /// Test-only ordinal mint: cache-key twins need distinct
    /// frontiers without collecting quanta.
    #[cfg(test)]
    pub(crate) fn for_test(value: u64) -> Self {
        Self(value)
    }

    pub(in crate::semantics_objects) fn cut(self) -> u64 {
        self.0
    }
}

/// One checked nonrecycled call ticket from the reservation owner. Minted
/// only by the adapter; the only path to a production [`CallKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct JournalTicket(pub(super) u64);

impl JournalTicket {
    pub(in crate::semantics_objects) fn key(self) -> u64 {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Sealed domain identity: only actual H3 admission proves these
// ---------------------------------------------------------------------------

/// One journal-tracked incarnation key: the native domain tag, the H3-bound
/// caller, the exact image (task cookie plus exec id), the H3 router,
/// and the journal-minted incarnation. Keys are never removed until
/// the adapter drops, so a refused or ended incarnation is never
/// silently reborn under the same key; instead, a dead void-fenced
/// binding mints the next incarnation (same binding, fresh state and
/// model domain) for post-void re-entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::semantics_objects) struct JournalDomainKey {
    pub(super) domain_tag: u64,
    pub(super) caller: u32,
    pub(super) cookie: u64,
    pub(super) exec: u64,
    pub(super) router: u64,
    pub(super) incarnation: u32,
}

impl JournalDomainKey {
    /// The key's image (task cookie plus exec id).
    pub(in crate::semantics_objects) fn image(&self) -> (u64, u64) {
        (self.cookie, self.exec)
    }

    /// Whether two keys name the same admission binding (same domain,
    /// caller, image and router), whatever their incarnations.
    pub(in crate::semantics_objects) fn same_binding(&self, other: &Self) -> bool {
        self.domain_tag == other.domain_tag
            && self.caller == other.caller
            && self.cookie == other.cookie
            && self.exec == other.exec
            && self.router == other.router
    }
}

/// Resolution of one (image, router, caller) triple to its domain
/// tag (fix3 B2): the mint's O(1) reverse index over the
/// append-only `image_keys` history. `Ambiguous` sticks: history
/// never shrinks, so two tags under one triple stay two forever —
/// exactly what the former full scan computed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DomainTagResolution {
    Unique(u64),
    Ambiguous,
}

/// The first entry of an ordered map past `after` (`None` starts at the
/// first): the resumable cursor read every recovery phase shares.
pub(super) fn next_after<K: Ord + Copy, V>(
    map: &BTreeMap<K, V>,
    after: Option<K>,
) -> Option<(K, &V)> {
    match after {
        None => map.iter().next(),
        Some(last) => map
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .map(|(key, value)| (*key, value))
}

/// The first member of an ordered set past `after`.
pub(super) fn next_member_after<K: Ord + Copy>(set: &BTreeSet<K>, after: Option<K>) -> Option<K> {
    match after {
        None => set.iter().next(),
        Some(last) => set
            .range((std::ops::Bound::Excluded(last), std::ops::Bound::Unbounded))
            .next(),
    }
    .copied()
}

/// Production domain proof: a key plus the adapter-tracked initialization
/// era, built only from actual H3 admission evidence. The only path to a
/// production [`ObjectDomain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct JournalDomainProof {
    pub(super) key: JournalDomainKey,
    pub(super) era: u64,
}

impl JournalDomainProof {
    /// The proof key's bound image (B2: the unattributed row's image).
    pub(in crate::semantics_objects) fn key_image(&self) -> (u64, u64) {
        (self.key.cookie, self.key.exec)
    }
}

/// One admitted call's journal-attribution shape: the exact overlap
/// between H3's admitted facts and a staged BEGIN's wire scalars (plus
/// the image both sides bind). Original Event duration reconstructs
/// the exact retained START timestamp; physical thread and attested slot
/// distinguish same-shaped invocations. Return time stays claim-side
/// until checked against an END and advanced into its physical fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CallFingerprint {
    pub(crate) image: (u64, u64),
    pub(crate) function: u32,
    pub(crate) pid_tgid: u64,
    pub(crate) entry_ns: u64,
    pub(crate) slot: u32,
    pub(crate) session: u64,
    pub(crate) mechanism: u64,
    pub(crate) capture: u32,
    pub(crate) slot_id: u64,
    pub(crate) flags: u64,
    pub(crate) user_type: u32,
}

pub(super) fn fingerprint_matches_event(
    fingerprint: &CallFingerprint,
    event: &p11scope_ebpf_common::Event,
) -> bool {
    fingerprint.image == (event.image.task_cookie, event.image.exec_id)
        && fingerprint.pid_tgid == event.pid_tgid
        && event.duration_ns != 0
        && Some(fingerprint.entry_ns) == event.ts_ns.checked_sub(event.duration_ns)
        && fingerprint.slot == event.slot
        && fingerprint.session == event.session
        && fingerprint.mechanism == event.mechanism
        && fingerprint.capture == event.capture
        && fingerprint.slot_id == event.slot_id
        && fingerprint.flags == event.flags
        && fingerprint.user_type == event.user_type
}

impl CallFingerprint {
    /// The entry-invariant part: the words a staged BEGIN already holds
    /// exactly as the H0 return reports them.
    pub(crate) fn identity(&self) -> CallIdentity {
        CallIdentity {
            image: self.image,
            function: self.function,
            pid_tgid: self.pid_tgid,
            entry_ns: self.entry_ns,
            slot: self.slot,
            slot_id: self.slot_id,
            flags: self.flags,
            user_type: self.user_type,
        }
    }
}

/// One invocation's entry-invariant identity: image, function, physical
/// thread, exact entry time, attested slot and the slot-id/flags/user-type
/// words that the return path never rewrites. Physical thread plus entry
/// time make it unique per invocation, so it keys the claim store. The
/// return-enriched words (session, mechanism, capture) are NOT part of
/// it: a BEGIN carries their entry-time values while the claim carries
/// the returned ones, and the two are checked against each other by the
/// producer's rewrite rules (`returned_words_agree`), never by equality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct CallIdentity {
    pub(super) image: (u64, u64),
    pub(super) function: u32,
    pub(super) pid_tgid: u64,
    pub(super) entry_ns: u64,
    pub(super) slot: u32,
    pub(super) slot_id: u64,
    pub(super) flags: u64,
    pub(super) user_type: u32,
}

pub(crate) struct JournalAdapter {
    /// The current seal attempt's wait cause (internal; never authority
    /// and never user-visible text). Reset at every seal attempt.
    pub(super) seal_wait: std::cell::Cell<SealWait>,
    /// Whether the current seal attempt's decided wait could only be
    /// grounded by a future terminal, from the same paid scan that
    /// decided it (internal; never authority). Reset with `seal_wait`.
    pub(super) seal_awaits_terminal: std::cell::Cell<bool>,
    /// The lowest begin ordinal of the current attempt's unbound
    /// barrier rows when every one of them is still in flight at the
    /// cut, from the same paid scan (internal; never authority).
    /// Reset with `seal_wait`.
    pub(super) seal_unbound_in_flight: std::cell::Cell<Option<u64>>,
    /// The frontier of the last frame an in-flight unbound barrier let
    /// advance as future input. A barrier row at or below it already
    /// had its one grace frame: if it still bars a later frame, its
    /// return never came and the frame retries toward the void shed.
    pub(super) unbound_grace_through: std::cell::Cell<u64>,
    pub(super) limits: JournalLimits,
    pub(super) consumed_through: u64,
    pub(super) stream_boundary: Option<crate::events::EventsConsumptionCut>,
    pub(super) stream_broken: bool,
    /// A pending watchdog scoped break (stuck session only), recorded
    /// by the re-arm after it discarded the stuck feeds. The next Idle
    /// collect consumes it with a scoped void; a stream break
    /// subsumes it. At most one pends: the Idle collect consumes any
    /// pending break before ingesting the next quantum.
    pub(super) scoped_break: Option<ScopedWatchdogBreak>,
    /// A scoped void in progress (sliced recovery): the Idle void
    /// resumes it across ticks until done. A stream break aborts it
    /// (the stream void subsumes the partial work); a new scoped
    /// break unions into the pending slot for the next void.
    pub(super) scoped_recovery: Option<ScopedRecovery>,
    /// Deferred adapter rejections (audit voids and scopes, unlocalized
    /// raw refusals, stops, seal-time dooms), in decision order: queued
    /// plans, the active cursor, and finished results awaiting the
    /// frame (or raw disposal) that holds their failure. Their O(1)
    /// refusals published when they were decided; the per-row work
    /// runs through the caller's budget, never inside the deciding call.
    pub(super) rejection_queue: VecDeque<RejectionPlan>,
    pub(super) rejection_active: Option<(u64, bool, ScopedRecovery)>,
    pub(super) rejection_done: Vec<CompletedRejection>,
    pub(super) rejection_seq: u64,
    /// The latest unlocalized raw disposal's rejection ticket, taken by
    /// the negative audit frame that carries its failure.
    pub(super) raw_rejection: Option<u64>,
    /// Open entries carrying an S1-only subject: the bulk negative visits
    /// exactly these, never the whole open table.
    pub(super) s1only_open: BTreeSet<JournalNativeKey>,
    /// Test-only count of journal leaves (entries, refused begins, keys,
    /// claims) recovery and rejection work visited, independent of the
    /// credit it debited.
    #[cfg(test)]
    pub(super) test_leaf_visits: std::cell::Cell<usize>,
    /// Test-only count of terminal-input checks. Each check re-examines
    /// staging (a full open/refused scan when the barrier is clear), so
    /// settlement must skip it for an already-decided wait.
    #[cfg(test)]
    pub(super) awaits_terminal_checks: std::cell::Cell<usize>,
    /// Test-only count of staging rows examined by seal barrier checks.
    /// Each examined open/refused row costs one budget unit in the
    /// bounded scan, so a populated table must yield across polls
    /// instead of reading every row synchronously before charging.
    #[cfg(test)]
    pub(super) barrier_row_visits: std::cell::Cell<usize>,
    /// Test-only count of paid production-seal scan units: every row,
    /// identity and prepaid decision unit the scan debits. A one-unit
    /// poll that yields must advance this by exactly one. Never
    /// authority.
    #[cfg(test)]
    pub(super) seal_scan_units: std::cell::Cell<usize>,
    /// Test-only count of rows a decided seal's application visited
    /// after its prepay (taint drains, live-set builds, conversion and
    /// pruning passes), to prove the prepay covers them. Never
    /// authority.
    #[cfg(test)]
    pub(super) seal_apply_visits: std::cell::Cell<usize>,
    /// Test-only cumulative paid units through adapter recovery slices
    /// (voids, deferred rejections, taint drains), harvested from each
    /// slice's credit after it runs. Every journal leaf, model row,
    /// claim-probe deposit unit, doom decision and empty-table probe
    /// counts; the leaf and retire visitors name strict subsets. A
    /// budget-1 Idle poll with void work outstanding must advance this
    /// by exactly one, so a void stall fails at its poll. Never authority.
    #[cfg(test)]
    pub(super) test_recovery_units: std::cell::Cell<usize>,
    /// Test-only Births-path journal visit meter: rows examined
    /// by journal-map iterations (keys, image buckets, taints,
    /// retained rows) the Births pass reaches (reseed bootstrap
    /// clears, reoffer mint probes, void-scoped clears). Short
    /// circuits bump the length (an upper bound). Never authority;
    /// production builds compile it out.
    #[cfg(test)]
    test_births_visits: std::cell::Cell<usize>,
    /// The inline allowance a deciding call may spend on its own
    /// rejection (at most one credit; a budgeted caller lowers it to
    /// what its service budget has left) and what the last deciding
    /// calls spent, so that caller can charge it.
    pub(super) inline_credit: usize,
    pub(super) inline_spent: usize,
    /// A barrier scan in progress (watchdog park check): resumes
    /// across ticks until it finds a barrier or clears.
    pub(super) barrier_scan: Option<BarrierScan>,
    /// Diagnostic-only break source counts (Task 0): breaks recorded
    /// through the dispose arm vs the ingest arm. Saturating;
    /// instrumentation only, never authority.
    pub(super) break_dispose: u64,
    pub(super) break_ingest: u64,
    /// Diagnostic-only audit voids (Task 0): seals voided through
    /// reject_audit. Saturating; instrumentation only.
    pub(super) void_audit: u64,
    /// Diagnostic-only re-sync total (Task 0): linked-lane re-syncs
    /// that fenced a void. Saturating; instrumentation only.
    pub(super) void_resync: u64,
    /// Diagnostic-only below-fence seal endings (Task 0): seals refused
    /// at the void-fence check. Saturating; instrumentation only.
    pub(super) seal_below_fence: u64,
    /// Diagnostic-only audit-void split (scope round): the `void_audit`
    /// total by voiding gap, with `fault_changed` split further by site
    /// (chain check vs seal-time re-read). Saturating; instrumentation
    /// only, never authority.
    pub(super) audit_fault_changed_chain: u64,
    pub(super) audit_fault_changed_reread: u64,
    pub(super) audit_h3_loss: u64,
    pub(super) audit_discarded: u64,
    pub(super) audit_malformed: u64,
    pub(super) audit_counter_unprovable: u64,
    pub(super) audit_fault_unreadable: u64,
    pub(super) audit_resource_unavailable: u64,
    /// Diagnostic-only absorbed post-collection faults: `FaultChanged`
    /// audits the seal absorbed instead of voiding, split by site (chain
    /// check vs seal-time re-read) like the void split. Outside the void
    /// sum (absorbs void nothing); saturating, instrumentation only.
    pub(super) audit_fault_absorbed_chain: u64,
    pub(super) audit_fault_absorbed_reread: u64,
    /// Diagnostic-only voids that ended at least one Joint feed (scope
    /// round): one per void however many feeds it ended. Saturating;
    /// instrumentation only, never authority.
    pub(super) voids_ended_joint_feed: u64,
    /// Diagnostic-only Joint re-entry counts: new keys bound past
    /// void-fenced siblings, fresh incarnations minted for dead fenced
    /// bindings, fenced taint quarantines lifted, and quarantines
    /// ended on new object proof. Saturating; instrumentation only,
    /// never authority.
    pub(super) reentry_sibling_binds: u64,
    pub(super) reentry_incarnations: u64,
    pub(super) reentry_taint_lifts: u64,
    pub(super) reentry_quarantine_ends: u64,
    pub(super) reentry_uses_quorums: u64,
    /// Diagnostic-only seal bootstrap refusal arms: which
    /// bootstrap check refused a seal, by arm. Saturating;
    /// instrumentation only, never authority.
    pub(super) seal_bootstrap: SealBootstrapCounts,
    /// Diagnostic-only per-stage seal gates: which gate refused,
    /// waited or passed a seal. Saturating; instrumentation only,
    /// never authority. Gauges in the stored copy are stale until
    /// `seal_stage_diagnosis` overwrites them.
    pub(super) seal_stages: SealStageCounts,
    pub(super) open: OpenTable,
    /// Maintained open-population cardinalities for O(1) replay sizing:
    /// unconverted begins, ends awaiting conversion, and staged
    /// abandonments. Every open mutation below maintains them; replay
    /// sizing reads them without walking rows, so retries size without
    /// rereading the prefix. Debug builds recount and compare on every
    /// sample to catch drift.
    pub(super) floors: BTreeMap<u64, u64>,
    /// One ordered Session EVENTS/boot-clock namespace. Non-evicted
    /// physical-thread return fences complement native sequence floors:
    /// newly arriving STARTs must follow a proved physical API return.
    /// Existing retained overlapping STARTs are not compared to this.
    /// Both maps survive void, exec, era and native-thread-ticket changes.
    /// The pinned Rust B-tree requested-allocation estimate is 320 bytes
    /// per retained u64 pair plus 224 root/2560 split scratch: at the
    /// policy bound, 5,266,144 bytes. Count enforcement is active; full
    /// H9 shared-byte enforcement remains an explicit separate carry.
    pub(super) physical_return_floors: BTreeMap<u64, u64>,
    pub(super) refused: Tracked<Vec<RefusedBegin>>,
    pub(super) keys: Tracked<BTreeMap<JournalDomainKey, JournalDomainState>>,
    /// Death evidence for dead keys (one entry per dead key, bounded
    /// by the key table): when each death was recorded and whether
    /// any refusal grounds in a capable frame. Lives outside the
    /// size-pinned per-key state; incarnation minting reads it.
    pub(super) death_marks: BTreeMap<JournalDomainKey, JournalDeathMarks>,
    /// Births passes served so far: the clock every fallback backoff
    /// counts against ([`JournalAdapter::tick_fallback_backoff`]).
    pub(super) fallback_pass: u64,
    pub(super) image_keys: Tracked<BTreeMap<(u64, u64), Vec<JournalDomainKey>>>,
    /// The latest minted incarnation of each admission binding, keyed
    /// by the binding's incarnation-0 base (B2, round 13): resolving a
    /// binding reads one entry instead of walking the image's whole
    /// append-only key list (INV-2). Only the latest incarnation can
    /// be live: a successor mints past a permanently dead latest
    /// (refused, tainted or ended, flags that never clear), and the
    /// quarantine-end mint retires its blocked latest first. Updated
    /// beside both production `image_keys` appends (attestation,
    /// quorum mint).
    pub(super) binding_latest: BTreeMap<JournalDomainKey, JournalDomainKey>,
    /// (Image, router, caller) triple to domain-tag resolution
    /// (fix3 B2): the mint resolves its binding with one probe
    /// instead of walking the image's whole append-only key list
    /// (INV-2). Updated beside both production `image_keys`
    /// appends, like `binding_latest`; ambiguity sticks because
    /// the history it summarizes never shrinks.
    pub(super) binding_domain_tags: BTreeMap<((u64, u64), u64, u32), DomainTagResolution>,
    /// Live (filed, unconverted) claims per domain key (fix3 B2):
    /// the mint counts one doomed key's orphans with one probe
    /// instead of scanning the whole claim store per doomed key
    /// (INV-2). Maintained at every claim-store mutation (file,
    /// consume, sweep prune, dead prune, void wipe); zero-count
    /// keys leave the map. Every test mint differentially checks
    /// it against a full scan.
    pub(super) claims_by_key: BTreeMap<JournalDomainKey, usize>,
    /// The last uses-quorum successor minted per binding (fix2 F2),
    /// keyed by the binding's incarnation-0 base: the minted
    /// incarnation plus the void era (`voided_through`) it minted
    /// in. Bounds the mint to one successor per binding per era —
    /// a live latest that still matches this record refuses as
    /// AlreadyMinted instead of churning. One entry per binding
    /// that ever quorum-minted, bounded by the key table.
    pub(super) quorum_mints: BTreeMap<JournalDomainKey, (u32, u64)>,
    /// Test-only count of binding-incarnation resolutions, for the
    /// per-bind work bound.
    #[cfg(test)]
    pub(super) binding_resolutions: std::cell::Cell<usize>,
    /// Test-only one-shot: the next failure delivery replays as if a
    /// head's reducer reservation had already failed (the production
    /// `resource_failed` cursor state), so its heads dispose.
    #[cfg(test)]
    pub(super) replay_resource_failure_once: bool,
    /// Individually retained taints, capped at the sighting bound (the
    /// same image population). Past the cap, `taint_overflow` latches
    /// and every untracked image counts as tainted — the conservative
    /// bounded fallback: no per-image retention, no silent admission.
    pub(super) tainted_images: Tracked<BTreeSet<(u64, u64)>>,
    /// Taint evidence per retained tainted image: `Some(ordinal)` when
    /// every contradiction evidences explicitly voided history (a
    /// void-wiped invocation's ordinal — re-presented voided records
    /// contradicting retained floors), `None` once any contradiction
    /// evidences unknown effects (a genuine inconsistency, an
    /// unaccounted abandonment, disposed raw content). A `Some` taint
    /// lifts for fresh births at/above the void fence covering it; a
    /// `None` taint never lifts by fence (the TTL quarantine still
    /// expires it after 16 passes). Same cap as the taint set;
    /// entries leave with their taint.
    pub(super) taint_evidence: Tracked<BTreeMap<(u64, u64), Option<u64>>>,
    pub(super) taint_overflow: Tracked<bool>,
    /// Taint-overflow key marks still owed: images whose taint
    /// overflowed the retained set, each with its resume cursor
    /// into its per-image key list. The irreversible refusal
    /// (overflow latch plus dropped sighting) publishes at enqueue;
    /// the per-key marks land through the bounded drain, one unit
    /// per key, so one credit never marks a whole image at once.
    /// Bounded by the keyed images; an overflowed image admits no
    /// new keys, so cursors never invalidate.
    pub(super) taint_overflow_pending: BTreeMap<(u64, u64), usize>,
    /// Resume cursor for the overflow drain: the image completed
    /// last (`None` restarts at the first pending image, wrapping
    /// past newly enqueued predecessors).
    pub(super) taint_overflow_after: Option<(u64, u64)>,
    /// Quarantine expiry index: one `(stamp + TTL, image)` row per
    /// retained stamped taint, moved on every restamp. Discovery pops
    /// only due rows (one unit each), so a pass with nothing due
    /// spends nothing and no live quarantine is ever re-examined.
    pub(super) taint_expiry: BTreeSet<(u64, (u64, u64))>,
    /// Images a restamp took out of the drain (their fresh
    /// quarantine has not expired), with the tainted-era claims
    /// their interrupted prune already dropped. They stay
    /// sweep-owned (blocked, never lifted: the record is owed) and
    /// rejoin the drain when their new expiry row comes due, so a
    /// restamped image never holds the drain for other expiries.
    pub(super) sweep_carried: BTreeMap<(u64, u64), usize>,
    /// Expired images awaiting their bounded sweep (fix3 B2): the
    /// prune cursors below walk the claim store once for all of
    /// them, then each finalizes (purge, unblock, record). An image
    /// stays blocked until its sweep finishes.
    pub(super) sweep_pending: BTreeMap<(u64, u64), SweepPendingTaint>,
    /// Claim-prune cursor (fix3 B2): the last identity fully
    /// examined, plus the last claimant key finished within the
    /// current identity. A deque that exhausts the slice resumes
    /// from its front (keeps are idempotent, drops already
    /// counted), so no positional claim cursor can go stale under
    /// concurrent file/consume.
    pub(super) sweep_claims_after: Option<CallIdentity>,
    pub(super) sweep_claim_key_after: Option<JournalDomainKey>,
    /// Whether the prune cycle completed for the current pending
    /// set (fix3 B2): finalize runs only past this.
    pub(super) sweep_prune_done: bool,
    /// Absence-purge cursor (fix3 B2): the last derived-absence
    /// key removed for the image currently finalizing.
    pub(super) sweep_purge_after: Option<((u64, u64), JournalNativeKey)>,
    /// Shed-only taint provenance (JK-19b): tainted images whose only
    /// cause is a shed refusal, hence eligible to lift on timely
    /// binding. Any non-shed taint promotes the image to permanent by
    /// removing it here — including re-taints before the early
    /// return — so a genuine contradiction during grace is never
    /// cleared by the lift. Terminals expected-absent because of
    /// taint never reach `taint_image`, so a bursting shed-tainted
    /// image's own later ENDs do not promote. A lifted image leaves
    /// this set; a later fresh shed re-enters it. Capped at the
    /// sighting bound; past it the taint lands but never lifts (fail
    /// closed).
    pub(super) shed_only_taints: BTreeSet<(u64, u64)>,
    /// Pass (`fallback_pass`) of each retained tainted image's last
    /// taint: the TTL quarantine clock. Restamped on every taint
    /// (even an already-tainted image's: fresh contradictions
    /// refresh the quarantine). Entries leave with their taint.
    pub(super) taint_passes: BTreeMap<(u64, u64), u64>,
    /// Last taint cause per retained tainted image, for the typed
    /// expiry row. Entries leave with their taint.
    pub(super) taint_causes: BTreeMap<(u64, u64), TaintCause>,
    /// Terminals expected-absent because the journal deliberately
    /// released their BEGIN (JK-19b): (image, native key) pairs whose
    /// BEGIN was refused-due-to-taint, dropped by a taint, disposed
    /// as an unclaimable original, or wiped by a void — each with
    /// the released call's function ordinal. Their terminal keeps the
    /// Contradiction disposition and telemetry, but it is the release
    /// working as intended — a bursting shed-tainted image's own later
    /// ENDs — not new evidence, so it never promotes to a permanent
    /// taint. Consumed on arrival: a second terminal for one key is
    /// genuinely duplicative and promotes. Image-scoped, so one
    /// image's refused keys never excuse another image's unmatched
    /// terminal. The stored function lets a shed-taint lift purge
    /// state-changing absences (their terminals must still taint)
    /// and lets an untainted arrival require an effect-neutral call
    /// with a clean return. Capped at the open-table bound (the same
    /// key population); past the cap new keys are not recorded and
    /// their terminals promote (fail closed).
    pub(super) derived_absent: BTreeMap<((u64, u64), JournalNativeKey), u32>,
    /// Shed-taints lifted by timely binding (JK-19b): images whose
    /// pre-bind sheds stay first-observed / not attributed, eligible
    /// for the Exec-to-attach birth fallback. Capped like the taint
    /// set; past the cap the taint stays (fail closed). Only
    /// `untaint_shed_image` inserts.
    pub(super) lifted_images: BTreeSet<(u64, u64)>,
    pub(super) contradictions: JournalContradictionDiagnosis,
    pub(super) sightings: Tracked<BTreeMap<(u64, u64), ImageSighting>>,
    /// Exact physical invocation claims, qualified by native domain,
    /// image, caller/router and era authority. A deque represents
    /// duplicate/colliding inputs only; conversion never selects a
    /// winner by FIFO rank. Counts remain bounded by unsettled work.
    pub(super) claims:
        Tracked<BTreeMap<CallIdentity, BTreeMap<JournalDomainKey, VecDeque<AdmittedJournalClaim>>>>,
    pub(super) claim_counts: usize,
    /// Incremental census of staged BEGINs by entry-invariant identity:
    /// unconverted opens (by native key, whose shape later gains an END)
    /// plus refused begins (by their fixed shape). It replaces the
    /// per-claim linear retained scan: a claim evaluates the exact
    /// shape rules against only its own identity's members. Every
    /// open/refused mutation below maintains it.
    pub(super) retained_counts: BTreeMap<CallIdentity, Vec<RetainedMember>>,
    /// Set when a census removal found no member (an invariant break):
    /// the next claim rebuilds the census from the staged entries
    /// instead of trusting it, so drift never panics the observer.
    pub(super) retained_census_drift: bool,
    /// Whether a live-to-dead key transition (or a claim pushed for a
    /// dead key) happened since the last prune: the prune runs only
    /// then. Liveness is monotone-decreasing (death flags and image
    /// taints are sticky, keys are never removed, sightings never insert
    /// under overflow), so a clean flag proves the prune would drop
    /// nothing.
    pub(super) claims_prune_dirty: bool,
    /// Test-only per-claim cost counters: retained-scan visits, claim
    /// calls and prune runs. Production pays nothing for these.
    #[cfg(test)]
    pub(super) test_claim_scan_visits: usize,
    #[cfg(test)]
    pub(super) test_claim_calls: u64,
    #[cfg(test)]
    pub(super) test_prune_runs: u64,
    /// Test-only phase trace: `None` (off) by default; `Some` records
    /// one sample per claim while enabled.
    #[cfg(test)]
    pub(super) test_phase_trace: Option<Vec<TestPhaseSample>>,
    /// Test-only prune-skip oracle: off by default; when on, every
    /// skipped prune re-scans all claims to prove it would drop
    /// nothing. The scan is O(claims) per claim, so it stays behind
    /// this switch instead of taxing every test and wall-time probe.
    #[cfg(test)]
    pub(super) test_prune_oracle: bool,
    pub(super) last_audit_failure: Option<u64>,
    /// H0 positions below this watermark were voided by an H3-loss
    /// seal: re-presented barriers at or below it wait instead of
    /// voiding twice. Monotone; H0's allocator ascends, so each new
    /// loss lies above it.
    pub(super) h3_voided_below: u64,
    /// Consumption upper bound of explicitly voided history
    /// (inclusive): births naming a cut below it refuse, so a key
    /// created after a void cannot certify the voided interval.
    /// Monotone; every fence-voiding seal advances it.
    pub(super) voided_through: Tracked<u64>,
    /// Exact native invocations the most recent `void_staged` wiped,
    /// with the consumed ordinal each was wiped at. Replaced at every
    /// void (an admission from an older wipe falls to the cause-neutral
    /// unretained route), bounded by the open table
    /// (`limits.open_calls`) and never identity authority by itself.
    /// The wiped ordinal scopes taint evidence: a contradiction on a
    /// wiped invocation evidences voided history, never fresh proof.
    pub(super) void_wiped: Tracked<BTreeMap<JournalNativeKey, u64>>,
    /// Last sealed checked-fault epoch: the cumulative chain. Each
    /// seal's collection must open at this epoch and the seal-time
    /// re-read must still show the audited one; a post-collection move
    /// absorbs and re-baselines without voiding, while an in-bracket
    /// move or a regressed cell still voids.
    pub(super) last_fault: Option<u64>,
    /// The Session drains this adapter serves, one EVENTS-map identity
    /// per attested native domain, bound exclusively by Session
    /// authority ([`JournalAdapter::bind_session_drain`]) before any
    /// collection. Presentation never pins: a drain whose EVENTS-map
    /// identity is not bound to an attested domain consumes nothing
    /// even when presented first, and a seal under a key whose domain
    /// binds another EVENTS identity refuses. Bounded by the attested
    /// domains (a subset of the key table).
    pub(super) drain_pins: BTreeMap<u64, u64>,
    pub(super) invalidated: bool,
    pub(super) stopped: bool,
    pub(super) closure_generation: u64,
    /// The one shared reservation owner (N1c): H8 open begins,
    /// model pending calls, staged H9 payloads and prospective key
    /// associations all take tickets from this ledger. H9 borrows
    /// it per call through [`ledger`](Self::ledger_mut).
    pub(super) ledger: StagingLedger,
    /// Frozen resource-custody Session pair. This binds no semantic drain,
    /// closure, key, birth or H0 authority; those retain their real minters.
    pub(super) resource_producers: Option<crate::attach::SessionDrainProducers>,
}
