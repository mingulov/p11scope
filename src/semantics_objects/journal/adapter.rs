//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/semantics_objects/journal.rs

use super::*;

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

impl JournalAdapter {
    #[cfg(test)]
    pub(crate) fn new(limits: JournalLimits) -> Self {
        Self::with_ledger(limits, StagingLedger::new())
    }

    pub(crate) fn with_ledger(limits: JournalLimits, ledger: StagingLedger) -> Self {
        Self {
            seal_wait: std::cell::Cell::new(SealWait::None),
            seal_awaits_terminal: std::cell::Cell::new(false),
            seal_unbound_in_flight: std::cell::Cell::new(None),
            unbound_grace_through: std::cell::Cell::new(0),
            limits,
            consumed_through: 0,
            stream_boundary: None,
            stream_broken: false,
            scoped_break: None,
            scoped_recovery: None,
            rejection_queue: VecDeque::new(),
            rejection_active: None,
            rejection_done: Vec::new(),
            rejection_seq: 0,
            raw_rejection: None,
            s1only_open: BTreeSet::new(),
            #[cfg(test)]
            test_leaf_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            awaits_terminal_checks: std::cell::Cell::new(0),
            #[cfg(test)]
            barrier_row_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_scan_units: std::cell::Cell::new(0),
            #[cfg(test)]
            seal_apply_visits: std::cell::Cell::new(0),
            #[cfg(test)]
            test_recovery_units: std::cell::Cell::new(0),
            #[cfg(test)]
            test_births_visits: std::cell::Cell::new(0),
            inline_credit: SCOPED_RECOVERY_SLICE,
            inline_spent: 0,
            barrier_scan: None,
            break_dispose: 0,
            break_ingest: 0,
            void_audit: 0,
            void_resync: 0,
            seal_below_fence: 0,
            audit_fault_changed_chain: 0,
            audit_fault_changed_reread: 0,
            audit_h3_loss: 0,
            audit_discarded: 0,
            audit_malformed: 0,
            audit_counter_unprovable: 0,
            audit_fault_unreadable: 0,
            audit_resource_unavailable: 0,
            audit_fault_absorbed_chain: 0,
            audit_fault_absorbed_reread: 0,
            voids_ended_joint_feed: 0,
            reentry_sibling_binds: 0,
            reentry_incarnations: 0,
            reentry_taint_lifts: 0,
            reentry_quarantine_ends: 0,
            reentry_uses_quorums: 0,
            seal_bootstrap: SealBootstrapCounts::default(),
            seal_stages: SealStageCounts::default(),
            open: OpenTable::default(),
            floors: BTreeMap::new(),
            physical_return_floors: BTreeMap::new(),
            refused: Tracked::new(Vec::new()),
            keys: Tracked::new(BTreeMap::new()),
            death_marks: BTreeMap::new(),
            fallback_pass: 0,
            image_keys: Tracked::new(BTreeMap::new()),
            binding_latest: BTreeMap::new(),
            binding_domain_tags: BTreeMap::new(),
            claims_by_key: BTreeMap::new(),
            quorum_mints: BTreeMap::new(),
            #[cfg(test)]
            binding_resolutions: std::cell::Cell::new(0),
            #[cfg(test)]
            replay_resource_failure_once: false,
            tainted_images: Tracked::new(BTreeSet::new()),
            taint_evidence: Tracked::new(BTreeMap::new()),
            taint_overflow: Tracked::new(false),
            taint_overflow_pending: BTreeMap::new(),
            taint_overflow_after: None,
            taint_expiry: BTreeSet::new(),
            sweep_carried: BTreeMap::new(),
            sweep_pending: BTreeMap::new(),
            sweep_claims_after: None,
            sweep_claim_key_after: None,
            sweep_prune_done: false,
            sweep_purge_after: None,
            shed_only_taints: BTreeSet::new(),
            taint_passes: BTreeMap::new(),
            taint_causes: BTreeMap::new(),
            derived_absent: BTreeMap::new(),
            lifted_images: BTreeSet::new(),
            contradictions: JournalContradictionDiagnosis::default(),
            sightings: Tracked::new(BTreeMap::new()),
            claims: Tracked::new(BTreeMap::new()),
            claim_counts: 0,
            retained_counts: BTreeMap::new(),
            retained_census_drift: false,
            claims_prune_dirty: false,
            #[cfg(test)]
            test_claim_scan_visits: 0,
            #[cfg(test)]
            test_claim_calls: 0,
            #[cfg(test)]
            test_prune_runs: 0,
            #[cfg(test)]
            #[cfg(test)]
            test_phase_trace: None,
            #[cfg(test)]
            test_prune_oracle: false,
            last_audit_failure: None,
            h3_voided_below: 0,
            voided_through: Tracked::new(0),
            void_wiped: Tracked::new(BTreeMap::new()),
            last_fault: None,
            drain_pins: BTreeMap::new(),
            invalidated: false,
            stopped: false,
            closure_generation: 0,
            ledger,
            resource_producers: None,
        }
    }

    /// The shared reservation ledger (read side).
    pub(crate) fn ledger(&self) -> &StagingLedger {
        &self.ledger
    }

    /// The shared reservation ledger (charge side): H9 staging and
    /// the key-use reducer borrow it per call.
    pub(crate) fn ledger_mut(&mut self) -> &mut StagingLedger {
        &mut self.ledger
    }

    /// Remove actual retained values before refunding their physical role.
    /// The fixed ledger bounds this scan; collecting keys never allocates.
    pub(super) fn remove_open_where(
        &mut self,
        mut remove: impl FnMut(&JournalNativeKey, &OpenEntry) -> bool,
    ) {
        #[cfg(test)]
        self.note_seal_apply_visits(self.open.len());
        let mut keys = [(0, 0); MAX_UNSETTLED_STAGED];
        let mut count = 0;
        for (key, entry) in &self.open {
            if remove(key, entry) {
                keys[count] = *key;
                count += 1;
            }
        }
        for key in &keys[..count] {
            let removed = self.take_open(*key).expect("retained key");
            if removed.converted_ticket.is_none() {
                self.retained_member_dec(
                    identity_of_begin(&removed.begin),
                    RetainedMember::Open(*key),
                );
            }
            self.ledger.release_h8open(removed.begin_ordinal);
        }
    }

    pub(super) fn bind_resource_producers(
        &mut self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        match &self.resource_producers {
            Some(retained) => retained.same_producers(producers),
            None => {
                self.resource_producers = Some(producers.clone());
                true
            }
        }
    }

    /// The current consumption frontier: the highest ordinal consumed, in
    /// any form. The only source of seal frontiers besides older held
    /// values, so a seal can never claim unconsumed history.
    /// Test-only read of the consumed ordinal: H9 scenes mirror the
    /// seal's H3 coverage claim against it. Production passes the
    /// opaque frontier through, never minting from raw cuts.
    #[cfg(test)]
    pub(crate) fn consumed_through_for_test(&self) -> u64 {
        self.consumed_through
    }

    /// Whether history through `ordinal` is voided: births naming a cut
    /// strictly below the voided ordinal refuse (`BelowVoidFence`).
    #[cfg(test)]
    pub(crate) fn voids_through_for_test(&self, ordinal: ConsumptionOrdinal) -> bool {
        *self.voided_through >= ordinal.0
    }

    /// Test-only read of the exact void fence.
    #[cfg(test)]
    pub(crate) fn voided_through_for_test(&self) -> u64 {
        *self.voided_through
    }

    /// Test-only route to the production image taint, for a stashed
    /// admission whose retained original a taint (not a void) removed.
    #[cfg(test)]
    pub(crate) fn taint_image_for_test(&mut self, image: (u64, u64)) {
        self.taint_image(image, TaintCause::SightingFailure);
    }

    /// Test-only read of the stream break flag: the re-sync
    /// positives pin the broken stream after the malformed quantum
    /// and its clearing on the next unlinked collect. Production
    /// resolves and clears this only through `resolve_birth_cut`.
    #[cfg(test)]
    pub(crate) fn stream_broken_for_test(&self) -> bool {
        self.stream_broken
    }

    /// Break the linked stream while ingesting, as a non-contiguous cut
    /// does in `IngestedRaw` ingestion (no raw disposal, custody held).
    #[cfg(test)]
    pub(crate) fn break_stream_for_test(&mut self) {
        self.stream_broken = true;
    }

    /// Record a watchdog scoped break for one stuck session: each
    /// member is (caller, domain tag, image cookie/exec, router). A
    /// pending break unions with the new members (both still need
    /// voiding); a stream break subsumes any pending scoped break at
    /// consume time. Members name bindings; the scope covers each
    /// binding's current incarnation.
    pub(crate) fn break_scoped_for_watchdog(&mut self, members: &[(u32, u64, (u64, u64), u64)]) {
        let scoped: Vec<(JournalDomainKey, (u64, u64))> = members
            .iter()
            .map(|(caller, tag, image, router)| {
                let base = JournalDomainKey {
                    domain_tag: *tag,
                    caller: *caller,
                    cookie: image.0,
                    exec: image.1,
                    router: *router,
                    incarnation: 0,
                };
                (self.binding_scoped_key(base), *image)
            })
            .collect();
        let entry = self
            .scoped_break
            .get_or_insert_with(ScopedWatchdogBreak::default);
        for (key, image) in scoped {
            if !entry.domains.contains(&key) {
                entry.domains.push(key);
            }
            if !entry.images.contains(&image) {
                entry.images.push(image);
            }
        }
    }

    /// Take the pending watchdog scoped break for the Idle void, if one
    /// stands.
    pub(crate) fn take_scoped_break(&mut self) -> Option<ScopedWatchdogBreak> {
        self.scoped_break.take()
    }

    /// Whether a watchdog scoped break pends: the Idle void observes
    /// this while prepaying and takes the break only once its lease
    /// exists, so a temporary pool refusal keeps the scope for retry.
    pub(crate) fn scoped_break_pending(&self) -> bool {
        self.scoped_break.is_some()
    }

    /// Drop a pending watchdog scoped break unconsumed: a stream void
    /// already wiped its whole scope.
    pub(crate) fn drop_scoped_break(&mut self) {
        self.scoped_break = None;
    }

    /// Test-only read of the scoped recovery progress: (phase label,
    /// wiped-open members, wiped-refused members), or None when no
    /// recovery stands.
    #[cfg(test)]
    pub(crate) fn scoped_recovery_progress_for_test(&self) -> Option<(&'static str, usize, usize)> {
        let recovery = self.scoped_recovery.as_ref()?;
        let phase = match recovery.phase {
            ScopedRecoveryPhase::ClassifyOpen { .. } => "classify-open",
            ScopedRecoveryPhase::ClassifyRefused { .. } => "classify-refused",
            ScopedRecoveryPhase::Preserve { .. } => "preserve",
            ScopedRecoveryPhase::PreserveTaint { .. } => "preserve-taint",
            ScopedRecoveryPhase::PreserveDoom { .. } => "preserve-doom",
            ScopedRecoveryPhase::OverflowDrain => "overflow-drain",
            ScopedRecoveryPhase::TaintDrainOpen { .. } => "taint-drain-open",
            ScopedRecoveryPhase::TaintDrainRefused { .. } => "taint-drain-refused",
            ScopedRecoveryPhase::Fence { .. } => "fence",
            ScopedRecoveryPhase::FenceAll { .. } => "fence-all",
            ScopedRecoveryPhase::WipeOpen { .. } => "wipe-open",
            ScopedRecoveryPhase::WipeRefused { .. } => "wipe-refused",
            ScopedRecoveryPhase::StopOpen { .. } => "stop-open",
            ScopedRecoveryPhase::StopRefused { .. } => "stop-refused",
            ScopedRecoveryPhase::StopKeys { .. } => "stop-keys",
            ScopedRecoveryPhase::StopClear => "stop-clear",
            ScopedRecoveryPhase::ScopeAll { .. } => "scope-all",
            ScopedRecoveryPhase::DoomOpen { .. } => "doom-open",
            ScopedRecoveryPhase::DoomRefused { .. } => "doom-refused",
            ScopedRecoveryPhase::RawKeys { .. } => "raw-keys",
            ScopedRecoveryPhase::RawOpen { .. } => "raw-open",
            ScopedRecoveryPhase::RawRefused { .. } => "raw-refused",
            ScopedRecoveryPhase::RawClaims { .. } => "raw-claims",
            ScopedRecoveryPhase::S1Subjects { .. } => "s1-subjects",
            ScopedRecoveryPhase::S1Tainted { .. } => "s1-tainted",
            ScopedRecoveryPhase::S1Refuse { .. } => "s1-refuse",
            ScopedRecoveryPhase::S1Dispose { .. } => "s1-dispose",
            ScopedRecoveryPhase::Retire => "retire",
            ScopedRecoveryPhase::Done => "done",
        };
        Some((
            phase,
            recovery.wiped_open.len(),
            recovery.wiped_refused.len(),
        ))
    }

    /// Test-only count of journal leaves visited by recovery and
    /// rejection work so far.
    #[cfg(test)]
    pub(crate) fn leaf_visits_for_test(&self) -> usize {
        self.test_leaf_visits.get()
    }

    /// Test-only: count journal rows a Births-path scan examined.
    #[cfg(test)]
    pub(super) fn note_births_visits(&self, rows: usize) {
        self.test_births_visits
            .set(self.test_births_visits.get().saturating_add(rows));
    }

    /// Test-only Births-path journal visit meter reading.
    #[cfg(test)]
    pub(crate) fn births_visits_for_test(&self) -> usize {
        self.test_births_visits.get()
    }

    /// Test-only Births-path journal visit meter reset.
    #[cfg(test)]
    pub(crate) fn reset_births_visits_for_test(&self) {
        self.test_births_visits.set(0);
    }

    /// Test-only cumulative paid units through adapter recovery slices
    /// so far: every unit a void, deferred rejection or taint drain
    /// debited, harvested per slice. Journal leaves and model retire
    /// units are subsets; claim-probe deposits, doom decisions and
    /// empty-table probes make up the rest.
    #[cfg(test)]
    pub(crate) fn recovery_units_for_test(&self) -> usize {
        self.test_recovery_units.get()
    }

    /// Test-only: void work outstanding on the next Idle tick. Deferred
    /// rejections always drain first (even on a terminal adapter); past
    /// them, a terminal adapter (invalidated, stopped, consumed through)
    /// reports no void, while a healthy one works while a stream break,
    /// a scoped break, a recovery, or taint-overflow marks stand. The
    /// Idle void path spends the tick's budget while this holds (or
    /// reports no void once it clears), so a budget-1 driver asserts
    /// exactly one spent unit per outstanding poll.
    #[cfg(test)]
    pub(crate) fn void_outstanding_for_test(&self) -> bool {
        if self.rejection_pending() {
            return true;
        }
        if self.invalidated || self.stopped || self.consumed_through == u64::MAX {
            return false;
        }
        self.stream_broken
            || self.scoped_break.is_some()
            || self.scoped_recovery.is_some()
            || self.has_taint_overflow_pending()
    }

    /// Test-only maximum queued claims on one staged identity. A claim
    /// probe over an identity (no image) prices exactly its queued
    /// claims, so this bounds every classify/wipe probe in a void.
    #[cfg(test)]
    pub(crate) fn max_queued_claims_for_test(&self) -> usize {
        self.claims
            .values()
            .map(|claimants| claimants.values().map(VecDeque::len).sum::<usize>())
            .max()
            .unwrap_or(0)
    }

    /// Test-only count of staged open entries carrying an unbounded
    /// abandonment (the same predicate the preservation read uses).
    /// Only these rows can need a preservation basis, a doom decision
    /// or a wipe excuse probe; settled rows cost their reads alone.
    #[cfg(test)]
    pub(crate) fn unbounded_open_for_test(&self) -> usize {
        self.open
            .values()
            .filter(|entry| {
                entry.abandon.as_ref().is_some_and(|staged| {
                    abandon_disposition(staged.abandon.reason())
                        == Some(AbandonDisposition::UnboundedInvalidation)
                })
            })
            .count()
    }

    /// Test-only deferred-rejection backlog: queued plans plus whether a
    /// recovery cursor is active. The void drains these before its own
    /// recovery under the same budget, so a void bound samples this.
    #[cfg(test)]
    pub(crate) fn rejections_for_test(&self) -> (usize, bool) {
        (self.rejection_queue.len(), self.rejection_active.is_some())
    }

    /// Test-only pending void scope: stuck domain keys and stuck images
    /// from the active recovery, else the pending scoped break, plus
    /// whether the active recovery voids the whole stream (a stream
    /// recovery carries an empty scope and fences every key instead);
    /// `None` when no void stands. A scoped fence visits each stuck
    /// domain once.
    #[cfg(test)]
    pub(crate) fn void_scope_for_test(&self) -> Option<(usize, usize, bool)> {
        if let Some(recovery) = self.scoped_recovery.as_ref() {
            return Some((
                recovery.scope.domains.len(),
                recovery.scope.images.len(),
                recovery.stream,
            ));
        }
        let scope = self.scoped_break.as_ref()?;
        Some((scope.domains.len(), scope.images.len(), false))
    }

    /// Test-only harvest of one finished recovery slice's debited units
    /// into the cumulative counter.
    #[cfg(test)]
    pub(super) fn harvest_recovery_units(&self, credit: &Credit<'_>) {
        let spent = credit.spent();
        self.test_recovery_units
            .set(self.test_recovery_units.get() + spent);
    }

    /// Test-only count of terminal-input checks so far.
    #[cfg(test)]
    pub(crate) fn awaits_terminal_checks_for_test(&self) -> usize {
        self.awaits_terminal_checks.get()
    }

    /// Test-only count of staging rows examined by seal barrier checks
    /// so far (open plus refused, in scan order, short-circuiting on
    /// the first barrier when one stands).
    #[cfg(test)]
    pub(crate) fn barrier_row_visits_for_test(&self) -> usize {
        self.barrier_row_visits.get()
    }

    /// Test-only count of paid production-seal scan units so far: every
    /// row, identity and prepaid decision unit.
    #[cfg(test)]
    pub(crate) fn seal_scan_units_for_test(&self) -> usize {
        self.seal_scan_units.get()
    }

    /// Test-only upper bound on the paid units one production seal of
    /// `key`'s image can charge, from the charge model over the live
    /// tables: one unit per staged row, at most one per identity (each
    /// identity comes from a staged row), the largest prepaid decision
    /// (conversion), plus the one settlement credit. Tests derive their
    /// poll bounds from this, never from a bare constant.
    #[cfg(test)]
    pub(crate) fn seal_charge_bound_for_test(&self, image: (u64, u64)) -> usize {
        let rows = self.open.len() + self.refused.len();
        let keys = self.image_keys.get(&image).map_or(0, Vec::len);
        seal_advance_units_bound(rows, keys)
    }

    /// Test-only count of bound keys (every image), for derived seal
    /// poll bounds.
    #[cfg(test)]
    pub(crate) fn key_count_for_test(&self) -> usize {
        self.keys.len()
    }

    /// Test-only count of rows decided seals' applications visited after
    /// their prepay so far.
    #[cfg(test)]
    pub(crate) fn seal_apply_visits_for_test(&self) -> usize {
        self.seal_apply_visits.get()
    }

    /// Test-only: stage `rows` synthetic unconverted open entries cloned
    /// from a retained one onto an unkeyed foreign image, above every cut
    /// (so they bar nothing), each with its census membership and custody
    /// charge, so bounded recovery work has many journal rows to visit.
    #[cfg(test)]
    pub(crate) fn populate_foreign_open_rows_for_test(&mut self, rows: usize) {
        let template = *self.open.values().next().expect("a retained open entry");
        for index in 0..rows as u64 {
            let native = (u64::MAX - 1, index);
            let mut entry = template;
            entry.image = (template.image.0 ^ 0x5eed_0000, template.image.1);
            entry.begin_ordinal = u64::MAX / 2 + index;
            entry.end = None;
            entry.abandon = None;
            entry.converted_ticket = None;
            entry.converted_for = None;
            entry.end_converted = false;
            entry.raw_resource = None;
            entry.collected_origin = None;
            entry.s1only_subject = None;
            self.ledger
                .charge_h8open(entry.begin_ordinal, 1)
                .expect("synthetic custody charges");
            self.retained_member_inc(
                identity_of_begin(&entry.begin),
                RetainedMember::Open(native),
            );
            assert!(self.open.insert(native, entry).is_none());
        }
    }

    /// Test-only: stage foreign refused rows above every cut (clear,
    /// barring nothing), each with its census membership, so a bounded
    /// seal scan ends in its refused phase. The barrier visits opens by
    /// key then refused by index, so these rows are always the scan's
    /// tail: a final refused row spending the last credit pins the
    /// exact-fit boundary (clear at zero must yield before settlement).
    #[cfg(test)]
    pub(crate) fn populate_foreign_refused_rows_for_test(&mut self, rows: usize) {
        let template = *self.open.values().next().expect("a retained open entry");
        let foreign = (
            template.image.0 ^ 0x5eed_0001,
            template.image.1 ^ 0x5eed_0001,
        );
        assert!(
            !self.image_keys.contains_key(&foreign),
            "foreign refused image stays unbound"
        );
        for index in 0..rows as u64 {
            let refused = RefusedBegin {
                cut: u64::MAX / 2 + index,
                image: foreign,
                pid_tgid: 0x0100_0001,
                function: 0,
                slot: 0,
                session: 0,
                mechanism: 0,
                slot_id: 0,
                user_type: 0,
                capture: 0,
                flags: 0,
                entry_ns: u64::MAX / 2 + 10_000 + index,
                session_status: 0,
                layout: 0,
                corroborated_return: None,
            };
            self.retained_refused_inc(&refused);
            self.refused.edit().push(refused);
        }
    }

    /// Test-only: stage one unbound refused barrier row at the end of the
    /// refused table, on a foreign image at `frontier` so it bars every
    /// seal past it. A bounded scan must visit every clear before it;
    /// unlike a clear exact-fit, a barrier exact-fit decides at zero
    /// (a retry advances nothing, so no settlement credit is owed).
    #[cfg(test)]
    pub(crate) fn populate_unbound_refused_barrier_row_for_test(&mut self, frontier: u64) {
        let template = *self.open.values().next().expect("a retained open entry");
        let foreign = (
            template.image.0 ^ 0x5eed_0002,
            template.image.1 ^ 0x5eed_0002,
        );
        assert!(
            !self.image_keys.contains_key(&foreign),
            "unbound refused image stays unbound"
        );
        let refused = RefusedBegin {
            cut: frontier,
            image: foreign,
            pid_tgid: 0x0100_0002,
            function: 0,
            slot: 0,
            session: 0,
            mechanism: 0,
            slot_id: 0,
            user_type: 0,
            capture: 0,
            flags: 0,
            entry_ns: u64::MAX / 2 + 20_000,
            session_status: 0,
            layout: 0,
            corroborated_return: None,
        };
        self.retained_refused_inc(&refused);
        self.refused.edit().push(refused);
    }

    /// Test-only: [`Self::populate_unbound_barrier_row_for_test`] whose
    /// BEGIN already has its END at `frontier`: settled unbound history
    /// the frame holds, which only a void or a refusal disposal sheds,
    /// so the seal retries instead of advancing as future input.
    #[cfg(test)]
    pub(crate) fn populate_unbound_settled_barrier_row_for_test(&mut self, frontier: u64) {
        let end = self
            .open
            .values()
            .find_map(|entry| entry.end)
            .expect("a retained open entry with an END");
        self.populate_unbound_barrier_row_for_test(frontier);
        let mut entry = self.open.get_mut(&(u64::MAX, 0)).expect("staged barrier");
        entry.end = Some(StagedEnd {
            ordinal: frontier,
            end: end.end,
        });
    }

    /// Test-only: stage one unbound barrier row at the end of the open
    /// table (native `(u64::MAX, 0)`, past every
    /// [`Self::populate_foreign_open_rows_for_test`] clear), on the same
    /// foreign image but at `frontier` so it bars every seal past it. A
    /// bounded scan must visit every clear before it; a cached decision
    /// must spare every same-frame retry the rescan. Its BEGIN is still
    /// in flight at the cut (no terminal), like a live caller's call
    /// whose return lands in the next quantum.
    #[cfg(test)]
    pub(crate) fn populate_unbound_barrier_row_for_test(&mut self, frontier: u64) {
        self.populate_unbound_in_flight_row_at_for_test((u64::MAX, 0), frontier);
    }

    /// Test-only: [`Self::populate_unbound_barrier_row_for_test`] at an
    /// explicit native key and begin ordinal (several in-flight rows).
    #[cfg(test)]
    pub(crate) fn populate_unbound_in_flight_row_at_for_test(
        &mut self,
        native: JournalNativeKey,
        ordinal: u64,
    ) {
        let template = *self.open.values().next().expect("a retained open entry");
        let mut entry = template;
        entry.image = (template.image.0 ^ 0x5eed_0000, template.image.1);
        entry.begin_ordinal = ordinal;
        entry.end = None;
        entry.abandon = None;
        entry.converted_ticket = None;
        entry.converted_for = None;
        entry.end_converted = false;
        entry.raw_resource = None;
        entry.collected_origin = None;
        entry.s1only_subject = None;
        // The barrier's begin ordinal sits at the sealed frontier, which
        // real history already charges; custody needs a unique ticket, so
        // charge a synthetic one past every clear instead of colliding.
        let custody = u64::MAX / 2 + self.open.len() as u64 + 1_000_000;
        self.ledger
            .charge_h8open(custody, 1)
            .expect("synthetic custody charges");
        self.retained_member_inc(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        assert!(self.open.insert(native, entry).is_none());
    }

    /// Test-only read of the adapter invalidation flag; see above.
    #[cfg(test)]
    pub(crate) fn invalidated_for_test(&self) -> bool {
        self.invalidated
    }

    /// Test-only read of one image's preservation basis progress:
    /// (live keys collected so far, whether the basis is complete),
    /// or (0, false) when no recovery stands or the image is
    /// untouched. One-credit machine twins assert the built count
    /// grows by at most one leaf per poll.
    #[cfg(test)]
    pub(crate) fn preserve_basis_progress_for_test(&self, image: (u64, u64)) -> (usize, bool) {
        match self
            .scoped_recovery
            .as_ref()
            .and_then(|recovery| recovery.preserve_basis.get(&image))
        {
            Some(basis) => (basis.live.len(), basis.done),
            None => (0, false),
        }
    }

    /// Whether a lost-quantum fence can resync the next collection: the
    /// post-flag mirror of the fail-closed arms in `resolve_birth_cut`. A
    /// stopped adapter never resyncs; on a linked lane a spent consumption
    /// frontier (`MAX`) leaves no frontier to fence. The running re-arm
    /// checks this before abandoning: when no resync is possible the
    /// recovery cannot land, so the machine keeps the latched stop
    /// instead of spending re-arms on it.
    pub(crate) fn lost_quantum_can_resync(&self, linked: bool) -> bool {
        !self.stopped && (!linked || self.consumed_through != u64::MAX)
    }

    /// Stop the adapter (tests: the stopped twin poses the lane the
    /// re-arm pre-check refuses).
    #[cfg(test)]
    pub(crate) fn stop_for_test(&mut self) {
        self.stopped = true;
    }

    /// Read-only allocation identity check; this never binds a new producer.
    pub(crate) fn retains_producers(
        &self,
        producers: &crate::attach::SessionDrainProducers,
    ) -> bool {
        self.resource_producers
            .as_ref()
            .is_some_and(|held| held.same_producers(producers))
    }

    #[cfg(test)]
    pub(crate) fn image_tainted_for_test(&self, image: (u64, u64)) -> bool {
        self.is_tainted(image)
    }

    #[cfg(test)]
    pub(crate) fn image_sighted_for_test(&self, image: (u64, u64)) -> bool {
        self.sightings.contains_key(&image)
    }

    /// Tests-only disagreement: replace one open original's collected
    /// origin so predicates that require it to equal the admission's
    /// origin can be exercised.
    #[cfg(test)]
    pub(crate) fn replace_collected_origin_for_test(
        &mut self,
        native: JournalNativeKey,
        origin: Option<joint_driver::CollectedCallOrigin>,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.collected_origin = origin;
        true
    }

    /// Tests-only disagreement: change one open original's function so
    /// the entry-versus-admission function checks can be exercised.
    #[cfg(test)]
    pub(crate) fn replace_open_function_for_test(
        &mut self,
        native: JournalNativeKey,
        function: u32,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.function = function;
        true
    }

    /// Tests-only missing terminal: drop one open original's staged END
    /// so the disposal path's expected-absent branch can be exercised.
    #[cfg(test)]
    pub(crate) fn clear_open_end_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.end = None;
        true
    }

    /// Tests-only post-frontier END: move one open original's staged END
    /// ordinal past the frame frontier, keeping its bytes. Only the
    /// END-ordinal check changes, so the stop-loss twin isolates it.
    #[cfg(test)]
    pub(crate) fn shift_open_end_past_frontier_for_test(
        &mut self,
        native: JournalNativeKey,
        frontier: u64,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        let Some(end) = entry.end.as_mut() else {
            return false;
        };
        end.ordinal = frontier.saturating_add(1);
        true
    }

    /// Tests-only post-frontier BEGIN: move one open original's BEGIN
    /// ordinal past the frame frontier. The H8Open ledger charge stays
    /// keyed at the original ordinal (re-keying is impossible: one
    /// H8Open row per operation), so on the END path the ledger link
    /// breaks too and custody refuses first; the incomplete and
    /// unclaimed paths check no ledger and isolate the ordinal alone.
    #[cfg(test)]
    pub(crate) fn shift_open_begin_past_frontier_for_test(
        &mut self,
        native: JournalNativeKey,
        frontier: u64,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.begin_ordinal = frontier.saturating_add(1);
        true
    }

    /// Tests-only staged abandon: attach a forged (but validator-clean)
    /// ABANDON terminal to one open original, so the stop-loss twin
    /// exercises the abandon arm with every other check passing.
    #[cfg(test)]
    pub(crate) fn pose_open_abandon_for_test(
        &mut self,
        native: JournalNativeKey,
        ordinal: u64,
    ) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_ABANDON_BYTES, JOURNAL_KIND_ABANDON, JOURNAL_REASON_STOP_CLEANUP,
            JOURNAL_VERSION,
        };
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let mut bytes = [0u8; JOURNAL_ABANDON_BYTES];
        bytes[0..2].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
        bytes[2..4].copy_from_slice(&(JOURNAL_ABANDON_BYTES as u16).to_le_bytes());
        bytes[4] = JOURNAL_KIND_ABANDON;
        bytes[8..16].copy_from_slice(&native.0.to_le_bytes());
        bytes[16..24].copy_from_slice(&native.1.to_le_bytes());
        bytes[24..32].copy_from_slice(&entry.begin.pid_tgid().to_le_bytes());
        bytes[32..40].copy_from_slice(&entry.image.0.to_le_bytes());
        bytes[40..48].copy_from_slice(&entry.image.1.to_le_bytes());
        bytes[48..52].copy_from_slice(&entry.begin.slot().to_le_bytes());
        bytes[52..56].copy_from_slice(&JOURNAL_REASON_STOP_CLEANUP.to_le_bytes());
        let Some(abandon) = p11scope_ebpf_common::object_journal::validate_abandon(&bytes) else {
            return false;
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.abandon = Some(StagedAbandon { ordinal, abandon });
        true
    }

    /// Tests-only corroborated return: mark one open original's return
    /// corroborated, so the stop-loss twin isolates that predicate.
    #[cfg(test)]
    pub(crate) fn pose_open_corroborated_for_test(
        &mut self,
        native: JournalNativeKey,
        value: u64,
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.corroborated_return = Some(value);
        true
    }

    /// Tests-only dropped lineage: clear one open original's resource
    /// reservation, so the stop-loss twin isolates that predicate.
    #[cfg(test)]
    pub(crate) fn clear_open_raw_resource_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.raw_resource = None;
        true
    }

    /// Tests-only late delivery: drop one open original's staged END,
    /// so the delayed-END twin isolates that predicate (BEGIN
    /// retained, ordinary return admitted, END not yet ingested).
    /// False unless the entry exists with a staged END to drop.
    #[cfg(test)]
    pub(crate) fn pose_drop_staged_end_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        if entry.end.is_none() {
            return false;
        }
        entry.end = None;
        true
    }

    /// Tests-only read of the physical return fence: the reserved
    /// namespaces and their fenced return timestamps, so the
    /// orphan-release twin pins the fence advance.
    #[cfg(test)]
    pub(crate) fn physical_return_floors_for_test(&self) -> BTreeMap<u64, u64> {
        self.physical_return_floors.clone()
    }

    /// Tests-only image disagreement: change one open original's image
    /// link without touching its BEGIN bytes (so its identity and every
    /// claim lookup still resolve), isolating the image checks.
    #[cfg(test)]
    pub(crate) fn replace_open_image_for_test(
        &mut self,
        native: JournalNativeKey,
        image: (u64, u64),
    ) -> bool {
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.image = image;
        true
    }

    /// Tests-only S1-only mark: flag one open original as S1-owned
    /// under its sole claimant (else its sole bound key), so the
    /// stop-loss twin exercises the other-owner skip arm.
    #[cfg(test)]
    pub(crate) fn pose_open_s1only_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let image = entry.image;
        let soles: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let key = if let [key] = soles.as_slice() {
            *key
        } else {
            let bound = self.image_keys.get(&image).cloned().unwrap_or_default();
            let [key] = bound.as_slice() else {
                return false;
            };
            *key
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.s1only_subject = Some(key);
        true
    }

    /// Tests-only broken ledger link: release one open original's H8Open
    /// charge, so the completed-staging ledger check fails while every
    /// other predicate passes.
    #[cfg(test)]
    pub(crate) fn release_open_ledger_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Tests-only dropped return floor: forget one open original's
    /// physical-return namespace floor, so the custody twin exercises
    /// the floor invariant without consuming any claim.
    #[cfg(test)]
    pub(crate) fn drop_open_return_floor_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        self.physical_return_floors.remove(&entry.begin.pid_tgid());
        true
    }

    /// Tests-only claim corruption: flip the sole claimant's return
    /// value for one open original, so the claim-shape check fails
    /// while identity, fingerprint and every END-derived predicate
    /// still pass. Refuses ambiguous shapes.
    #[cfg(test)]
    pub(crate) fn corrupt_claim_rv_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let soles: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let [key] = soles.as_slice() else {
            return false;
        };
        let Some(claim) = self
            .claims
            .edit()
            .get_mut(&identity)
            .and_then(|claimants| claimants.get_mut(key))
            .and_then(|mine| mine.front_mut())
        else {
            return false;
        };
        claim.rv ^= 0x00ff_00ff_00ff_00ff;
        true
    }

    /// Tests-only ambiguity: queue one more claim under the identity's
    /// sole claimant for one open original, cloning the front claim at
    /// `admission`. Unlike production admission this poses no image
    /// taint: the twin drives the ambiguity into the stop classifier
    /// instead. Refuses ambiguous shapes (use the keyed form to add a
    /// second key's claim).
    #[cfg(test)]
    pub(crate) fn pose_extra_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let soles: Vec<JournalDomainKey> = self
            .claims
            .get(&identity)
            .map(|claimants| claimants.keys().copied().collect())
            .unwrap_or_default();
        let [key] = soles.as_slice() else {
            return false;
        };
        self.pose_extra_claim_for_key_for_test(native, *key, admission)
    }

    /// Tests-only keyed ambiguity: queue one more claim under `key`
    /// for one open original's identity, cloning the front claim at
    /// `admission` (taint-free, like the sole form).
    #[cfg(test)]
    pub(super) fn pose_extra_claim_for_key_for_test(
        &mut self,
        native: JournalNativeKey,
        key: JournalDomainKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let Some(front) = self
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.values().next())
            .and_then(|mine| mine.front().copied())
        else {
            return false;
        };
        let mine = self
            .claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default();
        // The pose clones the front claim's filing pass, so it keeps
        // the production filing order (`claim_fingerprint`) only when
        // nothing filed later sits at the back: refuse loudly at the
        // pose rather than at a later prune.
        assert!(
            mine.back()
                .is_none_or(|last| last.filed_pass <= front.filed_pass),
            "a posed claim files in pass order"
        );
        mine.push_back(AdmittedJournalClaim { admission, ..front });
        self.claim_counts += 1;
        self.index_claim(key);
        true
    }

    /// Tests-only capable doom: the exact state a void's negative
    /// evidence leaves on one tracked key grounded in a capable frame
    /// (the void-doom arm of the recovery: refused, its capable death
    /// mark recorded, the global and the key's own fence at the
    /// consumed upper). The death rule never mints past it; only
    /// quarantine-end does.
    #[cfg(test)]
    pub(crate) fn pose_capable_doom_for_test(&mut self, proof: JournalDomainProof) -> bool {
        let lived = self.key_is_live(proof.key);
        if !self.keys.contains_key(&proof.key) {
            return false;
        }
        self.keys
            .edit()
            .get_mut(&proof.key)
            .expect("posed key")
            .refused = true;
        self.note_refused_mark(proof.key, true);
        self.claims_prune_dirty |= lived;
        let fenced = (*self.voided_through).max(self.consumed_through);
        *self.voided_through.edit() = fenced;
        let key_fence = self.keys[&proof.key].void_fence.max(fenced);
        self.keys
            .edit()
            .get_mut(&proof.key)
            .expect("posed key")
            .void_fence = key_fence;
        true
    }

    /// Tests-only fenced doom: the exact state a void's
    /// destroyed-proof fence leaves on a still-live key (fallback
    /// mark recorded, the global fence at the consumed upper) —
    /// live-flagged but unproductive, the shape the uses-quorum
    /// mint retires past. Unlike capable doom, the key keeps
    /// converting until the mint retires it.
    #[cfg(test)]
    pub(crate) fn pose_fenced_doom_for_test(&mut self, proof: &JournalDomainProof) -> bool {
        if !self.keys.contains_key(&proof.key) {
            return false;
        }
        let fenced = (*self.voided_through).max(self.consumed_through);
        if self.fence_destroyed_proof(proof, fenced).is_none() {
            return false;
        }
        *self.voided_through.edit() = fenced;
        true
    }

    /// Tests-only sibling key: bind one more live key to one open
    /// original's image (the p11-kit/two-instance shape), mirroring the
    /// production mint without any birth.
    #[cfg(test)]
    pub(crate) fn pose_sibling_key_for_test(&mut self, native: JournalNativeKey) -> bool {
        self.sibling_key_for_test(native).is_some()
    }

    /// Tests-only two-key claim: bind the sibling key (like
    /// [`Self::pose_sibling_key_for_test`]) and queue one claim under
    /// it for the open original's identity at `admission`.
    #[cfg(test)]
    pub(crate) fn pose_sibling_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(sibling) = self.sibling_key_for_test(native) else {
            return false;
        };
        self.pose_extra_claim_for_key_for_test(native, sibling, admission)
    }

    #[cfg(test)]
    pub(super) fn sibling_key_for_test(
        &mut self,
        native: JournalNativeKey,
    ) -> Option<JournalDomainKey> {
        let entry = self.open.get(&native)?;
        let image = entry.image;
        let sibling = JournalDomainKey {
            domain_tag: u64::MAX,
            caller: u32::MAX,
            cookie: image.0,
            exec: image.1,
            router: u64::MAX,
            incarnation: u32::MAX,
        };
        if self.keys.contains_key(&sibling) {
            return None;
        }
        self.keys
            .edit()
            .insert(sibling, JournalDomainState::default());
        self.image_keys
            .edit()
            .entry(image)
            .or_default()
            .push(sibling);
        self.note_binding_domain_tag(sibling);
        Some(sibling)
    }

    /// Tests-only END clock surgery: rewrite one open original's staged
    /// END event clock (timestamp and duration independently) through
    /// the real record validator, so the twin isolates the fingerprint
    /// (duration-only shift), timestamp (joint shift) and END-agreement
    /// (rewound timestamp) predicates. Full-form ENDs only.
    #[cfg(test)]
    pub(crate) fn shift_open_end_clock_for_test(
        &mut self,
        native: JournalNativeKey,
        ts_ns: u64,
        duration_ns: u64,
    ) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_COMMON_BYTES, JOURNAL_END_FULL_BYTES, decode_journal_record,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let Some(staged) = entry.end else {
            return false;
        };
        let raw = staged.end.raw_bytes();
        if raw.len() != JOURNAL_END_FULL_BYTES {
            return false;
        }
        let mut patched = [0u8; JOURNAL_END_FULL_BYTES];
        patched.copy_from_slice(raw);
        patched[JOURNAL_COMMON_BYTES..JOURNAL_COMMON_BYTES + 8]
            .copy_from_slice(&ts_ns.to_le_bytes());
        patched[JOURNAL_COMMON_BYTES + 8..JOURNAL_COMMON_BYTES + 16]
            .copy_from_slice(&duration_ns.to_le_bytes());
        let rows = publish_object_descriptors();
        let Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) =
            decode_journal_record(&patched, &rows)
        else {
            return false;
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.end = Some(StagedEnd {
            ordinal: staged.ordinal,
            end,
        });
        true
    }

    /// Tests-only END stamp surgery: flip one byte of one open
    /// original's staged END continuity entry stamp through the real
    /// record validator, so the twin isolates the END-agreement
    /// predicate (the stamp feeds nothing else on the path).
    /// Full-form ENDs only.
    #[cfg(test)]
    pub(crate) fn patch_open_end_stamp_for_test(&mut self, native: JournalNativeKey) -> bool {
        use p11scope_ebpf_common::object_journal::{
            JOURNAL_COMMON_BYTES, JOURNAL_END_FULL_BYTES, decode_journal_record,
        };
        use p11scope_ebpf_common::object_wire::publish_object_descriptors;
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let Some(staged) = entry.end else {
            return false;
        };
        let raw = staged.end.raw_bytes();
        if raw.len() != JOURNAL_END_FULL_BYTES {
            return false;
        }
        // Event (328) + continuity first word (8): the entry
        // stamp's first byte. Continuity is private helper data, so
        // the validator takes the patched record.
        const STAMP_AT: usize = JOURNAL_COMMON_BYTES + 328 + 8;
        let mut patched = [0u8; JOURNAL_END_FULL_BYTES];
        patched.copy_from_slice(raw);
        patched[STAMP_AT] ^= 0xff;
        let rows = publish_object_descriptors();
        let Some(p11scope_ebpf_common::object_journal::JournalRecord::End(end)) =
            decode_journal_record(&patched, &rows)
        else {
            return false;
        };
        let Some(mut entry) = self.open.get_mut(&native) else {
            return false;
        };
        entry.end = Some(StagedEnd {
            ordinal: staged.ordinal,
            end,
        });
        true
    }

    /// Tests-only END clock read: one open original's staged END
    /// (ordinal, event timestamp, event duration).
    #[cfg(test)]
    pub(crate) fn open_end_clock_for_test(
        &self,
        native: JournalNativeKey,
    ) -> Option<(u64, u64, u64)> {
        let entry = self.open.get(&native)?;
        let staged = entry.end?;
        let event = staged.end.payload_base().event;
        Some((staged.ordinal, event.ts_ns, event.duration_ns))
    }

    /// Tests-only vanished open: drop one open original's retained entry
    /// (with its ledger charge and census member) while keeping its
    /// claims, so the twin drives a staged head with no open entry.
    #[cfg(test)]
    pub(crate) fn drop_open_for_test(&mut self, native: JournalNativeKey) -> bool {
        let Some(entry) = self.take_open(native) else {
            return false;
        };
        self.retained_member_dec(
            identity_of_begin(&entry.begin),
            RetainedMember::Open(native),
        );
        self.ledger.release_h8open(entry.begin_ordinal);
        true
    }

    /// Tests-only slot read: one open original's attested slot, so the
    /// twin pins which call each counted loss consumed.
    #[cfg(test)]
    pub(crate) fn retained_start_slot_for_test(&self, native: JournalNativeKey) -> Option<u32> {
        self.open.get(&native).map(|entry| entry.begin.slot())
    }

    /// Tests-only image read: one open original's linked image, so the
    /// twin pins unattributed rows to their exact image.
    #[cfg(test)]
    pub(crate) fn retained_start_image_for_test(
        &self,
        native: JournalNativeKey,
    ) -> Option<(u64, u64)> {
        self.open.get(&native).map(|entry| entry.image)
    }

    /// Tests-only census size: total retained members (N6 pin: every
    /// `take_open` pairs with its `retained_member_dec`).
    #[cfg(test)]
    pub(crate) fn retained_census_len_for_test(&self) -> usize {
        self.retained_counts.values().map(Vec::len).sum()
    }

    /// Tests-only stale claim: file one unstaged claim under the
    /// image's sole bound key for one open original's identity,
    /// cloning the shape's front claim when one exists, else the
    /// adapter's first claim. The twin builds deterministic
    /// claimed-but-unstaged opens from unclaimed ones. Refuses
    /// multi-bound images and already-claimed shapes.
    #[cfg(test)]
    pub(crate) fn forge_stale_claim_for_test(
        &mut self,
        native: JournalNativeKey,
        admission: u64,
    ) -> bool {
        let Some(entry) = self.open.get(&native) else {
            return false;
        };
        let identity = identity_of_begin(&entry.begin);
        let image = entry.image;
        if self.claims.get(&identity).is_some() {
            return false;
        }
        let bound = self.image_keys.get(&image).cloned().unwrap_or_default();
        let [key] = bound.as_slice() else {
            return false;
        };
        let key = *key;
        let template = self
            .claims
            .get(&identity)
            .and_then(|claimants| claimants.values().next())
            .and_then(|mine| mine.front().copied())
            .or_else(|| {
                self.claims
                    .values()
                    .flat_map(|claimants| claimants.values())
                    .flat_map(|mine| mine.front().copied())
                    .next()
            });
        let Some(template) = template else {
            return false;
        };
        self.claims
            .edit()
            .entry(identity)
            .or_default()
            .entry(key)
            .or_default()
            .push_back(AdmittedJournalClaim {
                admission,
                ..template
            });
        self.claim_counts += 1;
        self.index_claim(key);
        true
    }

    /// Images with unconverted staging (open or refused) that no bound
    /// key accounts for: the input `has_unbound_staging` refuses on.
    #[cfg(test)]
    pub(crate) fn unbound_staging_images_for_test(&self) -> BTreeSet<(u64, u64)> {
        self.open
            .values()
            .filter(|entry| entry.converted_ticket.is_none())
            .map(|entry| entry.image)
            .chain(self.refused.iter().map(|refused| refused.image))
            .filter(|image| !self.image_keys.contains_key(image))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn retained_starts_for_test(&self) -> Vec<(u64, u64, u64)> {
        self.open
            .iter()
            .map(|(native, entry)| (native.0, native.1, entry.begin_ordinal))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn retained_start_bytes_for_test(
        &self,
        native: (u64, u64),
    ) -> Option<[u8; p11scope_ebpf_common::object_journal::JOURNAL_BEGIN_BYTES]> {
        self.open.get(&native).map(|entry| *entry.begin.bytes())
    }

    /// Read the canonical invocation store and its independent census.
    /// This inspection neither claims nor consumes an original admission.
    #[cfg(test)]
    pub(crate) fn invocation_claims_for_test(&self) -> (usize, Vec<(u64, JournalDomainProof)>) {
        let mut originals = Vec::new();
        for claimants in self.claims.values() {
            for (key, claims) in claimants {
                let proof = JournalDomainProof {
                    key: *key,
                    era: self.keys[key].era,
                };
                originals.extend(claims.iter().map(|claim| (claim.admission, proof)));
            }
        }
        originals.sort_unstable_by_key(|(admission, _)| *admission);
        (self.claim_counts, originals)
    }

    /// Test-only read of the per-claim cost counters: claim calls,
    /// retained-scan visits and prune runs.
    #[cfg(test)]
    pub(crate) fn test_claim_costs_for_test(&self) -> (u64, usize, u64) {
        (
            self.test_claim_calls,
            self.test_claim_scan_visits,
            self.test_prune_runs,
        )
    }

    /// Test-only reset of the per-claim cost counters.
    #[cfg(test)]
    pub(crate) fn reset_test_claim_costs_for_test(&mut self) {
        self.test_claim_calls = 0;
        self.test_claim_scan_visits = 0;
        self.test_prune_runs = 0;
    }

    /// Test-only phase-trace switch: off by default; while on, every
    /// claim records one duration sample.
    #[cfg(test)]
    pub(crate) fn set_phase_trace_for_test(&mut self, on: bool) {
        self.test_phase_trace = on.then(Vec::new);
    }

    /// Test-only drain of the recorded phase-trace samples.
    #[cfg(test)]
    pub(crate) fn take_phase_trace_for_test(&mut self) -> Vec<TestPhaseSample> {
        self.test_phase_trace.take().unwrap_or_default()
    }

    /// Test-only prune-skip oracle switch: off by default; while on,
    /// every skipped prune re-scans all claims to prove it would
    /// drop nothing.
    #[cfg(test)]
    pub(crate) fn set_prune_oracle_for_test(&mut self, on: bool) {
        self.test_prune_oracle = on;
    }

    /// Test-only record of one claim sample; a no-op while tracing is off.
    #[cfg(test)]
    pub(super) fn record_claim_trace_for_test(&mut self, start: std::time::Instant) {
        if let Some(trace) = self.test_phase_trace.as_mut() {
            trace.push(TestPhaseSample {
                phase: TestCostPhase::Claim,
                duration_ns: start.elapsed().as_nanos() as u64,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn fault_baseline_for_test(&self) -> Option<u64> {
        self.last_fault
    }

    #[cfg(test)]
    pub(crate) fn open_entry_size_for_test() -> usize {
        size_of::<OpenEntry>()
    }

    #[cfg(test)]
    pub(crate) fn retained_open_charges_for_test(&self) -> Vec<usize> {
        self.open
            .values()
            .map(|entry| {
                self.ledger
                    .h8_open_bytes_for_test(entry.begin_ordinal)
                    .expect("retained actual H8 charge")
            })
            .collect()
    }
}
