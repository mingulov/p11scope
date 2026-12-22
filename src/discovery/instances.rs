//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Task 3 Stage A: load-instance continuity and per-call instance routing.
//!
//! A provider file can be loaded more than once in one process (`dlmopen`)
//! and unloaded/reloaded at the same address; file identity (`ModuleKey`)
//! cannot tell those apart. The native witness (`crates/ebpf/native/
//! instance_epoch.c`) keeps a per-(process, watched file) mutation epoch, a
//! per-file global epoch and a capture fault generation; every call carries
//! entry and return stamps of those three values plus its private entry IP.
//!
//! This module is the pure userspace half:
//!
//! - [`stable_scan`] brackets one `/proc/PID/maps` read with two epoch reads
//!   and accepts it only when they agree (a *stable observation*).
//! - [`InstanceRouter`] mints capture-local [`InstanceId`]s per load partition
//!   of a stable observation and joins a call to exactly one of them only when
//!   both stamps equal that observation's epochs, the fault era is current,
//!   and the entry IP lies in exactly one executable partition range at the
//!   attached file offset. Every other case is an explicit
//!   [`UnknownReason`], never a guess.
//!
//! Continuity is the identity of the mapping under an unchanged local
//! epoch: one instance per (caller incarnation, module mapping) for as
//! long as the process's own epoch is unchanged and the mapped file,
//! addresses, offsets and execute permissions are unchanged. A move of
//! only the per-file global epoch continues the current partitions
//! instead of minting: unattributable churn (other processes' mappings
//! of the same file, the observer's own identity probe) is not a reload.
//! A move of the local epoch always mints a new ID, even over identical
//! ranges: the witness attributed a mapping change to this process. A
//! real remap, unmap, permission change, exec or new incarnation still
//! mints. A scan that proves the module unmapped breaks continuity for
//! that (image, file) key, so the next scan mints even at an unchanged
//! local epoch. A move of the witness's storage_null counter since the
//! key's last observation also mints: an unattributed hook event may
//! hide a real mapping change behind unchanged epochs. Absence flags
//! record only for keys with a retained observation, so flagged keys
//! stay a subset of the observed keys under the same cap and the flag
//! table cannot overflow; the overflow latch stays as an unreachable
//! backstop. A range that
//! *appears* at an unchanged triple is impossible under hook completeness
//! and latches a sticky coverage fault for that (process, file). Only
//! the executable flag compares: a write-bit-only protection change
//! continues by design.
//!
//! Known limitation: the witness attributes a mapping change to a process
//! only while that process has a single live user task and no transient
//! holder of its memory map. A same-address unload and reload by a
//! multi-threaded process completed between two consecutive scans of it
//! can therefore keep the old ID. A same-address reload the witness
//! attributes (a local move), or that a scan observes as unmapped, never
//! revives the old IDs.
//!
//! B17 named marker: a global-only continuation (only the per-file global
//! epoch moved) taints the continued entry, counts the observation and
//! every call joining through it (`continued_across_global`,
//! `joined_across_global`), and yields the identity once through
//! [`InstanceRouter::take_reload_not_excluded`] for the
//! `instance_reload_not_excluded` disclosure. The keep is named, never
//! silent. The marker discloses undecidability — a threaded self-reload
//! *advances* `global` exactly like foreign churn — and proves neither a
//! reload nor its absence.
//!
//! Privacy (proposed allowlist-v3): entry IPs and map ranges are private,
//! generation-local routing inputs. Their `Debug` output is redacted, they
//! have no `Serialize`/`Display`, and only [`InstanceId`]s and finite
//! [`UnknownReason`]s leave this module.

use crate::attach::capture::NativeDomainId;
use crate::attach::image_query::{CompleteEpochs, ImageScanProof};
use crate::discovery::metered_map::MeteredMap;
use p11scope_ebpf_common::{ImageIdentity, InstanceStamp, instance};
use p11scope_manifest::maps::MapEntry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

mod birth_retry;
mod coverage;
mod observe;
mod ranges;
mod retirement;
mod route;
mod routing_types;
mod scan;

pub(crate) use self::birth_retry::*;
use self::observe::*;
pub(crate) use self::ranges::*;
use self::retirement::*;
pub(crate) use self::routing_types::*;
pub(crate) use self::scan::*;

/// Capture-wide instance-record ceiling (allowlist-v3 bounds, DR-16).
pub(crate) const MAX_INSTANCES: usize = 4_096;
/// Capture-wide retained executable/partition range ceiling (DR-16).
pub(crate) const MAX_RANGES: usize = 16_384;
/// Calls waiting for a stable observation (allowlist-v3 pending joins).
pub(crate) const MAX_PENDING: usize = 1_024;
/// Retained epoch keys per (process, file): older keys are evicted and their
/// late calls become [`UnknownReason::Evicted`].
pub(crate) const KEYS_PER_PROCESS_FILE: usize = 4;
/// Capture-wide exact-registry ceilings. Observed eviction degrades late
/// calls; a coverage tombstone eviction latches unknown-key refusal. Retired
/// image eviction compresses permanent per-cookie refusals into ~2.06 MiB
/// bounded negative metadata. Ordinary era changes clear positive observations and
/// advance a checked original-scan fence, never resetting negative metadata.
pub(crate) const MAX_OBSERVED_KEYS: usize = 4_096;
pub(crate) const MAX_FAULTED_KEYS: usize = 4_096;
pub(crate) const MAX_RETIRED_COOKIES: usize = 4_096;

/// Capture-owned instance registry and per-call router. `Debug` is redacted
/// (N5): image cookies key the registries, and the fault generation is a
/// private epoch, so only lengths, limits, finite flags and public-safe
/// counters render.
pub(crate) struct InstanceRouter {
    domain: NativeDomainId,
    limits: RouterLimits,
    /// (full image, file slot) -> retained observations, oldest first.
    observed: BTreeMap<(ImageKey, u32), VecDeque<Observed>>,
    faulted: BTreeSet<(ImageKey, u32)>,
    /// P2-1: a coverage-fault tombstone was evicted under capacity pressure.
    /// The router can no longer name the discredited key, so every unknown
    /// key (no retained observation) is refused with `CoverageFault` — fail
    /// closed. Capture-sticky: set once, never cleared (a fault-era advance
    /// clears observations, not the fault registry). Retained keys keep
    /// continuity; only unknown keys pay the availability cost — until a
    /// fault-era change clears all observations, after which every key is
    /// unknown and every observation and route is refused until the router
    /// is recreated. That total refusal is conservative and sound (the
    /// forgotten tombstones could be any of the cleared keys), and it is
    /// the documented price of bounding the fault registry.
    faulted_overflowed: bool,
    next_id: u64,
    minted: usize,
    ranges: usize,
    /// Current scan pass's `INSTANCE_COUNT.storage_null` snapshot, set by
    /// the capture loop once per pass. `None` until the first snapshot
    /// (legacy backends never set it) keeps the legacy continuity rule.
    storage_snapshot: Option<u64>,
    /// B17 W1: identities newly qualified by a global-only continuation,
    /// drained by the owning adapter for the
    /// [`RELOAD_NOT_EXCLUDED_LABEL`] disclosure. Each entry is pushed once
    /// per identity, so the queue shares the retained-history bound.
    reload_not_excluded: Vec<ReloadNotExcluded>,
    retries: birth_retry::BirthRetryState,
    /// (image, file) keys whose latest scan proved the module unmapped.
    /// The flag breaks continuity: the next observation for the key
    /// mints instead of continuing, even over an unchanged mapping with
    /// an unchanged local epoch. Any successful observation for the key
    /// consumes the flag; retained observations stay, so late calls
    /// stamped at the old epochs still join the old ID.
    absent: BTreeSet<(ImageKey, u32)>,
    /// Backstop for a proven absence that could not be recorded
    /// because the flag table was full. Unreachable while flags record
    /// only for observed keys: flagged keys stay a subset of the
    /// observed keys under the same cap. If ever latched, the next
    /// observation that would otherwise continue mints instead and
    /// consumes the latch — a best-effort split that cannot target
    /// the dropped key: it splits whichever key would continue next,
    /// not the key whose flag was dropped. Same-epoch scans neither
    /// mint nor consume (identical stamps cannot route calls apart).
    /// Cleared by every era reset beside `absent`. Bounded: one bit,
    /// no allocation past the cap.
    absence_overflowed: bool,
    authority_failed: bool,
    image_failed: bool,
    /// Original publication fence; checked advance or permanent refusal.
    fence: u64,
    fault: u64,
    sticky: u64,
    /// Last audited hook-program `recursion_misses` total. Any change the
    /// capture loop has not covered with a fault raise latches `miss_latched`.
    misses: u64,
    /// A miss arrived without a fault raise: no joins and no observations
    /// until the fault generation moves. Clearing alone would be unsound — a
    /// skipped relevant bump leaves stale epochs under changed ranges, which
    /// a fresh scan would accept as a new incarnation — so the latch holds
    /// until a kernel fault raise re-coheres the era.
    miss_latched: bool,
    /// Exact current partitions lost at the actual observation eviction.
    /// Nonempty entries contain unique minted IDs, so the lifetime bound is
    /// MAX_INSTANCES even when an adapter has not drained them yet.
    observation_losses: Vec<ObservationLoss>,
    /// The next fault move was raised for a hook-program miss (set by
    /// [`Self::note_hook_miss_era`], consumed by the next audit).
    miss_era_pending: bool,
    /// The newest observation of each key from before the last hook-miss
    /// eras, for the first re-proof in a later era: a matching load and
    /// local epoch reuse its instance instead of minting, so IDs stay
    /// bounded by distinct loads, not by eras. Bounded by the same
    /// observed-key and range ceilings as `observed`; any non-miss era,
    /// coverage failure, proven absence or retirement drops it.
    era_carry: BTreeMap<(ImageKey, u32), Observed>,
    carry_ranges: usize,
    retiring: retirement::RetirementState,
    routing: route::RoutingState,
    counters: RouterCounters,
    /// Test-only router visit meter: rows examined by
    /// router-map iterations (observed scans, retain sweeps,
    /// retirement clears) on any path. Atomic: the router is
    /// shared across threads. Same upper-bound rule as the
    /// registry meter. Never authority; compiled out otherwise.
    #[cfg(test)]
    test_router_visits: std::sync::atomic::AtomicUsize,
}

impl fmt::Debug for InstanceRouter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstanceRouter")
            .field("limits", &self.limits)
            .field("observed_keys", &self.observed.len())
            .field("faulted_keys", &self.faulted.len())
            .field("faulted_overflowed", &self.faulted_overflowed)
            .field("retired_cookies", &self.retiring.named())
            .field("pending", &self.routing.waiting())
            .field("sticky", &self.sticky)
            .field("absent_keys", &self.absent.len())
            .field("absence_overflowed", &self.absence_overflowed)
            .field("misses", &self.misses)
            .field("miss_latched", &self.miss_latched)
            .field("minted", &self.minted)
            .field("ranges", &self.ranges)
            .field("unknown", self.routing.unknown())
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

impl InstanceRouter {
    pub(crate) fn new(domain: NativeDomainId, limits: RouterLimits) -> Self {
        Self {
            domain,
            limits,
            observed: BTreeMap::new(),
            faulted: BTreeSet::new(),
            faulted_overflowed: false,
            next_id: 1,
            minted: 0,
            ranges: 0,
            storage_snapshot: None,
            reload_not_excluded: Vec::new(),
            retries: birth_retry::BirthRetryState::new(),
            absent: BTreeSet::new(),
            absence_overflowed: false,
            authority_failed: false,
            image_failed: false,
            fence: 0,
            fault: 0,
            sticky: 0,
            misses: 0,
            miss_latched: false,
            observation_losses: Vec::new(),
            miss_era_pending: false,
            era_carry: BTreeMap::new(),
            carry_ranges: 0,
            retiring: retirement::RetirementState::new(),
            routing: route::RoutingState::new(),
            counters: RouterCounters::default(),
            #[cfg(test)]
            test_router_visits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Join work done so far (test-only meter): pending rows visited
    /// and the ranges and partitions routing decisions compared.
    #[cfg(test)]
    pub(crate) fn join_units_for_test(&self) -> usize {
        self.routing
            .join_units
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    fn meter_join(&self, units: usize) {
        self.routing
            .join_units
            .fetch_add(units, std::sync::atomic::Ordering::Relaxed);
    }

    /// Test-only: count router rows a scan examined.
    #[cfg(test)]
    fn meter_router_visits(&self, rows: usize) {
        self.test_router_visits
            .fetch_add(rows, std::sync::atomic::Ordering::Relaxed);
    }

    /// Test-only router visit meter reading.
    #[cfg(test)]
    pub(crate) fn router_visits_for_test(&self) -> usize {
        self.test_router_visits
            .load(std::sync::atomic::Ordering::Relaxed)
            + self.retries.birth_retry.visits_for_test()
            + self.retries.birth_reoffers.visits_for_test()
            + self.retries.reoffer_expiry.visits_for_test()
    }

    /// Test-only router visit meter reset.
    #[cfg(test)]
    pub(crate) fn reset_router_visits_for_test(&self) {
        self.test_router_visits
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.retries.birth_retry.reset_visits_for_test();
        self.retries.birth_reoffers.reset_visits_for_test();
        self.retries.reoffer_expiry.reset_visits_for_test();
    }

    pub(crate) fn instances_minted(&self) -> usize {
        self.minted
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// The current publication fence for full-image sealing. Read before
    /// the scan starts; the consumer checks this exact original value again.
    pub(crate) fn fence(&self) -> u64 {
        self.fence
    }

    pub(crate) fn counters(&self) -> RouterCounters {
        self.counters
    }
}

#[cfg(test)]
#[path = "instances_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "reload_witness_tests.rs"]
mod reload_witness_tests;
