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
use scopekit_procfs::maps::MapEntry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

mod birth_retry;
mod coverage;
mod observations;
mod observe;
mod ranges;
mod retirement;
mod route;
mod router_counts;
mod routing_types;
mod scan;
mod standing;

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
    observations: observations::Observations,
    standing: standing::RouterStanding,
    retries: birth_retry::BirthRetryState,
    retiring: retirement::RetirementState,
    routing: route::RoutingState,
    counts: router_counts::RouterCounts,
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
            .field("observed_keys", &self.observations.key_count())
            .field("absent_keys", &self.observations.absence_count())
            .field(
                "absence_overflowed",
                &self.observations.absence_overflowed(),
            )
            .field("minted", &self.observations.minted())
            .field("ranges", &self.observations.ranges())
            .field("standing", &self.standing)
            .field("retired_cookies", &self.retiring.named())
            .field("pending", &self.routing.waiting())
            .field("unknown", self.routing.unknown())
            .field("counters", &self.counts.totals())
            .finish_non_exhaustive()
    }
}

impl InstanceRouter {
    pub(crate) fn new(domain: NativeDomainId, limits: RouterLimits) -> Self {
        Self {
            domain,
            limits,
            observations: observations::Observations::new(limits),
            standing: standing::RouterStanding::new(limits.faulted_keys),
            retries: birth_retry::BirthRetryState::new(),
            retiring: retirement::RetirementState::new(),
            routing: route::RoutingState::new(),
            counts: router_counts::RouterCounts::default(),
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
        self.observations.minted()
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// The current publication fence for full-image sealing. Read before
    /// the scan starts; the consumer checks this exact original value again.
    pub(crate) fn fence(&self) -> u64 {
        self.standing.fence()
    }

    pub(crate) fn counters(&self) -> RouterCounters {
        self.counts.totals()
    }
}

#[cfg(test)]
#[path = "instances_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "reload_witness_tests.rs"]
mod reload_witness_tests;
