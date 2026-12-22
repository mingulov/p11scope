//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/instances.rs

use super::*;

/// The facts one completed call contributes to routing.
#[derive(Clone, Copy)]
pub(crate) struct CallFacts {
    /// Opaque caller token returned with a deferred resolution.
    pub(crate) token: u64,
    pub(crate) domain: NativeDomainId,
    /// The call's complete native entry identity.
    pub(crate) image: ImageIdentity,
    pub(crate) entry: InstanceStamp,
    pub(crate) ret: InstanceStamp,
    pub(crate) ip: EntryIp,
    /// The attached endpoint's file offset, when known: the IP must map to
    /// exactly this offset in its range.
    pub(crate) attached_offset: Option<u64>,
}

impl fmt::Debug for CallFacts {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CallFacts")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

/// Why a call has no instance. Finite and public-safe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum UnknownReason {
    ForeignDomain,
    AuthorityExhausted,
    InvalidImage,
    /// The call carries no valid stamp (not stamped, or no task).
    Unstamped,
    /// The endpoint has no watched file (calibration refused or tracking off).
    NoFile,
    /// The caller shares its mm with another process (CLONE_VM non-thread).
    SharedMm,
    /// The caller's record could not localize a watched file.
    Overflow,
    /// A local fault was recorded for the caller.
    LocalFault,
    /// Entry and return stamps differ: the call straddled a mutation.
    Straddle,
    /// The fault generation moved after the stamp was taken.
    FaultEra,
    /// A capture-wide sticky refusal is set.
    Sticky,
    /// The (process, file) latched a coverage self-check fault.
    CoverageFault,
    /// The stamp's epochs were never stably observed and never can be.
    Unobserved,
    /// The stamp's observation was evicted by newer epochs.
    Evicted,
    /// The IP lies in no range of the observation.
    IpOutside,
    /// The containing range is not executable.
    NotExecutable,
    /// The IP does not map to the attached file offset.
    OffsetMismatch,
    /// The containing range precedes every load base.
    Unpartitionable,
    /// The instance-record ceiling refused this partition.
    InstanceCapacity,
    /// The range ceiling refused this observation.
    RangeCapacity,
    /// The pending-join ceiling refused this call.
    PendingCapacity,
    /// A new cookie association exceeded retained original-pidfd capacity.
    BindingCapacity,
    /// The process was retired before the call could join.
    Retired,
}

impl UnknownReason {
    /// Finite vocabulary label for disclosure surfaces (gaps, counters).
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::ForeignDomain => "foreign_domain",
            Self::AuthorityExhausted => "authority_exhausted",
            Self::InvalidImage => "invalid_image",
            Self::Unstamped => "unstamped",
            Self::NoFile => "no_file",
            Self::SharedMm => "shared_mm",
            Self::Overflow => "overflow",
            Self::LocalFault => "local_fault",
            Self::Straddle => "straddle",
            Self::FaultEra => "fault_era",
            Self::Sticky => "sticky",
            Self::CoverageFault => "coverage_fault",
            Self::Unobserved => "unobserved",
            Self::Evicted => "evicted",
            Self::IpOutside => "ip_outside",
            Self::NotExecutable => "not_executable",
            Self::OffsetMismatch => "offset_mismatch",
            Self::Unpartitionable => "unpartitionable",
            Self::InstanceCapacity => "instance_capacity",
            Self::RangeCapacity => "range_capacity",
            Self::PendingCapacity => "pending_capacity",
            Self::BindingCapacity => "binding_capacity",
            Self::Retired => "retired",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Joined(InstanceId),
    /// Waiting for a stable observation of the stamp's epochs.
    Pending,
    Unknown(UnknownReason),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouterLimits {
    pub(crate) instances: usize,
    pub(crate) ranges: usize,
    pub(crate) pending: usize,
    pub(crate) observed_keys: usize,
    pub(crate) faulted_keys: usize,
    pub(crate) retired_cookies: usize,
}

impl Default for RouterLimits {
    fn default() -> Self {
        Self {
            instances: MAX_INSTANCES,
            ranges: MAX_RANGES,
            pending: MAX_PENDING,
            observed_keys: MAX_OBSERVED_KEYS,
            faulted_keys: MAX_FAULTED_KEYS,
            retired_cookies: MAX_RETIRED_COOKIES,
        }
    }
}

/// Outcome of one [`InstanceRouter::observe`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ObserveOutcome {
    ForeignDomain,
    InvalidImage,
    /// First stable observation of these epochs: partitions were minted.
    New,
    /// First observation after the image's first admitted call: the
    /// sighting quantum was wasted on an unadmitted slice, so this
    /// mints the birth quantum instead. Same continuity as
    /// `Continued` (partitions already exist); no retirement.
    AdmittedFirst,
    /// Continuity: same epochs with no new range, or a new epoch triple
    /// over the same merged mapping with the local epoch unchanged, no
    /// proven absence since, no latched absence overflow, and the
    /// storage_null counter unmoved since the key's last observation.
    /// The same instances continue. The global-only case additionally
    /// taints the continued entry (see the module marker docs); the
    /// outcome itself is unchanged.
    Continued,
    /// A range appeared at unchanged epochs: sticky coverage fault.
    CoverageFault,
    /// The observation's fault era is not the router's current era, or
    /// the scan was acquired before the current publication fence.
    StaleEra,
    /// The process cookie is retired.
    Retired,
    /// The range ceiling refused the observation.
    RangeCapacity,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct EpochKey {
    pub(super) local: u64,
    pub(super) global: u64,
    pub(super) fault: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ImageKey {
    pub(super) cookie: u64,
    pub(super) exec: u64,
}

impl From<ImageIdentity> for ImageKey {
    fn from(image: ImageIdentity) -> Self {
        Self {
            cookie: image.task_cookie,
            exec: image.exec_id,
        }
    }
}

impl fmt::Debug for ImageKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ImageKey(<private>)")
    }
}

impl fmt::Debug for EpochKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EpochKey(<private>)")
    }
}

impl EpochKey {
    pub(super) fn of(reading: &EpochReading) -> Self {
        Self {
            local: reading.local,
            global: reading.global,
            fault: reading.fault,
        }
    }

    /// Full observed values are validated against the stamp representation
    /// before retention. Equality cannot truncate an unrepresentable value.
    pub(super) fn matches(&self, stamp: &InstanceStamp) -> bool {
        self.local == u64::from(stamp.epoch)
            && self.global == u64::from(stamp.global)
            && self.fault == u64::from(stamp.fault)
    }

    /// Complete retained epochs are monotonic and representable; an older
    /// stamp can no longer gain an observation in this image and fault era.
    pub(super) fn supersedes(&self, stamp: &InstanceStamp) -> bool {
        self.local > u64::from(stamp.epoch)
            || self.global > u64::from(stamp.global)
            || self.fault > u64::from(stamp.fault)
    }
}

/// Standing of a retained birth receipt against the router's
/// current partition (see
/// [`InstanceRouter::birth_partition_standing`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BirthPartitionStanding {
    /// The receipt is still the newest accepted observation.
    Current,
    /// The same instance moved to newer epochs: the take validates
    /// the live re-read against these current epochs instead of the
    /// stale receipt.
    Continuous {
        /// The newest observation's epochs (sticky and record
        /// flags validated zero, like the receipt's).
        epochs: CompleteEpochs,
    },
    /// Truth broke with the receipt (remap, retirement, fence,
    /// fault or eviction): the birth is dead.
    Broken,
}

impl fmt::Debug for BirthPartitionStanding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Current => formatter.write_str("Current"),
            Self::Continuous { .. } => formatter.write_str("Continuous(<private>)"),
            Self::Broken => formatter.write_str("Broken"),
        }
    }
}

/// Partitions of one stable observation, keyed by load base.
#[derive(Clone, Debug)]
pub(crate) struct Observed {
    pub(super) epochs: EpochKey,
    pub(super) ranges: Vec<MapRange>,
    /// Load bases (offset-0 range starts, private) with minted IDs, ascending.
    pub(super) partitions: Vec<(Base, Option<InstanceId>)>,
    /// The scan pass's `INSTANCE_COUNT.storage_null` snapshot when this
    /// observation was recorded (`None` when the backend cannot read the
    /// counter). A global-only advance after this value moved mints.
    pub(super) storage_seen: Option<u64>,
    /// B17 W1: this entry continued across a global-only move, so a
    /// same-address unload+reload by a multi-threaded holder between the
    /// scans is not excluded. Sticky: same-triple refresh preserves it in
    /// place, later global-only entries inherit it, and only a genuine
    /// mint or eviction/retirement clears it (by replacing the entry).
    pub(super) continued_across_global: bool,
    /// This entry reused the previous era's instance across a hook-miss
    /// fault era: a same-address reload hidden by the miss is not
    /// excluded. Sticky like `continued_across_global`; the identity is
    /// disclosed once, on its first such reuse.
    pub(super) continued_across_miss: bool,
}

/// A private load-base address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Base(pub(super) u64);

impl fmt::Debug for Base {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Base(<private>)")
    }
}

#[derive(Clone, Debug)]
pub(super) struct PendingCall {
    pub(super) facts: CallFacts,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RouterCounters {
    pub(crate) joined: u64,
    pub(crate) observations: u64,
    pub(crate) continued: u64,
    /// B17 W1: observations that took the global-only continuation arm (a
    /// subset of `continued`, which keeps its existing both-arms total).
    pub(crate) continued_across_global: u64,
    /// B17 W1: calls that joined through a tainted entry (direct routes
    /// and pending resolutions alike; a subset of `joined`).
    pub(crate) joined_across_global: u64,
    /// Continued observations that consumed an admitted mark and
    /// reported `AdmittedFirst` (a subset of `continued`, which keeps
    /// its existing all-arms total).
    pub(crate) admitted_first: u64,
    /// Diagnostic-only admitted-mark funnel: mark attempts, refusals
    /// for an already-minted/pending key, refusals past the union
    /// cap, and coordinator admissions that found no binding for
    /// their image. Counts only; disclosed beside the stop line
    /// while stage timings are requested, never a contract.
    pub(crate) marks_attempted: u64,
    pub(crate) marks_refused_dup: u64,
    pub(crate) marks_refused_cap: u64,
    pub(crate) admission_binding_miss: u64,
    pub(crate) coverage_faults: u64,
    pub(crate) eras: u64,
    /// Era advances latched by a hook-program miss the capture loop had not
    /// yet covered with a fault raise (a subset of `eras`).
    pub(crate) miss_eras: u64,
    /// Fault-era advances the capture loop raised for hook misses only
    /// (scope round): the audit's skip-era take hit, so observations
    /// carried into the new era. A subset of `eras`, disjoint from
    /// `miss_eras`.
    pub(crate) skip_eras: u64,
    /// Saturating registry evictions (F3): keys dropped from a full
    /// registry. Observed late calls degrade to Pending/Unobserved; a
    /// faulted eviction latches refusal; a retired eviction compacts its
    /// negative identity into the permanent per-cookie ledger.
    pub(crate) observed_evictions: u64,
    pub(crate) faulted_evictions: u64,
    pub(crate) retired_evictions: u64,
    /// Proven absences that could not be recorded because the flag table
    /// was full. Each latches the overflow: the next observation that
    /// would otherwise continue mints instead (splitting the load
    /// lifetime whose break is missing) and consumes the latch, so one
    /// dropped flag costs at most one spurious split.
    pub(crate) absence_overflows: u64,
    /// Observations that reused the previous era's instance across a
    /// hook-miss fault era (same load and local epoch; continuity
    /// uncertain, disclosed once per identity).
    pub(crate) continued_across_miss_era: u64,
    /// Birth-retry arms that left their key unarmed because the
    /// retry table stayed full after this pass's corpse sweep (fail
    /// closed: the key offers its birth only after a later arm).
    /// Every one is disclosed by the Births tail (see
    /// [`InstanceRouter::take_retry_unarmed_at_cap`]).
    pub(crate) retry_unarmed_at_cap: u64,
}

pub(crate) struct ObservationLoss {
    pub(crate) image: ImageIdentity,
    pub(crate) file_slot: u32,
    pub(crate) ids: Vec<InstanceId>,
}

/// B17 W1 disclosure label (frozen by the D4 decision): a continued
/// instance whose global-only continuation cannot exclude a same-address
/// reload between the scans. Finite label only; never epochs, ranges or
/// addresses.
pub(crate) const RELOAD_NOT_EXCLUDED_LABEL: &str = "instance_reload_not_excluded";

/// One identity newly qualified by a global-only continuation, drained by
/// the owning adapter like [`ObservationLoss`]. Pushed once per identity —
/// on its first tainted continuation — so the queue is bounded by the
/// retained-history caps (each push names minted IDs, never re-pushed for
/// the same IDs), never a side table.
pub(crate) struct ReloadNotExcluded {
    pub(crate) image: ImageIdentity,
    pub(crate) file_slot: u32,
    pub(crate) ids: Vec<InstanceId>,
}
