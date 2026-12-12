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

/// The private probed runtime address of one call. Never rendered.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryIp(u64);

impl EntryIp {
    pub(crate) const fn new(raw: u64) -> Self {
        Self(raw)
    }
}

impl fmt::Debug for EntryIp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EntryIp(<private>)")
    }
}

/// One mapping range of a watched file in one process. Private addresses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MapRange {
    start: u64,
    end: u64,
    file_offset: u64,
    executable: bool,
}

impl MapRange {
    pub(crate) const fn new(start: u64, end: u64, file_offset: u64, executable: bool) -> Self {
        Self {
            start,
            end,
            file_offset,
            executable,
        }
    }

    fn contains(&self, ip: u64) -> bool {
        self.start <= ip && ip < self.end
    }
}

/// Whether two scans show the same mapping: the same file bytes at the
/// same addresses with the same permissions, after folding VMA
/// split/merge artifacts. Adjacent congruent runs merge; anything else
/// (rebased, resized, unmapped, remapped, repermissioned, overlapping
/// or reordered-beyond-sorting ranges) compares unequal, failing closed
/// toward a new instance. Stays inside the router: only the equality
/// bit leaves, never the addresses.
fn same_mapping(previous: &[MapRange], current: &[MapRange]) -> bool {
    fn merged(ranges: &[MapRange]) -> Vec<MapRange> {
        let mut sorted = ranges.to_vec();
        sorted.sort();
        let mut out: Vec<MapRange> = Vec::with_capacity(sorted.len());
        for range in sorted {
            let mergeable = out.last().is_some_and(|last: &MapRange| {
                last.end == range.start
                    && range.start > last.start
                    && last
                        .end
                        .checked_sub(last.start)
                        .and_then(|len| last.file_offset.checked_add(len))
                        == Some(range.file_offset)
                    && last.executable == range.executable
            });
            if mergeable {
                if let Some(last) = out.last_mut() {
                    last.end = range.end;
                }
            } else {
                out.push(range);
            }
        }
        out
    }
    merged(previous) == merged(current)
}

/// Q1(b): whether the witness's `INSTANCE_COUNT.storage_null` counter
/// provably moved between the key's last observation and the current
/// scan pass. Unknown on either side keeps the legacy rule: only a
/// proven move fails closed toward a new instance.
fn storage_moved_since(snapshot: Option<u64>, seen: Option<u64>) -> bool {
    matches!((snapshot, seen), (Some(now), Some(was)) if now != was)
}

impl fmt::Debug for MapRange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "MapRange(<private>, executable={})",
            self.executable
        )
    }
}

/// The ranges of one file (by its maps-visible `dev:ino`) in a parsed snapshot.
pub(crate) fn ranges_for(
    entries: &[MapEntry],
    major: u64,
    minor: u64,
    inode: u64,
) -> Vec<MapRange> {
    let mut ranges: Vec<MapRange> = entries
        .iter()
        .filter(|entry| {
            entry.inode == inode
                && entry.inode != 0
                && entry.device.major == major
                && entry.device.minor == minor
        })
        .map(|entry| {
            MapRange::new(
                entry.start,
                entry.end,
                entry.file_offset,
                entry.permissions[2] == b'x',
            )
        })
        .collect();
    ranges.sort();
    ranges
}

/// The physical identity of one mapped file as `stat()` through its
/// `/proc/<pid>/map_files/<start>-<end>` link reports it. The maps key
/// (`i_sb->s_dev`, `i_ino`) is NOT unique: on btrfs inode numbers are unique
/// only per subvolume, and overlay without xino shares inode numbers across
/// layers. The map_files link resolves the VMA's own file, so this compares
/// like for like with the calibration mapping of the pinned fd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MappedFileIdentity {
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

/// Keeps exactly the candidate ranges (selected by the non-unique maps key)
/// whose mapped file is the watched one. A colliding file's ranges are
/// dropped; any range whose identity cannot be read refuses the whole scan
/// (it may have changed under the read), never a silent keep.
pub(crate) fn confirm_identity(
    ranges: Vec<MapRange>,
    watched: MappedFileIdentity,
    mut stat: impl FnMut(u64, u64) -> Result<MappedFileIdentity, String>,
) -> Result<Vec<MapRange>, String> {
    let mut kept = Vec::with_capacity(ranges.len());
    for range in ranges {
        if stat(range.start, range.end)? == watched {
            kept.push(range);
        }
    }
    Ok(kept)
}

/// A capture-local load-instance identity. Public-safe: monotonic, never a
/// raw address, epoch or digest, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InstanceId(u64);

impl InstanceId {
    pub(crate) const fn get(self) -> u64 {
        self.0
    }

    /// Tests-only reference id (N1): production ids come only from
    /// the router.
    #[cfg(test)]
    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// One bracketed epoch reading for (process, watched file). Private epoch
/// keys: `Debug` is redacted.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct EpochReading {
    /// The process's image cookie read through its pidfd (proves the maps
    /// read named the same process; zero means none was assigned).
    pub(crate) cookie: u64,
    /// The process record's local epoch for this file (0 if absent).
    pub(crate) local: u64,
    /// The process record's flags (`instance::RECORD_*`).
    pub(crate) record_flags: u64,
    /// `G_EPOCH[file]`.
    pub(crate) global: u64,
    /// `INSTANCE_GEN[FAULT]`.
    pub(crate) fault: u64,
    /// `INSTANCE_GEN[STICKY]`.
    pub(crate) sticky: u64,
}

impl fmt::Debug for EpochReading {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EpochReading(<private>)")
    }
}

/// What one scan needs: epochs (record through a pidfd, global and fault
/// cells) and the watched file's ranges from `/proc/PID/maps`.
#[cfg(test)]
pub(crate) trait ScanReader {
    fn epochs(&mut self) -> Result<EpochReading, String>;
    fn ranges(&mut self) -> Result<Vec<MapRange>, String>;
}

/// A maps read bracketed by two equal epoch readings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StableObservation {
    pub(crate) file_slot: u32,
    pub(crate) reading: EpochReading,
    pub(crate) ranges: Vec<MapRange>,
    /// The router's publication fence as read before the scan started
    /// (as sealed by the full-image scan). A fault-era advance bumps the router's
    /// fence, so a scan cached across the reset observes as `StaleEra`
    /// even when its fault reading already matches the new era.
    pub(crate) fence: u64,
}

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScanRefusal {
    /// Every attempt saw an epoch move during the maps read.
    Unstable,
    /// The process has no image cookie (no identified call yet).
    NoCookie,
    Read(String),
}

/// The scan-validation protocol: epochs, maps, epochs again; accept only
/// equal brackets, retrying at most `tries` times.
///
/// `fence` is the router's current publication fence, read BEFORE the scan
/// starts, and is stamped onto the observation unchanged. The capture loop
/// audits only in its pump, so no reset can interleave a scan; a scan whose
/// observation is cached past a later fault-era advance then observes as
/// `StaleEra` (see [`InstanceRouter::observe`]). Stamping at observe time
/// instead would revalidate stale scans and defeat the fence.
#[cfg(test)]
pub(crate) fn stable_scan(
    reader: &mut impl ScanReader,
    file_slot: u32,
    tries: u32,
    fence: u64,
) -> Result<StableObservation, ScanRefusal> {
    for _ in 0..tries {
        let before = reader.epochs().map_err(ScanRefusal::Read)?;
        if before.cookie == 0 {
            return Err(ScanRefusal::NoCookie);
        }
        let mut ranges = reader.ranges().map_err(ScanRefusal::Read)?;
        let after = reader.epochs().map_err(ScanRefusal::Read)?;
        if before == after {
            ranges.sort();
            ranges.dedup();
            return Ok(StableObservation {
                file_slot,
                reading: before,
                ranges,
                fence,
            });
        }
    }
    Err(ScanRefusal::Unstable)
}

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

/// One sighted key's birth retry: the quantum of its first routed
/// call, once a call routes. The retry exists only until the key's
/// first call: that call's quantum may still offer one birth
/// (whichever of the call and the observation comes first in it),
/// and then the retry ends. A call-less key never offers: an offer
/// without a call guarantees `NoAdmission` (no staged input can
/// match it), spends a re-offer budget evicting, and the spent key
/// wedges the lane on futile retries instead of installing when its
/// first call arrives.
#[derive(Clone, Copy, Default)]
struct BirthRetry {
    first_call: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    /// Arm order (see `InstanceRouter::retry_arms`): a reseed re-arm
    /// leaves retries armed after it opened, which are already fresh.
    armed: u64,
}

/// Retry rows the at-cap corpse sweep may examine per scan pass
/// (see [`InstanceRouter::begin_scan_pass`]): the sweep resumes from
/// a cursor instead of walking the whole retry table per arm.
pub(crate) const RETRY_SWEEP_PER_PASS: usize = 64;

/// One key's outstanding re-offer spends, kept as the scan pass at
/// which they are fully repaid: one spend repays per pass, so the
/// outstanding count at pass `now` is `due - now`. Entries leave the
/// table at their due pass through the expiry index, never by a
/// sweep.
#[derive(Clone, Copy)]
struct ReofferSpend {
    due: u64,
}

/// Resume position of one image's reseed re-arm across Births
/// passes: the next file slot to re-arm, the last observed slot
/// when the re-arm opened (keys sighted above it later arm on their
/// own `New`), and the arm order then: a retry armed after the
/// re-arm opened (a new sighting or a fresh first call between
/// slices) is already fresh, so the walk leaves it to its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RearmCursor {
    next: u32,
    last: u32,
    opened: u64,
}

/// One re-arm slice: observed rows re-armed (each one leaf unit),
/// how many of them hold an armed retry afterwards, and the cursor
/// to resume from (`None`: the image is done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RearmSlice {
    pub(crate) rows: usize,
    pub(crate) rearmed: usize,
    pub(crate) rest: Option<RearmCursor>,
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
struct EpochKey {
    local: u64,
    global: u64,
    fault: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ImageKey {
    cookie: u64,
    exec: u64,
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

const COOKIE_LIMIT: usize = p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as usize;

/// Permanent negative metadata, bounded by the owning native domain's lifetime
/// tickets: 2 MiB exec watermarks plus two 32 KiB bitsets. Exec0 is valid.
struct RetirementLedger {
    through: Box<[u64]>,
    valid: Box<[u64]>,
    dead: Box<[u64]>,
}

impl RetirementLedger {
    fn new() -> Self {
        Self {
            through: vec![0; COOKIE_LIMIT].into_boxed_slice(),
            valid: vec![0; COOKIE_LIMIT / 64].into_boxed_slice(),
            dead: vec![0; COOKIE_LIMIT / 64].into_boxed_slice(),
        }
    }

    fn index(cookie: u64) -> Option<usize> {
        if cookie == 0 || cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT {
            None
        } else {
            Some(cookie as usize - 1)
        }
    }

    fn retire_image(&mut self, image: ImageKey) {
        if let Some(index) = Self::index(image.cookie) {
            self.through[index] = self.through[index].max(image.exec);
            self.valid[index / 64] |= 1 << (index % 64);
        }
    }

    fn retire_task(&mut self, cookie: u64) {
        if let Some(index) = Self::index(cookie) {
            self.dead[index / 64] |= 1 << (index % 64);
        }
    }

    fn retired(&self, image: ImageKey) -> bool {
        let Some(index) = Self::index(image.cookie) else {
            return true;
        };
        let bit = 1 << (index % 64);
        self.dead[index / 64] & bit != 0
            || self.valid[index / 64] & bit != 0 && image.exec <= self.through[index]
    }
}

impl fmt::Debug for EpochKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EpochKey(<private>)")
    }
}

impl EpochKey {
    fn of(reading: &EpochReading) -> Self {
        Self {
            local: reading.local,
            global: reading.global,
            fault: reading.fault,
        }
    }

    /// Full observed values are validated against the stamp representation
    /// before retention. Equality cannot truncate an unrepresentable value.
    fn matches(&self, stamp: &InstanceStamp) -> bool {
        self.local == u64::from(stamp.epoch)
            && self.global == u64::from(stamp.global)
            && self.fault == u64::from(stamp.fault)
    }

    /// Complete retained epochs are monotonic and representable; an older
    /// stamp can no longer gain an observation in this image and fault era.
    fn supersedes(&self, stamp: &InstanceStamp) -> bool {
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
struct Observed {
    epochs: EpochKey,
    ranges: Vec<MapRange>,
    /// Load bases (offset-0 range starts, private) with minted IDs, ascending.
    partitions: Vec<(Base, Option<InstanceId>)>,
    /// The scan pass's `INSTANCE_COUNT.storage_null` snapshot when this
    /// observation was recorded (`None` when the backend cannot read the
    /// counter). A global-only advance after this value moved mints.
    storage_seen: Option<u64>,
    /// B17 W1: this entry continued across a global-only move, so a
    /// same-address unload+reload by a multi-threaded holder between the
    /// scans is not excluded. Sticky: same-triple refresh preserves it in
    /// place, later global-only entries inherit it, and only a genuine
    /// mint or eviction/retirement clears it (by replacing the entry).
    continued_across_global: bool,
    /// This entry reused the previous era's instance across a hook-miss
    /// fault era: a same-address reload hidden by the miss is not
    /// excluded. Sticky like `continued_across_global`; the identity is
    /// disclosed once, on its first such reuse.
    continued_across_miss: bool,
}

/// A private load-base address.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Base(u64);

impl fmt::Debug for Base {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Base(<private>)")
    }
}

#[derive(Clone, Debug)]
struct PendingCall {
    facts: CallFacts,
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

/// Capture-owned instance registry and per-call router. `Debug` is redacted
/// (N5): image cookies key the registries, and the fault generation is a
/// private epoch, so only lengths, limits, finite flags and public-safe
/// counters render.
pub(crate) struct InstanceRouter {
    domain: NativeDomainId,
    limits: RouterLimits,
    /// (full image, file slot) -> retained observations, oldest first.
    observed: BTreeMap<(ImageKey, u32), VecDeque<Observed>>,
    /// (image, file) keys with an admitted call whose next observation
    /// mints the birth quantum. Consumed by that observation; a
    /// failed mint leaves the key unminted so the next admission
    /// re-marks it. Sighting mints (`New`) are unaffected.
    /// Union-capped with `admitted_minted` by the observed-keys cap:
    /// marks beyond it are refused, which fails closed to the old
    /// behavior.
    admitted_pending: BTreeSet<(ImageKey, u32)>,
    /// (image, file) keys whose admitted mint already installed: a
    /// second install for the same key refuses (AlreadySelected) and
    /// a second witness in the same domain would break the
    /// ready-domain binary search. Marks for these keys are refused;
    /// only retirement clears them.
    admitted_minted: BTreeSet<(ImageKey, u32)>,
    /// (image, file) keys sighted `New` that have had no routed call
    /// yet. A later continued observation of such a key carries that
    /// quantum's birth, so the quantum holding the key's first call can
    /// birth it (the cut precedes the image's first record, as for a
    /// same-pass `New`). The admitted mark arrives a pass too late for
    /// that: by then the image's own records are consumed. A retry
    /// fires at most once per quantum and ends with the quantum of the
    /// key's first routed call (see [`BirthRetry`]), a consumed or
    /// absence birth, an admission mark, eviction or retirement; it is
    /// capped by the observed-keys cap, where an unarmed key fails
    /// closed to the old behavior.
    birth_retry: MeteredMap<(ImageKey, u32), BirthRetry>,
    /// Resume point of the at-cap corpse sweep over `birth_retry`
    /// (the last examined key; the next sweep starts after it and
    /// wraps once).
    retry_sweep_cursor: Option<(ImageKey, u32)>,
    /// Retry rows the corpse sweep may still examine this scan pass
    /// (refilled to [`RETRY_SWEEP_PER_PASS`] by
    /// [`Self::begin_scan_pass`]). Spent: an arm at the cap fails
    /// closed (the key stays unarmed, the old full-table behavior).
    retry_sweep_budget: usize,
    /// Arms so far, in order: each arm or re-arm stamps its retry
    /// with the next value (see [`RearmCursor`]).
    retry_arms: u64,
    /// Reseed re-arms in progress: image -> the walk's cursor at its
    /// open (its span and arm stamp). A sliced re-arm acts as if it
    /// ran whole at its open, so the first call routed after the
    /// open becomes the key's usable call even when the walk has not
    /// reached its row yet (see [`Self::note_routed_call`]). The open
    /// span suffices: every row behind the walk was either restarted
    /// by it (armed after the open) or first sighted mid-walk and
    /// restamped then (see [`Self::leave_sighted_retry_to_open_walk`]),
    /// so no row behind it still holds an older stamp. Inserted by
    /// [`Self::open_rearm`], removed when the walk ends or the image
    /// retires; probed only.
    rearm_opened: BTreeMap<ImageKey, RearmCursor>,
    /// Unarmed-at-cap arms not yet disclosed (a subset of
    /// [`RouterCounters::retry_unarmed_at_cap`]).
    retry_unarmed_undisclosed: u64,
    /// Bounded re-offer budget per (image, file) key: how many
    /// times a transiently refused Joint birth already evicted
    /// this key's observation for a fresh mint. Entries are
    /// created only by [`Self::evict_for_birth_reoffer`], dropped
    /// at image/task retirement beside the sibling sets, and the
    /// table refuses past the observed-keys cap, so a long run
    /// cannot grow it without bound.
    birth_reoffers: MeteredMap<(ImageKey, u32), ReofferSpend>,
    /// Expiry index of `birth_reoffers`: (due pass, key) for every
    /// entry, so a pass repays exactly the entries falling due
    /// instead of sweeping the table.
    reoffer_expiry: MeteredMap<(u64, ImageKey, u32), ()>,
    /// Scan passes seen by [`Self::resume_reoffer_budgets`] (the
    /// re-offer repayment clock).
    reoffer_pass: u64,
    /// Keys whose first re-observation after a re-offer eviction
    /// must not carry a birth yet: the evicted instance's
    /// retirement (and its journal domain's refusal) lands in
    /// that same batch's audit, after its claim phase, so a
    /// birth claimed there would meet the still-live sibling
    /// key. The capture consumes the flag at that observation;
    /// the next admitted observation mints as usual.
    birth_reoffer_cooldown: BTreeSet<(ImageKey, u32)>,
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
    retired: BTreeSet<ImageKey>,
    /// Evicted image refusals and terminal task death remain permanent in
    /// this native domain. Ordinary fault eras never clear this ledger.
    retirement: RetirementLedger,
    authority_failed: bool,
    image_failed: bool,
    /// Original publication fence; checked advance or permanent refusal.
    fence: u64,
    pending: VecDeque<PendingCall>,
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
    next_id: u64,
    minted: usize,
    ranges: usize,
    unknown: BTreeMap<UnknownReason, u64>,
    counters: RouterCounters,
    /// Exact current partitions lost at the actual observation eviction.
    /// Nonempty entries contain unique minted IDs, so the lifetime bound is
    /// MAX_INSTANCES even when an adapter has not drained them yet.
    observation_losses: Vec<ObservationLoss>,
    /// Current scan pass's `INSTANCE_COUNT.storage_null` snapshot, set by
    /// the capture loop once per pass. `None` until the first snapshot
    /// (legacy backends never set it) keeps the legacy continuity rule.
    storage_snapshot: Option<u64>,
    /// B17 W1: identities newly qualified by a global-only continuation,
    /// drained by the owning adapter for the
    /// [`RELOAD_NOT_EXCLUDED_LABEL`] disclosure. Each entry is pushed once
    /// per identity, so the queue shares the retained-history bound.
    reload_not_excluded: Vec<ReloadNotExcluded>,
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
    /// Test-only join work meter: pending rows visited plus the ranges
    /// and partitions each routing decision compared.
    #[cfg(test)]
    join_units: std::sync::atomic::AtomicUsize,
    /// Test-only router visit meter: rows examined by
    /// router-map iterations (observed scans, retain sweeps,
    /// retirement clears) on any path. Atomic: the router is
    /// shared across threads. Same upper-bound rule as the
    /// registry meter. Never authority; compiled out otherwise.
    #[cfg(test)]
    test_router_visits: std::sync::atomic::AtomicUsize,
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

impl fmt::Debug for InstanceRouter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InstanceRouter")
            .field("limits", &self.limits)
            .field("observed_keys", &self.observed.len())
            .field("faulted_keys", &self.faulted.len())
            .field("faulted_overflowed", &self.faulted_overflowed)
            .field("retired_cookies", &self.retired.len())
            .field("pending", &self.pending.len())
            .field("sticky", &self.sticky)
            .field("absent_keys", &self.absent.len())
            .field("absence_overflowed", &self.absence_overflowed)
            .field("misses", &self.misses)
            .field("miss_latched", &self.miss_latched)
            .field("minted", &self.minted)
            .field("ranges", &self.ranges)
            .field("unknown", &self.unknown)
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
            admitted_pending: BTreeSet::new(),
            admitted_minted: BTreeSet::new(),
            birth_retry: MeteredMap::new(),
            retry_sweep_cursor: None,
            retry_sweep_budget: RETRY_SWEEP_PER_PASS,
            retry_arms: 0,
            rearm_opened: BTreeMap::new(),
            retry_unarmed_undisclosed: 0,
            birth_reoffers: MeteredMap::new(),
            reoffer_expiry: MeteredMap::new(),
            reoffer_pass: 0,
            birth_reoffer_cooldown: BTreeSet::new(),
            absent: BTreeSet::new(),
            absence_overflowed: false,
            faulted: BTreeSet::new(),
            faulted_overflowed: false,
            retired: BTreeSet::new(),
            retirement: RetirementLedger::new(),
            authority_failed: false,
            image_failed: false,
            fence: 0,
            pending: VecDeque::new(),
            fault: 0,
            sticky: 0,
            misses: 0,
            miss_latched: false,
            next_id: 1,
            minted: 0,
            ranges: 0,
            unknown: BTreeMap::new(),
            counters: RouterCounters::default(),
            observation_losses: Vec::new(),
            storage_snapshot: None,
            reload_not_excluded: Vec::new(),
            miss_era_pending: false,
            era_carry: BTreeMap::new(),
            carry_ranges: 0,
            #[cfg(test)]
            join_units: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            test_router_visits: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Join work done so far (test-only meter): pending rows visited
    /// and the ranges and partitions routing decisions compared.
    #[cfg(test)]
    pub(crate) fn join_units_for_test(&self) -> usize {
        self.join_units.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    fn meter_join(&self, units: usize) {
        self.join_units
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
            + self.birth_retry.visits_for_test()
            + self.birth_reoffers.visits_for_test()
            + self.reoffer_expiry.visits_for_test()
    }

    /// Test-only router visit meter reset.
    #[cfg(test)]
    pub(crate) fn reset_router_visits_for_test(&self) {
        self.test_router_visits
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.birth_retry.reset_visits_for_test();
        self.birth_reoffers.reset_visits_for_test();
        self.reoffer_expiry.reset_visits_for_test();
    }

    pub(crate) fn instances_minted(&self) -> usize {
        self.minted
    }

    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    /// Record an admitted call's (image, file): the next observation
    /// for a continued key reports `AdmittedFirst` once, minting the
    /// birth quantum the sighting slice wasted. Only the
    /// coordinator's admission path calls this (a bare join is not
    /// an admission). Idempotent; refused for already-minted keys
    /// and past the union cap (both fail closed to the old
    /// behavior: no quantum, no poison).
    pub(crate) fn mark_admitted(&mut self, image: ImageIdentity, file: u32) {
        self.counters.marks_attempted = self.counters.marks_attempted.saturating_add(1);
        let key = (ImageKey::from(image), file);
        // The retry stays armed across admission: the offer consumes
        // it (see `note_birth_offer`), so a call-less admission
        // still births when its first call routes instead of losing
        // the retry to a birth the observation never carried.
        if self.admitted_minted.contains(&key) || self.admitted_pending.contains(&key) {
            self.counters.marks_refused_dup = self.counters.marks_refused_dup.saturating_add(1);
            return;
        }
        let marked = self.admitted_pending.len() + self.admitted_minted.len();
        if marked >= self.limits.observed_keys {
            self.counters.marks_refused_cap = self.counters.marks_refused_cap.saturating_add(1);
            return;
        }
        self.admitted_pending.insert(key);
    }

    /// Count coordinator admissions that found no binding for their
    /// image (diagnostic-only funnel beside the mark counts).
    pub(crate) fn note_admission_binding_misses(&mut self, misses: u64) {
        self.counters.admission_binding_miss =
            self.counters.admission_binding_miss.saturating_add(misses);
    }

    /// Whether this key's continued observation still carries a birth:
    /// it was sighted `New` and its retry has not ended (see
    /// [`BirthRetry`]). Test-only: production decisions use
    /// [`Self::note_birth_offer`], [`Self::birth_sighting_may_offer`]
    /// and [`Self::end_birth_retry`].
    #[cfg(test)]
    pub(crate) fn birth_retry_armed(&self, image: ImageIdentity, file: u32) -> bool {
        let key = (ImageKey::from(image), file);
        self.birth_retry.contains_key(&key) && self.observed.contains_key(&key)
    }

    /// Whether this key's `New` or `AdmittedFirst` sighting may
    /// offer its birth: the key is observed, its retry is armed, and
    /// a call already routed (the birth arrives with its first call,
    /// never idle). A call-less sighting offers nothing but stays
    /// armed: the retry waits for the first call instead of spending
    /// a re-offer budget on a guaranteed `NoAdmission`.
    pub(crate) fn birth_sighting_may_offer(&self, image: ImageIdentity, file: u32) -> bool {
        let key = (ImageKey::from(image), file);
        self.observed.contains_key(&key)
            && self
                .birth_retry
                .get(&key)
                .is_some_and(|retry| retry.first_call.is_some())
    }

    /// Note that this key's observation offers a birth in `quantum`
    /// (a `New`, an `AdmittedFirst` or a retry). Returns whether a
    /// sighting retry may offer it: armed, and a call already routed.
    /// Unarmed keys, and armed keys with no call yet, note nothing.
    pub(crate) fn note_birth_offer(
        &mut self,
        image: ImageIdentity,
        file: u32,
        quantum: crate::semantics_objects::journal::joint_driver::RawQuantumIdentity,
    ) -> bool {
        let key = (ImageKey::from(image), file);
        if !self.observed.contains_key(&key) {
            return false;
        }
        if !self.birth_retry.contains_key(&key) {
            return false;
        }
        match self
            .birth_retry
            .get(&key)
            .and_then(|retry| retry.first_call)
        {
            // The first call's quantum offers its one birth; any later
            // quantum is past the first record: the retry ends.
            Some(call) => {
                self.birth_retry.remove(&key);
                call == quantum
            }
            // No call yet: offer nothing, stay armed. The first
            // routed call's quantum offers (see above); an idle
            // offer could never match an input.
            None => false,
        }
    }

    /// Note a call routed to this key in `quantum` (`None`: no
    /// collected quantum, so no birth can follow). The first call's
    /// quantum is kept for its one offer; later quanta keep it. A
    /// call with no retry yet pre-arms one (ticks route before they
    /// scan, so the first call lands before the first arming scan,
    /// and a later call re-arms after a consumed attempt): the
    /// pre-armed retry waits for the sighting that observes the key
    /// (or the next observation when already observed), offering once
    /// in the waiting call's quantum. A key that never scans again
    /// leaves a corpse that persists until its next scan: arm evicts
    /// only unobserved entries (still bounded: corpses ⊆ observed ≤
    /// cap). A rebirth for a sealed key refuses as a healthy
    /// duplicate instead of sealing twice.
    pub(crate) fn note_routed_call(
        &mut self,
        image: ImageIdentity,
        file: u32,
        quantum: Option<crate::semantics_objects::journal::joint_driver::RawQuantumIdentity>,
    ) {
        let key = (ImageKey::from(image), file);
        let Some(quantum) = quantum else {
            self.birth_retry.remove(&key);
            return;
        };
        if !self.birth_retry.contains_key(&key) {
            self.arm_birth_retry(key);
        }
        // A waiting retry's first call arms it afresh in arm order:
        // a reseed re-arm opened before this call leaves it (the
        // call came after the re-arm, as if the re-arm ran whole).
        // For the same reason a call held from before an open
        // re-arm, on a row observed in its span with a stamp older
        // than the open (a row the walk still restarts), is already
        // logically restarted: the first call after the open
        // replaces it, even before the walk gets there.
        let walk = self.rearm_opened.get(&key.0).copied();
        let pending_restart = walk.is_some_and(|walk| {
            (walk.next..=walk.last).contains(&key.1) && self.observed.contains_key(&key)
        });
        if self.birth_retry.get(&key).is_some_and(|retry| {
            retry.first_call.is_none()
                || (pending_restart && walk.is_some_and(|walk| retry.armed <= walk.opened))
        }) {
            let armed = self.next_retry_arm();
            if let Some(retry) = self.birth_retry.get_mut(&key) {
                retry.first_call = Some(quantum);
                retry.armed = armed;
            }
        }
    }

    /// End a key's sighting retry: its birth candidate was consumed
    /// (attempted, whatever the outcome). The key mints, cancelling
    /// any same-quantum admission mark, so later admissions stay plain
    /// continuations and no second birth is offered for the now-Joint
    /// key (at most one birth attempt per key). Capped like any mint:
    /// a pending mark swaps for the mint, otherwise the mint needs a
    /// free union slot.
    pub(crate) fn end_birth_retry(&mut self, image: ImageIdentity, file: u32) {
        let key = (ImageKey::from(image), file);
        self.birth_retry.remove(&key);
        let had_pending = self.admitted_pending.remove(&key);
        if had_pending
            || self.admitted_pending.len() + self.admitted_minted.len() < self.limits.observed_keys
        {
            self.admitted_minted.insert(key);
        }
    }

    /// The current partition count of one observed key (length
    /// metadata of its newest observation, a probe): what a birth
    /// re-offer for it walks. Zero for an unobserved key.
    pub(crate) fn reoffer_partitions(&self, image: ImageIdentity, file: u32) -> usize {
        self.observed
            .get(&(ImageKey::from(image), file))
            .and_then(|list| list.back())
            .map_or(0, |observation| observation.partitions.len())
    }

    /// Open one voided image's reseed re-arm: the cursor spans its
    /// observed files up to the last one observed now. `None` for an
    /// unknown or retired image (nothing to re-arm). A probe (one
    /// edge lookup), never a walk of the image's rows.
    pub(crate) fn open_rearm(&mut self, image: ImageIdentity) -> Option<RearmCursor> {
        let key = ImageKey::from(image);
        if self.image_retired(key) {
            return None;
        }
        let ((_, last), _) = self
            .observed
            .range((key, u32::MIN)..=(key, u32::MAX))
            .next_back()?;
        let cursor = RearmCursor {
            next: u32::MIN,
            last: *last,
            opened: self.retry_arms,
        };
        self.rearm_opened.insert(key, cursor);
        Some(cursor)
    }

    /// Re-arm the birth retry for at most `limit` observed files of
    /// one voided image from `cursor`, so each re-armed key's next
    /// continued observation offers one more birth for a reseed. The
    /// walk ranges over this owner's rows only (the (image, file)
    /// key orders owners together) and peeks one row past the slice
    /// to name the resume point. A retired image re-arms nothing.
    pub(crate) fn rearm_image_slice(
        &mut self,
        image: ImageIdentity,
        cursor: RearmCursor,
        limit: usize,
    ) -> RearmSlice {
        debug_assert!(limit > 0, "a re-arm slice processes at least one row");
        let key = ImageKey::from(image);
        if self.image_retired(key) {
            self.rearm_opened.remove(&key);
            return RearmSlice {
                rows: 0,
                rearmed: 0,
                rest: None,
            };
        }
        let files: Vec<u32> = self
            .observed
            .range((key, cursor.next)..=(key, cursor.last))
            .take(limit.saturating_add(1))
            .map(|((_, file), _)| *file)
            .collect();
        #[cfg(test)]
        self.meter_router_visits(files.len());
        let rest = files.get(limit).map(|next| RearmCursor {
            next: *next,
            ..cursor
        });
        let mut slice = RearmSlice {
            rows: 0,
            rearmed: 0,
            rest,
        };
        for file in files.into_iter().take(limit) {
            slice.rows += 1;
            let fresh = self
                .birth_retry
                .get(&(key, file))
                .is_some_and(|retry| retry.armed > cursor.opened);
            if !fresh {
                self.rearm_birth_retry((key, file));
            }
            if self.birth_retry.contains_key(&(key, file)) {
                slice.rearmed += 1;
            }
        }
        if slice.rest.is_none() {
            self.rearm_opened.remove(&key);
        }
        slice
    }

    /// Open reseed re-arms the router tracks (tests only).
    #[cfg(test)]
    pub(crate) fn rearm_open_len_for_test(&self) -> usize {
        self.rearm_opened.len()
    }

    /// Re-arm every observed file of one voided image in one call
    /// (tests only; the Joint machine re-arms in bounded slices).
    /// Returns how many keys re-armed.
    #[cfg(test)]
    pub(crate) fn rearm_image_for_reseed(&mut self, image: ImageIdentity) -> usize {
        let mut cursor = self.open_rearm(image);
        let mut rearmed = 0;
        while let Some(at) = cursor {
            let slice = self.rearm_image_slice(image, at, usize::MAX);
            rearmed += slice.rearmed;
            cursor = slice.rest;
        }
        rearmed
    }

    /// Arm the birth retry for a key just sighted `New`. A mint is
    /// always a new incarnation, so an existing entry restarts fresh:
    /// a dead incarnation's first call never spends the new one's
    /// offer. At the cap, entries whose observations were evicted go
    /// first; a still-full set leaves the key unarmed (the old
    /// behavior).
    fn arm_birth_retry(&mut self, key: (ImageKey, u32)) {
        // A present retry keeps its recorded first call (a pre-armed
        // retry already waits with it); only a reseed restarts fresh
        // (see `rearm_birth_retry`).
        if self.birth_retry.contains_key(&key) {
            return;
        }
        if self.birth_retry.len() >= self.limits.observed_keys {
            self.sweep_retry_corpse();
        }
        if self.birth_retry.len() < self.limits.observed_keys {
            let armed = self.next_retry_arm();
            self.birth_retry.insert(
                key,
                BirthRetry {
                    first_call: None,
                    armed,
                },
            );
        } else {
            // Fail closed, counted: the Births tail discloses it.
            self.counters.retry_unarmed_at_cap =
                self.counters.retry_unarmed_at_cap.saturating_add(1);
            self.retry_unarmed_undisclosed = self.retry_unarmed_undisclosed.saturating_add(1);
        }
    }

    /// A key first sighted while a reseed re-arm of its image is
    /// open, inside the open span, was not observed when the re-arm
    /// opened: a re-arm run whole at its open would never have
    /// restarted it. Its pre-armed retry (a call routed before the
    /// sighting) therefore keeps that call: restamp it in arm order
    /// so the walk leaves it. A probe, never a walk.
    fn leave_sighted_retry_to_open_walk(&mut self, key: (ImageKey, u32)) {
        let Some(walk) = self.rearm_opened.get(&key.0).copied() else {
            return;
        };
        if !(walk.next..=walk.last).contains(&key.1)
            || !self
                .birth_retry
                .get(&key)
                .is_some_and(|retry| retry.armed <= walk.opened)
        {
            return;
        }
        let armed = self.next_retry_arm();
        if let Some(retry) = self.birth_retry.get_mut(&key) {
            retry.armed = armed;
        }
    }

    /// Take the unarmed-at-cap arms not yet disclosed (see
    /// [`RouterCounters::retry_unarmed_at_cap`]). The Births tail
    /// takes once per pass; the terminal drains (every stop path's
    /// count read and the final dispatcher) take the remainder. Take
    /// semantics make every drain additive: each arm is disclosed
    /// exactly once.
    pub(crate) fn take_retry_unarmed_at_cap(&mut self) -> u64 {
        std::mem::take(&mut self.retry_unarmed_undisclosed)
    }

    /// Free one retry slot at the cap: examine retry rows from the
    /// sweep cursor (wrapping once past the end), dropping the first
    /// corpse found (a retry whose key has no observation), until one
    /// slot frees or this pass's sweep budget is spent. Each examined
    /// row costs one budget unit, so a scan pass examines at most
    /// [`RETRY_SWEEP_PER_PASS`] retry rows however many keys arm at
    /// the cap; the cursor resumes the walk next pass.
    fn sweep_retry_corpse(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        while self.retry_sweep_budget > 0 {
            let after = match self.retry_sweep_cursor {
                Some(cursor) => self
                    .birth_retry
                    .range((Excluded(cursor), Unbounded))
                    .next()
                    .map(|(key, _)| *key),
                None => None,
            };
            let Some(next) =
                after.or_else(|| self.birth_retry.range(..).next().map(|(key, _)| *key))
            else {
                return;
            };
            self.retry_sweep_budget -= 1;
            self.retry_sweep_cursor = Some(next);
            if !self.observed.contains_key(&next) {
                self.birth_retry.remove(&next);
                return;
            }
        }
    }

    /// Restart the birth retry for a reseed: unlike [`Self::arm_birth_retry`],
    /// a present retry restarts fresh, so a dead incarnation's first
    /// call never spends the new one's offer.
    fn rearm_birth_retry(&mut self, key: (ImageKey, u32)) {
        if self.birth_retry.contains_key(&key) {
            let armed = self.next_retry_arm();
            if let Some(retry) = self.birth_retry.get_mut(&key) {
                *retry = BirthRetry {
                    first_call: None,
                    armed,
                };
            }
            return;
        }
        self.arm_birth_retry(key);
    }

    /// Armed retries (tests only).
    #[cfg(test)]
    pub(crate) fn birth_retry_len_for_test(&self) -> usize {
        self.birth_retry.len()
    }

    /// The next arm in arm order.
    fn next_retry_arm(&mut self) -> u64 {
        self.retry_arms = self.retry_arms.saturating_add(1);
        self.retry_arms
    }

    /// Record a successful admitted mint: later admissions for the
    /// key stay plain continuations, so at most one birth per key
    /// ever reaches the seal. Infallible by construction: the key
    /// left the pending set at its observation, so the union never
    /// exceeds the cap by more than the in-flight note.
    pub(crate) fn note_minted(&mut self, image: ImageIdentity, file: u32) {
        self.admitted_minted.insert((ImageKey::from(image), file));
    }

    /// Resume every key's re-offer budget by one spend, once per
    /// scan pass. Budgets resume per pass (owner rule): a stuck key's
    /// re-offers pause while spent, then retry at one evict per pass
    /// instead of wedging the lane on futile retries forever. The
    /// per-key outstanding cap never rises (spends still stop at
    /// three); only time repays them.
    pub(crate) fn resume_reoffer_budgets(&mut self) {
        use std::ops::Bound::{Excluded, Unbounded};
        self.reoffer_pass = self.reoffer_pass.saturating_add(1);
        let floor = ImageKey { cookie: 0, exec: 0 };
        // Only entries falling due this pass: one index row each,
        // so a pass costs the repayments it makes, never the table.
        let due: Vec<(u64, ImageKey, u32)> = self
            .reoffer_expiry
            .range((
                Unbounded,
                Excluded((self.reoffer_pass.saturating_add(1), floor, u32::MIN)),
            ))
            .map(|(row, _)| *row)
            .collect();
        for row in due {
            self.reoffer_expiry.remove(&row);
            self.birth_reoffers.remove(&(row.1, row.2));
        }
    }

    /// Start one scan pass of router bookkeeping: refill the at-cap
    /// retry sweep budget and repay one re-offer spend per key. The
    /// capture calls this once per scan pass.
    pub(crate) fn begin_scan_pass(&mut self) {
        self.retry_sweep_budget = RETRY_SWEEP_PER_PASS;
        self.resume_reoffer_budgets();
    }

    /// Outstanding re-offer spends of one tabled key at this pass.
    fn reoffer_spent(&self, key: &(ImageKey, u32)) -> u8 {
        self.birth_reoffers.get(key).map_or(0, |spend| {
            u8::try_from(spend.due.saturating_sub(self.reoffer_pass)).unwrap_or(u8::MAX)
        })
    }

    /// Drop one key's re-offer entry together with its expiry row.
    fn drop_reoffer(&mut self, key: &(ImageKey, u32)) {
        if let Some(spend) = self.birth_reoffers.remove(key) {
            self.reoffer_expiry.remove(&(spend.due, key.0, key.1));
        }
    }

    /// Re-offer a transiently refused Joint birth: evict the
    /// key's current observation (the same disclosed loss as a
    /// capacity eviction) and clear its minted mark, so the next
    /// scan mints a fresh instance whose registration can carry
    /// a new birth. Only the birth coordinator calls this, and
    /// only for refusals that installed no grant and reached no
    /// seal, so at most one birth per key still reaches the seal:
    /// the evicted instance's feed was selected S1Only (or never
    /// registered) and the fresh instance is a distinct key.
    /// Bounded per key (see [`Self::resume_reoffer_budgets`]); a
    /// refused re-offer (unknown, retired, faulted, or budget
    /// spent) changes nothing.
    pub(crate) fn evict_for_birth_reoffer(&mut self, image: ImageIdentity, file: u32) -> bool {
        /// Re-offers per (image, file) key before the refusal is
        /// final. Small: each re-offer splits the instance row.
        const MAX_BIRTH_REOFFERS_PER_KEY: u8 = 3;
        let key = (ImageKey::from(image), file);
        if RetirementLedger::index(key.0.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.image_retired(key.0)
            || self.faulted.contains(&key)
            || !self.observed.contains_key(&key)
        {
            return false;
        }
        let spent = self.reoffer_spent(&key);
        if spent >= MAX_BIRTH_REOFFERS_PER_KEY
            || (spent == 0 && self.birth_reoffers.len() >= self.limits.observed_keys)
        {
            return false;
        }
        // One more spend repays one pass later: move the key's due
        // pass (and its expiry row) out by one.
        let due = self
            .reoffer_pass
            .saturating_add(u64::from(spent))
            .saturating_add(1);
        self.drop_reoffer(&key);
        self.birth_reoffers.insert(key, ReofferSpend { due });
        self.reoffer_expiry.insert((due, key.0, key.1), ());
        let evicted = self
            .observed
            .remove(&key)
            .expect("observed presence checked");
        #[cfg(test)]
        self.meter_router_visits(evicted.back().map_or(0, |o| o.partitions.len()));
        let ids: Vec<_> = evicted
            .back()
            .into_iter()
            .flat_map(|o| o.partitions.iter().filter_map(|(_, id)| *id))
            .collect();
        if !ids.is_empty() {
            self.observation_losses.push(ObservationLoss {
                image,
                file_slot: file,
                ids,
            });
        }
        self.ranges -= evicted.iter().map(|o| o.ranges.len()).sum::<usize>();
        self.absent.remove(&key);
        self.birth_retry.remove(&key);
        self.drop_carry(&key);
        self.admitted_minted.remove(&key);
        self.admitted_pending.remove(&key);
        self.birth_reoffer_cooldown.insert(key);
        self.counters.observed_evictions = self.counters.observed_evictions.saturating_add(1);
        self.debug_check_absent_subset();
        true
    }

    /// Consume the one-observation birth cooldown a re-offer
    /// eviction armed for this key. The capture calls this at
    /// the key's first re-observation and withholds that
    /// observation's birth cut when it returns true.
    pub(crate) fn take_birth_reoffer_cooldown(&mut self, image: ImageIdentity, file: u32) -> bool {
        self.birth_reoffer_cooldown
            .remove(&(ImageKey::from(image), file))
    }

    /// A continued observation for a marked key reports
    /// `AdmittedFirst` and consumes the mark; the mint site records
    /// the success with `note_minted`, while a failed mint leaves
    /// the key unminted so the next admission re-marks it.
    fn continued_outcome(&mut self, key: (ImageKey, u32)) -> ObserveOutcome {
        if self.admitted_pending.remove(&key) {
            self.counters.admitted_first = self.counters.admitted_first.saturating_add(1);
            ObserveOutcome::AdmittedFirst
        } else {
            ObserveOutcome::Continued
        }
    }

    /// Admitted-mint telemetry for the stop disclosure: observations
    /// that reported `AdmittedFirst`, and keys whose birth attached.
    /// Counts only.
    pub(crate) fn admitted_mint_counts(&self) -> (u64, usize) {
        (self.counters.admitted_first, self.admitted_minted.len())
    }

    /// Diagnostic-only mark funnel beside [`Self::admitted_mint_counts`]:
    /// mark attempts, duplicate refusals, cap refusals, and binding
    /// misses. Counts only.
    pub(crate) fn admitted_mark_funnel_counts(&self) -> (u64, u64, u64, u64) {
        (
            self.counters.marks_attempted,
            self.counters.marks_refused_dup,
            self.counters.marks_refused_cap,
            self.counters.admission_binding_miss,
        )
    }

    pub(crate) fn ranges_retained(&self) -> usize {
        self.ranges
    }

    /// Retained observed keys and the hook-miss carry (keys, ranges).
    #[cfg(test)]
    pub(crate) fn retained_keys_and_carry(&self) -> (usize, usize, usize) {
        (self.observed.len(), self.era_carry.len(), self.carry_ranges)
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Current partition IDs only, for the owning adapter's exact prior-ID
    /// retirement output. Older observations remain valid historical joins.
    pub(crate) fn current_instances(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
    ) -> Vec<InstanceId> {
        if domain != self.domain {
            return Vec::new();
        }
        self.observed
            .get(&(image.into(), file))
            .and_then(|list| list.back())
            .map(|observation| {
                #[cfg(test)]
                self.meter_router_visits(observation.partitions.len());
                observation
                    .partitions
                    .iter()
                    .filter_map(|(_, id)| *id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Standing of a retained birth receipt against the current
    /// partition: still newest, moved on with the same instance, or
    /// broken with it. Registration keeps demanding
    /// [`Self::current_partition_matches`]; a retained seal take
    /// validates a `Continuous` receipt against current truth
    /// instead of failing the stale receipt forever.
    pub(crate) fn birth_partition_standing(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
        epochs: CompleteEpochs,
        fence: u64,
        ids: &[InstanceId],
    ) -> BirthPartitionStanding {
        let image = ImageKey::from(image);
        if domain != self.domain
            || RetirementLedger::index(image.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.authority_failed
            || self.image_failed
            || self.sticky != 0
            || self.miss_latched
            || self.image_retired(image)
            || self.faulted.contains(&(image, file))
            || fence != self.fence
            || epochs.fault != self.fault
            || epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|value| value > u64::from(u32::MAX))
            || ids.is_empty()
        {
            return BirthPartitionStanding::Broken;
        }
        let Some(current) = self
            .observed
            .get(&(image, file))
            .and_then(|list| list.back())
        else {
            return BirthPartitionStanding::Broken;
        };
        if !current
            .partitions
            .iter()
            .filter_map(|(_, id)| *id)
            .eq(ids.iter().copied())
        {
            // New partitions minted past the birth (a remap, reload,
            // exec or new incarnation): the birth's instance is gone.
            return BirthPartitionStanding::Broken;
        }
        if current.epochs
            == (EpochKey {
                local: epochs.local,
                global: epochs.global,
                fault: epochs.fault,
            })
        {
            return BirthPartitionStanding::Current;
        }
        // Same instance at newer epochs (unattributable global churn
        // the router already disclosed as reload-not-excluded where
        // tainted): the take validates against current truth. A
        // same-triple refresh that merely preserved taint still
        // matches above, so only a genuine advance lands here.
        BirthPartitionStanding::Continuous {
            epochs: CompleteEpochs {
                local: current.epochs.local,
                global: current.epochs.global,
                fault: current.epochs.fault,
                sticky: 0,
                record_flags: 0,
            },
        }
    }

    /// Global/miss taint of the newest observation for one key,
    /// for take-twin setup assertions. `None` without an
    /// observation or for a foreign domain.
    #[cfg(test)]
    pub(crate) fn partition_back_taint(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
    ) -> Option<(bool, bool)> {
        if domain != self.domain {
            return None;
        }
        let image = ImageKey::from(image);
        self.observed
            .get(&(image, file))
            .and_then(|list| list.back())
            .map(|back| (back.continued_across_global, back.continued_across_miss))
    }

    /// Registration needs the newest exact accepted observation. Historical
    /// epoch keys remain usable for call history, never for this authority.
    pub(crate) fn current_partition_matches(
        &self,
        domain: NativeDomainId,
        image: ImageIdentity,
        file: u32,
        epochs: CompleteEpochs,
        fence: u64,
        ids: &[InstanceId],
    ) -> bool {
        let image = ImageKey::from(image);
        if domain != self.domain
            || RetirementLedger::index(image.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.authority_failed
            || self.image_failed
            || self.sticky != 0
            || self.miss_latched
            || self.image_retired(image)
            || self.faulted.contains(&(image, file))
            || fence != self.fence
            || epochs.fault != self.fault
            || epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|value| value > u64::from(u32::MAX))
            || ids.is_empty()
        {
            return false;
        }
        self.observed
            .get(&(image, file))
            .and_then(|list| list.back())
            .is_some_and(|current| {
                current.epochs
                    == EpochKey {
                        local: epochs.local,
                        global: epochs.global,
                        fault: epochs.fault,
                    }
                    && current
                        .partitions
                        .iter()
                        .filter_map(|(_, id)| *id)
                        .eq(ids.iter().copied())
            })
    }

    pub(crate) fn take_observation_losses(&mut self) -> Vec<ObservationLoss> {
        std::mem::take(&mut self.observation_losses)
    }

    /// Drains the identities newly qualified since the last drain. Draining
    /// reports the qualification; it never clears the sticky entry taint.
    pub(crate) fn take_reload_not_excluded(&mut self) -> Vec<ReloadNotExcluded> {
        std::mem::take(&mut self.reload_not_excluded)
    }

    pub(crate) fn refuse_image_pending(
        &mut self,
        domain: NativeDomainId,
        image: ImageIdentity,
        reason: UnknownReason,
    ) -> Vec<(u64, Route)> {
        if domain != self.domain {
            return Vec::new();
        }
        self.fail_pending(|call| call.facts.image == image, reason)
    }

    /// No scalar production adapter can declare task death. The private
    /// proof retains the exact original pin whose pidfd became READY.
    pub(crate) fn retire_task(
        &mut self,
        proof: crate::semantic_capture::TerminalTaskProof,
    ) -> Option<Vec<(u64, Route)>> {
        if proof.domain() != self.domain || RetirementLedger::index(proof.cookie()).is_none() {
            return None;
        }
        Some(self.retire_task_cookie(proof.cookie()))
    }

    /// The current publication fence for full-image sealing. Read before
    /// the scan starts; the consumer checks this exact original value again.
    pub(crate) fn fence(&self) -> u64 {
        self.fence
    }

    /// The next fault move was raised for a hook-program miss: that audit
    /// carries each key's newest observation into the new era, so an
    /// unchanged load re-proves onto its previous instance (continuity
    /// uncertain across the miss, disclosed) instead of minting.
    pub(crate) fn note_hook_miss_era(&mut self) {
        self.miss_era_pending = true;
    }

    fn clear_carry(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(self.era_carry.len());
        self.era_carry.clear();
        self.carry_ranges = 0;
    }

    fn drop_carry(&mut self, key: &(ImageKey, u32)) -> Option<Observed> {
        let old = self.era_carry.remove(key)?;
        self.carry_ranges -= old.ranges.len();
        Some(old)
    }

    /// Drop every observation and, with each, its key's birth
    /// retry: a retry belongs to the observed incarnation, so it
    /// leaves when the observation does (the callers meter the
    /// dropped rows; each retry drop is a point removal).
    fn clear_observations(&mut self) {
        for key in self.observed.keys() {
            self.birth_retry.remove(key);
        }
        self.observed.clear();
    }

    /// Evicts the first carried entry; false when the carry is empty.
    fn evict_one_carry(&mut self) -> bool {
        let Some((_, old)) = self.era_carry.pop_first() else {
            return false;
        };
        self.carry_ranges -= old.ranges.len();
        true
    }

    /// Makes room for one more observed key under `observed_keys`, which
    /// live and carried keys share: carried entries go first, then the
    /// oldest live key (its late calls degrade, its IDs are reported).
    fn make_room_for(&mut self, key: (ImageKey, u32)) {
        while self.observed.len() + self.era_carry.len() >= self.limits.observed_keys
            && !self.observed.contains_key(&key)
        {
            if self.evict_one_carry() {
                continue;
            }
            let Some(((owner, file_slot), evicted)) = self.observed.pop_first() else {
                break;
            };
            self.birth_retry.remove(&(owner, file_slot));
            let ids: Vec<_> = evicted
                .back()
                .into_iter()
                .flat_map(|o| o.partitions.iter().filter_map(|(_, id)| *id))
                .collect();
            if !ids.is_empty() {
                self.observation_losses.push(ObservationLoss {
                    image: ImageIdentity {
                        task_cookie: owner.cookie,
                        exec_id: owner.exec,
                    },
                    file_slot,
                    ids,
                });
            }
            self.ranges -= evicted.iter().map(|o| o.ranges.len()).sum::<usize>();
            self.absent.remove(&(owner, file_slot));
            self.counters.observed_evictions = self.counters.observed_evictions.saturating_add(1);
        }
        self.debug_check_absent_subset();
    }

    /// Moves the newest observation of every key with a minted instance
    /// into the carry (newer eras replace older carries), dropping keys
    /// whose latest scan proved the module unmapped, then bounds it.
    fn carry_observations(&mut self) {
        #[cfg(test)]
        self.meter_router_visits(self.observed.len());
        for (key, list) in std::mem::take(&mut self.observed) {
            self.drop_carry(&key);
            if self.absent.contains(&key) {
                continue;
            }
            let Some(back) = list.into_iter().next_back() else {
                continue;
            };
            if back.partitions.iter().all(|(_, id)| id.is_none()) {
                continue;
            }
            self.carry_ranges += back.ranges.len();
            self.era_carry.insert(key, back);
        }
        while self.era_carry.len() > self.limits.observed_keys
            || self.carry_ranges > self.limits.ranges
        {
            let Some((_, old)) = self.era_carry.pop_first() else {
                break;
            };
            self.carry_ranges -= old.ranges.len();
        }
    }

    pub(crate) fn counters(&self) -> RouterCounters {
        self.counters
    }

    /// Coverage-failure state for the stuck-transaction diagnostic only:
    /// (router image_failed, faulted key count, faulted-overflow latch).
    /// Test-visible; production behavior never reads it.
    #[cfg(test)]
    pub(crate) fn coverage_state_for_test(&self) -> (bool, usize, bool) {
        (
            self.image_failed,
            self.faulted.len(),
            self.faulted_overflowed,
        )
    }

    /// Borrow the real deferred route facts for Capture's original matching.
    /// Neither a copied pending queue nor an instance observation is minted.
    pub(crate) fn pending_facts(&self) -> impl Iterator<Item = &CallFacts> {
        // Lazy: bumps the full length at construction (an upper
        // bound when the caller stops early).
        #[cfg(test)]
        self.meter_router_visits(self.pending.len());
        self.pending.iter().map(|call| &call.facts)
    }

    /// Expiry retains the pending deque in place. The only router allocation
    /// is growth of the finite unknown-reason counter tree. Pinned Rust 1.99.1
    /// B-tree nodes hold 11 pairs and 12 edges; a whole internal node per
    /// existing/new entry plus a spare root dominates both retained and newly
    /// requested nodes. Tuple size conservatively includes key/value padding.
    /// These remain existing bounded H0 counter metadata; including their
    /// growth peak here does not transfer their lifetime to an S1 report lease.
    pub(crate) fn pending_expiry_storage_bytes(&self) -> Option<usize> {
        let node = 16usize
            .checked_add(11usize.checked_mul(std::mem::size_of::<(UnknownReason, u64)>())?)?
            .checked_add(12usize.checked_mul(std::mem::size_of::<usize>())?)?
            .checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)?;
        node.checked_mul(self.unknown.len().checked_add(2)?)
    }

    pub(crate) fn unknown_counts(&self) -> &BTreeMap<UnknownReason, u64> {
        &self.unknown
    }

    /// Apply the full current fault/sticky cells before routing. Required-hook
    /// health is audited by the Session owner; its failure calls
    /// `fail_image_coverage` and is never repaired by an ordinary era change.
    pub(crate) fn audit(&mut self, fault: u64, sticky: u64, misses: u64) -> Vec<(u64, Route)> {
        if self.authority_failed {
            return self.fail_pending(|_| true, UnknownReason::AuthorityExhausted);
        }
        if fault > u64::from(u32::MAX) || fault < self.fault {
            self.authority_failed = true;
            #[cfg(test)]
            self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
            self.clear_observations();
            self.clear_carry();
            self.absent.clear();
            self.absence_overflowed = false;
            self.ranges = 0;
            self.debug_check_absent_subset();
            return self.fail_pending(|_| true, UnknownReason::AuthorityExhausted);
        }
        let mut resolved = Vec::new();
        if sticky != 0 && self.sticky == 0 {
            resolved.extend(self.fail_pending(|_| true, UnknownReason::Sticky));
        }
        self.sticky |= sticky;
        let fault_moved = fault != self.fault;
        let misses_moved = misses != self.misses;
        self.misses = misses;
        if fault_moved {
            let Some(next_fence) = self.fence.checked_add(1) else {
                self.authority_failed = true;
                #[cfg(test)]
                self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
                self.clear_observations();
                self.clear_carry();
                self.absent.clear();
                self.absence_overflowed = false;
                self.ranges = 0;
                resolved.extend(self.fail_pending(|_| true, UnknownReason::AuthorityExhausted));
                self.debug_check_absent_subset();
                return resolved;
            };
            self.fault = fault;
            self.fence = next_fence;
            self.miss_latched = false;
            self.counters.eras = self.counters.eras.saturating_add(1);
            if std::mem::take(&mut self.miss_era_pending) {
                // Diagnostic-only (scope round): the fault moved for hook
                // misses only. Instrumentation only, never authority.
                self.counters.skip_eras = self.counters.skip_eras.saturating_add(1);
                self.carry_observations();
            } else {
                self.clear_carry();
            }
            #[cfg(test)]
            self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
            self.clear_observations();
            self.absent.clear();
            self.absence_overflowed = false;
            self.ranges = 0;
            resolved.extend(self.fail_pending(|_| true, UnknownReason::FaultEra));
        } else if misses_moved {
            // Legacy scalar backstop only: production uses complete same-object
            // Session health, and permanently fails on any required hook miss.
            self.miss_latched = true;
            self.counters.eras = self.counters.eras.saturating_add(1);
            self.counters.miss_eras = self.counters.miss_eras.saturating_add(1);
            self.clear_carry();
            #[cfg(test)]
            self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
            self.clear_observations();
            self.absent.clear();
            self.absence_overflowed = false;
            self.ranges = 0;
            resolved.extend(self.fail_pending(|_| true, UnknownReason::FaultEra));
        }
        self.miss_era_pending = false;
        self.debug_check_absent_subset();
        resolved
    }

    pub(crate) fn fail_image_coverage(&mut self) -> Vec<(u64, Route)> {
        self.image_failed = true;
        #[cfg(test)]
        self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
        self.clear_observations();
        self.clear_carry();
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        self.debug_check_absent_subset();
        self.fail_pending(|_| true, UnknownReason::CoverageFault)
    }

    /// The scoped twin of [`Self::fail_image_coverage`] for a collected
    /// quantum whose audit proves a bounded loss with stable eras: fail
    /// this quantum's history (observations cleared, every pending call
    /// shed as CoverageFault) without latching and without advancing the
    /// shared fault era. Clearing forces fresh scans, which mint from the
    /// still-authoritative live counters: the audit proves the loss is
    /// bounded and exactly quantified inside this quantum (exact
    /// malformed/discard deltas with a stable fault bracket and readable
    /// counters — `discarded()` counts kernel-discarded reservations the
    /// reader consumed, an exact count, not an unscoped gap); calls
    /// rejoin only on an exact epoch match, so continuity is re-proven
    /// rather than assumed (JK-22: one bad quantum must not void every
    /// key row). BPF-side faults still advance the era and still refuse
    /// old stamps globally.
    pub(crate) fn fail_quantum_coverage(&mut self) -> Vec<(u64, Route)> {
        #[cfg(test)]
        self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
        self.clear_observations();
        self.clear_carry();
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        self.debug_check_absent_subset();
        self.fail_pending(|_| true, UnknownReason::CoverageFault)
    }

    pub(crate) fn refuse_exhaustion(&mut self) -> Vec<(u64, Route)> {
        self.authority_failed = true;
        #[cfg(test)]
        self.meter_router_visits(self.observed.len().saturating_add(self.absent.len()));
        self.clear_observations();
        self.clear_carry();
        self.absent.clear();
        self.absence_overflowed = false;
        self.ranges = 0;
        self.debug_check_absent_subset();
        self.fail_pending(|_| true, UnknownReason::AuthorityExhausted)
    }

    fn image_retired(&self, image: ImageKey) -> bool {
        self.retired.contains(&image) || self.retirement.retired(image)
    }

    /// Whether this image is retired (task death or exec rebind). The
    /// capture's admission requeue skips retired images: no scan can
    /// admit them, so queueing would only waste scan slots.
    pub(crate) fn is_image_retired(&self, image: ImageIdentity) -> bool {
        self.image_retired(ImageKey::from(image))
    }

    /// Ends this image only. Eviction compresses its refusal into permanent
    /// per-cookie metadata, without retiring a surviving task or successor.
    /// Only admitted keys' pending calls shed as retired: a key no scan
    /// ever observed keeps its calls pending until a later counted refusal
    /// (expiry), instead of shedding on a retirement for an admission it
    /// never had. The retirement still marks, so late observations and
    /// newcomers refuse as before.
    pub(crate) fn retire_image(&mut self, image: ImageIdentity) -> Vec<(u64, Route)> {
        if RetirementLedger::index(image.task_cookie).is_none() {
            return Vec::new();
        }
        let key = ImageKey::from(image);
        // Snapshot the image's admitted files BEFORE dropping: the shed
        // below runs after the drop, when the predicate could no longer
        // tell an admitted key from a never-observed one.
        #[cfg(test)]
        self.meter_router_visits(
            self.observed
                .range((key, u32::MIN)..=(key, u32::MAX))
                .count(),
        );
        let admitted: BTreeSet<u32> = self
            .observed
            .range((key, u32::MIN)..=(key, u32::MAX))
            .map(|((_, file), _)| *file)
            .collect();
        self.retire_image_state(key);
        self.fail_pending(
            |call| {
                call.facts.image == image
                    && stamp_file(&call.facts).is_some_and(|file| admitted.contains(&file))
            },
            UnknownReason::Retired,
        )
    }

    /// Marks one image retired and drops its router state (observations,
    /// absence flags, admission and birth bookkeeping) without shedding
    /// its pending calls. Both retirement paths share this; each sheds
    /// only admitted keys' pending afterwards (see [`Self::retire_image`]).
    fn retire_image_state(&mut self, key: ImageKey) {
        self.rearm_opened.remove(&key);
        if self.limits.retired_cookies == 0 {
            self.retirement.retire_image(key);
        } else {
            if let Some(evicted) = evict_for_insert(
                &mut self.retired,
                &key,
                self.limits.retired_cookies,
                &mut self.counters.retired_evictions,
            ) {
                self.retirement.retire_image(evicted);
            }
            self.retired.insert(key);
        }
        // Range-collect one owner's keys per table, then drop
        // exactly those: the same entries the whole-map sweeps
        // removed, without walking other owners' rows.
        let owned = (key, u32::MIN)..=(key, u32::MAX);
        #[cfg(test)]
        self.meter_router_visits(self.observed.range(owned.clone()).count());
        let keys: Vec<_> = self
            .observed
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        for key in keys {
            if let Some(list) = self.observed.remove(&key) {
                self.ranges -= list.iter().map(|o| o.ranges.len()).sum::<usize>();
            }
        }
        // Six sibling drops below: one hoisted bump over the
        // dropped rows only.
        let absent: Vec<_> = self.absent.range(owned.clone()).copied().collect();
        let pending: Vec<_> = self
            .admitted_pending
            .range(owned.clone())
            .copied()
            .collect();
        let minted: Vec<_> = self.admitted_minted.range(owned.clone()).copied().collect();
        let retries: Vec<_> = self
            .birth_retry
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        let reoffers: Vec<_> = self
            .birth_reoffers
            .range(owned.clone())
            .map(|(key, _)| *key)
            .collect();
        let cooldowns: Vec<_> = self
            .birth_reoffer_cooldown
            .range(owned.clone())
            .copied()
            .collect();
        // The retry and re-offer walks above count themselves (their
        // tables meter every yielded row); the bump covers the rest.
        #[cfg(test)]
        self.meter_router_visits(
            absent
                .len()
                .saturating_add(pending.len())
                .saturating_add(minted.len())
                .saturating_add(cooldowns.len()),
        );
        for key in absent {
            self.absent.remove(&key);
        }
        for key in pending {
            self.admitted_pending.remove(&key);
        }
        for key in minted {
            self.admitted_minted.remove(&key);
        }
        for key in retries {
            self.birth_retry.remove(&key);
        }
        for key in reoffers {
            self.drop_reoffer(&key);
        }
        for key in cooldowns {
            self.birth_reoffer_cooldown.remove(&key);
        }
        self.debug_check_absent_subset();
    }

    #[cfg(test)]
    pub(crate) fn retire_process(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        self.retire_task_cookie(cookie)
    }

    // Accessible in production only through the adapter's sealed
    // original-pidfd terminal proof; tests exercise the same retirement body.
    // Only admitted keys' pending calls shed as retired (see
    // [`Self::retire_image`]); never-observed keys stay pending for a
    // later counted refusal. Resolution order is unchanged (exec 0 first).
    fn retire_task_cookie(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        if RetirementLedger::index(cookie).is_none() {
            return Vec::new();
        }
        self.retirement.retire_task(cookie);
        // Snapshot the task's admitted keys BEFORE dropping: the sheds
        // below run after the drop, when the predicate could no longer
        // tell an admitted key from a never-observed one.
        #[cfg(test)]
        self.meter_router_visits(self.observed.len());
        let admitted: BTreeSet<(ImageKey, u32)> = self
            .observed
            .keys()
            .filter(|(owner, _)| owner.cookie == cookie)
            .copied()
            .collect();
        let admitted_key = |image: &ImageIdentity, file: Option<u32>| {
            file.is_some_and(|file| admitted.contains(&(ImageKey::from(*image), file)))
        };
        self.retire_image_state(ImageKey::from(ImageIdentity {
            task_cookie: cookie,
            exec_id: 0,
        }));
        let mut resolved = self.fail_pending(
            |call| {
                call.facts.image.task_cookie == cookie
                    && call.facts.image.exec_id == 0
                    && admitted_key(&call.facts.image, stamp_file(&call.facts))
            },
            UnknownReason::Retired,
        );
        #[cfg(test)]
        self.meter_router_visits(self.observed.len());
        let keys: Vec<_> = self
            .observed
            .keys()
            .filter(|(owner, _)| owner.cookie == cookie)
            .copied()
            .collect();
        for key in keys {
            if let Some(list) = self.observed.remove(&key) {
                self.ranges -= list.iter().map(|o| o.ranges.len()).sum::<usize>();
            }
        }
        // Six sibling sweeps below: one hoisted bump over the plain
        // sets; the retry and re-offer tables meter their own sweeps.
        #[cfg(test)]
        self.meter_router_visits(
            self.absent
                .len()
                .saturating_add(self.admitted_pending.len())
                .saturating_add(self.admitted_minted.len())
                .saturating_add(self.birth_reoffer_cooldown.len()),
        );
        self.absent.retain(|(owner, _)| owner.cookie != cookie);
        self.admitted_pending
            .retain(|(owner, _)| owner.cookie != cookie);
        self.admitted_minted
            .retain(|(owner, _)| owner.cookie != cookie);
        self.birth_retry
            .retain(|(owner, _), _| owner.cookie != cookie);
        self.birth_reoffers
            .retain(|(owner, _), _| owner.cookie != cookie);
        self.reoffer_expiry
            .retain(|(_, owner, _), _| owner.cookie != cookie);
        self.birth_reoffer_cooldown
            .retain(|(owner, _)| owner.cookie != cookie);
        resolved.extend(self.fail_pending(
            |call| {
                call.facts.image.task_cookie == cookie
                    && admitted_key(&call.facts.image, stamp_file(&call.facts))
            },
            UnknownReason::Retired,
        ));
        self.debug_check_absent_subset();
        resolved
    }

    /// Records one stable observation and resolves pending calls that it
    /// decides. Same epochs + no new range = continuity; a new triple
    /// needs an unchanged mapping, an unchanged local epoch and no
    /// proven absence since, else it mints.
    pub(crate) fn observe(&mut self, proof: ImageScanProof) -> (ObserveOutcome, Vec<(u64, Route)>) {
        if proof.domain() != self.domain {
            return (ObserveOutcome::ForeignDomain, Vec::new());
        }
        let image = ImageKey::from(proof.image());
        let epochs = proof.epochs();
        self.observe_reading(
            image,
            StableObservation {
                file_slot: proof.file_slot(),
                reading: EpochReading {
                    cookie: proof.image().task_cookie,
                    local: epochs.local,
                    record_flags: epochs.record_flags,
                    global: epochs.global,
                    fault: epochs.fault,
                    sticky: epochs.sticky,
                },
                ranges: proof.ranges().to_vec(),
                fence: proof.fence(),
            },
        )
    }

    /// An upper bound on the elementary work (entries visited or
    /// compared) one [`Self::observe`] of `proof` does against the
    /// router as it stands: the epoch-list search, the appeared-range
    /// check, the mapping comparisons (sort and merge) against the back
    /// and carried observations, the partition mint, and every pending
    /// row's visit plus, for a matching row, its routing decision
    /// (lookups, epoch search, range and partition scans). Frees are
    /// not counted. A caller that pays this before observing has paid
    /// for every comparison the observation and its joins can make.
    pub(crate) fn observe_work_bound(&self, proof: &ImageScanProof) -> usize {
        let key = (ImageKey::from(proof.image()), proof.file_slot());
        let fresh = proof.ranges().len();
        let list = self.observed.get(&key);
        let entries = list.map_or(0, VecDeque::len);
        let widest = list
            .into_iter()
            .flatten()
            .map(|observed| observed.ranges.len() + observed.partitions.len())
            .max()
            .unwrap_or(0)
            // The new observation's own ranges and partitions.
            .max(fresh.saturating_mul(2));
        let back = list
            .and_then(VecDeque::back)
            .map_or(0, |observed| observed.ranges.len());
        let carried = self
            .era_carry
            .get(&key)
            .map_or(0, |observed| observed.ranges.len());
        let log = |n: usize| n.max(2).ilog2() as usize;
        let sort = |n: usize| n.saturating_mul(2 + log(n));
        // Fixed-cost lookups (sets and maps of bounded size) per decision.
        const LOOKUPS: usize = 8;
        let observation = LOOKUPS
            .saturating_add(entries)
            .saturating_add(fresh.saturating_mul(2 + log(widest)))
            .saturating_add(sort(back.saturating_add(fresh)))
            .saturating_add(sort(carried.saturating_add(fresh)))
            .saturating_add(fresh.saturating_mul(2));
        let route = LOOKUPS.saturating_add(entries).saturating_add(widest);
        observation.saturating_add(self.pending.len().saturating_mul(route))
    }

    #[cfg(test)]
    pub(crate) fn observe_legacy(
        &mut self,
        observation: StableObservation,
    ) -> (ObserveOutcome, Vec<(u64, Route)>) {
        let image = ImageKey {
            cookie: observation.reading.cookie,
            exec: 0,
        };
        self.observe_reading(image, observation)
    }

    /// Record that a scan proved the module unmapped for this (image,
    /// file) key. The next observation for the key mints instead of
    /// continuing, even over an unchanged mapping with an unchanged
    /// local epoch — except a mapped scan at unchanged epochs, which
    /// closes the window without minting (identical stamps could not
    /// route calls apart). Retired, faulted, invalid and never-observed
    /// keys are ignored: they hold no continuity to break. Flags record
    /// only for observed keys under the same cap, so the flag table
    /// cannot overflow; the full-table latch below stays as an
    /// unreachable backstop. Never allocates past the cap.
    pub(crate) fn note_proven_absence(&mut self, image: ImageIdentity, file: u32) {
        let key = ImageKey::from(image);
        if RetirementLedger::index(key.cookie).is_some() && file < instance::FILE_SLOTS {
            // A proven absence ends the carried load too: a later re-proof
            // mints, as it would within one era.
            self.drop_carry(&(key, file));
        }
        if RetirementLedger::index(key.cookie).is_none()
            || file >= instance::FILE_SLOTS
            || self.image_retired(key)
            || self.faulted.contains(&(key, file))
            || !self.observed.contains_key(&(key, file))
        {
            return;
        }
        if self.absent.contains(&(key, file)) {
            return;
        }
        if self.absent.len() < self.limits.observed_keys {
            self.absent.insert((key, file));
        } else {
            self.absence_overflowed = true;
            self.counters.absence_overflows = self.counters.absence_overflows.saturating_add(1);
        }
        self.debug_check_absent_subset();
    }

    /// Debug-only subset check: every flagged key holds a retained
    /// observation. Both sets share the `observed_keys` cap, so the
    /// flag table cannot overflow while this holds.
    fn debug_check_absent_subset(&self) {
        debug_assert!(
            self.absent
                .iter()
                .all(|key| self.observed.contains_key(key)),
            "absence flags stay a subset of observed keys"
        );
    }

    /// Records the scan pass's `INSTANCE_COUNT.storage_null` counter. The
    /// capture loop calls this once per pass; a global-only advance
    /// observed after the counter moved mints instead of continuing (fail
    /// closed on a possibly unattributed mapping change). `None` keeps
    /// the legacy rule for backends that cannot read the counter.
    pub(crate) fn note_storage_null(&mut self, snapshot: Option<u64>) {
        self.storage_snapshot = snapshot;
    }

    fn observe_reading(
        &mut self,
        image: ImageKey,
        observation: StableObservation,
    ) -> (ObserveOutcome, Vec<(u64, Route)>) {
        let file = observation.file_slot;
        if RetirementLedger::index(image.cookie).is_none() || file >= instance::FILE_SLOTS {
            return (ObserveOutcome::InvalidImage, Vec::new());
        }
        if self.authority_failed
            || self.image_failed
            || self.sticky != 0
            || observation.fence != self.fence
            || observation.reading.fault != self.fault
            || self.miss_latched
        {
            return (ObserveOutcome::StaleEra, Vec::new());
        }
        if self.image_retired(image) {
            return (ObserveOutcome::Retired, Vec::new());
        }
        if [
            observation.reading.local,
            observation.reading.global,
            observation.reading.fault,
        ]
        .into_iter()
        .any(|value| value > u64::from(u32::MAX))
            || observation.reading.record_flags != 0
        {
            return (ObserveOutcome::StaleEra, Vec::new());
        }
        if observation.reading.sticky != 0 {
            let resolved = self.audit(self.fault, observation.reading.sticky, self.misses);
            return (ObserveOutcome::StaleEra, resolved);
        }
        self.counters.observations += 1;
        let storage_snapshot = self.storage_snapshot;
        let epochs = EpochKey::of(&observation.reading);
        let key = (image, file);
        if self.faulted.contains(&key) {
            return (ObserveOutcome::CoverageFault, Vec::new());
        }
        if self.faulted_overflowed && !self.observed.contains_key(&key) {
            // P2-1: a tombstone was evicted, so this unknown key may be a
            // discredited one: refuse, never accept as a new incarnation.
            // Keys with a retained observation keep continuity below.
            return (ObserveOutcome::CoverageFault, Vec::new());
        }
        let existing = self
            .observed
            .get(&key)
            .and_then(|list| list.iter().find(|o| o.epochs == epochs))
            .map(|o| o.ranges.clone());
        let outcome = match existing {
            Some(ranges) => {
                // Ranges may only disappear at unchanged epochs (teardown at
                // exec/exit is not bumped); one that appears is a hook gap.
                let appeared = observation
                    .ranges
                    .iter()
                    .any(|range| ranges.binary_search(range).is_err());
                if appeared {
                    self.counters.coverage_faults += 1;
                    let evictions = self.counters.faulted_evictions;
                    let _ = evict_for_insert(
                        &mut self.faulted,
                        &key,
                        self.limits.faulted_keys,
                        &mut self.counters.faulted_evictions,
                    );
                    if self.counters.faulted_evictions != evictions {
                        // P2-1: capacity pressure evicted a discredited key
                        // the router can no longer name: latch refusal for
                        // every unknown key (fail closed; retained keys
                        // keep continuity). Capture-sticky, like the faults.
                        self.faulted_overflowed = true;
                    }
                    self.faulted.insert(key);
                    self.absent.remove(&key);
                    self.birth_retry.remove(&key);
                    if let Some(list) = self.observed.remove(&key) {
                        self.ranges -= list.iter().map(|o| o.ranges.len()).sum::<usize>();
                    }
                    self.debug_check_absent_subset();
                    let resolved = self.fail_pending(
                        |call| {
                            ImageKey::from(call.facts.image) == image
                                && stamp_file(&call.facts) == Some(file)
                        },
                        UnknownReason::CoverageFault,
                    );
                    return (ObserveOutcome::CoverageFault, resolved);
                }
                // A mapped scan at unchanged epochs closes an absence
                // window without minting: at identical stamps a mint could
                // not route calls apart (the router joins the first match),
                // so continuing is the only useful behavior.
                self.absent.remove(&key);
                // The scan re-observed these epochs now: refresh the
                // entry's storage reference, so only a LATER counter
                // move breaks continuity.
                if let Some(list) = self.observed.get_mut(&key)
                    && let Some(found) = list.iter_mut().find(|o| o.epochs == epochs)
                {
                    found.storage_seen = storage_snapshot;
                }
                self.counters.continued += 1;
                self.continued_outcome(key)
            }
            None => {
                // The first re-proof of this key in a later hook-miss era
                // consumes its carried observation whether or not it
                // matches. Carried entries count against the same private
                // range limit as live ones and give way first.
                let carried = if self.observed.contains_key(&key) {
                    None
                } else {
                    self.drop_carry(&key)
                };
                while self.ranges + self.carry_ranges + observation.ranges.len()
                    > self.limits.ranges
                    && self.evict_one_carry()
                {}
                if self.ranges + observation.ranges.len() > self.limits.ranges {
                    let resolved = self.fail_pending(
                        |call| {
                            ImageKey::from(call.facts.image) == image
                                && stamp_file(&call.facts) == Some(file)
                                && epochs.matches(&call.facts.entry)
                        },
                        UnknownReason::RangeCapacity,
                    );
                    return (ObserveOutcome::RangeCapacity, resolved);
                }
                // A new epoch triple continues the current partitions only
                // when the mapping is unchanged AND the process's own epoch
                // is unchanged: unattributable global churn is not a reload,
                // but a local move means the witness saw this process change
                // its mapping, so it always mints. A scan that proved the
                // module unmapped since (a recorded absence for this key)
                // also mints: the mapping may have been reloaded between
                // the scans. So does a move of the witness's storage_null
                // counter since the key's last observation: an unattributed
                // hook event may hide a real mapping change behind the
                // unchanged epochs. The merged comparison below folds
                // split/merge artifacts; a real remap, unmap, permission
                // change, exec or new incarnation still mints.
                let broken = self.absent.remove(&key);
                // A load whose ranges and local epoch match the carried
                // observation reuses its instance (and registry row), so a
                // miss storm never uses up the instance ceiling. A
                // same-address reload hidden inside the miss merges into
                // that row, which is why it is disclosed as uncertain. A
                // storage_null move since the carried observation is an
                // unattributed hook event that is not the miss: it mints,
                // as it does within one era.
                if let Some(previous) = carried.filter(|previous| {
                    !broken
                        && !storage_moved_since(storage_snapshot, previous.storage_seen)
                        && previous.epochs.local == epochs.local
                        && same_mapping(&previous.ranges, &observation.ranges)
                }) {
                    self.counters.continued += 1;
                    self.counters.continued_across_miss_era =
                        self.counters.continued_across_miss_era.saturating_add(1);
                    if !previous.continued_across_miss {
                        let ids: Vec<InstanceId> = previous
                            .partitions
                            .iter()
                            .filter_map(|(_, id)| *id)
                            .collect();
                        if !ids.is_empty() {
                            self.reload_not_excluded.push(ReloadNotExcluded {
                                image: ImageIdentity {
                                    task_cookie: image.cookie,
                                    exec_id: image.exec,
                                },
                                file_slot: file,
                                ids,
                            });
                        }
                    }
                    self.make_room_for(key);
                    self.ranges += observation.ranges.len();
                    // A reuse that also crosses a global-epoch move carries
                    // the global taint, as a global-only continuation does.
                    let across_global =
                        previous.continued_across_global || previous.epochs.global != epochs.global;
                    self.observed.entry(key).or_default().push_back(Observed {
                        epochs,
                        ranges: observation.ranges,
                        partitions: previous.partitions,
                        storage_seen: storage_snapshot,
                        continued_across_global: across_global,
                        continued_across_miss: true,
                    });
                    let resolved = self.resolve_pending(image, file);
                    let outcome = self.continued_outcome((image, file));
                    return (outcome, resolved);
                }
                let mut continued = self
                    .observed
                    .get(&key)
                    .and_then(|list| list.back())
                    .filter(|current| {
                        // The triple is new against every retained entry
                        // while local matches the back and fault matches
                        // the era, so the back's global necessarily moved:
                        // the comparison below names the arm global-only.
                        !broken
                            && !storage_moved_since(storage_snapshot, current.storage_seen)
                            && current.epochs.local == epochs.local
                            && current.epochs.global != epochs.global
                            && same_mapping(&current.ranges, &observation.ranges)
                    })
                    .map(|current| {
                        (
                            current.partitions.clone(),
                            current.continued_across_global,
                            current.continued_across_miss,
                        )
                    });
                if continued.is_some() && self.absence_overflowed {
                    // The flag table dropped a proven absence earlier, so
                    // some key's break is missing: split (mint) instead of
                    // joining, and consume the latch so one dropped flag
                    // costs at most one spurious split. Observations that
                    // mint for their own reasons leave the latch set.
                    self.absence_overflowed = false;
                    continued = None;
                }
                if let Some((partitions, back_tainted, back_miss)) = continued {
                    self.counters.continued += 1;
                    self.counters.continued_across_global =
                        self.counters.continued_across_global.saturating_add(1);
                    if !back_tainted {
                        // First tainted continuation of this identity: queue
                        // it once for the disclosure drain. Later
                        // continuations inherit the taint without re-queueing.
                        let ids: Vec<InstanceId> =
                            partitions.iter().filter_map(|(_, id)| *id).collect();
                        if !ids.is_empty() {
                            self.reload_not_excluded.push(ReloadNotExcluded {
                                image: ImageIdentity {
                                    task_cookie: image.cookie,
                                    exec_id: image.exec,
                                },
                                file_slot: file,
                                ids,
                            });
                        }
                    }
                    self.ranges += observation.ranges.len();
                    let list = self.observed.entry(key).or_default();
                    list.push_back(Observed {
                        epochs,
                        ranges: observation.ranges,
                        partitions,
                        storage_seen: storage_snapshot,
                        continued_across_global: true,
                        continued_across_miss: back_miss,
                    });
                    while list.len() > KEYS_PER_PROCESS_FILE {
                        if let Some(old) = list.pop_front() {
                            self.ranges -= old.ranges.len();
                        }
                    }
                    self.continued_outcome(key)
                } else {
                    let partitions = observation
                        .ranges
                        .iter()
                        .filter(|range| range.file_offset == 0)
                        .map(|range| (Base(range.start), self.mint()))
                        .collect();
                    self.ranges += observation.ranges.len();
                    self.make_room_for(key);
                    self.debug_check_absent_subset();
                    let list = self.observed.entry(key).or_default();
                    list.push_back(Observed {
                        epochs,
                        ranges: observation.ranges,
                        partitions,
                        storage_seen: storage_snapshot,
                        continued_across_global: false,
                        continued_across_miss: false,
                    });
                    while list.len() > KEYS_PER_PROCESS_FILE {
                        if let Some(old) = list.pop_front() {
                            self.ranges -= old.ranges.len();
                        }
                    }
                    let first_sighting = list.len() == 1;
                    if first_sighting {
                        self.leave_sighted_retry_to_open_walk(key);
                    }
                    self.arm_birth_retry(key);
                    ObserveOutcome::New
                }
            }
        };
        let resolved = self.resolve_pending(image, file);
        (outcome, resolved)
    }

    /// Routes one completed call: joined, pending (a scan is needed), or a
    /// finite unknown reason.
    pub(crate) fn route(&mut self, facts: CallFacts) -> Route {
        let (route, tainted) = self.decide(&facts, true);
        match route {
            Route::Pending => {
                if self.pending.len() >= self.limits.pending {
                    return self.unknown(UnknownReason::PendingCapacity);
                }
                self.pending.push_back(PendingCall { facts });
                Route::Pending
            }
            Route::Joined(_) => {
                self.counters.joined += 1;
                if tainted {
                    self.counters.joined_across_global =
                        self.counters.joined_across_global.saturating_add(1);
                }
                route
            }
            Route::Unknown(reason) => self.unknown(reason),
        }
    }

    /// Domain/identity and permanent authority failure precede call flags;
    /// clean equal stamps then require the current fault, a live full image,
    /// retained matching epochs and an executable range at the exact offset.
    /// The flag reports whether the route joined through a B17-tainted
    /// entry: true only for a `Joined` route whose stamp matched a
    /// continued-across-global entry (a tainted match that fails the range
    /// checks is an ordinary unknown, not a tainted join).
    fn decide(&self, facts: &CallFacts, may_wait: bool) -> (Route, bool) {
        use UnknownReason as U;
        let entry = facts.entry;
        if facts.domain != self.domain {
            return (Route::Unknown(U::ForeignDomain), false);
        }
        if RetirementLedger::index(facts.image.task_cookie).is_none() {
            return (Route::Unknown(U::InvalidImage), false);
        }
        if self.authority_failed {
            return (Route::Unknown(U::AuthorityExhausted), false);
        }
        if self.image_failed {
            return (Route::Unknown(U::CoverageFault), false);
        }
        if self.sticky != 0 {
            return (Route::Unknown(U::Sticky), false);
        }
        if entry.flags & instance::STAMP_VALID == 0 || entry.flags & instance::STAMP_NO_TASK != 0 {
            return (Route::Unknown(U::Unstamped), false);
        }
        if entry.flags & instance::STAMP_NO_FILE != 0
            || entry.file_slot_plus1 == 0
            || u32::from(entry.file_slot_plus1) > instance::FILE_SLOTS
        {
            return (Route::Unknown(U::NoFile), false);
        }
        if entry.flags & instance::STAMP_SHARED_MM != 0 {
            return (Route::Unknown(U::SharedMm), false);
        }
        if entry.flags & instance::STAMP_OVERFLOW != 0 {
            return (Route::Unknown(U::Overflow), false);
        }
        if entry.flags & instance::STAMP_LOCAL_FAULT != 0 {
            return (Route::Unknown(U::LocalFault), false);
        }
        if !instance::stamp_joinable(entry, facts.ret) {
            return (Route::Unknown(U::Straddle), false);
        }
        // The miss latch is consulted here, not plumbed per call: stamps
        // carry no miss count, so a miss increase between the call's entry
        // and its routing can only surface as a latched era at audit time.
        if entry.fault != self.fault as u32 || self.miss_latched {
            return (Route::Unknown(U::FaultEra), false);
        }
        let image = ImageKey::from(facts.image);
        if self.image_retired(image) {
            return (Route::Unknown(U::Retired), false);
        }
        let file = u32::from(entry.file_slot_plus1) - 1;
        let key = (image, file);
        if self.faulted.contains(&key) {
            return (Route::Unknown(U::CoverageFault), false);
        }
        if self.faulted_overflowed && !self.observed.contains_key(&key) {
            // P2-1: the overflow latch refuses unknown keys at route time
            // too, so an evicted tombstone can never re-join.
            return (Route::Unknown(U::CoverageFault), false);
        }
        let Some(list) = self.observed.get(&key) else {
            return if may_wait {
                (Route::Pending, false)
            } else {
                (Route::Unknown(U::Unobserved), false)
            };
        };
        if let Some(observed) = list.iter().find(|o| o.epochs.matches(&entry)) {
            #[cfg(test)]
            self.meter_join(observed.ranges.len() + observed.partitions.len());
            let route = route_ip(observed, facts);
            let tainted = observed.continued_across_global && matches!(route, Route::Joined(_));
            return (route, tainted);
        }
        let newest = list.back().expect("retained lists are never empty");
        let oldest = list.front().expect("retained lists are never empty");
        if newest.epochs.supersedes(&entry) {
            // Older than the newest observation and not retained: either it
            // was evicted, or it was never stable while current.
            if oldest.epochs.supersedes(&entry) && list.len() == KEYS_PER_PROCESS_FILE {
                return (Route::Unknown(U::Evicted), false);
            }
            return (Route::Unknown(U::Unobserved), false);
        }
        if may_wait {
            (Route::Pending, false)
        } else {
            (Route::Unknown(U::Unobserved), false)
        }
    }

    fn resolve_pending(&mut self, image: ImageKey, file: u32) -> Vec<(u64, Route)> {
        let mut resolved = Vec::new();
        let mut kept = VecDeque::with_capacity(self.pending.len());
        let pending = std::mem::take(&mut self.pending);
        #[cfg(test)]
        self.meter_router_visits(pending.len());
        for call in pending {
            #[cfg(test)]
            self.meter_join(1);
            if ImageKey::from(call.facts.image) != image || stamp_file(&call.facts) != Some(file) {
                kept.push_back(call);
                continue;
            }
            match self.decide(&call.facts, true) {
                (Route::Pending, _) => kept.push_back(call),
                (Route::Joined(id), tainted) => {
                    self.counters.joined += 1;
                    if tainted {
                        self.counters.joined_across_global =
                            self.counters.joined_across_global.saturating_add(1);
                    }
                    resolved.push((call.facts.token, Route::Joined(id)));
                }
                (Route::Unknown(reason), _) => {
                    self.note_unknown_n(reason, 1);
                    resolved.push((call.facts.token, Route::Unknown(reason)));
                }
            }
        }
        self.pending = kept;
        resolved
    }

    /// Ends every pending call that a scan could not decide (for example the
    /// process exited before any stable scan): returns them as unknown.
    pub(crate) fn expire_image(&mut self, image: ImageIdentity) -> Vec<(u64, Route)> {
        self.fail_pending(|call| call.facts.image == image, UnknownReason::Unobserved)
    }

    /// The same scoped expiry, streaming into Capture's already-paid output.
    /// Sorted image keys are a temporary index over the validated originals;
    /// they grant no observation, join or clean-prefix authority.
    pub(crate) fn expire_images_into(
        &mut self,
        images: &[(u64, u64)],
        resolved: &mut dyn FnMut(u64, Route),
    ) {
        self.fail_pending_into(
            &mut |call| {
                images
                    .binary_search(&(call.facts.image.task_cookie, call.facts.image.exec_id))
                    .is_ok()
            },
            UnknownReason::Unobserved,
            resolved,
        );
    }

    #[cfg(test)]
    pub(crate) fn expire_pending(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        self.expire_cookie(cookie)
    }

    /// Test-only pending-call pose for the guard-expiry seam: queues
    /// one pending call, so a posed waiter resolves through the
    /// production expiry path. Never production: real pendings route
    /// through takes.
    #[cfg(test)]
    pub(crate) fn pose_pending_for_test(&mut self, facts: CallFacts) {
        self.pending.push_back(PendingCall { facts });
    }

    /// The newest observation's recorded storage snapshot for one key, if
    /// the key holds any observation. Test seam for the Q1(b) reference.
    #[cfg(test)]
    pub(crate) fn storage_seen_for(&self, image: ImageIdentity, file: u32) -> Option<u64> {
        self.observed
            .get(&(ImageKey::from(image), file))
            .and_then(|list| list.back())
            .and_then(|back| back.storage_seen)
    }

    fn expire_cookie(&mut self, cookie: u64) -> Vec<(u64, Route)> {
        self.fail_pending(
            |call| call.facts.image.task_cookie == cookie,
            UnknownReason::Unobserved,
        )
    }

    fn fail_pending(
        &mut self,
        matches: impl Fn(&PendingCall) -> bool,
        reason: UnknownReason,
    ) -> Vec<(u64, Route)> {
        let mut resolved = Vec::new();
        self.fail_pending_into(&mut |call| matches(call), reason, &mut |token, route| {
            resolved.push((token, route));
        });
        resolved
    }

    fn fail_pending_into(
        &mut self,
        matches: &mut dyn FnMut(&PendingCall) -> bool,
        reason: UnknownReason,
        resolved: &mut dyn FnMut(u64, Route),
    ) {
        let mut count = 0u64;
        #[cfg(test)]
        self.meter_router_visits(self.pending.len());
        self.pending.retain(|call| {
            if !matches(call) {
                return true;
            }
            resolved(call.facts.token, Route::Unknown(reason));
            count += 1;
            false
        });
        self.note_unknown_n(reason, count);
    }

    fn mint(&mut self) -> Option<InstanceId> {
        if self.minted >= self.limits.instances || self.next_id == 0 {
            return None;
        }
        let id = InstanceId(self.next_id);
        self.next_id = self.next_id.checked_add(1)?;
        self.minted += 1;
        Some(id)
    }

    fn unknown(&mut self, reason: UnknownReason) -> Route {
        self.note_unknown_n(reason, 1);
        Route::Unknown(reason)
    }

    fn note_unknown_n(&mut self, reason: UnknownReason, count: u64) {
        // A zero count must not mint an entry (N4): the map holds observed
        // reasons only.
        if count == 0 {
            return;
        }
        let cell = self.unknown.entry(reason).or_default();
        *cell = cell.saturating_add(count);
    }
}

fn stamp_file(facts: &CallFacts) -> Option<u32> {
    u32::from(facts.entry.file_slot_plus1).checked_sub(1)
}

/// Makes room for `key` in a bounded key set: evicts the smallest key first
/// with a saturating counter. A key already present needs no room.
fn evict_for_insert<K: Ord + Clone>(
    set: &mut BTreeSet<K>,
    key: &K,
    limit: usize,
    evictions: &mut u64,
) -> Option<K> {
    let mut evicted = None;
    while set.len() >= limit && !set.contains(key) {
        let Some(first) = set.pop_first() else {
            break;
        };
        // Pops run smallest-first, so the last pop is the greatest evicted.
        evicted = Some(first);
        *evictions = evictions.saturating_add(1);
    }
    evicted
}

fn route_ip(observed: &Observed, facts: &CallFacts) -> Route {
    use UnknownReason as U;
    let ip = facts.ip.0;
    let Some(range) = observed.ranges.iter().find(|range| range.contains(ip)) else {
        return Route::Unknown(U::IpOutside);
    };
    if !range.executable {
        return Route::Unknown(U::NotExecutable);
    }
    // An unknown attached offset cannot be matched: fail closed. The
    // addition is checked: a wrapped offset must refuse, never join (N4).
    let mapped = ip
        .checked_sub(range.start)
        .and_then(|delta| delta.checked_add(range.file_offset));
    let Some(mapped) = mapped else {
        return Route::Unknown(U::OffsetMismatch);
    };
    if facts.attached_offset != Some(mapped) {
        return Route::Unknown(U::OffsetMismatch);
    }
    match observed
        .partitions
        .iter()
        .rev()
        .find(|(base, _)| base.0 <= range.start)
    {
        None => Route::Unknown(U::Unpartitionable),
        Some((_, None)) => Route::Unknown(U::InstanceCapacity),
        Some((_, Some(id))) => Route::Joined(*id),
    }
}

#[cfg(test)]
#[path = "instances_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "reload_witness_tests.rs"]
mod reload_witness_tests;
