//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Same-object fresh image queries and the only full-image scan seal.

use super::capture::{NativeDomainId, ReadWindow};
use crate::discovery::instances::MapRange;
use p11scope_ebpf_common::ImageIdentity;
use std::collections::BTreeMap;
use std::mem::size_of_val;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::time::Instant;

#[repr(C)]
#[derive(Clone, Copy)]
struct QueryRequest {
    generation: u64,
    cookie: u64,
    slot: u64,
}
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
struct QueryControl {
    generation: u64,
    deadline_ns: u64,
    visit_limit: u64,
    count: u64,
    visits: u64,
    emitted: u64,
    failed: u64,
}
// SAFETY: C-layout integer-only wire values admit all byte patterns.
unsafe impl aya::Pod for QueryRequest {}
unsafe impl aya::Pod for QueryControl {}
const _: () = assert!(size_of::<QueryRequest>() == 24);
const _: () = assert!(size_of::<QueryControl>() == 56);

const ABSENCE_MAPS_BYTES: usize = 8 * 1024 * 1024;
const ABSENCE_MAPS_ROWS: usize = crate::discovery::instances::MAX_RANGES;

/// Complete temporary envelope for ONE absence query/commit. This is only
/// storage geometry; it creates no identity or evidence. The caller reserves
/// it before native I/O and keeps it until all query buffers have dropped.
///
/// Vec growth can retain old capacity <N alongside replacement capacity <2N.
/// Count those requests, complete path bytes/padding, per-key ranges plus
/// aggregate growth/sort/confirmation, and the actual watched/readback copies.
pub(crate) fn absence_query_storage_bytes(
    watched_keys: usize,
    target_copy: usize,
    static_sides: usize,
) -> Option<usize> {
    use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING as PAD;
    fn growth<T>(count: usize) -> Option<usize> {
        count
            .checked_mul(3)?
            .checked_mul(size_of::<T>())?
            .checked_add(2 * crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)
    }
    // Rust 1.99.1 B-tree: eleven key/value slots, twelve child edges, with
    // three words covering the parent/index/length header and alignment.
    // Charging an internal node PER item also covers partially filled roots.
    fn tree_node<K, V>() -> Option<usize> {
        11usize
            .checked_mul(size_of::<K>().checked_add(size_of::<V>())?)?
            .checked_add(15 * size_of::<usize>())?
            .checked_add(crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING)
    }
    let maps = growth::<u8>(ABSENCE_MAPS_BYTES)?
        .checked_add(growth::<p11scope_manifest::maps::MapEntry>(
            ABSENCE_MAPS_ROWS,
        )?)?
        .checked_add(ABSENCE_MAPS_BYTES)?
        .checked_add(ABSENCE_MAPS_ROWS.checked_mul(PAD)?)?;
    // At most N candidates, one <=N per-key selection, sort scratch <=N,
    // and simultaneous candidate/confirmation vectors: six N capacities.
    let ranges = ABSENCE_MAPS_ROWS
        .checked_mul(6)?
        .checked_mul(size_of::<MapRange>())?
        .checked_add(6 * PAD)?;
    let watched = watched_keys
        .checked_mul(size_of::<p11scope_manifest::maps::ObjectKey>())?
        .checked_add(PAD)?
        .checked_add(target_copy)?;
    // current_static_sides' collect/sort buffer and one internal-node bound
    // per original side; descriptor readback retains no owned text.
    let readback = static_sides
        .checked_mul(
            4usize
                .checked_mul(size_of::<super::StaticEndpoint>())?
                .checked_add(tree_node::<super::StaticEndpoint, ()>()?)?,
        )?
        .checked_add(4 * PAD)?
        .checked_add(growth::<p11scope_ebpf_common::SlotSemantics>(
            crate::kinds::DESCRIPTORS.len(),
        )?)?;
    // One-image query: old request-map keys (<=QUERY_LIMIT), one requested
    // cookie, an image+END stream, and one image B-tree node. Proc stat and
    // ftrace sysctl are kernel records within a page, including grow overlap.
    // The conservative deadline also samples clock-origin comparability:
    // two `read_link` path buffers and one `read_to_string` offsets text,
    // each charged within a page including grow overlap.
    let native = growth::<u8>(4096)?
        .checked_add(growth::<u8>(4096)?)?
        .checked_add(growth::<u8>(4096)?)?
        .checked_add(growth::<u64>(QUERY_LIMIT)?)?
        .checked_add(growth::<u64>(1)?)?
        .checked_add(growth::<u8>(2 * ROW_LEN)?)?
        .checked_add(tree_node::<u64, ImageIdentity>()?)?
        .checked_add(tree_node::<u64, ()>()?)?
        .checked_add(growth::<u8>(4096)?.checked_mul(2)?)?
        .checked_add(growth::<(&'static str, super::instance::HookStats)>(
            super::instance::INSTANCE_PROGRAMS.len(),
        )?)?
        .checked_add(
            super::instance::INSTANCE_PROGRAMS
                .len()
                .checked_mul(tree_node::<&'static str, ()>()?)?,
        )?;
    maps.checked_add(ranges)?
        .checked_add(watched)?
        .checked_add(readback)?
        .checked_add(native)
}

/// One retained same-object query program. Requests are immutable while a
/// run is open; the exclusive Session borrow serializes configuration/runs.
pub(super) struct ImageQueryOwner {
    domain: NativeDomainId,
    generation: u64,
    pidfd_selector: bool,
}
impl ImageQueryOwner {
    pub(super) fn load(
        ebpf: &mut aya::Ebpf,
        btf: &aya::Btf,
        domain: NativeDomainId,
        pidfd_selector: bool,
    ) -> anyhow::Result<Self> {
        use anyhow::Context as _;
        let program: &mut aya::programs::Iter = ebpf
            .program_mut("p11_image_query")
            .context("same-object image query program missing")?
            .try_into()?;
        program
            .load("task", btf)
            .context("load same-object p11_image_query task iterator")?;
        Ok(Self {
            domain,
            generation: 0,
            pidfd_selector,
        })
    }

    pub(super) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(super) fn query(
        &mut self,
        ebpf: &mut aya::Ebpf,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<ImageQueryBatch, ImageQueryRefusal> {
        use aya::maps::{Array, HashMap};
        if pins.is_empty() || pins.len() > window.max_rows().min(QUERY_LIMIT) {
            return Err(ImageQueryRefusal::Capacity);
        }
        check_deadline(window.deadline())?;
        if !crate::pidns::numbering().agrees() {
            return Err(ImageQueryRefusal::Custody);
        }
        let mut requested = Vec::with_capacity(pins.len());
        for pin in pins {
            pin.open_proc_dir()
                .map_err(|_| ImageQueryRefusal::Custody)?;
            let pidfd = pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?;
            let cookie = super::InstanceMaps { ebpf }
                .cookie(pidfd)
                .map_err(|_| ImageQueryRefusal::Custody)?
                .ok_or(ImageQueryRefusal::Unknown)?;
            if cookie == 0
                || cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT
                || requested.contains(&cookie)
            {
                return Err(ImageQueryRefusal::Stream);
            }
            requested.push(cookie);
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(ImageQueryRefusal::Exhausted)?;
        let generation = self.generation;
        {
            let map = ebpf
                .map_mut("IMAGE_QUERY_REQUESTS")
                .ok_or(ImageQueryRefusal::Stream)?;
            let mut requests: HashMap<_, u64, QueryRequest> =
                HashMap::try_from(map).map_err(|_| ImageQueryRefusal::Stream)?;
            let old = requests
                .keys()
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| ImageQueryRefusal::Stream)?;
            for key in old {
                requests
                    .remove(&key)
                    .map_err(|_| ImageQueryRefusal::Stream)?;
            }
            for (slot, cookie) in requested.iter().enumerate() {
                requests
                    .insert(
                        cookie,
                        QueryRequest {
                            generation,
                            cookie: *cookie,
                            slot: slot as u64,
                        },
                        1,
                    )
                    .map_err(|_| ImageQueryRefusal::Stream)?;
            }
        }
        let control = new_query_control(generation, window.deadline(), pins.len())?;
        let mut bytes = Vec::new();
        /* Each selected run has exactly one requested cookie. Older kernels
         * perform one explicitly bounded walk for the complete request set. */
        if self.pidfd_selector && pins.len() > 1 {
            // Batch requests need one END, not one terminal row per link.
            // The unparameterized walk is bounded on all qualified kernels.
            bytes = self.run(
                ebpf,
                None,
                &control,
                window.deadline(),
                (pins.len() + 1) * ROW_LEN,
            )?;
        } else {
            let selector = if self.pidfd_selector {
                Some(pins[0].pidfd().map_err(|_| ImageQueryRefusal::Custody)?)
            } else {
                None
            };
            bytes.extend(self.run(
                ebpf,
                selector,
                &control,
                window.deadline(),
                (pins.len() + 1) * ROW_LEN,
            )?);
        }
        for (pin, cookie) in pins.iter().zip(&requested) {
            if pin
                .original_exited()
                .map_err(|_| ImageQueryRefusal::Custody)?
            {
                return Err(ImageQueryRefusal::Custody);
            }
            let after = super::InstanceMaps { ebpf }
                .cookie(pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?)
                .map_err(|_| ImageQueryRefusal::Custody)?;
            if after != Some(*cookie) {
                return Err(ImageQueryRefusal::Custody);
            }
        }
        check_deadline(window.deadline())?;
        let ctl: Array<_, QueryControl> = Array::try_from(
            ebpf.map("IMAGE_QUERY_CTL")
                .ok_or(ImageQueryRefusal::Stream)?,
        )
        .map_err(|_| ImageQueryRefusal::Stream)?;
        finish_recorded_query(
            ctl.get(&0, 0),
            &control,
            pins.len(),
            self.domain,
            generation,
            &requested,
            &bytes,
        )
    }

    fn run(
        &self,
        ebpf: &mut aya::Ebpf,
        pidfd: Option<BorrowedFd<'_>>,
        control: &QueryControl,
        deadline: Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ImageQueryRefusal> {
        let mut ctl: aya::maps::Array<_, QueryControl> = aya::maps::Array::try_from(
            ebpf.map_mut("IMAGE_QUERY_CTL")
                .ok_or(ImageQueryRefusal::Stream)?,
        )
        .map_err(|_| ImageQueryRefusal::Stream)?;
        ctl.set(0, control, 0)
            .map_err(|_| ImageQueryRefusal::Stream)?;
        check_deadline(deadline)?;
        let fd = ebpf
            .program("p11_image_query")
            .ok_or(ImageQueryRefusal::Stream)?
            .fd()
            .map_err(|_| ImageQueryRefusal::Stream)?;
        let link = task_link(fd.as_fd(), pidfd)?;
        check_deadline(deadline)?;
        let iterator = super::identity_iter::iter_create(link.as_fd())
            .map_err(|_| ImageQueryRefusal::Stream)?;
        read_error_outcome(
            read_iterator(iterator.as_fd(), deadline, max_bytes),
            control,
            || recorded_control(ebpf),
        )
    }
}

/// The production completion of one iterator read (`run` calls
/// this with the live control read): a `Stream` read error is
/// attributed through the control block the kernel just wrote —
/// a recorded deadline/visit trip is per-item budget exhaustion,
/// anything else stays Stream — and the recorded control is read
/// only on that path. Only the echoes are validated there: a
/// failed run's visit/emitted counters are partial by construction.
fn read_error_outcome<T>(
    result: Result<T, ImageQueryRefusal>,
    control: &QueryControl,
    recorded: impl FnOnce() -> Option<QueryControl>,
) -> Result<T, ImageQueryRefusal> {
    match result {
        Ok(bytes) => Ok(bytes),
        Err(ImageQueryRefusal::Stream) => Err(trip_refusal_for(recorded().as_ref(), control)),
        Err(other) => Err(other),
    }
}

/// The control block's current contents, when it can be read at all.
fn recorded_control(ebpf: &aya::Ebpf) -> Option<QueryControl> {
    let ctl: aya::maps::Array<_, QueryControl> =
        aya::maps::Array::try_from(ebpf.map("IMAGE_QUERY_CTL")?).ok()?;
    recorded_control_value(ctl.get(&0, 0))
}

/// A recorded-control lookup to its value: a readable block is
/// forwarded exactly (its recorded trip cause included); an
/// unreadable one is absent.
fn recorded_control_value<E>(lookup: Result<QueryControl, E>) -> Option<QueryControl> {
    lookup.ok()
}

/// One recorded completion to the refusal its trip cause earns,
/// shared by the mid-iteration read-error path and the terminal
/// EOF path: echo-matching trips degrade per item, every other
/// shape (unreadable, desynced, generic, unknown, clean) stays
/// fail-closed Stream. Counters are never consulted here: a
/// failed run's visit/emitted counters are partial by
/// construction on every path (first query, bracket, END row and
/// terminal callback alike).
fn trip_refusal_for(done: Option<&QueryControl>, control: &QueryControl) -> ImageQueryRefusal {
    match done {
        Some(done) if control_echoes_match(done, control) => trip_cause_refusal(done.failed),
        _ => ImageQueryRefusal::Stream,
    }
}

pub(super) fn check_deadline(deadline: Instant) -> Result<(), ImageQueryRefusal> {
    if Instant::now() >= deadline {
        Err(ImageQueryRefusal::Deadline)
    } else {
        Ok(())
    }
}

/// The CLOCK sample precedes the remaining-Instant sample: adding that later
/// remaining duration to the earlier clock cannot extend the original budget.
/// The kernel compares this budget against root-namespace `ktime_get_ns`,
/// so without comparable clock origins (a time-namespace offset) no
/// userspace sample can express it: refuse instead of bricking or
/// silently disabling the in-kernel deadline.
pub(super) fn conservative_deadline(deadline: Instant) -> Result<u64, ImageQueryRefusal> {
    conservative_deadline_with(deadline, comparable_clock_origins(), super::monotonic_ns())
}

#[cfg(test)]
thread_local! {
    static COMPARABLE_CLOCK_OVERRIDE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

/// The comparability verdict the deadline wrapper samples.
/// Production reads the live time-namespace files; tests may
/// script the verdict for this thread only (a nonzero-offset
/// time namespace cannot be fabricated in-process).
fn comparable_clock_origins() -> bool {
    #[cfg(test)]
    if let Some(verdict) = COMPARABLE_CLOCK_OVERRIDE.with(|cell| cell.get()) {
        return verdict;
    }
    super::clock_origins_comparable()
}

#[cfg(test)]
fn set_comparable_clock_origins_for_test(verdict: Option<bool>) {
    COMPARABLE_CLOCK_OVERRIDE.with(|cell| cell.set(verdict));
}

/// The control block one query installs: its kernel deadline is
/// the comparability-gated budget for the window, never a raw
/// cross-clock sample.
fn new_query_control(
    generation: u64,
    deadline: Instant,
    pins_len: usize,
) -> Result<QueryControl, ImageQueryRefusal> {
    new_query_control_at(
        generation,
        deadline,
        pins_len,
        comparable_clock_origins(),
        super::monotonic_ns(),
        Instant::now(),
    )
}

fn new_query_control_at(
    generation: u64,
    deadline: Instant,
    pins_len: usize,
    comparable: bool,
    clock: Option<u64>,
    now: Instant,
) -> Result<QueryControl, ImageQueryRefusal> {
    Ok(QueryControl {
        generation,
        deadline_ns: conservative_deadline_with_at(deadline, comparable, clock, now)?,
        visit_limit: VISIT_LIMIT,
        count: pins_len as u64,
        ..QueryControl::default()
    })
}

fn conservative_deadline_with(
    deadline: Instant,
    comparable: bool,
    clock: Option<u64>,
) -> Result<u64, ImageQueryRefusal> {
    conservative_deadline_with_at(deadline, comparable, clock, Instant::now())
}

fn conservative_deadline_with_at(
    deadline: Instant,
    comparable: bool,
    clock: Option<u64>,
    now: Instant,
) -> Result<u64, ImageQueryRefusal> {
    if !comparable {
        return Err(ImageQueryRefusal::Deadline);
    }
    let clock = clock.ok_or(ImageQueryRefusal::Deadline)?;
    let remaining = deadline
        .checked_duration_since(now)
        .ok_or(ImageQueryRefusal::Deadline)?;
    clock
        .checked_add(u64::try_from(remaining.as_nanos()).map_err(|_| ImageQueryRefusal::Deadline)?)
        .ok_or(ImageQueryRefusal::Deadline)
}

pub(super) fn task_link(
    program: BorrowedFd<'_>,
    pidfd: Option<BorrowedFd<'_>>,
) -> Result<OwnedFd, ImageQueryRefusal> {
    let info = super::identity_iter::IterLinkInfo {
        tid: 0,
        pid: 0,
        pid_fd: match pidfd {
            Some(fd) => selector_pidfd(fd.as_raw_fd())?,
            None => 0,
        },
        reserved: 0,
    };
    let attr = super::identity_iter::LinkCreateAttr {
        prog_fd: program.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: 28,
        flags: 0,
        iter_info: if pidfd.is_some() {
            (&info as *const super::identity_iter::IterLinkInfo) as u64
        } else {
            0
        },
        iter_info_len: if pidfd.is_some() {
            size_of_val(&info) as u32
        } else {
            0
        },
        reserved: 0,
    };
    // SAFETY: live program/pidfd selector and complete syscall layout.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 28u32, &attr, size_of_val(&attr)) };
    if fd < 0 {
        return Err(ImageQueryRefusal::Stream);
    }
    // SAFETY: successful link-create returns a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub(super) fn read_iterator(
    fd: BorrowedFd<'_>,
    deadline: Instant,
    max_bytes: usize,
) -> Result<Vec<u8>, ImageQueryRefusal> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        check_deadline(deadline)?;
        // SAFETY: live iterator fd and writable bounded byte buffer.
        let count = unsafe { libc::read(fd.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        check_deadline(deadline)?;
        if count < 0 {
            return Err(ImageQueryRefusal::Stream);
        } // Includes EAGAIN: incomplete, never retry.
        if count == 0 {
            return Ok(bytes);
        }
        let count = count as usize;
        if count > max_bytes.saturating_sub(bytes.len()) {
            return Err(ImageQueryRefusal::Stream);
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
}

/// The session audit's raised verdict, forwarded exactly: a
/// readable audit keeps its raised flag; any audit error refuses
/// Coverage.
fn audit_raised_value<E>(audit: Result<bool, E>) -> Result<bool, ImageQueryRefusal> {
    audit.map_err(|_| ImageQueryRefusal::Coverage)
}

/// The retained image-query owner's domain, forwarded exactly.
fn image_query_domain(owner: Option<&ImageQueryOwner>) -> Option<NativeDomainId> {
    owner.map(ImageQueryOwner::domain)
}

impl super::Session {
    /// Read actual retained geometry without cloning WatchedFile or running
    /// a query. The target-copy allowance comes from the same attested pins.
    pub(crate) fn absence_query_storage_bytes(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize> {
        let watched = self.instance.watched(object)?;
        let sides = self
            .links
            .iter()
            .try_fold(0usize, |count, link| count.checked_add(link.slots().len()))?;
        absence_query_storage_bytes(watched.maps_keys.len(), target_copy, sides)
    }

    pub(crate) fn native_domain(&self) -> Option<NativeDomainId> {
        image_query_domain(self.image_query.as_ref())
    }

    /// Called after collection and before routing each later cached-proof batch.
    /// A failed audit is permanent for this Session; ordinary fault resets
    /// never clear the image failure cell.
    pub(crate) fn audit_image_continuity(&self) -> Result<(), ImageQueryRefusal> {
        self.audit_image_continuity_raised().map(|_| ())
    }

    /// [`Self::audit_image_continuity`], reporting whether this audit raised
    /// the fault era for new hook misses: a scan bracket closed by a raising
    /// audit read its epochs before the raise and must retry.
    pub(crate) fn audit_image_continuity_raised(&self) -> Result<bool, ImageQueryRefusal> {
        if !self.policy.wants_instance_hooks() {
            return Err(ImageQueryRefusal::Policy);
        }
        audit_raised_value(self.instance.audit(&self.ebpf, &self.image_coverage))
    }

    /// One step of the cadence's stepped, read-only continuity health
    /// read (at most one native read); see `InstanceTracking::audit_step`.
    pub(crate) fn audit_image_continuity_step(
        &self,
        walk: &mut crate::semantic_capture::HealthWalk,
    ) -> crate::semantic_capture::HealthStep {
        if !self.policy.wants_instance_hooks() {
            return crate::semantic_capture::HealthStep::Failed;
        }
        self.instance
            .audit_step(&self.ebpf, &self.image_coverage, walk)
    }

    /// Hook recursion-miss total and miss-caused fault raises (counts only).
    pub(crate) fn hook_miss_totals(&self) -> (u64, u64) {
        self.instance.miss_totals()
    }

    pub(crate) fn query_images(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<ImageQueryBatch, ImageQueryRefusal> {
        self.query_images_raised(pins, window)
            .map(|(batch, _)| batch)
    }

    /// [`Self::query_images`], reporting whether the query's own
    /// internal pre/post audits raised the fault era: bracket callers
    /// must retry when it did, since reads outside the query predate
    /// the raise. One-shot callers without a bracket use
    /// [`Self::query_images`], which discards the flag.
    pub(crate) fn query_images_raised(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal> {
        if !self.policy.wants_instance_hooks() {
            return Err(ImageQueryRefusal::Policy);
        }
        bracketed_query(
            &mut *self,
            |session| session.audit_image_continuity_raised(),
            |session| {
                session
                    .image_query
                    .as_mut()
                    .ok_or(ImageQueryRefusal::Coverage)?
                    .query(&mut session.ebpf, pins, window)
            },
            |_| check_deadline(window.deadline()),
        )
    }

    /// Acquire one watched file through retained proc custody and complete
    /// full-image/epoch/health brackets. `original_fence` is preserved exactly;
    /// the consumer must still compare it to its real current router fence.
    /// The callback lets that owner reject a change before this seal is issued.
    pub(crate) fn scan_image(
        &mut self,
        pin: &crate::process::PidPin,
        object: crate::discovery::identity::PinnedObjectId,
        window: ReadWindow,
        original_fence: u64,
        current_fence: impl Fn() -> u64,
    ) -> Result<ImageScanProof, ImageQueryRefusal> {
        if !self.policy.wants_instance_hooks() {
            return Err(ImageQueryRefusal::Policy);
        }
        check_deadline(window.deadline())?;
        let watched = self
            .instance
            .watched(object)
            .cloned()
            .ok_or(ImageQueryRefusal::Coverage)?;
        let domain = self.native_domain().ok_or(ImageQueryRefusal::Coverage)?;
        let proc = pin
            .open_proc_dir()
            .map_err(|_| ImageQueryRefusal::Custody)?;
        check_deadline(window.deadline())?;
        let file_slot = watched.file_slot;
        let mut source = LiveImageScan {
            session: self,
            pin,
            proc,
            watched,
            window,
            current_fence,
        };
        scan_with(&mut source, domain, file_slot, original_fence)
    }

    /// Seal one provider-free interval for one watched file through
    /// retained proc custody and the same complete
    /// full-image/epoch/health brackets as [`Session::scan_image`],
    /// plus the live attach cell. `original_fence` is preserved
    /// exactly; the consumer must still compare it to its real
    /// current router fence. UNRUN: live acquisition stays out of
    /// tests; the birth tests seal through `acquire_test_absence`.
    #[allow(dead_code)] // No Session-loop wire until live activation.
    pub(crate) fn prove_image_absence(
        &mut self,
        pin: &crate::process::PidPin,
        object: crate::discovery::identity::PinnedObjectId,
        window: ReadWindow,
        original_fence: u64,
        current_fence: impl Fn() -> u64,
    ) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
        if !self.policy.wants_instance_hooks() {
            return Err(ImageQueryRefusal::Policy);
        }
        check_deadline(window.deadline())?;
        let watched = self
            .instance
            .watched(object)
            .cloned()
            .ok_or(ImageQueryRefusal::Coverage)?;
        let domain = self.native_domain().ok_or(ImageQueryRefusal::Coverage)?;
        let proc = pin
            .open_proc_dir()
            .map_err(|_| ImageQueryRefusal::Custody)?;
        check_deadline(window.deadline())?;
        let file_slot = watched.file_slot;
        let mut source = LiveImageScan {
            session: self,
            pin,
            proc,
            watched,
            window,
            current_fence,
        };
        prove_absence_with(&mut source, domain, file_slot, original_fence)
    }
}

/// A bracket query's internal audits bracket the native lookup: a
/// raise on either side invalidates reads outside the query.
fn query_raised_union(pre: bool, post: bool) -> bool {
    pre || post
}

/// The bracket protocol behind [`Session::query_images_raised`],
/// over injectable steps so the wiring itself is unit-testable:
/// budget, audit, query, audit, budget — one audit step serves
/// both sides, so the post-audit cannot be dropped or replaced
/// independently of the pre-audit. A first-audit or budget
/// refusal runs nothing further; the second audit runs even when
/// the query refused (and its own refusal wins); the raised flag
/// is the union of both audits.
fn bracketed_query<T, Batch>(
    session: &mut T,
    mut audit: impl FnMut(&mut T) -> Result<bool, ImageQueryRefusal>,
    run: impl FnOnce(&mut T) -> Result<Batch, ImageQueryRefusal>,
    budget: impl Fn(&mut T) -> Result<(), ImageQueryRefusal>,
) -> Result<(Batch, bool), ImageQueryRefusal> {
    budget(session)?;
    let pre_raised = audit(session)?;
    let result = run(session);
    let post_raised = audit(session)?;
    budget(session)?;
    let batch = result?;
    Ok((batch, query_raised_union(pre_raised, post_raised)))
}

/// The live scan source's query extraction: the batch must be the
/// session's own domain, its first image is the scanned pin's, and
/// the query's raised flag reaches the bracket unchanged.
fn live_query_image(
    batch: ImageQueryBatch,
    raised: bool,
    domain: Option<NativeDomainId>,
) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
    if Some(batch.domain()) != domain {
        return Err(ImageQueryRefusal::Stream);
    }
    let image = batch
        .images
        .values()
        .next()
        .copied()
        .ok_or(ImageQueryRefusal::Unknown)?;
    Ok((image, raised))
}

/// The raised-aware query route the live scan draws on, behind a
/// seam a scripted source can serve in tests: the production
/// implementation is the session's own raised query.
trait RaisedImageQuery {
    fn raised_query(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal>;
    fn query_domain(&self) -> Option<NativeDomainId>;
}

impl RaisedImageQuery for super::Session {
    fn raised_query(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal> {
        self.query_images_raised(pins, window)
    }
    fn query_domain(&self) -> Option<NativeDomainId> {
        self.native_domain()
    }
}

/// The live scan source's audit step: budget, custody check, the
/// session audit, budget — the audit's raised flag reaches the
/// scan bracket unchanged.
fn live_scan_audit(
    mut budget: impl FnMut() -> Result<(), ImageQueryRefusal>,
    unchanged: impl Fn() -> Result<bool, ImageQueryRefusal>,
    raised: impl FnOnce() -> Result<bool, ImageQueryRefusal>,
) -> Result<bool, ImageQueryRefusal> {
    budget()?;
    if !unchanged()? {
        return Err(ImageQueryRefusal::Custody);
    }
    let raised = raised()?;
    budget()?;
    Ok(raised)
}

/// The live scan's one query, for any [`RaisedImageQuery`]: the
/// raised flag from that query reaches the scan bracket
/// unchanged (never the flag-discarding one-shot route).
fn live_scan_query<S: RaisedImageQuery>(
    source: &mut S,
    pin: &crate::process::PidPin,
    window: ReadWindow,
) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
    let (batch, raised) = source.raised_query(&[pin], window)?;
    live_query_image(batch, raised, source.query_domain())
}

struct LiveImageScan<'a, F> {
    session: &'a mut super::Session,
    pin: &'a crate::process::PidPin,
    proc: crate::process::ProcPin<'a>,
    watched: super::WatchedFile,
    window: ReadWindow,
    current_fence: F,
}
impl<F: Fn() -> u64> ScanSource for LiveImageScan<'_, F> {
    fn budget(&self) -> Result<(), ImageQueryRefusal> {
        check_deadline(self.window.deadline())
    }
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
        let window = self.window;
        let watched = &self.watched;
        let session = &mut self.session;
        live_scan_audit(
            || check_deadline(window.deadline()),
            || {
                watched
                    .check_unchanged()
                    .map_err(|_| ImageQueryRefusal::Custody)
            },
            || session.audit_image_continuity_raised(),
        )
    }
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
        live_scan_query(self.session, self.pin, self.window)
    }
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
        self.budget()?;
        let maps = self.session.instance_maps();
        let record = maps
            .record(self.pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?)
            .map_err(|_| ImageQueryRefusal::Coverage)?;
        let (local, record_flags) = record.map_or((0, 0), |record| {
            (
                record
                    .slot_plus1
                    .iter()
                    .position(|slot| *slot == u64::from(self.watched.file_slot) + 1)
                    .map_or(0, |index| record.epoch[index]),
                record.flags,
            )
        });
        let reading = CompleteEpochs {
            local,
            record_flags,
            global: maps
                .global(self.watched.file_slot)
                .map_err(|_| ImageQueryRefusal::Coverage)?,
            fault: maps.fault().map_err(|_| ImageQueryRefusal::Coverage)?,
            sticky: maps.sticky().map_err(|_| ImageQueryRefusal::Coverage)?,
        };
        self.budget()?;
        Ok(reading)
    }
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
        read_confirmed_ranges_with(
            &self.proc,
            &self.watched.maps_keys,
            self.watched.identity,
            self.window.deadline(),
            8 * 1024 * 1024,
            || {},
        )
    }

    fn fence(&self, original: u64) -> bool {
        (self.current_fence)() == original
    }
}

impl<F: Fn() -> u64> AbsenceScanSource for LiveImageScan<'_, F> {
    fn watched_keys(&self) -> &[p11scope_manifest::maps::ObjectKey] {
        &self.watched.maps_keys
    }
    fn watched_identity(&self) -> crate::discovery::instances::MappedFileIdentity {
        self.watched.identity
    }
    fn entries(&mut self) -> Result<Vec<p11scope_manifest::maps::MapEntry>, ImageQueryRefusal> {
        let bytes = self
            .proc
            .read_maps(self.window.deadline(), ABSENCE_MAPS_BYTES)
            .map_err(|_| ImageQueryRefusal::Custody)?;
        parse_absence_maps(&bytes, self.window.max_rows().min(ABSENCE_MAPS_ROWS))
    }
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
        self.budget()?;
        self.session
            .instance_maps()
            .attach_cell()
            .map_err(|_| ImageQueryRefusal::Coverage)
    }
    fn confirm(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
        // The positive path's exact confirmation: the VMA's own file
        // through its map_files link.
        self.proc
            .mapped_file_identity(start, end, self.window.deadline())
            .map_err(|_| ImageQueryRefusal::Custody)
    }
}

fn parse_absence_maps(
    bytes: &[u8],
    max_rows: usize,
) -> Result<Vec<p11scope_manifest::maps::MapEntry>, ImageQueryRefusal> {
    if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
        return Err(ImageQueryRefusal::Stream);
    }
    // A COMPLETE over-limit enumeration refuses BEFORE parser allocations;
    // it is never truncated into a provider-free statement.
    if bytes.len() > ABSENCE_MAPS_BYTES
        || bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .count()
            > max_rows
    {
        return Err(ImageQueryRefusal::Capacity);
    }
    p11scope_manifest::maps::parse_maps(bytes).map_err(|_| ImageQueryRefusal::Stream)
}

/// The complete retained maps read plus full parse, shared by the
/// positive scan and the absence enumeration. No identity decision:
/// both seals select/confirm from these entries through the same
/// `ranges_for`/`confirm_identity` functions.
fn read_parsed_maps_with(
    proc: &crate::process::ProcPin<'_>,
    deadline: Instant,
    max_bytes: usize,
    after_maps: impl FnOnce(),
) -> Result<Vec<p11scope_manifest::maps::MapEntry>, ImageQueryRefusal> {
    let bytes = proc
        .read_maps(deadline, max_bytes)
        .map_err(|_| ImageQueryRefusal::Custody)?;
    if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
        return Err(ImageQueryRefusal::Stream);
    }
    let entries =
        p11scope_manifest::maps::parse_maps(&bytes).map_err(|_| ImageQueryRefusal::Stream)?;
    // A live process always maps something, so a listing that parses
    // to no entries — the 0-byte read or a blank listing — is a
    // corrupt read, never a witness: refuse exactly like the absence
    // path's empty-listing refusal.
    if entries.is_empty() {
        return Err(ImageQueryRefusal::Stream);
    }
    after_maps();
    Ok(entries)
}

/// Actual retained maps/read/relative-stat path shared by LiveImageScan and
/// bounded I/O controls. No parser or identity decision is reimplemented.
fn read_confirmed_ranges_with(
    proc: &crate::process::ProcPin<'_>,
    maps_keys: &[p11scope_manifest::maps::ObjectKey],
    identity: crate::discovery::instances::MappedFileIdentity,
    deadline: Instant,
    max_bytes: usize,
    after_maps: impl FnOnce(),
) -> Result<Vec<MapRange>, ImageQueryRefusal> {
    let entries = read_parsed_maps_with(proc, deadline, max_bytes, after_maps)?;
    let mut ranges = Vec::new();
    for key in maps_keys {
        ranges.extend(crate::discovery::instances::ranges_for(
            &entries,
            key.device.major,
            key.device.minor,
            key.inode,
        ));
    }
    if ranges.len() > 16_384 {
        return Err(ImageQueryRefusal::Capacity);
    }
    // Maps selection and map_files stat are different device domains.
    crate::discovery::instances::confirm_identity(ranges, identity, |start, end| {
        proc.mapped_file_identity(start, end, deadline)
    })
    .map_err(|_| ImageQueryRefusal::Custody)
}

pub(crate) const QUERY_LIMIT: usize = 1_024;
const ROW_LEN: usize = 40;
const VISIT_LIMIT: u64 = 65_536;

/// `IMAGE_QUERY_CTL.failed` values, mirroring `IMG_FAIL_*` in
/// `crates/ebpf/native/image_identity_query.h`. Zero is success;
/// any other unlisted value refuses like generic.
const QUERY_FAILED_GENERIC: u64 = 1;
const QUERY_FAILED_VISITS: u64 = 2;
const QUERY_FAILED_DEADLINE: u64 = 3;

/// A recorded kernel trip cause to its refusal: deadline and visit
/// trips are per-item budget exhaustion (retried next pass), never a
/// whole-view failure; every other recorded value stays fail-closed.
fn trip_cause_refusal(failed: u64) -> ImageQueryRefusal {
    match failed {
        QUERY_FAILED_VISITS | QUERY_FAILED_DEADLINE => ImageQueryRefusal::Deadline,
        _ => ImageQueryRefusal::Stream,
    }
}

/// The installed control block echoed back: the completed run is the
/// run this caller configured, not a stale or foreign completion.
fn control_echoes_match(done: &QueryControl, control: &QueryControl) -> bool {
    done.generation == control.generation
        && done.count == control.count
        && done.deadline_ns == control.deadline_ns
        && done.visit_limit == control.visit_limit
}

/// A completed control block to its refusal, in one precedence on
/// every path: a desynced echo refuses Stream (fail-closed); a
/// recorded failure then refuses through its trip cause
/// (deadline/visit trips degrade per item, counted and retried
/// next pass; generic and unknown stay Stream) BEFORE the
/// clean-run counters are consulted, because a failed run's
/// counters are partial by construction — a terminal-callback
/// trip in particular (visits spent, no END row) must never be
/// overridden into Stream by the counter guards. Only a clean
/// (`failed == 0`) completion faces the counter checks.
fn completed_query_refusal(
    done: &QueryControl,
    control: &QueryControl,
    pins: usize,
) -> Result<(), ImageQueryRefusal> {
    if !control_echoes_match(done, control) {
        return Err(ImageQueryRefusal::Stream);
    }
    if done.failed != 0 {
        return Err(trip_refusal_for(Some(done), control));
    }
    if done.emitted != pins as u64 || done.visits < pins as u64 + 1 || done.visits > VISIT_LIMIT {
        return Err(ImageQueryRefusal::Stream);
    }
    Ok(())
}

/// The terminal completion of one query: the recorded control
/// block's refusal (trip attribution included) runs before the
/// batch is parsed, so a tripped run can never re-attribute
/// through the batch shape checks into Stream.
fn finish_completed_query(
    done: QueryControl,
    control: &QueryControl,
    pins_len: usize,
    domain: NativeDomainId,
    generation: u64,
    requested: &[u64],
    bytes: &[u8],
) -> Result<ImageQueryBatch, ImageQueryRefusal> {
    completed_query_refusal(&done, control, pins_len)?;
    parse_batch(domain, generation, requested, bytes)
}

/// The terminal completion lookup behind `ImageQueryOwner::query`:
/// the recorded control block is forwarded exactly into
/// `finish_completed_query`; an unreadable block refuses Stream.
fn finish_recorded_query<E>(
    lookup: Result<QueryControl, E>,
    control: &QueryControl,
    pins_len: usize,
    domain: NativeDomainId,
    generation: u64,
    requested: &[u64],
    bytes: &[u8],
) -> Result<ImageQueryBatch, ImageQueryRefusal> {
    let done = lookup.map_err(|_| ImageQueryRefusal::Stream)?;
    finish_completed_query(
        done, control, pins_len, domain, generation, requested, bytes,
    )
}

pub(super) struct CoverageControl {
    address: std::ptr::NonNull<std::sync::atomic::AtomicU64>,
}

// SAFETY: this owner uniquely retains one process-wide, page-aligned mmap;
// moving the owner does not move that mapping. It has no Clone or raw-pointer
// export, and cell() returns only an owner-borrowed aligned AtomicU64 reference.
// Every access (including the kernel's shared-map updates) is atomic. A borrow
// cannot outlive the owner or coexist with moving/dropping it. Drop is unique,
// fails the cell before unmapping, and has no thread affinity. This permits an
// owned CLOSED Session handoff, not shared access: deliberately no Sync impl.
unsafe impl Send for CoverageControl {}

// Compile the actual production owners, not the test lane's intentionally
// non-Send injected I/O. Any later non-Send field must fail here, rather than
// widening an unsafe implementation to Session or a selected wrapper.
#[cfg(not(test))]
const _: fn() = || {
    fn require_send<T: Send>() {}
    require_send::<super::Session>();
    require_send::<super::selected_detailed::PreparedSelectedSession>();
    require_send::<crate::inventory_semantics::selected::ProvisionalSelectedLane>();
    require_send::<super::SessionNativeCompletion>();
};

impl CoverageControl {
    pub(super) fn new(ebpf: &aya::Ebpf) -> anyhow::Result<Self> {
        use anyhow::{Context as _, ensure};
        let map = super::policy_map_data(
            "INSTANCE_GEN",
            ebpf.map("INSTANCE_GEN").context("INSTANCE_GEN")?,
        )?;
        // SAFETY: exact mmapable array checked before construction; one page
        // contains all four aligned u64 cells and lives until this owner drops.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map.fd().as_fd().as_raw_fd(),
                0,
            )
        };
        ensure!(
            address != libc::MAP_FAILED,
            "mapping image coverage: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self {
            address: std::ptr::NonNull::new(address.cast())
                .context("null image coverage mapping")?,
        })
    }
    fn cell(&self) -> &std::sync::atomic::AtomicU64 {
        // SAFETY: coverage is cell 3 in the retained page mapping.
        unsafe { &*self.address.as_ptr().add(3) }
    }
    pub(super) fn enabled(&self) -> bool {
        self.cell().load(std::sync::atomic::Ordering::SeqCst) == 1
    }
    pub(super) fn enable(&self) -> anyhow::Result<()> {
        self.cell()
            .compare_exchange(
                0,
                1,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .map(|_| ())
            .map_err(|_| anyhow::anyhow!("image continuity could not enable from Disabled"))
    }
    pub(super) fn fail(&self) {
        fail_coverage_with(self.cell(), || {});
    }

    #[cfg(test)]
    pub(super) fn test_owner(enabled: bool) -> Self {
        // SAFETY: anonymous private page, owned until the normal Drop unmaps it.
        let address = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(address, libc::MAP_FAILED);
        let owner = Self {
            address: std::ptr::NonNull::new(address.cast()).unwrap(),
        };
        if enabled {
            owner.enable().unwrap();
        }
        owner
    }
}

fn fail_coverage_with(cell: &std::sync::atomic::AtomicU64, between: impl FnOnce()) {
    let _ = cell.compare_exchange(
        0,
        2,
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
    between();
    let _ = cell.compare_exchange(
        1,
        2,
        std::sync::atomic::Ordering::SeqCst,
        std::sync::atomic::Ordering::SeqCst,
    );
}
impl Drop for CoverageControl {
    fn drop(&mut self) {
        self.fail();
        // SAFETY: exactly the retained page mapping created in new.
        unsafe { libc::munmap(self.address.as_ptr().cast(), 4096) };
    }
}

#[cfg(test)]
mod coverage_control_send_tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A separate alias remains mapped while the real CoverageControl moves
    /// and drops. Neither the pointer nor a borrowed reference to its mapping
    /// is sent to the other thread; only the actual owner crosses that edge.
    struct Observer(std::ptr::NonNull<AtomicU64>);

    impl Observer {
        fn cell(&self) -> &AtomicU64 {
            // SAFETY: this separately owned page stays mapped through self;
            // offset3 is the same aligned atomic cell as the production owner.
            unsafe { &*self.0.as_ptr().add(3) }
        }
    }

    impl Drop for Observer {
        fn drop(&mut self) {
            // SAFETY: this is exactly the separate mapping retained by self.
            assert_eq!(unsafe { libc::munmap(self.0.as_ptr().cast(), 4096) }, 0);
        }
    }

    fn shared_mapping() -> (CoverageControl, Observer, std::fs::File) {
        // SAFETY: valid NUL-terminated name, no pointers escape the syscall.
        let fd =
            unsafe { libc::memfd_create(c"p11scope-coverage-move".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: memfd_create returned a fresh owned descriptor.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        file.set_len(4096).unwrap();
        let map = || {
            // SAFETY: a page-sized shared mapping of this retained file; each
            // successful result is assigned exactly one unmapping owner below.
            let page = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    file.as_raw_fd(),
                    0,
                )
            };
            assert_ne!(page, libc::MAP_FAILED);
            assert_eq!((page as usize) % std::mem::align_of::<AtomicU64>(), 0);
            std::ptr::NonNull::new(page.cast::<AtomicU64>()).unwrap()
        };
        (CoverageControl { address: map() }, Observer(map()), file)
    }

    #[test]
    fn coverage_control_send_moves_real_mapping_without_relocation() {
        let owner = CoverageControl::test_owner(false);
        let address = owner.address.as_ptr() as usize;
        let owner = std::thread::spawn(move || {
            assert_eq!(owner.address.as_ptr() as usize, address);
            assert!(!owner.enabled());
            owner.enable().unwrap();
            assert!(owner.enabled());
            owner
        })
        .join()
        .unwrap();
        assert_eq!(owner.address.as_ptr() as usize, address);
        assert!(
            owner.enabled(),
            "the same real atomic mapping returned to its driver"
        );
    }

    #[test]
    fn coverage_control_send_keeps_external_failure_sticky() {
        let (owner, observer, _file) = shared_mapping();
        let (ready, enabled) = std::sync::mpsc::sync_channel(0);
        let (resume, failed) = std::sync::mpsc::sync_channel(0);
        let worker = std::thread::spawn(move || {
            owner.enable().unwrap();
            ready.send(()).unwrap();
            failed.recv().unwrap();
            assert!(!owner.enabled());
            assert!(
                owner.enable().is_err(),
                "Failed cannot re-enable after a move"
            );
            owner.fail();
            owner
        });
        enabled.recv().unwrap();
        assert_eq!(observer.cell().load(Ordering::SeqCst), 1);
        // This actual shared alias performs the same atomic invalidation as an
        // independent map writer; no scripted success or state replacement.
        fail_coverage_with(observer.cell(), || {});
        resume.send(()).unwrap();
        let owner = worker.join().unwrap();
        assert!(!owner.enabled());
        assert_eq!(observer.cell().load(Ordering::SeqCst), 2);
    }

    #[test]
    fn coverage_control_send_drop_fails_then_unmaps_only_owned_alias() {
        let (owner, observer, file) = shared_mapping();
        let original_address = owner.address.as_ptr() as usize;
        let inode = file.metadata().unwrap().ino().to_string();
        owner.enable().unwrap();
        std::thread::spawn(move || drop(owner)).join().unwrap();
        assert_eq!(
            observer.cell().load(Ordering::SeqCst),
            2,
            "the real Drop failed shared coverage before releasing its own mapping"
        );
        // Match this private memfd's inode as well as the original address:
        // another test may legitimately reuse the unmapped address meanwhile.
        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        assert!(
            !maps.lines().any(|line| {
                let mut fields = line.split_whitespace();
                let range = fields.next().unwrap();
                let start = usize::from_str_radix(range.split_once('-').unwrap().0, 16).unwrap();
                let own_file = fields
                    .nth(3)
                    .is_some_and(|mapped_inode| mapped_inode == inode)
                    && line.contains("/memfd:p11scope-coverage-move");
                start == original_address && own_file
            }),
            "the moved owner must unmap its original alias exactly once"
        );
        assert_eq!(
            observer.cell().load(Ordering::SeqCst),
            2,
            "a separate retained alias remains valid after owner Drop"
        );
    }
}

fn read_fd_access_mode(fd: std::os::fd::RawFd) -> std::io::Result<libc::c_int> {
    // SAFETY: F_GETFL takes no pointer argument; an invalid FD returns EBADF.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(flags & libc::O_ACCMODE)
}

fn validate_image_map_contract(
    name: &str,
    actual: super::ExactMapMetadata,
    expected: super::ExactMapMetadata,
    original_fd: BorrowedFd<'_>,
) -> anyhow::Result<()> {
    use anyhow::{Context as _, ensure};
    super::compare_map_metadata(name, actual, expected)?;
    if matches!(name, "IMAGE_CONTINUITY" | "IMAGE_TGID_INDEX") {
        // Linux retains NO_PREALLOC on the map object but moves WRONLY to
        // the created FD. Check the original owned FD, without reopening it.
        let mode = read_fd_access_mode(original_fd.as_raw_fd())
            .with_context(|| format!("reading {name} map FD access mode"))?;
        ensure!(mode == libc::O_WRONLY, "{name} map FD must be write-only");
    }
    Ok(())
}

pub(super) fn prepare_maps(ebpf: &aya::Ebpf, full: bool) -> anyhow::Result<()> {
    use anyhow::Context as _;
    let hashes = if full {
        p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT as u32
    } else {
        1
    };
    for (name, kind, key, value, count, flags) in [
        (
            "IMAGE_CONTINUITY",
            aya::maps::MapType::Hash,
            8,
            24,
            hashes,
            1,
        ),
        (
            "IMAGE_TGID_INDEX",
            aya::maps::MapType::Hash,
            8,
            8,
            hashes,
            1,
        ),
        (
            "IMAGE_QUERY_REQUESTS",
            aya::maps::MapType::Hash,
            8,
            24,
            if full { QUERY_LIMIT as u32 } else { 1 },
            129,
        ),
        ("IMAGE_QUERY_CTL", aya::maps::MapType::Array, 4, 56, 1, 0),
        ("INSTANCE_GEN", aya::maps::MapType::Array, 4, 8, 4, 1024),
    ] {
        let map = ebpf.map(name).with_context(|| format!("{name} map"))?;
        let data = super::policy_map_data(name, map)?;
        validate_image_map_contract(
            name,
            super::read_map_metadata(name, data)?,
            super::map_metadata(kind, key, value, count, flags),
            data.fd().as_fd(),
        )?;
        if matches!(name, "IMAGE_CONTINUITY" | "IMAGE_TGID_INDEX") {
            super::freeze_map(name, map)?;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageQueryRefusal {
    Policy,
    Coverage,
    Custody,
    Deadline,
    Capacity,
    Exhausted,
    Stream,
    Unknown,
    Unstable,
    Empty,
    Fence,
    /// The absence seal found a confirmed watched-provider mapping:
    /// the interval is not provider-free.
    Present,
}

/// Private map results; equality is meaningful only in the owning domain.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ImageQueryBatch {
    domain: NativeDomainId,
    images: BTreeMap<u64, ImageIdentity>,
}
impl ImageQueryBatch {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self, cookie: u64) -> Option<ImageIdentity> {
        self.images.get(&cookie).copied()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompleteEpochs {
    pub(crate) local: u64,
    pub(crate) global: u64,
    pub(crate) fault: u64,
    pub(crate) sticky: u64,
    pub(crate) record_flags: u64,
}

/// The receipt bracket's stale-bracket decision (the snapshot
/// receipt reader routes its final check through this): the two
/// epoch reads disagree, the bracketed images disagree, or the
/// after-query audit raised — epoch reads taken before that
/// raise cannot seal the receipt.
pub(crate) fn receipt_is_stale(
    first: &CompleteEpochs,
    second: &CompleteEpochs,
    before_image: ImageIdentity,
    after_image: ImageIdentity,
    after_raised: bool,
) -> bool {
    first != second || before_image != after_image || after_raised
}

/// Why the after-query extraction refused: the batch carries no
/// image for the receipt's cookie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiptAfterError {
    UnknownImage,
}

/// The receipt bracket's after-query extraction: the queried
/// batch's image for the cookie and the query's raised flag,
/// forwarded exactly — the stale decision downstream consumes
/// the flag unchanged.
pub(crate) fn receipt_after_image(
    after_query: (ImageQueryBatch, bool),
    cookie: u64,
) -> Result<(ImageIdentity, bool), ReceiptAfterError> {
    let (after, after_raised) = after_query;
    let after_image = after.image(cookie).ok_or(ReceiptAfterError::UnknownImage)?;
    Ok((after_image, after_raised))
}

/// Constructor remains private to the acquisition owner. Consumers must
/// compare the retained original fence against their still-current router.
pub(crate) struct ImageScanProof {
    domain: NativeDomainId,
    image: ImageIdentity,
    file_slot: u32,
    epochs: CompleteEpochs,
    ranges: Vec<MapRange>,
    fence: u64,
}
impl ImageScanProof {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }
    pub(crate) fn file_slot(&self) -> u32 {
        self.file_slot
    }
    pub(crate) fn epochs(&self) -> CompleteEpochs {
        self.epochs
    }
    pub(crate) fn ranges(&self) -> &[MapRange] {
        &self.ranges
    }
    pub(crate) fn fence(&self) -> u64 {
        self.fence
    }
}

/// A sealed provider-free interval: a COMPLETE process-maps
/// enumeration (bracketed exactly like a positive scan: custody,
/// stable image, stable epochs, audits, fence) that contains ZERO
/// confirmed watched-provider mappings, plus the attach-cell
/// generation observed live inside the brackets (which ties the
/// enumeration to after that closure's publication). The negative
/// absence witness: distinct from the positive [`ImageScanProof`],
/// which cannot represent absence (the acquisition protocol refuses
/// empty positives). Constructor remains private to the acquisition
/// owner; only [`prove_absence_with`] seals one.
pub(crate) struct ImageAbsenceProof {
    domain: NativeDomainId,
    image: ImageIdentity,
    file_slot: u32,
    epochs: CompleteEpochs,
    attach_generation: u64,
    total_entries: usize,
    fence: u64,
}
impl ImageAbsenceProof {
    pub(crate) fn domain(&self) -> NativeDomainId {
        self.domain
    }
    pub(crate) fn image(&self) -> ImageIdentity {
        self.image
    }
    pub(crate) fn file_slot(&self) -> u32 {
        self.file_slot
    }
    pub(crate) fn epochs(&self) -> CompleteEpochs {
        self.epochs
    }
    pub(crate) fn attach_generation(&self) -> u64 {
        self.attach_generation
    }
    pub(crate) fn total_entries(&self) -> usize {
        self.total_entries
    }
    pub(crate) fn fence(&self) -> u64 {
        self.fence
    }
}

trait ScanSource {
    fn budget(&self) -> Result<(), ImageQueryRefusal>;
    /// Audits continuity; `true` when this audit raised the fault era (a
    /// closing audit that raised invalidates the bracket's epoch reads).
    fn audit(&mut self) -> Result<bool, ImageQueryRefusal>;
    /// Queries the image; the flag reports whether the query's own
    /// internal audits raised the fault era (reads outside the query
    /// predate the raise, so the bracket must retry).
    fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal>;
    fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal>;
    fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal>;
    fn fence(&self, original: u64) -> bool;
}

/// The absence seal's I/O beneath the same bracket protocol: the
/// watched identity the enumeration must be free of, the complete
/// parsed maps entries, the live attach cell, and the per-candidate
/// map_files confirmation (mirroring the positive path exactly: a
/// colliding file's ranges drop, an unreadable identity refuses the
/// whole seal).
trait AbsenceScanSource: ScanSource {
    fn watched_keys(&self) -> &[p11scope_manifest::maps::ObjectKey];
    fn watched_identity(&self) -> crate::discovery::instances::MappedFileIdentity;
    fn entries(&mut self) -> Result<Vec<p11scope_manifest::maps::MapEntry>, ImageQueryRefusal>;
    fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal>;
    fn confirm(
        &mut self,
        start: u64,
        end: u64,
    ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal>;
}

fn scan_with(
    source: &mut impl ScanSource,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageScanProof, ImageQueryRefusal> {
    for _ in 0..3 {
        source.budget()?;
        source.audit()?;
        let (image, query_raised) = source.query()?;
        if image.task_cookie == 0 {
            return Err(ImageQueryRefusal::Unknown);
        }
        let epochs = source.epochs()?;
        let mut ranges = source.ranges()?;
        let after_epochs = source.epochs()?;
        let (after_image, after_query_raised) = source.query()?;
        // A closing audit that raised the fault era (new hook misses)
        // means the epochs above predate the raise: retry the bracket.
        // A query whose own internal audits raised invalidates the
        // reads outside it the same way.
        let raised = source.audit()?;
        source.budget()?;
        if !source.fence(fence) {
            return Err(ImageQueryRefusal::Fence);
        }
        if raised
            || query_raised
            || after_query_raised
            || image != after_image
            || epochs != after_epochs
        {
            continue;
        }
        if epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|cell| cell > u64::from(u32::MAX))
        {
            return Err(ImageQueryRefusal::Coverage);
        }
        if ranges.is_empty() {
            return Err(ImageQueryRefusal::Empty);
        }
        if ranges.len() > 16_384 {
            return Err(ImageQueryRefusal::Capacity);
        }
        ranges.sort();
        ranges.dedup();
        return Ok(ImageScanProof {
            domain,
            image,
            file_slot,
            epochs,
            ranges,
            fence,
        });
    }
    Err(ImageQueryRefusal::Unstable)
}

/// Seal one provider-free interval: the same bracket protocol as
/// [`scan_with`] (budget/audit, image query, epoch brackets, audits,
/// fence, stability, coverage) over a COMPLETE maps enumeration, then
/// the negative rule — zero CONFIRMED watched-provider mappings —
/// instead of the positive non-empty rule. Candidate selection
/// (`ranges_for` per watched key) and map_files confirmation are the
/// positive path's exact functions: a moved mapping (same identity,
/// disjoint addresses) still confirms, so an `mremap`'d provider
/// refuses here with [`ImageQueryRefusal::Present`]; a colliding
/// file's ranges drop; an unreadable identity refuses the whole seal.
/// The live attach cell read inside the brackets ties the enumeration
/// to after that closure's publication (the observer compares it to
/// the claimed closure). A deliberately separate mirror of
/// `scan_with`, not a shared flag: absence is a different statement,
/// and the positive seal stays byte-identical.
fn prove_absence_with(
    source: &mut impl AbsenceScanSource,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
    for _ in 0..3 {
        source.budget()?;
        source.audit()?;
        let (image, query_raised) = source.query()?;
        if image.task_cookie == 0 {
            return Err(ImageQueryRefusal::Unknown);
        }
        let epochs = source.epochs()?;
        let entries = source.entries()?;
        let attach_generation = source.attach_generation()?;
        let after_epochs = source.epochs()?;
        let (after_image, after_query_raised) = source.query()?;
        // A closing audit that raised the fault era (new hook misses)
        // means the epochs above predate the raise: retry the bracket.
        // A query whose own internal audits raised invalidates the
        // reads outside it the same way.
        let raised = source.audit()?;
        source.budget()?;
        if !source.fence(fence) {
            return Err(ImageQueryRefusal::Fence);
        }
        if raised
            || query_raised
            || after_query_raised
            || image != after_image
            || epochs != after_epochs
        {
            continue;
        }
        if epochs.sticky != 0
            || epochs.record_flags != 0
            || [epochs.local, epochs.global, epochs.fault]
                .into_iter()
                .any(|cell| cell > u64::from(u32::MAX))
        {
            return Err(ImageQueryRefusal::Coverage);
        }
        // The enumeration itself must be complete and non-trivial: a
        // live process always maps something, so an empty listing is a
        // corrupt read, never a witness. (The ban on empty POSITIVES
        // is untouched: this type carries provider-freedom of a
        // complete scan, never an empty scan as absence.)
        if entries.is_empty() {
            return Err(ImageQueryRefusal::Stream);
        }
        if entries.len() > ABSENCE_MAPS_ROWS {
            return Err(ImageQueryRefusal::Capacity);
        }
        let mut candidates = Vec::new();
        for key in source.watched_keys() {
            let selected = crate::discovery::instances::ranges_for(
                &entries,
                key.device.major,
                key.device.minor,
                key.inode,
            );
            if candidates
                .len()
                .checked_add(selected.len())
                .is_none_or(|count| count > ABSENCE_MAPS_ROWS)
            {
                return Err(ImageQueryRefusal::Capacity);
            }
            candidates.extend(selected);
        }
        let confirmed = crate::discovery::instances::confirm_identity(
            candidates,
            source.watched_identity(),
            |start, end| {
                source
                    .confirm(start, end)
                    .map_err(|refusal| format!("{refusal:?}"))
            },
        )
        .map_err(|_| ImageQueryRefusal::Custody)?;
        if !confirmed.is_empty() {
            return Err(ImageQueryRefusal::Present);
        }
        // N14: confirmation performed I/O after the maps snapshot —
        // a mapping can move while its old address is replaced by a
        // foreign file between the enumeration and its stat, which
        // drops the old candidate as foreign and manufactures a
        // provider-free interval from stale brackets. Close the
        // brackets AGAIN after every identity confirmation: the
        // sealed epochs/image must still be current and the audits,
        // budget and fence must still hold. Anything that moved
        // retries with a fresh enumeration; exhaustion refuses with
        // Unstable, never a stale seal. (A closure that advanced
        // during confirmation needs no re-read here: the sealed
        // attach cell then mismatches the live closure and the birth
        // refuses on generation.)
        let verify_epochs = source.epochs()?;
        let (verify_image, verify_query_raised) = source.query()?;
        let raised = source.audit()?;
        source.budget()?;
        if !source.fence(fence) {
            return Err(ImageQueryRefusal::Fence);
        }
        if raised || verify_query_raised || image != verify_image || epochs != verify_epochs {
            continue;
        }
        return Ok(ImageAbsenceProof {
            domain,
            image,
            file_slot,
            epochs,
            attach_generation,
            total_entries: entries.len(),
            fence,
        });
    }
    Err(ImageQueryRefusal::Unstable)
}

/// Script only the I/O beneath the owning acquisition protocol. Router
/// regressions still obtain their seal through all of `scan_with`'s checks;
/// they cannot construct a proof or replace its fence after acquisition.
#[cfg(test)]
pub(crate) fn acquire_test_scan(
    domain: NativeDomainId,
    image: ImageIdentity,
    file_slot: u32,
    epochs: CompleteEpochs,
    ranges: Vec<MapRange>,
    fence: u64,
) -> Result<ImageScanProof, ImageQueryRefusal> {
    struct Reads {
        image: ImageIdentity,
        epochs: CompleteEpochs,
        ranges: Vec<MapRange>,
        fence: u64,
    }
    impl ScanSource for Reads {
        fn budget(&self) -> Result<(), ImageQueryRefusal> {
            Ok(())
        }
        fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
            Ok(false)
        }
        fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
            Ok((self.image, false))
        }
        fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
            Ok(self.epochs)
        }
        fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
            Ok(self.ranges.clone())
        }
        fn fence(&self, original: u64) -> bool {
            original == self.fence
        }
    }
    scan_with(
        &mut Reads {
            image,
            epochs,
            ranges,
            fence,
        },
        domain,
        file_slot,
        fence,
    )
}

/// Script only the I/O beneath the owning absence protocol: the full
/// maps enumeration, the attach cell and the per-candidate
/// confirmation. Absence tests still obtain their witness through all
/// of `prove_absence_with`'s checks; they cannot construct a proof or
/// replace its fence after acquisition. (Many arguments is the honest
/// shape: every sealed input is injected, none supplied.)
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn acquire_test_absence(
    domain: NativeDomainId,
    image: ImageIdentity,
    file_slot: u32,
    epochs: CompleteEpochs,
    entries: Vec<p11scope_manifest::maps::MapEntry>,
    attach_generation: u64,
    keys: Vec<p11scope_manifest::maps::ObjectKey>,
    identity: crate::discovery::instances::MappedFileIdentity,
    mut confirm: impl FnMut(
        u64,
        u64,
    ) -> Result<
        crate::discovery::instances::MappedFileIdentity,
        ImageQueryRefusal,
    >,
    fence: u64,
) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
    struct Reads<F> {
        image: ImageIdentity,
        epochs: CompleteEpochs,
        entries: Vec<p11scope_manifest::maps::MapEntry>,
        attach_generation: u64,
        keys: Vec<p11scope_manifest::maps::ObjectKey>,
        identity: crate::discovery::instances::MappedFileIdentity,
        confirm: F,
        fence: u64,
    }
    impl<
        F: FnMut(
            u64,
            u64,
        )
            -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal>,
    > ScanSource for Reads<F>
    {
        fn budget(&self) -> Result<(), ImageQueryRefusal> {
            Ok(())
        }
        fn audit(&mut self) -> Result<bool, ImageQueryRefusal> {
            Ok(false)
        }
        fn query(&mut self) -> Result<(ImageIdentity, bool), ImageQueryRefusal> {
            Ok((self.image, false))
        }
        fn epochs(&mut self) -> Result<CompleteEpochs, ImageQueryRefusal> {
            Ok(self.epochs)
        }
        fn ranges(&mut self) -> Result<Vec<MapRange>, ImageQueryRefusal> {
            Ok(Vec::new())
        }
        fn fence(&self, original: u64) -> bool {
            original == self.fence
        }
    }
    impl<
        F: FnMut(
            u64,
            u64,
        )
            -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal>,
    > AbsenceScanSource for Reads<F>
    {
        fn watched_keys(&self) -> &[p11scope_manifest::maps::ObjectKey] {
            &self.keys
        }
        fn watched_identity(&self) -> crate::discovery::instances::MappedFileIdentity {
            self.identity
        }
        fn entries(&mut self) -> Result<Vec<p11scope_manifest::maps::MapEntry>, ImageQueryRefusal> {
            Ok(self.entries.clone())
        }
        fn attach_generation(&mut self) -> Result<u64, ImageQueryRefusal> {
            Ok(self.attach_generation)
        }
        fn confirm(
            &mut self,
            start: u64,
            end: u64,
        ) -> Result<crate::discovery::instances::MappedFileIdentity, ImageQueryRefusal> {
            (self.confirm)(start, end)
        }
    }
    prove_absence_with(
        &mut Reads {
            image,
            epochs,
            entries,
            attach_generation,
            keys,
            identity,
            confirm: &mut confirm,
            fence,
        },
        domain,
        file_slot,
        fence,
    )
}

fn parse_batch(
    domain: NativeDomainId,
    generation: u64,
    requested: &[u64],
    bytes: &[u8],
) -> Result<ImageQueryBatch, ImageQueryRefusal> {
    if generation == 0
        || requested.is_empty()
        || requested.len() > QUERY_LIMIT
        || requested.iter().any(|cookie| {
            *cookie == 0 || *cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT
        })
        || requested
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
            != requested.len()
        || bytes.len() != (requested.len() + 1) * ROW_LEN
    {
        return Err(ImageQueryRefusal::Stream);
    }
    let mut images = BTreeMap::new();
    for (position, row) in bytes.as_chunks::<ROW_LEN>().0.iter().enumerate() {
        let word = |offset: usize| u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap());
        let slot = u32::from_le_bytes(row[32..36].try_into().unwrap()) as usize;
        let status = u32::from_le_bytes(row[36..40].try_into().unwrap());
        if word(0) != generation {
            return Err(ImageQueryRefusal::Stream);
        }
        if position == requested.len() {
            if status != 3
                || word(8) != 0
                || word(16) != requested.len() as u64
                || slot != requested.len()
                || word(24) < requested.len() as u64 + 1
                || word(24) > VISIT_LIMIT
            {
                return Err(ImageQueryRefusal::Stream);
            }
        } else {
            if status != 1 {
                return Err(ImageQueryRefusal::Unknown);
            }
            if requested.get(slot) != Some(&word(8))
                || word(24) == 0
                || word(24) & 1 != 0
                || images
                    .insert(
                        word(8),
                        ImageIdentity {
                            task_cookie: word(8),
                            exec_id: word(16),
                        },
                    )
                    .is_some()
            {
                return Err(ImageQueryRefusal::Stream);
            }
        }
    }
    Ok(ImageQueryBatch { domain, images })
}

fn selector_pidfd(raw: i32) -> Result<u32, ImageQueryRefusal> {
    if raw <= 0 {
        return Err(ImageQueryRefusal::Custody);
    }
    u32::try_from(raw).map_err(|_| ImageQueryRefusal::Custody)
}

#[cfg(test)]
mod wiring_tests {
    use super::*;
    use std::cell::RefCell;

    /// The read-error attribution shared with the completed path:
    /// echo-matching budget trips degrade per item; unreadable,
    /// desynced, generic, unknown and clean completions stay
    /// Stream. Counters never override a recorded cause.
    #[test]
    fn trip_refusal_for_decision_table() {
        use ImageQueryRefusal::{Deadline, Stream};
        // Distinct sentinels for every field: substituting the
        // installed control, a default, or any other field for the
        // recorded block changes the typed refusal.
        let control = QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 77_077,
            emitted: 88_088,
            failed: 99_099,
        };
        let done = |failed: u64| QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 55_055,
            emitted: 66_066,
            failed,
        };
        assert_eq!(trip_refusal_for(None, &control), Stream);
        assert_eq!(trip_refusal_for(Some(&done(2)), &control), Deadline);
        assert_eq!(trip_refusal_for(Some(&done(3)), &control), Deadline);
        assert_eq!(trip_refusal_for(Some(&done(1)), &control), Stream);
        assert_eq!(trip_refusal_for(Some(&done(0)), &control), Stream);
        assert_eq!(trip_refusal_for(Some(&done(424_242)), &control), Stream);
        let mut stale = done(3);
        stale.visit_limit = 33_034;
        assert_eq!(trip_refusal_for(Some(&stale), &control), Stream);
    }

    struct Script {
        log: RefCell<Vec<&'static str>>,
    }
    impl Script {
        fn new() -> Self {
            Self {
                log: RefCell::new(Vec::new()),
            }
        }
        fn note(&self, step: &'static str) {
            self.log.borrow_mut().push(step);
        }
        fn order(&self) -> Vec<&'static str> {
            self.log.borrow().clone()
        }
    }

    /// The bracketed query behind `query_images_raised`: budget,
    /// pre-audit, query, post-audit (even when the query refused),
    /// budget; a pre-audit refusal runs nothing further; a
    /// post-audit refusal wins over the query's own refusal; the
    /// raised flag is the union of both audits.
    #[test]
    fn bracketed_query_order_errors_and_union() {
        use ImageQueryRefusal::{Custody, Deadline, Stream};
        type Batch = u32;
        fn run(
            script: &mut Script,
            pre: Result<bool, ImageQueryRefusal>,
            query: Result<Batch, ImageQueryRefusal>,
            post: Result<bool, ImageQueryRefusal>,
        ) -> Result<(Batch, bool), ImageQueryRefusal> {
            use std::collections::VecDeque;
            let audits = RefCell::new(VecDeque::from([pre, post]));
            bracketed_query(
                script,
                |s| {
                    s.note("audit");
                    audits.borrow_mut().pop_front().unwrap()
                },
                |s| {
                    s.note("run");
                    query
                },
                |s| {
                    s.note("budget");
                    Ok(())
                },
            )
        }
        for (pre_raised, post_raised) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut script = Script::new();
            assert_eq!(
                run(&mut script, Ok(pre_raised), Ok(424_242), Ok(post_raised)),
                Ok((424_242, pre_raised || post_raised)),
                "whole (batch, union) of pre={pre_raised} post={post_raised}"
            );
            assert_eq!(
                script.order(),
                ["budget", "audit", "run", "audit", "budget"],
                "both audits and both budget checks run"
            );
        }
        // First-audit refusal: nothing else runs.
        let mut script = Script::new();
        assert_eq!(
            run(&mut script, Err(Stream), Ok(424_242), Ok(false)),
            Err(Stream)
        );
        assert_eq!(script.order(), ["budget", "audit"]);
        // Query refusal: the second audit still runs, then the
        // query's refusal propagates.
        let mut script = Script::new();
        assert_eq!(
            run(&mut script, Ok(false), Err(Deadline), Ok(true)),
            Err(Deadline)
        );
        assert_eq!(
            script.order(),
            ["budget", "audit", "run", "audit", "budget"]
        );
        // Second-audit refusal wins over the query's refusal.
        let mut script = Script::new();
        assert_eq!(
            run(&mut script, Ok(false), Err(Deadline), Err(Custody)),
            Err(Custody)
        );
        assert_eq!(script.order(), ["budget", "audit", "run", "audit"]);
    }

    /// The live scan source's query extraction: the session's
    /// raised flag reaches the bracket unchanged, a foreign
    /// domain refuses Stream, an empty batch refuses Unknown.
    #[test]
    fn live_query_image_passes_raised_through() {
        use ImageQueryRefusal::{Stream, Unknown};
        let domain = NativeDomainId::mint();
        let batch = |domain: NativeDomainId, images: BTreeMap<u64, ImageIdentity>| {
            ImageQueryBatch { domain, images }
        };
        // Distinct sentinels: the first map value is forwarded,
        // never the key, a later entry, or a default image.
        let image = ImageIdentity {
            task_cookie: 101_101,
            exec_id: 202_202,
        };
        let later = ImageIdentity {
            task_cookie: 303_303,
            exec_id: 404_404,
        };
        let one = || batch(domain, BTreeMap::from([(111_111, image), (222_222, later)]));
        assert_eq!(
            live_query_image(one(), true, Some(domain)),
            Ok((image, true))
        );
        assert_eq!(
            live_query_image(one(), false, Some(domain)),
            Ok((image, false))
        );
        assert_eq!(
            live_query_image(one(), true, Some(NativeDomainId::mint())),
            Err(Stream),
            "foreign domain refuses"
        );
        assert_eq!(
            live_query_image(one(), true, None),
            Err(Stream),
            "missing domain refuses"
        );
        assert_eq!(
            live_query_image(batch(domain, BTreeMap::new()), true, Some(domain)),
            Err(Unknown),
            "empty batch refuses"
        );
    }

    /// The `run()` read-error dispatch: a Stream read is
    /// attributed through the recorded control the kernel wrote
    /// (read exactly once, only on that path); echo-matching
    /// visit/deadline trips degrade to Deadline, every other
    /// recorded shape stays Stream, and non-Stream errors and
    /// successes pass through without reading the control.
    #[test]
    fn read_error_outcome_attributes_stream_through_recorded_control() {
        use ImageQueryRefusal::{Custody, Deadline, Stream};
        use std::cell::Cell;
        let control = QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 77_077,
            emitted: 88_088,
            failed: 99_099,
        };
        let done = |failed: u64| QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 55_055,
            emitted: 66_066,
            failed,
        };
        let reads = Cell::new(0usize);
        let stream_case = |recorded: Option<QueryControl>| {
            reads.set(0);
            let outcome = read_error_outcome(Err::<u32, _>(Stream), &control, || {
                reads.set(reads.get() + 1);
                recorded
            });
            (outcome.err(), reads.get())
        };
        assert_eq!(stream_case(Some(done(2))), (Some(Deadline), 1));
        assert_eq!(stream_case(Some(done(3))), (Some(Deadline), 1));
        assert_eq!(stream_case(Some(done(1))), (Some(Stream), 1));
        assert_eq!(stream_case(Some(done(0))), (Some(Stream), 1));
        assert_eq!(stream_case(Some(done(424_242))), (Some(Stream), 1));
        assert_eq!(stream_case(None), (Some(Stream), 1));
        let mut stale = done(3);
        stale.visit_limit = 33_034;
        assert_eq!(stream_case(Some(stale)), (Some(Stream), 1));
        reads.set(0);
        assert_eq!(
            read_error_outcome(Ok(424_242u32), &control, || {
                reads.set(reads.get() + 1);
                Some(done(3))
            }),
            Ok(424_242)
        );
        assert_eq!(reads.get(), 0, "success never reads the control");
        assert_eq!(
            read_error_outcome(Err::<u32, _>(Custody), &control, || {
                reads.set(reads.get() + 1);
                Some(done(3))
            })
            .err(),
            Some(Custody)
        );
        assert_eq!(reads.get(), 0, "non-Stream errors never read the control");
    }

    /// The receipt bracket's stale decision: unchanged epochs and
    /// images seal only when the after-query audit did not raise.
    #[test]
    fn receipt_is_stale_decision_table() {
        // Distinct sentinels for every field of both epoch reads
        // and both images: substituting any one input for another
        // flips exactly the case that isolates it.
        let epochs = CompleteEpochs {
            local: 11_011,
            global: 22_022,
            fault: 33_033,
            sticky: 44_044,
            record_flags: 55_055,
        };
        let moved = CompleteEpochs {
            fault: 66_066,
            ..epochs
        };
        let image = ImageIdentity {
            task_cookie: 101_101,
            exec_id: 202_202,
        };
        let other_exec = ImageIdentity {
            task_cookie: 101_101,
            exec_id: 303_303,
        };
        let other_cookie = ImageIdentity {
            task_cookie: 404_404,
            exec_id: 202_202,
        };
        assert!(!receipt_is_stale(&epochs, &epochs, image, image, false));
        assert!(receipt_is_stale(&moved, &epochs, image, image, false));
        assert!(receipt_is_stale(&epochs, &epochs, image, other_exec, false));
        assert!(receipt_is_stale(
            &epochs,
            &epochs,
            image,
            other_cookie,
            false
        ));
        assert!(
            receipt_is_stale(&epochs, &epochs, image, image, true),
            "after-query raise stales an otherwise unchanged bracket"
        );
    }

    /// The live scan's query route over a scripted raised source:
    /// the source's raised flag reaches the bracket unchanged and
    /// exactly the scanned pin is queried.
    #[test]
    fn live_scan_query_passes_raised_through() {
        use std::cell::Cell;
        struct Fake {
            domain: Option<NativeDomainId>,
            batch: Option<ImageQueryBatch>,
            raised: bool,
            calls: Cell<usize>,
            pins: Cell<usize>,
        }
        impl RaisedImageQuery for Fake {
            fn raised_query(
                &mut self,
                pins: &[&crate::process::PidPin],
                _window: ReadWindow,
            ) -> Result<(ImageQueryBatch, bool), ImageQueryRefusal> {
                self.calls.set(self.calls.get() + 1);
                self.pins.set(pins.len());
                Ok((self.batch.take().unwrap(), self.raised))
            }
            fn query_domain(&self) -> Option<NativeDomainId> {
                self.domain
            }
        }
        let domain = NativeDomainId::mint();
        let image = ImageIdentity {
            task_cookie: 101_101,
            exec_id: 202_202,
        };
        let later = ImageIdentity {
            task_cookie: 303_303,
            exec_id: 404_404,
        };
        let batch = || ImageQueryBatch {
            domain,
            images: BTreeMap::from([(111_111, image), (222_222, later)]),
        };
        let pin = crate::process::PidPin::open(std::process::id()).unwrap();
        let window =
            ReadWindow::new(16_384, Instant::now() + std::time::Duration::from_secs(60)).unwrap();
        let mut fake = Fake {
            domain: Some(domain),
            batch: Some(batch()),
            raised: true,
            calls: Cell::new(0),
            pins: Cell::new(0),
        };
        assert_eq!(
            live_scan_query(&mut fake, &pin, window),
            Ok((image, true)),
            "the raised flag reaches the scan bracket unchanged"
        );
        assert_eq!((fake.calls.get(), fake.pins.get()), (1, 1));
        let mut fake = Fake {
            domain: Some(domain),
            batch: Some(batch()),
            raised: false,
            calls: Cell::new(0),
            pins: Cell::new(0),
        };
        assert_eq!(live_scan_query(&mut fake, &pin, window), Ok((image, false)));
        let mut fake = Fake {
            domain: Some(NativeDomainId::mint()),
            batch: Some(batch()),
            raised: true,
            calls: Cell::new(0),
            pins: Cell::new(0),
        };
        assert_eq!(
            live_scan_query(&mut fake, &pin, window),
            Err(ImageQueryRefusal::Stream),
            "foreign domain refuses through the live route"
        );
    }

    /// The envelope is an exact charge, recomputed here from the
    /// geometry the production function documents — including the
    /// three page charges for the deadline wrapper's time-namespace
    /// reads (two `read_link` path buffers, one `read_to_string`).
    /// Dropping or resizing any term moves the total and fails here,
    /// even where measured allocations would still fit underneath.
    #[test]
    fn absence_query_envelope_exact_charge_includes_timns_reads() {
        use crate::semantics_edge::resources::OWNED_ALLOCATION_PADDING as PAD;
        fn growth<T>(count: usize) -> usize {
            count * 3 * size_of::<T>() + 2 * PAD
        }
        fn tree_node<K, V>() -> usize {
            11 * (size_of::<K>() + size_of::<V>()) + 15 * size_of::<usize>() + PAD
        }
        let (keys, target, sides) = (1usize, 1024usize, 30usize);
        let maps = growth::<u8>(ABSENCE_MAPS_BYTES)
            + growth::<p11scope_manifest::maps::MapEntry>(ABSENCE_MAPS_ROWS)
            + ABSENCE_MAPS_BYTES
            + ABSENCE_MAPS_ROWS * PAD;
        let ranges = ABSENCE_MAPS_ROWS * 6 * size_of::<MapRange>() + 6 * PAD;
        let watched = keys * size_of::<p11scope_manifest::maps::ObjectKey>() + PAD + target;
        let readback = sides
            * (4 * size_of::<super::super::StaticEndpoint>()
                + tree_node::<super::super::StaticEndpoint, ()>())
            + 4 * PAD
            + growth::<p11scope_ebpf_common::SlotSemantics>(crate::kinds::DESCRIPTORS.len());
        let timns_reads = growth::<u8>(4096) + growth::<u8>(4096) + growth::<u8>(4096);
        let native = timns_reads
            + growth::<u64>(QUERY_LIMIT)
            + growth::<u64>(1)
            + growth::<u8>(2 * ROW_LEN)
            + tree_node::<u64, ImageIdentity>()
            + tree_node::<u64, ()>()
            + growth::<u8>(4096) * 2
            + growth::<(&'static str, super::super::instance::HookStats)>(
                super::super::instance::INSTANCE_PROGRAMS.len(),
            )
            + super::super::instance::INSTANCE_PROGRAMS.len() * tree_node::<&'static str, ()>();
        let expected = maps + ranges + watched + readback + native;
        assert_eq!(
            absence_query_storage_bytes(keys, target, sides),
            Some(expected),
            "envelope charges every documented term, timns reads included"
        );
    }

    /// The production deadline wrapper honours a scripted
    /// incomparable verdict on any host: no budget is expressed
    /// from an unrelated clock origin.
    #[test]
    fn conservative_deadline_wrapper_honours_incomparable_origins() {
        let future = Instant::now() + std::time::Duration::from_secs(60);
        set_comparable_clock_origins_for_test(Some(false));
        let refused = conservative_deadline(future);
        set_comparable_clock_origins_for_test(None);
        assert_eq!(refused.err(), Some(ImageQueryRefusal::Deadline));
        set_comparable_clock_origins_for_test(Some(true));
        let before = super::super::monotonic_ns().unwrap_or(0);
        let budgeted = conservative_deadline(future);
        let after = super::super::monotonic_ns().unwrap_or(0);
        set_comparable_clock_origins_for_test(None);
        let budgeted = budgeted.unwrap();
        assert!(
            budgeted >= before.saturating_add(55_000_000_000)
                && budgeted <= after.saturating_add(61_000_000_000),
            "comparable origins budget extends the live clock by the window"
        );
    }

    /// The production deadline wrapper samples the real clock
    /// under the real comparability verdict: on a comparable host
    /// a live budget budgets at or after the sample; on a
    /// time-namespace-shifted host the wrapper refuses Deadline
    /// instead — that refusal is the documented behaviour there.
    #[test]
    fn conservative_deadline_wrapper_budgets_live_clock() {
        let future = Instant::now() + std::time::Duration::from_secs(60);
        if super::super::clock_origins_comparable() {
            let before = super::super::monotonic_ns().unwrap_or(0);
            let budgeted = conservative_deadline(future).unwrap();
            let after = super::super::monotonic_ns().unwrap_or(0);
            assert!(
                budgeted >= before.saturating_add(55_000_000_000)
                    && budgeted <= after.saturating_add(61_000_000_000),
                "budget extends the sampled clock by the window"
            );
        } else {
            assert_eq!(
                conservative_deadline(future).err(),
                Some(ImageQueryRefusal::Deadline),
                "incomparable origins refuse rather than budget cross-clock"
            );
        }
        assert_eq!(
            conservative_deadline(Instant::now()).err(),
            Some(ImageQueryRefusal::Deadline),
            "expired budget refuses"
        );
    }

    /// With no scripted verdict, the comparability sample is the
    /// live time-namespace predicate itself. (On a comparable host
    /// a hard-coded `true` fallback is behaviourally equivalent;
    /// the source pin below is what kills that mutant there.)
    #[test]
    fn comparable_clock_origins_samples_live_predicate_without_override() {
        set_comparable_clock_origins_for_test(None);
        assert_eq!(
            comparable_clock_origins(),
            super::super::clock_origins_comparable()
        );
    }

    /// The terminal completion behind `ImageQueryOwner::query`:
    /// an echo-matching visits/deadline trip refuses Deadline
    /// before the batch is parsed (the trip bytes carry no END
    /// row, so a discarded attribution would re-refuse Stream
    /// through the batch shape checks); a generic or desynced
    /// completion stays Stream; a clean completion parses to the
    /// exact batch.
    #[test]
    fn finish_completed_query_attributes_terminal_trips_before_parsing() {
        use ImageQueryRefusal::{Deadline, Stream};
        // Distinct sentinels for every input: the installed
        // control, the recorded block, the generation argument,
        // the pin count and the requested cookies all differ, so
        // feeding any one in place of another changes the exact
        // typed output.
        let domain = NativeDomainId::mint();
        let control = QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 77_077,
            emitted: 88_088,
            failed: 99_099,
        };
        let done = |failed: u64| QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 55_055,
            emitted: 66_066,
            failed,
        };
        let requested = [50_501u64, 77_777];
        let generation = 606_060u64;
        assert_eq!(
            finish_completed_query(done(2), &control, 2, domain, generation, &requested, &[]),
            Err(Deadline),
            "terminal visits trip degrades per item"
        );
        assert_eq!(
            finish_completed_query(done(3), &control, 2, domain, generation, &requested, &[]),
            Err(Deadline),
            "terminal deadline trip degrades per item"
        );
        assert_eq!(
            finish_completed_query(done(1), &control, 2, domain, generation, &requested, &[]),
            Err(Stream),
            "generic failure stays Stream"
        );
        assert_eq!(
            finish_completed_query(
                done(424_242),
                &control,
                2,
                domain,
                generation,
                &requested,
                &[]
            ),
            Err(Stream),
            "unknown failure stays Stream"
        );
        let mut stale = done(3);
        stale.visit_limit = 33_034;
        assert_eq!(
            finish_completed_query(stale, &control, 2, domain, generation, &requested, &[]),
            Err(Stream),
            "desynced echo stays Stream"
        );
        // Clean completion: two READY rows plus the END row
        // parse_batch requires; the whole batch is asserted.
        let clean = QueryControl {
            emitted: 2,
            visits: 54_321,
            ..done(0)
        };
        let mut bytes = vec![0u8; 3 * ROW_LEN];
        let put_u64 = |bytes: &mut [u8], at: usize, value: u64| {
            bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
        };
        let put_u32 = |bytes: &mut [u8], at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put_u64(&mut bytes, 0, generation);
        put_u64(&mut bytes, 8, 50_501);
        put_u64(&mut bytes, 16, 1_001_001);
        put_u64(&mut bytes, 24, 222_222);
        put_u32(&mut bytes, 32, 0);
        put_u32(&mut bytes, 36, 1);
        put_u64(&mut bytes, 40, generation);
        put_u64(&mut bytes, 48, 77_777);
        put_u64(&mut bytes, 56, 2_002_002);
        put_u64(&mut bytes, 64, 444_444);
        put_u32(&mut bytes, 72, 1);
        put_u32(&mut bytes, 76, 1);
        put_u64(&mut bytes, 80, generation);
        put_u64(&mut bytes, 96, 2);
        put_u64(&mut bytes, 104, 33_333);
        put_u32(&mut bytes, 112, 2);
        put_u32(&mut bytes, 116, 3);
        assert_eq!(
            finish_completed_query(clean, &control, 2, domain, generation, &requested, &bytes),
            Ok(ImageQueryBatch {
                domain,
                images: BTreeMap::from([
                    (
                        50_501,
                        ImageIdentity {
                            task_cookie: 50_501,
                            exec_id: 1_001_001,
                        },
                    ),
                    (
                        77_777,
                        ImageIdentity {
                            task_cookie: 77_777,
                            exec_id: 2_002_002,
                        },
                    ),
                ]),
            }),
            "clean completion parses to the exact batch"
        );
    }

    /// The control block `ImageQueryOwner::query` installs: an
    /// incomparable clock verdict refuses Deadline instead of
    /// expressing a budget from an unrelated origin; a comparable
    /// verdict installs the exact generation/count/visit fields
    /// with the gated deadline budget.
    #[test]
    fn new_query_control_gates_the_kernel_deadline_on_comparability() {
        use ImageQueryRefusal::Deadline;
        // Injected clock: the constructed deadline is exactly
        // start + window, asserted as a whole struct. A raw-clock
        // sample (gate kept, budget dropped) cannot pass.
        let now = Instant::now();
        let future = now + std::time::Duration::from_secs(45);
        assert_eq!(
            new_query_control_at(707_007, future, 3_003, false, Some(1_000_000_007), now),
            Err(Deadline),
            "incomparable origins refuse instead of budgeting cross-clock"
        );
        assert_eq!(
            new_query_control_at(707_007, future, 3_003, true, None, now),
            Err(Deadline),
            "missing clock sample refuses"
        );
        assert_eq!(
            new_query_control_at(707_007, future, 3_003, true, Some(1_000_000_007), now),
            Ok(QueryControl {
                generation: 707_007,
                deadline_ns: 1_000_000_007 + 45_000_000_000,
                visit_limit: VISIT_LIMIT,
                count: 3_003,
                visits: 0,
                emitted: 0,
                failed: 0,
            }),
            "deadline is exactly the injected start plus the window"
        );
        assert_eq!(
            new_query_control_at(
                707_007,
                future,
                3_003,
                true,
                Some(1_000_000_007),
                future + std::time::Duration::from_secs(1),
            ),
            Err(Deadline),
            "expired window refuses"
        );
        // The live production delegation, whole fields plus the
        // window bracket against the live clock samples.
        set_comparable_clock_origins_for_test(Some(false));
        let refused = new_query_control(707_007, future, 3_003);
        set_comparable_clock_origins_for_test(None);
        assert_eq!(refused, Err(Deadline));
        set_comparable_clock_origins_for_test(Some(true));
        let before = super::super::monotonic_ns().unwrap();
        let control = new_query_control(707_007, future, 3_003);
        let after = super::super::monotonic_ns().unwrap();
        set_comparable_clock_origins_for_test(None);
        let control = control.expect("comparable origins budget from the live clock");
        assert_eq!(control.generation, 707_007);
        assert_eq!(control.visit_limit, VISIT_LIMIT);
        assert_eq!(control.count, 3_003);
        assert_eq!((control.visits, control.emitted, control.failed), (0, 0, 0));
        assert!(
            control.deadline_ns >= before.saturating_add(40_000_000_000)
                && control.deadline_ns <= after.saturating_add(46_000_000_000),
            "kernel deadline extends the sampled clock by the window"
        );
    }

    /// The live scan source's audit step: the session audit's
    /// raised flag reaches the bracket unchanged, in
    /// budget–custody–audit–budget order; a custody failure or an
    /// audit refusal stops before the flag is read.
    #[test]
    fn live_scan_audit_forwards_the_raised_flag() {
        use ImageQueryRefusal::{Custody, Deadline, Stream};
        fn audit_case(
            unchanged: Result<bool, ImageQueryRefusal>,
            raised: Result<bool, ImageQueryRefusal>,
            budget_fails: bool,
        ) -> (Result<bool, ImageQueryRefusal>, Vec<&'static str>) {
            let log = RefCell::new(Vec::new());
            let outcome = live_scan_audit(
                || {
                    log.borrow_mut().push("budget");
                    if budget_fails { Err(Deadline) } else { Ok(()) }
                },
                || {
                    log.borrow_mut().push("unchanged");
                    unchanged
                },
                || {
                    log.borrow_mut().push("raised");
                    raised
                },
            );
            (outcome, log.into_inner())
        }
        assert_eq!(
            audit_case(Ok(true), Ok(true), false),
            (Ok(true), vec!["budget", "unchanged", "raised", "budget"])
        );
        assert_eq!(
            audit_case(Ok(true), Ok(false), false),
            (Ok(false), vec!["budget", "unchanged", "raised", "budget"])
        );
        assert_eq!(
            audit_case(Ok(false), Ok(true), false),
            (Err(Custody), vec!["budget", "unchanged"])
        );
        assert_eq!(
            audit_case(Err(Stream), Ok(true), false),
            (Err(Stream), vec!["budget", "unchanged"])
        );
        assert_eq!(
            audit_case(Ok(true), Err(Stream), false),
            (Err(Stream), vec!["budget", "unchanged", "raised"])
        );
        assert_eq!(
            audit_case(Ok(true), Ok(true), true),
            (Err(Deadline), vec!["budget"])
        );
    }

    /// The receipt bracket's after-query extraction: the batch
    /// image and the query's raised flag are forwarded exactly;
    /// a batch without the cookie refuses UnknownImage.
    #[test]
    fn receipt_after_image_forwards_the_after_raised_flag() {
        let domain = NativeDomainId::mint();
        let first = ImageIdentity {
            task_cookie: 101_010,
            exec_id: 202_020,
        };
        let image = ImageIdentity {
            task_cookie: 303_030,
            exec_id: 404_040,
        };
        let last = ImageIdentity {
            task_cookie: 505_050,
            exec_id: 606_060,
        };
        let batch = || ImageQueryBatch {
            domain,
            images: BTreeMap::from([(111_111, first), (222_222, image), (333_333, last)]),
        };
        assert_eq!(
            receipt_after_image((batch(), true), 222_222),
            Ok((image, true)),
            "the after-query raise reaches the stale decision unchanged"
        );
        assert_eq!(
            receipt_after_image((batch(), false), 222_222),
            Ok((image, false))
        );
        assert_eq!(
            receipt_after_image((batch(), true), 999_999),
            Err(ReceiptAfterError::UnknownImage)
        );
    }

    /// The recorded-control lookup behind `run`'s read-error
    /// attribution: a readable block is forwarded with its
    /// recorded trip cause intact; an unreadable one is absent.
    #[test]
    fn recorded_control_value_forwards_the_recorded_block() {
        // Whole-struct forwarding: every field of the recorded
        // block is a distinct sentinel, distinct from the
        // installed control's counters.
        let control = QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 77_077,
            emitted: 88_088,
            failed: 99_099,
        };
        let tripped = QueryControl {
            generation: 11_011,
            deadline_ns: 22_022,
            visit_limit: 33_033,
            count: 44_044,
            visits: 55_055,
            emitted: 66_066,
            failed: 3,
        };
        assert_eq!(
            recorded_control_value(Ok::<QueryControl, u32>(tripped)),
            Some(tripped),
            "the recorded block forwards whole, cause included"
        );
        assert_eq!(
            trip_refusal_for(Some(&tripped), &control),
            ImageQueryRefusal::Deadline,
            "the recorded cause survives the forwarding"
        );
        assert_eq!(
            recorded_control_value(Err::<QueryControl, u32>(424_242)),
            None
        );
    }

    /// Production forwarding-glue pins for the seams above.
    /// The behavioural tests drive each extracted seam function
    /// with a discriminating input; these pins fix the exact
    /// remaining forwarding expressions at the production sites
    /// a behavioural test cannot reach without a fabricated
    /// Session/BPF, so a wrapper that keeps the seam call but
    /// discards its flag/attribution value — the F1/F2 bypass
    /// class — fails here. Needles are item-scoped and
    /// whitespace-squashed; whole-body equality is used wherever
    /// the production item is a pure forwarding expression, and
    /// over the multi-statement glue bodies (run, query,
    /// semantic_receipt_state) whose bindings must reach
    /// their uses without any inserted or rebound statement.
    #[test]
    fn production_forwarding_glue_matches_pinned_bodies() {
        fn squashed(text: &str) -> String {
            text.split_whitespace().collect::<Vec<_>>().join(" ")
        }
        fn body(path: &str, item: &str) -> String {
            squashed(crate::test_support::split_sources::item_inner(path, item))
        }
        fn pinned(path: &str, item: &str, needles: &[&str]) {
            let body = body(path, item);
            for needle in needles {
                assert!(
                    body.contains(&squashed(needle)),
                    "{item}: production body must contain {needle:?}; body: {body}"
                );
            }
        }
        fn pinned_exact(path: &str, item: &str, expected: &str) {
            assert_eq!(
                body(path, item),
                squashed(expected),
                "{item}: production body must forward exactly"
            );
        }
        fn pinned_tail(path: &str, item: &str, tail: &str) {
            let body = body(path, item);
            assert!(
                body.ends_with(&squashed(tail)),
                "{item}: production body must end with {tail:?}; body: {body}"
            );
        }
        fn pinned_absent(path: &str, item: &str, needle: &str) {
            let body = body(path, item);
            assert!(
                !body.contains(&squashed(needle)),
                "{item}: production body must not contain {needle:?}; body: {body}"
            );
        }
        // run() installs the control and returns its read through
        // read_error_outcome with the live recorded-control
        // reader, whole body: no inserted, rebound or substituted
        // statement anywhere in the body survives.
        pinned_exact(
            "src/attach/image_query.rs",
            "ImageQueryOwner::run",
            "let mut ctl: aya::maps::Array<_, QueryControl> = aya::maps::Array::try_from( ebpf.map_mut(\"IMAGE_QUERY_CTL\") .ok_or(ImageQueryRefusal::Stream)?, ) .map_err(|_| ImageQueryRefusal::Stream)?; ctl.set(0, control, 0) .map_err(|_| ImageQueryRefusal::Stream)?; check_deadline(deadline)?; let fd = ebpf .program(\"p11_image_query\") .ok_or(ImageQueryRefusal::Stream)? .fd() .map_err(|_| ImageQueryRefusal::Stream)?; let link = task_link(fd.as_fd(), pidfd)?; check_deadline(deadline)?; let iterator = super::identity_iter::iter_create(link.as_fd()) .map_err(|_| ImageQueryRefusal::Stream)?; read_error_outcome( read_iterator(iterator.as_fd(), deadline, max_bytes), control, || recorded_control(ebpf), )",
        );
        // The reader forwards the IMAGE_QUERY_CTL lookup value.
        pinned_exact(
            "src/attach/image_query.rs",
            "fn recorded_control",
            "let ctl: aya::maps::Array<_, QueryControl> = aya::maps::Array::try_from(ebpf.map(\"IMAGE_QUERY_CTL\")?).ok()?; recorded_control_value(ctl.get(&0, 0))",
        );
        // query() installs the comparability-gated control,
        // runs it and finishes through the recorded-completion
        // seam, whole body: no inserted, rebound or substituted
        // statement anywhere in the body survives.
        pinned_exact(
            "src/attach/image_query.rs",
            "ImageQueryOwner::query",
            "use aya::maps::{Array, HashMap}; if pins.is_empty() || pins.len() > window.max_rows().min(QUERY_LIMIT) { return Err(ImageQueryRefusal::Capacity); } check_deadline(window.deadline())?; if !crate::pidns::numbering().agrees() { return Err(ImageQueryRefusal::Custody); } let mut requested = Vec::with_capacity(pins.len()); for pin in pins { pin.open_proc_dir() .map_err(|_| ImageQueryRefusal::Custody)?; let pidfd = pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?; let cookie = super::InstanceMaps { ebpf } .cookie(pidfd) .map_err(|_| ImageQueryRefusal::Custody)? .ok_or(ImageQueryRefusal::Unknown)?; if cookie == 0 || cookie > p11scope_ebpf_common::IMAGE_IDENTITY_TICKET_LIMIT || requested.contains(&cookie) { return Err(ImageQueryRefusal::Stream); } requested.push(cookie); } self.generation = self .generation .checked_add(1) .ok_or(ImageQueryRefusal::Exhausted)?; let generation = self.generation; { let map = ebpf .map_mut(\"IMAGE_QUERY_REQUESTS\") .ok_or(ImageQueryRefusal::Stream)?; let mut requests: HashMap<_, u64, QueryRequest> = HashMap::try_from(map).map_err(|_| ImageQueryRefusal::Stream)?; let old = requests .keys() .collect::<Result<Vec<_>, _>>() .map_err(|_| ImageQueryRefusal::Stream)?; for key in old { requests .remove(&key) .map_err(|_| ImageQueryRefusal::Stream)?; } for (slot, cookie) in requested.iter().enumerate() { requests .insert( cookie, QueryRequest { generation, cookie: *cookie, slot: slot as u64, }, 1, ) .map_err(|_| ImageQueryRefusal::Stream)?; } } let control = new_query_control(generation, window.deadline(), pins.len())?; let mut bytes = Vec::new(); /* Each selected run has exactly one requested cookie. Older kernels * perform one explicitly bounded walk for the complete request set. */ if self.pidfd_selector && pins.len() > 1 { // Batch requests need one END, not one terminal row per link. // The unparameterized walk is bounded on all qualified kernels. bytes = self.run( ebpf, None, &control, window.deadline(), (pins.len() + 1) * ROW_LEN, )?; } else { let selector = if self.pidfd_selector { Some(pins[0].pidfd().map_err(|_| ImageQueryRefusal::Custody)?) } else { None }; bytes.extend(self.run( ebpf, selector, &control, window.deadline(), (pins.len() + 1) * ROW_LEN, )?); } for (pin, cookie) in pins.iter().zip(&requested) { if pin .original_exited() .map_err(|_| ImageQueryRefusal::Custody)? { return Err(ImageQueryRefusal::Custody); } let after = super::InstanceMaps { ebpf } .cookie(pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?) .map_err(|_| ImageQueryRefusal::Custody)?; if after != Some(*cookie) { return Err(ImageQueryRefusal::Custody); } } check_deadline(window.deadline())?; let ctl: Array<_, QueryControl> = Array::try_from( ebpf.map(\"IMAGE_QUERY_CTL\") .ok_or(ImageQueryRefusal::Stream)?, ) .map_err(|_| ImageQueryRefusal::Stream)?; finish_recorded_query( ctl.get(&0, 0), &control, pins.len(), self.domain, generation, &requested, &bytes, )",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "fn finish_recorded_query",
            "let done = lookup.map_err(|_| ImageQueryRefusal::Stream)?; finish_completed_query( done, control, pins_len, domain, generation, requested, bytes, )",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "fn new_query_control",
            "new_query_control_at( generation, deadline, pins_len, comparable_clock_origins(), super::monotonic_ns(), Instant::now(), )",
        );
        for absent in [
            "monotonic_ns",
            "conservative_deadline(window",
            "completed_query_refusal(",
            "parse_batch(",
            "finish_completed_query(",
            "let done",
            "QueryControl {",
            "QueryControl::default",
            "let _ =",
        ] {
            pinned_absent(
                "src/attach/image_query.rs",
                "ImageQueryOwner::query",
                absent,
            );
        }
        // query_images_raised wires the real audit, query and
        // budget steps into bracketed_query and returns its
        // (batch, raised) unchanged.
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::query_images_raised",
            "if !self.policy.wants_instance_hooks() { return Err(ImageQueryRefusal::Policy); } bracketed_query( &mut *self, |session| session.audit_image_continuity_raised(), |session| { session .image_query .as_mut() .ok_or(ImageQueryRefusal::Coverage)? .query(&mut session.ebpf, pins, window) }, |_| check_deadline(window.deadline()), )",
        );
        // The documented one-shot discards discard exactly the
        // flag and nothing else.
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::query_images",
            "self.query_images_raised(pins, window) .map(|(batch, _)| batch)",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::audit_image_continuity",
            "self.audit_image_continuity_raised().map(|_| ())",
        );
        // The raised source layer forwards through the tested
        // audit value and domain forwarders, nothing else.
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::audit_image_continuity_raised",
            "if !self.policy.wants_instance_hooks() { return Err(ImageQueryRefusal::Policy); } audit_raised_value(self.instance.audit(&self.ebpf, &self.image_coverage))",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::native_domain",
            "image_query_domain(self.image_query.as_ref())",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::query_domain",
            "self.native_domain()",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "fn audit_raised_value",
            "audit.map_err(|_| ImageQueryRefusal::Coverage)",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "fn image_query_domain",
            "owner.map(ImageQueryOwner::domain)",
        );
        // The trait forwarding keeps the raised query's flag.
        pinned_exact(
            "src/attach/image_query.rs",
            "Session::raised_query",
            "self.query_images_raised(pins, window)",
        );
        // The live scan routes query and audit through the
        // extracted seams and returns their flags unchanged.
        pinned_exact(
            "src/attach/image_query.rs",
            "LiveImageScan::query",
            "live_scan_query(self.session, self.pin, self.window)",
        );
        pinned_exact(
            "src/attach/image_query.rs",
            "LiveImageScan::audit",
            "let window = self.window; let watched = &self.watched; let session = &mut self.session; live_scan_audit( || check_deadline(window.deadline()), || { watched .check_unchanged() .map_err(|_| ImageQueryRefusal::Custody) }, || session.audit_image_continuity_raised(), )",
        );
        // The deadline wrapper samples comparability, whose
        // fallback is the live predicate.
        pinned_exact(
            "src/attach/image_query.rs",
            "fn conservative_deadline",
            "conservative_deadline_with(deadline, comparable_clock_origins(), super::monotonic_ns())",
        );
        pinned_tail(
            "src/attach/image_query.rs",
            "fn comparable_clock_origins",
            "super::clock_origins_comparable()",
        );
        pinned_absent(
            "src/attach/image_query.rs",
            "fn comparable_clock_origins",
            "|| true",
        );
        // semantic_receipt_state forwards the after-query flag
        // through receipt_after_image into the stale predicate,
        // whole body: attribution, cookie and both refusal
        // mappings are inside the pinned body.
        pinned_exact(
            "src/attach/snapshot.rs",
            "Session::semantic_receipt_state",
            "use crate::semantic_capture::CurrentReceiptRefusal as Refusal; let budget = || { if std::time::Instant::now() < deadline { Ok(()) } else { Err(Refusal::Deadline) } }; budget()?; if self.instance_endpoint(slot) != Some(endpoint) { return Err(Refusal::Attachment); } let target = self.semantic_receipt_target(slot)?; let window = capture::ReadWindow::new(16_384, deadline).map_err(|_| Refusal::Deadline)?; // before-query raised discarded: it predates both epoch reads // below, and is reflected in the fault cell they seal. let before = self .query_images(&[pin], window) .map_err(semantic_receipt_query_refusal)?; let before_image = before.image(image.task_cookie).ok_or(Refusal::Epoch)?; budget()?; let pidfd = pin.pidfd().map_err(|_| Refusal::Custody)?; let first = self .instance_maps() .complete_epochs(pidfd, endpoint.file_slot) .map_err(|_| Refusal::Audit)?; budget()?; let second = self .instance_maps() .complete_epochs(pidfd, endpoint.file_slot) .map_err(|_| Refusal::Audit)?; let (after_image, after_raised) = image_query::receipt_after_image( self.query_images_raised(&[pin], window) .map_err(semantic_receipt_query_refusal)?, image.task_cookie, ) .map_err(|_| Refusal::Epoch)?; budget()?; let current_target = self.semantic_receipt_target(slot)?; if self.instance_endpoint(slot) != Some(endpoint) || !Arc::ptr_eq( &target.retirement_lease(), &current_target.retirement_lease(), ) || target.check_unchanged() != Ok(true) { return Err(Refusal::Attachment); } if image_query::receipt_is_stale(&first, &second, before_image, after_image, after_raised) { return Err(Refusal::Epoch); } Ok((after_image, second, current_target))",
        );
        for absent in ["after_raised = false", "(batch, _)", ".map(|"] {
            pinned_absent(
                "src/attach/snapshot.rs",
                "Session::semantic_receipt_state",
                absent,
            );
        }
    }
}

#[cfg(test)]
#[path = "image_query/absence_tests.rs"]
mod absence_tests;
#[cfg(test)]
#[path = "image_query/forwarding_tests.rs"]
mod forwarding_tests;
#[cfg(test)]
#[path = "image_query/scan_tests.rs"]
mod scan_tests;
