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

/// Whether `now` is strictly before `deadline`: the one clock
/// comparison behind [`check_deadline`] and the snapshot receipt
/// budget, at an injected `now` so the boundary is testable.
pub(crate) fn deadline_open_at(now: Instant, deadline: Instant) -> bool {
    now < deadline
}

pub(super) fn check_deadline(deadline: Instant) -> Result<(), ImageQueryRefusal> {
    if deadline_open_at(Instant::now(), deadline) {
        Ok(())
    } else {
        Err(ImageQueryRefusal::Deadline)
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

/// The one-shot continuity discard: the raised flag is dropped
/// exactly here, in a tested forwarder; the refusal is forwarded.
fn one_shot_continuity(audit: Result<bool, ImageQueryRefusal>) -> Result<(), ImageQueryRefusal> {
    audit.map(|_| ())
}

/// The one-shot query discard: the raised flag is dropped exactly
/// here, in a tested forwarder; batch and refusal forward exactly.
fn one_shot_batch(
    query: Result<(ImageQueryBatch, bool), ImageQueryRefusal>,
) -> Result<ImageQueryBatch, ImageQueryRefusal> {
    query.map(|(batch, _)| batch)
}

/// The stepped-audit policy gate: without instance hooks the step
/// is Failed and the native read never runs; otherwise the
/// step's verdict forwards exactly.
fn audit_step_forward(
    wants_hooks: bool,
    step: impl FnOnce() -> crate::semantic_capture::HealthStep,
) -> crate::semantic_capture::HealthStep {
    if wants_hooks {
        step()
    } else {
        crate::semantic_capture::HealthStep::Failed
    }
}

/// Hook-miss totals, forwarded exactly through this tested seam.
fn miss_totals_forward(totals: impl FnOnce() -> (u64, u64)) -> (u64, u64) {
    totals()
}

/// The Session absence-envelope inputs: the watched key count,
/// the checked sum of per-link slot counts and the target copy
/// reach the envelope function unchanged; a missing watched file
/// or an overflowing side sum refuses (None) exactly.
fn session_absence_storage(
    watched_keys: Option<usize>,
    mut side_lens: impl Iterator<Item = usize>,
    target_copy: usize,
) -> Option<usize> {
    let watched_keys = watched_keys?;
    let sides = side_lens.try_fold(0usize, |count, len| count.checked_add(len))?;
    absence_query_storage_bytes(watched_keys, target_copy, sides)
}

/// One live scan's preparation, shared by the positive and
/// absence seals: the policy gate first, then the budget, the
/// watched clone, the domain and the proc custody in that
/// order, then the budget again, with the file slot read from
/// the watched clone exactly. Every forwarded value passes
/// through this forwarder unchanged.
fn live_scan_prepare<W, P, E>(
    wants_hooks: bool,
    mut budget: impl FnMut() -> Result<(), ImageQueryRefusal>,
    watched: impl FnOnce() -> Option<W>,
    domain: impl FnOnce() -> Option<NativeDomainId>,
    proc_dir: impl FnOnce() -> Result<P, E>,
    slot_of: impl FnOnce(&W) -> u32,
) -> Result<(P, W, NativeDomainId, u32), ImageQueryRefusal> {
    if !wants_hooks {
        return Err(ImageQueryRefusal::Policy);
    }
    budget()?;
    let watched = watched().ok_or(ImageQueryRefusal::Coverage)?;
    let domain = domain().ok_or(ImageQueryRefusal::Coverage)?;
    let proc = proc_dir().map_err(|_| ImageQueryRefusal::Custody)?;
    budget()?;
    let file_slot = slot_of(&watched);
    Ok((proc, watched, domain, file_slot))
}

/// The positive seal over one prepared live scan source: the
/// source is constructed exactly from the prepared parts and
/// the domain, slot and fence forward into the scan bracket.
#[allow(clippy::too_many_arguments)] // One prepared source plus its seal values, forwarded exactly.
fn scan_image_seal<'a, F: Fn() -> u64>(
    session: &'a mut super::Session,
    pin: &'a crate::process::PidPin,
    proc: crate::process::ProcPin<'a>,
    watched: super::WatchedFile,
    window: ReadWindow,
    current_fence: F,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageScanProof, ImageQueryRefusal> {
    let mut source = LiveImageScan {
        session,
        pin,
        proc,
        watched,
        window,
        current_fence,
    };
    scan_with(&mut source, domain, file_slot, fence)
}

/// The absence seal over one prepared live scan source: the
/// source is constructed exactly from the prepared parts and
/// the domain, slot and fence forward into the absence bracket.
#[allow(clippy::too_many_arguments)] // One prepared source plus its seal values, forwarded exactly.
fn prove_image_absence_seal<'a, F: Fn() -> u64>(
    session: &'a mut super::Session,
    pin: &'a crate::process::PidPin,
    proc: crate::process::ProcPin<'a>,
    watched: super::WatchedFile,
    window: ReadWindow,
    current_fence: F,
    domain: NativeDomainId,
    file_slot: u32,
    fence: u64,
) -> Result<ImageAbsenceProof, ImageQueryRefusal> {
    let mut source = LiveImageScan {
        session,
        pin,
        proc,
        watched,
        window,
        current_fence,
    };
    prove_absence_with(&mut source, domain, file_slot, fence)
}

impl super::Session {
    /// Read actual retained geometry without cloning WatchedFile or running
    /// a query. The target-copy allowance comes from the same attested pins.
    pub(crate) fn absence_query_storage_bytes(
        &self,
        object: crate::discovery::identity::PinnedObjectId,
        target_copy: usize,
    ) -> Option<usize> {
        session_absence_storage(
            self.instance
                .watched(object)
                .map(|watched| watched.maps_keys.len()),
            self.links.iter().map(|link| link.slots().len()),
            target_copy,
        )
    }

    pub(crate) fn native_domain(&self) -> Option<NativeDomainId> {
        image_query_domain(self.image_query.as_ref())
    }

    /// Called after collection and before routing each later cached-proof batch.
    /// A failed audit is permanent for this Session; ordinary fault resets
    /// never clear the image failure cell.
    pub(crate) fn audit_image_continuity(&self) -> Result<(), ImageQueryRefusal> {
        one_shot_continuity(self.audit_image_continuity_raised())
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
        audit_step_forward(self.policy.wants_instance_hooks(), || {
            self.instance
                .audit_step(&self.ebpf, &self.image_coverage, walk)
        })
    }

    /// Hook recursion-miss total and miss-caused fault raises (counts only).
    pub(crate) fn hook_miss_totals(&self) -> (u64, u64) {
        miss_totals_forward(|| self.instance.miss_totals())
    }

    pub(crate) fn query_images(
        &mut self,
        pins: &[&crate::process::PidPin],
        window: ReadWindow,
    ) -> Result<ImageQueryBatch, ImageQueryRefusal> {
        one_shot_batch(self.query_images_raised(pins, window))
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
        let (proc, watched, domain, file_slot) = live_scan_prepare(
            self.policy.wants_instance_hooks(),
            || check_deadline(window.deadline()),
            || self.instance.watched(object).cloned(),
            || self.native_domain(),
            || pin.open_proc_dir(),
            |watched| watched.file_slot,
        )?;
        scan_image_seal(
            self,
            pin,
            proc,
            watched,
            window,
            current_fence,
            domain,
            file_slot,
            original_fence,
        )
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
        let (proc, watched, domain, file_slot) = live_scan_prepare(
            self.policy.wants_instance_hooks(),
            || check_deadline(window.deadline()),
            || self.instance.watched(object).cloned(),
            || self.native_domain(),
            || pin.open_proc_dir(),
            |watched| watched.file_slot,
        )?;
        prove_image_absence_seal(
            self,
            pin,
            proc,
            watched,
            window,
            current_fence,
            domain,
            file_slot,
            original_fence,
        )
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
mod coverage_control_send_tests;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// The receipt bracket's before-query extraction: the queried
/// batch's image for the cookie, forwarded exactly; a batch
/// without that image refuses Epoch.
pub(crate) fn receipt_before_image(
    before: &ImageQueryBatch,
    cookie: u64,
) -> Result<ImageIdentity, crate::semantic_capture::CurrentReceiptRefusal> {
    before
        .image(cookie)
        .ok_or(crate::semantic_capture::CurrentReceiptRefusal::Epoch)
}

/// One receipt epoch read: the epochs forward exactly; any read
/// failure refuses Audit.
pub(crate) fn receipt_epoch_read<E>(
    read: Result<CompleteEpochs, E>,
) -> Result<CompleteEpochs, crate::semantic_capture::CurrentReceiptRefusal> {
    read.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Audit)
}

/// The receipt bracket's custody descriptor: forwarded exactly;
/// any failure refuses Custody.
pub(crate) fn receipt_pidfd<E, T>(
    fd: Result<T, E>,
) -> Result<T, crate::semantic_capture::CurrentReceiptRefusal> {
    fd.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Custody)
}

/// The receipt read window: forwarded exactly; an unconstructible
/// window refuses Deadline.
pub(crate) fn receipt_window<E>(
    window: Result<ReadWindow, E>,
) -> Result<ReadWindow, crate::semantic_capture::CurrentReceiptRefusal> {
    window.map_err(|_| crate::semantic_capture::CurrentReceiptRefusal::Deadline)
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
mod wiring_tests;

#[cfg(test)]
#[path = "image_query/absence_tests.rs"]
mod absence_tests;
#[cfg(test)]
#[path = "image_query/forwarding_tests.rs"]
mod forwarding_tests;
#[cfg(test)]
#[path = "image_query/parse_tests.rs"]
mod parse_tests;
#[cfg(test)]
#[path = "image_query/scan_tests.rs"]
mod scan_tests;
