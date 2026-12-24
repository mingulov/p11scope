//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs

use super::*;
use crate::attach::bpf_sys::{BPF_LINK_CREATE, BPF_TRACE_ITER};
use crate::bpf_maps::map_key;

/// One retained same-object query program. Requests are immutable while a
/// run is open; the exclusive Session borrow serializes configuration/runs.
pub(in crate::attach) struct ImageQueryOwner {
    pub(super) domain: NativeDomainId,
    pub(super) generation: u64,
    pub(super) pidfd_selector: bool,
}

impl ImageQueryOwner {
    pub(in crate::attach) fn load(
        ebpf: &mut crate::bpf_maps::Ebpf,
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

    pub(in crate::attach) fn domain(&self) -> NativeDomainId {
        self.domain
    }

    pub(in crate::attach) fn query(
        &mut self,
        ebpf: &mut crate::bpf_maps::Ebpf,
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
            let cookie = super::super::InstanceMaps { ebpf }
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
                .map_mut(map_key!("IMAGE_QUERY_REQUESTS"))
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
            let after = super::super::InstanceMaps { ebpf }
                .cookie(pin.pidfd().map_err(|_| ImageQueryRefusal::Custody)?)
                .map_err(|_| ImageQueryRefusal::Custody)?;
            if after != Some(*cookie) {
                return Err(ImageQueryRefusal::Custody);
            }
        }
        check_deadline(window.deadline())?;
        let ctl: Array<_, QueryControl> = Array::try_from(
            ebpf.map(map_key!("IMAGE_QUERY_CTL"))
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

    pub(super) fn run(
        &self,
        ebpf: &mut crate::bpf_maps::Ebpf,
        pidfd: Option<BorrowedFd<'_>>,
        control: &QueryControl,
        deadline: Instant,
        max_bytes: usize,
    ) -> Result<Vec<u8>, ImageQueryRefusal> {
        let mut ctl: aya::maps::Array<_, QueryControl> = aya::maps::Array::try_from(
            ebpf.map_mut(map_key!("IMAGE_QUERY_CTL"))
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
        let iterator = super::super::identity_iter::iter_create(link.as_fd())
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
pub(super) fn read_error_outcome<T>(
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
pub(super) fn recorded_control(ebpf: &crate::bpf_maps::Ebpf) -> Option<QueryControl> {
    let ctl: aya::maps::Array<_, QueryControl> =
        aya::maps::Array::try_from(ebpf.map(map_key!("IMAGE_QUERY_CTL"))?).ok()?;
    recorded_control_value(ctl.get(&0, 0))
}

/// A recorded-control lookup to its value: a readable block is
/// forwarded exactly (its recorded trip cause included); an
/// unreadable one is absent.
pub(super) fn recorded_control_value<E>(lookup: Result<QueryControl, E>) -> Option<QueryControl> {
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
pub(super) fn trip_refusal_for(
    done: Option<&QueryControl>,
    control: &QueryControl,
) -> ImageQueryRefusal {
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

pub(in crate::attach) fn check_deadline(deadline: Instant) -> Result<(), ImageQueryRefusal> {
    if deadline_open_at(crate::clock::now(), deadline) {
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
pub(in crate::attach) fn conservative_deadline(
    deadline: Instant,
) -> Result<u64, ImageQueryRefusal> {
    conservative_deadline_with(
        deadline,
        comparable_clock_origins(),
        super::super::monotonic_ns(),
    )
}

/// The comparability verdict the deadline wrapper samples.
/// Production reads the live time-namespace files; tests may
/// script the verdict for this thread only (a nonzero-offset
/// time namespace cannot be fabricated in-process).
pub(super) fn comparable_clock_origins() -> bool {
    #[cfg(test)]
    if let Some(verdict) = COMPARABLE_CLOCK_OVERRIDE.with(|cell| cell.get()) {
        return verdict;
    }
    super::super::clock_origins_comparable()
}

#[cfg(test)]
pub(super) fn set_comparable_clock_origins_for_test(verdict: Option<bool>) {
    COMPARABLE_CLOCK_OVERRIDE.with(|cell| cell.set(verdict));
}

/// The control block one query installs: its kernel deadline is
/// the comparability-gated budget for the window, never a raw
/// cross-clock sample.
pub(super) fn new_query_control(
    generation: u64,
    deadline: Instant,
    pins_len: usize,
) -> Result<QueryControl, ImageQueryRefusal> {
    new_query_control_at(
        generation,
        deadline,
        pins_len,
        comparable_clock_origins(),
        super::super::monotonic_ns(),
        crate::clock::now(),
    )
}

pub(super) fn new_query_control_at(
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

pub(super) fn conservative_deadline_with(
    deadline: Instant,
    comparable: bool,
    clock: Option<u64>,
) -> Result<u64, ImageQueryRefusal> {
    conservative_deadline_with_at(deadline, comparable, clock, crate::clock::now())
}

pub(super) fn conservative_deadline_with_at(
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

pub(in crate::attach) fn task_link(
    program: BorrowedFd<'_>,
    pidfd: Option<BorrowedFd<'_>>,
) -> Result<OwnedFd, ImageQueryRefusal> {
    let info = super::super::identity_iter::IterLinkInfo {
        tid: 0,
        pid: 0,
        pid_fd: match pidfd {
            Some(fd) => selector_pidfd(fd.as_raw_fd())?,
            None => 0,
        },
        reserved: 0,
    };
    let attr = super::super::identity_iter::LinkCreateAttr {
        prog_fd: program.as_raw_fd() as u32,
        target_fd: 0,
        attach_type: BPF_TRACE_ITER,
        flags: 0,
        iter_info: if pidfd.is_some() {
            (&info as *const super::super::identity_iter::IterLinkInfo) as u64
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
    let fd = unsafe {
        crate::attach::bpf_sys::bpf_raw(BPF_LINK_CREATE, &raw const attr, size_of_val(&attr))
    };
    if fd < 0 {
        return Err(ImageQueryRefusal::Stream);
    }
    // SAFETY: successful link-create returns a new owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

pub(in crate::attach) fn read_iterator(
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
