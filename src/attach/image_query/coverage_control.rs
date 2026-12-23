//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/image_query.rs

use super::*;

pub(crate) const QUERY_LIMIT: usize = 1_024;

pub(super) const ROW_LEN: usize = 40;

pub(super) const VISIT_LIMIT: u64 = 65_536;

/// `IMAGE_QUERY_CTL.failed` values, mirroring `IMG_FAIL_*` in
/// `crates/ebpf/native/image_identity_query.h`. Zero is success;
/// any other unlisted value refuses like generic.
pub(super) const QUERY_FAILED_GENERIC: u64 = 1;

pub(super) const QUERY_FAILED_VISITS: u64 = 2;

pub(super) const QUERY_FAILED_DEADLINE: u64 = 3;

/// A recorded kernel trip cause to its refusal: deadline and visit
/// trips are per-item budget exhaustion (retried next pass), never a
/// whole-view failure; every other recorded value stays fail-closed.
pub(super) fn trip_cause_refusal(failed: u64) -> ImageQueryRefusal {
    match failed {
        QUERY_FAILED_VISITS | QUERY_FAILED_DEADLINE => ImageQueryRefusal::Deadline,
        _ => ImageQueryRefusal::Stream,
    }
}

/// The installed control block echoed back: the completed run is the
/// run this caller configured, not a stale or foreign completion.
pub(super) fn control_echoes_match(done: &QueryControl, control: &QueryControl) -> bool {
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
pub(super) fn completed_query_refusal(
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
pub(super) fn finish_completed_query(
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
pub(super) fn finish_recorded_query<E>(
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

pub(in crate::attach) struct CoverageControl {
    pub(super) address: std::ptr::NonNull<std::sync::atomic::AtomicU64>,
}

// SAFETY: this owner uniquely retains one process-wide, page-aligned mmap;
// moving the owner does not move that mapping. It has no Clone or raw-pointer
// export, and cell() returns only an owner-borrowed aligned AtomicU64 reference.
// Every access (including the kernel's shared-map updates) is atomic. A borrow
// cannot outlive the owner or coexist with moving/dropping it. Drop is unique,
// fails the cell before unmapping, and has no thread affinity. This permits an
// owned CLOSED Session handoff, not shared access: deliberately no Sync impl.
unsafe impl Send for CoverageControl {}

impl CoverageControl {
    pub(in crate::attach) fn new(ebpf: &aya::Ebpf) -> anyhow::Result<Self> {
        use anyhow::{Context as _, ensure};
        let map = super::super::policy_map_data(
            "INSTANCE_GEN",
            crate::bpf_maps::instance::generation::map(ebpf).context("INSTANCE_GEN")?,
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
    pub(super) fn cell(&self) -> &std::sync::atomic::AtomicU64 {
        // SAFETY: coverage is cell 3 in the retained page mapping.
        unsafe { &*self.address.as_ptr().add(3) }
    }
    pub(in crate::attach) fn enabled(&self) -> bool {
        self.cell().load(std::sync::atomic::Ordering::SeqCst) == 1
    }
    pub(in crate::attach) fn enable(&self) -> anyhow::Result<()> {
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
    pub(in crate::attach) fn fail(&self) {
        fail_coverage_with(self.cell(), || {});
    }

    #[cfg(test)]
    pub(in crate::attach) fn test_owner(enabled: bool) -> Self {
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

pub(super) fn fail_coverage_with(cell: &std::sync::atomic::AtomicU64, between: impl FnOnce()) {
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
