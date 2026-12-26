//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The coverage cell of INSTANCE_GEN: whether image identity saw every
//! change since it was enabled. This owner enables and fails it; the
//! programs fail it.

use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::bpf_maps::Ebpf;

pub(crate) struct CoverageControl {
    address: NonNull<AtomicU64>,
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
    pub(crate) fn new(ebpf: &Ebpf) -> anyhow::Result<Self> {
        Ok(Self {
            address: super::generation::map_cells(ebpf)?,
        })
    }
    fn cell(&self) -> &AtomicU64 {
        // SAFETY: coverage is cell 3 in the retained page mapping.
        unsafe { &*self.address.as_ptr().add(3) }
    }
    pub(crate) fn enabled(&self) -> bool {
        self.cell().load(Ordering::SeqCst) == 1
    }
    pub(crate) fn enable(&self) -> anyhow::Result<()> {
        self.cell()
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .map(|_| ())
            .map_err(|_| anyhow::anyhow!("image continuity could not enable from Disabled"))
    }
    pub(crate) fn fail(&self) {
        fail_coverage_with(self.cell(), || {});
    }

    #[cfg(test)]
    pub(crate) fn over_page_for_test(address: NonNull<AtomicU64>) -> Self {
        Self { address }
    }

    #[cfg(test)]
    pub(crate) fn address_for_test(&self) -> usize {
        self.address.as_ptr() as usize
    }

    #[cfg(test)]
    pub(crate) fn test_owner(enabled: bool) -> Self {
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
            address: NonNull::new(address.cast()).unwrap(),
        };
        if enabled {
            owner.enable().unwrap();
        }
        owner
    }
}

pub(crate) fn fail_coverage_with(cell: &AtomicU64, between: impl FnOnce()) {
    let _ = cell.compare_exchange(0, 2, Ordering::SeqCst, Ordering::SeqCst);
    between();
    let _ = cell.compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst);
}

impl Drop for CoverageControl {
    fn drop(&mut self) {
        self.fail();
        // SAFETY: exactly the retained page mapping created in new.
        unsafe {
            libc::munmap(
                self.address.as_ptr().cast(),
                scopekit_hostenv::kernel::page_size(),
            )
        };
    }
}
