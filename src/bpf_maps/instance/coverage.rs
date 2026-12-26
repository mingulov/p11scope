//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! The coverage cell of INSTANCE_GEN: whether image identity saw every
//! change since it was enabled. This owner enables and fails it; the
//! programs fail it.

use std::cell::Cell;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::attach::MappedWords;
use crate::bpf_maps::Ebpf;

pub(crate) struct CoverageControl {
    cells: MappedWords,
    /// One owner at a time: it moves to another thread but is not shared.
    _one_owner: PhantomData<Cell<()>>,
}

impl CoverageControl {
    pub(crate) fn new(ebpf: &Ebpf) -> anyhow::Result<Self> {
        Ok(Self::over(super::generation::map_cells(ebpf)?))
    }
    fn over(cells: MappedWords) -> Self {
        Self {
            cells,
            _one_owner: PhantomData,
        }
    }
    fn cell(&self) -> &AtomicU64 {
        self.cells.word(3)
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
    pub(crate) fn over_words_for_test(cells: MappedWords) -> Self {
        Self::over(cells)
    }

    #[cfg(test)]
    pub(crate) fn address_for_test(&self) -> usize {
        self.cells.address()
    }

    #[cfg(test)]
    pub(crate) fn test_owner(enabled: bool) -> Self {
        let owner = Self::over(MappedWords::anonymous(4));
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
    /// Failed while the cells are still mapped; they are unmapped after this.
    fn drop(&mut self) {
        self.fail();
    }
}
