//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! An owned mapping of a `BPF_F_MMAPABLE` array of 64-bit words, shared
//! with running programs.

use anyhow::{Context as _, Result, bail};
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};

/// Every access is atomic; the mapping unmaps on drop.
pub(crate) struct MappedWords {
    base: NonNull<AtomicU64>,
    len: usize,
    words: usize,
}

// SAFETY: the mapping is owned exclusively and every access is atomic.
unsafe impl Send for MappedWords {}
// SAFETY: the mapping is owned exclusively and every access is atomic.
unsafe impl Sync for MappedWords {}

impl MappedWords {
    /// Maps the first `words` entries of the array `name` and requires each
    /// to be 0: another value means another session's state leaked in.
    pub(crate) fn from_map_fd(fd: BorrowedFd<'_>, words: usize, name: &str) -> Result<Self> {
        let mapped = Self::of_used_map(fd, words, name)?;
        if (0..words).any(|index| mapped.word(index).load(Ordering::SeqCst) != 0) {
            bail!("{name} is nonzero before first use");
        }
        Ok(mapped)
    }

    /// The first `words` entries of the array `name`, whatever they hold.
    pub(crate) fn of_used_map(fd: BorrowedFd<'_>, words: usize, name: &str) -> Result<Self> {
        Self::map(words, libc::MAP_SHARED, fd.as_raw_fd())
            .with_context(|| format!("mapping {name}"))
    }

    /// Where the words are, for tests.
    #[cfg(test)]
    pub(crate) fn address(&self) -> usize {
        self.base.as_ptr() as usize
    }

    /// The same words without a map, for tests.
    #[cfg(test)]
    pub(crate) fn anonymous(words: usize) -> Self {
        Self::map(words, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1).unwrap()
    }

    fn map(words: usize, flags: i32, fd: i32) -> Result<Self> {
        let len =
            (words * size_of::<u64>()).next_multiple_of(scopekit_hostenv::kernel::page_size());
        // SAFETY: a new mapping at an address of the kernel's choice; `Drop`
        // is its only unmap.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
                fd,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().into());
        }
        let base = NonNull::new(base.cast()).context("the mapping is null")?;
        Ok(Self { base, len, words })
    }

    pub(crate) fn word(&self, index: usize) -> &AtomicU64 {
        assert!(index < self.words, "word {index} is outside the mapping");
        // SAFETY: the mapping holds `words` aligned words until Drop.
        unsafe { self.base.add(index).as_ref() }
    }
}

impl Drop for MappedWords {
    fn drop(&mut self) {
        // SAFETY: `map` mapped exactly this range and this is its only owner.
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), self.len);
        }
    }
}
