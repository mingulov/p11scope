//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! The `(ino, size, ctime)` change detector.
//!
//! Ports `Pin`, `pin_of`, `pin_of_fd`, `pin_from_stat` and
//! `pin_from_metadata` (`src/discovery/identity/pins_table.rs`): the pin taken at
//! open that every later `check_unchanged` re-judges. A pin carries no
//! device: it is a per-fd change stamp, and the device lives in the
//! [`StatFileId`](crate::file::StatFileId) beside it. Equality is the
//! whole proof: any field differing means the file changed (user space
//! cannot set a ctime back, so a stale pin keeps refusing).
//!
//! Not ported: the `provider_metadata_read_test` observer calls inside
//! `pin_of`/`pin_of_fd` (app test instrumentation over the observer's
//! own reads; stays app-side) and the `#[cfg(test)]`
//! `test_parts`/`test_with_ctime` accessors, whose role the additive
//! [`Pin::parts`]/[`Pin::from_parts`] constructors take for recorded
//! corpora (same field order, no behaviour change to live paths).

use std::os::unix::fs::MetadataExt as _;

/// The pin of one opened file: `(ino, size, ctime)`.
///
/// Opaque: build with [`pin_of`], [`pin_of_fd`], [`pin_from_stat`] or
/// [`pin_from_metadata`]; compare with `==`. A changed file never
/// equals its pin again under the same ctime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pin {
    ino: u64,
    size: u64,
    ctime: (i64, i64),
}

impl Pin {
    /// Build from recorded parts: the corpus/test constructor.
    ///
    /// Additive (the in-tree code builds pins only from live stat):
    /// proves that a recorded `(ino, size, ctime)` triple round-trips
    /// through [`Pin::parts`].
    pub fn from_parts(ino: u64, size: u64, ctime: (i64, i64)) -> Self {
        Self { ino, size, ctime }
    }

    /// Whether every later change of the file gets another ctime.
    ///
    /// A filesystem stamps changes with a coarse clock: a file that changed a
    /// moment ago can change again and keep its pin. `now` is a reading of the
    /// same wall clock, taken after the file was read. Two seconds cover the
    /// coarsest timestamps in use.
    pub fn is_settled(self, now: std::time::SystemTime) -> bool {
        const COARSEST_STAMP_SECONDS: i64 = 2;
        now.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|now| i64::try_from(now.as_secs()).ok())
            .and_then(|now| now.checked_sub(self.ctime.0))
            .is_some_and(|age| age > COARSEST_STAMP_SECONDS)
    }

    /// Read back the pinned `(ino, size, ctime)`.
    ///
    /// Additive, like [`Pin::from_parts`]: the in-tree field access is
    /// `#[cfg(test)]`-only (`test_parts`), while this crate's
    /// differential tests are integration tests.
    pub fn parts(self) -> (u64, u64, (i64, i64)) {
        (self.ino, self.size, self.ctime)
    }
}

/// The pin of one `File`: [`pin_from_metadata`] of its `fstat`.
pub fn pin_of(file: &std::fs::File) -> Result<Pin, String> {
    note_fstat();
    let md = file
        .metadata()
        .map_err(|error| format!("fstat failed: {error}"))?;
    Ok(pin_from_metadata(&md))
}

/// `pin_of` for a borrowed descriptor: the same `(ino, size, ctime)`
/// from the same fstat domain.
pub fn pin_of_fd(fd: std::os::fd::BorrowedFd<'_>) -> Result<Pin, String> {
    note_fstat();
    use std::os::unix::io::AsRawFd as _;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat only reads; `fd` is borrowed, hence open.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } != 0 {
        return Err(format!("fstat failed: {}", std::io::Error::last_os_error()));
    }
    Ok(Pin {
        ino: stat.st_ino,
        size: stat.st_size as u64,
        ctime: (stat.st_ctime, stat.st_ctime_nsec),
    })
}

/// The pin of one `fstat` result: the same `(ino, size, ctime)` as
/// [`pin_from_metadata`].
pub fn pin_from_stat(stat: &libc::stat) -> Pin {
    Pin {
        ino: stat.st_ino,
        size: stat.st_size as u64,
        ctime: (stat.st_ctime, stat.st_ctime_nsec),
    }
}

/// The pin of one `Metadata`: `(ino, len, (ctime, ctime_nsec))`.
pub fn pin_from_metadata(md: &std::fs::Metadata) -> Pin {
    Pin {
        ino: md.ino(),
        size: md.len(),
        ctime: (md.ctime(), md.ctime_nsec()),
    }
}

fn note_fstat() {
    #[cfg(feature = "test-hook")]
    scopekit_credit::test_hook::admitted_fd::fire(
        scopekit_credit::test_hook::admitted_fd::ReadKind::Fstat,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorded_parts_round_trip() {
        let pin = Pin::from_parts(9, 1024, (1_700_000_000, 123));
        assert_eq!(pin.parts(), (9, 1024, (1_700_000_000, 123)));
    }

    #[test]
    fn a_young_or_future_ctime_is_not_settled() {
        let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000);
        let settled = |ctime| Pin::from_parts(9, 1024, (ctime, 0)).is_settled(now);
        assert!(settled(997));
        for ctime in [998, 1_000, 1_001, i64::MAX] {
            assert!(!settled(ctime), "{ctime}");
        }
    }

    #[test]
    fn a_stepped_ctime_is_a_changed_file() {
        // The real copy-up race shape (same file, rotated ctime).
        let before = Pin::from_parts(9, 1024, (100, 0));
        let after = Pin::from_parts(9, 1024, (101, 0));
        assert_ne!(before, after);
    }

    #[test]
    fn size_and_ino_each_detect() {
        let pin = Pin::from_parts(9, 1024, (100, 0));
        assert_ne!(pin, Pin::from_parts(10, 1024, (100, 0)));
        assert_ne!(pin, Pin::from_parts(9, 1025, (100, 0)));
        assert_eq!(pin, Pin::from_parts(9, 1024, (100, 0)));
    }
}
