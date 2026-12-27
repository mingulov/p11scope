//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//!
//! "Is this file as it was when I looked?": [`Stamp`], the one answer.
//!
//! A stamp is the device and inode numbers, the size and the change time of
//! one `stat` result. [`Pin`] is the same without the device: what the pin
//! table keeps beside the [`StatFileId`](crate::file::StatFileId) of a file it
//! holds open, where the numbers cannot go to another file. Everyone who keeps
//! an answer about a file without holding it open keeps a [`Stamp`].
//!
//! Equality is the whole proof: any field differing means the file changed
//! (user space cannot set a ctime back, so a stale stamp keeps refusing).
//!
//! What equality cannot see: a filesystem stamps changes with a coarse clock
//! (a kernel tick of some milliseconds on the usual local filesystems, two
//! seconds on the coarsest). A second change inside one such step that keeps
//! the size leaves the stamp as it was. A deleted file and a successor under
//! the same numbers are told apart by size and change time only, with the same
//! limit. Whoever keeps an answer and cannot see the next change asks
//! [`Stamp::is_settled`] after reading. The modification time is left out:
//! every change of it moves the change time. A filesystem whose server makes
//! the times up (FUSE, network) is as reliable here as its server.

use std::os::unix::fs::MetadataExt as _;
use std::time::Duration;

/// The longest tick of the kernel's coarse clock is 10 ms; the rest is margin.
const FINE_STEP: Duration = Duration::from_millis(20);
/// Covers the coarsest timestamps in use.
const COARSEST_STEP: Duration = Duration::from_secs(2);

/// The pin of one opened file: `(ino, size, ctime)`.
///
/// Opaque: build with [`pin_of`], [`pin_of_fd`], [`pin_from_stat`] or
/// [`pin_from_metadata`]; compare with `==`. A changed file never
/// equals its pin again under the same ctime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// same wall clock, taken after the file was read. Whoever can wait and look
    /// again needs only [`Pin::same_ctime_for`].
    pub fn is_settled(self, now: std::time::SystemTime) -> bool {
        now.duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|now| i64::try_from(now.as_secs()).ok())
            .and_then(|now| now.checked_sub(self.ctime.0))
            .is_some_and(|age| age > COARSEST_STEP.as_secs().cast_signed())
    }

    /// How long after this change a further one can still get the same ctime.
    /// For someone who saw the pin, waits this long and then reads the file: a
    /// change during that reading shows. A ctime without a part of a second is
    /// taken for one of a filesystem that keeps whole seconds.
    pub fn same_ctime_for(self) -> Duration {
        if self.ctime.1 == 0 {
            COARSEST_STEP
        } else {
            FINE_STEP
        }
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

/// A file as it was when it was looked at: `(device, inode, size, ctime)`.
///
/// `==` means "as it was when I looked", within the limits the module
/// describes. It does not mean "the same file": a changed file keeps its
/// numbers ([`Stamp::numbers`]) and gets another stamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stamp {
    pin: Pin,
    dev: u64,
}

impl Stamp {
    /// The stamp of one `stat` or `fstat` result.
    pub fn of(metadata: &std::fs::Metadata) -> Self {
        Self::joined(metadata.dev(), pin_from_metadata(metadata))
    }

    /// The stamp of one raw `stat` result. Allocates nothing: a child may call
    /// it between `fork` and `exec`.
    pub fn of_stat(stat: &libc::stat) -> Self {
        Self::joined(stat.st_dev, pin_from_stat(stat))
    }

    /// The stamp from a pin and the device of the file the pin was taken from.
    pub fn joined(dev: u64, pin: Pin) -> Self {
        Self { pin, dev }
    }

    /// The device number `stat` reports.
    pub fn dev(self) -> u64 {
        self.dev
    }

    /// `(device, inode)`: which file, as long as somebody holds it open.
    pub fn numbers(self) -> (u64, u64) {
        (self.dev, self.pin.ino)
    }

    /// The size in bytes.
    pub fn size(self) -> u64 {
        self.pin.size
    }

    /// The part the pin table keeps.
    pub fn pin(self) -> Pin {
        self.pin
    }

    /// [`Pin::is_settled`].
    pub fn is_settled(self, now: std::time::SystemTime) -> bool {
        self.pin.is_settled(now)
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

/// Readings of a file that keeps changing before [`read_steady`] gives up.
const READINGS: usize = 3;

/// The refusal of [`read_steady`].
pub const CHANGED_AT_EVERY_READ: &str = "the file changed every time it was read";

/// Gives what `read` makes of `file` and the pin those bytes stood under: a
/// reading during which the file changed may hold a mixture, or bytes that are
/// gone, so it is done again a few times. `read` gets the pin from before it.
pub fn read_steady<T>(
    file: &std::fs::File,
    mut read: impl FnMut(Pin) -> Result<T, String>,
) -> Result<(T, Pin), String> {
    for _ in 0..READINGS {
        let before = pin_of(file)?;
        let result = read(before);
        // An error of a disturbed reading says nothing about the file either.
        if pin_of(file)? == before {
            return Ok((result?, before));
        }
    }
    Err(CHANGED_AT_EVERY_READ.into())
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

pub(crate) fn note_fstat() {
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
    fn a_ctime_of_whole_seconds_may_stand_for_a_longer_time() {
        let step = |nanoseconds| Pin::from_parts(9, 1024, (100, nanoseconds)).same_ctime_for();
        assert_eq!(step(0), Duration::from_secs(2));
        assert_eq!(step(4_000_000), Duration::from_millis(20));
    }

    #[test]
    fn a_stepped_ctime_is_a_changed_file() {
        // The real copy-up race shape (same file, rotated ctime).
        let before = Pin::from_parts(9, 1024, (100, 0));
        let after = Pin::from_parts(9, 1024, (101, 0));
        assert_ne!(before, after);
    }

    #[test]
    fn every_part_of_a_stamp_detects() {
        let stamp = |dev, ino, size, ctime| Stamp::joined(dev, Pin::from_parts(ino, size, ctime));
        let seen = stamp(7, 9, 1024, (100, 5));
        for other in [
            stamp(8, 9, 1024, (100, 5)),
            stamp(7, 10, 1024, (100, 5)),
            stamp(7, 9, 1025, (100, 5)),
            stamp(7, 9, 1024, (101, 5)),
            stamp(7, 9, 1024, (100, 6)),
        ] {
            assert_ne!(seen, other);
        }
        assert_eq!(seen, stamp(7, 9, 1024, (100, 5)));
        assert_eq!(seen.numbers(), (7, 9));
    }

    #[test]
    fn size_and_ino_each_detect() {
        let pin = Pin::from_parts(9, 1024, (100, 0));
        assert_ne!(pin, Pin::from_parts(10, 1024, (100, 0)));
        assert_ne!(pin, Pin::from_parts(9, 1025, (100, 0)));
        assert_eq!(pin, Pin::from_parts(9, 1024, (100, 0)));
    }

    #[test]
    fn a_reading_that_was_disturbed_is_done_again() {
        let path = std::env::temp_dir().join(format!("read-steady-{}", std::process::id()));
        let file = std::fs::File::create_new(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let read_with = |changes: usize| {
            let mut readings = 0;
            let result = read_steady(&file, |_| {
                readings += 1;
                if readings > changes {
                    return Ok(readings);
                }
                file.set_len(file.metadata().unwrap().len() + 1).unwrap();
                Err("half a file".into())
            });
            (
                result.map(|(reading, pin)| (reading, pin == pin_of(&file).unwrap())),
                readings,
            )
        };
        assert_eq!(read_with(0), (Ok((1, true)), 1));
        assert_eq!(read_with(2), (Ok((3, true)), 3));
        assert_eq!(read_with(9), (Err(CHANGED_AT_EVERY_READ.into()), READINGS));
        let steady: Result<((), _), _> = read_steady(&file, |_| Err("no ELF".into()));
        assert_eq!(steady.unwrap_err(), "no ELF");
    }
}
