//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded `/proc/<pid>/maps` snapshot readers.
//!
//! Ports the live maps readers of `src/discovery/scan.rs`
//! (`read_maps_with_limits`, `read_maps_or_refuse`,
//! `read_maps_checked`, `MapsReadLimits`, `MapsReadBuffers`) against
//! the same [`MapsReadBudget`] trait the in-tree code already abstracts
//! over. The shard shadow budget, the identity proof and the self-mapping
//! probe (`scopekit_identity::file::probe`) stay with their owners.

use crate::maps::{InvalidMapSnapshot, MapEntry, MapIndex, parse_maps};
use std::fmt;
use std::io::Read;

/// Production per-snapshot maps byte bound (64 MiB).
pub const MAX_MAPS_BYTES: u64 = 64 * 1024 * 1024;
/// Production per-snapshot maps entry bound.
pub const MAX_MAP_ENTRIES: usize = 1_048_576;

/// Bound on consecutive interrupted reads without progress: 100,
/// the same value as the in-tree `MAX_CONSECUTIVE_INTERRUPTED_READS`
/// (`crates/manifest/src/io_capped.rs`). Past it a read loop fails
/// instead of spinning on a hostile reader or a signal storm; the
/// count resets on every successful read.
pub const MAX_CONSECUTIVE_INTERRUPTED_READS: u32 = 100;

/// Refusal text when the maps byte ceiling cuts a snapshot (kept
/// byte-identical so the app's refusal vocabulary does not change at
/// the switch-over).
pub const MAPS_CEILING_REASON: &str =
    "capture /proc maps byte ceiling reached; remaining mappings were not read";
/// Refusal text when the maps entry ceiling cuts a snapshot.
pub const MAPS_ENTRY_CEILING_REASON: &str =
    "capture /proc maps entry ceiling reached; remaining mappings were not read";
/// Stop text when the capture I/O window is spent (the scan's
/// `IO_CEILING_REASON`, repeated here because the maps reader is its
/// reporting site).
pub const MAPS_IO_CEILING_REASON: &str =
    "capture attempted-I/O ceiling reached; remaining provider bytes were not read";

/// How a bounded maps read stopped without its snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapsStop {
    /// The byte ceiling cut the snapshot.
    ByteCeiling,
    /// The entry ceiling cut the snapshot.
    EntryCeiling,
    /// The capture I/O window was spent.
    IoCeiling,
    /// The batch stopped (deadline or sticky stop): the budget's own
    /// reason text, passed through unchanged.
    Budget(&'static str),
}

impl MapsStop {
    /// The stable reason text this stop reports.
    pub fn reason(self) -> &'static str {
        match self {
            Self::ByteCeiling => MAPS_CEILING_REASON,
            Self::EntryCeiling => MAPS_ENTRY_CEILING_REASON,
            Self::IoCeiling => MAPS_IO_CEILING_REASON,
            Self::Budget(reason) => reason,
        }
    }
}

impl fmt::Display for MapsStop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for MapsStop {}

/// A maps read that failed: I/O, a ceiling/stop refusal, or a snapshot
/// whose bytes read whole but do not parse.
#[derive(Debug)]
pub enum MapsReadError {
    Io(std::io::Error),
    Stopped(MapsStop),
    Malformed(crate::maps::MapsParseError),
}

impl fmt::Display for MapsReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Stopped(stop) => write!(f, "{stop}"),
            Self::Malformed(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for MapsReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Stopped(_) => None,
            Self::Malformed(error) => Some(error),
        }
    }
}

impl From<MapsReadError> for std::io::Error {
    fn from(error: MapsReadError) -> Self {
        match error {
            MapsReadError::Io(error) => error,
            other => Self::other(other),
        }
    }
}

impl From<MapsStop> for MapsReadError {
    fn from(stop: MapsStop) -> Self {
        Self::Stopped(stop)
    }
}

/// The per-snapshot bounds of one live maps read. Production always uses
/// [`MapsReadLimits::LIVE`]; tests shrink them to reach the byte and entry
/// ceilings with small fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapsReadLimits {
    pub max_bytes: u64,
    pub max_entries: usize,
    pub chunk: usize,
}

impl MapsReadLimits {
    pub const LIVE: Self = Self {
        max_bytes: MAX_MAPS_BYTES,
        max_entries: MAX_MAP_ENTRIES,
        chunk: 64 * 1024,
    };
}

/// Scratch space for one maps read, reused across a sweep so a pass does
/// not allocate (and zero) a 64 KiB chunk per pid. Holds no identity:
/// every read truncates the bytes before filling them, and only freshly
/// read chunk bytes are ever consumed, so a reused buffer reads exactly
/// what a fresh one would.
#[derive(Debug, Default)]
pub struct MapsReadBuffers {
    bytes: Vec<u8>,
    chunk: Vec<u8>,
}

impl MapsReadBuffers {
    /// The bytes [`read_maps_checked`] accepted last.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The reserved sizes of the snapshot and chunk buffers, for tests
    /// that prove reuse does not reallocate.
    #[cfg(any(test, feature = "test-hook"))]
    pub fn capacities(&self) -> (usize, usize) {
        (self.bytes.capacity(), self.chunk.capacity())
    }
}

/// Per-thread observer of the byte count every maps read returned.
#[cfg(any(test, feature = "test-hook"))]
pub mod test_hook {
    use std::cell::RefCell;

    type Observer = Box<dyn FnMut(usize)>;
    thread_local! {
        static OBSERVER: RefCell<Option<Observer>> = const { RefCell::new(None) };
    }

    struct Restore(Option<Observer>);
    impl Drop for Restore {
        fn drop(&mut self) {
            OBSERVER.with(|observer| observer.replace(self.0.take()));
        }
    }

    /// Run `run` with `observer` seeing each read, then restore the
    /// previous observer.
    pub fn observe<T>(observer: impl FnMut(usize) + 'static, run: impl FnOnce() -> T) -> T {
        let previous = OBSERVER.with(|current| current.replace(Some(Box::new(observer))));
        let _restore = Restore(previous);
        run()
    }

    pub(super) fn returned(bytes: usize) {
        OBSERVER.with(|observer| {
            if let Some(observer) = observer.borrow_mut().as_mut() {
                observer(bytes);
            }
        });
    }
}

/// Every budget interaction a live maps read makes, and nothing else: the
/// deadline and sticky stop, the capture I/O allowance, and the once-only
/// stop report. The capture budget is the real one; shards pass their own.
pub trait MapsReadBudget {
    fn has_deadline(&self) -> bool;
    fn check_deadline(&mut self, now: Option<u64>) -> Option<&'static str>;
    fn allowed_capture_io(&mut self, wanted: usize) -> usize;
    fn record_io(&mut self, bytes: usize);
    fn take_scan_stop_reason(&mut self) -> Option<&'static str>;
}

/// A budget that never stops and allows everything (one-shot paths,
/// tests). The reader's own byte/entry bounds still apply.
#[derive(Debug, Default)]
pub struct UnboundedMapsBudget;

impl MapsReadBudget for UnboundedMapsBudget {
    fn has_deadline(&self) -> bool {
        false
    }
    fn check_deadline(&mut self, _now: Option<u64>) -> Option<&'static str> {
        None
    }
    fn allowed_capture_io(&mut self, wanted: usize) -> usize {
        wanted
    }
    fn record_io(&mut self, _bytes: usize) {}
    fn take_scan_stop_reason(&mut self) -> Option<&'static str> {
        None
    }
}

/// The trimmed-and-reported maps read of the scan path: the bytes that
/// fit within `max_bytes`/`max_entries` (cut back to the last newline
/// when a ceiling, the I/O window or the deadline cut the read), plus
/// one reason per cut that fired, in ceiling order.
pub fn read_maps_with_limits<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
    reader: R,
    budget: &mut B,
    max_bytes: u64,
    max_entries: usize,
    chunk_size: usize,
    now: F,
) -> std::io::Result<(Vec<u8>, Vec<MapsStop>)> {
    let mut bufs = MapsReadBuffers::default();
    let stops = read_maps_bytes_with_buffers(
        reader,
        budget,
        max_bytes,
        max_entries,
        chunk_size,
        now,
        &mut bufs,
    )?;
    Ok((std::mem::take(&mut bufs.bytes), stops))
}

pub fn read_maps_bytes_with_buffers<
    R: Read,
    F: FnMut() -> Option<u64>,
    B: MapsReadBudget + ?Sized,
>(
    mut reader: R,
    budget: &mut B,
    max_bytes: u64,
    max_entries: usize,
    chunk_size: usize,
    mut now: F,
    bufs: &mut MapsReadBuffers,
) -> std::io::Result<Vec<MapsStop>> {
    let chunk_size = chunk_size.max(1);
    let bytes = &mut bufs.bytes;
    // Truncate before filling: without this a reused buffer leaks the
    // previous pid's snapshot into this read.
    bytes.clear();
    let chunk = &mut bufs.chunk;
    if chunk.len() < chunk_size {
        chunk.resize(chunk_size, 0);
    }
    let mut newline_count = 0usize;
    let mut byte_ceiling = false;
    let mut entry_ceiling = false;
    let mut io_ceiling = false;
    let mut deadline_stop = false;

    loop {
        if budget.has_deadline() && budget.check_deadline(now()).is_some() {
            deadline_stop = true;
            break;
        }
        let read_so_far = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let Some(left) = max_bytes.checked_sub(read_so_far) else {
            byte_ceiling = true;
            break;
        };
        let requested = left.saturating_add(1).min(chunk_size as u64);
        let requested = usize::try_from(requested).unwrap_or(chunk_size);
        let allowed = budget.allowed_capture_io(requested);
        if allowed == 0 {
            io_ceiling = true;
            break;
        }
        let read = reader.read(&mut chunk[..allowed])?;
        // A lying reader reports more than it was offered: clamp to
        // the request before the count sizes any slice or charge.
        let read = read.min(allowed);
        #[cfg(any(test, feature = "test-hook"))]
        test_hook::returned(read);
        if read == 0 {
            break;
        }
        budget.record_io(read);
        newline_count = newline_count
            .saturating_add(chunk[..read].iter().filter(|byte| **byte == b'\n').count());
        bytes.extend_from_slice(&chunk[..read]);
        byte_ceiling = u64::try_from(bytes.len()).is_ok_and(|len| len > max_bytes);
        entry_ceiling = newline_count > max_entries;
        if byte_ceiling || entry_ceiling {
            break;
        }
    }

    let mut stops = Vec::new();
    let original_len = bytes.len();
    let mut end = original_len;
    if byte_ceiling {
        stops.push(MapsStop::ByteCeiling);
        end = end.min(usize::try_from(max_bytes).unwrap_or(usize::MAX));
    }
    if entry_ceiling {
        stops.push(MapsStop::EntryCeiling);
        end = end.min(if max_entries == 0 {
            0
        } else {
            bytes
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == b'\n')
                .nth(max_entries - 1)
                .map_or(0, |(index, _)| index + 1)
        });
    }
    if io_ceiling {
        stops.push(MapsStop::IoCeiling);
    }
    if deadline_stop && let Some(reason) = budget.take_scan_stop_reason() {
        stops.push(MapsStop::Budget(reason));
    }
    if byte_ceiling || io_ceiling || deadline_stop {
        end = bytes[..end]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
    }
    bytes.truncate(end);
    Ok(stops)
}

/// The live engine's `/proc/<pid>/maps` snapshot. Unlike the scan path's
/// trimmed-and-reported read it is refused whole when the byte, entry,
/// or total-I/O ceiling or the batch deadline cuts it; an
/// already-expired deadline refuses before a byte is read.
pub fn read_maps_or_refuse<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
    reader: R,
    budget: &mut B,
    now: F,
) -> Result<Vec<MapEntry>, MapsReadError> {
    let mut bufs = MapsReadBuffers::default();
    read_maps_or_refuse_with_buffers(reader, budget, now, &mut bufs)
}

/// [`read_maps_or_refuse`] reusing the caller's scratch space across a
/// sweep. Returns exactly what the fresh-buffer read would.
pub fn read_maps_or_refuse_with_buffers<
    R: Read,
    F: FnMut() -> Option<u64>,
    B: MapsReadBudget + ?Sized,
>(
    reader: R,
    budget: &mut B,
    now: F,
    bufs: &mut MapsReadBuffers,
) -> Result<Vec<MapEntry>, MapsReadError> {
    read_maps_checked(reader, budget, MapsReadLimits::LIVE, now, bufs)?;
    parse_maps(bufs.bytes()).map_err(MapsReadError::Malformed)
}

/// [`read_maps_or_refuse_with_buffers`] without the parse: `Ok(())` leaves
/// the accepted snapshot's bytes in `bufs` (see [`MapsReadBuffers::bytes`]).
/// Every budget interaction of a live maps read happens here, against any
/// [`MapsReadBudget`].
pub fn read_maps_checked<R: Read, F: FnMut() -> Option<u64>, B: MapsReadBudget + ?Sized>(
    reader: R,
    budget: &mut B,
    limits: MapsReadLimits,
    mut now: F,
    bufs: &mut MapsReadBuffers,
) -> Result<(), MapsReadError> {
    // The reader reports a stopped batch's reason only once; the refusal must
    // not depend on that, so ask the budget directly before reading.
    if budget.has_deadline()
        && let Some(reason) = budget.check_deadline(now())
    {
        return Err(MapsStop::Budget(reason).into());
    }
    let stops = read_maps_bytes_with_buffers(
        reader,
        budget,
        limits.max_bytes,
        limits.max_entries,
        limits.chunk,
        now,
        bufs,
    )
    .map_err(MapsReadError::Io)?;
    if let Some(stop) = stops.first() {
        return Err(MapsReadError::Stopped(*stop));
    }
    Ok(())
}

/// One snapshot of the maps file at `path` for a caller with no capture
/// budget: the whole file within the live byte and entry ceilings, or a
/// refusal. Never a cut prefix.
pub fn read_maps_bytes(path: impl AsRef<std::path::Path>) -> Result<Vec<u8>, MapsReadError> {
    let file = std::fs::File::open(path).map_err(MapsReadError::Io)?;
    let mut bufs = MapsReadBuffers::default();
    read_maps_checked(
        file,
        &mut UnboundedMapsBudget,
        MapsReadLimits::LIVE,
        || None,
        &mut bufs,
    )?;
    Ok(bufs.bytes)
}

/// [`read_maps_bytes`], parsed and settled. The bytes need not be UTF-8: a
/// mapped path is kept as the kernel wrote it.
pub fn read_maps_file(path: impl AsRef<std::path::Path>) -> Result<Vec<MapEntry>, MapsReadError> {
    let path = path.as_ref();
    read_settled_maps(|| parse_maps(&read_maps_bytes(path)?).map_err(MapsReadError::Malformed))
}

/// Reads of one maps file before a torn listing is taken as it is. With eight
/// threads changing mappings without a pause one read in six was torn, and
/// no eight in a row.
pub const TORN_MAPS_ATTEMPTS: usize = 8;

/// A maps listing in address order. The kernel serves the file over several
/// `read` calls and drops the mmap lock between them, so a thread that maps
/// memory meanwhile can make ranges overlap or go backwards; such a listing
/// is read again. One that never settles is returned as it is, and
/// [`MapIndex::new`] refuses it with its reason. An error is not retried.
pub fn read_settled_maps<E>(
    read: impl FnMut() -> Result<Vec<MapEntry>, E>,
) -> Result<Vec<MapEntry>, E> {
    read_settled(read, |maps| Some(maps))
}

/// [`read_settled_maps`] for a read that carries its listing in `T`; one
/// without a listing is not repeated.
pub fn read_settled<T, E>(
    mut read: impl FnMut() -> Result<T, E>,
    listing: impl Fn(&T) -> Option<&[MapEntry]>,
) -> Result<T, E> {
    let mut last = read()?;
    for _ in 1..TORN_MAPS_ATTEMPTS {
        if !listing(&last).is_some_and(is_torn) {
            break;
        }
        last = read()?;
    }
    Ok(last)
}

/// Why a listing that never settled is refused.
pub const TORN_MAPS_REASON: &str = "reversed or overlapping /proc/<pid>/maps intervals";

/// The listing, unless its ranges overlap or go backwards: for a caller that
/// draws a conclusion from it without a [`MapIndex`].
pub fn settled_or_refused(maps: Vec<MapEntry>) -> Result<Vec<MapEntry>, String> {
    if is_torn(&maps) {
        return Err(TORN_MAPS_REASON.into());
    }
    Ok(maps)
}

fn is_torn(maps: &[MapEntry]) -> bool {
    matches!(
        MapIndex::new(maps),
        Err(InvalidMapSnapshot::UnsortedOrOverlapping { .. })
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] = b"00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/x\n";

    fn live_input() -> Vec<u8> {
        LINE.repeat(4)
    }

    #[test]
    fn only_a_torn_listing_is_read_again() {
        let torn = [LINE, LINE].concat();
        let reads = |listings: &[&[u8]]| {
            let mut calls = 0;
            let maps = read_settled_maps(|| {
                let bytes = listings[calls.min(listings.len() - 1)];
                calls += 1;
                parse_maps(bytes)
            });
            (maps.map(|maps| maps.len()).ok(), calls)
        };
        assert_eq!(reads(&[LINE]), (Some(1), 1));
        assert_eq!(reads(&[&torn, &torn, LINE]), (Some(1), 3));
        assert_eq!(reads(&[&torn]), (Some(2), TORN_MAPS_ATTEMPTS));
        assert_eq!(reads(&[b"no maps line\n"]), (None, 1));
        assert_eq!(reads(&[&torn, b"no maps line\n"]), (None, 2));
    }

    #[test]
    fn checked_read_accepts_a_fitting_snapshot() {
        let mut budget = UnboundedMapsBudget;
        let mut bufs = MapsReadBuffers::default();
        read_maps_checked(
            &live_input()[..],
            &mut budget,
            MapsReadLimits::LIVE,
            || None,
            &mut bufs,
        )
        .unwrap();
        assert_eq!(bufs.bytes(), &live_input()[..]);
        let entries = read_maps_or_refuse(&live_input()[..], &mut budget, || None).unwrap();
        assert_eq!(entries.len(), 4);
    }

    #[test]
    fn checked_read_refuses_whole_past_any_ceiling() {
        let mut budget = UnboundedMapsBudget;
        let mut bufs = MapsReadBuffers::default();
        let limits = MapsReadLimits {
            max_bytes: LINE.len() as u64,
            max_entries: usize::MAX,
            chunk: 64 * 1024,
        };
        let error = read_maps_checked(&live_input()[..], &mut budget, limits, || None, &mut bufs)
            .unwrap_err();
        assert!(matches!(
            error,
            MapsReadError::Stopped(MapsStop::ByteCeiling)
        ));
        assert_eq!(error.to_string(), MAPS_CEILING_REASON);
        let entry_limits = MapsReadLimits {
            max_bytes: u64::MAX,
            max_entries: 2,
            chunk: 64 * 1024,
        };
        let error = read_maps_checked(
            &live_input()[..],
            &mut budget,
            entry_limits,
            || None,
            &mut bufs,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            MapsReadError::Stopped(MapsStop::EntryCeiling)
        ));
    }

    #[test]
    fn reused_buffer_reads_exactly_what_a_fresh_one_would() {
        // The reset guard: a reused buffer must not leak the previous
        // pid's snapshot into the next read. Kill check: deleting the
        // `bytes.clear()` in the reader fails this test.
        let long = LINE.repeat(8);
        let short = LINE.to_vec();
        let mut budget = UnboundedMapsBudget;
        let mut bufs = MapsReadBuffers::default();
        read_maps_checked(
            &long[..],
            &mut budget,
            MapsReadLimits::LIVE,
            || None,
            &mut bufs,
        )
        .unwrap();
        assert_eq!(bufs.bytes(), &long[..]);
        read_maps_checked(
            &short[..],
            &mut budget,
            MapsReadLimits::LIVE,
            || None,
            &mut bufs,
        )
        .unwrap();
        assert_eq!(bufs.bytes(), &short[..], "stale long snapshot leaked");
        // Same through the parsing entry: a short table after a long one
        // parses to one entry, never eight plus one.
        let mut budget = UnboundedMapsBudget;
        let mut bufs = MapsReadBuffers::default();
        let first =
            read_maps_or_refuse_with_buffers(&long[..], &mut budget, || None, &mut bufs).unwrap();
        assert_eq!(first.len(), 8);
        let second =
            read_maps_or_refuse_with_buffers(&short[..], &mut budget, || None, &mut bufs).unwrap();
        assert_eq!(second.len(), 1);
        // And an empty snapshot after a full one reads empty.
        read_maps_checked(
            &[][..],
            &mut budget,
            MapsReadLimits::LIVE,
            || None,
            &mut bufs,
        )
        .unwrap();
        assert!(bufs.bytes().is_empty());
    }

    #[test]
    fn trimmed_read_reports_cuts_and_keeps_whole_lines() {
        let mut budget = UnboundedMapsBudget;
        let (bytes, stops) = read_maps_with_limits(
            &live_input()[..],
            &mut budget,
            LINE.len() as u64,
            usize::MAX,
            64 * 1024,
            || None,
        )
        .unwrap();
        assert_eq!(stops, vec![MapsStop::ByteCeiling]);
        assert_eq!(bytes, LINE);
    }
}

#[cfg(test)]
mod file_tests {
    use super::*;

    struct Scratch(std::path::PathBuf);
    impl Scratch {
        fn new(name: &str, bytes: &[u8]) -> Self {
            let path =
                std::env::temp_dir().join(format!("procfs-maps-{}-{name}", std::process::id()));
            std::fs::write(&path, bytes).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_mapped_path_that_is_not_utf8_is_read() {
        let file = Scratch::new(
            "raw",
            b"00400000-00401000 r-xp 00000000 08:01 7 /opt/\xffp.so\n",
        );
        let entries = read_maps_file(&file.0).unwrap();
        assert_eq!(entries[0].raw_path.as_deref(), Some(&b"/opt/\xffp.so"[..]));
    }

    #[test]
    fn a_file_past_the_byte_ceiling_is_refused_whole() {
        let file = Scratch::new("over", b"");
        std::fs::File::options()
            .write(true)
            .open(&file.0)
            .unwrap()
            .set_len(MAX_MAPS_BYTES + 1)
            .unwrap();
        assert!(matches!(
            read_maps_bytes(&file.0),
            Err(MapsReadError::Stopped(MapsStop::ByteCeiling))
        ));
    }
}
