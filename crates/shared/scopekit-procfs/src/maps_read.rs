//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded `/proc/<pid>/maps` snapshot readers.
//!
//! Ports the live maps readers of `src/discovery/scan.rs`
//! (`read_maps_with_limits`, `read_maps_or_refuse`,
//! `read_maps_checked`, `MapsReadLimits`, `MapsReadBuffers`) against
//! the same [`MapsReadBudget`] trait the in-tree code already abstracts
//! over, and the self-mapping probe's stop-at-match reader of
//! `crates/manifest/src/identity.rs` (`read_self_maps_key_for_reader`,
//! `parse_probed_maps_line`, [`ProbeBudget`]). The shard shadow budget
//! and the identity proof stay with their owners.

use crate::maps::{Device, MapEntry, ObjectKey, parse_maps};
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

/// [`read_maps_bytes`], parsed. The bytes need not be UTF-8: a mapped
/// path is kept as the kernel wrote it.
pub fn read_maps_file(path: impl AsRef<std::path::Path>) -> Result<Vec<MapEntry>, MapsReadError> {
    parse_maps(&read_maps_bytes(path)?).map_err(MapsReadError::Malformed)
}

/// The budget surface of the self-mapping probe's maps reader: expiry,
/// per-chunk allowance, unit spends and recorded bytes.
pub trait ProbeBudget {
    /// True when the caller is already stopped (deadline or ceiling).
    fn probe_expired(&mut self) -> bool;
    /// Bytes the read may take this chunk, honouring the caller's ceilings.
    fn probe_allowed_io(&mut self, operation_bytes: u64, wanted: usize) -> usize;
    /// Spend one work unit; false refuses (exhausted).
    fn probe_spend(&mut self) -> bool;
    /// Record bytes actually read.
    fn probe_record_io(&mut self, bytes: usize);
}

/// [`ProbeBudget`] for callers without a capture budget: never expires,
/// always allows, always spends, records nothing. The probe's own bounds
/// (stop at the mapping's line, 1 MiB single-line cap, fail closed) still
/// apply.
#[derive(Debug, Default)]
pub struct UnboundedProbeBudget;

impl ProbeBudget for UnboundedProbeBudget {
    fn probe_expired(&mut self) -> bool {
        false
    }

    fn probe_allowed_io(&mut self, _operation_bytes: u64, wanted: usize) -> usize {
        wanted
    }

    fn probe_spend(&mut self) -> bool {
        true
    }

    fn probe_record_io(&mut self, _bytes: usize) {}
}

/// The kernel-rendered key for the mapping containing `addr` in this
/// process's own maps. Charged through `budget` (one unit per chunk and per
/// line, bytes recorded) and stops at the mapping's line.
pub fn read_self_maps_key_for(addr: u64, budget: &mut dyn ProbeBudget) -> Option<ObjectKey> {
    let mut reader = std::fs::File::open("/proc/self/maps").ok()?;
    read_self_maps_key_for_reader(addr, budget, &mut reader)
}

/// [`read_self_maps_key_for`] over an explicit maps input: the same
/// bounded, budget-charged, stop-at-match read line by line.
/// Production passes its own `/proc/self/maps`; tests pass padded
/// inputs to prove the proof range without touching the host maps.
pub fn read_self_maps_key_for_reader(
    addr: u64,
    budget: &mut dyn ProbeBudget,
    reader: &mut dyn std::io::Read,
) -> Option<ObjectKey> {
    let mut operation_bytes = 0u64;
    let mut pending = Vec::new();
    let mut chunk = vec![0u8; 4096];
    let mut interrupted = 0u32;
    loop {
        if budget.probe_expired() {
            return None;
        }
        let allowed = budget.probe_allowed_io(operation_bytes, chunk.len());
        if allowed == 0 {
            return None;
        }
        if !budget.probe_spend() {
            return None;
        }
        let read = match reader.read(&mut chunk[..allowed]) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                // A signal storm (or a hostile reader) reports EINTR
                // forever; stop after the same bound as every
                // positional read loop instead of spinning.
                interrupted = interrupted.saturating_add(1);
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return None;
                }
                continue;
            }
            Err(_) => return None,
        };
        interrupted = 0;
        // A hostile reader may report past the offered slice: clamp
        // to the bytes actually offered, never panic the slice below.
        let read = read.min(allowed);
        budget.probe_record_io(read);
        operation_bytes = operation_bytes.saturating_add(read as u64);
        if read == 0 {
            if pending.is_empty() {
                return None;
            }
            return parse_probed_maps_line(&pending, addr).ok().flatten();
        }
        pending.extend_from_slice(&chunk[..read]);
        while let Some(end) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=end).collect();
            if !budget.probe_spend() {
                return None;
            }
            match parse_probed_maps_line(&line[..line.len() - 1], addr) {
                Ok(Some(key)) => return Some(key),
                Ok(None) => {}
                Err(()) => return None,
            }
        }
        // A real maps line is hundreds of bytes; a megabyte without a
        // newline is not one. Fail closed instead of buffering on.
        if pending.len() > 1024 * 1024 {
            return None;
        }
    }
}

/// Parse one maps line for the self-mapping probe: `Ok(Some)` when the
/// line's range contains `addr`, `Ok(None)` for any other well-formed
/// line, `Err(())` when the line is malformed. Malformed fails closed —
/// an unparseable line could be the mapping's own. Private: only the
/// probe's own reader consults it.
fn parse_probed_maps_line(line: &[u8], addr: u64) -> Result<Option<ObjectKey>, ()> {
    // <start>-<end> <perms> <offset> <major:minor hex> <inode decimal> [path]
    let mut fields = line
        .split(u8::is_ascii_whitespace)
        .filter(|field| !field.is_empty());
    let range = fields.next().ok_or(())?;
    fields.next().ok_or(())?;
    fields.next().ok_or(())?;
    let device = fields.next().ok_or(())?;
    let inode = fields.next().ok_or(())?;
    let (start, end) = split_field(range, b'-').ok_or(())?;
    let (major, minor) = split_field(device, b':').ok_or(())?;
    let start = parse_hex_field(start).ok_or(())?;
    let end = parse_hex_field(end).ok_or(())?;
    if start >= end {
        return Err(());
    }
    let major = parse_hex_field(major).ok_or(())?;
    let minor = parse_hex_field(minor).ok_or(())?;
    let inode = parse_decimal_field(inode).ok_or(())?;
    if start <= addr && addr < end {
        Ok(Some(ObjectKey {
            device: Device { major, minor },
            inode,
        }))
    } else {
        Ok(None)
    }
}

fn split_field(field: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let position = field.iter().position(|byte| *byte == separator)?;
    Some((&field[..position], &field[position + 1..]))
}

fn parse_hex_field(field: &[u8]) -> Option<u64> {
    if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    std::str::from_utf8(field)
        .ok()
        .and_then(|text| u64::from_str_radix(text, 16).ok())
}

fn parse_decimal_field(field: &[u8]) -> Option<u64> {
    if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    // The digit pre-check above already rejected `+`, which `parse` accepts.
    std::str::from_utf8(field)
        .ok()
        .and_then(|text| text.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &[u8] = b"00400000-00452000 r-xp 00000000 08:02 173521 /usr/bin/x\n";

    fn live_input() -> Vec<u8> {
        LINE.repeat(4)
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

    /// Frozen oracle for the private probe-line parser (verbatim
    /// `crates/manifest/src/identity.rs` logic at base `656260c35`).
    // oracle-pin: file=crates/manifest/src/identity/mapping.rs item=parse_probed_maps_line hash=6c20c700e672e3e7aa32c256e8f52f2109ddaa311aea12c06e67f566c4603f9a
    #[cfg(test)]
    mod probe_oracle {
        use crate::maps::{Device, ObjectKey};

        pub fn parse_probed_maps_line(line: &[u8], addr: u64) -> Result<Option<ObjectKey>, ()> {
            let mut fields = line
                .split(u8::is_ascii_whitespace)
                .filter(|field| !field.is_empty());
            let range = fields.next().ok_or(())?;
            fields.next().ok_or(())?;
            fields.next().ok_or(())?;
            let device = fields.next().ok_or(())?;
            let inode = fields.next().ok_or(())?;
            let (start, end) = split_field(range, b'-').ok_or(())?;
            let (major, minor) = split_field(device, b':').ok_or(())?;
            let start = parse_hex_field(start).ok_or(())?;
            let end = parse_hex_field(end).ok_or(())?;
            if start >= end {
                return Err(());
            }
            let major = parse_hex_field(major).ok_or(())?;
            let minor = parse_hex_field(minor).ok_or(())?;
            let inode = parse_decimal_field(inode).ok_or(())?;
            if start <= addr && addr < end {
                Ok(Some(ObjectKey {
                    device: Device { major, minor },
                    inode,
                }))
            } else {
                Ok(None)
            }
        }

        fn split_field(field: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
            let position = field.iter().position(|byte| *byte == separator)?;
            Some((&field[..position], &field[position + 1..]))
        }

        fn parse_hex_field(field: &[u8]) -> Option<u64> {
            if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_hexdigit()) {
                return None;
            }
            std::str::from_utf8(field)
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
        }

        fn parse_decimal_field(field: &[u8]) -> Option<u64> {
            if field.is_empty() || !field.iter().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            std::str::from_utf8(field)
                .ok()
                .and_then(|text| text.parse().ok())
        }
    }

    #[test]
    fn probe_line_matches_the_oracle() {
        // Deterministic adversarial lines (xorshift64star).
        let mut state: u64 = 0xaaaa_bbbb_cccc_dddd;
        let mut next = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
            state
        };
        let mut inputs = vec![
            (
                b"00400000-00452000 r-xp 00000000 08:02 173521".to_vec(),
                0x401000u64,
            ),
            (
                b"00400000-00452000 r-xp 00000000 08:02 173521".to_vec(),
                0x1u64,
            ),
            (b"junk".to_vec(), 0x1u64),
            (Vec::new(), 0u64),
        ];
        for _ in 0..3000 {
            let start = next() % 0x7f00_0000_0000;
            let end = if next() % 3 == 0 {
                start.saturating_sub(0x1000)
            } else {
                start + 0x1000 * (next() % 8 + 1)
            };
            let perms = ["r-xp", "rw-p", "r??p", "r-x", "R-XP"][next() as usize % 5];
            let dev = ["08:01", "00:00", "zz:01", "08"][next() as usize % 4];
            let ino = ["0", "999", "xx", ""][next() as usize % 4];
            let line = format!("{start:x}-{end:x} {perms} 00000000 {dev} {ino}");
            inputs.push((line.into_bytes(), next() % 0x7f00_0000_0000));
        }
        for (line, addr) in &inputs {
            assert_eq!(
                parse_probed_maps_line(line, *addr),
                probe_oracle::parse_probed_maps_line(line, *addr),
                "probe {line:?} @{addr:#x}"
            );
        }
    }

    #[test]
    fn probe_reader_refuses_a_megabyte_without_newline() {
        // The 1 MiB single-line cap: a megabyte without a newline is
        // not a maps line. Kill check: raising the cap buffers on.
        let mut budget = UnboundedProbeBudget;
        let line = vec![b'x'; 1024 * 1024 + 1];
        assert_eq!(
            read_self_maps_key_for_reader(0x1000, &mut budget, &mut &line[..]),
            None
        );
        // A well-formed line past the cap still refuses: without the
        // cap this parses and matches.
        let mut budget = UnboundedProbeBudget;
        let mut huge = b"1000-2000 r-xp 0000 08:01 7 /".to_vec();
        huge.extend(vec![b'p'; 2 * 1024 * 1024]);
        huge.push(b'\n');
        assert_eq!(
            read_self_maps_key_for_reader(0x1000, &mut budget, &mut &huge[..]),
            None
        );
    }

    #[test]
    fn probe_reader_parses_an_unterminated_trailing_line() {
        // A final line without its newline still parses at EOF (the
        // reader's trailing arm), instead of reading as no match.
        // Kill check: returning None at EOF without parsing it.
        let mut budget = UnboundedProbeBudget;
        let line = b"1000-2000 r-xp 0000 08:01 7";
        assert_eq!(
            read_self_maps_key_for_reader(0x1000, &mut budget, &mut &line[..]),
            Some(ObjectKey {
                device: Device { major: 8, minor: 1 },
                inode: 7,
            })
        );
        let mut budget = UnboundedProbeBudget;
        assert_eq!(
            read_self_maps_key_for_reader(0x9000, &mut budget, &mut &line[..]),
            None
        );
    }

    #[test]
    fn probe_reader_stops_at_the_mapping_line() {
        let mut budget = UnboundedProbeBudget;
        let mut input = live_input();
        let key = read_self_maps_key_for_reader(0x401000, &mut budget, &mut &input[..]).unwrap();
        assert_eq!(
            key,
            ObjectKey {
                device: Device { major: 8, minor: 2 },
                inode: 173521,
            }
        );
        input.extend_from_slice(b"not a maps line\n");
        // A malformed line anywhere before the match fails the read closed,
        // even when the match sits later in the table.
        let mut malformed = b"not a maps line\n".to_vec();
        malformed.extend_from_slice(&live_input());
        assert_eq!(
            read_self_maps_key_for_reader(0x401000, &mut budget, &mut &malformed[..]),
            None
        );
        assert_eq!(
            parse_probed_maps_line(b"00400000-00452000 r-xp 00000000 08:02 173521", 0x1),
            Ok(None)
        );
        assert_eq!(parse_probed_maps_line(b"junk", 0x1), Err(()));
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
