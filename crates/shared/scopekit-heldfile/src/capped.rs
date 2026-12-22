//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Capped positioned reads of a held descriptor: the one loop every table
//! read goes through, and the whole-object read that keeps a bounded prefix
//! of a file past its cap instead of refusing it.

use sha2::{Digest as _, Sha256};

use crate::HeldError;
use crate::read::{MAX_CONSECUTIVE_INTERRUPTED_READS, ReadError, ReadKind, read_error};

/// Fill `buf` from positioned reads starting at `offset`. Returns
/// `(moved, None)` on a clean stop (a full buffer or end-of-file)
/// and `(moved, Some(error))` on a terminal error, so refusals
/// charge exactly what moved. `moved` never exceeds what the reader
/// was offered: counts are clamped before they size any split.
pub fn loop_read_capped_at(
    mut buf: &mut [u8],
    mut offset: u64,
    mut read_at: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
) -> (usize, Option<std::io::Error>) {
    let mut done = 0usize;
    let mut interrupted = 0u32;
    while !buf.is_empty() {
        match read_at(buf, offset) {
            Ok(0) => break,
            Ok(read) => {
                interrupted = 0;
                let read = read.min(buf.len());
                done += read;
                let (_, rest) = buf.split_at_mut(read);
                buf = rest;
                offset = offset.saturating_add(read as u64);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return (done, Some(error));
                }
            }
            Err(error) => return (done, Some(error)),
        }
    }
    (done, None)
}

/// Outcome of a length-capped object read: either the complete
/// bytes (EOF at or under the cap, with a pre/post pin agreeing the
/// file did not change under the read) or the retained capped prefix
/// (the read reached past the cap, so the file exceeds it or grew
/// past it mid-read). The digest is `Some` only when the caller
/// asked for it ([`read_object_bytes_capped_with_digest`]) and the
/// bytes are pin-stable; facts queries skip the hash and see `None`.
/// The over-cap bytes never carry a digest: capped bytes are not
/// the file's identity.
pub enum CappedRead {
    /// The whole object, pin-stable.
    Complete {
        /// The bytes read.
        data: Vec<u8>,
        /// SHA-256 of `data`, only when the digesting read asked.
        digest: Option<[u8; 32]>,
    },
    /// The object is (or grew) past the cap.
    OverCap {
        /// The first `cap` bytes, proven intact.
        prefix: Vec<u8>,
    },
}

/// Reads the object through `reader` with the byte bound enforced at
/// the read call itself: at most `cap + 1` bytes are ever retained,
/// and the `+1` only witnesses over-cap (it is not kept). No length
/// comes from stat — the loop ends at EOF (`Ok(0)`), at a reader
/// refusal, or past the cap — so a file that grows mid-read cannot
/// grow the retention: growth surfaces as [`CappedRead::OverCap`],
/// never as an unbounded `Vec`. A size/mtime/ctime pin taken before
/// and after the read refuses torn reads by name. No identity digest
/// is hashed: facts and snapshot queries parse these bytes without
/// identifying the file, and hashing everything they touch costs a
/// full extra pass (an 11 MiB library hashes for 280 ms in a debug
/// build). Callers that identify the bytes use
/// [`read_object_bytes_capped_with_digest`]. Interrupted reads retry
/// up to [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive
/// interrupts; past that the read fails instead of spinning.
/// Short nonzero reads continue at the new offset; a reader reporting
/// more than it was offered is clamped to what it was offered.
pub fn read_object_bytes_capped(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
) -> Result<CappedRead, HeldError> {
    read_object_bytes_capped_inner(file, reader, cap, false)
}

/// The digesting capped read: same bound, pin and torn-read refusal
/// as [`read_object_bytes_capped`], plus a SHA-256 over the retained
/// bytes for the caller's file identity. Only pin-stable bytes earn
/// a digest; over-cap bytes never do.
pub fn read_object_bytes_capped_with_digest(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
) -> Result<CappedRead, HeldError> {
    read_object_bytes_capped_inner(file, reader, cap, true)
}

/// The size/timestamp pin bracketing a capped read: length plus
/// mtime/ctime with nanoseconds.
fn read_pin(metadata: &std::fs::Metadata) -> (u64, i64, i64, i64, i64) {
    use std::os::unix::fs::MetadataExt as _;
    (
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

/// Whether the retained over-cap head still matches the settled
/// file: re-reads the head through the caller's reader and compares
/// chunk by chunk (one megabyte of scratch, never a second full
/// retention), then re-pins — a file that moves again under the
/// re-read is torn, never intact. Only a proven-intact head keeps
/// its prefix proof; anything else fails closed to torn.
fn overcap_head_intact(
    file: &std::fs::File,
    reader: &mut impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    head: &[u8],
    pin_now: (u64, i64, i64, i64, i64),
) -> Result<bool, HeldError> {
    let mut slot = vec![0u8; 1024 * 1024];
    for (index, chunk) in head.chunks(1024 * 1024).enumerate() {
        let at = (index as u64).saturating_mul(1024 * 1024);
        let (moved, error) = loop_read_capped_at(&mut slot[..chunk.len()], at, |window, at| {
            reader(file, window, at)
        });
        if error.is_some() || moved != chunk.len() || &slot[..chunk.len()] != chunk {
            return Ok(false);
        }
    }
    let again = file.metadata().map_err(ReadError::metadata)?;
    Ok(read_pin(&again) == pin_now)
}

fn read_object_bytes_capped_inner(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    cap: u64,
    want_digest: bool,
) -> Result<CappedRead, HeldError> {
    // A capped read needs a real cap: u64::MAX would disable
    // over-cap detection, so refuse it loudly rather than read
    // unbounded.
    debug_assert!(cap < u64::MAX, "a capped read needs a real cap");
    let before = file.metadata().map_err(ReadError::metadata)?;
    if !before.file_type().is_file() {
        return Err(read_error(ReadKind::NotRegular, "not a regular file".into()).into());
    }
    let pin = read_pin(&before);
    let mut interrupted = 0u32;
    let cap_len = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut digest = want_digest.then(Sha256::new);
    let mut data = Vec::new();
    loop {
        let done = data.len();
        if done > cap_len {
            data.truncate(cap_len);
            // The closing pin runs before an over-cap return too: a
            // prefix retained before a mid-read rewrite is torn proof
            // input, never a prefix to parse. Growth that leaves the
            // retained head intact still proves — but only after the
            // head re-validates against the settled file, never on
            // the pin mismatch alone.
            let after = file.metadata().map_err(ReadError::metadata)?;
            let pin_now = read_pin(&after);
            if pin_now != pin && !overcap_head_intact(file, &mut reader, &data, pin_now)? {
                return Err(torn_read());
            }
            return Ok(CappedRead::OverCap { prefix: data });
        }
        let want = (cap_len.saturating_add(1).saturating_sub(done)).min(1024 * 1024);
        data.resize(done + want, 0);
        let read = match reader(file, &mut data[done..], done as u64) {
            Ok(read) => {
                interrupted = 0;
                read.min(want)
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                data.truncate(done);
                interrupted += 1;
                if interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(read_error(ReadKind::Read, format!("read failed: {error}")).into());
                }
                continue;
            }
            Err(error) => {
                data.truncate(done);
                return Err(read_error(ReadKind::Read, format!("read failed: {error}")).into());
            }
        };
        if read == 0 {
            data.truncate(done);
            break;
        }
        data.truncate(done + read);
        if let Some(running) = digest.as_mut() {
            running.update(&data[done..done + read]);
        }
    }
    let after = file.metadata().map_err(ReadError::metadata)?;
    if read_pin(&after) != pin {
        return Err(torn_read());
    }
    Ok(CappedRead::Complete {
        data,
        digest: digest.map(|running| running.finalize().into()),
    })
}
fn torn_read() -> HeldError {
    read_error(
        ReadKind::Read,
        "file changed during read; whole-file identity unproven".into(),
    )
    .into()
}

#[cfg(test)]
#[path = "capped_tests.rs"]
mod tests;
