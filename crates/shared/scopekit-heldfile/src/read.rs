//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Bounded positional reads of a held descriptor, with the content hash of
//! exactly the bytes read. Ported from the in-tree whole-file read core:
//! one pass through the caller's reader in [`READ_CHUNK_BYTES`] chunks.
//! The digesting entries stream the same chunks into SHA-256, so the
//! digest and the bytes share one read and no second pass touches the
//! file; [`read_object_bytes_with`] returns the bytes unhashed for
//! callers that only parse them.
//!
//! The contract is the bounded-read contract: no length comes from
//! `fstat`; the loop reads to end-of-file (a zero read) under
//! [`MAX_RETAINED_OBJECT_BYTES`], clamps a reader that reports more
//! than it was offered, and retries interrupted reads at most
//! [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive times.
//!
//! Never a mapping: files the caller already watches must not be mapped
//! (a mapping can disturb their state), and a truncation landing mid-read
//! must surface a catchable error, never `SIGBUS`. Callers keep their
//! pin-before/after discipline around this call, and charge their own
//! time/progress budget inside the reader.

use sha2::{Digest as _, Sha256};
use std::fmt::{Display, Formatter};

/// The streaming bound: one reader call never asks for more than 1 MiB.
/// Same value as the in-tree literal, now named.
pub const READ_CHUNK_BYTES: usize = 1024 * 1024;

/// Backstop on the whole-object retention: 1 GiB, the same value as
/// the in-tree `MAX_RETAINED_OBJECT_BYTES`. The loop refuses past
/// `cap + 1` retained bytes, so a reader that never reports
/// end-of-file — or a file growing mid-read — fails the read instead
/// of growing a `Vec` without bound.
pub const MAX_RETAINED_OBJECT_BYTES: u64 = 1024 * 1024 * 1024;

/// Bound on consecutive interrupted reads without progress: 100,
/// the same value as the in-tree `MAX_CONSECUTIVE_INTERRUPTED_READS`.
/// The count resets on every successful read; past the bound the
/// read fails instead of spinning.
pub const MAX_CONSECUTIVE_INTERRUPTED_READS: u32 = 100;

/// Where a [`read_object_bytes`]/[`read_object_bytes_with`] refusal
/// happened. No production caller decides on these reasons as text; the
/// kind exists so none ever has to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadKind {
    /// `fstat` on the held descriptor failed.
    Metadata,
    /// The held descriptor is not a regular file. A type refusal, like the
    /// open-time one.
    NotRegular,
    /// The caller's reader reported an I/O failure, interrupted reads
    /// past [`MAX_CONSECUTIVE_INTERRUPTED_READS`], or read past
    /// [`MAX_RETAINED_OBJECT_BYTES`] without end-of-file.
    Read,
}

/// A typed [`read_object_bytes`]/[`read_object_bytes_with`] refusal: the
/// refusal kind and the historical reason text, byte-identical to the
/// `String` the in-tree read core reports for the same failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    kind: ReadKind,
    reason: String,
}

impl ReadError {
    /// Where the read was refused.
    pub fn kind(&self) -> ReadKind {
        self.kind
    }

    /// The historical reason text, byte-identical to the in-tree `String`
    /// for the same failure.
    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl Display for ReadError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for ReadError {}

impl ReadError {
    /// The `fstat`-failure refusal. Unreachable in practice (a held fd
    /// always stats), so this named constructor — called by production,
    /// pinned by unit test — is what keeps the shape killed.
    pub(crate) fn metadata(error: std::io::Error) -> Self {
        read_error(ReadKind::Metadata, format!("metadata failed: {error}"))
    }
}

/// Whether `offset` is at end-of-file: one positioned byte read
/// outside any allowance. A bounding reader whose allowance is
/// exhausted uses this to tell a clean end from a shortfall: the
/// whole-read loop terminates on a zero read, so an exactly-spent
/// allowance must still return `Ok(0)` at EOF instead of refusing
/// the terminating probe. I/O errors propagate. Mirrors the in-tree
/// `eof_at`.
pub fn eof_at(file: &std::fs::File, offset: u64) -> std::io::Result<bool> {
    use std::os::unix::fs::FileExt as _;

    let mut probe = [0u8; 1];
    file.read_at(&mut probe, offset).map(|read| read == 0)
}

/// Reads the whole held object through positional reads, returning the
/// bytes unhashed. Callers that identify the bytes use
/// [`read_object_bytes_with_digest`].
pub fn read_object_bytes(file: &std::fs::File) -> Result<Vec<u8>, crate::HeldError> {
    use std::os::unix::fs::FileExt as _;

    read_object_bytes_with(file, |file, bytes, offset| file.read_at(bytes, offset))
}

/// Reads the whole held object through `reader`, returning the bytes
/// without hashing them: the facts/snapshot shape, where the caller
/// parses the retained bytes without identifying the file. The reader
/// seam keeps the in-tree shape exactly (`FnMut(&File, &mut [u8], u64) ->
/// io::Result<usize>`): every existing charging adapter moves unchanged.
///
/// Contract, ported clause by clause from the bounded in-tree core:
/// chunks are at most [`READ_CHUNK_BYTES`]; the loop ends at
/// end-of-file (a zero read), at a reader stop, or past
/// [`MAX_RETAINED_OBJECT_BYTES`] retained — no length comes from
/// `fstat`, whose only role is the regular-file check; a reader
/// failure refuses with `Read` (`read failed: …`); interrupted reads
/// retry up to [`MAX_CONSECUTIVE_INTERRUPTED_READS`] consecutive
/// interrupts, then refuse the same way; short nonzero reads continue
/// at the new offset; a reader reporting more than it was offered is
/// clamped to what it was offered, never a panic. Non-regular
/// descriptors refuse with `NotRegular` before any read.
///
/// Callers that identify the bytes use
/// [`read_object_bytes_with_digest`].
pub fn read_object_bytes_with(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<Vec<u8>, crate::HeldError> {
    let (data, _) = read_object_bytes_with_inner(file, reader, false, retained_cap_len())?;
    Ok(data)
}

/// The digesting whole-object read under the in-tree name: the same
/// contract as [`read_object_bytes_with`], plus the SHA-256 over the
/// retained bytes for the caller's file identity, streamed over the
/// same chunks the parse accumulates.
pub fn read_object_bytes_with_digest(
    file: &std::fs::File,
    reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(Vec<u8>, [u8; 32]), crate::HeldError> {
    let (data, digest) = read_object_bytes_with_inner(file, reader, true, retained_cap_len())?;
    Ok((
        data,
        digest.expect("the digesting read always fills the digest"),
    ))
}

fn retained_cap_len() -> usize {
    usize::try_from(MAX_RETAINED_OBJECT_BYTES).unwrap_or(usize::MAX)
}

fn read_object_bytes_with_inner(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
    want_digest: bool,
    cap_len: usize,
) -> Result<(Vec<u8>, Option<[u8; 32]>), crate::HeldError> {
    let metadata = file.metadata().map_err(ReadError::metadata)?;
    if !metadata.file_type().is_file() {
        return Err(read_error(ReadKind::NotRegular, "not a regular file".into()).into());
    }
    let mut digest = want_digest.then(Sha256::new);
    let mut data = Vec::new();
    let mut interrupted = 0u32;
    loop {
        let done = data.len();
        if done > cap_len {
            return Err(read_error(
                ReadKind::Read,
                format!(
                    "read failed: object past the {MAX_RETAINED_OBJECT_BYTES}-byte retained bound: \
                     the reader never reported end-of-file or the file grew mid-read"
                ),
            )
            .into());
        }
        let want = (cap_len.saturating_add(1).saturating_sub(done)).min(READ_CHUNK_BYTES);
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
    Ok((data, digest.map(|running| running.finalize().into())))
}

pub(crate) fn read_error(kind: ReadKind, reason: String) -> ReadError {
    ReadError { kind, reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::FileExt as _;

    fn lane_tempdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "scopekit-heldfile-read-{}-{name}",
            std::process::id()
        ));
        // Fresh start: a stale same-name dir (pid reuse, previous
        // run) must never poison fixtures or block on a stale FIFO.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fixture(name: &str, bytes: &[u8]) -> std::fs::File {
        let dir = lane_tempdir(name);
        let path = dir.join("object.bin");
        std::fs::write(&path, bytes).unwrap();
        crate::open_regular(&path).unwrap()
    }

    fn interrupted_error() -> std::io::Error {
        std::io::Error::from_raw_os_error(libc::EINTR)
    }

    #[test]
    fn whole_file_read_returns_bytes_and_their_digest() {
        let bytes: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let file = fixture("roundtrip", &bytes);
        let (data, digest) =
            read_object_bytes_with_digest(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap();
        assert_eq!(data, bytes);
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest(&bytes)));
        let (data, digest) =
            read_object_bytes_with_digest(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap();
        assert_eq!(data, bytes);
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest(&bytes)));
        assert_eq!(read_object_bytes(&file).unwrap(), bytes);
    }

    #[test]
    fn empty_file_reads_empty_with_empty_digest() {
        let file = fixture("empty", b"");
        let (data, digest) =
            read_object_bytes_with_digest(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap();
        assert!(data.is_empty());
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest([])));
    }

    #[test]
    fn chunk_and_retention_and_interrupt_bounds_are_absolute() {
        // The bounds are absolute ported values, not just
        // self-consistent: bumping a constant must fail here, not
        // pass everywhere.
        assert_eq!(READ_CHUNK_BYTES, 1024 * 1024);
        assert_eq!(MAX_RETAINED_OBJECT_BYTES, 1024 * 1024 * 1024);
        assert_eq!(MAX_CONSECUTIVE_INTERRUPTED_READS, 100);
    }

    #[test]
    fn reads_cover_the_file_contiguously_in_bounded_chunks() {
        let bytes = vec![0xA5u8; 2 * READ_CHUNK_BYTES + 3];
        let file = fixture("chunked", &bytes);
        let max_chunk = Cell::new(0usize);
        let calls = Cell::new(0u64);
        let mut covered = 0u64;
        let data = read_object_bytes_with(&file, |file, bytes, offset| {
            calls.set(calls.get() + 1);
            max_chunk.set(max_chunk.get().max(bytes.len()));
            let read = file.read_at(bytes, offset)?;
            if read != 0 {
                assert_eq!(offset, covered, "gap at {offset}");
                covered += read as u64;
            }
            Ok(read)
        })
        .unwrap();
        assert_eq!(data, bytes);
        assert!(calls.get() > 1);
        assert!(max_chunk.get() <= READ_CHUNK_BYTES, "{}", max_chunk.get());
        assert_eq!(covered, bytes.len() as u64);
    }

    #[test]
    fn partial_chunks_are_kept_and_the_loop_continues() {
        // Small on purpose: one byte per call over 8 KiB proves
        // convergence; larger would only burn memset time.
        let bytes = vec![0x5Au8; 8_000];
        let file = fixture("partial", &bytes);
        let data = read_object_bytes_with(&file, |file, bytes, offset| {
            // One byte per call: the slowest legal reader still converges.
            file.read_at(&mut bytes[..1], offset)
        })
        .unwrap();
        assert_eq!(data, bytes);
    }

    #[test]
    fn an_early_zero_read_ends_the_read_as_an_empty_file() {
        // No length comes from stat: a zero read is end-of-file by
        // contract, so the read ends there (one call, no retry) with
        // the empty bytes the reader reported.
        let file = fixture("short", &[0x11u8; 4096]);
        let calls = Cell::new(0);
        let (data, digest) = read_object_bytes_with_digest(&file, |_, bytes, _| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 { Ok(0) } else { Ok(bytes.len()) }
        })
        .unwrap();
        assert_eq!(calls.get(), 1, "end-of-file stops before a retry");
        assert!(data.is_empty());
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest([])));
    }

    #[test]
    fn a_mid_file_zero_read_ends_with_the_covered_prefix() {
        let file = fixture("short-mid", &[0x22u8; 4096]);
        let calls = Cell::new(0);
        let (data, digest) = read_object_bytes_with_digest(&file, |file, bytes, offset| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                file.read_at(&mut bytes[..100], offset)
            } else {
                Ok(0)
            }
        })
        .unwrap();
        assert_eq!(data, vec![0x22u8; 100]);
        assert_eq!(
            digest,
            <[u8; 32]>::from(sha2::Sha256::digest(vec![0x22u8; 100]))
        );
    }

    #[test]
    fn reader_overreturn_clamps_to_what_it_was_offered() {
        // A reader reporting past its offer clamps to the offered
        // chunk instead of panicking the slice: the first call
        // reports one past the 1 MiB offer, the second reports
        // end-of-file, and the retained bytes are exactly the
        // offered chunk.
        let file = fixture("overreturn", &[0x11u8; 100]);
        let calls = Cell::new(0);
        let (data, digest) = read_object_bytes_with_digest(&file, |_, bytes, _| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                Ok(bytes.len() + 1)
            } else {
                Ok(0)
            }
        })
        .unwrap();
        assert_eq!(calls.get(), 2);
        assert_eq!(data.len(), READ_CHUNK_BYTES);
        assert!(data.iter().all(|byte| *byte == 0));
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest(&data)));
    }

    #[test]
    fn reader_failure_refuses_read_with_its_message() {
        let bytes = vec![0x33u8; 100];
        let file = fixture("failing", &bytes);
        let error = read_object_bytes_with(&file, |_, _, _| {
            Err(std::io::Error::other("ceiling reached"))
        })
        .unwrap_err();
        assert!(matches!(
            error,
            crate::HeldError::Read(ReadError {
                kind: ReadKind::Read,
                ..
            })
        ));
        assert_eq!(error.reason(), "read failed: ceiling reached");
    }

    #[test]
    fn a_hundred_consecutive_interrupts_still_read() {
        let bytes = vec![0x44u8; 100];
        let file = fixture("interrupted-ok", &bytes);
        let faults = Cell::new(MAX_CONSECUTIVE_INTERRUPTED_READS);
        let data = read_object_bytes_with(&file, |file, bytes, offset| {
            if faults.get() > 0 {
                faults.set(faults.get() - 1);
                return Err(interrupted_error());
            }
            file.read_at(bytes, offset)
        })
        .unwrap();
        assert_eq!(data, bytes);
    }

    #[test]
    fn the_hundred_first_consecutive_interrupt_refuses() {
        // Valid bytes wait behind the storm: without the cap the
        // loop reads through and succeeds, so a removed counter
        // fails here instead of hanging.
        let file = fixture("interrupted-storm", &[0x44u8; 100]);
        let calls = Cell::new(0u32);
        let error = read_object_bytes_with(&file, |_, _, _| {
            calls.set(calls.get() + 1);
            Err(interrupted_error())
        })
        .unwrap_err();
        assert_eq!(calls.get(), MAX_CONSECUTIVE_INTERRUPTED_READS + 1);
        assert_eq!(
            error.reason(),
            format!("read failed: {}", interrupted_error())
        );
        assert_eq!(error.errno(), None);
    }

    #[test]
    fn progress_resets_the_consecutive_interrupt_count() {
        // A hundred interrupts, one byte, a hundred more: progress
        // between storms keeps the read alive.
        let file = fixture("interrupted-reset", &[0xA5, 0x5A]);
        let calls = Cell::new(0u32);
        let data = read_object_bytes_with(&file, |file, bytes, offset| {
            let call = calls.get();
            calls.set(call + 1);
            if call < 100 || (101..201).contains(&call) {
                return Err(interrupted_error());
            }
            if call == 100 {
                return file.read_at(&mut bytes[..1], offset);
            }
            file.read_at(bytes, offset)
        })
        .unwrap();
        assert_eq!(data, vec![0xA5, 0x5A]);
    }

    #[test]
    fn retained_bound_refuses_past_the_cap() {
        // Driven through the inner seam at a small cap so the
        // refusal logic is pinned without retaining a gibibyte;
        // the public entries pass MAX_RETAINED_OBJECT_BYTES, whose
        // absolute value the bounds test pins.
        let file = fixture("retained-bound", &[0x77u8; 64]);
        let error = read_object_bytes_with_inner(
            &file,
            |_, bytes, _| {
                bytes.fill(0xAB);
                Ok(bytes.len())
            },
            true,
            8,
        )
        .unwrap_err();
        let reason = error.reason();
        assert_eq!(
            reason,
            format!(
                "read failed: object past the {MAX_RETAINED_OBJECT_BYTES}-byte retained bound: \
                 the reader never reported end-of-file or the file grew mid-read"
            )
        );
        assert!(matches!(
            error,
            crate::HeldError::Read(ReadError {
                kind: ReadKind::Read,
                ..
            })
        ));
    }

    #[test]
    fn retained_bound_exact_fit_reads_to_end_of_file() {
        let bytes = [0x77u8; 8];
        let file = fixture("retained-fit", &bytes);
        let (data, _) = read_object_bytes_with_inner(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            true,
            8,
        )
        .unwrap();
        assert_eq!(data, bytes);
    }

    #[test]
    fn retained_bound_one_past_the_cap_refuses() {
        let file = fixture("retained-past", &[0x77u8; 9]);
        let error = read_object_bytes_with_inner(
            &file,
            |file, bytes, offset| file.read_at(bytes, offset),
            false,
            8,
        )
        .unwrap_err();
        assert!(
            error.reason().contains("past the") && error.reason().contains("retained bound"),
            "{}",
            error.reason()
        );
    }

    #[test]
    fn eof_probe_reads_one_byte_outside_any_allowance() {
        let file = fixture("eof-probe", b"abc");
        assert!(!eof_at(&file, 0).unwrap());
        assert!(!eof_at(&file, 2).unwrap());
        assert!(eof_at(&file, 3).unwrap());
        assert!(eof_at(&file, 99).unwrap());
    }

    #[test]
    fn untriggerable_refusal_constructor_keeps_kind_and_reason() {
        let metadata = ReadError::metadata(std::io::Error::from_raw_os_error(libc::ESTALE));
        assert_eq!(metadata.kind(), ReadKind::Metadata);
        assert_eq!(
            metadata.reason(),
            format!(
                "metadata failed: {}",
                std::io::Error::from_raw_os_error(libc::ESTALE)
            )
        );
    }

    #[test]
    fn directory_descriptor_refuses_not_regular_before_reading() {
        let file = std::fs::File::open(std::env::temp_dir()).unwrap();
        let calls = Cell::new(0);
        let error = read_object_bytes_with(&file, |file, bytes, offset| {
            calls.set(calls.get() + 1);
            file.read_at(bytes, offset)
        })
        .unwrap_err();
        assert_eq!(calls.get(), 0, "no read may precede the type check");
        assert_eq!(error.reason(), "not a regular file");
    }

    #[test]
    fn sparse_file_past_two_chunks_streams_whole_with_zeros() {
        // A sparse file across the chunk boundary: the digest streams over
        // the zero bytes like the in-tree large-provider test, at a lane
        // friendly size.
        let dir = lane_tempdir("sparse");
        let path = dir.join("sparse.bin");
        let created = std::fs::File::create(&path).unwrap();
        let len = 2 * READ_CHUNK_BYTES + 7;
        created.set_len(len as u64).unwrap();
        drop(created);
        let file = crate::open_regular(&path).unwrap();
        let (data, digest) =
            read_object_bytes_with_digest(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap();
        assert_eq!(data.len(), len);
        assert!(data.iter().all(|byte| *byte == 0));
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest(&data)));
    }

    #[test]
    fn huge_sparse_file_opens_with_no_size_gate() {
        // v0.8.0 rule, open half: opening stats only, so a sparse 2 GiB
        // file opens exactly like a small one.
        let dir = lane_tempdir("huge-open");
        let path = dir.join("huge.bin");
        let created = std::fs::File::create(&path).unwrap();
        created.set_len(2 * 1024 * 1024 * 1024).unwrap();
        drop(created);
        let file = crate::open_regular(&path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 2 * 1024 * 1024 * 1024);
    }

    #[test]
    fn read_never_maps_the_file() {
        // Pins the ported invariant like the in-tree source guard: the
        // read body parses from reads, never a mapping. Scoped to the
        // inner function body so the token list itself cannot trip the pin.
        let body = include_str!("read.rs")
            .split_once("fn read_object_bytes_with_inner(")
            .expect("the read inner keeps its name")
            .1
            .split_once("\n}\n")
            .expect("top-level fns close at column 0")
            .0;
        for token in ["memmap2", "Mmap", "mmap("] {
            assert!(
                !body.contains(token),
                "the read path must not map: {token:?}"
            );
        }
    }
}
