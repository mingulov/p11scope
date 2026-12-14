//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//!
//! Bounded positional reads of a held descriptor, with the content hash of
//! exactly the bytes read. Ported from the in-tree whole-file read core:
//! one pass through the caller's reader in [`READ_CHUNK_BYTES`] chunks,
//! streaming the same chunks into SHA-256, so the digest and the bytes
//! share one read and no second pass touches the file.
//!
//! Never a mapping: files the caller already watches must not be mapped
//! (a mapping can disturb their state), and a truncation landing mid-read
//! must surface a catchable error, never `SIGBUS`. Callers keep their
//! pin-before/after discipline around this call, and charge their own
//! time/progress budget inside the reader.

use sha2::{Digest as _, Sha256};
use std::fmt::{Display, Formatter};

/// The streaming bound: one reader call never asks for more than 1 MiB,
/// and the accumulation buffer is pre-sized to at most 1 MiB however long
/// the file is. Same value as the in-tree literal, now named.
pub const READ_CHUNK_BYTES: usize = 1024 * 1024;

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
    /// The file length does not fit `usize`.
    LengthOverflow,
    /// The caller's reader reported an I/O failure.
    Read,
    /// The reader returned zero bytes before the `fstat` length was
    /// covered (a truncation racing the read). Carries no errno: a short
    /// read is evidence of a changed file, not of exhaustion.
    ShortRead,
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

    /// The length-overflow refusal. Unreachable on 64-bit (a `u64` file
    /// length always fits `usize`); the named constructor keeps the
    /// shape killed where the path cannot run.
    pub(crate) fn length_overflow() -> Self {
        read_error(
            ReadKind::LengthOverflow,
            "object length does not fit usize".into(),
        )
    }
}

/// Reads the whole held object through positional reads, returning the
/// bytes. The digest the same chunks stream into is dropped; callers that
/// need it use [`read_object_bytes_with`].
pub fn read_object_bytes(file: &std::fs::File) -> Result<Vec<u8>, crate::HeldError> {
    use std::os::unix::fs::FileExt as _;

    let (data, _) =
        read_object_bytes_with(file, |file, bytes, offset| file.read_at(bytes, offset))?;
    Ok(data)
}

/// Reads the whole held object through `reader`, returning the bytes with
/// the SHA-256 the same chunks streamed into. The reader seam keeps the
/// in-tree shape exactly (`FnMut(&File, &mut [u8], u64) ->
/// io::Result<usize>`): every existing charging adapter moves unchanged.
///
/// Contract, ported clause by clause: the `fstat` length bounds the read;
/// chunks are at most [`READ_CHUNK_BYTES`]; reads cover `0..len`
/// contiguously; a zero read before `len` is covered refuses with
/// `ShortRead` (`short read: {done} of {len} bytes`) without retrying; a
/// reader failure refuses with `Read` (`read failed: …`); partial chunks
/// are kept and the loop continues. Non-regular descriptors refuse with
/// `NotRegular` before any read.
///
/// # Panics
///
/// If `reader` reports more bytes than offered (`read > bytes.len()`),
/// which [`Read::read`](std::io::Read::read) never does: the core indexes
/// the offered range directly, exactly as the in-tree core, so an
/// over-returning reader panics instead of hashing phantom bytes.
/// Callers must honor the `Read` contract (`read <= bytes.len()`). (A
/// clamp here would diverge from the in-tree behavior; if upstream ever
/// clamps to a typed refusal, this port follows with a delta row.)
pub fn read_object_bytes_with(
    file: &std::fs::File,
    mut reader: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<usize>,
) -> Result<(Vec<u8>, [u8; 32]), crate::HeldError> {
    let metadata = file.metadata().map_err(ReadError::metadata)?;
    if !metadata.file_type().is_file() {
        return Err(read_error(ReadKind::NotRegular, "not a regular file".into()).into());
    }
    let len = metadata.len();
    let len: usize = len.try_into().map_err(|_| ReadError::length_overflow())?;
    let mut digest = Sha256::new();
    let mut data = Vec::with_capacity(len.min(READ_CHUNK_BYTES));
    while data.len() < len {
        let done = data.len();
        let want = (len - done).min(READ_CHUNK_BYTES);
        data.resize(done + want, 0);
        let read = match reader(file, &mut data[done..], done as u64) {
            Ok(read) => read,
            Err(error) => {
                data.truncate(done);
                return Err(read_error(ReadKind::Read, format!("read failed: {error}")).into());
            }
        };
        if read == 0 {
            data.truncate(done);
            return Err(read_error(
                ReadKind::ShortRead,
                format!("short read: {done} of {len} bytes"),
            )
            .into());
        }
        data.truncate(done + read);
        digest.update(&data[done..done + read]);
    }
    Ok((data, digest.finalize().into()))
}

fn read_error(kind: ReadKind, reason: String) -> ReadError {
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

    #[test]
    fn whole_file_read_returns_bytes_and_their_digest() {
        use sha2::Digest as _;

        let bytes: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let file = fixture("roundtrip", &bytes);
        let (data, digest) =
            read_object_bytes_with(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap();
        assert_eq!(data, bytes);
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest(&bytes)));
        assert_eq!(read_object_bytes(&file).unwrap(), bytes);
    }

    #[test]
    fn empty_file_reads_empty_with_empty_digest() {
        use sha2::Digest as _;

        let file = fixture("empty", b"");
        let (data, digest) =
            read_object_bytes_with(&file, |file, bytes, offset| file.read_at(bytes, offset))
                .unwrap();
        assert!(data.is_empty());
        assert_eq!(digest, <[u8; 32]>::from(sha2::Sha256::digest([])));
    }

    #[test]
    fn chunk_bound_is_one_mebibyte_absolute() {
        // The bound is an absolute ported value, not just self-consistent:
        // bumping the constant must fail here, not pass everywhere.
        assert_eq!(READ_CHUNK_BYTES, 1024 * 1024);
    }

    #[test]
    fn reads_cover_the_file_contiguously_in_bounded_chunks() {
        let bytes = vec![0xA5u8; 2 * READ_CHUNK_BYTES + 3];
        let file = fixture("chunked", &bytes);
        let max_chunk = Cell::new(0usize);
        let calls = Cell::new(0u64);
        let mut covered = 0u64;
        let (data, _) = read_object_bytes_with(&file, |file, bytes, offset| {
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
        let (data, _) = read_object_bytes_with(&file, |file, bytes, offset| {
            // One byte per call: the slowest legal reader still converges.
            file.read_at(&mut bytes[..1], offset)
        })
        .unwrap();
        assert_eq!(data, bytes);
    }

    #[test]
    fn early_zero_read_refuses_short_without_retry() {
        let bytes = vec![0x11u8; 4096];
        let file = fixture("short", &bytes);
        let calls = Cell::new(0);
        let result = read_object_bytes_with(&file, |_, bytes, _| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 { Ok(0) } else { Ok(bytes.len()) }
        });
        assert_eq!(calls.get(), 1, "the short-read guard stops before a retry");
        let error = result.unwrap_err();
        assert!(matches!(
            error,
            crate::HeldError::Read(ReadError {
                kind: ReadKind::ShortRead,
                ..
            })
        ));
        assert_eq!(error.reason(), "short read: 0 of 4096 bytes");
        assert_eq!(error.errno(), None);
    }

    #[test]
    fn mid_file_zero_read_names_the_covered_prefix() {
        let bytes = vec![0x22u8; 4096];
        let file = fixture("short-mid", &bytes);
        let calls = Cell::new(0);
        let error = read_object_bytes_with(&file, |file, bytes, offset| {
            let call = calls.get();
            calls.set(call + 1);
            if call == 0 {
                file.read_at(&mut bytes[..100], offset)
            } else {
                Ok(0)
            }
        })
        .unwrap_err();
        assert_eq!(error.reason(), "short read: 100 of 4096 bytes");
    }

    #[test]
    #[should_panic(expected = "out of range for slice")]
    fn reader_overreturn_panics_like_in_tree() {
        let bytes = vec![0x11u8; 100];
        let file = fixture("overreturn", &bytes);
        let _ = read_object_bytes_with(&file, |_, bytes, _| Ok(bytes.len() + 1));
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
    fn interrupted_reads_bubble_to_the_caller_like_today() {
        // The core never retries: EINTR handling is the reader's job, as in
        // the in-tree loop, which returns whatever the reader reports.
        let bytes = vec![0x44u8; 100];
        let file = fixture("interrupted", &bytes);
        let error = read_object_bytes_with(&file, |_, _, _| {
            Err(std::io::Error::from_raw_os_error(libc::EINTR))
        })
        .unwrap_err();
        assert_eq!(
            error.reason(),
            format!(
                "read failed: {}",
                std::io::Error::from_raw_os_error(libc::EINTR)
            )
        );
    }

    #[test]
    fn untriggerable_refusal_constructors_keep_kind_and_reason() {
        let metadata = ReadError::metadata(std::io::Error::from_raw_os_error(libc::ESTALE));
        assert_eq!(metadata.kind(), ReadKind::Metadata);
        assert_eq!(
            metadata.reason(),
            format!(
                "metadata failed: {}",
                std::io::Error::from_raw_os_error(libc::ESTALE)
            )
        );
        let overflow = ReadError::length_overflow();
        assert_eq!(overflow.kind(), ReadKind::LengthOverflow);
        assert_eq!(overflow.reason(), "object length does not fit usize");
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
        use sha2::Digest as _;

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
            read_object_bytes_with(&file, |file, bytes, offset| file.read_at(bytes, offset))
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
        // function body so the token list itself cannot trip the pin.
        let body = include_str!("read.rs")
            .split_once("pub fn read_object_bytes_with(")
            .expect("the read entry keeps its name")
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
