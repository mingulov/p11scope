//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/detailed_identity.rs
//! Executable-image sample sources: the [`SampleSource`] seam and its
//! production OS reader. The test fixture implementation stays beside the
//! proof so its cost can be pinned against this reader's.

use super::{IMAGE_PATH_CAP, ProofSession, TraceProofUnknown, TraceWorkError, TraceWorkTicket};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ExeStat {
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) mtime_secs: i64,
    pub(super) mtime_nanos: i64,
}
/// This seam supplies reads, never a caller-selected success receipt.
pub(super) trait SampleSource {
    fn exited(&mut self) -> Result<bool, TraceProofUnknown>;
    fn stat(&mut self) -> Result<ExeStat, TraceProofUnknown>;
    fn link(&mut self, buf: &mut [u8; IMAGE_PATH_CAP + 1]) -> Result<usize, TraceProofUnknown>;
    fn birth(
        &mut self,
        proof: &ProofSession,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError>;
    fn namespace(&mut self) -> Result<crate::process::MountNamespaceId, TraceProofUnknown>;
}
/// Drain one `/proc`-shaped stat stream to its start-time field,
/// charging one ticket read per read call. Shared by the production
/// OS reader and the test fixture so their per-sample costs track.
pub(super) fn drain_birth(
    proof: &ProofSession,
    work: &mut TraceWorkTicket,
    file: &mut impl std::io::Read,
) -> Result<u64, TraceWorkError> {
    let mut buf = [0u8; 4097];
    let mut len = 0;
    loop {
        work.external_read(proof)?;
        let n = file
            .read(&mut buf[len..])
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        if n == 0 {
            break;
        }
        len += n;
        if len == buf.len() {
            return Err(TraceProofUnknown::Budget.into());
        }
    }
    let text = std::str::from_utf8(&buf[..len]).map_err(|_| TraceProofUnknown::Unreadable)?;
    let end = text.rfind(')').ok_or(TraceProofUnknown::Unreadable)?;
    // Field 3 follows the command; field 22 is its zero-based index 19.
    text[end + 1..]
        .split_whitespace()
        .nth(19)
        .and_then(|n| n.parse().ok())
        .ok_or(TraceProofUnknown::Unreadable.into())
}
pub(super) struct OsSample<'a> {
    pub(super) view: &'a crate::process::ProcessView,
}
impl SampleSource for OsSample<'_> {
    fn exited(&mut self) -> Result<bool, TraceProofUnknown> {
        self.view
            .retained_pin()
            .original_exited()
            .map_err(|_| TraceProofUnknown::Unreadable)
    }
    fn stat(&mut self) -> Result<ExeStat, TraceProofUnknown> {
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::metadata(format!("/proc/{}/exe", self.view.pid()))
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        Ok(ExeStat {
            dev: m.dev(),
            ino: m.ino(),
            mtime_secs: m.mtime(),
            mtime_nanos: m.mtime_nsec(),
        })
    }
    fn link(&mut self, buf: &mut [u8; IMAGE_PATH_CAP + 1]) -> Result<usize, TraceProofUnknown> {
        let name = std::ffi::CString::new(format!("/proc/{}/exe", self.view.pid()))
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        // SAFETY: valid NUL-terminated path and writable, bounded fixed buffer.
        let n = unsafe { libc::readlink(name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(TraceProofUnknown::Unreadable)
        } else {
            Ok(n as usize)
        }
    }
    fn birth(
        &mut self,
        proof: &ProofSession,
        work: &mut TraceWorkTicket,
    ) -> Result<u64, TraceWorkError> {
        let mut file = std::fs::File::open(format!("/proc/{}/stat", self.view.pid()))
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        drain_birth(proof, work, &mut file)
    }
    fn namespace(&mut self) -> Result<crate::process::MountNamespaceId, TraceProofUnknown> {
        use std::os::unix::fs::MetadataExt as _;
        let m = std::fs::metadata(format!("/proc/{}/ns/mnt", self.view.pid()))
            .map_err(|_| TraceProofUnknown::Unreadable)?;
        Ok(crate::process::MountNamespaceId {
            device: m.dev(),
            inode: m.ino(),
        })
    }
}
