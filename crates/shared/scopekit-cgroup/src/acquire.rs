//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded two-read acquisition of cgroup membership for caller metadata.
//!
//! The engine `src/process/cgroup_context.rs` drives (ported at base
//! `656260c35` from the former `src/caller_metadata/acquisition.rs`, whose
//! tests moved here). Performs no process I/O itself: a narrow
//! [`MembershipSource`] supplies fixed-membership opens, cancellation, a
//! cooperative deadline and original-task liveness.
//!
//! Equal endpoints are an [`SampleValidity::EndpointSampleOnly`] sample for
//! the recorded read interval. They never prove continuous residence or the
//! absence of an ABA excursion between the reads.

#![forbid(unsafe_code)]

use crate::membership::{CgroupMembership, MAX_CGROUP_BYTES};
use std::io::Read;
use std::time::Instant;

#[cfg(test)]
mod tests;

/// Maximum membership bytes the parser accepts; the probe adds one byte so a
/// truncated prefix can never be mistaken for the whole file.
pub const MEMBERSHIP_MAX_BYTES: usize = MAX_CGROUP_BYTES;
/// Per-read probe capacity: [`MEMBERSHIP_MAX_BYTES`] plus the EOF witness byte.
pub const MEMBERSHIP_PROBE_BYTES: usize = MEMBERSHIP_MAX_BYTES + 1;
/// Complete membership reads per sample.
pub const MEMBERSHIP_READS_PER_SAMPLE: usize = 2;
/// Heap scratch owned by one sample: two probe buffers, freed on completion.
pub const SAMPLE_SCRATCH_HEAP_BYTES: usize = MEMBERSHIP_READS_PER_SAMPLE * MEMBERSHIP_PROBE_BYTES;
/// Stack footprint of the owned scratch value itself (two heap pointers);
/// the frame otherwise holds only small locals, never variable buffers.
pub const SAMPLE_SCRATCH_STACK_BYTES: usize = std::mem::size_of::<SampleScratch>();
/// Membership handles open at once: the first read is fully consumed and
/// dropped before the second open.
pub const MAX_OPEN_MEMBERSHIP_HANDLES: usize = 1;

/// Fixed-membership acquisition and original-task liveness for one sample.
///
/// The source opens only the fixed membership member it was constructed for;
/// it never resolves numeric PIDs, arbitrary paths, or fresh task identity.
/// All failures surface as finite [`SampleRefusal`] values.
pub trait MembershipSource {
    /// One complete membership stream, from open to EOF.
    type Handle: Read;

    /// Cooperative cancellation requested.
    fn is_cancelled(&self) -> bool;
    /// Cooperative deadline; a blocked kernel read is not preempted by it.
    fn deadline(&self) -> Instant;
    /// Original task still current: `Ok(())` when alive, a finite refusal
    /// when exited or unprovable. Never defaults to alive on error.
    fn check_original(&mut self) -> Result<(), SampleRefusal>;
    /// Open one fresh membership stream for a single complete read.
    fn open_membership(&mut self) -> Result<Self::Handle, SampleRefusal>;
}

/// Why a sample was withheld. Finite by construction: no paths, no errno
/// text, no error chains cross this boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleRefusal {
    /// Cancellation was observed before or during acquisition.
    Cancelled,
    /// The cooperative deadline expired before or during acquisition.
    DeadlineExceeded,
    /// The original task exited (or its pin no longer proves it current).
    OriginalExited,
    /// Original liveness could not be established; fail closed.
    OriginalUnknown,
    /// Opening one membership stream failed.
    MembershipOpenFailed,
    /// A membership read failed before EOF, including interruption.
    /// Interrupted reads are refused, never silently retried.
    MembershipReadFailed,
    /// Membership exceeded the 16 KiB probe without EOF; no prefix accepted.
    MembershipOversized,
    /// The two endpoint reads disagreed; all hints are withheld, no retry.
    ChangedDuringSample,
}

/// Validity carried by every uncommitted sample. There is exactly one variant:
/// equal endpoints never become a continuous-residence or ABA-freedom claim.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SampleValidity {
    EndpointSampleOnly,
}

/// Numeric cgroup provenance at this boundary: always absent. Resolving the
/// sampled membership under a held, coordinate-verified cgroup2 root is the
/// named mount-proof dependency and is not part of this packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NumericAbsence {
    NamespaceUnresolved,
}

/// An explicitly uncommitted private sample: finite parser hints/statuses,
/// validity, numeric absence, and the bracketing read interval only. Raw
/// membership bytes are discarded on completion and never retained here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UncommittedSample {
    pub membership: CgroupMembership,
    pub validity: SampleValidity,
    pub numeric: NumericAbsence,
    pub started: Instant,
    pub ended: Instant,
}

/// Owned finite scratch for one sample. Dropping zeroes both probe buffers,
/// so raw bytes are discarded on every completion path.
struct SampleScratch {
    first: Box<[u8; MEMBERSHIP_PROBE_BYTES]>,
    second: Box<[u8; MEMBERSHIP_PROBE_BYTES]>,
}

impl SampleScratch {
    fn new() -> Self {
        Self {
            first: Box::new([0u8; MEMBERSHIP_PROBE_BYTES]),
            second: Box::new([0u8; MEMBERSHIP_PROBE_BYTES]),
        }
    }
}

impl Drop for SampleScratch {
    fn drop(&mut self) {
        self.first.fill(0);
        self.second.fill(0);
    }
}

/// Cancellation, then deadline, then original liveness. Order is load-bearing:
/// a cancelled job reports cancellation even past its deadline.
fn gate<S: MembershipSource>(source: &mut S) -> Result<(), SampleRefusal> {
    if source.is_cancelled() {
        return Err(SampleRefusal::Cancelled);
    }
    if Instant::now() >= source.deadline() {
        return Err(SampleRefusal::DeadlineExceeded);
    }
    source.check_original()
}

/// Read one complete membership into `buf`. Only an EOF-terminated read at or
/// below [`MEMBERSHIP_MAX_BYTES`] is accepted; oversize, errors and partial
/// reads are refused without accepting a prefix.
fn read_complete_membership<S: MembershipSource>(
    source: &mut S,
    buf: &mut [u8; MEMBERSHIP_PROBE_BYTES],
) -> Result<usize, SampleRefusal> {
    gate(source)?;
    let mut handle = source.open_membership()?;
    gate(source)?;
    let mut len = 0usize;
    loop {
        gate(source)?;
        let count = handle
            .read(&mut buf[len..])
            .map_err(|_| SampleRefusal::MembershipReadFailed)?;
        gate(source)?;
        if count == 0 {
            return Ok(len);
        }
        len += count;
        if len >= MEMBERSHIP_PROBE_BYTES {
            return Err(SampleRefusal::MembershipOversized);
        }
    }
}

/// Acquire one uncommitted endpoint sample: gate, read twice, require
/// identical endpoints, parse with the actual membership parser.
///
/// There is no retry loop: any refusal or endpoint disagreement withholds the
/// sample and returns. Raw bytes never escape in the result or the refusal.
pub fn acquire_endpoint_sample<S: MembershipSource>(
    source: &mut S,
) -> Result<UncommittedSample, SampleRefusal> {
    let started = Instant::now();
    let mut scratch = SampleScratch::new();
    let first_len = read_complete_membership(source, &mut scratch.first)?;
    let second_len = read_complete_membership(source, &mut scratch.second)?;
    let ended = Instant::now();
    if scratch.first[..first_len] != scratch.second[..second_len] {
        return Err(SampleRefusal::ChangedDuringSample);
    }
    let membership = crate::membership::parse_cgroup_membership(&scratch.first[..first_len]);
    Ok(UncommittedSample {
        membership,
        validity: SampleValidity::EndpointSampleOnly,
        numeric: NumericAbsence::NamespaceUnresolved,
        started,
        ended,
    })
}
