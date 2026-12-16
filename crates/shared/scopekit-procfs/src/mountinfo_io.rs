//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded single-chunk reads for the mount-table pass loop.
//!
//! Owns the consecutive-interrupt state of the `read_mountinfo_pass`
//! loop: an interrupt storm without progress fails the read past
//! [`MAX_CONSECUTIVE_INTERRUPTED_READS`], and an over-reporting
//! reader is clamped to its offer before the count sizes any slice
//! or charge. Split out of `mountinfo.rs` so that file stays under
//! its size cap; behaviour is verbatim.

use std::io::Read;

use crate::maps_read::MAX_CONSECUTIVE_INTERRUPTED_READS;

/// Consecutive-interrupt state for one mount-table pass.
#[derive(Default)]
pub(crate) struct ChunkReads {
    interrupted: u32,
}

impl ChunkReads {
    /// One bounded chunk read: `Ok(Some(n))` is `n` clamped bytes of
    /// progress, `Ok(None)` is an interrupt under the cap (retry),
    /// `Err` is a failed read (a hard error, or a storm past the cap).
    pub(crate) fn read<R: Read>(
        &mut self,
        reader: &mut R,
        chunk: &mut [u8],
        wanted: usize,
    ) -> Result<Option<usize>, std::io::Error> {
        match reader.read(&mut chunk[..wanted]) {
            Ok(read) => {
                self.interrupted = 0;
                // A lying reader reports more than it was offered: clamp to
                // the request before the count sizes any slice or charge.
                Ok(Some(read.min(wanted)))
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                // Past a hundred consecutive interrupts without
                // progress the fd is hostile (or the storm will never
                // end): fail the read instead of spinning past every
                // budget, which an unbounded probe can never see.
                self.interrupted += 1;
                if self.interrupted > MAX_CONSECUTIVE_INTERRUPTED_READS {
                    return Err(error);
                }
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}
