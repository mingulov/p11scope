//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/scan/acquire.rs
//!
//! The capture budget as the mount-table reader's budget, and the
//! gap reasons for a read parked across passes.

use super::*;
use scopekit_procfs::mountinfo::MountTableBudget;

/// A resumable mount-table read met this pass's per-object leg: the bytes
/// read so far stay parked with their open table fd, and the next pass
/// continues from there (INV-2: bounded per pass, resumed next pass).
pub(crate) const MOUNTINFO_RESUME_REASON: &str = "capture mountinfo byte ceiling reached for this pass; the incomplete mount table resumes next pass";

/// The parked read could not reserve its held bytes in the owner's
/// resource pool: the partial table is discarded instead of held unpaid.
pub(crate) const MOUNTINFO_PARK_REFUSED_REASON: &str = "capture resource pool refused to hold the incomplete mount table across passes; the partial table was discarded";

/// A parked mount-table read whose mount namespace changed before it
/// completed: the partial bytes were discarded (never spliced with the
/// new generation) and the read restarts.
pub(crate) const MOUNTINFO_GENERATION_CHANGED_REASON: &str = "mount table changed while its read was parked; the partial table was discarded and the read restarts";

impl MountTableBudget for CaptureWorkBudget {
    fn spend(&mut self, units: u64) -> Result<(), &'static str> {
        CaptureWorkBudget::spend(self, units)
    }

    fn stopped_reason(&self) -> Option<&'static str> {
        CaptureWorkBudget::stopped_reason(self)
    }

    fn record_io(&mut self, bytes: usize) {
        CaptureWorkBudget::record_io(self, bytes);
    }

    fn remaining_window_io(&self) -> u64 {
        CaptureWorkBudget::remaining_window_io(self).unwrap_or(0)
    }

    fn per_object_bytes(&self) -> u64 {
        self.limits().per_object_bytes
    }

    fn note_io_stop(&mut self) {
        if matches!(self.policy(), DiscoveryPolicy::Inventory(_)) {
            self.pass_owner().set_scan_stop(IO_CEILING_REASON);
        }
    }

    fn check_deadline(&mut self) -> Option<&'static str> {
        self.check_deadline_now()
    }
}
