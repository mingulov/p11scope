//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! Terminal evidence for the pre-arm watch, independent of display fallbacks.

use super::{CaptureData, CaptureSnapshot, KernelEvidence, SlotReport};

/// Only current, complete application counts can establish no use. A
/// successful empty read is distinct from a missing or incomplete one.
///
/// The fields are private: only a snapshot of the counters builds one.
pub(crate) struct PrearmRead<'a> {
    reports: Option<&'a [SlotReport]>,
    kernel: KernelEvidence,
}

impl<'a> PrearmRead<'a> {
    pub(crate) fn reports(&self) -> Option<&'a [SlotReport]> {
        self.reports
    }

    pub(crate) fn kernel(&self) -> KernelEvidence {
        self.kernel
    }

    pub(crate) fn from_snapshot(snapshot: Option<&'a CaptureSnapshot>) -> Self {
        // Gap counts carry no slot identities. A single unread STATS row
        // therefore affects every watch. RV and INTERNAL gaps alone leave
        // the application counts intact.
        let reports = snapshot
            .filter(|s| s.new_acquisition)
            .filter(|s| match &s.data {
                CaptureData::EventsOnly => false,
                CaptureData::Legacy(_, _, gaps) => gaps.slots.unread_stats == 0,
                CaptureData::Counter(counter) => {
                    !counter.discontinuity() && counter.bank_gaps().is_clean()
                }
            })
            .map(CaptureSnapshot::reports);
        let kernel = snapshot
            .and_then(CaptureSnapshot::observed_kernel)
            .unwrap_or_else(KernelEvidence::unknown);
        Self { reports, kernel }
    }

    #[cfg(test)]
    pub(crate) fn scripted(reports: Option<&'a [SlotReport]>, kernel: KernelEvidence) -> Self {
        Self { reports, kernel }
    }
}
