//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/attach/probes_multi.rs

use super::{PinnedObjectId, ProposedAttachment, Result, Session, attachment_admission_for};

impl Session {
    /// Admits one dynamic hook identity against the detach quarantine.
    pub(in crate::attach) fn admit_dynamic(
        &self,
        context: u16,
        object: PinnedObjectId,
        file_offset: u64,
        cookie: u64,
    ) -> Result<()> {
        attachment_admission_for(
            &self.detach_quarantine,
            &self.quarantine_reasons,
            &ProposedAttachment::Dynamic {
                context,
                object,
                file_offset,
                cookie,
            },
        )
    }

    pub(crate) fn dynamic_per_offset_attached(&self) -> bool {
        self.dynamic_attach_evidence.perf_successful()
    }

    pub(crate) fn dynamic_multi_attached(&self) -> bool {
        self.dynamic_attach_evidence.multi_successful()
    }
}
