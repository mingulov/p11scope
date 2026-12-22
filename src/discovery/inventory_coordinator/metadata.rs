//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Optional caller hints serviced through the one retained native capture.

use super::*;
use crate::attach::capture::{CallerImageObservation, ReadWindow};
use crate::caller_metadata::runtime::{MetadataFrame, job::MetadataLane};

impl<Source: ProcessSource> InventoryCoordinator<Source> {
    pub(crate) fn enable_caller_metadata(&mut self, epoch: u64) -> Result<()> {
        if self.caller_metadata.is_none() {
            self.binder.qualify_metadata_clock();
            if !self.leader_exit.clocks_comparable() {
                self.binder.invalidate_metadata_clock();
            }
            self.caller_metadata =
                Some(MetadataLane::try_new(epoch).unwrap_or_else(MetadataLane::unavailable));
        }
        Ok(())
    }

    pub(crate) fn service_caller_metadata(
        &mut self,
        observe: impl FnMut(&Arc<crate::process::PidPin>, ReadWindow) -> Result<CallerImageObservation>,
        now_ns: u64,
    ) {
        if let Some(metadata) = self.caller_metadata.as_mut() {
            if !self.leader_exit.clocks_comparable() {
                self.binder.invalidate_metadata_clock();
            }
            metadata.tick(&self.adapter, &self.binder, now_ns, observe);
        }
    }

    pub(crate) fn stop_caller_metadata(&mut self) {
        if let Some(metadata) = self.caller_metadata.as_mut() {
            metadata.stop();
        }
    }

    /// Drain only the already owned worker after fencing new work. A true
    /// result means its actual JoinHandle has completed; dropping the lane
    /// while false keeps the helper's static owner and memory charge.
    pub(crate) fn poll_caller_metadata_stop(&mut self, now_ns: u64) -> bool {
        let Some(metadata) = self.caller_metadata.as_mut() else {
            return true;
        };
        metadata.stop();
        metadata.tick(&self.adapter, &self.binder, now_ns, |_, _| {
            Err(anyhow::anyhow!("caller metadata is stopping"))
        });
        metadata.idle()
    }

    pub(super) fn synchronize_caller_metadata(&mut self, now_ns: u64) {
        if let Some(metadata) = self.caller_metadata.as_mut() {
            // Publication can precede the first service tick. Account every
            // current/retired row without starting native or proc I/O here.
            if !self.leader_exit.clocks_comparable() {
                self.binder.invalidate_metadata_clock();
            }
            metadata.synchronize(&self.adapter, &self.binder, now_ns);
        }
    }

    pub(crate) fn metadata_frame(&self) -> MetadataFrame {
        self.caller_metadata
            .as_ref()
            .map_or_else(MetadataFrame::default, MetadataLane::frame)
    }
}

#[cfg(test)]
#[path = "metadata/tests.rs"]
mod tests;
