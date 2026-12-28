//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov
//! split-from: src/discovery/instances.rs

use super::*;

/// A capture-local load-instance identity. Public-safe: monotonic, never a
/// raw address, epoch or digest, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct InstanceId(pub(super) u64);

impl InstanceId {
    pub(crate) const fn get(self) -> u64 {
        self.0
    }

    /// Tests-only reference id (N1): production ids come only from
    /// the router.
    #[cfg(test)]
    pub(crate) const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

/// One bracketed epoch reading for (process, watched file). Private epoch
/// keys: `Debug` is redacted.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct EpochReading {
    /// The process's image cookie read through its pidfd (proves the maps
    /// read named the same process; zero means none was assigned).
    pub(crate) cookie: u64,
    /// The process record's local epoch for this file (0 if absent).
    pub(crate) local: u64,
    /// The process record's flags (`instance::RECORD_*`).
    pub(crate) record_flags: u64,
    /// `G_EPOCH[file]`.
    pub(crate) global: u64,
    /// `INSTANCE_GEN[FAULT]`.
    pub(crate) fault: u64,
    /// `INSTANCE_GEN[STICKY]`.
    pub(crate) sticky: u64,
}

impl fmt::Debug for EpochReading {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("EpochReading(<private>)")
    }
}

/// A maps read bracketed by two equal epoch readings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StableObservation {
    pub(crate) file_slot: u32,
    pub(crate) reading: EpochReading,
    pub(crate) ranges: Vec<MapRange>,
    /// The router's publication fence as read before the scan started
    /// (as sealed by the full-image scan). A fault-era advance bumps the router's
    /// fence, so a scan cached across the reset observes as `StaleEra`
    /// even when its fault reading already matches the new era.
    pub(crate) fence: u64,
}
