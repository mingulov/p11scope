//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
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

/// What one scan needs: epochs (record through a pidfd, global and fault
/// cells) and the watched file's ranges from `/proc/PID/maps`.
#[cfg(test)]
pub(crate) trait ScanReader {
    fn epochs(&mut self) -> Result<EpochReading, String>;
    fn ranges(&mut self) -> Result<Vec<MapRange>, String>;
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

#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ScanRefusal {
    /// Every attempt saw an epoch move during the maps read.
    Unstable,
    /// The process has no image cookie (no identified call yet).
    NoCookie,
    Read(String),
}

/// The scan-validation protocol: epochs, maps, epochs again; accept only
/// equal brackets, retrying at most `tries` times.
///
/// `fence` is the router's current publication fence, read BEFORE the scan
/// starts, and is stamped onto the observation unchanged. The capture loop
/// audits only in its pump, so no reset can interleave a scan; a scan whose
/// observation is cached past a later fault-era advance then observes as
/// `StaleEra` (see [`InstanceRouter::observe`]). Stamping at observe time
/// instead would revalidate stale scans and defeat the fence.
#[cfg(test)]
pub(crate) fn stable_scan(
    reader: &mut impl ScanReader,
    file_slot: u32,
    tries: u32,
    fence: u64,
) -> Result<StableObservation, ScanRefusal> {
    for _ in 0..tries {
        let before = reader.epochs().map_err(ScanRefusal::Read)?;
        if before.cookie == 0 {
            return Err(ScanRefusal::NoCookie);
        }
        let mut ranges = reader.ranges().map_err(ScanRefusal::Read)?;
        let after = reader.epochs().map_err(ScanRefusal::Read)?;
        if before == after {
            ranges.sort();
            ranges.dedup();
            return Ok(StableObservation {
                file_slot,
                reading: before,
                ranges,
                fence,
            });
        }
    }
    Err(ScanRefusal::Unstable)
}
