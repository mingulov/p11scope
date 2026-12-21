//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Why pinning work waits.

/// Why a refusal waits where it does: the site class whose gap vocabulary
/// the caller files. Admission scans map to the initial/live budget tails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferredReason {
    Initial,
    Live,
    Trusted,
    Learned,
    /// Collector count-manifest objects: trusted-class admission (into
    /// the cap, under the collector reservation) but retried every
    /// pass, so their gap waits instead of skipping permanently.
    CountManifest,
    /// One-shot inspect lanes: scan-class admission, but the run never
    /// retries, so stops name the terminal wait instead of a next tick.
    Inspect,
    /// One-shot count-manifest objects: trusted-class admission like
    /// [`DeferredReason::CountManifest`], but the run never retries,
    /// so the gap names the terminal wait instead of a next pass.
    CountManifestOneShot,
}
