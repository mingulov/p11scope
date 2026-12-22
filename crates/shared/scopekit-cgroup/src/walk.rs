//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! Bounded, retained-root cgroup candidate discovery and fresh leaf sampling.
//!
//! Port of `src/scope/inventory_cgroup.rs` at base `656260c35`. Candidates
//! never authorize admission; samples are endpoints, never continuous
//! residency, process/image identity, scope absence, or caller's
//! call-time authority. See `DIFFS.md` for the per-difference choices.
//!
//! Layout mirrors the source file's sections: [`control`] (cancellation),
//! [`limits`] (policy and budget), [`outcome`] (reasons and answers),
//! [`stream`] (membership streams and retained opens), [`discover`]
//! (candidate passes), [`sample`] (fresh leaf sampling).

pub mod control;
pub mod discover;
pub mod limits;
pub mod outcome;
pub mod sample;
mod stream;
#[cfg(test)]
mod tests;

pub use control::{CollectionControl, CollectionProgress, CollectionStop};
pub use discover::{CgroupWalkState, next_candidates};
pub use limits::{CandidateQuota, CgroupWalkBudget, CgroupWalkLimits, CgroupWork};
pub use outcome::{
    CandidateBatch, CgroupIncomplete, CollectionOutcome, MemberLocator, MembershipOutcome,
    MembershipSamples,
};
pub use sample::sample_members;
