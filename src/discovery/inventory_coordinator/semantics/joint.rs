//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! One original semantic handoff, before any Joint feed is activated.
#![cfg_attr(not(test), allow(dead_code))]

#[path = "joint/birth_origin.rs"]
mod birth_origin;
use super::*;
use crate::attach::SessionDrainProducers;
use crate::discovery::caller_registry::instance_input::PlainS1Cause;
use crate::discovery::caller_registry::{CallerRegistry, RegistryGap};
use crate::inventory_semantics::{JointCommitIo, JointContinuationView, RetainedJointBirths};
use crate::semantics_objects::journal::joint_audit::{
    DeliverDiagnosis, DisposedJointQuantum, IngestedJointQuantum, JointBirthEvidenceSource,
    QuantumSealProgress,
};
use crate::semantics_objects::journal::joint_driver::{
    IngestedRaw, JointCaptureOwner, RawJointQuantum, RawQuantumRefusal,
};
use crate::semantics_objects::journal::{
    AttestationRefusal, JournalAdapter, JournalDomainProof, PredecessorRetireOutcome,
};
use crate::semantics_objects::journal::{FaultEpoch, FaultReadError};
use birth_origin::{BirthAssociation, associate_birth_origins, may_reoffer_unmatched_receipt};

#[path = "joint/birth_funnel.rs"]
mod birth_funnel;
#[path = "joint/birth_reoffer.rs"]
mod birth_reoffer;
#[path = "joint/births.rs"]
mod births;
#[path = "joint/commit.rs"]
mod commit;
#[path = "joint/loss_window.rs"]
mod loss_window;
#[path = "joint/prepared_batch.rs"]
mod prepared_batch;
#[path = "joint/prepared_staging.rs"]
mod prepared_staging;

pub(crate) use self::birth_funnel::*;
pub(crate) use self::birth_reoffer::*;
pub(crate) use self::births::*;
pub(crate) use self::commit::*;
pub(crate) use self::loss_window::*;
pub(crate) use self::prepared_batch::*;

impl SessionFinalizerState {
    pub(super) fn take_collected(&mut self) -> Option<SemanticBatch> {
        if !matches!(
            self.pending_semantic,
            Some(PendingSemanticBatch::Collected(_))
        ) {
            return None;
        }
        match self.pending_semantic.take() {
            Some(PendingSemanticBatch::Collected(batch)) => Some(batch),
            Some(PendingSemanticBatch::Prepared(_)) | None => {
                unreachable!("the single handoff phase was checked before take")
            }
        }
    }
}

/// OD33/R-50 wedge-guard decisions: the Joint birth path latches the
/// lane's journal linkage from its drain producers and, unlinked,
/// installs nothing — one disclosure, no marker read, no per-birth
/// gap. Birth-to-grant mapping on linked lanes is covered by the
/// Joint suites driving `prepare_joint_births` with linked producers.
#[cfg(test)]
#[path = "joint/tests.rs"]
mod tests;
