//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! DR37 selected-lane lifecycle: the activation proof, the preparation
//! worker service and the native-authority boundaries.
//!
//! Decision record (joint DR37/H8 implementer; rationale beside each
//! binding site):
//!
//! * D1 seal gate: no unification flag. [`JointSealTick`](crate::semantics_objects::journal::JointSealTick)
//!   keeps `allow(dead_code)` + test-only driving until a live-loop
//!   caller exists; a flag nobody sets would be dead scaffolding.
//! * D2 worker model: one worker thread per preparation (this service),
//!   polled from the driver tick. Preparation does blocking BPF loads
//!   and 10ms sleep loops (`selected_detailed.rs` fallback poll), so a
//!   tick state machine cannot host it. Precedent: `MetadataLane`
//!   (`service_caller_metadata` + bounded join in
//!   `finish_caller_metadata_cleanup`).
//! * D3 activation CAS: `2 == ACTIVE` holds by implication
//!   (`StateControl::close` CASes `2 -> TERMINAL`), but the joint lane
//!   authors neither the constant nor the CAS: the native owner owns
//!   the state machine single-authored. This module defines only the
//!   receipt ([`NativeCasReceipt`]) and the minter interface
//!   ([`NativeActivationSource`]) the joint service consumes.
//! * D4 completion minter: the native owner (Q/drain bounds, scrub,
//!   joined detach). This module defines the opaque
//!   [`SessionNativeCompletion`] and [`NativeCompletionSource`]; the
//!   native lane implements the minter.
//! * D5 A->B transfer: `mem::replace` of the coordinator's
//!   `joint_capture` field with a fresh owner, never an in-place
//!   reset. The single proof-gated entry is
//!   `InventoryCoordinator::retire_joint_domain`.
//! * D10 validation: new narrow checks, not `consume_semantic_admission`:
//!   per-pair request re-validation is a different shape from
//!   per-caller admission, and reuse would manufacture
//!   candidate/prepared values. The driver composes three genuine
//!   pre-start gates: [`validate_subset_shape`] (pure: the bundle's
//!   conversion envelope names exactly one provider object),
//!   `PromotionImageBaseline::matches_request` (pre-tested bundle
//!   agreement), and the coordinator's
//!   `validate_selected_pair_liveness` (live registry re-check
//!   returning the provider key for the subset's
//!   `proves_provider_module`). The native permit validation stays
//!   the authority downstream.
//!
//! Genuine behavior only: the worker runs the real closed
//! preparation (via [`PreparationBundle::prepare`]); the sealed
//! conversion runs on the consuming thread through the sanctioned
//! one-way handoff; failures dispose through the real joined-cleanup
//! polls; no status `Active` is emitted without a genuine coordinator
//! install; no completion is manufactured.

use super::PromotionRequest;
use super::state::{
    PromotionEnd, PromotionOutcome, PromotionPair, PromotionRefusal, PromotionStatusUpdate,
    RequestId,
};
use crate::attach::capture::NativeDomainId;
use crate::attach::selected_detailed::baseline::PromotionImageBaseline;
use crate::attach::selected_detailed::{
    PreparedSelectedSession, SelectedConstructionPermit, SelectedPreparationFailure,
};
use crate::attach::{BackendSelection, Scope, Session};
#[cfg(test)]
use crate::discovery::caller_registry::{CallerId, MappingEvidence, ModuleId, UseCoverage};
use crate::discovery::engine::inventory_coordinator::semantics::PromotionInstallCapacity;
#[cfg(test)]
use crate::inventory_present::Presentation;
use crate::inventory_semantics::AttestedSubset;
use crate::inventory_semantics::selected::ProvisionalSelectedLane;
use p11scope_ebpf_common::ImageIdentity;
use std::sync::Arc;

#[path = "lifecycle/activation_proof.rs"]
mod activation_proof;
pub(crate) use activation_proof::*;
#[path = "lifecycle/pending_install.rs"]
mod pending_install;
pub(crate) use pending_install::*;
#[path = "lifecycle/service.rs"]
mod service;
pub(crate) use service::*;
#[cfg(test)]
#[path = "lifecycle/scripted_views.rs"]
mod scripted_views;
#[cfg(test)]
pub(crate) use scripted_views::*;

#[cfg(test)]
#[path = "lifecycle/tests.rs"]
mod tests;
