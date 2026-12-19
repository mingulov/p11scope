//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! D4: the Births-reachable change tripwire plus a static scan
//! backstop. The runtime visit-meter twins are the gate of record
//! for per-pass boundedness; this list does not prove scale (it is
//! textually alias-blind by design). It holds two weaker,
//! still-useful properties:
//!
//! * `births_closure_lists_every_direct_callee` extracts every
//!   direct callee named in a pinned body and requires it pinned
//!   or [`ALLOW_NAMES`]-listed, so a new Births-reachable path
//!   forces a human to pin it (and twin it when it walks).
//!   Method calls match by bare name: receiver types are
//!   deliberately NOT resolved.
//! * `births_bodies_scan_no_growing_collection` parses each pinned
//!   body (via `split_sources::item_body`) with `syn` and flags a
//!   walk verb applied to a named registry/binding/negatives/
//!   claimant/router collection, or a `for` loop over one,
//!   catching a scan on a branch no twin drives. Receivers resolve
//!   through the expression tree, so chain layout and line breaks
//!   never hide a walk; locals bound from a watched collection
//!   (`let`, `if let`, `match`, `for` patterns, to fixpoint) are
//!   watched too. Macro bodies are walked as expressions, or by
//!   a layout-free token scan when they do not parse. Aliasing
//!   across a call (a map passed under a parameter name) stays
//!   covered by the meter twins and review;
//!   `births_walk_check_refuses_planted_walks` pins the layouts
//!   the old line-local text scan missed.
//!
//! Rules for extending: a new Births-reachable function gets a
//! pin (check 2 names it when a pinned body calls it); a pin's
//! body is then scanned by check 1. A call that text cannot name
//! (a fn parameter, dynamic dispatch) gets its known targets
//! pinned by hand with a comment, and the unnameable name goes
//! on [`ALLOW_NAMES`] with the reason. Never allowlist a crate
//! function that walks a collection: allowlisted names skip both
//! checks. The [`ALLOW_VERBS`] table holds check-1 exceptions,
//! one row per walked receiver with its bound; a row that matches
//! no walk fails as stale.
//!
//! Failure mode: both tests collect every violation before
//! failing, so one run names the whole gap.

use crate::test_support::split_sources::item_body;
use std::collections::{BTreeMap, BTreeSet};

/// Hand-written Births-reachable functions as `file|item`
/// rows with `item_body` naming (`Type::method` or free `name`).
/// Roots are the D2 wrapper, preparation, the D3 drains and the
/// per-pass taint sweep; check 2 grew the rest to fixpoint (one
/// row per row the test named, resolved to the called
/// definition). Non-empty is pinned
/// (`births_pinned_list_is_nonempty`).
const PINNED: &[&str] = &[
    // Pass roots.
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::decide_joint_births",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::prepare_joint_births",
    "src/discovery/inventory_coordinator/semantics/joint/birth_origin.rs|associate_birth_origins",
    "src/discovery/inventory_coordinator/semantics/joint/birth_origin.rs|may_reoffer_unmatched_receipt",
    "src/discovery/inventory_coordinator/semantics/joint/birth_origin.rs|BirthAssociation::origin_key",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::tick_reseed_cooldowns",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::queue_reseed_for_awaiting_feeds",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::run_births_tail",
    // Indexed-queue and fault-injection helpers the roots call.
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::take_forced_prepare_refusal",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::note_release_pending",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::push_joint_reseed",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_reseed_pending",
    "src/semantics_objects/journal.rs|JournalAdapter::sweep_expired_taints",
    // Pass accounting and disposition (called by the roots).
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::observe_births_pass_outcome",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::defer_batch_outcome",
    "src/discovery/inventory_coordinator/semantics/joint.rs|deferred_disposition",
    "src/discovery/inventory_coordinator/semantics/joint.rs|refuse_unlinked_joint_births",
    "src/discovery/inventory_coordinator/semantics/joint.rs|note_prepare_birth_drop",
    "src/discovery/inventory_coordinator/semantics/joint.rs|disclose_s1_birth_refusal",
    "src/discovery/inventory_coordinator/semantics/joint.rs|disclose_s1_birth_deferred",
    "src/discovery/inventory_coordinator/semantics/joint.rs|birth_reoffer_keys",
    "src/discovery/inventory_coordinator/semantics/joint.rs|index_batch_entries",
    "src/discovery/inventory_coordinator/semantics/joint.rs|retry_without_admission_deferral",
    "src/discovery/inventory_coordinator/semantics/joint.rs|PreparedAdmission::defers_birth",
    "src/discovery/inventory_coordinator/semantics/joint.rs|BirthRefusal::transient",
    "src/discovery/inventory_coordinator/semantics/joint.rs|BirthRefusal::deferred_reason",
    "src/discovery/inventory_coordinator/semantics/joint.rs|BirthRefusal::reason",
    "src/discovery/inventory_coordinator/semantics/joint.rs|PreparedSemanticBatch::current_receipts",
    "src/discovery/inventory_coordinator/semantics.rs|SemanticBindingSet::find_by_image",
    "src/discovery/inventory_coordinator/semantics.rs|SemanticCallerBinding::caller",
    "src/semantics_objects/joint_driver.rs|RawProvenance::validate_owner",
    "src/semantics_objects/joint_driver.rs|RawQuantumRefusal::is_owner_refusal",
    "src/semantics_objects/joint_driver.rs|RawQuantumRefusal::code",
    "src/semantics_objects/joint_driver.rs|JointCaptureOwner::adapter",
    "src/semantics_objects/joint_driver.rs|CollectedCallOrigin::in_quantum",
    "src/semantics_objects/joint_driver/collected_call_origin.rs|CollectedCallOrigin::quantum",
    "src/semantics_objects/joint_driver.rs|IngestedRaw::matches_admission",
    "src/semantics_objects/joint_driver.rs|IngestedRaw::matches_retained_admission",
    "src/semantic_capture.rs|count_birth_receipts",
    "src/semantic_capture.rs|CurrentPartitionReceipt::birth_quantum",
    "src/semantic_capture.rs|CurrentPartitionReceipt::birth_retry",
    "src/semantic_capture.rs|CurrentPartitionReceipt::matches_birth_admission",
    "src/semantic_capture.rs|CurrentPartitionReceipt::image",
    "src/semantic_capture.rs|CurrentPartitionReceipt::endpoint",
    "src/semantic_capture.rs|CurrentPartitionReceipt::instances",
    "src/semantic_capture.rs|RetainedBirthWitness::matches_original",
    // Registry probes, plans and grants (called by the pass).
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::sync_reseed_membership",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::admitted_feed_is_s1only",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_reselect_segment_doomed",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_reselect_stuck_barred",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_reselect_unhealthy",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_registration_plan",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_upgrade_block",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_reseed_eligible",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_doomed_awaiting",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::reseed_session_healthy",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::peek_healthy_duplicate",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::admitted_feed_is_s1only",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::joint_reselect_segment_doomed",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::joint_reselect_stuck_barred",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::joint_reselect_unhealthy",
    "src/discovery/caller_registry/instance_input/joint_grant_storage.rs|JointReceiptReservation::install",
    "src/discovery/caller_registry/registry_gaps.rs|CallerRegistry::record_gap",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::journal_binding",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::collected_origin",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::plain_s1",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::h0_ordinal",
    // Retained births, journal slices, staging ticks.
    "src/inventory/semantics/joint.rs|RetainedJointBirths::reserve_for_current",
    "src/inventory/semantics/joint.rs|RetainedJointBirths::order_for_native_reads",
    "src/inventory/semantics/joint.rs|RetainedBirthSlot::accepts",
    "src/inventory/semantics/joint.rs|RetainedBirthSlot::take_absence",
    "src/semantics_objects/journal.rs|JournalAdapter::taint_expired",
    "src/semantics_objects/journal.rs|JournalAdapter::sweep_prune_pending_slice",
    "src/semantics_objects/journal.rs|JournalAdapter::sweep_purge_pending_slice",
    "src/semantics_objects/journal.rs|JournalAdapter::successor_backoff_for",
    "src/semantics_objects/journal.rs|JournalAdapter::matches_retained_admission",
    "src/semantics_objects/journal.rs|next_member_after",
    "src/semantics_key_use.rs|JointStaging::tick_reseed_cooldown",
    "src/semantics_key_use.rs|JointStaging::tick_backlog_stuck",
    "src/semantics_key_use.rs|JointStaging::backlog_head_stuck",
    "src/semantics_key_use.rs|JointStaging::take_expired_backlog_head",
    "src/semantics_key_use.rs|JointStaging::lift_settled_stuck_bar",
    "src/semantics_key_use.rs|JointStaging::needs_tick",
    "src/semantics_key_use.rs|JointStaging::reseed_eligible",
    "src/semantics_key_use.rs|JointStaging::reseed_doomed_awaiting",
    "src/semantics_objects/credit.rs|Credit::slice",
    "src/semantics_objects/credit.rs|Credit::pay",
    "src/semantics_objects/journal/seal_inputs.rs|Tracked::edit",
    // Test-only oracles named from production text (their scans
    // are the documented differential; verbs allowlisted below).
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::tick_coverage_holds",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::reseed_coverage_holds",
    // Hand-pinned closure targets: the `consume` fn parameter's
    // machine ends (see the machine's Births arm).
    "src/inventory/semantics/joint/machine.rs|SessionMachineIo::consume_birth",
    "src/inventory/semantics/joint/machine.rs|SessionMachineIo::consume_birth_at_q",
    "src/inventory/semantics/joint/machine.rs|SessionMachineIo::live",
    "src/inventory/semantics/joint/machine.rs|SessionMachineIo::live_at_q",
    // Producers, capture and window (called by the roots).
    "src/attach.rs|SessionDrainProducers::native_domain",
    "src/attach.rs|SessionDrainProducers::journal_linked",
    "src/attach.rs|SessionDrainProducers::same_producers",
    "src/attach.rs|SessionDrainProducers::matches_events",
    "src/semantics_objects/joint_driver.rs|JointCaptureOwner::adapter_mut",
    "src/discovery/inventory_coordinator/semantics/joint.rs|JointLossWindow::observe",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::note_journal_linked",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::disclose_joint_journal_unavailable_once",
    // Plans, grants and staging (called by the pass).
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::validated_position",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|JointRegistrationPlan::is_healthy_duplicate",
    "src/discovery/caller_registry/instance_input/joint_grants.rs|CallerRegistry::latch_birth_capacity",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|CallerRegistry::joint_staged_key",
    "src/discovery/caller_registry/instance_input/input_accessors.rs|CallerRegistry::staged_row_could_mint",
    "src/discovery/caller_registry/registry_basics.rs|CallerRegistry::semantic_storage_reserver",
    "src/discovery/caller_registry/registry_basics.rs|CallerRegistry::reserve_semantic_storage",
    "src/discovery/inventory_coordinator/semantics.rs|SemanticCallerBinding::provider_for_endpoint",
    "src/discovery/inventory_coordinator/semantics.rs|SemanticCallerBinding::image",
    "src/inventory/semantics/joint.rs|RetainedJointBirths::reserve_at",
    "src/inventory/semantics/joint.rs|RetainedJointBirth::ready",
    "src/semantics_objects/journal/ledger.rs|StagingLedger::matches_unconverted_original",
    "src/semantics_key_use.rs|StagedCall::charged_bytes",
    "src/semantics_key_use.rs|JointStaging::reselect_segment_doomed",
    "src/semantics_key_use.rs|JointStaging::reseed_stuck_barred",
    "src/semantics_key_use.rs|JointStaging::release_or_pend",
    "src/semantics_key_use.rs|JointStaging::upgrade_eligible",
    "src/semantics_key_use.rs|JointStaging::upgrade_block",
    "src/semantic_capture.rs|CurrentPartitionReceipt::into_birth_candidate",
    "src/semantic_capture.rs|CurrentPartitionReceipt::matches_admitted_partition",
    "src/semantic_capture.rs|CommittedAbsenceBirth::matches_current",
    "src/semantic_capture.rs|RetainedBirthWitness::receipt",
    "src/semantic_capture.rs|RetainedBirthWitness::matches_admitted",
    "src/semantics_objects/journal.rs|JournalDomainProof::matches_admitted",
    "src/semantics_objects/journal.rs|JournalAdapter::unindex_claim",
    "src/semantics_objects/journal.rs|JournalAdapter::successor_backoff",
    "src/semantics_objects/journal.rs|JournalAdapter::predecessor_claimed",
    "src/semantics_objects/journal.rs|JournalAdapter::retained_admission_entry",
    "src/semantics_objects/journal.rs|JournalAdapter::identity_claimed",
    "src/semantics_objects/journal.rs|JournalAdapter::sweep_prune_deque",
    "src/semantics_objects/journal.rs|next_after",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::owned_storage_bytes",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::joint_resource_origin",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::provider_module",
    // Batch 3: callees check 2 named in round 3 (receiver or
    // arity verified at each call site; overloaded names pin
    // every live definition so no same-name body escapes).
    "src/discovery/caller_registry/instance_input/joint_grants.rs|CallerRegistry::take_held_capacity_blocker_if_new",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::held_feed_is_healthy_duplicate",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_reseed_will_accept",
    "src/discovery/caller_registry/instance_input/instance_retirement.rs|CallerRegistry::negatives_matching",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::image_router_triple",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::index_grant_insert",
    "src/semantics_objects/journal.rs|disposes_unclaimable_original",
    "src/semantics_objects/journal.rs|identity_of_begin",
    "src/inventory/semantics/joint/machine.rs|SessionMachineIo::live_owner",
    "src/attach.rs|Session::collected_finish_discovery_domain",
    "src/attach.rs|CollectedFinishQ::matches_owner",
    "src/semantics_objects/joint_driver.rs|CollectedLedgerBinding::matches_owner",
    "src/attach/detailed_identity.rs|ProofSession::same_allocation",
    "src/discovery/engine.rs|TraceWorkTicket::same_allocation",
    "src/events.rs|EventsDomain::same_allocation",
    "src/events.rs|DiscoveryDomain::same_allocation",
    "src/discovery/inventory_coordinator/semantics/joint.rs|JointLossWindow::accumulate",
    "src/discovery/inventory_coordinator/semantics/joint.rs|JointLossWindow::flush_row",
    "src/discovery/inventory_coordinator/semantics/joint.rs|JointLossWindow::reset",
    "src/semantics_edge/resources.rs|SemanticResourcePool::reserver",
    "src/inventory/semantics.rs|SemanticProviderTarget::matches",
    "src/inventory/semantics/joint.rs|RetainedJointBirths::capacity_charge",
    "src/semantics_objects/journal/ledger.rs|StagingLedger::matches_reservation",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::unconverted_original",
    "src/semantics_objects/journal.rs|JournalDomainProof::object_domain",
    "src/semantics_objects/journal.rs|JournalDomainProof::reseed_supersedes",
    "src/semantics_objects/journal/ledger.rs|StagingLedger::release_collected",
    "src/semantics_objects/journal/ledger.rs|StagingLedger::release",
    "src/semantics_key_use.rs|StagedCall::release",
    "src/attach/image_query.rs|ImageScanProof::file_slot",
    "src/attach/image_query.rs|ImageAbsenceProof::file_slot",
    "src/attach.rs|RetainedStaticTarget::retirement_lease",
    "src/discovery/identity.rs|RetainedInventoryTarget::retirement_lease",
    "src/attach/inventory/capture.rs|NativeDomainId::journal_tag",
    "src/attach/detailed_identity.rs|Session::trace_proof",
    "src/semantics_objects/journal/ledger.rs|StagingLedger::key",
    // Batch 4: round-4 names (plus joint_upgrade_eligible,
    // dropped from batch 3 by mistake). Marginalia: the
    // ebpf-common pins are one-line Copy accessors on the
    // validated journal records; the ValidatedJournalAbandon
    // same-name siblings were read (one-line journal_uXX
    // getters) but have no call site in a pinned body.
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_upgrade_eligible",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::s1_facts",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::journal_return_ns",
    "src/discovery/caller_registry/instance_input/admitted_types.rs|AdmittedInstanceCall::journal_call_fingerprint",
    "src/semantics_key_use.rs|JointStaging::reselect_refusal",
    "src/events.rs|EventsConsumptionCut::producer_bound",
    "src/events.rs|discovery_drain_positions",
    "src/events.rs|EventDrain::consumption_cut",
    "src/kinds.rs|object_descriptor",
    "src/semantics_objects/joint_driver.rs|JointResourceOrigin::invocation",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::held_feed_is_not_s1only",
    "src/trace.rs|function_name",
    "src/semantics_objects/journal.rs|fingerprint_names_shape",
    "src/semantics_objects/journal.rs|fingerprint_matches_event",
    "src/semantics_objects/journal.rs|JournalAdapter::fallback_wait",
    "src/semantics_objects/journal.rs|end_agrees_with_begin",
    "src/semantics_objects/journal.rs|JournalAdapter::binding_incarnations",
    "src/semantics_objects/journal.rs|shape_of_entry",
    "src/semantics_objects/journal.rs|JournalDomainKey::same_binding",
    "src/semantics_objects/journal.rs|SessionDrainGrant::matches_producers",
    "src/semantics_objects/journal.rs|is_neutral_function",
    "src/attach.rs|Session::matches_collected_finish_q",
    "src/attach.rs|CollectedFinishQ::events_stop",
    "src/attach.rs|CollectedFinishQ::discovery_stop",
    "src/attach.rs|CollectedFinishQ::covers_events_bounds",
    "src/attach.rs|Session::drain_producers",
    "src/semantics_objects/joint_driver.rs|JointCaptureOwner::ledger",
    "src/discovery/caller_registry/instance_input/instance_retirement.rs|NegativeScope::probe",
    "src/semantics_objects/journal/ledger.rs|StagingLedger::release_role",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::release_role",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::key_slot",
    "src/semantics_objects/journal/reservations.rs|Role::index",
    "src/discovery/inventory_coordinator/semantics/joint.rs|is_capacity_cause",
    "src/discovery/handle_table.rs|TableHandle::arc",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::entry_ns",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::image_cookie",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::slot",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::descriptor",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::pid_tgid",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::image_exec",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::slot_id",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::call_flags",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::user_type",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalEnd::payload_base",
    // Batch 5: round-5 names. positions/consumer/discarded are
    // ring-source trait methods whose every impl was read (aya
    // forwards, staged arithmetic, scripted test-only); they
    // live in ALLOW_NAMES with that reason instead of pins.
    "src/semantics_objects/journal.rs|stamp_agrees",
    "src/semantics_objects/journal.rs|returned_words_agree",
    "src/semantics_objects/journal.rs|returned_fields_agree",
    "src/semantics_objects/journal.rs|tail_u32",
    "src/semantics_objects/journal.rs|tail_u64",
    "src/semantics_objects/journal.rs|ReturnedWords::of_fingerprint",
    "src/semantics_objects/journal.rs|ReturnedWords::of_event",
    "src/semantics_objects/journal.rs|EntryWords::of_begin",
    "src/semantics_objects/journal.rs|JournalAdapter::key_is_live",
    "src/semantics_objects/journal.rs|JournalAdapter::binding_incarnations_by_scan",
    "src/semantics_objects/journal.rs|CallFingerprint::identity",
    "src/semantics_objects/journal.rs|BootstrapReceipt::birth_cut",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::release_role_step",
    "src/semantics_objects/journal/reservations.rs|node_slot",
    "src/semantics_objects/journal/reservations.rs|node_lane",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::key_bucket",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::indexed",
    "src/attach.rs|drain_linkage_from_sealed",
    "src/attach.rs|SessionDrainProducers::events_id",
    "src/attach.rs|Session::events_domain",
    "src/attach/stop_gate.rs|StopGate::quiescent",
    "src/events.rs|EventsConsumptionCut::within_producer_bound",
    "src/kinds.rs|function_id",
    "crates/ebpf-common/src/object_journal.rs|journal_u64",
    "crates/ebpf-common/src/object_journal.rs|journal_u32",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalEnd::tail_absent",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::requested_pair",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalEnd::payload_tail",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::input_word",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::input_status",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::entry_stamp",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::entry_ip",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalEnd::payload_bytes",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::layout",
    // Batch 6: round-6 names.
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::session_word",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::session_status",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::entry_mechanism",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalBegin::capture",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalEnd::length",
    "crates/ebpf-common/src/object_journal.rs|ValidatedJournalEnd::compact",
    "crates/ebpf-common/src/lib.rs|return_allows_mechanism",
    "src/semantics_objects/journal.rs|JournalAdapter::image_taint_blocks",
    "src/semantics_objects/journal.rs|returned_word_fits_layout",
    "src/semantics_objects/journal.rs|async_get_id_capture_gain",
    "src/semantics_objects/journal/reservations.rs|LeafBudget::remaining",
    "src/semantics_objects/journal/reservations.rs|node_code",
    "src/semantics_objects/journal/reservations.rs|index_hash",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::id_bucket",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::free_push",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::clear_vacated_slot",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::chain_unlink_step",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::budgeted_slot_snapshot",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::budgeted_occ_head",
    "src/events.rs|EventsConsumptionCut::same_cursor",
    "src/events.rs|EventsDomain::id",
    "src/attach/stop_gate.rs|StopGate::word",
    // Births tail work items: the reseed queue's cursorized
    // items, the journal clear slice, the router re-arm slice and
    // its at-cap retry sweep, and the re-offer execution.
    "src/discovery/caller_registry/instance_input/joint_registration.rs|ReseedWork::fresh",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_reseed_waiting",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::pop_joint_reseed",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::requeue_joint_reseed_front",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::finish_joint_reseed",
    "src/discovery/inventory_coordinator.rs|InventoryCoordinator::tick_reseed_cooldowns",
    "src/discovery/inventory_coordinator.rs|InventoryCoordinator::queue_reseed_for_awaiting_feeds",
    "src/semantics_objects/journal.rs|JournalAdapter::tick_fallback_backoff",
    "src/semantics_objects/journal.rs|JournalAdapter::image_key_extent",
    "src/semantics_objects/journal.rs|JournalAdapter::clear_bootstraps_slice",
    "src/semantic_capture.rs|SemanticCapture::open_rearm",
    "src/semantic_capture.rs|SemanticCapture::rearm_image_slice",
    "src/discovery/instances.rs|InstanceRouter::open_rearm",
    "src/discovery/instances.rs|InstanceRouter::rearm_image_slice",
    "src/discovery/instances.rs|InstanceRouter::rearm_birth_retry",
    "src/discovery/instances.rs|InstanceRouter::arm_birth_retry",
    "src/discovery/instances.rs|InstanceRouter::sweep_retry_corpse",
    "src/discovery/instances.rs|InstanceRouter::next_retry_arm",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::execute_birth_reoffer",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::disclose_birth_reoffer_exhausted",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::disclose_birth_reoffer_declined",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::disclose_birth_reoffer_ttl_exhausted",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::note_birth_reoffer_armed",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::note_reoffer_no_evict",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_image_router_registered",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_image_router_birth_stranded",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_image_router_evict_safe",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::joint_image_router_evict_unsafe_reason",
    "src/semantic_capture.rs|SemanticCapture::current_routers_for",
    "src/semantic_capture.rs|SemanticCapture::reoffer_birth_for",
    "src/discovery/instances.rs|InstanceRouter::image_retired",
    "src/discovery/instances.rs|RetirementLedger::retired",
    "src/discovery/instances.rs|RetirementLedger::index",
    "src/discovery/instances.rs|InstanceRouter::current_instances",
    "src/discovery/instances.rs|InstanceRouter::evict_for_birth_reoffer",
    "src/discovery/caller_registry/instance_input/joint_feeds.rs|CallerRegistry::note_evict_unsafe_once",
    "src/discovery/caller_registry/instance_input/instance_fold.rs|CallerRegistry::registration_decision",
    "src/semantics_key_use.rs|JointStaging::selected_receipt",
    "src/semantics_objects/journal.rs|JournalAdapter::fallback_pass_clock",
    "src/semantics_objects/journal.rs|JournalAdapter::mint_uses_successor",
    "src/semantics_objects/journal.rs|JournalAdapter::note_binding_domain_tag",
    "src/semantics_objects/journal.rs|JournalAdapter::note_ended_mark",
    "src/discovery/instances.rs|InstanceRouter::reoffer_spent",
    "src/discovery/instances.rs|InstanceRouter::drop_reoffer",
    "src/discovery/instances.rs|InstanceRouter::drop_carry",
    "src/discovery/instances.rs|InstanceRouter::debug_check_absent_subset",
    // Test-only oracles named from production text inside
    // cfg(test) debug assertions (differential, never on the
    // shipped Births path).
    "src/semantics_objects/journal.rs|JournalAdapter::resolve_binding_tag_by_scan",
    "src/semantics_objects/journal.rs|JournalAdapter::orphaned_claims_by_scan",
    // Taint expiry sweep: cursor reset and ownership probe.
    "src/semantics_objects/journal.rs|JournalAdapter::reset_sweep_cursors",
    "src/semantics_objects/journal.rs|JournalAdapter::sweep_owns",
    // Batch 7: round-7 names (closure).
    "src/semantics_objects/journal/reservations.rs|LeafBudget::try_charge",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::occ_unlink_known",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::budgeted_next",
    "src/semantics_objects/journal/reservations.rs|ReservationTable::budgeted_head",
    // Re-offer unit cost, the oversized refusal and the unarmed-retry
    // disclosure (all called by the tail), and the prune's survivor
    // predicate.
    "src/discovery/inventory_coordinator/semantics/joint.rs|birth_reoffer_units",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::disclose_birth_reoffer_oversized",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::disclose_retry_unarmed_at_cap",
    "src/semantic_capture.rs|SemanticCapture::reoffer_partitions",
    "src/discovery/instances.rs|InstanceRouter::reoffer_partitions",
    "src/semantic_capture.rs|SemanticCapture::take_retry_unarmed_at_cap",
    "src/discovery/instances.rs|InstanceRouter::take_retry_unarmed_at_cap",
    "src/discovery/caller_registry/registry_gaps.rs|CallerRegistry::record_gap_repeated",
    "src/semantics_objects/journal.rs|claim_survives_expiry",
    "src/discovery/inventory_coordinator/semantics/joint.rs|InventoryCoordinator::record_retry_unarmed_at_cap",
];

/// Names check 2 accepts without a pin (reasons head each
/// group). Only std/alloc/core/anyhow methods, walk verbs and
/// unnameable call positions live here — never a crate function
/// that could walk a collection (those get pins, whose bodies
/// check 1 then scans). Walk verbs are listed here so check 2
/// stays a name-closure check; check 1 polices the verbs.
const ALLOW_NAMES: &[&str] = &[
    // Walk verbs: policed by check 1 (collection-qualified),
    // not by name here.
    // verb, see check 1.
    "iter",
    "iter_mut",
    "into_iter",
    "keys",
    "values",
    "values_mut",
    "drain",
    "retain",
    "collect",
    "find",
    "find_map",
    "filter",
    "filter_map",
    "position",
    "rposition",
    "any",
    "all",
    "count",
    "sum",
    "fold",
    "reduce",
    "for_each",
    "partition",
    "nth",
    "min",
    "max",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "sort_unstable_by",
    "sort_unstable_by_key",
    "try_fold",
    "try_for_each",
    "dedup",
    // std/alloc/core container and smart-pointer methods: no walk.
    // std container.
    "push",
    "push_back",
    "push_front",
    "pop",
    "pop_back",
    "pop_front",
    "insert",
    "remove",
    "swap_remove",
    "get",
    "get_mut",
    "entry",
    "or_default",
    "or_insert",
    "or_insert_with",
    "and_modify",
    "len",
    "is_empty",
    "clear",
    "truncate",
    "reserve",
    "with_capacity",
    "contains",
    "contains_key",
    "first",
    "pop_first",
    "first_key_value",
    "last",
    "split_off",
    "append",
    "extend",
    "as_slice",
    "as_mut_slice",
    "make_contiguous",
    // Option/Result combinators: no walk.
    // std combinator.
    "map",
    "map_err",
    "and_then",
    "or_else",
    "unwrap",
    "unwrap_or",
    "unwrap_or_else",
    "unwrap_or_default",
    "expect",
    "ok",
    "err",
    "ok_or",
    "ok_or_else",
    "is_some",
    "is_none",
    "is_ok",
    "is_err",
    "as_ref",
    "as_mut",
    "as_deref",
    "transpose",
    "flatten",
    "zip",
    "cloned",
    "copied",
    "by_ref",
    // std adapter.
    "enumerate",
    "chain",
    "flat_map",
    "step_by",
    "skip",
    "peekable",
    "fuse",
    "rev",
    "cycle",
    // std probe.
    "binary_search",
    "binary_search_by_key",
    // std convert.
    "drop",
    // Clone/convert/format/int-cell: no walk.
    // std convert.
    "clone",
    "to_string",
    "into",
    "from",
    "from_iter",
    "default",
    "new",
    "get_or_insert",
    "get_or_insert_with",
    "replace",
    "take",
    "set",
    "saturating_add",
    "saturating_mul",
    "saturating_sub",
    "checked_add",
    "checked_sub",
    "as_str",
    "as_bytes",
    // Time/instant: no walk.
    // std time.
    "now",
    "elapsed",
    "duration_since",
    "as_secs",
    "as_millis",
    // More std: predicates, fallible folds, capacities, windows.
    // std combinator.
    "is_some_and",
    // std iterator.
    "next",
    "next_back",
    // std container.
    "try_reserve",
    "try_reserve_exact",
    // std integer predicate.
    "is_multiple_of",
    // Local closure, not a function: its body sits inside the
    // already-scanned pinned caller (staged_row_could_mint).
    // local closure; scanned with its caller.
    "staged_mapping",
    // Trait accessor: TraceIo::proof (Session impl read: a
    // one-line forward to Session::trace_proof, which is
    // pinned above and scanned by check 1). Production has
    // the one Session implementor; the rest are test I/O.
    // trait accessor forward; target pinned.
    "proof",
    // std convert.
    "try_from",
    // std option.
    "as_deref_mut",
    // std slice.
    "join",
    // anyhow context.
    "context",
    // std atomic.
    "try_update",
    // std ptr.
    "read_unaligned",
    "as_ptr",
    // std slice.
    "copy_from_slice",
    // std integer predicate.
    "is_power_of_two",
    // std once.
    "get_or_init",
    // Ring-source traits (RecordSource/BoundedRecordSource):
    // every impl read (aya forwards, staged arithmetic over
    // stored positions, scripted test-only); no walk.
    // ring-source trait; impls read, no walk.
    "positions",
    "consumer",
    "discarded",
    // std convert.
    "from_le_bytes",
    "try_into",
    // std atomic.
    "compare_exchange",
    // std integer arithmetic.
    "wrapping_mul",
    "rotate_left",
    // std slice.
    "windows",
    "chunks",
    // Unnameable call positions (targets pinned by hand above).
    // fn parameter; machine consume ends pinned.
    "consume",
    // More std: ranges, pointers, combinators, cells, hashing.
    // std container.
    "range",
    "range_mut",
    // std pointer.
    "ptr_eq",
    // std combinator.
    "map_or",
    "then_some",
    "or",
    // std convert.
    "wrapping_add",
    "wrapping_sub",
    "checked_mul",
    "swap",
    // std container.
    "front",
    "back",
    // std combinator.
    "is_none_or",
    "inspect_err",
    "inspect",
    // std hash.
    "hasher",
    "hash_one",
    // Visit-meter notes (test-only Cell increments behind
    // #[cfg(test)] call sites; verified one-line shapes that walk
    // nothing — the meter the twins assert on).
    // meter note.
    "note_registry_visits",
    "note_instance_visits",
    "note_births_visits",
    "note_seal_apply_visits",
    "meter_router_visits",
    // Trivial field accessors (verified one-line shapes; a walk
    // hiding behind one of these names would need review — the
    // pin test names every new call site on failure).
    // trivial accessor.
    "domain",
    "pin",
    "scope_current",
    "module",
    "events",
    "mode",
    "generation",
    "reservation",
    "label",
    "capacity",
];

/// Check-1 exceptions: (file, item, walk, bound), where walk is
/// the hit label (`receiver.verb` or `for-in receiver`). A pinned
/// body that walks a named collection must appear here, one row
/// per walked receiver, with the reason that walk is bounded;
/// anything else fails check 1, and a row matching no walk fails
/// as stale.
const ALLOW_VERBS: &[(&str, &str, &str, &str)] = &[
    // Births-tail slices: each walk is cut by its caller's bound
    // (pinned by the machine-driven and live-capture tail twins).
    (
        "src/discovery/instances.rs",
        "InstanceRouter::open_rearm",
        "observed.range",
        "edge probe: one next_back over the image's own rows",
    ),
    (
        "src/discovery/instances.rs",
        "InstanceRouter::rearm_image_slice",
        "observed.range",
        "one owner's rows, take(limit + 1); limit is the tail's units left",
    ),
    (
        "src/discovery/instances.rs",
        "InstanceRouter::rearm_image_slice",
        "files.into_iter",
        "the slice collected above, take(limit)",
    ),
    (
        "src/discovery/instances.rs",
        "InstanceRouter::sweep_retry_corpse",
        "birth_retry.range",
        "one next() per examined row, RETRY_SWEEP_PER_PASS rows per scan pass",
    ),
    // Birth re-offer nested walks: the key's current partitions and
    // the routers they name. The tail charges each re-offer one unit
    // plus two per partition before it runs (`birth_reoffer_units`:
    // the naming walk and the eviction), and refuses one past
    // `BIRTH_REOFFER_MAX_UNITS`; every router walk below visits each
    // router once with a constant number of indexed probes (bucket
    // rows stop at the second).
    (
        "src/discovery/instances.rs",
        "InstanceRouter::current_instances",
        "partitions.iter",
        "the naming walk: the key's current partitions, one tail unit each",
    ),
    (
        "src/discovery/instances.rs",
        "InstanceRouter::evict_for_birth_reoffer",
        "partitions.iter",
        "the eviction: the evicted key's current partitions, one tail unit each",
    ),
    (
        "src/discovery/instances.rs",
        "InstanceRouter::evict_for_birth_reoffer",
        "evicted.iter",
        "the evicted key's retained observations, at most KEYS_PER_PROCESS_FILE (4)",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_registered",
        "routers.iter",
        "one probe per router of the re-offered key (one per partition)",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_evict_safe",
        "routers.iter",
        "one grant probe per router (one per partition)",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_evict_safe",
        "for-in routers",
        "one bucket probe per router (one per partition)",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_evict_safe",
        "for-in bucket",
        "a second bucket row returns at once: at most two rows",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_evict_unsafe_reason",
        "routers.iter",
        "one grant probe per router (one per partition)",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_evict_unsafe_reason",
        "for-in routers",
        "one bucket probe per router (one per partition)",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::joint_image_router_evict_unsafe_reason",
        "for-in bucket",
        "a second bucket row returns at once: at most two rows",
    ),
    (
        "src/discovery/inventory_coordinator/semantics/joint.rs",
        "InventoryCoordinator::disclose_birth_reoffer_ttl_exhausted",
        "for-in routers",
        "one quorum mint and one row per router (one per partition)",
    ),
    // Point lookups: an Option combinator on one probed entry.
    (
        "src/semantics_objects/journal.rs",
        "JournalAdapter::binding_incarnations",
        "latest.filter",
        "Option::filter on the one binding_latest entry probed above",
    ),
    // Test-only differential oracles: they scan on purpose
    // (cfg(test) only, never on the Births path) to prove the D3
    // queues/indexes match a full scan.
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::tick_coverage_holds",
        "semantics.values",
        "test-only differential oracle",
    ),
    (
        "src/discovery/caller_registry/instance_input/joint_feeds.rs",
        "CallerRegistry::reseed_coverage_holds",
        "semantics.values",
        "test-only differential oracle",
    ),
    (
        "src/semantics_objects/journal.rs",
        "JournalAdapter::binding_incarnations_by_scan",
        "for-in siblings",
        "test-only differential oracle",
    ),
    (
        "src/semantics_objects/journal.rs",
        "JournalAdapter::resolve_binding_tag_by_scan",
        "for-in keys",
        "test-only differential oracle",
    ),
];

/// Named growing collections check 1 watches: a walk verb
/// applied to one of these field names (or a local aliasing
/// one) fails unless allowlisted above.
const FIELDS: &[&str] = &[
    "records",
    "semantics",
    "by_key",
    "by_image",
    "negatives",
    "negative_scope",
    "semantic_bindings",
    "claimant_keys",
    "claims_by_key",
    "birth_retry",
    "joint_grants",
    "key_by_image_router",
    "grant_by_image_router",
    "tick_queue",
    "reseed_queue",
    "awaiting",
    "stash",
    "jobs",
    "modules_by_key",
    // Growing key stores: per-image key lists and the binding index. Only
    // point/indexed access appears in pinned bodies today; a future direct
    // walk trips check 1. (Reservation `slots` deliberately NOT watched:
    // key_slot's unindexed arm is the owner's measured fallback for
    // oversized tables, outside the D3-named collections; noted.)
    "image_keys",
    "binding_latest",
    // Births-tail tables: router observations and the retry and
    // re-offer tables, and the tail's own work queues.
    "observed",
    "birth_reoffers",
    "reoffer_expiry",
    "joint_reseed_queue",
    "births_reoffer_queue",
    // Taint expiry index and the restamp carry: popped by due
    // row, probed by key, never walked on the Births path.
    "taint_expiry",
    "sweep_carried",
    "sweep_pending",
    // Nested rows a birth re-offer walks: the key's current
    // partitions and retained ranges, and the routers vector the
    // registry probes and quorum mints walk. The tail charges each
    // partition (twice: naming walk and eviction) before it runs.
    "partitions",
    "ranges",
    "routers",
    // Open re-arm stamps: probed by image, never walked.
    "rearm_opened",
];

/// Walk verbs check 1 forbids on [`FIELDS`] (and check 2 reads
/// from [`ALLOW_NAMES`] instead of naming).
const VERBS: &[&str] = &[
    "iter",
    "iter_mut",
    "into_iter",
    "keys",
    "values",
    "values_mut",
    "drain",
    "range",
    "range_mut",
    "retain",
    "collect",
    "find",
    "find_map",
    "filter",
    "filter_map",
    "position",
    "rposition",
    "any",
    "all",
    "count",
    "sum",
    "fold",
    "reduce",
    "for_each",
    "try_fold",
    "try_for_each",
    "partition",
    "nth",
    "min",
    "max",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "sort_unstable_by",
    "sort_unstable_by_key",
    "dedup",
];

/// Keywords the callee extractor skips (never calls).
const KEYWORDS: &[&str] = &[
    "if", "else", "for", "while", "loop", "match", "return", "break", "continue", "in", "impl",
    "fn", "struct", "enum", "mod", "use", "const", "static", "let", "mut", "ref", "move", "where",
    "as", "dyn", "crate", "self", "super", "true", "false", "async", "await", "try", "union",
    "unsafe", "extern", "pub", "type", "trait",
];

/// Blank comments, strings, chars and attributes (length
/// preserving): checks read code only, never prose.
fn strip_prose(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut index = 0;
    let blank = |out: &mut Vec<u8>, from: usize, upto: usize| {
        for slot in &mut out[from..upto] {
            if *slot != b'\n' {
                *slot = b' ';
            }
        }
    };
    while index < bytes.len() {
        let rest = &bytes[index..];
        if rest.starts_with(b"//") {
            let end = rest
                .iter()
                .position(|b| *b == b'\n')
                .map_or(rest.len(), |p| p + 1);
            blank(&mut out, index, index + end);
            index += end;
        } else if rest.starts_with(b"/*") {
            let mut end = 2;
            let mut depth = 1;
            while index + end < bytes.len() && depth > 0 {
                if bytes[index + end..].starts_with(b"/*") {
                    depth += 1;
                    end += 2;
                } else if bytes[index + end..].starts_with(b"*/") {
                    depth -= 1;
                    end += 2;
                } else {
                    end += 1;
                }
            }
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'r'
            && rest.len() > 1
            && (rest[1] == b'"' || rest[1] == b'#')
            && rest[1..]
                .iter()
                .find(|b| **b != b'#')
                .is_some_and(|b| *b == b'"')
        {
            let mut hashes = 0;
            while rest.len() > 1 + hashes && rest[1 + hashes] == b'#' {
                hashes += 1;
            }
            let mut end = 1 + hashes + 1;
            let closer: Vec<u8> = std::iter::once(b'"')
                .chain(std::iter::repeat_n(b'#', hashes))
                .collect();
            while index + end < bytes.len() && !bytes[index + end..].starts_with(&closer) {
                end += 1;
            }
            end = (end + closer.len()).min(bytes.len() - index);
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'"' {
            let mut end = 1;
            while index + end < bytes.len() {
                if bytes[index + end] == b'\\' {
                    end += 2;
                } else if bytes[index + end] == b'"' {
                    end += 1;
                    break;
                } else {
                    end += 1;
                }
            }
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'\'' && rest.len() > 2 && (rest[1] == b'\\' || rest[2] == b'\'') {
            let end = if rest[1] == b'\\' {
                rest.iter().position(|b| *b == b'\'').map_or(2, |p| p + 1)
            } else {
                3
            };
            blank(&mut out, index, index + end);
            index += end;
        } else if rest[0] == b'#' && rest.len() > 1 && rest[1] == b'[' {
            let mut end = 2;
            let mut depth = 1;
            while index + end < bytes.len() && depth > 0 {
                if bytes[index + end] == b'[' {
                    depth += 1;
                } else if bytes[index + end] == b']' {
                    depth -= 1;
                }
                end += 1;
            }
            blank(&mut out, index, index + end);
            index += end;
        } else {
            index += 1;
        }
    }
    String::from_utf8(out).expect("blanking preserves UTF-8 boundaries")
}

/// Lowercase-starting identifiers followed by `(` (skipping an
/// optional turbofish): every direct call text can name.
/// Uppercase names (constructors, variants, types) never match;
/// macros (`name!`) never match; keywords are excluded.
fn callee_names(stripped: &str) -> BTreeSet<String> {
    let bytes = stripped.as_bytes();
    let mut names = BTreeSet::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_lowercase() || byte == b'_' {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            let name = &stripped[start..index];
            let mut cursor = index;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor] == b'<' {
                let mut depth = 0;
                while cursor < bytes.len() {
                    if bytes[cursor] == b'<' {
                        depth += 1;
                    } else if bytes[cursor] == b'>' {
                        depth -= 1;
                        if depth == 0 {
                            cursor += 1;
                            break;
                        }
                    }
                    cursor += 1;
                }
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
            }
            if cursor < bytes.len()
                && bytes[cursor] == b'('
                && name != "_"
                && !KEYWORDS.contains(&name)
            {
                names.insert(name.to_string());
            }
        } else if byte.is_ascii_alphanumeric() {
            // Skip uppercase-led (or digit-led) identifiers whole:
            // matching mid-identifier tails would invent calls.
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
        } else {
            index += 1;
        }
    }
    names
}

/// Zero-argument methods a receiver is seen through: they hand
/// back the same collection (or a copy of it), so a walk on their
/// result walks the collection.
const ADAPTERS: &[&str] = &[
    "as_ref",
    "as_mut",
    "as_deref",
    "as_deref_mut",
    "as_slice",
    "as_mut_slice",
    "borrow",
    "borrow_mut",
    "clone",
    "to_vec",
    "to_owned",
    "unwrap",
];

/// Point lookups: one element of a watched collection by key or
/// index. The element is itself walked only after an unwrap
/// ([`UNWRAPS`]) or inside a projecting closure ([`PROJECTORS`]);
/// the bare `Option` they return iterates at most once, so
/// `get(k).iter()` is no walk.
const POINT_LOOKUPS: &[&str] = &["get", "get_mut"];

/// Unwraps that hand back a point lookup's element (the nested
/// collection itself).
const UNWRAPS: &[&str] = &["unwrap", "expect", "unwrap_or_default"];

/// `Option` combinators whose closure receives a point lookup's
/// element: their closure parameters alias the nested collection.
const PROJECTORS: &[&str] = &[
    "map",
    "and_then",
    "map_or",
    "map_or_else",
    "is_some_and",
    "is_none_or",
    "filter",
    "inspect",
];

/// The collection a point lookup reads (`watched.get(k)`, seen
/// through `&`, parentheses and the zero-argument [`ADAPTERS`] other
/// than an unwrap), or `None` when the expression is no point
/// lookup on a watched receiver.
fn point_lookup_root(expr: &syn::Expr, locals: &BTreeSet<String>) -> Option<String> {
    match expr {
        syn::Expr::MethodCall(call) => {
            let method = call.method.to_string();
            if POINT_LOOKUPS.contains(&method.as_str()) && call.args.len() == 1 {
                receiver_name(&call.receiver, locals)
            } else if call.args.is_empty()
                && ADAPTERS.contains(&method.as_str())
                && !UNWRAPS.contains(&method.as_str())
            {
                point_lookup_root(&call.receiver, locals)
            } else {
                None
            }
        }
        syn::Expr::Reference(reference) => point_lookup_root(&reference.expr, locals),
        syn::Expr::Paren(paren) => point_lookup_root(&paren.expr, locals),
        syn::Expr::Group(group) => point_lookup_root(&group.expr, locals),
        _ => None,
    }
}

/// Methods that answer a scalar about a collection: a local bound
/// from one is a number or a flag, never an alias.
const SCALARS: &[&str] = &[
    "len",
    "is_empty",
    "contains",
    "contains_key",
    "is_some",
    "is_none",
    "is_some_and",
    "is_none_or",
    "is_ok",
    "is_err",
    "hasher",
];

/// The names a pattern binds.
fn pat_bindings(pat: &syn::Pat) -> BTreeSet<String> {
    struct Bindings(BTreeSet<String>);
    impl<'ast> syn::visit::Visit<'ast> for Bindings {
        fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
            self.0.insert(pat.ident.to_string());
            syn::visit::visit_pat_ident(self, pat);
        }
    }
    let mut bindings = Bindings(BTreeSet::new());
    syn::visit::Visit::visit_pat(&mut bindings, pat);
    bindings.0
}

/// Whether an expression reads a watched collection (or part of
/// one) at its root: a [`FIELDS`] member or a watched local, seen
/// through method chains (any arguments), indexing, `&`, `*`,
/// parentheses and `?`. A scalar answer ([`SCALARS`]) ends it.
fn reads_watched(expr: &syn::Expr, locals: &BTreeSet<String>) -> bool {
    match expr {
        syn::Expr::Field(field) => match &field.member {
            syn::Member::Named(ident) if FIELDS.contains(&ident.to_string().as_str()) => true,
            _ => reads_watched(&field.base, locals),
        },
        syn::Expr::Path(path) => {
            path.qself.is_none()
                && path.path.segments.len() == 1
                && locals.contains(&path.path.segments[0].ident.to_string())
        }
        syn::Expr::MethodCall(call) => {
            !SCALARS.contains(&call.method.to_string().as_str())
                && reads_watched(&call.receiver, locals)
        }
        syn::Expr::Index(index) => reads_watched(&index.expr, locals),
        syn::Expr::Reference(reference) => reads_watched(&reference.expr, locals),
        syn::Expr::Paren(paren) => reads_watched(&paren.expr, locals),
        syn::Expr::Group(group) => reads_watched(&group.expr, locals),
        syn::Expr::Try(attempt) => reads_watched(&attempt.expr, locals),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            reads_watched(&unary.expr, locals)
        }
        _ => false,
    }
}

/// Locals bound from a watched collection, to fixpoint: `let`,
/// `if let` / `while let`, `match` arms and `for` patterns whose
/// source reads one ([`reads_watched`]). Structural, so layout and
/// destructuring never hide an alias. Parameters named like a
/// [`FIELDS`] collection count as watched locals from the start.
struct Aliases {
    locals: BTreeSet<String>,
    grew: bool,
}

impl Aliases {
    fn bind(&mut self, pat: &syn::Pat, source: &syn::Expr) {
        if !reads_watched(source, &self.locals) {
            return;
        }
        for name in pat_bindings(pat) {
            if name != "self" && self.locals.insert(name) {
                self.grew = true;
            }
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for Aliases {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init {
            self.bind(&local.pat, &init.expr);
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_let(&mut self, expr: &'ast syn::ExprLet) {
        self.bind(&expr.pat, &expr.expr);
        syn::visit::visit_expr_let(self, expr);
    }
    fn visit_expr_match(&mut self, expr: &'ast syn::ExprMatch) {
        for arm in &expr.arms {
            self.bind(&arm.pat, &expr.expr);
        }
        syn::visit::visit_expr_match(self, expr);
    }
    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.bind(&expr.pat, &expr.expr);
        syn::visit::visit_expr_for_loop(self, expr);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        // A projecting closure over a point lookup's element: its
        // parameters alias the nested collection.
        if PROJECTORS.contains(&call.method.to_string().as_str())
            && point_lookup_root(&call.receiver, &self.locals).is_some()
        {
            for arg in &call.args {
                if let syn::Expr::Closure(closure) = arg {
                    for input in &closure.inputs {
                        for name in pat_bindings(input) {
                            if name != "self" && self.locals.insert(name) {
                                self.grew = true;
                            }
                        }
                    }
                }
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

/// The collection a walk's receiver names: a [`FIELDS`] member, a
/// watched local, or a zero-argument [`FIELDS`] accessor
/// (`partitions()`), seen through `&`, `*`, parentheses, `?` and
/// [`ADAPTERS`]. Anything else (a call with arguments, a scalar)
/// is not a collection the check names.
fn receiver_name(expr: &syn::Expr, locals: &BTreeSet<String>) -> Option<String> {
    match expr {
        syn::Expr::Field(field) => match &field.member {
            syn::Member::Named(ident) => {
                let name = ident.to_string();
                FIELDS.contains(&name.as_str()).then_some(name)
            }
            syn::Member::Unnamed(_) => None,
        },
        syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => {
            let name = path.path.segments[0].ident.to_string();
            locals.contains(&name).then_some(name)
        }
        syn::Expr::MethodCall(call) if call.args.is_empty() => {
            let method = call.method.to_string();
            if FIELDS.contains(&method.as_str()) {
                Some(method)
            } else if ADAPTERS.contains(&method.as_str()) || UNWRAPS.contains(&method.as_str()) {
                receiver_name(&call.receiver, locals).or_else(|| {
                    UNWRAPS
                        .contains(&method.as_str())
                        .then(|| point_lookup_root(&call.receiver, locals))
                        .flatten()
                })
            } else {
                None
            }
        }
        // `expect(msg)`, `unwrap_or(v)` and `unwrap_or_else(f)` unwrap
        // like `unwrap()`: through a point lookup they name the nested
        // collection.
        syn::Expr::MethodCall(call)
            if call.args.len() == 1
                && (call.method == "expect"
                    || call.method == "unwrap_or"
                    || call.method == "unwrap_or_else") =>
        {
            receiver_name(&call.receiver, locals)
                .or_else(|| point_lookup_root(&call.receiver, locals))
        }
        syn::Expr::Reference(reference) => receiver_name(&reference.expr, locals),
        syn::Expr::Paren(paren) => receiver_name(&paren.expr, locals),
        syn::Expr::Group(group) => receiver_name(&group.expr, locals),
        // `get(k)?` unwraps the point lookup like `unwrap()`.
        syn::Expr::Try(attempt) => receiver_name(&attempt.expr, locals)
            .or_else(|| point_lookup_root(&attempt.expr, locals)),
        syn::Expr::Unary(unary) if matches!(unary.op, syn::UnOp::Deref(_)) => {
            receiver_name(&unary.expr, locals)
        }
        _ => None,
    }
}

/// The watched collection an index bound measures: `<watched>.len()`,
/// a local bound from one (`let n = o.partitions.len()`), or either
/// inside arithmetic (`len() - 1`) or parentheses.
fn length_root(
    expr: &syn::Expr,
    locals: &BTreeSet<String>,
    lengths: &BTreeMap<String, String>,
) -> Option<String> {
    match expr {
        syn::Expr::MethodCall(call) if call.method == "len" && call.args.is_empty() => {
            receiver_name(&call.receiver, locals)
        }
        syn::Expr::Path(path) if path.qself.is_none() && path.path.segments.len() == 1 => lengths
            .get(&path.path.segments[0].ident.to_string())
            .cloned(),
        syn::Expr::Binary(binary)
            if matches!(
                binary.op,
                syn::BinOp::Add(_) | syn::BinOp::Sub(_) | syn::BinOp::Mul(_) | syn::BinOp::Div(_)
            ) =>
        {
            length_root(&binary.left, locals, lengths)
                .or_else(|| length_root(&binary.right, locals, lengths))
        }
        syn::Expr::Paren(paren) => length_root(&paren.expr, locals, lengths),
        syn::Expr::Group(group) => length_root(&group.expr, locals, lengths),
        _ => None,
    }
}

/// Token fallback for a macro body that does not parse as
/// expressions (`matches!(x, Pattern)`): flag `name . verb` and
/// `name ( ) . verb` token runs on a watched name. Tokens carry no
/// layout, so line breaks cannot hide the run.
fn token_walks(
    tokens: proc_macro2::TokenStream,
    locals: &BTreeSet<String>,
    found: &mut Vec<(String, usize)>,
) {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = tokens.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        match tree {
            TokenTree::Group(group) => token_walks(group.stream(), locals, found),
            TokenTree::Ident(ident) => {
                let name = ident.to_string();
                if !(FIELDS.contains(&name.as_str()) || locals.contains(&name)) {
                    continue;
                }
                let mut next = at + 1;
                if let Some(TokenTree::Group(call)) = trees.get(next)
                    && call.delimiter() == Delimiter::Parenthesis
                    && call.stream().is_empty()
                {
                    next += 1;
                }
                if let (Some(TokenTree::Punct(dot)), Some(TokenTree::Ident(verb))) =
                    (trees.get(next), trees.get(next + 1))
                    && dot.as_char() == '.'
                    && VERBS.contains(&verb.to_string().as_str())
                {
                    found.push((format!("{name}.{verb}"), verb.span().start().line));
                }
            }
            _ => {}
        }
    }
}

/// Check-1 hits over one parsed body: (label, body line). A label
/// is `receiver.verb` for a walk verb on a watched receiver, or
/// `for-in receiver` for a `for` loop directly over one. Macro
/// bodies are walked as expressions when they parse, else by the
/// token fallback.
struct Hits {
    locals: BTreeSet<String>,
    /// Locals bound from a watched length (`let n = x.len()`): an
    /// index loop bounded by one walks the collection.
    lengths: BTreeMap<String, String>,
    found: Vec<(String, usize)>,
}

impl<'ast> syn::visit::Visit<'ast> for Hits {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let verb = call.method.to_string();
        if VERBS.contains(&verb.as_str())
            && let Some(receiver) = receiver_name(&call.receiver, &self.locals)
        {
            self.found.push((
                format!("{receiver}.{verb}"),
                call.method.span().start().line,
            ));
        }
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        if let Some(receiver) = receiver_name(&expr.expr, &self.locals) {
            self.found.push((
                format!("for-in {receiver}"),
                expr.for_token.span.start().line,
            ));
        }
        // An index loop over a watched collection's length walks it
        // as surely as an iterator does, the length spelled directly,
        // through a length local or inside arithmetic.
        if let syn::Expr::Range(range) = &*expr.expr
            && let Some(end) = range.end.as_deref()
            && let Some(receiver) = length_root(end, &self.locals, &self.lengths)
        {
            self.found.push((
                format!("for-index {receiver}"),
                expr.for_token.span.start().line,
            ));
        }
        syn::visit::visit_expr_for_loop(self, expr);
    }
    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let Some(init) = &local.init
            && let Some(collection) = length_root(&init.expr, &self.locals, &self.lengths)
        {
            for name in pat_bindings(&local.pat) {
                self.lengths.insert(name, collection.clone());
            }
        }
        syn::visit::visit_local(self, local);
    }
    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        // `while i < x.len()` (or `x.len() > i`) walks by index.
        if let syn::Expr::Binary(binary) = &*expr.cond {
            let bound = match binary.op {
                syn::BinOp::Lt(_) | syn::BinOp::Le(_) | syn::BinOp::Ne(_) => {
                    length_root(&binary.right, &self.locals, &self.lengths)
                }
                syn::BinOp::Gt(_) | syn::BinOp::Ge(_) => {
                    length_root(&binary.left, &self.locals, &self.lengths)
                }
                _ => None,
            };
            if let Some(receiver) = bound {
                self.found.push((
                    format!("while-index {receiver}"),
                    expr.while_token.span.start().line,
                ));
            }
        }
        syn::visit::visit_expr_while(self, expr);
    }
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        use syn::parse::Parser;
        let parsed = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
            .parse2(mac.tokens.clone());
        match parsed {
            Ok(exprs) => {
                for expr in &exprs {
                    syn::visit::Visit::visit_expr(self, expr);
                }
            }
            Err(_) => token_walks(mac.tokens.clone(), &self.locals, &mut self.found),
        }
    }
}

/// Check 1 over one body's source text: every walk the allow rows
/// for `(file, item)` do not name, plus the allow rows that matched
/// nothing (stale bounds fail too). The body is parsed with `syn`,
/// so line breaks, chain layout and destructuring never hide a
/// walk.
fn walk_hits(
    file: &str,
    item: &str,
    body: &str,
    allow: &[(&str, &str, &str, &str)],
) -> (Vec<(String, usize)>, Vec<String>) {
    let parsed: syn::Item = syn::parse_str(body)
        .unwrap_or_else(|error| panic!("d4: {file} {item} does not parse: {error}"));
    let mut aliases = Aliases {
        locals: FIELDS.iter().map(|field| (*field).to_string()).collect(),
        grew: true,
    };
    while aliases.grew {
        aliases.grew = false;
        syn::visit::Visit::visit_item(&mut aliases, &parsed);
    }
    let mut hits = Hits {
        locals: aliases.locals,
        lengths: BTreeMap::new(),
        found: Vec::new(),
    };
    syn::visit::Visit::visit_item(&mut hits, &parsed);
    let rows: Vec<&str> = allow
        .iter()
        .filter(|(f, i, _, _)| *f == file && *i == item)
        .map(|(_, _, label, _)| *label)
        .collect();
    let stale = rows
        .iter()
        .filter(|label| !hits.found.iter().any(|(hit, _)| hit == *label))
        .map(|label| (*label).to_string())
        .collect();
    let unlisted = hits
        .found
        .into_iter()
        .filter(|(hit, _)| !rows.contains(&hit.as_str()))
        .collect();
    (unlisted, stale)
}

#[test]
fn births_pinned_list_is_nonempty() {
    assert!(!PINNED.is_empty(), "D4 pins the Births closure by hand");
}

/// Split one `file|item` row.
fn split_pin(row: &str) -> (&str, &str) {
    row.split_once('|')
        .unwrap_or_else(|| panic!("d4: bad pin row {row:?}"))
}

#[test]
fn births_bodies_scan_no_growing_collection() {
    let mut violations = Vec::new();
    for row in PINNED {
        let (file, item) = split_pin(row);
        let (unlisted, stale) = walk_hits(file, item, item_body(file, item), ALLOW_VERBS);
        for (hit, line) in unlisted {
            violations.push(format!("{file} {item}:{line}: walks a collection ({hit})"));
        }
        for label in stale {
            violations.push(format!(
                "{file} {item}: allow row `{label}` matches no walk"
            ));
        }
    }
    let pinned: BTreeSet<&str> = PINNED.iter().copied().collect();
    for (file, item, label, _) in ALLOW_VERBS {
        if !pinned.contains(format!("{file}|{item}").as_str()) {
            violations.push(format!(
                "allow row {file} {item} `{label}` names no pinned body"
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "collection walks in Births bodies (pin a bound or remove):\n{}",
        violations.join("\n")
    );
}

/// Negative controls for check 1: walks a line-local text scan
/// missed must fail the syn walk, whatever the layout.
#[test]
fn births_walk_check_refuses_planted_walks() {
    let planted = |body: &str| walk_hits("planted.rs", "planted", body, &[]).0;
    // A rustfmt-style multiline chain over a watched table.
    let multiline = "fn planted(&self) -> usize {\n    let scanned = self\n        .observed\n        .iter()\n        .filter(|(key, _)| key.1 != 0)\n        .count();\n    scanned\n}";
    assert_eq!(planted(multiline), vec![("observed.iter".to_string(), 4)]);
    // A destructuring alias walked by a `for` loop.
    let destructured = "fn planted(&self, key: u64) {\n    if let Some(rows) = self.observed.get(&key) {\n        for row in rows {\n            let _ = row;\n        }\n    }\n}";
    assert_eq!(planted(destructured), vec![("for-in rows".to_string(), 3)]);
    // An accessor walked across lines, and a walk inside a macro.
    let accessor = "fn planted(o: &Observation) -> usize {\n    o\n        .partitions()\n        .iter()\n        .count()\n}";
    assert_eq!(planted(accessor), vec![("partitions.iter".to_string(), 4)]);
    let in_macro = "fn planted(&self) {\n    debug_assert!(self\n        .birth_retry\n        .values()\n        .all(|retry| retry.armed > 0));\n}";
    assert_eq!(
        planted(in_macro),
        vec![("birth_retry.values".to_string(), 4)]
    );
    // A macro body that does not parse as expressions (a match
    // guard) still trips through the token fallback.
    let guarded = "fn planted(&self) -> bool {\n    matches!(self\n        .observed\n        .iter()\n        .next(), Some(x) if x.1.len() > 0)\n}";
    assert_eq!(planted(guarded), vec![("observed.iter".to_string(), 4)]);
    // A scalar answer is no alias, and a field name reused by a
    // local is not the field.
    let scalar = "fn planted(&self) -> usize {\n    let n = self.observed.len();\n    let registration = row.registration.filter(|at| *at > 0);\n    n.max(registration.unwrap_or(0))\n}";
    assert_eq!(planted(scalar), Vec::<(String, usize)>::new());
    // The re-offer naming walk itself: the real body, without its
    // allow row, must fail.
    let file = "src/discovery/instances.rs";
    let item = "InstanceRouter::current_instances";
    let (unlisted, _) = walk_hits(file, item, item_body(file, item), &[]);
    assert!(
        unlisted.iter().any(|(hit, _)| hit == "partitions.iter"),
        "the naming walk trips check 1 without its row: {unlisted:?}"
    );
    // An allow row names exactly the walk it bounds: a matching row
    // clears it, a row for a walk the body lacks is stale.
    let rows = [
        ("planted.rs", "planted", "observed.iter", "planted bound"),
        (
            "planted.rs",
            "planted",
            "observed.keys",
            "planted stale row",
        ),
    ];
    let (unlisted, stale) = walk_hits("planted.rs", "planted", multiline, &rows);
    assert!(unlisted.is_empty(), "the matching row clears the walk");
    assert_eq!(stale, vec!["observed.keys".to_string()]);
    // A layout change never changes the verdict.
    let flat = "fn planted(&self) -> usize { let scanned = self.observed.iter().filter(|(key, _)| key.1 != 0).count(); scanned }";
    assert_eq!(planted(flat), vec![("observed.iter".to_string(), 1)]);
    // A point lookup's element walked directly through an unwrap,
    // or through `expect`, is the nested collection.
    let point = "fn planted(&self, key: u64) -> usize {\n    self.image_keys.get(&(key, 0)).unwrap().iter().count()\n}";
    assert_eq!(planted(point), vec![("image_keys.iter".to_string(), 2)]);
    let expect = "fn planted(&self, key: u64) -> usize {\n    self.image_keys\n        .get(&(key, 0))\n        .expect(\"present\")\n        .iter()\n        .count()\n}";
    assert_eq!(planted(expect), vec![("image_keys.iter".to_string(), 5)]);
    // ... or inside a projecting closure.
    let projected = "fn planted(&self, key: u64) -> usize {\n    self.image_keys\n        .get(&(key, 0))\n        .map(|keys| keys.iter().count())\n        .unwrap_or(0)\n}";
    assert_eq!(planted(projected), vec![("keys.iter".to_string(), 4)]);
    // An index loop over a watched length walks it.
    let indexed = "fn planted(o: &Observation) {\n    for i in 0..o.partitions.len() {\n        let _ = o.partitions[i];\n    }\n}";
    assert_eq!(
        planted(indexed),
        vec![("for-index partitions".to_string(), 2)]
    );
    // The adjacent spellings: an aliased length, arithmetic on the
    // length, a while index loop, and the unwrap_or / unwrap_or_else
    // / `?` projections of a point lookup.
    let aliased = "fn planted(o: &Observation) {\n    let n = o.partitions.len();\n    for i in 0..n {\n        let _ = o.partitions[i];\n    }\n}";
    assert_eq!(
        planted(aliased),
        vec![("for-index partitions".to_string(), 3)]
    );
    let arithmetic = "fn planted(o: &Observation) {\n    for i in 0..o.partitions.len() - 1 {\n        let _ = o.partitions[i];\n    }\n}";
    assert_eq!(
        planted(arithmetic),
        vec![("for-index partitions".to_string(), 2)]
    );
    let whiled = "fn planted(o: &Observation) {\n    let mut i = 0;\n    while i < o.partitions.len() {\n        i += 1;\n    }\n}";
    assert_eq!(
        planted(whiled),
        vec![("while-index partitions".to_string(), 3)]
    );
    let or = "fn planted(&self, key: u64, none: &Vec<u64>) -> usize {\n    self.image_keys.get(&(key, 0)).unwrap_or(none).iter().count()\n}";
    assert_eq!(planted(or), vec![("image_keys.iter".to_string(), 2)]);
    let or_else = "fn planted(&self, key: u64, none: &Vec<u64>) -> usize {\n    self.image_keys.get(&(key, 0)).unwrap_or_else(|| none).iter().count()\n}";
    assert_eq!(planted(or_else), vec![("image_keys.iter".to_string(), 2)]);
    let tried = "fn planted(&self, key: u64) -> Option<usize> {\n    Some(self.image_keys.get(&(key, 0))?.iter().count())\n}";
    assert_eq!(planted(tried), vec![("image_keys.iter".to_string(), 2)]);
    // The bare Option a point lookup or an end probe returns
    // iterates at most once: no walk.
    let option = "fn planted(&self, key: u64) -> usize {\n    let a = self.observed.get(&key).iter().count();\n    let b = self.observed.get(&key).into_iter().count();\n    a + b\n}";
    assert_eq!(planted(option), Vec::<(String, usize)>::new());
}

#[test]
fn births_closure_lists_every_direct_callee() {
    let pinned: BTreeSet<&str> = PINNED
        .iter()
        .map(|row| split_pin(row).1.rsplit("::").next().unwrap_or(row))
        .collect();
    let allowed: BTreeSet<&str> = ALLOW_NAMES.iter().copied().collect();
    let mut violations = Vec::new();
    for row in PINNED {
        let (file, item) = split_pin(row);
        let body = item_body(file, item);
        let stripped = strip_prose(body);
        for name in callee_names(&stripped) {
            if !pinned.contains(name.as_str()) && !allowed.contains(name.as_str()) {
                violations.push(format!("{file} {item} calls unlisted `{name}`"));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "callees a pinned body names that are neither pinned nor allowlisted \
         (pin the function or allowlist the name with a reason):\n{}",
        violations.join("\n")
    );
}
