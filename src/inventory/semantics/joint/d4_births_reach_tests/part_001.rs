use callee_scan::{callee_names, strip_prose};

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
    "src/discovery/caller_registry/instance_input/joint_reselect.rs|CallerRegistry::joint_reselect_segment_doomed",
    "src/discovery/caller_registry/instance_input/joint_reselect.rs|CallerRegistry::joint_reselect_stuck_barred",
    "src/discovery/caller_registry/instance_input/joint_reselect.rs|CallerRegistry::joint_reselect_unhealthy",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_registration_plan",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_upgrade_block",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_reseed_eligible",
    "src/discovery/caller_registry/instance_input/joint_registration.rs|CallerRegistry::joint_doomed_awaiting",
    "src/discovery/caller_registry/instance_input/instance_retirement.rs|InstanceRecord::may_be_proved_again",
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
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::unindex_claim",
    "src/semantics_objects/journal.rs|JournalAdapter::successor_backoff",
    "src/semantics_objects/journal.rs|JournalAdapter::predecessor_claimed",
    "src/semantics_objects/journal.rs|JournalAdapter::retained_admission_entry",
    "src/semantics_objects/journal.rs|JournalAdapter::identity_claimed",
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::drop_expired_claims",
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
    "src/semantics_objects/journal/domains.rs|Domains::note_binding_domain_tag",
    "src/semantics_objects/journal/domains.rs|Domains::note_ended_mark",
    "src/discovery/instances.rs|InstanceRouter::reoffer_spent",
    "src/discovery/instances.rs|BirthRetryState::drop_reoffer",
    "src/discovery/inventory_coordinator/semantics/joint/birth_reoffer.rs|BirthReofferState::installed",
    "src/discovery/caller_registry/instance_input/staged_disposal.rs|StagedDisposalState::session_healthy",
    "src/discovery/caller_registry/registry_intake.rs|RegistryIntake::stage",
    "src/discovery/caller_registry/registry_intake.rs|RegistryIntake::staged",
    "src/discovery/instances.rs|minted_ids",
    "src/discovery/instances.rs|add",
    "src/discovery/caller_registry/registry_records.rs|RegistryRecords::edge",
    "src/discovery/caller_registry/registry_records.rs|RegistryRecords::module_id",
    "src/discovery/instances.rs|held_ranges",
    "src/discovery/instances.rs|Observations::of",
    "src/discovery/instances.rs|Observations::newest",
    "src/discovery/instances.rs|Observations::holds",
    "src/discovery/instances.rs|Observations::files_between",
    "src/discovery/instances.rs|Observations::evict",
    "src/discovery/instances.rs|Observations::drop_key",
    "src/discovery/instances.rs|Observations::take_carried",
    "src/discovery/instances.rs|RouterStanding::is_discredited",
    "src/discovery/instances.rs|RouterCounts::observed_evicted",
    "src/discovery/instances.rs|RouterCounts::retry_unarmed_at_cap",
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
    // The journal's stores: single reads and entry edits, and the
    // expiry's credit-paid claim drops.
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::by_key",
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::claims",
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::mark_prune_due",
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::note_expired",
    "src/semantics_objects/journal/claim_store.rs|ClaimStore::vacate",
    "src/semantics_objects/journal/domains.rs|Domains::binding_domain_tags",
    "src/semantics_objects/journal/domains.rs|Domains::binding_latest",
    "src/semantics_objects/journal/domains.rs|Domains::death_marks",
    "src/semantics_objects/journal/domains.rs|Domains::drop_pins",
    "src/semantics_objects/journal/domains.rs|Domains::end_era",
    "src/semantics_objects/journal/domains.rs|Domains::fallback_pass",
    "src/semantics_objects/journal/domains.rs|Domains::image_keys",
    "src/semantics_objects/journal/domains.rs|Domains::insert_key",
    "src/semantics_objects/journal/domains.rs|Domains::key_states",
    "src/semantics_objects/journal/domains.rs|Domains::note_quorum_mint",
    "src/semantics_objects/journal/domains.rs|Domains::quorum_mints",
    "src/semantics_objects/journal/domains.rs|Domains::reseed",
    "src/semantics_objects/journal/domains.rs|Domains::sightings",
    "src/semantics_objects/journal/domains.rs|Domains::tick_pass",
    "src/semantics_objects/journal/ingest/counters.rs|Diagnosis::note_taint_lift",
    "src/semantics_objects/journal/ingest/counters.rs|Diagnosis::note_uses_quorum",
    "src/semantics_objects/journal/staged.rs|Staged::open",
    "src/semantics_objects/journal/session_pins.rs|SessionPins::producers",
    "src/semantics_objects/journal/stream.rs|Stream::voided_through",
];

/// Names check 2 accepts without a pin (reasons head each
/// group). Only std/alloc/core/anyhow methods, walk verbs and
/// unnameable call positions live here — never a crate function
/// that could walk a collection (those get pins, whose bodies
/// check 1 then scans). Walk verbs are listed here so check 2
/// stays a name-closure check; check 1 polices the verbs.
const ALLOW_NAMES: &[&str] = &[
    // One pass over the batch, and only when a birth is refused:
    // it marks the calls that the refusal costs their details.
    "batch_extent",
    "lose_calls_of",
    "instance_of",
    // One keyed entry, or one move of the receipt in hand.
    "birth_check_was_cut",
    "end_birth_offer",
    "gave_up_on",
    "into_receipt",
    "retain_absence",
    // One indexed read of the caller's own record.
    "caller_pid",
    "record",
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
    // The lane's live gate (`lane/live_gate.rs`): one flag each.
    "gated",
    "finished",
    // The session's own parts: one field read each.
    "job",
    "started",
    "trace",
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
        "Observations::files_between",
        "observed.range",
        "one owner's rows: an edge probe, or take(limit + 1) with the tail's units left",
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
        "minted_ids",
        "partitions.iter",
        "the eviction: the evicted key's current partitions, one tail unit each",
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
