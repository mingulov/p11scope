//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/loader_gate/driver.rs

use scopekit_elf::{ElfAbi, SymbolFact};

use super::*;
use crate::discovery::identity::PinnedObjectId;
use crate::discovery::loader::LoaderContextSpec;
use crate::process::ProcessViewId;

fn driver() -> LoaderAckDriver {
    LoaderAckDriver::with_cells(GateCells::scripted().0, 4096).unwrap()
}

fn binding(object: u64) -> ExportBinding {
    ExportBinding {
        view: ProcessViewId::for_test(7),
        object: PinnedObjectId(object as u32),
        file_offset: 0x2100,
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        abi: ElfAbi::Lp64,
    }
}

fn drain_at(fence_q: u64) -> ConsumerDrain {
    ConsumerDrain {
        consumer: fence_q,
        busy_before_q: false,
    }
}

/// Drive one incarnation through useful work and full retirement: every
/// Engine queue charges and disposes, one scan registers and settles, one
/// export binds, releases and settles, and the native lease completes.
fn drive_to_fence(
    driver: &mut LoaderAckDriver,
    token: LoaderToken,
    fence_q: u64,
) -> LoaderRetirementFence {
    driver.activate(token).unwrap();
    driver.note_collected_record(token).unwrap();
    driver.note_record_dispatched(token).unwrap();
    driver.note_arm_scan_owed(token).unwrap();
    driver.note_arm_scan_served(token).unwrap();
    driver.note_mismatch_deferred(token).unwrap();
    driver.note_mismatch_settled(token).unwrap();
    driver.note_terminal_record_retained(token).unwrap();
    driver.note_terminal_record_dispatched(token).unwrap();
    driver.note_handoff_staged(token).unwrap();
    driver.note_handoff_moved(token).unwrap();
    driver.note_handoff_staged(token).unwrap();
    driver.note_handoff_rejected(token).unwrap();
    driver.note_scan_deferred(token).unwrap();
    driver.note_scan_settled(token).unwrap();
    let cookie = driver.note_export_bound(token, binding(9)).unwrap();
    driver.note_export_released(token, cookie).unwrap();
    driver.note_export_settled(token, cookie).unwrap();
    driver.note_short_acquired(token).unwrap();
    driver.note_state_inserted(token).unwrap();
    driver.note_state_removed(token, true).unwrap();
    driver.note_short_released(token).unwrap();
    let retirement = driver.begin_retirement(token).unwrap();
    driver.observe_closed_zero(&retirement).unwrap();
    driver.sample_q(&retirement, fence_q).unwrap();
    let drain = drain_at(fence_q);
    assert_eq!(
        driver.drain_prefix(&retirement, drain),
        Ok(PrefixOutcome::PrefixComplete)
    );
    driver.mint_fence(&retirement).unwrap()
}

#[test]
fn t_l3_fence_mints_after_close_zero_and_q_sample_then_settles() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    assert!(driver.replacement_blocked(token.slot()));
    let fence = drive_to_fence(&mut driver, token, 41);
    driver.note_link_cleanup(token, true).unwrap();
    let outcome = driver.finish_ack(&fence, drain_at(41));
    let LoaderFinishOutcome::Settled(receipt) = outcome else {
        panic!("a fully disposed retirement settles: {outcome:?}");
    };
    assert_eq!(receipt.slot(), token.slot());
    assert_eq!(receipt.retired_generation(), token.generation());
    assert_eq!(
        driver.slot_state(token.slot()),
        SlotView::Reclaimable {
            generation: token.generation()
        }
    );
    assert_eq!(driver.charged_contexts(), 0);
    assert!(!driver.replacement_blocked(token.slot()));
    assert_eq!(LoaderFinishOutcome::Settled(receipt).refusal_text(), None);
}

#[test]
fn t_l3_mint_requires_close_zero_and_q_sample() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    // No retirement cursor exists before activation closes over Active.
    assert_eq!(
        driver.begin_retirement(token),
        Err(LifetimeError::UnexpectedPhase {
            expected: "Active",
            actual: SlotPhase::Prepared,
        })
    );
    driver.activate(token).unwrap();
    let retirement = driver.begin_retirement(token).unwrap();
    assert_eq!(
        driver.mint_fence(&retirement),
        Err(LifetimeError::UnexpectedPhase {
            expected: "Draining",
            actual: SlotPhase::Closing,
        })
    );
    driver.observe_closed_zero(&retirement).unwrap();
    assert_eq!(
        driver.mint_fence(&retirement),
        Err(LifetimeError::UnexpectedPhase {
            expected: "Draining",
            actual: SlotPhase::ProducersQuiet,
        })
    );
    assert_eq!(driver.sample_q(&retirement, 7), Ok(()));
    assert_eq!(
        driver.sample_q(&retirement, 8),
        Err(LifetimeError::QAlreadyFixed)
    );
    driver.mint_fence(&retirement).unwrap();
}

#[test]
fn t_l3_close_zero_refuses_while_producers_active() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    driver.activate(token).unwrap();
    driver.note_short_acquired(token).unwrap();
    driver.note_state_inserted(token).unwrap();
    let retirement = driver.begin_retirement(token).unwrap();
    assert_eq!(
        driver.observe_closed_zero(&retirement),
        Err(LifetimeError::ProducersActive { short: 1, long: 1 })
    );
    driver.note_state_removed(token, true).unwrap();
    assert_eq!(
        driver.observe_closed_zero(&retirement),
        Err(LifetimeError::ProducersActive { short: 1, long: 0 })
    );
    driver.note_short_released(token).unwrap();
    driver.observe_closed_zero(&retirement).unwrap();
}

#[test]
fn t_l3_ack_refuses_while_each_queue_outstanding() {
    // One twin per model queue: a single outstanding charge refuses the
    // acknowledgement with the exact queue and count; disposition clears it.
    type Endpoint = fn(&mut LoaderAckDriver, LoaderToken) -> Result<(), LifetimeError>;
    let charges = [
        (
            QueueKind::Collected,
            LoaderAckDriver::note_collected_record as Endpoint,
            LoaderAckDriver::note_record_dispatched as Endpoint,
        ),
        (
            QueueKind::Pending,
            LoaderAckDriver::note_arm_scan_owed as Endpoint,
            LoaderAckDriver::note_arm_scan_served as Endpoint,
        ),
        (
            QueueKind::Deferred,
            LoaderAckDriver::note_mismatch_deferred as Endpoint,
            LoaderAckDriver::note_mismatch_settled as Endpoint,
        ),
        (
            QueueKind::TerminalBatch,
            LoaderAckDriver::note_terminal_record_retained as Endpoint,
            LoaderAckDriver::note_terminal_record_dispatched as Endpoint,
        ),
        (
            QueueKind::SelectionHandoff,
            LoaderAckDriver::note_handoff_staged as Endpoint,
            LoaderAckDriver::note_handoff_moved as Endpoint,
        ),
    ];
    for (queue, charge, dispose) in charges {
        let mut driver = driver();
        let token = driver.prepare_new().unwrap();
        driver.activate(token).unwrap();
        charge(&mut driver, token).unwrap();
        let retirement = driver.begin_retirement(token).unwrap();
        driver.observe_closed_zero(&retirement).unwrap();
        driver.sample_q(&retirement, 3).unwrap();
        let fence = driver.mint_fence(&retirement).unwrap();
        driver.note_link_cleanup(token, true).unwrap();
        assert_eq!(
            driver.finish_ack(&fence, drain_at(3)),
            LoaderFinishOutcome::Waiting(LifetimeError::RecordsPending { queue, count: 1 }),
            "one outstanding {queue:?} record refuses the acknowledgement"
        );
        dispose(&mut driver, token).unwrap();
        assert!(
            matches!(
                driver.finish_ack(&fence, drain_at(3)),
                LoaderFinishOutcome::Settled(_)
            ),
            "disposing the {queue:?} record settles"
        );
    }
    // The rejection dispose site clears handoff custody exactly like the move.
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    driver.activate(token).unwrap();
    driver.note_handoff_staged(token).unwrap();
    let retirement = driver.begin_retirement(token).unwrap();
    driver.observe_closed_zero(&retirement).unwrap();
    driver.sample_q(&retirement, 3).unwrap();
    let fence = driver.mint_fence(&retirement).unwrap();
    driver.note_link_cleanup(token, true).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(3)),
        LoaderFinishOutcome::Waiting(LifetimeError::RecordsPending {
            queue: QueueKind::SelectionHandoff,
            count: 1
        })
    );
    driver.note_handoff_rejected(token).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(3)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_ack_refuses_while_scans_outstanding() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 11);
    driver.note_scan_deferred(token).unwrap();
    driver.note_scan_deferred(token).unwrap();
    driver.note_link_cleanup(token, true).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(11)),
        LoaderFinishOutcome::Waiting(LifetimeError::ScansPending(2))
    );
    driver.note_scan_settled(token).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(11)),
        LoaderFinishOutcome::Waiting(LifetimeError::ScansPending(1))
    );
    driver.note_scan_settled(token).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(11)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_ack_refuses_while_descriptors_outstanding() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    // New binds stop when admission closes, so the leftover binds early
    // and stays outstanding through the fenced retirement.
    let cookie = driver.note_export_bound(token, binding(11)).unwrap();
    let fence = drive_to_fence(&mut driver, token, 13);
    driver.note_link_cleanup(token, true).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(13)),
        LoaderFinishOutcome::Waiting(LifetimeError::DescriptorsPending(1))
    );
    // Links close first; the charge stays until deferred dispatch settles.
    assert_eq!(
        driver.note_export_settled(token, cookie),
        Err(LifetimeError::LinksStillOpen)
    );
    driver.note_export_released(token, cookie).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(13)),
        LoaderFinishOutcome::Waiting(LifetimeError::DescriptorsPending(1))
    );
    driver.note_export_settled(token, cookie).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(13)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_ack_refuses_until_link_cleanup_recorded() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 17);
    // Cleanup is checked before queues: even with a record outstanding,
    // the missing cleanup names the refusal.
    driver.note_collected_record(token).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(17)),
        LoaderFinishOutcome::Waiting(LifetimeError::CleanupIncomplete)
    );
    driver.note_record_dispatched(token).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(17)),
        LoaderFinishOutcome::Waiting(LifetimeError::CleanupIncomplete)
    );
    let waiting = LoaderFinishOutcome::Waiting(LifetimeError::CleanupIncomplete);
    assert_eq!(
        waiting.refusal_text(),
        Some("loader retirement waits: link cleanup is not recorded".to_string())
    );
    driver.note_link_cleanup(token, true).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(17)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_failed_link_cleanup_abandons_until_a_later_success() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 19);
    driver.note_link_cleanup(token, false).unwrap();
    assert_eq!(
        driver.finish_ack(&fence, drain_at(19)),
        LoaderFinishOutcome::Abandoned(LifetimeError::CleanupFailed)
    );
    let abandoned = LoaderFinishOutcome::Abandoned(LifetimeError::CleanupFailed);
    assert_eq!(
            abandoned.refusal_text(),
            Some(
                "loader native retirement failed to prove completion: link cleanup failed; custody is retained; replacement admission is blocked"
                    .to_string()
            )
        );
    // A failed cleanup retains custody without quarantining: the phase
    // stays Draining and a later success may still complete.
    assert_eq!(driver.phase_of(token), Some(SlotPhase::Draining));
    assert!(driver.replacement_blocked(token.slot()));
    driver.note_link_cleanup(token, true).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(19)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_ack_waits_for_the_fixed_prefix_drain() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 23);
    driver.note_link_cleanup(token, true).unwrap();
    let short = ConsumerDrain {
        consumer: 22,
        busy_before_q: false,
    };
    assert_eq!(
        driver.finish_ack(&fence, short),
        LoaderFinishOutcome::Waiting(LifetimeError::DrainIncomplete {
            consumer: 22,
            fence_q: 23
        })
    );
    let busy = ConsumerDrain {
        consumer: 22,
        busy_before_q: true,
    };
    assert_eq!(
        driver.finish_ack(&fence, busy),
        LoaderFinishOutcome::Waiting(LifetimeError::ForeignBusyBeforeQ)
    );
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(23)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_second_ack_after_reclaim_finds_stale_token_never_successor() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 29);
    driver.note_link_cleanup(token, true).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(29)),
        LoaderFinishOutcome::Settled(_)
    ));
    // A repeated Finish settles idempotently: the slot is reclaimable for
    // the fence's own generation.
    assert_eq!(
        driver.finish_ack(&fence, drain_at(29)),
        LoaderFinishOutcome::AlreadySettled {
            slot: token.slot(),
            retired_generation: token.generation(),
        }
    );
    assert_eq!(
        LoaderFinishOutcome::AlreadySettled {
            slot: token.slot(),
            retired_generation: token.generation(),
        }
        .refusal_text(),
        None
    );
    // A successor reuses storage, never identity; the spent fence must not
    // name it.
    let successor = driver.prepare_new().unwrap();
    assert_eq!(successor.slot(), token.slot());
    assert_eq!(successor.generation(), token.generation() + 1);
    assert_eq!(
        driver.finish_ack(&fence, drain_at(29)),
        LoaderFinishOutcome::Abandoned(LifetimeError::StaleToken)
    );
    assert_eq!(
        LoaderFinishOutcome::Abandoned(LifetimeError::StaleToken).refusal_text(),
        Some("loader retirement fence is spent; the successor (if any) is untouched".to_string())
    );
    assert_eq!(driver.phase_of(successor), Some(SlotPhase::Prepared));
    assert_eq!(driver.phase_of(token), None);
}

#[test]
fn t_l3_finish_ack_refuses_foreign_fence_despite_settled_slot() {
    // Two Sessions retire their own slot-0 gen-1 incarnations. Driver A
    // settles first; presenting B's fence to A must abandon with a
    // foreign-domain refusal, never settle idempotently on A's
    // settlement. The settled pre-check validates the fence domain
    // before the slot state, like the acknowledgement itself.
    let mut driver_a = driver();
    let token_a = driver_a.prepare_new().unwrap();
    let fence_a = drive_to_fence(&mut driver_a, token_a, 59);
    driver_a.note_link_cleanup(token_a, true).unwrap();
    assert!(matches!(
        driver_a.finish_ack(&fence_a, drain_at(59)),
        LoaderFinishOutcome::Settled(_)
    ));
    let mut driver_b = driver();
    let token_b = driver_b.prepare_new().unwrap();
    assert_eq!(token_b.slot(), token_a.slot());
    assert_eq!(token_b.generation(), token_a.generation());
    let fence_b = drive_to_fence(&mut driver_b, token_b, 61);
    assert_eq!(
        driver_a.finish_ack(&fence_b, drain_at(61)),
        LoaderFinishOutcome::Abandoned(LifetimeError::ForeignDomain)
    );
    // The misrouted fence disturbs neither registry: A's settlement
    // still reports idempotently and B's own fence still settles.
    assert_eq!(
        driver_a.finish_ack(&fence_a, drain_at(59)),
        LoaderFinishOutcome::AlreadySettled {
            slot: token_a.slot(),
            retired_generation: token_a.generation(),
        }
    );
    driver_b.note_link_cleanup(token_b, true).unwrap();
    assert!(matches!(
        driver_b.finish_ack(&fence_b, drain_at(61)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_spent_fence_after_successor_settles_abandons_without_naming_it() {
    // Successor-settled twin of the stale token test above: the gen-1
    // fence abandons as stale once the slot sits reclaimable for gen 2,
    // and never names the successor's generation.
    let mut driver = driver();
    let first = driver.prepare_new().unwrap();
    let first_fence = drive_to_fence(&mut driver, first, 47);
    driver.note_link_cleanup(first, true).unwrap();
    assert!(matches!(
        driver.finish_ack(&first_fence, drain_at(47)),
        LoaderFinishOutcome::Settled(_)
    ));
    let successor = driver.prepare_new().unwrap();
    assert_eq!(successor.slot(), first.slot());
    assert_eq!(successor.generation(), first.generation() + 1);
    let successor_fence = drive_to_fence(&mut driver, successor, 53);
    driver.note_link_cleanup(successor, true).unwrap();
    assert!(matches!(
        driver.finish_ack(&successor_fence, drain_at(53)),
        LoaderFinishOutcome::Settled(_)
    ));
    assert_eq!(
        driver.finish_ack(&first_fence, drain_at(47)),
        LoaderFinishOutcome::Abandoned(LifetimeError::StaleToken)
    );
    // The settled generation's own fence still settles idempotently.
    assert_eq!(
        driver.finish_ack(&successor_fence, drain_at(53)),
        LoaderFinishOutcome::AlreadySettled {
            slot: successor.slot(),
            retired_generation: successor.generation(),
        }
    );
}

#[test]
fn t_l3_failed_native_removal_keeps_quarantine_and_refuses_replacement() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    driver.activate(token).unwrap();
    driver.note_short_acquired(token).unwrap();
    driver.note_state_inserted(token).unwrap();
    assert_eq!(
        driver.note_state_removed(token, false),
        Err(LifetimeError::StateDeleteFailed)
    );
    assert_eq!(driver.phase_of(token), Some(SlotPhase::Quarantined));
    assert_eq!(
        driver.begin_retirement(token),
        Err(LifetimeError::PermanentQuarantine)
    );
    assert!(driver.replacement_blocked(token.slot()));
    assert_eq!(driver.charged_contexts(), 1);
    // Releasing the short guard changes nothing: the long lease was never
    // refunded and quarantine is permanent.
    driver.note_short_released(token).unwrap();
    assert_eq!(
        driver.begin_retirement(token),
        Err(LifetimeError::PermanentQuarantine)
    );
    assert!(driver.replacement_blocked(token.slot()));
    assert_eq!(driver.charged_contexts(), 1);
}

#[test]
fn t_l3_quarantine_never_auto_reclaims_under_allocation_pressure() {
    let mut driver = driver();
    let quarantined = driver.prepare_new().unwrap();
    driver.activate(quarantined).unwrap();
    driver.note_short_acquired(quarantined).unwrap();
    driver.note_state_inserted(quarantined).unwrap();
    driver.note_state_removed(quarantined, false).unwrap_err();
    // Fill every other slot: the quarantined slot never frees, so no
    // successor token ever names it.
    let mut issued_slots = vec![quarantined.slot()];
    for _ in 1..super::super::lifetime::MAX_LIFETIME_SLOTS {
        issued_slots.push(driver.prepare_new().unwrap().slot());
    }
    assert_eq!(driver.prepare_new(), Err(LifetimeError::CapacityExhausted));
    assert_eq!(driver.charged_contexts(), 256);
    assert_eq!(
        issued_slots
            .iter()
            .filter(|slot| **slot == quarantined.slot())
            .count(),
        1
    );
    assert_eq!(driver.phase_of(quarantined), Some(SlotPhase::Quarantined));
    assert!(driver.replacement_blocked(quarantined.slot()));
    assert_eq!(
        driver.begin_retirement(quarantined),
        Err(LifetimeError::PermanentQuarantine)
    );
}

#[test]
fn t_l3_finish_waiting_keeps_custody_across_repeated_polls() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 31);
    driver.note_terminal_record_retained(token).unwrap();
    driver.note_link_cleanup(token, true).unwrap();
    let waiting = LoaderFinishOutcome::Waiting(LifetimeError::RecordsPending {
        queue: QueueKind::TerminalBatch,
        count: 1,
    });
    // Repeated Finish polls refuse identically: nothing is dropped, half
    // settled or auto-reclaimed between polls.
    for _ in 0..3 {
        assert_eq!(driver.finish_ack(&fence, drain_at(31)), waiting);
    }
    assert_eq!(driver.phase_of(token), Some(SlotPhase::Draining));
    driver.note_terminal_record_dispatched(token).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(31)),
        LoaderFinishOutcome::Settled(_)
    ));
}

#[test]
fn t_l3_abandoned_retirement_leaves_unrelated_contexts_untouched() {
    let mut driver = driver();
    let abandoned = driver.prepare_new().unwrap();
    driver.activate(abandoned).unwrap();
    driver.note_short_acquired(abandoned).unwrap();
    driver.note_state_inserted(abandoned).unwrap();
    driver.note_state_removed(abandoned, false).unwrap_err();
    // A sibling retires fully while the abandoned context stays
    // quarantined: no custody leaks across slots in either direction.
    let sibling = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, sibling, 37);
    driver.note_link_cleanup(sibling, true).unwrap();
    let outcome = driver.finish_ack(&fence, drain_at(37));
    let LoaderFinishOutcome::Settled(receipt) = outcome else {
        panic!("the unrelated sibling settles: {outcome:?}");
    };
    assert_eq!(receipt.slot(), sibling.slot());
    assert_eq!(driver.phase_of(abandoned), Some(SlotPhase::Quarantined));
    assert!(driver.replacement_blocked(abandoned.slot()));
    assert!(!driver.replacement_blocked(sibling.slot()));
    assert_eq!(driver.charged_contexts(), 1);
}

#[test]
fn t_l3_repeated_settled_finish_changes_no_state() {
    let mut driver = driver();
    let token = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, token, 43);
    driver.note_link_cleanup(token, true).unwrap();
    assert!(matches!(
        driver.finish_ack(&fence, drain_at(43)),
        LoaderFinishOutcome::Settled(_)
    ));
    let state = driver.slot_state(token.slot());
    let charged = driver.charged_contexts();
    for _ in 0..3 {
        assert_eq!(
            driver.finish_ack(&fence, drain_at(43)),
            LoaderFinishOutcome::AlreadySettled {
                slot: token.slot(),
                retired_generation: token.generation(),
            }
        );
    }
    assert_eq!(driver.slot_state(token.slot()), state);
    assert_eq!(driver.charged_contexts(), charged);
}

#[test]
fn t_l3_context_token_bridge_resolves_allocated_storage_only() {
    use scopekit_procfs::maps::{Device, MapEntry};

    let mut registry = LoaderRegistry::default();
    let spec = LoaderContextSpec {
        view: ProcessViewId::for_test(7),
        loader: PinnedObjectId(9),
        mapping: Some(MapEntry {
            start: 0x4000_0000,
            end: 0x4000_1000,
            file_offset: 0x2000,
            permissions: *b"r-xp",
            device: Device { major: 8, minor: 1 },
            inode: 7,
            raw_path: Some(b"/lib64/ld-linux-x86-64.so.2".to_vec()),
        }),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    };
    // Unallocated ids refuse without touching the registry.
    let unallocated = LoaderContextId::from_case_id(0);
    assert_eq!(
        LoaderAckDriver::token_for_context(&registry, unallocated),
        None
    );
    let prepared = registry.preflight(spec).unwrap();
    let id = registry.prepare(prepared).unwrap();
    let token = LoaderAckDriver::token_for_context(&registry, id)
        .expect("allocated storage resolves to its adapter token");
    assert_eq!(token.generation(), 1);
    assert_eq!(
        LoaderAckDriver::context_for_token(&registry, token),
        Some(id)
    );
    // A foreign generation refuses even for the allocated slot.
    let foreign = LoaderToken::new(2, token.slot()).unwrap();
    assert_eq!(LoaderAckDriver::context_for_token(&registry, foreign), None);
}

/// A driver whose rows the test writes, standing in for the kernel.
fn gated() -> (
    LoaderAckDriver,
    std::sync::Arc<Vec<std::sync::atomic::AtomicU64>>,
) {
    let (cells, rows) = GateCells::scripted();
    (LoaderAckDriver::with_cells(cells, 4096).unwrap(), rows)
}

fn store(
    rows: &[std::sync::atomic::AtomicU64],
    token: LoaderToken,
    code: p11scope_ebpf_common::loader_gate::LoaderGateCode,
) {
    rows[usize::from(token.slot())].store(
        p11scope_ebpf_common::loader_gate::loader_gate_encode(token.generation(), code),
        std::sync::atomic::Ordering::SeqCst,
    );
}

/// The kernel may reuse a slot only once userspace finished with it: the
/// acknowledgement appears with the settled retirement, not before, and it
/// precedes the successor's token.
#[test]
fn the_acknowledgement_follows_the_settled_lifetime() {
    use p11scope_ebpf_common::loader_gate::LoaderGateCode::*;
    let (mut driver, rows) = gated();
    let token = driver.prepare_new().unwrap();
    let slot = token.slot();
    store(&rows, token, Armed);
    let fence = drive_to_fence(&mut driver, token, 100);
    driver.note_link_cleanup(token, true).unwrap();
    store(&rows, token, RetiredEnd);

    let waiting = driver.finish_ack(&fence, drain_at(99));
    assert!(matches!(waiting, LoaderFinishOutcome::Waiting(_)));
    assert_eq!(driver.cells.acknowledgement(slot), 0);

    let settled = driver.finish_ack(&fence, drain_at(100));
    assert!(matches!(settled, LoaderFinishOutcome::Settled(_)));
    assert_eq!(driver.cells.acknowledgement(slot), 1);

    let successor = driver.prepare_new().unwrap();
    assert_eq!((successor.slot(), successor.generation()), (slot, 2));
}

/// A generation no hook used leaves the previous one's row in place. Its
/// end must not replace that row's acknowledgement, which the next hook
/// needs to reuse the slot.
#[test]
fn an_unused_generation_keeps_the_acknowledgement_its_row_needs() {
    use p11scope_ebpf_common::loader_gate::LoaderGateCode::*;
    let (mut driver, rows) = gated();
    let first = driver.prepare_new().unwrap();
    let fence = drive_to_fence(&mut driver, first, 100);
    driver.note_link_cleanup(first, true).unwrap();
    store(&rows, first, RetiredEnd);
    driver.finish_ack(&fence, drain_at(100));

    let unused = driver.prepare_new().unwrap();
    assert_eq!(unused.slot(), first.slot());
    let fence = drive_to_fence(&mut driver, unused, 200);
    driver.note_link_cleanup(unused, true).unwrap();
    let outcome = driver.finish_ack(&fence, drain_at(200));

    assert!(matches!(outcome, LoaderFinishOutcome::Settled(_)));
    assert_eq!(driver.cells.acknowledgement(first.slot()), 1);
    assert!(!driver.replacement_blocked(first.slot()));
}

/// A row that is still live under an earlier generation is no leftover: its
/// hooks may run, so the later generation's end withholds the slot.
#[test]
fn a_live_row_of_an_earlier_generation_withholds_its_slot() {
    use p11scope_ebpf_common::loader_gate::LoaderGateCode::*;
    let (mut driver, rows) = gated();
    let first = driver.prepare_new().unwrap();
    let slot = first.slot();
    let fence = drive_to_fence(&mut driver, first, 100);
    driver.note_link_cleanup(first, true).unwrap();
    store(&rows, first, RetiredEnd);
    driver.finish_ack(&fence, drain_at(100));
    let second = driver.prepare_new().unwrap();
    assert_eq!((second.slot(), second.generation()), (slot, 2));
    let fence = drive_to_fence(&mut driver, second, 200);
    driver.note_link_cleanup(second, true).unwrap();
    store(&rows, first, Armed);

    let outcome = driver.finish_ack(&fence, drain_at(200));

    assert!(
        matches!(
            outcome,
            LoaderFinishOutcome::Abandoned(LifetimeError::AcknowledgementRefused { .. })
        ),
        "{outcome:?}"
    );
    assert_eq!(driver.cells.acknowledgement(slot), 1);
    assert!(driver.replacement_blocked(slot));
}

/// `ROWS_ARE_RETIRED` says what the BPF programs do: whether one of them
/// calls the only function that retires a gate row.
#[test]
fn the_driver_opens_only_when_a_program_retires_rows() {
    fn calls(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                calls(&path, found);
                continue;
            }
            // Where the function lives and is declared.
            if path.ends_with("native/task_owner.c") || path.ends_with("native/task_owner.h") {
                continue;
            }
            let text = std::fs::read(&path).unwrap();
            if String::from_utf8_lossy(&text).contains("p11_owner_start_remove_loader") {
                found.push(path.display().to_string());
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/ebpf");
    let native = std::fs::read_to_string(root.join("native/task_owner.c")).unwrap();
    assert_eq!(native.matches("p11_owner_start_remove_loader(").count(), 1);
    let mut found = Vec::new();
    calls(&root.join("src"), &mut found);
    calls(&root.join("native"), &mut found);
    assert_eq!(super::ROWS_ARE_RETIRED, !found.is_empty(), "{found:?}");

    let opened = LoaderAckDriver::opened(GateCells::scripted().0, 4096);
    assert_eq!(opened.err(), Some(LifetimeError::NoRetiringProgram));
}

/// The kernel's row contradicts the ended lifetime: nothing is
/// acknowledged, and the slot is never issued again.
#[test]
fn a_contradicting_row_withholds_its_slot_for_good() {
    use p11scope_ebpf_common::loader_gate::{LoaderGateCode::*, loader_gate_encode};
    for word in [
        loader_gate_encode(1, Armed),
        loader_gate_encode(1, Burned),
        loader_gate_encode(2, RetiredEnd),
        1 << 32,
        u64::MAX,
    ] {
        let (mut driver, rows) = gated();
        let token = driver.prepare_new().unwrap();
        let slot = token.slot();
        let fence = drive_to_fence(&mut driver, token, 100);
        driver.note_link_cleanup(token, true).unwrap();
        rows[usize::from(slot)].store(word, std::sync::atomic::Ordering::SeqCst);

        let outcome = driver.finish_ack(&fence, drain_at(100));

        assert!(
            matches!(
                outcome,
                LoaderFinishOutcome::Abandoned(LifetimeError::AcknowledgementRefused { .. })
            ),
            "{word:#x}: {outcome:?}"
        );
        assert!(outcome.refusal_text().is_some());
        assert_eq!(driver.cells.acknowledgement(slot), 0, "{word:#x}");
        assert!(driver.replacement_blocked(slot), "{word:#x}");
        assert_ne!(driver.prepare_new().unwrap().slot(), slot, "{word:#x}");
        assert!(matches!(
            driver.finish_ack(&fence, drain_at(100)),
            LoaderFinishOutcome::Abandoned(_)
        ));
    }
}
