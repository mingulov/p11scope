//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/loader_gate/lifetime.rs

use super::*;

fn fresh_registry() -> (LifetimeDomain, LifetimeRegistry) {
    let domain = LifetimeDomain::mint();
    let registry = LifetimeRegistry::new(domain, 4096).unwrap();
    (domain, registry)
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

/// Drive one incarnation through useful work and full retirement. Each
/// lifetime arms all three publication surfaces and completes exactly
/// two useful calls, mirroring the G16 workload denominator.
fn drive_lifetime(
    registry: &mut LifetimeRegistry,
    domain: LifetimeDomain,
    token: LoaderToken,
    fence_q: u64,
) -> ReclaimedSlot {
    registry.activate(domain, token).unwrap();
    for _ in 0..3 {
        registry.record_publication(domain, token).unwrap();
    }
    registry.record_call(domain, token).unwrap();
    registry.record_call(domain, token).unwrap();
    let cookie = registry.bind_export(domain, token, binding(9)).unwrap();
    registry.release_export(domain, token, cookie).unwrap();
    registry.settle_export(domain, token, cookie).unwrap();
    registry.acquire_short(domain, token).unwrap();
    registry.insert_state(domain, token).unwrap();
    registry.remove_state(domain, token, true).unwrap();
    registry.release_short(domain, token).unwrap();
    registry
        .collect_record(domain, token, QueueKind::Deferred)
        .unwrap();
    registry
        .dispose_record(domain, token, QueueKind::Deferred)
        .unwrap();
    registry.register_scan(domain, token).unwrap();
    registry.settle_scan(domain, token).unwrap();
    let retirement = registry.begin_retirement(domain, token).unwrap();
    assert_eq!(
        registry.acquire_short(domain, token),
        Err(LifetimeError::AdmissionClosed)
    );
    registry.observe_closed_zero(&retirement).unwrap();
    registry.sample_q(&retirement, fence_q).unwrap();
    assert_eq!(
        registry.sample_q(&retirement, fence_q + 1),
        Err(LifetimeError::QAlreadyFixed)
    );
    let drain = ConsumerDrain {
        consumer: fence_q,
        busy_before_q: false,
    };
    assert_eq!(
        registry.drain_prefix(&retirement, drain),
        Ok(PrefixOutcome::PrefixComplete)
    );
    let fence = registry.mint_fence(&retirement).unwrap();
    registry.record_link_cleanup(domain, token, true).unwrap();
    registry.ack_fence(&fence, drain).unwrap()
}

#[test]
fn loader_token_bit_layout_is_exact_and_bounded() {
    assert_eq!(LoaderToken::new(1, 0).unwrap().bits(), 0x100);
    let token = LoaderToken::new(0x1234_5678, 0xab).unwrap();
    assert_eq!(token.bits(), 0x1234_5678ab);
    assert_eq!(token.generation(), 0x1234_5678);
    assert_eq!(token.slot(), 0xab);
    assert_eq!(LoaderToken::from_bits(token.bits()), Some(token));
    assert_eq!(LoaderToken::new(0, 7), None);
    assert_eq!(LoaderToken::from_bits(0), None);
    assert_eq!(LoaderToken::from_bits(5), None);
    assert_eq!(LoaderToken::from_bits(TOKEN_MAX + 1), None);
    let widest = LoaderToken::from_bits(TOKEN_MAX).unwrap();
    assert_eq!((widest.generation(), widest.slot()), (u32::MAX, u8::MAX));
    assert_eq!(loader_attach_cookie(token), token.bits());
    assert_eq!(decode_loader_cookie(token.bits()), Some(token));
    assert_eq!(decode_loader_cookie(0), None);
}

#[test]
fn export_cookie_contract_fills_64_bits_exactly() {
    let token = LoaderToken::new(9, 3).unwrap();
    let cookie = export_cookie(token, 1).unwrap();
    assert_eq!(decode_export_cookie(cookie), Some((token, 1)));
    assert_eq!(export_cookie(token, 0), None);
    assert_eq!(export_cookie(token, MAX_SITE_ORDINAL + 1), None);
    assert_eq!(decode_export_cookie(0), None);
    assert_eq!(decode_export_cookie(token.bits() << 24), None);
    let widest = LoaderToken::from_bits(TOKEN_MAX).unwrap();
    assert_eq!(export_cookie(widest, MAX_SITE_ORDINAL), Some(u64::MAX));
    assert_eq!(
        decode_export_cookie(u64::MAX),
        Some((widest, MAX_SITE_ORDINAL))
    );
    assert_eq!(MAX_SITE_ORDINAL, 0x00ff_ffff);
}

#[test]
fn model_slot_bound_matches_production_loader_and_budget_is_floored() {
    assert_eq!(
        MAX_LIFETIME_SLOTS,
        crate::discovery::loader::MAX_LOADER_CONTEXTS
    );
    assert_eq!(
        LifetimeRegistry::new(LifetimeDomain::mint(), 0).unwrap_err(),
        LifetimeError::InvalidCeiling
    );
    let domain = LifetimeDomain::mint();
    assert_eq!(
        LifetimeRegistry::new(domain, 1).unwrap().max_descriptors(),
        0
    );
    assert_eq!(
        LifetimeRegistry::new(domain, 7).unwrap().max_descriptors(),
        3
    );
}

#[test]
fn loader_lifetime_generation_reuses_storage_not_identity() {
    let (domain, mut registry) = fresh_registry();
    for generation in 1..=300u32 {
        let token = registry.prepare_new(domain).unwrap();
        assert_eq!(token, LoaderToken::new(generation, 0).unwrap());
        let receipt = drive_lifetime(&mut registry, domain, token, u64::from(generation) * 100);
        assert_eq!(receipt.slot(), 0);
        assert_eq!(receipt.retired_generation(), generation);
        assert_eq!(registry.charged_contexts(), 0);
    }
    assert_eq!(registry.history().len(), 300);
    for (index, fact) in registry.history().iter().enumerate() {
        assert_eq!(fact.token(), LoaderToken::new(index as u32 + 1, 0).unwrap());
        assert_eq!(fact.publication_arms(), 3);
        assert_eq!(fact.useful_calls(), 2);
    }
    // A 301st incarnation reuses slot 0 with a fresh identity while
    // every stale reference to retired generations refuses.
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.generation(), 301);
    registry.activate(domain, successor).unwrap();
    registry.record_call(domain, successor).unwrap();
    for generation in [1u32, 150, 300] {
        let stale = LoaderToken::new(generation, 0).unwrap();
        assert_eq!(registry.phase_of(stale), None);
        assert_eq!(
            registry.collect_record(domain, stale, QueueKind::Collected),
            Err(LifetimeError::StaleToken)
        );
        assert_eq!(
            registry.settle_scan(domain, stale),
            Err(LifetimeError::StaleToken)
        );
        assert_eq!(
            registry.bind_export(domain, stale, binding(9)),
            Err(LifetimeError::StaleToken)
        );
        assert_eq!(
            registry.record_call(domain, stale),
            Err(LifetimeError::StaleToken)
        );
    }
    assert_eq!(registry.phase_of(successor), Some(SlotPhase::Active));
}

#[test]
fn loader_lifetime_retiring_slots_remain_charged() {
    let (domain, mut registry) = fresh_registry();
    let mut tokens = Vec::new();
    for _ in 0..MAX_LIFETIME_SLOTS {
        let token = registry.prepare_new(domain).unwrap();
        registry.activate(domain, token).unwrap();
        tokens.push(token);
    }
    assert_eq!(registry.charged_contexts(), 256);
    for token in tokens.iter().take(10) {
        registry.begin_retirement(domain, *token).unwrap();
    }
    assert_eq!(registry.charged_contexts(), 256);
    assert_eq!(
        registry.prepare_new(domain),
        Err(LifetimeError::CapacityExhausted)
    );
    // Retire one fully: its charge frees and the next incarnation
    // reuses the storage with a fresh generation.
    let token = tokens[0];
    let retirement = LoaderRetirement { domain, token };
    registry.observe_closed_zero(&retirement).unwrap();
    registry.sample_q(&retirement, 4096).unwrap();
    let drain = ConsumerDrain {
        consumer: 8192,
        busy_before_q: false,
    };
    assert_eq!(
        registry.drain_prefix(&retirement, drain),
        Ok(PrefixOutcome::PrefixComplete)
    );
    let fence = registry.mint_fence(&retirement).unwrap();
    registry.record_link_cleanup(domain, token, true).unwrap();
    let receipt = registry.ack_fence(&fence, drain).unwrap();
    assert_eq!(registry.charged_contexts(), 255);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.slot(), receipt.slot());
    assert_eq!(successor.generation(), receipt.retired_generation() + 1);
    assert_eq!(registry.charged_contexts(), 256);
    assert_eq!(registry.history().len(), 1);
}

#[test]
fn loader_lifetime_failed_prepare_burns_generation() {
    let (domain, mut registry) = fresh_registry();
    assert_eq!(
        registry.prepare_new_faulted(domain),
        Err(LifetimeError::InjectedPrepareFault {
            slot: 0,
            generation: 1
        })
    );
    assert_eq!(registry.slot_state(0), SlotView::Free { generation: 1 });
    assert_eq!(registry.charged_contexts(), 0);
    assert_eq!(registry.pending_charges(), 1);
    // The burned generation never incarnates: the next prepare skips it.
    let token = registry.prepare_new(domain).unwrap();
    assert_eq!(token, LoaderToken::new(2, 0).unwrap());
    // Exact-match cleanup frees the pending charge; a stale cleanup
    // never frees another attempt's custody.
    assert_eq!(
        registry.cleanup_pending(domain, 0, 9),
        Err(LifetimeError::PendingMismatch)
    );
    registry.cleanup_pending(domain, 0, 1).unwrap();
    assert_eq!(registry.pending_charges(), 0);
    assert_eq!(
        registry.cleanup_pending(domain, 0, 1),
        Err(LifetimeError::PendingMismatch)
    );
    registry.activate(domain, token).unwrap();
    registry.record_call(domain, token).unwrap();
    assert_eq!(registry.phase_of(token), Some(SlotPhase::Active));
}

#[test]
fn loader_lifetime_faulted_prepare_under_full_budget_burns_without_charge() {
    let domain = LifetimeDomain::mint();
    let mut registry = LifetimeRegistry::new(domain, 6).unwrap();
    assert_eq!(registry.max_descriptors(), 3);
    for generation in 1..=3u32 {
        assert_eq!(
            registry.prepare_new_faulted(domain),
            Err(LifetimeError::InjectedPrepareFault {
                slot: 0,
                generation
            })
        );
    }
    assert_eq!(registry.pending_charges(), 3);
    assert_eq!(
        registry.prepare_new_faulted(domain),
        Err(LifetimeError::DescriptorExhausted)
    );
    assert_eq!(registry.slot_state(0), SlotView::Free { generation: 4 });
    assert_eq!(registry.pending_charges(), 3);
    registry.cleanup_pending(domain, 0, 2).unwrap();
    assert_eq!(registry.pending_charges(), 2);
}

#[test]
fn loader_lifetime_site_and_generation_exhaustion_refuse() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.activate(domain, token).unwrap();
    registry
        .inject_site_high_water(domain, token, MAX_SITE_ORDINAL - 1)
        .unwrap();
    let last = registry.bind_export(domain, token, binding(11)).unwrap();
    assert_eq!(decode_export_cookie(last), Some((token, MAX_SITE_ORDINAL)));
    assert_eq!(
        registry.bind_export(domain, token, binding(12)),
        Err(LifetimeError::SiteExhausted)
    );
    // A same-site retry reuses the exact descriptor without minting.
    assert_eq!(registry.bind_export(domain, token, binding(11)), Ok(last));
    assert_eq!(
        registry.inject_site_high_water(domain, token, 7),
        Err(LifetimeError::GenerationRollback)
    );

    let (domain, mut registry) = fresh_registry();
    for slot in 0..5u8 {
        registry
            .inject_slot_generation(domain, slot, u32::MAX - 1)
            .unwrap();
    }
    assert_eq!(
        registry.inject_slot_generation(domain, 0, 3),
        Err(LifetimeError::GenerationRollback)
    );
    // Slot 0 burns its final generation; the incarnation still works.
    let oldest = registry.prepare_new(domain).unwrap();
    assert_eq!(oldest, LoaderToken::new(u32::MAX, 0).unwrap());
    drive_lifetime(&mut registry, domain, oldest, 100);
    assert_eq!(registry.history().len(), 1);
    // The exhausted slot stays unavailable without wrap; others serve.
    let next = registry.prepare_new(domain).unwrap();
    assert_eq!(next, LoaderToken::new(u32::MAX, 1).unwrap());
    for slot in 2..=255u8 {
        registry
            .inject_slot_generation(domain, slot, u32::MAX)
            .unwrap();
    }
    assert_eq!(
        registry.prepare_new(domain),
        Err(LifetimeError::GenerationExhausted)
    );
    assert_eq!(
        registry.slot_state(0),
        SlotView::Reclaimable {
            generation: u32::MAX
        }
    );
    assert_eq!(
        registry.slot_state(255),
        SlotView::Free {
            generation: u32::MAX
        }
    );
}

#[test]
fn loader_lifetime_foreign_domain_fence_refuses() {
    let (domain_a, mut registry_a) = fresh_registry();
    let (domain_b, mut registry_b) = fresh_registry();
    let token_a = registry_a.prepare_new(domain_a).unwrap();
    let token_b = registry_b.prepare_new(domain_b).unwrap();
    assert_eq!(token_a.bits(), token_b.bits());
    assert_eq!(registry_a.domain(), domain_a);
    assert_eq!(registry_b.domain(), domain_b);
    // Equal numeric tokens never cross domains, on any operation.
    assert_eq!(
        registry_a.prepare_new(domain_b),
        Err(LifetimeError::ForeignDomain)
    );
    assert_eq!(
        registry_b.activate(domain_a, token_b),
        Err(LifetimeError::ForeignDomain)
    );
    assert_eq!(
        registry_b.acquire_short(domain_a, token_b),
        Err(LifetimeError::ForeignDomain)
    );
    assert_eq!(
        registry_b.collect_record(domain_a, token_b, QueueKind::Pending),
        Err(LifetimeError::ForeignDomain)
    );
    assert_eq!(
        registry_b.begin_retirement(domain_a, token_b),
        Err(LifetimeError::ForeignDomain)
    );
    registry_a.activate(domain_a, token_a).unwrap();
    registry_b.activate(domain_b, token_b).unwrap();
    let retirement_a = registry_a.begin_retirement(domain_a, token_a).unwrap();
    registry_a.observe_closed_zero(&retirement_a).unwrap();
    registry_a.sample_q(&retirement_a, 512).unwrap();
    let fence_a = registry_a.mint_fence(&retirement_a).unwrap();
    let drain = ConsumerDrain {
        consumer: 512,
        busy_before_q: false,
    };
    assert_eq!(
        registry_b.ack_fence(&fence_a, drain),
        Err(LifetimeError::ForeignDomain)
    );
    // Each domain's own token still works; the foreign fence changed nothing.
    registry_b.record_call(domain_b, token_b).unwrap();
    registry_a
        .record_link_cleanup(domain_a, token_a, true)
        .unwrap();
    let receipt = registry_a.ack_fence(&fence_a, drain).unwrap();
    assert_eq!(receipt.retired_generation(), 1);
    assert_eq!(registry_b.phase_of(token_b), Some(SlotPhase::Active));
}

#[test]
fn loader_lifetime_prefix_and_ack_wait_for_exact_custody() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.activate(domain, token).unwrap();
    registry.acquire_short(domain, token).unwrap();
    let retirement = registry.begin_retirement(domain, token).unwrap();
    assert_eq!(
        registry.observe_closed_zero(&retirement),
        Err(LifetimeError::ProducersActive { short: 1, long: 0 })
    );
    registry.release_short(domain, token).unwrap();
    registry.observe_closed_zero(&retirement).unwrap();
    registry.sample_q(&retirement, 1000).unwrap();
    assert_eq!(
        registry.drain_prefix(
            &retirement,
            ConsumerDrain {
                consumer: 100,
                busy_before_q: false
            }
        ),
        Ok(PrefixOutcome::Pending(PendingReason::Draining))
    );
    assert_eq!(
        registry.drain_prefix(
            &retirement,
            ConsumerDrain {
                consumer: 100,
                busy_before_q: true
            }
        ),
        Ok(PrefixOutcome::Pending(PendingReason::ForeignBusy))
    );
    let fence = registry.mint_fence(&retirement).unwrap();
    let stalled = ConsumerDrain {
        consumer: 100,
        busy_before_q: false,
    };
    registry.record_link_cleanup(domain, token, true).unwrap();
    assert_eq!(
        registry.ack_fence(&fence, stalled),
        Err(LifetimeError::DrainIncomplete {
            consumer: 100,
            fence_q: 1000
        })
    );
    assert_eq!(
        registry.ack_fence(
            &fence,
            ConsumerDrain {
                consumer: 100,
                busy_before_q: true
            }
        ),
        Err(LifetimeError::ForeignBusyBeforeQ)
    );
    assert_eq!(registry.prefix_complete(token), Some(false));
    registry
        .collect_record(domain, token, QueueKind::TerminalBatch)
        .unwrap();
    registry.register_scan(domain, token).unwrap();
    let drained = ConsumerDrain {
        consumer: 1000,
        busy_before_q: false,
    };
    assert_eq!(
        registry.ack_fence(&fence, drained),
        Err(LifetimeError::RecordsPending {
            queue: QueueKind::TerminalBatch,
            count: 1
        })
    );
    registry
        .dispose_record(domain, token, QueueKind::TerminalBatch)
        .unwrap();
    assert_eq!(
        registry.ack_fence(&fence, drained),
        Err(LifetimeError::ScansPending(1))
    );
    registry.settle_scan(domain, token).unwrap();
    assert_eq!(
        registry.drain_prefix(&retirement, drained),
        Ok(PrefixOutcome::PrefixComplete)
    );
    assert_eq!(registry.prefix_complete(token), Some(true));
    registry.ack_fence(&fence, drained).unwrap();
    assert_eq!(registry.history().len(), 1);
}

#[test]
fn loader_lifetime_cleanup_failure_retains_custody_until_success() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.activate(domain, token).unwrap();
    let cookie = registry.bind_export(domain, token, binding(31)).unwrap();
    let retirement = registry.begin_retirement(domain, token).unwrap();
    registry.observe_closed_zero(&retirement).unwrap();
    registry.sample_q(&retirement, 64).unwrap();
    let fence = registry.mint_fence(&retirement).unwrap();
    let drain = ConsumerDrain {
        consumer: 64,
        busy_before_q: false,
    };
    assert_eq!(
        registry.ack_fence(&fence, drain),
        Err(LifetimeError::CleanupIncomplete)
    );
    registry.record_link_cleanup(domain, token, false).unwrap();
    assert_eq!(
        registry.ack_fence(&fence, drain),
        Err(LifetimeError::CleanupFailed)
    );
    assert_eq!(registry.charged_contexts(), 1);
    registry.record_link_cleanup(domain, token, true).unwrap();
    assert_eq!(
        registry.ack_fence(&fence, drain),
        Err(LifetimeError::DescriptorsPending(1))
    );
    registry.release_export(domain, token, cookie).unwrap();
    registry.settle_export(domain, token, cookie).unwrap();
    registry.ack_fence(&fence, drain).unwrap();
    assert_eq!(registry.charged_contexts(), 0);
}

#[test]
fn loader_lifetime_failed_delete_and_overflow_quarantine_without_refund() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.activate(domain, token).unwrap();
    assert_eq!(
        registry.insert_state(domain, token),
        Err(LifetimeError::MissingShortGuard)
    );
    registry.acquire_short(domain, token).unwrap();
    registry.insert_state(domain, token).unwrap();
    assert_eq!(
        registry.remove_state(domain, token, false),
        Err(LifetimeError::StateDeleteFailed)
    );
    assert_eq!(registry.phase_of(token), Some(SlotPhase::Quarantined));
    assert_eq!(
        registry.begin_retirement(domain, token),
        Err(LifetimeError::PermanentQuarantine)
    );
    assert_eq!(registry.charged_contexts(), 1);

    let other = registry.prepare_new(domain).unwrap();
    registry.activate(domain, other).unwrap();
    registry.inject_refs(domain, other, u64::MAX, 0, 0).unwrap();
    assert_eq!(
        registry.acquire_short(domain, other),
        Err(LifetimeError::BookkeepingOverflow)
    );
    assert_eq!(registry.phase_of(other), Some(SlotPhase::Quarantined));
    assert_eq!(registry.release_short(domain, other), Ok(()));
    assert_eq!(registry.release_short(domain, other), Ok(()));
}

#[test]
fn loader_lifetime_releases_balance_exactly_and_cancel_frees_prepared() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    assert_eq!(
        registry.release_short(domain, token),
        Err(LifetimeError::UnbalancedRelease)
    );
    assert_eq!(
        registry.dispose_record(domain, token, QueueKind::Collected),
        Err(LifetimeError::UnbalancedRelease)
    );
    assert_eq!(
        registry.settle_scan(domain, token),
        Err(LifetimeError::UnbalancedRelease)
    );
    assert_eq!(
        registry.remove_state(domain, token, true),
        Err(LifetimeError::UnbalancedRelease)
    );
    registry.cancel_prepared(domain, token).unwrap();
    assert_eq!(
        registry.slot_state(token.slot()),
        SlotView::Free { generation: 1 }
    );
    assert_eq!(registry.charged_contexts(), 0);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.generation(), 2);
    registry.activate(domain, successor).unwrap();
    assert_eq!(
        registry.cancel_prepared(domain, successor),
        Err(LifetimeError::UnexpectedPhase {
            expected: "Prepared",
            actual: SlotPhase::Active
        })
    );
}

#[test]
fn loader_lifetime_cancel_prepared_preserves_short_guard_until_release() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.acquire_short(domain, token).unwrap();

    assert_eq!(
        registry.cancel_prepared(domain, token),
        Err(LifetimeError::ProducersActive { short: 1, long: 0 })
    );
    assert_eq!(registry.phase_of(token), Some(SlotPhase::Prepared));
    assert_eq!(registry.charged_contexts(), 1);
    registry.release_short(domain, token).unwrap();
    registry.cancel_prepared(domain, token).unwrap();
    assert_eq!(registry.charged_contexts(), 0);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.slot(), token.slot());
    assert_eq!(successor.generation(), 2);
}

#[test]
fn loader_lifetime_cancel_prepared_preserves_long_lease_until_delete() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.acquire_short(domain, token).unwrap();
    registry.insert_state(domain, token).unwrap();
    registry.release_short(domain, token).unwrap();

    assert_eq!(
        registry.cancel_prepared(domain, token),
        Err(LifetimeError::ProducersActive { short: 0, long: 1 })
    );
    assert_eq!(registry.phase_of(token), Some(SlotPhase::Prepared));
    assert_eq!(registry.charged_contexts(), 1);
    registry.remove_state(domain, token, true).unwrap();
    registry.cancel_prepared(domain, token).unwrap();
    assert_eq!(registry.charged_contexts(), 0);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.slot(), token.slot());
    assert_eq!(successor.generation(), 2);
}

#[test]
fn loader_lifetime_cancel_prepared_preserves_queued_debt_until_disposition() {
    for queue in QueueKind::ALL {
        let (domain, mut registry) = fresh_registry();
        let token = registry.prepare_new(domain).unwrap();
        registry.collect_record(domain, token, queue).unwrap();

        assert_eq!(
            registry.cancel_prepared(domain, token),
            Err(LifetimeError::RecordsPending { queue, count: 1 })
        );
        assert_eq!(registry.phase_of(token), Some(SlotPhase::Prepared));
        assert_eq!(registry.charged_contexts(), 1);
        registry.dispose_record(domain, token, queue).unwrap();
        registry.cancel_prepared(domain, token).unwrap();
        assert_eq!(registry.charged_contexts(), 0);
        let successor = registry.prepare_new(domain).unwrap();
        assert_eq!(successor.slot(), token.slot());
        assert_eq!(successor.generation(), 2);
    }
}

#[test]
fn loader_lifetime_cancel_prepared_preserves_scan_debt_until_settlement() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.register_scan(domain, token).unwrap();

    assert_eq!(
        registry.cancel_prepared(domain, token),
        Err(LifetimeError::ScansPending(1))
    );
    assert_eq!(registry.phase_of(token), Some(SlotPhase::Prepared));
    assert_eq!(registry.charged_contexts(), 1);
    registry.settle_scan(domain, token).unwrap();
    registry.cancel_prepared(domain, token).unwrap();
    assert_eq!(registry.charged_contexts(), 0);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.slot(), token.slot());
    assert_eq!(successor.generation(), 2);
}

#[test]
fn loader_lifetime_cancel_prepared_releases_staged_binding_without_debt() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    // Binding metadata may be staged before attachment; it does not
    // itself admit a callback, discovery state, record or scan.
    registry.bind_export(domain, token, binding(21)).unwrap();
    assert_eq!(registry.charged_descriptors(), 1);

    registry.cancel_prepared(domain, token).unwrap();
    assert_eq!(registry.charged_contexts(), 0);
    assert_eq!(registry.charged_descriptors(), 0);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor.slot(), token.slot());
    assert_eq!(successor.generation(), 2);
}

#[test]
fn loader_lifetime_export_links_close_before_settlement() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.activate(domain, token).unwrap();
    let cookie = registry.bind_export(domain, token, binding(21)).unwrap();
    assert_eq!(
        registry.settle_export(domain, token, cookie),
        Err(LifetimeError::LinksStillOpen)
    );
    assert_eq!(
        registry.release_export(domain, token, cookie + 1),
        Err(LifetimeError::UnknownDescriptor)
    );
    registry.release_export(domain, token, cookie).unwrap();
    assert_eq!(
        registry.release_export(domain, token, cookie),
        Err(LifetimeError::ExportAlreadyClosed)
    );
    assert_eq!(registry.charged_descriptors(), 1);
    registry.settle_export(domain, token, cookie).unwrap();
    assert_eq!(registry.charged_descriptors(), 0);
    assert_eq!(
        registry.settle_export(domain, token, cookie),
        Err(LifetimeError::UnknownDescriptor)
    );
}

#[test]
fn loader_lifetime_binding_incarnation_scopes_real_tuples_per_token() {
    let (domain, mut registry) = fresh_registry();
    let token = registry.prepare_new(domain).unwrap();
    registry.activate(domain, token).unwrap();
    let base = ExportBinding {
        view: ProcessViewId::for_test(7),
        object: PinnedObjectId(9),
        file_offset: 0x2100,
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        abi: ElfAbi::Lp64,
    };
    let first = registry.bind_export(domain, token, base).unwrap();
    assert_eq!(first, export_cookie(token, 1).unwrap());
    assert_eq!(registry.bind_export(domain, token, base), Ok(first));
    // Every field of the real tuple is significant: varying exactly
    // one mints a new descriptor with the next ordinal.
    let variants = [
        ExportBinding {
            view: ProcessViewId::for_test(8),
            ..base
        },
        ExportBinding {
            object: PinnedObjectId(10),
            ..base
        },
        ExportBinding {
            file_offset: 0x2200,
            ..base
        },
        ExportBinding {
            hook: SymbolFact {
                virtual_address: 0x2200,
                file_offset: 0x2200,
            },
            ..base
        },
        ExportBinding {
            abi: ElfAbi::Ilp32,
            ..base
        },
    ];
    let mut cookies = vec![first];
    for (index, variant) in variants.iter().enumerate() {
        let cookie = registry.bind_export(domain, token, *variant).unwrap();
        assert_eq!(cookie, export_cookie(token, index as u32 + 2).unwrap());
        cookies.push(cookie);
    }
    for cookie in cookies {
        registry.release_export(domain, token, cookie).unwrap();
        registry.settle_export(domain, token, cookie).unwrap();
    }
    // Bindings are scoped to the incarnation: the same tuple under the
    // successor mints ordinals from 1 again under the new token, while
    // the retired token refuses.
    let retirement = registry.begin_retirement(domain, token).unwrap();
    registry.observe_closed_zero(&retirement).unwrap();
    registry.sample_q(&retirement, 100).unwrap();
    let fence = registry.mint_fence(&retirement).unwrap();
    registry.record_link_cleanup(domain, token, true).unwrap();
    let drain = ConsumerDrain {
        consumer: 100,
        busy_before_q: false,
    };
    let receipt = registry.ack_fence(&fence, drain).unwrap();
    assert_eq!(receipt.retired_generation(), 1);
    let successor = registry.prepare_new(domain).unwrap();
    assert_eq!(successor, LoaderToken::new(2, 0).unwrap());
    registry.activate(domain, successor).unwrap();
    let rebound = registry.bind_export(domain, successor, base).unwrap();
    assert_eq!(rebound, export_cookie(successor, 1).unwrap());
    assert_ne!(rebound, first);
    assert_eq!(
        registry.bind_export(domain, token, base),
        Err(LifetimeError::StaleToken)
    );
}
