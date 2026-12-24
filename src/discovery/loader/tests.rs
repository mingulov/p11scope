//! SPDX-License-Identifier: GPL-3.0-or-later
//! SPDX-FileCopyrightText: 2026 Denis Mingulov <denis@mingulov.com>
//! split-from: src/discovery/loader.rs

use super::*;
use crate::discovery::loader_gate::{LifetimeDomain, LifetimeRegistry};
use scopekit_procfs::maps::Device;

fn mapping() -> MapEntry {
    MapEntry {
        start: 0x4000_0000,
        end: 0x4000_1000,
        file_offset: 0x2000,
        permissions: *b"r-xp",
        device: Device { major: 8, minor: 1 },
        inode: 7,
        raw_path: Some(b"/lib64/ld-linux-x86-64.so.2".to_vec()),
    }
}

fn spec(state_vaddr: Option<u64>) -> LoaderContextSpec {
    LoaderContextSpec {
        view: ProcessViewId::for_test(7),
        loader: PinnedObjectId(9),
        mapping: Some(mapping()),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: state_vaddr,
    }
}

fn prepare(registry: &mut LoaderRegistry, spec: LoaderContextSpec) -> LoaderContextId {
    let prepared = registry.preflight(spec).unwrap();
    registry.prepare(prepared).unwrap()
}

/// A hit timestamp inside one incarnation: the context's own start
/// plus an offset (first incarnations start at zero).
fn hit_ts(registry: &LoaderRegistry, id: LoaderContextId, base: u64) -> u64 {
    registry
        .context(id)
        .unwrap()
        .incarnation_start_ns
        .unwrap_or(0)
        .saturating_add(base)
}

fn spec_with_view(view: ProcessViewId) -> LoaderContextSpec {
    LoaderContextSpec {
        view,
        loader: PinnedObjectId(9),
        mapping: Some(mapping()),
        hook: SymbolFact {
            virtual_address: 0x2100,
            file_offset: 0x2100,
        },
        state_address: None,
    }
}

#[test]
fn loader_registry_reuses_freed_slots_and_retires_contexts() {
    assert_eq!(encode_loader_cookie(1, None).unwrap(), 512);
    assert_eq!(encode_loader_cookie(1, Some(0)).unwrap(), 256);
    assert!(decode_loader_cookie(0).is_err());

    let mut registry = LoaderRegistry::default();
    let first = prepare(&mut registry, spec(None));
    assert_eq!(first.get(), 1);
    let context = registry.context(first).unwrap();
    assert_eq!(context.cookie, 512);
    assert!(!context.was_attached);
    assert_eq!(context.spec.loader, PinnedObjectId(9));

    assert!(registry.tombstone(first).is_err());
    assert!(registry.remove(first).is_err());

    registry.mark_attached(first).unwrap();
    assert!(registry.context(first).unwrap().was_attached);
    assert!(registry.mark_attached(first).is_err());
    assert!(registry.remove(first).is_err());
    registry
        .validate_hit(
            first.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, first, 20),
        )
        .unwrap();
    registry
        .validate_hit(
            first.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, first, 30),
        )
        .unwrap();
    assert_eq!(
        registry.context(first).unwrap().earliest_hit_ns,
        Some(hit_ts(&registry, first, 20))
    );

    registry.tombstone(first).unwrap();
    assert!(registry.mark_attached(first).is_err());
    assert!(registry.tombstone(first).is_err());
    assert!(
        registry
            .validate_hit(
                first.case_id(),
                ProcessViewId::for_test(7),
                PinnedObjectId(9),
                &mapping(),
                0x4000_0100,
                hit_ts(&registry, first, 10),
            )
            .is_err(),
        "a queued record must not resolve after tombstoning"
    );
    // Fresh ids march monotonically while any remain, even past
    // freed slots below the high-water mark.
    let second = prepare(&mut registry, spec(None));
    assert_eq!(second.get(), 2);
    registry.remove(first).unwrap();
    assert!(registry.context(first).is_none());
    assert!(registry.mark_attached(first).is_err());
    assert!(registry.tombstone(first).is_err());
    assert!(registry.remove(first).is_err());

    let cancelled = prepare(&mut registry, spec(None));
    assert_eq!(cancelled.get(), 3);
    registry.cancel_prepared(cancelled).unwrap();
    assert!(!registry.context(cancelled).unwrap().was_attached);
    registry.remove(cancelled).unwrap();
    assert!(registry.context(cancelled).is_none());

    // Capacity binds only when every slot is live: fresh ids
    // fill to the high-water mark, then the two freed slots
    // recycle under pressure, and only then does the next arm
    // fail with the named gap and count its truncation.
    for _ in 0..253 {
        let id = prepare(&mut registry, spec(None));
        registry.mark_attached(id).unwrap();
    }
    for expected in [1u16, 3u16] {
        let id = prepare(&mut registry, spec(None));
        assert_eq!(id.get(), expected);
        registry.mark_attached(id).unwrap();
    }
    assert_eq!(registry.allocated_contexts(), MAX_LOADER_CONTEXTS);
    let truncated = registry.discovery_truncated();
    let error = registry.preflight(spec(None)).unwrap_err();
    assert_eq!(
        registry.allocated_contexts(),
        MAX_LOADER_CONTEXTS,
        "a failed preflight allocates nothing"
    );
    assert_eq!(registry.discovery_truncated(), truncated);
    registry.record_preflight_failure();
    assert!(error.contains("capacity 256"), "{error}");
    assert_eq!(registry.discovery_truncated(), 1);
    assert_eq!(registry.context_failures(), 1);

    // Under pressure the lowest freed slot recycles: retire two
    // (one tombstoned in place, one removed) and the next arms
    // take them back in id order with fresh incarnations.
    let fifth = LoaderContextId(5);
    let seventh = LoaderContextId(7);
    registry.tombstone(fifth).unwrap();
    registry.tombstone(seventh).unwrap();
    registry.remove(seventh).unwrap();
    let recycled = prepare(&mut registry, spec(None));
    assert_eq!(recycled.get(), 5);
    assert!(
        registry
            .context(recycled)
            .unwrap()
            .earliest_hit_ns
            .is_none()
    );
    assert!(
        registry
            .context(recycled)
            .unwrap()
            .incarnation_start_ns
            .is_some()
    );
    let recycled = prepare(&mut registry, spec(None));
    assert_eq!(recycled.get(), 7);
    assert!(registry.preflight(spec(None)).is_err());
}

/// Owner 3c twin: a stale record from a retired incarnation can
/// never validate against the slot's new incarnation, so it can
/// never corrupt the new earliest-hit time. Demonstrated through
/// the real preflight/prepare/validate seam, not staged.
#[test]
fn loader_reused_slot_rejects_stale_records_at_the_hit_boundary() {
    let mut registry = LoaderRegistry::default();
    for _ in 0..MAX_LOADER_CONTEXTS {
        let id = prepare(&mut registry, spec(None));
        registry.mark_attached(id).unwrap();
    }
    let first = LoaderContextId(1);
    let stale_ts = hit_ts(&registry, first, 20);
    registry
        .validate_hit(
            first.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            stale_ts,
        )
        .unwrap();
    registry.tombstone(first).unwrap();
    // Reuse the tombstoned slot under pressure: the new
    // incarnation stamps wall time, provably after the first
    // life's small fixture clock.
    let reused = prepare(&mut registry, spec(None));
    assert_eq!(reused.get(), first.get());
    registry.mark_attached(reused).unwrap();
    // The old incarnation's last record arrives after the reuse:
    // its clock predates the new incarnation, so it refuses.
    assert!(
        registry
            .validate_hit(
                reused.case_id(),
                ProcessViewId::for_test(7),
                PinnedObjectId(9),
                &mapping(),
                0x4000_0100,
                stale_ts,
            )
            .is_err(),
        "a stale record must not validate against the new incarnation"
    );
    assert_eq!(registry.context(reused).unwrap().earliest_hit_ns, None);
    // The new incarnation's own records validate and set its clock.
    registry
        .validate_hit(
            reused.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, reused, 40),
        )
        .unwrap();
    assert_eq!(
        registry.context(reused).unwrap().earliest_hit_ns,
        Some(hit_ts(&registry, reused, 40))
    );
}

/// Owner 3c twin: the stale-record fence holds on the
/// remove-then-reuse path too. A slot freed by `remove()` is a
/// retired life exactly like a tombstoned one, so its recycled
/// incarnation stamps a fresh start and refuses the old life's
/// in-flight records at the hit boundary. Mirrors the
/// tombstoned-path twin with the removal inserted.
#[test]
fn loader_removed_slot_reuse_rejects_stale_records_at_the_hit_boundary() {
    let mut registry = LoaderRegistry::default();
    for _ in 0..MAX_LOADER_CONTEXTS {
        let id = prepare(&mut registry, spec(None));
        registry.mark_attached(id).unwrap();
    }
    let first = LoaderContextId(1);
    let stale_ts = hit_ts(&registry, first, 20);
    registry
        .validate_hit(
            first.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            stale_ts,
        )
        .unwrap();
    registry.tombstone(first).unwrap();
    registry.remove(first).unwrap();
    // Reuse the removed slot under pressure: the new
    // incarnation stamps wall time, provably after the first
    // life's small fixture clock.
    let reused = prepare(&mut registry, spec(None));
    assert_eq!(reused.get(), first.get());
    assert!(
        registry
            .context(reused)
            .unwrap()
            .incarnation_start_ns
            .is_some(),
        "a recycled removed slot must stamp its new incarnation"
    );
    registry.mark_attached(reused).unwrap();
    // The old incarnation's last record arrives after the reuse:
    // its clock predates the new incarnation, so it refuses.
    assert!(
        registry
            .validate_hit(
                reused.case_id(),
                ProcessViewId::for_test(7),
                PinnedObjectId(9),
                &mapping(),
                0x4000_0100,
                stale_ts,
            )
            .is_err(),
        "a stale record must not validate against the new incarnation"
    );
    assert_eq!(registry.context(reused).unwrap().earliest_hit_ns, None);
    // The new incarnation's own records validate and set its clock.
    registry
        .validate_hit(
            reused.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, reused, 40),
        )
        .unwrap();
    assert_eq!(
        registry.context(reused).unwrap().earliest_hit_ns,
        Some(hit_ts(&registry, reused, 40))
    );
}

/// Owner 3c: the 257th arm succeeds once any slot retires (the
/// registry recycles; only 256 live contexts exhaust it).
/// Demonstrated through the real seam: 256 attached arms, one
/// retirement, then the 257th arm takes the freed slot.
#[test]
fn loader_257th_arm_succeeds_after_one_retirement() {
    let mut registry = LoaderRegistry::default();
    let mut ids = Vec::new();
    for _ in 0..MAX_LOADER_CONTEXTS {
        let id = prepare(&mut registry, spec(None));
        registry.mark_attached(id).unwrap();
        ids.push(id);
    }
    assert!(registry.preflight(spec(None)).is_err());
    registry.tombstone(ids[0]).unwrap();
    registry.remove(ids[0]).unwrap();
    let reused = prepare(&mut registry, spec(None));
    assert_eq!(reused.get(), 1);
}

/// The reuse stamp is read in the host (BPF ktime) timebase:
/// a timens monotonic offset translates out of the userspace
/// clock, and every unknown-offset shape fails closed.
#[test]
fn loader_host_stamp_translates_the_timens_offset_and_fails_closed() {
    let ns = std::path::PathBuf::from("time:[4026531840]");
    let other = std::path::PathBuf::from("time:[4026532000]");
    // Zero offset: the userspace clock already is the host clock.
    assert_eq!(
        host_monotonic_ns_with(
            Some(&ns),
            Some(&ns),
            Some("monotonic 0 0\nboottime 0 0\n"),
            Some(500),
        ),
        Some(500)
    );
    // Positive offset (container clock ahead of the host):
    // 200 s of timens time is 100 s of host time.
    assert_eq!(
        host_monotonic_ns_with(
            Some(&ns),
            Some(&ns),
            Some("monotonic 100 0\nboottime 0 0\n"),
            Some(200_000_000_000),
        ),
        Some(100_000_000_000)
    );
    // Negative offset: 100 s of timens time is 150 s of host time.
    assert_eq!(
        host_monotonic_ns_with(
            Some(&ns),
            Some(&ns),
            Some("monotonic -50 0\nboottime 0 0\n"),
            Some(100_000_000_000),
        ),
        Some(150_000_000_000)
    );
    // Sub-second offsets translate exactly.
    assert_eq!(
        host_monotonic_ns_with(
            Some(&ns),
            Some(&ns),
            Some("monotonic 1 500000000\n"),
            Some(2_000_000_000),
        ),
        Some(500_000_000)
    );
    // Canonical negative sub-second offsets carry into sec:
    // -1 s + 0.5 s is a -0.5 s offset, so 1 s of timens time
    // is 1.5 s of host time.
    assert_eq!(
        host_monotonic_ns_with(
            Some(&ns),
            Some(&ns),
            Some("monotonic -1 500000000\n"),
            Some(1_000_000_000),
        ),
        Some(1_500_000_000)
    );
    for (active, children, offsets, clock) in [
        // No timens files at all: the offset is unknown.
        (None, None, None, Some(500)),
        // The process has not entered its children's namespace:
        // the file names the children's offset, not its own.
        (Some(&ns), Some(&other), Some("monotonic 0 0\n"), Some(500)),
        // Unreadable or malformed offsets.
        (Some(&ns), Some(&ns), None, Some(500)),
        (Some(&ns), Some(&ns), Some("boottime 0 0\n"), Some(500)),
        (
            Some(&ns),
            Some(&ns),
            Some("monotonic 0 0\nmonotonic 0 0\n"),
            Some(500),
        ),
        (
            Some(&ns),
            Some(&ns),
            Some("monotonic 0 0 extra\n"),
            Some(500),
        ),
        (Some(&ns), Some(&ns), Some("monotonic x 0\n"), Some(500)),
        (
            Some(&ns),
            Some(&ns),
            Some("monotonic 0 1000000000\n"),
            Some(500),
        ),
        // Out-of-range sub-second fields whose translation
        // would stay in range: only the range check refuses.
        (
            Some(&ns),
            Some(&ns),
            Some("monotonic 0 1000000000\n"),
            Some(2_000_000_000),
        ),
        (
            Some(&ns),
            Some(&ns),
            Some("monotonic 0 -1000000000\n"),
            Some(500),
        ),
        // The clock itself failed, or the translation leaves
        // the host clock's range.
        (Some(&ns), Some(&ns), Some("monotonic 0 0\n"), None),
        (Some(&ns), Some(&ns), Some("monotonic 100 0\n"), Some(500)),
    ] {
        assert_eq!(
            host_monotonic_ns_with(active, children, offsets, clock),
            None,
            "offsets {offsets:?} must fail closed"
        );
    }
}

/// With a nonzero timens offset the recycled incarnation stamps
/// host time, so the stale-record fence compares one timebase:
/// the old life's record (host time before the stamp) refuses
/// and the new life's record (at the stamp) validates. The
/// injected stamp is the translated host value for a +100 s
/// offset, far below any real monotonic reading, so equality
/// also proves the registry stamps through the host source.
#[test]
fn loader_reuse_stamp_uses_the_host_timebase_under_a_timens_offset() {
    let mut registry = LoaderRegistry::default();
    assert!(
        std::ptr::fn_addr_eq(
            registry.host_stamp,
            host_monotonic_ns as fn() -> Option<u64>
        ),
        "production reuse stamps through the host-timebase source"
    );
    registry.host_stamp = || Some(100_000_000_000);
    for _ in 0..MAX_LOADER_CONTEXTS {
        let id = prepare(&mut registry, spec(None));
        registry.mark_attached(id).unwrap();
    }
    let first = LoaderContextId(1);
    registry.tombstone(first).unwrap();
    let reused = prepare(&mut registry, spec(None));
    assert_eq!(reused.get(), first.get());
    assert_eq!(
        registry.context(reused).unwrap().incarnation_start_ns,
        Some(100_000_000_000)
    );
    registry.mark_attached(reused).unwrap();
    assert!(
        registry
            .validate_hit(
                reused.case_id(),
                ProcessViewId::for_test(7),
                PinnedObjectId(9),
                &mapping(),
                0x4000_0100,
                100_000_000_000 - 1,
            )
            .is_err(),
        "a record one host nanosecond before the stamp is stale"
    );
    registry
        .validate_hit(
            reused.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            100_000_000_000,
        )
        .unwrap();
}

/// An unknown timens offset fails closed: slots never recycle,
/// while fresh arms (which need no stamp) still succeed.
#[test]
fn loader_reuse_refuses_when_the_host_stamp_is_unknown() {
    let mut registry = LoaderRegistry {
        host_stamp: || None,
        ..LoaderRegistry::default()
    };
    // Fresh arms never stamp, so the unknown offset costs nothing.
    let first = prepare(&mut registry, spec(None));
    registry.mark_attached(first).unwrap();
    for _ in 1..MAX_LOADER_CONTEXTS {
        let id = prepare(&mut registry, spec(None));
        registry.mark_attached(id).unwrap();
    }
    registry.tombstone(first).unwrap();
    let error = registry.preflight(spec(None)).unwrap_err();
    assert!(error.contains("cannot be stamped"), "{error}");
    assert_eq!(
        registry.context(first).unwrap().state,
        LoaderContextState::Tombstoned,
        "the refused reuse leaves the retired slot untouched"
    );
}

#[test]
fn loader_cookies_round_trip_signed_bounds_and_refuse_overflow() {
    for context in [1, 256] {
        for delta in [MIN_STATE_DELTA, -17, -1, 0, 1, 29, MAX_STATE_DELTA] {
            let cookie = encode_loader_cookie(context, Some(delta)).unwrap();
            let (decoded_context, decoded_delta) = decode_loader_cookie(cookie).unwrap();
            assert_eq!(decoded_context.get(), context);
            assert_eq!(decoded_delta, Some(delta));
        }
        let cookie = encode_loader_cookie(context, None).unwrap();
        let (decoded_context, decoded_delta) = decode_loader_cookie(cookie).unwrap();
        assert_eq!(decoded_context.get(), context);
        assert_eq!(decoded_delta, None);
    }
    assert!(encode_loader_cookie(0, None).is_err());
    assert!(encode_loader_cookie(257, None).is_err());
    assert!(encode_loader_cookie(1, Some(MIN_STATE_DELTA - 1)).is_err());
    assert!(encode_loader_cookie(1, Some(MAX_STATE_DELTA + 1)).is_err());
    assert!(decode_loader_cookie(0).is_err());
}

#[test]
fn loader_hit_requires_generation_mapping_identity_and_hook_ip() {
    let mut registry = LoaderRegistry::default();
    let id = prepare(&mut registry, spec(Some(0x2100)));
    assert_eq!(registry.context(id).unwrap().cookie, 256);
    registry.mark_attached(id).unwrap();

    let mut wrong_mapping = mapping();
    wrong_mapping.inode += 1;
    for (view, loader, map, hook_ip) in [
        (
            ProcessViewId::for_test(8),
            PinnedObjectId(9),
            mapping(),
            0x4000_0100,
        ),
        (
            ProcessViewId::for_test(7),
            PinnedObjectId(10),
            mapping(),
            0x4000_0100,
        ),
        (
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            wrong_mapping,
            0x4000_0100,
        ),
        (
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            mapping(),
            0x4000_0101,
        ),
    ] {
        assert!(
            registry
                .validate_hit(
                    id.case_id(),
                    view,
                    loader,
                    &map,
                    hook_ip,
                    hit_ts(&registry, id, 5)
                )
                .is_err()
        );
    }
    assert_eq!(registry.context_failures(), 4);
    assert_eq!(registry.context(id).unwrap().earliest_hit_ns, None);

    registry
        .validate_hit(
            id.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, id, 50),
        )
        .unwrap();
    registry
        .validate_hit(
            id.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, id, 40),
        )
        .unwrap();
    assert_eq!(
        registry.context(id).unwrap().earliest_hit_ns,
        Some(hit_ts(&registry, id, 40))
    );
}

#[test]
fn preexec_context_validates_the_actual_future_mapping_without_a_load_base() {
    let mut registry = LoaderRegistry::default();
    let mut context = spec(None);
    context.mapping = None;
    let id = prepare(&mut registry, context);
    registry.mark_attached(id).unwrap();

    registry
        .validate_hit(
            id.case_id(),
            ProcessViewId::for_test(7),
            PinnedObjectId(9),
            &mapping(),
            0x4000_0100,
            hit_ts(&registry, id, 5),
        )
        .unwrap();
    assert!(
        registry
            .validate_hit(
                id.case_id(),
                ProcessViewId::for_test(7),
                PinnedObjectId(9),
                &mapping(),
                0x4000_0101,
                hit_ts(&registry, id, 6),
            )
            .is_err()
    );
}

#[test]
fn loader_registry_token_adapter_resolves_generation_one_and_refuses_the_rest() {
    let mut registry = LoaderRegistry::default();
    let unallocated = LoaderContextId::from_case_id(0);
    assert_eq!(registry.token_for(unallocated), None);
    assert_eq!(registry.id_for_token(LoaderToken::new(1, 0).unwrap()), None);

    let id = prepare(&mut registry, spec(None));
    let token = registry
        .token_for(id)
        .expect("allocated context has a token");
    assert_eq!(token.generation(), LOADER_ADAPTER_GENERATION);
    assert_eq!(token.slot(), 0);
    assert_eq!(token.bits(), 0x100);
    assert_eq!(registry.id_for_token(token), Some(id));

    // Prepared, attached and tombstoned storage all resolve; only the
    // generation and the allocation are checked.
    registry.mark_attached(id).unwrap();
    assert_eq!(registry.token_for(id), Some(token));
    registry.tombstone(id).unwrap();
    assert_eq!(registry.id_for_token(token), Some(id));

    // Any other generation refuses, even for the allocated slot.
    assert_eq!(registry.id_for_token(LoaderToken::new(2, 0).unwrap()), None);
    // Generation-1 tokens past the allocation refuse.
    assert_eq!(registry.id_for_token(LoaderToken::new(1, 5).unwrap()), None);
    // Removed storage loses its token.
    registry.remove(id).unwrap();
    assert_eq!(registry.token_for(id), None);
    assert_eq!(registry.id_for_token(token), None);
}

#[test]
fn loader_attach_cookie_gate_round_trips_only_allocated_storage() {
    // T-L2c gate healthy twin: the attach cookie is exactly the adapter
    // token bits, and only allocated storage resolves back.
    let mut registry = LoaderRegistry::default();
    let unallocated = LoaderContextId::from_case_id(0);
    assert_eq!(registry.attach_cookie_for(unallocated), None);
    assert_eq!(registry.id_for_attach_cookie(0x100), None);

    let id = prepare(&mut registry, spec(None));
    let cookie = registry
        .attach_cookie_for(id)
        .expect("allocated context has an attach cookie");
    assert_eq!(cookie, 0x100);
    assert_eq!(registry.id_for_attach_cookie(cookie), Some(id));

    // Prepared, attached and tombstoned storage all resolve; only the
    // generation and the allocation are checked.
    registry.mark_attached(id).unwrap();
    assert_eq!(registry.attach_cookie_for(id), Some(cookie));
    registry.tombstone(id).unwrap();
    assert_eq!(registry.id_for_attach_cookie(cookie), Some(id));

    // Removed storage loses its cookie.
    registry.remove(id).unwrap();
    assert_eq!(registry.attach_cookie_for(id), None);
    assert_eq!(registry.id_for_attach_cookie(cookie), None);
}

#[test]
fn loader_attach_cookie_gate_refuses_stale_foreign_and_old_format() {
    // T-L2c gate failure twins: stale/foreign tokens, malformed cookies
    // and old-format cookies refuse closed.
    let mut registry = LoaderRegistry::default();
    let id = prepare(&mut registry, spec(None));
    let cookie = registry.attach_cookie_for(id).unwrap();
    assert_eq!(cookie, 0x100);

    // Any other generation refuses, even for the allocated slot.
    let stale = LoaderToken::new(2, 0).unwrap().bits();
    assert_eq!(registry.id_for_attach_cookie(stale), None);
    // Generation-1 tokens past the allocation refuse.
    let foreign = LoaderToken::new(1, 5).unwrap().bits();
    assert_eq!(registry.id_for_attach_cookie(foreign), None);
    // Malformed cookies refuse: zero, generation zero, over 40 bits.
    for malformed in [0, 5, 0xff, 1 << 40, u64::MAX] {
        assert_eq!(registry.id_for_attach_cookie(malformed), None);
    }
    // Old-format absent cookies refuse (generation 2, never adapter 1).
    let old_absent = encode_loader_cookie(1, None).unwrap();
    assert_eq!(old_absent, 0x200);
    assert_eq!(registry.id_for_attach_cookie(old_absent), None);
    // Old-format present cookies with a nonzero delta refuse.
    let old_delta = encode_loader_cookie(1, Some(5)).unwrap();
    assert_eq!(old_delta, 0xb00);
    assert_eq!(registry.id_for_attach_cookie(old_delta), None);
}

#[test]
fn loader_attach_cookie_old_format_delta_zero_is_a_generation_one_twin() {
    // Quiescence obligation, pinned: an old-format present cookie with a
    // zero delta is numerically identical to the generation-1 adapter
    // token for the same case, so the atomic cutover is only safe after
    // every old-format producer has drained through an owned disposition.
    assert_eq!(encode_loader_cookie(1, Some(0)).unwrap(), 0x100);
    assert_eq!(encode_loader_cookie(3, Some(0)).unwrap(), 0x102);
    assert_eq!(
        LoaderToken::new(1, 0).unwrap().bits(),
        encode_loader_cookie(1, Some(0)).unwrap()
    );
    assert_eq!(
        LoaderToken::new(1, 2).unwrap().bits(),
        encode_loader_cookie(3, Some(0)).unwrap()
    );

    let mut registry = LoaderRegistry::default();
    let id = prepare(&mut registry, spec(None));
    // While the twin slot is allocated, the old-format cookie resolves
    // through the token path: the gate cannot tell them apart.
    assert_eq!(registry.id_for_attach_cookie(0x100), Some(id));
}

#[test]
fn loader_lifetime_fresh_prepare_new_mints_generation_one_for_slot_zero() {
    // Generation-one premise, adapted to the crate-visible lifetime
    // API: the loader-gate work stages identity through the token
    // adapter, but the generation registry still burns from zero, so
    // a fresh prepare mints generation 1 for slot 0.
    let domain = LifetimeDomain::mint();
    let mut registry = LifetimeRegistry::new(domain, 4096).unwrap();
    let token = registry.prepare_new(domain).unwrap();
    assert_eq!(token.generation(), 1);
    assert_eq!(token.slot(), 0);
    assert_eq!(token.bits(), 0x100);
}

#[test]
fn loader_attempt_ledger_counts_match_allocation_across_allocate_refuse_remove() {
    let mut registry = LoaderRegistry::default();
    for pid in [100u32, 101] {
        let prepared = registry
            .preflight_recorded(spec(None), pid, true, 0, 0)
            .unwrap();
        registry
            .prepare_recorded(prepared, pid, true, 0, 0)
            .unwrap();
    }
    assert_eq!(registry.successful_prepare_count(), 2);
    assert_eq!(registry.high_water, 2);
    assert_eq!(registry.attempts().len(), 4);

    let first = registry
        .preflight_recorded(spec(None), 102, true, 1, 2)
        .unwrap();
    let stale = registry
        .preflight_recorded(spec(None), 102, true, 3, 4)
        .unwrap();
    registry.prepare_recorded(first, 102, true, 5, 6).unwrap();
    let refusal = registry
        .prepare_recorded(stale, 102, true, 7, 8)
        .unwrap_err();
    assert_eq!(
        refusal,
        "preflighted loader context no longer matches registry state"
    );
    assert_eq!(registry.successful_prepare_count(), 3);
    assert_eq!(registry.high_water, 3);
    assert_eq!(registry.attempts().len(), 8);
    let refused = registry.attempts().last().unwrap().clone();
    assert_eq!(refused.kind, LoaderAttemptKind::Prepare);
    assert_eq!(refused.refusal.as_deref(), Some(refusal.as_str()));
    assert_eq!(refused.pid, Some(102));
    assert_eq!(refused.owner, Some(LoaderAttemptOwner::Owned));
    assert_eq!(refused.truncated_delta, 7);
    assert_eq!(refused.failures_delta, 8);

    let id = LoaderContextId::from_case_id(0);
    let remove_refusal = registry.remove_recorded(id, 100, true, 9, 10).unwrap_err();
    assert!(
        remove_refusal.contains("not tombstoned"),
        "{remove_refusal}"
    );
    assert_eq!(registry.attempts().len(), 9);
    registry.mark_attached(id).unwrap();
    registry.tombstone(id).unwrap();
    registry.remove_recorded(id, 100, true, 11, 12).unwrap();
    assert_eq!(registry.attempts().len(), 10);
    assert_eq!(registry.successful_prepare_count(), 3);
    assert_eq!(registry.high_water, 3);
    let removed = registry.attempts().last().unwrap().clone();
    assert_eq!(removed.kind, LoaderAttemptKind::Remove);
    assert_eq!(removed.refusal, None);
    assert_eq!(removed.context_id, Some(id));
}

#[test]
fn loader_attempt_ledger_ordinals_are_gapless_from_one() {
    let mut registry = LoaderRegistry::default();
    let prepared = registry
        .preflight_recorded(spec(None), 200, true, 0, 0)
        .unwrap();
    let id = registry
        .prepare_recorded(prepared, 200, true, 0, 0)
        .unwrap();
    registry.mark_attached(id).unwrap();
    registry.tombstone(id).unwrap();
    registry.remove_recorded(id, 200, true, 0, 0).unwrap();
    let _ = registry.remove_recorded(id, 200, true, 0, 0).unwrap_err();
    let ordinals: Vec<usize> = registry
        .attempts()
        .iter()
        .map(|entry| entry.ordinal)
        .collect();
    assert_eq!(ordinals, vec![1, 2, 3, 4]);
}

#[test]
fn loader_attempt_ledger_refuses_257th_owned_prepare_with_capacity_reason() {
    let mut registry = LoaderRegistry::default();
    for ordinal in 0..MAX_LOADER_CONTEXTS {
        let pid = 1000 + ordinal as u32;
        let prepared = registry
            .preflight_recorded(spec(None), pid, true, 0, 0)
            .expect("envelope fill must preflight below capacity");
        registry
            .prepare_recorded(prepared, pid, true, 0, 0)
            .expect("envelope fill must prepare");
    }
    assert_eq!(registry.successful_prepare_count(), 256);
    assert_eq!(registry.high_water, 256);
    assert_eq!(registry.attempts().len(), 512);
    let refusal = registry
        .preflight_recorded(spec(None), 2000, true, 13, 17)
        .unwrap_err();
    assert_eq!(refusal, "loader context capacity 256 is exhausted");
    assert_eq!(registry.successful_prepare_count(), 256);
    assert_eq!(registry.high_water, 256);
    assert_eq!(registry.attempts().len(), 513);
    let refused = registry.attempts().last().unwrap().clone();
    assert_eq!(refused.ordinal, 513);
    assert_eq!(refused.kind, LoaderAttemptKind::Preflight);
    assert_eq!(refused.refusal.as_deref(), Some(refusal.as_str()));
    assert_eq!(refused.pid, Some(2000));
    assert_eq!(refused.owner, Some(LoaderAttemptOwner::Owned));
    assert_eq!(refused.truncated_delta, 13);
    assert_eq!(refused.failures_delta, 17);
}

#[test]
fn loader_attempt_ledger_derives_initial_rearm_readmit_per_pid() {
    let mut registry = LoaderRegistry::default();
    let view_a = ProcessViewId::for_test(7);
    let view_b = ProcessViewId::for_test(8);
    let view_c = ProcessViewId::for_test(9);
    let cases = [
        (100u32, view_a, true),
        (100, view_a, true),
        (100, view_b, true),
        (200, view_c, false),
    ];
    for (index, (pid, view, owned)) in cases.iter().enumerate() {
        let prepared = registry
            .preflight_recorded(
                spec_with_view(*view),
                *pid,
                *owned,
                index as u64,
                index as u64 + 100,
            )
            .unwrap();
        registry
            .prepare_recorded(prepared, *pid, *owned, index as u64 + 1, index as u64 + 101)
            .unwrap();
    }
    assert_eq!(
        registry.prepare_reasons(),
        vec![
            (2, 100, LoaderPrepareReason::Initial),
            (4, 100, LoaderPrepareReason::Rearm),
            (6, 100, LoaderPrepareReason::Readmit),
            (8, 200, LoaderPrepareReason::Initial),
        ]
    );
    let attempts = registry.attempts();
    assert_eq!(attempts.len(), 8);
    assert_eq!(attempts[1].pid, Some(100));
    assert_eq!(attempts[1].owner, Some(LoaderAttemptOwner::Owned));
    assert_eq!(attempts[1].view, Some(view_a));
    assert_eq!(attempts[1].truncated_delta, 1);
    assert_eq!(attempts[1].failures_delta, 101);
    assert_eq!(attempts[7].pid, Some(200));
    assert_eq!(attempts[7].owner, Some(LoaderAttemptOwner::Ambient));
    assert_eq!(attempts[7].view, Some(view_c));
}
